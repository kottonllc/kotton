// SPDX-License-Identifier: AGPL-3.0-or-later
//! The end of an unlock: an unlock ends, and its end is reported.
//!
//! `SealedCustody` gives every unlocked identity a deadline and refuses reads
//! past it, so the *keys* already have an end. What this module adds is the
//! daemon's half: the window's length is the person's lock policy, not the
//! primitive's default, and a `UserStore` binds its CEK when it is loaded — so
//! a store built while custody was open keeps reading after custody closes
//! unless something rebuilds it. A close here does both, and has the person
//! leave their standing between the two: their end taken from custody, their
//! standing let go, their store reloaded cold and installed. The sweep closes on
//! a timer, a lock on request closes at once, and the suite's
//! `lock_as_a_restart_would` closes through the daemon's own close.
//!
//! The window is armed by a credential and by nothing else: an unlock at either
//! door ([`open_person`]) and a recovery arm it with [`window_secs`], and so does
//! a change of lock policy that seals under a credential it was given; a change
//! given none only narrows it ([`narrow`]), and a read never moves it (expiry is
//! absolute, not sliding). A person's standing takes the window as its time.
//!
//! ## One person at a time
//!
//! Each person has a lock of their own, the daemon's ([`PersonGates`]). Every
//! close of a person ([`close_expired`], [`lock_now`], [`answered_after_close`])
//! and every door that opens them ([`open_person`]), seals for them, recovers,
//! rotates, adds a recovery phrase for, creates, logs them in by recovery key,
//! installs a join's store for, has them stand or removes them takes that
//! person's lock and holds it across what it restores, adopts, appends,
//! installs and arms. A recovery's dials are outside its lock: it takes the
//! lock after its fetch, holds it across its local section, its arm, its
//! stand and the device's record of the person, and lets it go before its
//! admissions, which write nothing here, so no door of the person waits on a
//! node a recovery dials and nothing naming them is written once it is let go. A person's resident store is installed and removed only
//! by a holder of their lock (`UserRegistry::insert`, `UserRegistry::remove`),
//! but at the daemon's start, before any door is served. So a close and an
//! unlock of one person run one at a time, in the order they took the lock, and
//! one person's unlock delays nobody else's close. A shutdown closes the locks
//! first and then takes one person's at a time ([`PersonGates::close`]).
//!
//! ## The order of locks
//!
//! Outermost first: the person's lock (this module's); the key log's own lock
//! (`kotton_identity::kel_store`); the lock a read of that person's key and its
//! change of the table share (`core/device`'s `standing_reads`); custody's or
//! the table's. None is taken while one further in is held, and no task holds
//! two people's locks at once.
//!
//! ## Which name is given a lock
//!
//! A lock is found by a person's name, so one person has one name and one
//! lock: every such door refuses a name `validate_user_id` refuses before it
//! takes a lock or reads a file, and so do the doors that bring a person onto
//! the device (`DeviceInvite`, `DeviceJoin`). A door that acts on a person
//! already here is given a lock only for a name the device's list holds byte
//! for byte ([`PersonGates::hold_here`]); for a name the list was read and does
//! not hold it makes no lock and no entry, and a door that reads a person's
//! state answers as for a person here who is locked. A list that could not be
//! read is not a list without the name: a door that would change something is
//! refused and changes nothing ([`Refused::ListUnread`]), and a door that closes
//! takes the lock and closes ([`PersonGates::hold_to_close`]). A door that
//! brings a person on, and the clock's close, are given the lock of the name
//! they act for, and the entry goes with them where they return with the list
//! read and not holding the name ([`PersonHeld::arrived`]). The removal alone takes a
//! name the list holds that the rule refuses, so a person on the device under
//! another kind of name can still be taken off it.

use crate::db::user_db::{UserDbMap, UserDbSlot};
use crate::event_log::{stop_user_log, EventLogTasks};
use crate::residency::{RecordStores, UserRegistry};
use kotton_common::time::now_secs;
use kotton_device::users::DeviceUsers as _;
use kotton_device::DeviceRuntime;
use kotton_secret::sealed_custody::DEFAULT_WINDOW_SECS;
use kotton_session::lock_policy::LockPolicy;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

/// How long custody stays open under this policy, in seconds.
///
/// `auto_lock_minutes` is minutes because that is what the person sets. The
/// window is *bounded*, so `0` means the default bound rather than none — read
/// as "explicit lock only", it would mean "for the life of the daemon". The
/// value a person set is honoured to the minute.
pub fn window_secs(policy: &LockPolicy) -> i64 {
    match policy.auto_lock_minutes {
        0 => DEFAULT_WINDOW_SECS,
        minutes => i64::from(minutes) * 60,
    }
}

/// Re-arm the held person's window from their policy, now that a credential
/// has been presented. Returns the new deadline, or `None` if nothing is held —
/// a window is a property of held roots, never a promise to hold them.
///
/// Called only where the request verified or set the person's credential: an
/// unlock ([`open_person`]), a recovery, and a change of lock policy that seals
/// under a credential it was given. A request given none narrows ([`narrow`]).
/// Its answer is not to be dropped unread: an unlock of a person with a sealed
/// copy whose arm finds nothing held is refused ([`open_person`]).
///
/// Handed the person's lock, so it is armed only inside a section that holds
/// it: the window and the time of the person's standing move together, and no
/// close of that person falls between them.
///
/// The person's standing, where they stand, takes the window as its time,
/// later or earlier (`DeviceRuntime::person_window_moved`), so a policy that
/// shortens the window shortens how long they can be reached under it.
#[must_use = "`None` is an unlock that holds nothing; say what the caller does with it"]
pub fn arm(held: &PersonHeld, runtime: &DeviceRuntime, base: &Path) -> Option<i64> {
    let user_id = held.user_id();
    let policy = kotton_session::lock_policy::load(base, user_id).unwrap_or_default();
    let until = now_secs() + window_secs(&policy);
    let armed = runtime.custody().set_open_until(user_id, until);
    runtime.person_window_moved(user_id);
    armed.then_some(until)
}

/// Narrow the held person's window to their policy's, for a request that changed
/// the policy and was given no credential: the deadline moves to the earlier of
/// the one custody holds and the one the policy sets from now, and never later.
/// Returns the deadline custody holds after it, or `None` if nothing is held.
///
/// Where it moved, the person's standing takes it as its time
/// (`DeviceRuntime::person_window_moved`), under the lock it is handed, as
/// [`arm`]'s does. No request without the credential has a person reached for
/// longer.
#[must_use = "`None` is a person who holds nothing; say what the caller does with it"]
pub fn narrow(held: &PersonHeld, runtime: &DeviceRuntime, base: &Path) -> Option<i64> {
    let user_id = held.user_id();
    let policy = kotton_session::lock_policy::load(base, user_id).unwrap_or_default();
    let current = runtime.custody().open_until(user_id)?;
    let proposed = now_secs() + window_secs(&policy);
    if proposed >= current {
        return Some(current);
    }
    let moved = runtime.custody().set_open_until(user_id, proposed);
    runtime.person_window_moved(user_id);
    moved.then_some(proposed)
}

/// How often expired identities are closed. A minute: the deadline is enforced
/// on every read regardless, so this only bounds how long a closed identity's
/// *store* stays keyed — for every read but the unlock state, which closes
/// the end its read meets before it answers ([`answered_after_close`]).
/// `KOTTON_CUSTODY_SWEEP_SECS` overrides it so a test need not wait that long
/// to watch one close.
fn sweep_interval() -> Duration {
    std::env::var("KOTTON_CUSTODY_SWEEP_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .map(Duration::from_secs)
        .unwrap_or(Duration::from_secs(60))
}

/// **Each person's lock, the daemon's.** One async lock for each person, made
/// when it is first taken and gone with the person when they are removed.
///
/// A field of the daemon, handed to every door as the registry is: two daemons
/// in one process share none, and nothing in `core/device`, `core/identity` or
/// `core/peer` waits on it. A close and an unlock of one person take it in turn;
/// a close of one person never waits on another's.
///
/// A lock is given only for a name the device holds, or for the name a door is
/// bringing onto it. A door that acts on a person already here takes it with
/// [`Self::hold_here`], which makes no lock and no entry for a name the device's
/// list was read and does not hold byte for byte ([`listed`]), and refuses where
/// the list could not be read; a door that closes takes it with
/// [`Self::hold_to_close`], which closes where the list could not be read; a
/// door that brings a person on, and the clock's close, take it with
/// [`Self::hold`] and hand it back with [`PersonHeld::arrived`], which takes the
/// entry away where the list was read and does not hold the name. From the moment a shutdown begins
/// ([`Self::close`]) no door is given a lock: a call that asks, and a call that
/// was waiting when its turn comes, is answered [`Refused::ShuttingDown`].
#[derive(Clone, Default)]
pub struct PersonGates {
    gates: Arc<std::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<Person>>>>>,
    /// A shutdown has begun: no door is given a lock from now on.
    closed: Arc<std::sync::atomic::AtomicBool>,
    /// Where a case holds a call at a named point ([`holds`]).
    #[cfg(test)]
    pub(crate) holds: Arc<holds::Holds>,
}

/// What a person's entry beside their lock says.
#[derive(Default)]
struct Person {
    /// A close found the person's store resident and could not load it again
    /// with no key, and took it out of the registry rather than leave it keyed:
    /// the next unlock loads it ([`rekey_resident_store`]).
    dropped: bool,
    /// The person was removed while this lock was held. Their lock went with
    /// them: whoever was waiting on it takes the lock the person's name has now,
    /// where the name is given one.
    removed: bool,
}

/// A person's lock, held. Only [`PersonGates`] makes one.
pub struct PersonHeld {
    user_id: String,
    person: tokio::sync::OwnedMutexGuard<Person>,
    gates: PersonGates,
}

/// Why a door was given no lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// The device's list was read and does not hold the name
    /// ([`PersonGates::hold_here`]).
    NotHere,
    /// The device's list could not be read, so whether it holds the name is not
    /// known: a door that would change something changes nothing. A door that
    /// closes is never given this ([`PersonGates::hold_to_close`]).
    ListUnread,
    /// The daemon is shutting down ([`PersonGates::close`]).
    ShuttingDown,
    /// The request was passed on a session that ended while it waited for the
    /// lock ([`Asking::OnSession`]): it is answered as a request with no session.
    SessionEnded,
}

/// Whose request asks for a person's lock. Every taking of a lock says which, so
/// no door that holds a session can take one without its session being read again.
#[derive(Clone)]
pub(crate) enum Asking {
    /// A request the session gate passed on this session. Once the lock is given
    /// the session is read again, by the gate's own read
    /// ([`super::dispatch::SessionUser::is_still_live`]), and where it has ended
    /// (a recovery ends every session of the name under this lock) the request is
    /// refused ([`Refused::SessionEnded`]), so nothing is answered for the person
    /// on a session that ended while the request waited.
    OnSession {
        session: super::dispatch::SessionUser,
        sessions: kotton_session::service::tokens::SessionMap,
    },
    /// A door that holds no session: a bootstrap (a create, a login, a recovery,
    /// an unlock, a join), the unlock state, the clock's close, the desk.
    NoSession,
}

impl Asking {
    /// The asking of a request the gate handed `session`, or of one it handed none.
    pub(crate) fn of(
        session: Option<&super::dispatch::SessionUser>,
        sessions: &kotton_session::service::tokens::SessionMap,
    ) -> Self {
        match session {
            Some(session) => Self::OnSession { session: session.clone(), sessions: sessions.clone() },
            None => Self::NoSession,
        }
    }

    /// Whether the session this was asked on has ended.
    fn ended(&self) -> bool {
        match self {
            Self::OnSession { session, sessions } => !session.is_still_live(sessions),
            Self::NoSession => false,
        }
    }
}

impl Refused {
    /// The answer a door gives where it was given no lock and so changed
    /// nothing. A door that reads a person's state answers for a name the list
    /// does not hold what it answers for a person here who is locked, and does
    /// not come here; this is the answer of a door that would have changed
    /// something.
    pub fn answer(self, user_id: &str) -> kotton_wire::ipc::UserResponse {
        match self {
            // The gate's own answer to a request with no session.
            Self::SessionEnded => kotton_wire::ipc::UserResponse::NoActiveSession,
            _ => kotton_wire::ipc::UserResponse::Error { message: self.message(user_id) },
        }
    }

    /// What [`Self::answer`] says.
    pub fn message(self, user_id: &str) -> String {
        format!("nothing was changed: {}", self.why(user_id))
    }

    /// Why the lock was not given, without what the request changed: for a door
    /// that changed something before it asked for the lock (a recovery's fetch),
    /// and says so first.
    pub fn why(self, user_id: &str) -> String {
        match self {
            Self::NotHere => format!("this device does not hold '{user_id}'"),
            Self::ListUnread => "the device's list of people could not be read".to_string(),
            Self::ShuttingDown => "the daemon is shutting down".to_string(),
            Self::SessionEnded => "this connection's session has ended".to_string(),
        }
    }
}

/// What the device's list of people (`system/users.json`) says of a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Listed {
    /// Read, and it names the person byte for byte, with no folding of case.
    Yes,
    /// Read, and it does not.
    No,
    /// It could not be read: whether it names the person is not known.
    Unread,
}

/// What the device's list of people says of `user_id` ([`Listed`]).
pub(crate) fn listed(base: &Path, user_id: &str) -> Listed {
    match kotton_device::registry::load_users(&base.join("system")) {
        Ok(registry) if registry.users.iter().any(|u| u.user_id == user_id) => Listed::Yes,
        Ok(_) => Listed::No,
        Err(_) => Listed::Unread,
    }
}

/// Whether the device's list of people was read and names `user_id`, byte for
/// byte, with no folding of case.
pub(crate) fn registered_exactly(base: &Path, user_id: &str) -> bool {
    listed(base, user_id) == Listed::Yes
}

/// Which name a lock is given for ([`PersonGates::take`]).
#[derive(Clone, Copy)]
enum Given<'a> {
    /// Any name: a door that brings a person on, a close the clock makes, and
    /// the shutdown.
    Any,
    /// A name the list holds, for a door that would change something: refused
    /// where the list does not hold it or could not be read.
    Here(&'a Path),
    /// A name the list holds, for a door that closes: refused where the list
    /// was read and does not hold it, and given where it could not be read, so
    /// a close is never skipped for a list it could not read.
    ToClose(&'a Path),
}

impl Given<'_> {
    /// Why `user_id` is given no lock, as the list reads now.
    fn refused(self, user_id: &str) -> Option<Refused> {
        match self {
            Self::Any => None,
            Self::Here(base) => match listed(base, user_id) {
                Listed::Yes => None,
                Listed::No => Some(Refused::NotHere),
                Listed::Unread => Some(Refused::ListUnread),
            },
            Self::ToClose(base) => (listed(base, user_id) == Listed::No).then_some(Refused::NotHere),
        }
    }
}

impl PersonGates {
    /// Take `user_id`'s lock, waiting for whoever holds it: for a close, which
    /// acts on a person custody names, and for a door that brings a person onto
    /// the device, which hands the lock back with [`PersonHeld::arrived`].
    /// Refused once a shutdown has begun, whether it began before this asked or
    /// while it waited.
    pub(crate) async fn hold(&self, user_id: &str, asking: &Asking) -> Result<PersonHeld, Refused> {
        self.take(user_id, Given::Any, false, asking).await
    }

    /// Take the lock of a person the device holds, for a door that acts on a
    /// person already here. Given only where the device's list names `user_id`
    /// byte for byte, read before the lock's entry is made and again once it is
    /// held: for any other name no lock and no entry is made, and a call that
    /// waited behind the removal of the person is given the name's next lock
    /// only where the list holds the name again. Where the list could not be
    /// read the door is refused ([`Refused::ListUnread`]) and changes nothing.
    pub(crate) async fn hold_here(&self, base: &Path, user_id: &str, asking: &Asking) -> Result<PersonHeld, Refused> {
        self.take(user_id, Given::Here(base), false, asking).await
    }

    /// Take the lock of a person the device holds, for a door that closes them
    /// (a lock on request, the close inside the unlock state's answer). As
    /// [`Self::hold_here`], but where the list could not be read the lock is
    /// given and the close is made: a person who asks to be closed is never told
    /// they are while custody holds them open. The door hands it back with
    /// [`PersonHeld::arrived`].
    pub(crate) async fn hold_to_close(&self, base: &Path, user_id: &str, asking: &Asking) -> Result<PersonHeld, Refused> {
        self.take(user_id, Given::ToClose(base), false, asking).await
    }

    /// Take `user_id`'s lock for the shutdown, which closes the locks first
    /// ([`Self::close`]) and then takes one person's at a time.
    pub(crate) async fn hold_at_shutdown(&self, user_id: &str) -> PersonHeld {
        match self.take(user_id, Given::Any, true, &Asking::NoSession).await {
            Ok(held) => held,
            Err(_) => unreachable!("the shutdown's own take is not refused"),
        }
    }

    /// Every door's taking of a person's lock, and the one place a request passed on a
    /// session has that session read again once the lock is given ([`Asking`]): a
    /// request that waited behind a recovery, which ends every session of the name
    /// under this lock, is refused where its session ended while it waited.
    async fn take(&self, user_id: &str, given: Given<'_>, shutdown: bool, asking: &Asking) -> Result<PersonHeld, Refused> {
        let closed = || !shutdown && self.closed.load(std::sync::atomic::Ordering::SeqCst);
        loop {
            if closed() {
                return Err(Refused::ShuttingDown);
            }
            if let Some(refused) = given.refused(user_id) {
                return Err(refused);
            }
            let gate = Arc::clone(self.gates.lock().unwrap().entry(user_id.to_owned()).or_default());
            let person = match Arc::clone(&gate).try_lock_owned() {
                Ok(person) => person,
                Err(_) => {
                    #[cfg(test)]
                    self.holds.waits(user_id);
                    gate.lock_owned().await
                }
            };
            if person.removed {
                continue;
            }
            let held = PersonHeld { user_id: user_id.to_owned(), person, gates: self.clone() };
            if closed() {
                return Err(Refused::ShuttingDown);
            }
            match given.refused(user_id) {
                // Read, and the name is not there: the entry goes.
                Some(Refused::NotHere) => {
                    held.remove();
                    return Err(Refused::NotHere);
                }
                // Not read: the person may be here, so their entry stays.
                Some(refused) => return Err(refused),
                // The session the request was passed on ended while it waited.
                None if asking.ended() => return Err(Refused::SessionEnded),
                None => return Ok(held),
            }
        }
    }

    /// A shutdown begins: from now on no door is given a person's lock, and a
    /// call waiting on one is refused when its turn comes. A call that holds one
    /// finishes. The names with a lock now, for the shutdown to take one at a
    /// time.
    pub(crate) fn close(&self) -> Vec<String> {
        self.closed.store(true, std::sync::atomic::Ordering::SeqCst);
        self.gates.lock().unwrap().keys().cloned().collect()
    }

    /// Whether a lock has been made for `user_id` and not gone with them.
    #[cfg(test)]
    pub(crate) fn has_lock_for(&self, user_id: &str) -> bool {
        self.gates.lock().unwrap().contains_key(user_id)
    }

    /// Where a case holds a call: compiled for tests only ([`holds`]).
    #[cfg(test)]
    pub(crate) async fn at(&self, point: &'static str, user_id: &str) {
        self.holds.at(point, user_id).await;
    }
}

impl PersonHeld {
    /// Whose lock this is.
    pub fn user_id(&self) -> &str {
        &self.user_id
    }

    /// The person is removed from the device: their lock goes with them, and a
    /// close or unlock that was waiting on it finds a person with no store.
    pub fn remove(mut self) {
        self.person.removed = true;
        self.gates.gates.lock().unwrap().remove(&self.user_id);
    }

    /// A call given a lock for any name returns (a door that brought a person
    /// on, a close): where the device's list was read and does not hold the
    /// name, the lock's entry goes with the call, as a removal's does; where it
    /// holds it, or could not be read, the lock is let go and the entry stays.
    pub fn arrived(self, base: &Path) {
        if listed(base, &self.user_id) == Listed::No {
            self.remove();
        }
    }

    /// Where a case holds a call that holds this lock ([`holds`]).
    #[cfg(test)]
    pub(crate) async fn at(&self, point: &'static str) {
        self.gates.at(point, &self.user_id).await;
    }
}

/// What a close or an unlock changes beside custody: the resident stores, the
/// open databases and the event logs, and the locks each person's are changed
/// under. Borrowed from the daemon for one call.
#[derive(Clone, Copy)]
pub struct Residence<'a> {
    pub runtime: &'a DeviceRuntime,
    pub users: &'a UserRegistry,
    pub user_dbs: &'a UserDbMap,
    pub record_stores: &'a RecordStores,
    pub event_log_tasks: &'a EventLogTasks,
    pub gates: &'a PersonGates,
    /// How a person comes to stand, for an unlock ([`open_person`]).
    pub stands: &'a super::standing::Stands,
}

/// Start the sweep ([`sweep`]) on the daemon's clock: a tick every
/// [`sweep_interval`], each carrying the time it was read.
pub fn spawn(
    runtime: Arc<DeviceRuntime>,
    users: UserRegistry,
    user_dbs: UserDbMap,
    record_stores: RecordStores,
    event_log_tasks: EventLogTasks,
    gates: PersonGates,
    stands: super::standing::Stands,
) {
    let (tick, ticks) = tokio::sync::mpsc::channel(1);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(sweep_interval()).await;
            if tick.send(now_secs()).await.is_err() {
                return;
            }
        }
    });
    let resident = Resident { runtime, users, user_dbs, record_stores, event_log_tasks, gates, stands };
    tokio::spawn(sweep(resident, ticks));
}

/// What a close changes beside custody, owned, for a task of its own.
#[derive(Clone)]
struct Resident {
    runtime: Arc<DeviceRuntime>,
    users: UserRegistry,
    user_dbs: UserDbMap,
    record_stores: RecordStores,
    event_log_tasks: EventLogTasks,
    gates: PersonGates,
    stands: super::standing::Stands,
}

impl Resident {
    fn residence(&self) -> Residence<'_> {
        Residence {
            runtime: &self.runtime,
            users: &self.users,
            user_dbs: &self.user_dbs,
            record_stores: &self.record_stores,
            event_log_tasks: &self.event_log_tasks,
            gates: &self.gates,
            stands: &self.stands,
        }
    }
}

/// **The sweep.** At each tick, a time from the clock, custody is asked who is
/// ending by it, and a close of each is started in a task of its own
/// ([`close_person`]). The sweep goes on to the next tick without waiting for
/// any close it started, so a close that waits on its person's lock — behind an
/// unlock, a recovery or a rotation of that person — delays nobody else's close,
/// in this tick or a later one.
///
/// A person is given at most one waiting close: one the sweep names while an
/// earlier close of theirs has not returned is not given a second. That
/// earlier close, once it has their lock, takes an end due by its own tick's
/// time, or one a read has met; an end that comes later is named by the first
/// tick after that close returns and the person is off the set.
async fn sweep(resident: Resident, mut ticks: tokio::sync::mpsc::Receiver<i64>) {
    let closing: Arc<std::sync::Mutex<std::collections::HashSet<String>>> = Arc::default();
    while let Some(now) = ticks.recv().await {
        drop(start_closes(&resident, &closing, now));
    }
}

/// One tick of the sweep: a close started for each person ending by `now` who
/// has none waiting. Returns the closes started; the sweep does not wait on
/// them.
fn start_closes(
    resident: &Resident,
    closing: &Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
    now: i64,
) -> Vec<tokio::task::JoinHandle<()>> {
    let mut started = Vec::new();
    for user_id in resident.runtime.custody().ending(now) {
        if !closing.lock().unwrap().insert(user_id.clone()) {
            continue;
        }
        #[cfg(test)]
        resident.gates.holds.close_started(&user_id);
        let (resident, closing) = (resident.clone(), Arc::clone(closing));
        started.push(tokio::spawn(async move {
            /// Takes the person off the set when their close returns or unwinds.
            struct Closed(Arc<std::sync::Mutex<std::collections::HashSet<String>>>, String);
            impl Drop for Closed {
                fn drop(&mut self) {
                    self.0.lock().unwrap().remove(&self.1);
                }
            }
            let _closed = Closed(closing, user_id.clone());
            close_person(resident.residence(), &user_id, End::Due(now)).await;
        }));
    }
    started
}

/// One pass: custody is asked who is ending by `now` — every identity whose
/// window has closed, and every identity whose end a read met first — and each
/// is closed by [`close_person`], which takes that person's end from custody
/// under their own lock and rebuilds their resident store without a key and
/// forgets their open databases. Returns who closed, sorted, each end once.
///
/// The asking takes nothing, so an end is taken under the lock that covers its
/// rebuild: a person who unlocked between the asking and their close is held
/// and open when their lock is taken, and is not closed. The closes of one pass
/// run side by side, each in a task of its own holding one person's lock, and
/// the pass returns when each has: one person's close waits on nobody else's
/// unlock.
///
/// For a caller that wants the pass's answer
/// (`DeviceDaemon::close_expired_custody`). The daemon's own timer does not
/// wait on a pass: its [`sweep`] starts each tick's closes and goes on.
///
/// The rebuild is what makes the close real. Without it the roots are gone
/// and every read still succeeds, because the store derived what it needed
/// while they were there — a lock that changes nothing observable.
pub async fn close_expired(
    runtime: &Arc<DeviceRuntime>,
    users: &UserRegistry,
    user_dbs: &UserDbMap,
    record_stores: &RecordStores,
    event_log_tasks: &EventLogTasks,
    gates: &PersonGates,
    now: i64,
) -> Vec<String> {
    let ending = runtime.custody().ending(now);
    #[cfg(test)]
    gates.at(holds::PASS_ASKED, "").await;
    let resident = Resident {
        runtime: Arc::clone(runtime),
        users: users.clone(),
        user_dbs: Arc::clone(user_dbs),
        record_stores: record_stores.clone(),
        event_log_tasks: Arc::clone(event_log_tasks),
        gates: gates.clone(),
        // A close stands nobody.
        stands: super::standing::Stands::default(),
    };
    let mut closes = tokio::task::JoinSet::new();
    for user_id in ending {
        let resident = resident.clone();
        closes.spawn(async move {
            close_person(resident.residence(), &user_id, End::Due(now)).await.then_some(user_id)
        });
    }
    let mut closed = Vec::new();
    while let Some(joined) = closes.join_next().await {
        match joined {
            Ok(Some(user_id)) => closed.push(user_id),
            Ok(None) => {}
            Err(e) => tracing::warn!(error = %e, "a close in the custody pass did not finish"),
        }
    }
    closed.sort();
    closed
}

/// How a close takes the person's end from custody.
#[derive(Clone, Copy)]
enum End {
    /// An end due by this time: held past the window, or met by a read
    /// (`SealedCustody::take_end`).
    Due(i64),
    /// On request, whether or not the window has closed
    /// (`SealedCustody::lock_identity`).
    OnRequest,
}

/// **A close, one function for every door that closes a person.** Takes the
/// person's lock, takes their end from custody under it, and only where there
/// was an end has them leave their standing (`DeviceRuntime::person_leaves`),
/// with no wait between the two, then rebuilds the resident store with no key
/// ([`rebuild_cold`]) and forgets what the account had open
/// ([`forget_open_databases`]). Returns whether there was an end to close.
///
/// When it returns, the daemon holds no keyed store for the person and the
/// person stands on nothing, whether or not the listener's own clock had met
/// their time: the store resident is one with no key, or there is none. A close
/// that took no end (a person with no sealed copy, or one already closed)
/// changes no standing.
///
/// Once a shutdown has begun the person's lock is not given, and nothing is
/// closed here: the shutdown takes each person off under their lock itself.
///
/// The lock is taken for the name custody named, whatever the device's list
/// says, so a close never waits on a read of the list; it is handed back with
/// [`PersonHeld::arrived`], so a close that waited behind the person's removal
/// closes nothing (their removal took custody) and leaves no entry for a name
/// the list does not hold.
async fn close_person(residence: Residence<'_>, user_id: &str, end: End) -> bool {
    let runtime = residence.runtime;
    let Ok(mut held) = residence.gates.hold(user_id, &Asking::NoSession).await else {
        return false;
    };
    let closed = close_held(&mut held, residence, end).await;
    held.arrived(runtime.base_dir());
    closed
}

/// [`close_person`]'s close, for a caller that holds the person's lock.
async fn close_held(held: &mut PersonHeld, residence: Residence<'_>, end: End) -> bool {
    let user_id = held.user_id.clone();
    let user_id = user_id.as_str();
    #[cfg(test)]
    held.at(holds::CLOSE_TAKING).await;
    let custody = residence.runtime.custody();
    let taken = match end {
        End::Due(now) => custody.take_end(user_id, now),
        End::OnRequest => custody.lock_identity(user_id),
    };
    if taken {
        match end {
            End::Due(_) => tracing::info!(user_id, "custody window closed"),
            End::OnRequest => tracing::info!(user_id, "custody closed on request"),
        }
        leave_and_close_stores(held, residence).await;
    }
    taken
}

/// The steps of a close after the end is taken, for a caller that holds the
/// person's lock: the person leaves their standing (`DeviceRuntime::person_leaves`),
/// the store resident for them is rebuilt with no key and read to hold none, or
/// taken out of the registry ([`rebuild_cold`]), and their open databases are
/// forgotten ([`forget_open_databases`]).
async fn leave_and_close_stores(held: &mut PersonHeld, residence: Residence<'_>) {
    let user_id = held.user_id.clone();
    let user_id = user_id.as_str();
    residence.runtime.person_leaves(user_id);
    rebuild_cold(held, residence.runtime, residence.users).await;
    forget_open_databases(residence.user_dbs, residence.record_stores, residence.event_log_tasks, user_id).await;
}

/// Close custody for one identity now, on request rather than on the clock
/// (`LockCustody`). The same function as the sweep's close ([`close_person`]),
/// so the two ways custody ends cannot come to mean different things. Returns
/// whether anything was held, counting an end a read met that no pass has yet
/// closed — that end is closed here, at once, and no pass names it again.
/// Locking an already-locked identity is routine and changes nothing.
///
/// **Under the person's lock, in this order:** the lock is taken, the person's
/// roots and any pending end are taken from custody, the person leaves their
/// standing, then the store is rebuilt cold and the open databases forgotten,
/// and the lock is let go. So a lock
/// asked for while the person's unlock is under way waits for that unlock to
/// finish and then closes what it opened, and an unlock asked for while this
/// close is under way waits for it and then opens the person again: custody and
/// the stores agree when each returns.
pub async fn lock_now(residence: Residence<'_>, user_id: &str) -> bool {
    close_person(residence, user_id, End::OnRequest).await
}

/// [`lock_now`] for the door that asks it (`LockCustody`): given the person's
/// lock where the device holds them ([`PersonGates::hold_to_close`]). For a
/// name the list was read and does not hold it takes no lock and closes
/// nothing, and the door answers as it does for a person here who is locked.
/// Where the list could not be read it takes the lock and closes, so the door
/// answers locked only for a person who is closed.
pub(crate) async fn lock_on_request(residence: Residence<'_>, user_id: &str, asking: &Asking) -> Result<bool, Refused> {
    let base = residence.runtime.base_dir();
    let mut held = residence.gates.hold_to_close(base, user_id, asking).await?;
    let closed = close_held(&mut held, residence, End::OnRequest).await;
    held.arrived(base);
    Ok(closed)
}

/// Read when `user_id`'s custody closes, after the close that read reports, so
/// what a person is told and what their stores hold agree. `Some` is *open*,
/// until that time; `None` is not open, and the caller says why from the
/// platform's store.
///
/// **Under the person's lock, in this order:** the window is read, then the end
/// that read met is closed ([`close_person`]), and the lock is let go. The read
/// comes first so that an end it meets is closed before the answer is given: an
/// answer of *not open* is therefore never given while the stores still hold
/// the key it says is gone. Under the lock so that an end a sweep or a lock on
/// request already took has finished its rebuild before the read is made. It
/// closes the person asked about and no other, whose ends are the sweep's.
///
/// The platform's store is read by the caller after this returns, outside the
/// lock: a store that is slow to answer delays this answer and no close.
///
/// Beside it, whether the person stands and until when, read from the table in
/// the same held section after that close, so a person whose end the read met is
/// told they stand on nothing.
///
/// For a name the device's list was read and does not hold no lock is taken
/// and nothing is read or closed: the answer is a person who is locked and
/// stands on nothing, what a person here who is locked is told. Where the list
/// could not be read the lock is taken and the read and close are made
/// ([`PersonGates::hold_to_close`]), so *not open* is never answered for a
/// person custody holds open.
pub async fn answered_after_close(
    residence: Residence<'_>,
    user_id: &str,
) -> Result<(Option<i64>, kotton_wire::ipc::StandingState), Refused> {
    let base = residence.runtime.base_dir();
    let mut held = match residence.gates.hold_to_close(base, user_id, &Asking::NoSession).await {
        Ok(held) => held,
        Err(Refused::NotHere) => return Ok((None, kotton_wire::ipc::StandingState::NotStanding)),
        Err(refused) => return Err(refused),
    };
    let open_until = residence.runtime.custody().open_until(user_id);
    #[cfg(test)]
    held.at(holds::STATE_READ).await;
    close_held(&mut held, residence, End::Due(now_secs())).await;
    let standing = residence.runtime.standing_state(user_id);
    held.arrived(base);
    Ok((open_until, standing))
}

/// **The third step of a close: forget every database handle the account opened
/// while its key was there.**
///
/// The resident store is not the only thing that binds a key when it opens. The
/// `records.db` store in [`RecordStores`] and the `agent.db` pool in the
/// [`UserDbMap`] each derived theirs from the roots at open time and hold it for
/// as long as they are cached — so a lock that only rebuilt the object store
/// cold would leave both of those open and keyed, and the vault would read as
/// *locked* while the inbox, the unread count and the app registry went on
/// answering from handles opened before the lock
/// (`restarted_daemon::locking_custody_closes_what_the_account_had_open`, and
/// `the_window_closing_closes_what_the_account_had_open` for the sweep).
///
/// Forgotten, not closed. A reach for either after this finds no cached handle,
/// opens afresh, resolves no key and refuses with *account is locked* — which is
/// the state a restarted daemon is in, and the reference this is held to. A
/// request already in flight finishes on the handle it holds.
///
/// **And the account's event-log task is stopped, first.** It owns a clone of
/// the `agent.db` pool and appends this account's events under its key; it
/// lives by the lock and not by the process, or it would be the one keyed
/// holder a lock left behind. It is stopped with the same awaited
/// [`stop_user_log`] `LogoutUser` uses, so its pool clone is gone before this
/// returns, and [`rekey_resident_store`] starts it again when a credential
/// reopens the account.
///
/// Called only by a close, under the person's lock and after their end was
/// taken from custody, whether or not the store's rebuild completed: an unlock
/// of the same person, which opens these again, waits for it.
async fn forget_open_databases(
    user_dbs: &UserDbMap,
    record_stores: &RecordStores,
    event_log_tasks: &EventLogTasks,
    user_id: &str,
) {
    stop_user_log(event_log_tasks, user_id).await;
    record_stores.remove(user_id);
    // Only a live slot. A `Closing` marker is a logout in progress telling every
    // opener to stay away from files about to be deleted; removing it would read
    // as first contact and let the next background pass reopen them.
    let mut slots = user_dbs.write().unwrap();
    if matches!(slots.get(user_id), Some(UserDbSlot::Live(_))) {
        slots.remove(user_id);
    }
}

/// **An unlock, one function for both doors that open a person**: the
/// `UnlockWithPin` arm and the lock screen's `open_session`, each of which has
/// verified the credential before it calls. Takes the person's lock and, under
/// it, restores the roots from the sealed copy where memory custody does not
/// hold them ([`restore_roots_if_absent`]) — or, with `repair`, restores them and
/// removes the platform's entries ([`repair_roots_from_vault`]) — rebuilds the
/// resident store with the key ([`rekey_resident_store`]), arms the window from
/// the person's policy ([`arm`]) and then has the person stand
/// (`standing::stands`). The vault's key derivation runs under the lock, so a
/// close of the same person waits for this unlock to finish and then closes what
/// it opened; it delays no other person.
///
/// **It answers open only where custody holds the roots under a deadline.** For
/// a person with a sealed copy on this device, an arm that finds nothing held
/// refuses the unlock: under the lock, the person is closed by the steps of a
/// close ([`leave_and_close_stores`]), made whether or not custody has an end to
/// take, so they stand on nothing, the store resident for them holds no key or
/// none is resident, and their open databases are forgotten; and the answer is an
/// error that says the keys could not be held and to unlock again, naming no
/// label and no value. A person with no sealed copy has no window to arm, and
/// their unlock answers as it does where the arm answers a time.
///
/// So a standing's first time is the armed window's, and a second unlock of a
/// person who stands keeps their standing, its connections and its
/// reservations, with the time the window now has. An unlock that leaves no
/// device key readable answers as before and the person does not stand.
///
/// The credential is counted, and the session made, by the door before this is
/// called, and the door removes the session where this refuses. Returns the
/// lock, still held, and the labels a repair restored and cleared.
pub async fn open_person(
    residence: Residence<'_>,
    base: &Path,
    user_id: &str,
    credential: &str,
    repair: bool,
) -> std::io::Result<(PersonHeld, Option<Vec<String>>)> {
    let mut held = residence
        .gates
        .hold_here(base, user_id, &Asking::NoSession)
        .await
        .map_err(|refused| std::io::Error::other(refused.message(user_id)))?;
    #[cfg(test)]
    held.at(holds::RESTORE).await;
    let repaired = if repair {
        Some(repair_roots_from_vault(residence.runtime, user_id, credential).await?)
    } else {
        restore_roots_if_absent(residence.runtime, user_id, credential).await?;
        None
    };
    rekey_resident_store(
        &mut held,
        residence.runtime,
        residence.users,
        residence.user_dbs,
        residence.event_log_tasks,
        base,
    )
    .await;
    #[cfg(test)]
    held.at(holds::ARM).await;
    let armed = arm(&held, residence.runtime, base);
    if armed.is_none() && kotton_identity::provisioning::pin_is_set(&base.join("users").join(user_id)) {
        residence.runtime.custody().lock_identity(user_id);
        leave_and_close_stores(&mut held, residence).await;
        tracing::warn!(user_id, "an unlock found no keys held to open; it is refused and the person closed");
        return Err(std::io::Error::other(format!(
            "the passphrase was right, but the keys of '{user_id}' could not be held for this unlock, \
             so nothing was opened. Unlock again."
        )));
    }
    residence.stands.stands(user_id).await;
    Ok((held, repaired))
}

/// **The opposite move, after a credential is accepted: a resident store that
/// holds no key is rebuilt with the one the unlock restored, and installed.**
///
/// A `UserStore` binds its CEK at **load time**, so a daemon that started
/// before this identity was unlocked — every restart, and first run before
/// `id create` exists — holds a keyless store for them until something rebuilds
/// it. Without this the unlock answers *ok* while every read against that
/// person keeps being refused, and quietly: `list_members` turns its error into
/// an empty list. Both doors reach it through [`open_person`] — the IPC
/// `UnlockWithPin` arm and the occupant host's `open_session`, the door the lock
/// screen uses — or the relaunch that follows a correct passphrase lands on a
/// desk over a store with no key: an account row with a fingerprint, no roots,
/// and a Networking notice saying the node holds none. One function, two doors,
/// so the two cannot disagree. It runs under the person's lock, which it is
/// handed, so no close of the person falls between the rebuild and its install.
///
/// **And the same rebuild is where `agent.db` first opens in this daemon's
/// life for an identity that was locked at boot.** `user_agent_db` refused
/// with *account is locked* while no key was resolvable
/// (`open_user_agent_db`'s `Locked` arm), so the boot pass's own
/// `auto_install_bundled_apps` never ran for this person, and nothing since
/// has retried it — a fresh identity gets every bundled app and a returning,
/// locked one does not, until the next restart repeats the same miss. Once
/// the CEK is back, `agent.db` can open, so the install runs here, once,
/// the same call the boot and create-identity doors make and not a copy of it —
/// idempotent as it always was, so an identity already carrying every bundled
/// app pays only the hash check.
///
/// **And the account's event log starts here again.** A lock stops it
/// ([`forget_open_databases`]) and a daemon that booted with the account locked
/// never started it, because `agent.db` would not open; this is the first point
/// after either at which the pool opens with the key, so the log is started
/// beside the install, chained under the restored key.
///
/// Rebuilds where the resident store holds no key, or where none is resident
/// because a close dropped it ([`rebuild_cold`]), and nowhere else: unlocking an
/// account that is already open does not churn a live handle, and a person this
/// daemon never loaded is not made resident by an unlock. For a person with a
/// sealed copy the store it loads is keyed by the roots memory custody holds,
/// and by nothing the platform's store holds: custody reads such a person's
/// roots from memory alone. Returns whether the
/// store was rebuilt; a rebuild that failed is logged and the keyless store
/// stays, or none, which is the case `app_launch`'s `keys_loaded` question
/// exists for.
async fn rekey_resident_store(
    held: &mut PersonHeld,
    runtime: &DeviceRuntime,
    users: &UserRegistry,
    user_dbs: &UserDbMap,
    event_log_tasks: &EventLogTasks,
    base: &Path,
) -> bool {
    let user_id = held.user_id.clone();
    let user_id = user_id.as_str();
    let rebuilds = match users.get(user_id) {
        Some(resident) => resident.sealing_keys().is_none(),
        None => held.person.dropped,
    };
    if !rebuilds {
        return false;
    }
    #[cfg(test)]
    held.at(holds::REBUILD).await;
    match runtime.reload_user_runtime(user_id).await {
        Ok(fresh) => {
            users.insert(held, fresh);
            held.person.dropped = false;
            tracing::info!(
                user_id,
                "unlock: the resident store held no key and has been rebuilt with the restored CEK"
            );
            match crate::db::user_db::user_agent_db(
                user_dbs,
                base,
                runtime.secrets(),
                user_id,
                &runtime.schema_registry,
            )
            .await
            {
                Ok(user_db) => {
                    super::auto_install_bundled_apps(&user_db, base, user_id, runtime.secrets())
                        .await;
                    super::spawn_user_event_log(runtime, user_dbs, base, event_log_tasks, user_id)
                        .await;
                }
                Err(e) => tracing::warn!(
                    user_id,
                    error = %e,
                    "unlocked, but the database could not be opened to install this \
                     daemon's bundled apps; the next restart will retry"
                ),
            }
            true
        }
        Err(e) => {
            tracing::warn!(
                user_id,
                error = %e,
                "unlock succeeded but the resident store could not be rebuilt, so this \
                 identity's own data stays unreadable until it is loaded again"
            );
            false
        }
    }
}

/// Replace the resident store with one loaded as a cold daemon would load
/// it — no key — and install it. Called only by a close, under the person's
/// lock and after their roots are gone. What is installed is read, not
/// assumed: only a store that holds no key (`sealing_keys()` is `None`) is
/// installed, whatever the reload resolved.
///
/// Where the reload fails, or comes back holding a key, the store found is
/// taken out of the registry and
/// the person's entry beside their lock says a close dropped it: when this
/// returns the daemon holds no keyed store for the person either way, a request
/// for them is answered as for a person who is not loaded, and their next
/// unlock loads the store again.
async fn rebuild_cold(held: &mut PersonHeld, runtime: &DeviceRuntime, users: &UserRegistry) {
    let user_id = held.user_id.clone();
    let user_id = user_id.as_str();
    if users.get(user_id).is_none() {
        return;
    }
    #[cfg(test)]
    held.at(holds::CLOSE_RELOAD).await;
    match runtime.reload_user_runtime(user_id).await {
        Ok(cold) if cold.sealing_keys().is_none() => {
            users.insert(held, cold);
            tracing::info!(
                user_id,
                "this identity's vault is locked until its passphrase opens it again"
            );
        }
        Ok(_) => {
            users.remove(held);
            held.person.dropped = true;
            tracing::warn!(
                user_id,
                "custody closed but the reloaded store holds a key; it is dropped rather than installed"
            );
        }
        Err(e) => {
            users.remove(held);
            held.person.dropped = true;
            tracing::warn!(
                user_id,
                error = %e,
                "custody closed but the resident store could not be rebuilt; it is dropped rather than left keyed"
            );
        }
    }
}

/// After a credential is proved: restore the operational roots from the sealed
/// copy when memory custody does not hold them. The one presence check both
/// doors make, inside [`open_person`] and under the person's lock — the
/// `UnlockWithPin` arm and the lock screen's `open_session` — so the two cannot
/// disagree about what "absent" means.
///
/// A copy that does not open under the credential the record accepted is an
/// error, and both doors close the session they opened: an unlock that
/// restores no key is refused, not answered as open.
///
/// For a person with a sealed copy on this device, "absent" is memory custody
/// not holding each of the three roots the copy seals, read by `held`, which
/// never asks the platform's store. Where any is absent the copy is opened and
/// its three roots are taken into memory and nowhere else
/// (`kotton_identity::provisioning::unlock_with_pin`): no root is read from the
/// platform's store or written to it, so an entry there that reads, differs or
/// cannot be read neither refuses the unlock nor is written over.
///
/// For a person with no sealed copy, "absent" is the store answering that it
/// holds no master secret, and a store that could not answer is an error, with
/// nothing restored.
async fn restore_roots_if_absent(runtime: &DeviceRuntime, user_id: &str, credential: &str) -> std::io::Result<()> {
    let roots_present = if kotton_identity::provisioning::pin_is_set(&runtime.base_dir().join("users").join(user_id)) {
        [
            kotton_common::crypto::kdf_labels::master_secret_keychain_key(user_id),
            kotton_common::crypto::kdf_labels::identity_signing_key(user_id),
            kotton_common::crypto::kdf_labels::operational_cek(user_id),
        ]
        .iter()
        .all(|label| runtime.custody().held(label).is_some())
    } else {
        let label = kotton_common::crypto::kdf_labels::master_secret_keychain_key(user_id);
        runtime
            .secrets()
            .get_secret(&label)
            .map_err(|e| {
                std::io::Error::other(format!(
                    "the credential was right, but {label} could not be read, so nothing was restored over it: {e}"
                ))
            })?
            .is_some()
    };
    if !roots_present {
        // The passphrase matched the record, and the copy this device holds did
        // not open under it: the record and the copy disagree, and a session
        // opened here would restore no key. Refused, and in words that do not
        // send the person to retype a passphrase that was right.
        runtime.unlock_with_pin(user_id, credential).await.map_err(|e| {
            tracing::warn!(%user_id, "passphrase matched the record but the sealed copy did not open: {e:#}");
            std::io::Error::other(format!(
                "the passphrase is the one on record for '{user_id}', but the copy of the keys \
                 this device holds does not open under it ({e:#}), so no session was opened. \
                 No session on this device holds the keys now; restore them with the recovery \
                 phrase: `kotton id recover {user_id}`."
            ))
        })?;
    }
    Ok(())
}

/// After a credential is proved, and only when the owner asked for it: the
/// repair — restore the roots from the sealed copy into memory, delete the
/// platform's entries of them, and answer a delete the store refuses
/// (`kotton_identity::provisioning::repair_roots_from_vault`). It reads nothing
/// from the platform's store.
///
/// Returns the labels restored from the copy and cleared. Reached only from
/// [`open_person`] with `repair` set — the `UnlockWithPin` arm's — after
/// `try_unlock_with_pin` has accepted the credential, so the repair answers to
/// exactly the guards the unlock does, and under the person's lock, as the
/// restore is.
async fn repair_roots_from_vault(
    runtime: &DeviceRuntime,
    user_id: &str,
    credential: &str,
) -> std::io::Result<Vec<String>> {
    kotton_identity::provisioning::repair_roots_from_vault(runtime, user_id, credential)
        .map(|repair| repair.restored)
        .map_err(|e| std::io::Error::other(format!("{e:#}")))
}


/// Where a case holds a call at a named point, so two calls overlap where the
/// case says and the case is red by what it reads, not by timing. Compiled for
/// tests only; each [`PersonGates`] has its own.
#[cfg(test)]
pub(crate) mod holds {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use tokio::sync::watch;

    /// An unlock, holding the person's lock, before its restore.
    pub const RESTORE: &str = "restore";
    /// An unlock's rebuild, before its reload.
    pub const REBUILD: &str = "rebuild";
    /// An unlock, after its rebuild and before it arms.
    pub const ARM: &str = "arm";
    /// A close's rebuild, before its reload.
    pub const CLOSE_RELOAD: &str = "close-reload";
    /// The pass, after asking custody who is ending, before any close.
    pub const PASS_ASKED: &str = "pass-asked";
    /// The unlock state, between its read of the window and its close.
    pub const STATE_READ: &str = "state-read";
    /// The unlock state's read of the platform's store.
    pub const PLATFORM_READ: &str = "platform-read";
    /// A recovery, holding the person's lock, before its local section.
    pub const RECOVER_LOCKED: &str = "recover-locked";
    /// A recovery, after its install and before it arms.
    pub const RECOVER_INSTALLED: &str = "recover-installed";
    /// A stand, after its registration and before its seed.
    pub const STAND_SEEDING: &str = "stand-seeding";
    /// A removal, before anything of the person's is stopped or removed.
    pub const REMOVAL_STOPPING: &str = "removal-stopping";
    /// A join's reload-and-install, holding the person's lock, before its step
    /// and its reload.
    pub const JOIN_RELOAD: &str = "join-reload";
    /// A create, holding the person's lock, between its install and its stand.
    pub const CREATE_INSTALLED: &str = "create-installed";
    /// A close, holding the person's lock, before it takes their end.
    pub const CLOSE_TAKING: &str = "close-taking";
    /// A request on a session, once the gate has passed it, before its verb.
    pub const ANSWERING: &str = "answering";
    /// A ceremony's or a join's read, at its tick, of whether its person holds a session.
    pub const PERSON_TICK: &str = "person-tick";
    /// A ceremony's or a join's read, before it pushes a frame, of whether its person holds a
    /// session.
    pub const PERSON_FRAME: &str = "person-frame";

    /// One hold: reached once, then waits for its release.
    pub struct Hold {
        reached: watch::Sender<bool>,
        released: watch::Sender<bool>,
    }

    impl Hold {
        /// Wait until a call reaches the point.
        pub async fn reached(&self) {
            let mut rx = self.reached.subscribe();
            rx.wait_for(|r| *r).await.unwrap();
        }

        /// Let the call go on.
        pub fn release(&self) {
            self.released.send_replace(true);
        }
    }

    #[derive(Default)]
    pub struct Holds {
        armed: Mutex<HashMap<(&'static str, String), Arc<Hold>>>,
        waits: Mutex<HashMap<String, usize>>,
        waited: tokio::sync::Notify,
        started: Mutex<HashMap<String, usize>>,
    }

    impl Holds {
        /// Hold the next call that reaches `point` for `user_id`.
        pub fn hold(&self, point: &'static str, user_id: &str) -> Arc<Hold> {
            let hold = Arc::new(Hold { reached: watch::channel(false).0, released: watch::channel(false).0 });
            self.armed.lock().unwrap().insert((point, user_id.to_owned()), Arc::clone(&hold));
            hold
        }

        pub(super) async fn at(&self, point: &'static str, user_id: &str) {
            let hold = self.armed.lock().unwrap().remove(&(point, user_id.to_owned()));
            if let Some(hold) = hold {
                let mut released = hold.released.subscribe();
                hold.reached.send_replace(true);
                released.wait_for(|r| *r).await.unwrap();
            }
        }

        pub(super) fn waits(&self, user_id: &str) {
            *self.waits.lock().unwrap().entry(user_id.to_owned()).or_default() += 1;
            self.waited.notify_waiters();
        }

        pub(super) fn close_started(&self, user_id: &str) {
            *self.started.lock().unwrap().entry(user_id.to_owned()).or_default() += 1;
        }

        /// How many closes the sweep has started for `user_id`, counted when
        /// it puts them on its set, before it returns from the tick.
        pub fn closes_started(&self, user_id: &str) -> usize {
            self.started.lock().unwrap().get(user_id).copied().unwrap_or(0)
        }

        /// How many calls in all have waited on `user_id`'s lock.
        pub fn waits_on(&self, user_id: &str) -> usize {
            self.waits.lock().unwrap().get(user_id).copied().unwrap_or(0)
        }

        /// Wait until `n` calls in all have waited on `user_id`'s lock.
        pub async fn waited_on(&self, user_id: &str, n: usize) {
            loop {
                let notified = self.waited.notified();
                if self.waits.lock().unwrap().get(user_id).copied().unwrap_or(0) >= n {
                    return;
                }
                notified.await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    mod repair {
        use super::*;
        use crate::agent::*;
        use kotton_common::crypto::kdf_labels;
        pub use kotton_sys::secret::SecretsStore;
        pub use kotton_wire::ipc::UserResponse;
        use kotton_sys::secret::{SecretsError, SecretsResult};
        use std::collections::HashSet;
        use std::sync::Mutex;

        pub const PASSPHRASE: &str = "canyon-orbit-velvet-fish-hospital";

        pub fn roots(user: &str) -> [String; 3] {
            [
                kdf_labels::master_secret_keychain_key(user),
                kdf_labels::identity_signing_key(user),
                kdf_labels::operational_cek(user),
            ]
        }

        /// The three root labels and the older seed's: every label of a person's
        /// roots the platform's store may hold in the clear.
        pub fn four(user: &str) -> [String; 4] {
            let [master, identity, cek] = roots(user);
            [master, identity, cek, kdf_labels::seed32_keychain_key(user)]
        }

        /// The label a person's device key is kept under, put together from its
        /// parts, as the cases of `core/secret` spell it.
        pub fn device_key(user: &str) -> String {
            format!("{}:{}:{user}", "kotton", "device_key")
        }

        /// A platform keychain whose `corrupt` entries fail every read until
        /// they are written — a keyring `BadEncoding`, which an overwrite
        /// replaces — that refuses the delete of every label in `undeletable`,
        /// and that records every read, write and delete once `watching`. A case
        /// reads it directly, through `inner`, and never through custody.
        #[derive(Default)]
        pub struct Keychain {
            pub inner: kotton_secret::MemorySecrets,
            pub corrupt: Mutex<HashSet<String>>,
            pub undeletable: Mutex<HashSet<String>>,
            pub watching: std::sync::atomic::AtomicBool,
            pub read: Mutex<Vec<String>>,
            pub written: Mutex<Vec<String>>,
            pub deleted: Mutex<Vec<String>>,
        }
        impl Keychain {
            fn watching(&self) -> bool {
                self.watching.load(std::sync::atomic::Ordering::SeqCst)
            }

            pub fn watch(&self) {
                self.watching.store(true, std::sync::atomic::Ordering::SeqCst);
            }

            /// The root labels of `user`'s read, written or deleted while watched,
            /// from `of`.
            pub fn roots_in(of: &Mutex<Vec<String>>, user: &str) -> Vec<String> {
                of.lock().unwrap().iter().filter(|label| four(user).contains(label)).cloned().collect()
            }

            /// What the store holds under each of `user`'s four root labels and
            /// their device key's, read directly.
            pub fn holds(&self, user: &str) -> Vec<(String, Option<String>)> {
                four(user)
                    .into_iter()
                    .chain([device_key(user)])
                    .map(|label| {
                        let value = self.inner.get_secret(&label).unwrap();
                        (label, value)
                    })
                    .collect()
            }
        }
        impl SecretsStore for Keychain {
            fn get_secret(&self, key: &str) -> SecretsResult<Option<String>> {
                if self.watching() {
                    self.read.lock().unwrap().push(key.to_string());
                }
                if self.corrupt.lock().unwrap().contains(key) {
                    return Err(SecretsError::Storage(format!("{key}: BadEncoding")));
                }
                self.inner.get_secret(key)
            }
            fn set_secret(&self, key: &str, value: &str) -> SecretsResult<()> {
                if self.watching() {
                    self.written.lock().unwrap().push(key.to_string());
                }
                self.corrupt.lock().unwrap().remove(key);
                self.inner.set_secret(key, value)
            }
            fn delete_secret(&self, key: &str) -> SecretsResult<()> {
                if self.undeletable.lock().unwrap().contains(key) {
                    return Err(SecretsError::Storage("the keychain will not let go".into()));
                }
                if self.watching() {
                    self.deleted.lock().unwrap().push(key.to_string());
                }
                self.corrupt.lock().unwrap().remove(key);
                self.inner.delete_secret(key)
            }
        }

        /// Alice created at `base` over `keychain` with a passphrase vault, the
        /// process gone, and a daemon booted over the same keychain, as after a
        /// restart: custody holds nothing of hers. Returns the daemon and the
        /// three roots her copy seals, by label, as hex.
        pub async fn alice_booted(base: &Path, keychain: &Arc<Keychain>) -> (DeviceDaemon, Vec<(String, String)>) {
            let copy = alice_created(base, keychain).await;
            (booted(base, keychain).await, copy)
        }

        /// Alice created at `base` over `keychain` with a passphrase vault, and
        /// the process gone. Returns the three roots her copy seals.
        pub async fn alice_created(base: &Path, keychain: &Arc<Keychain>) -> Vec<(String, String)> {
            let runtime = DeviceRuntime::new_with_secrets(
                base.to_path_buf(),
                kotton_device::config::RuntimeConfig::default(),
                keychain.clone(),
            )
            .await
            .unwrap();
            runtime.create_user("alice", PASSPHRASE).await.unwrap();
            let sealed = kotton_identity::provisioning::open_vault_under(&runtime, "alice", PASSPHRASE).unwrap();
            drop(runtime);
            roots("alice")
                .into_iter()
                .zip([sealed.master_secret, sealed.identity_key, sealed.cek])
                .map(|(label, value)| (label, hex::encode(value)))
                .collect()
        }

        /// A daemon booted at `base` over `keychain`, as a restart boots one.
        pub async fn booted(base: &Path, keychain: &Arc<Keychain>) -> DeviceDaemon {
            #[cfg(unix)]
            let endpoint = IpcEndpoint::UnixSocket(base.join("kuserd.sock"));
            #[cfg(windows)]
            let endpoint = IpcEndpoint::NamedPipe(format!("kotton-test-{}", uuid::Uuid::new_v4().simple()));
            DeviceDaemon::new_with_base_secrets_and_relay(
                base.to_path_buf(),
                endpoint,
                keychain.clone(),
                RelayChoice::None,
            )
            .await
            .expect("the daemon boots")
        }

        pub type Conn = Arc<std::sync::Mutex<Option<ConnSessionData>>>;

        pub async fn unlock(ctx: &AgentContext, repair: bool) -> UserResponse {
            let conn: Conn = Arc::new(std::sync::Mutex::new(None));
            dispatch::handle_request(
                ctx,
                UserRequest::UnlockWithPin {
                    user_id: "alice".into(),
                    pin: kotton_wire::ipc::SecretText::new(PASSPHRASE),
                    repair,
                },
                kotton_ipc::Caller::anonymous(),
                conn,
            )
            .await
            .unwrap()
        }

        pub fn sessions_of_alice(ctx: &AgentContext) -> usize {
            ctx.sessions.read().unwrap().values().filter(|s| s.user_id == "alice").count()
        }

        /// Custody holds each of `copy`'s roots, with its value, under a deadline.
        pub fn holds_the_copy(ctx: &AgentContext, copy: &[(String, String)], when: &str) {
            let until = ctx.runtime.custody().open_until("alice").unwrap_or_else(|| panic!("{when}: she is not open"));
            for (label, value) in copy {
                assert_eq!(
                    ctx.runtime.custody().held(label),
                    Some((value.clone(), until)),
                    "{when}: custody does not hold the copy's {label} under her deadline"
                );
            }
        }
    }

    /// **A repair opens from the copy and leaves the platform holding none of the
    /// roots.** The platform's store holds a master secret that fails every read,
    /// an identity key that matches the copy, a content key and a seed. After
    /// `UnlockWithPin` with `repair`: alice is open until a time, custody holds
    /// the copy's three values, the store holds no entry under any of the four
    /// labels, no root label was written to it and none read from it, and the
    /// answer names the three and her device key's.
    #[tokio::test]
    async fn a_repair_opens_from_the_copy_and_leaves_the_platform_holding_none_of_the_roots() {
        use repair::*;
        let temp = tempfile::tempdir().unwrap();
        let keychain = Arc::new(Keychain::default());
        let (daemon, copy) = alice_booted(temp.path(), &keychain).await;
        let ctx = daemon.agent_context();
        let [master, identity, cek, seed] = four("alice");
        keychain.inner.set_secret(&master, &"0a".repeat(32)).unwrap();
        keychain.corrupt.lock().unwrap().insert(master.clone());
        keychain.inner.set_secret(&identity, &copy[1].1).unwrap();
        keychain.inner.set_secret(&cek, &"0c".repeat(32)).unwrap();
        keychain.inner.set_secret(&seed, &"0d".repeat(32)).unwrap();
        keychain.watch();

        let resp = unlock(&ctx, true).await;

        let repaired = match resp {
            UserResponse::UnlockOk { repaired: Some(repaired), .. } => repaired,
            other => panic!("the repair opens her: {other:?}"),
        };
        holds_the_copy(&ctx, &copy, "after the repair");
        for label in four("alice") {
            assert_eq!(keychain.inner.get_secret(&label).unwrap(), None, "the platform still holds {label}");
        }
        assert_eq!(Keychain::roots_in(&keychain.written, "alice"), Vec::<String>::new(), "a root was written to the platform");
        assert_eq!(Keychain::roots_in(&keychain.read, "alice"), Vec::<String>::new(), "a root was read from the platform");
        assert_eq!(repaired, vec![master, identity, cek, device_key("alice")], "the repair names what it restored and cleared");
    }

    /// **An entry that reads and differs is removed, and the copy's value is
    /// held.** The repair is not refused: the platform's content key, which reads
    /// and is not the copy's, is gone, and custody holds the copy's.
    #[tokio::test]
    async fn an_entry_that_reads_and_differs_is_removed_and_the_copys_value_is_held() {
        use repair::*;
        let temp = tempfile::tempdir().unwrap();
        let keychain = Arc::new(Keychain::default());
        let (daemon, copy) = alice_booted(temp.path(), &keychain).await;
        let ctx = daemon.agent_context();
        let cek = kotton_common::crypto::kdf_labels::operational_cek("alice");
        keychain.inner.set_secret(&cek, &hex::encode([7u8; 32])).unwrap();
        keychain.watch();

        let resp = unlock(&ctx, true).await;

        assert!(matches!(resp, UserResponse::UnlockOk { repaired: Some(_), .. }), "the repair opens her: {resp:?}");
        assert_eq!(keychain.inner.get_secret(&cek).unwrap(), None, "the differing entry is gone");
        holds_the_copy(&ctx, &copy, "after the repair");
        assert_eq!(Keychain::roots_in(&keychain.read, "alice"), Vec::<String>::new(), "a root was read from the platform");
    }

    /// A copy re-sealed around an identity key alice's key log never installed —
    /// it is behind the log — with a staged copy beside it that does not open, and
    /// every root of hers in the platform's store at other values.
    async fn a_copy_behind_the_key_log(runtime: &DeviceRuntime, keychain: &repair::Keychain) {
        use kotton_sys::secret::SecretsStore as _;
        let dir = runtime.base_dir().join("users").join("alice");
        // Her device key held, so the stale copy seals it as every copy of hers does
        // (version 5), and then let go with the rest of her, as a restart leaves her.
        runtime.unlock_with_pin("alice", repair::PASSPHRASE).await.unwrap();
        let live = kotton_identity::provisioning::open_vault_under(runtime, "alice", repair::PASSPHRASE).unwrap();
        let stale = kotton_identity::provisioning::ThreeRoots {
            master_secret: live.master_secret,
            identity_key: [9u8; 32],
            cek: live.cek,
        };
        kotton_identity::provisioning::seal_copy_for_cases(runtime, "alice", repair::PASSPHRASE, &stale).unwrap();
        let copy: kotton_crypto::AtRestVault =
            serde_json::from_str(&std::fs::read_to_string(dir.join(kotton_identity::provisioning::VAULT_FILE)).unwrap()).unwrap();
        assert_eq!(copy.version, 5, "the copy behind the log seals her device key");
        assert!(runtime.custody().lock_identity("alice"));
        std::fs::write(dir.join(kotton_identity::provisioning::STAGED_VAULT_FILE), b"not a vault").unwrap();
        for (label, byte) in repair::four("alice").iter().zip(["1a", "1b", "1c", "1d"]) {
            keychain.inner.set_secret(label, &byte.repeat(32)).unwrap();
        }
    }

    /// What is told where the key log does not show the copy current: the
    /// platform was not asked to delete its root entries, and what to do, by name.
    fn told_what_brings_the_copy_up_to_date(message: &str) {
        assert!(
            message.contains("platform store was not asked to delete"),
            "the refusal says nothing was deleted: {message}"
        );
        assert!(message.contains("kotton id recover alice"), "the refusal names what to do: {message}");
    }

    /// **A vault the key log does not install refuses the repair, and deletes
    /// nothing** — the state a rotation that crashed leaves: the key log moved
    /// to a new identity key, the live copy still seals the old one, and the
    /// staged copy that would have carried the new one does not open. The
    /// platform's store is byte for byte as it was, memory holds nothing of hers,
    /// the session the door made is gone, and she is told what brings the copy
    /// up to date. A plain unlock after it opens her from the copy and also
    /// deletes nothing.
    #[tokio::test]
    async fn a_vault_the_key_log_does_not_install_refuses_the_repair_and_deletes_nothing() {
        use repair::*;
        let temp = tempfile::tempdir().unwrap();
        let keychain = Arc::new(Keychain::default());
        let (daemon, _copy) = alice_booted(temp.path(), &keychain).await;
        let ctx = daemon.agent_context();
        a_copy_behind_the_key_log(&ctx.runtime, &keychain).await;
        let before = keychain.holds("alice");
        keychain.watch();

        match unlock(&ctx, true).await {
            UserResponse::Error { message } => told_what_brings_the_copy_up_to_date(&message),
            other => panic!("a copy the key log does not install must refuse the repair: {other:?}"),
        }
        assert_eq!(keychain.holds("alice"), before, "the repair changed the platform's store");
        assert_eq!(*keychain.deleted.lock().unwrap(), Vec::<String>::new(), "the repair deleted");
        assert!(!ctx.runtime.custody().is_unlocked_for("alice"), "memory holds something of hers");
        assert_eq!(sessions_of_alice(&ctx), 0, "the session the door made is left");

        let resp = unlock(&ctx, false).await;
        assert!(matches!(resp, UserResponse::UnlockOk { .. }), "a plain unlock opens her from the copy: {resp:?}");
        assert_eq!(
            Keychain::roots_in(&keychain.deleted, "alice"),
            Vec::<String>::new(),
            "the plain unlock deleted a root"
        );
        assert_eq!(&keychain.holds("alice")[..4], &before[..4], "the plain unlock changed the platform's roots");
        assert_eq!(Keychain::roots_in(&keychain.read, "alice"), Vec::<String>::new(), "a root was read from the platform");
    }

    /// **A key log that cannot be read refuses the repair, and deletes nothing**:
    /// the copy cannot be shown current, so nothing is deleted on its word.
    #[tokio::test]
    async fn a_key_log_that_cannot_be_read_refuses_the_repair_and_deletes_nothing() {
        use repair::*;
        let temp = tempfile::tempdir().unwrap();
        let keychain = Arc::new(Keychain::default());
        let (daemon, _copy) = alice_booted(temp.path(), &keychain).await;
        let ctx = daemon.agent_context();
        let kel = temp.path().join("users").join("alice").join("identity").join("kel.json");
        assert!(kel.exists(), "alice's key log is where the case expects it");
        std::fs::write(&kel, b"not a key log").unwrap();
        for (label, byte) in four("alice").iter().zip(["1a", "1b", "1c", "1d"]) {
            keychain.inner.set_secret(label, &byte.repeat(32)).unwrap();
        }
        let before = keychain.holds("alice");
        keychain.watch();

        match unlock(&ctx, true).await {
            UserResponse::Error { message } => {
                assert!(message.contains("could not be read"), "the refusal says why: {message}");
                told_what_brings_the_copy_up_to_date(&message);
            }
            other => panic!("a key log that cannot be read must refuse the repair: {other:?}"),
        }
        assert_eq!(keychain.holds("alice"), before, "the repair changed the platform's store");
        assert_eq!(*keychain.deleted.lock().unwrap(), Vec::<String>::new(), "the repair deleted");
        assert!(!ctx.runtime.custody().is_unlocked_for("alice"), "memory holds something of hers");
        assert_eq!(sessions_of_alice(&ctx), 0, "the session the door made is left");
    }

    /// What `GetUnlockState` says of alice's copy on `conn`, read with the
    /// platform's store watched: nothing of hers is read from it for the answer.
    async fn copy_said(
        ctx: &crate::agent::AgentContext,
        keychain: &repair::Keychain,
        conn: &repair::Conn,
    ) -> Option<kotton_wire::ipc::CopyState> {
        keychain.watch();
        let said = match crate::agent::dispatch::handle_request(
            ctx,
            kotton_wire::ipc::UserRequest::GetUnlockState { user_id: "alice".into() },
            kotton_ipc::Caller::anonymous(),
            conn.clone(),
        )
        .await
        .unwrap()
        {
            repair::UserResponse::UnlockState { copy, .. } => copy,
            other => panic!("the unlock state: {other:?}"),
        };
        assert_eq!(
            repair::Keychain::roots_in(&keychain.read, "alice"),
            Vec::<String>::new(),
            "the unlock state read a root from the platform"
        );
        said
    }

    /// **`status` says whether the copy an unlock opened from is the one the key
    /// log installs**, from the identity key held against the key log: current
    /// after an unlock from a current copy; behind, after a plain unlock from a
    /// copy that seals an identity key the key log does not install; not shown
    /// current, after one where the key log cannot be read. Locked, it says
    /// nothing of the copy, and open, it says nothing to a connection with no
    /// session of hers. No answer reads a root from the platform's store.
    #[tokio::test]
    async fn status_says_whether_the_copy_an_unlock_opened_from_is_the_one_the_key_log_installs() {
        use kotton_wire::ipc::CopyState;
        use repair::*;
        for (run, want) in [
            ("current", CopyState::Current),
            ("behind the key log", CopyState::BehindKeyLog),
            ("with a key log that cannot be read", CopyState::KeyLogUnreadable),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let keychain = Arc::new(Keychain::default());
            let (daemon, _copy) = alice_booted(temp.path(), &keychain).await;
            let ctx = daemon.agent_context();
            match want {
                CopyState::Current => {}
                CopyState::BehindKeyLog => a_copy_behind_the_key_log(&ctx.runtime, &keychain).await,
                CopyState::KeyLogUnreadable => {
                    let kel = temp.path().join("users").join("alice").join("identity").join("kel.json");
                    std::fs::write(&kel, b"not a key log").unwrap();
                }
            }
            let hers: Conn = Arc::new(std::sync::Mutex::new(None));
            let no_session: Conn = Arc::new(std::sync::Mutex::new(None));
            assert_eq!(copy_said(&ctx, &keychain, &hers).await, None, "{run}: locked, the copy is not said");
            let resp = crate::agent::dispatch::handle_request(
                &ctx,
                kotton_wire::ipc::UserRequest::UnlockWithPin {
                    user_id: "alice".into(),
                    pin: kotton_wire::ipc::SecretText::new(PASSPHRASE),
                    repair: false,
                },
                kotton_ipc::Caller::anonymous(),
                hers.clone(),
            )
            .await
            .unwrap();
            assert!(matches!(resp, UserResponse::UnlockOk { .. }), "{run}: a plain unlock opens her: {resp:?}");
            assert_eq!(
                copy_said(&ctx, &keychain, &no_session).await,
                None,
                "{run}: open, the copy is said to a connection with no session of hers"
            );
            assert_eq!(copy_said(&ctx, &keychain, &hers).await, Some(want), "{run}: what status says of the copy");
        }
    }

    /// **A repair the store will not delete for is answered, and takes nothing.**
    /// The platform's store refuses the delete of her content key's label: the
    /// repair answers an error that names that label and the labels cleared
    /// before it, memory holds nothing of hers, the session is gone and she does
    /// not stand. A plain unlock after it opens her.
    #[tokio::test]
    async fn a_repair_the_store_will_not_delete_for_is_answered_and_takes_nothing() {
        use repair::*;
        let temp = tempfile::tempdir().unwrap();
        let keychain = Arc::new(Keychain::default());
        let (daemon, copy) = alice_booted(temp.path(), &keychain).await;
        let ctx = daemon.agent_context();
        let [master, identity, cek, _] = four("alice");
        keychain.inner.set_secret(&cek, &"0c".repeat(32)).unwrap();
        keychain.undeletable.lock().unwrap().insert(cek.clone());

        match unlock(&ctx, true).await {
            UserResponse::Error { message } => {
                assert!(message.contains(&format!("would not delete {cek}")), "the refusal names the label: {message}");
                assert!(
                    message.contains(&format!("already cleared: {master}, {identity}")),
                    "the refusal names the labels cleared before it: {message}"
                );
            }
            other => panic!("a delete the store refuses must be the repair's answer: {other:?}"),
        }
        assert!(!ctx.runtime.custody().is_unlocked_for("alice"), "memory holds something of hers");
        assert_eq!(sessions_of_alice(&ctx), 0, "the session the door made is left");
        assert_eq!(
            ctx.runtime.standing_state("alice"),
            kotton_wire::ipc::StandingState::NotStanding,
            "she stands after a refused repair"
        );

        let resp = unlock(&ctx, false).await;
        assert!(matches!(resp, UserResponse::UnlockOk { .. }), "a plain unlock opens her: {resp:?}");
        holds_the_copy(&ctx, &copy, "after the plain unlock");
    }

    /// **A copy that does not open under the credential refuses the restore.**
    /// The doors call this only after the record accepted the credential, so a
    /// copy sealed under another is the record and the copy disagreeing; an
    /// `Ok` here opened a session that restored no key.
    #[tokio::test]
    async fn a_copy_that_does_not_open_under_the_credential_refuses_the_restore() {
        let temp = tempfile::tempdir().unwrap();
        let runtime = DeviceRuntime::new_with_secrets(
            temp.path().to_path_buf(),
            kotton_device::config::RuntimeConfig::default(),
            Arc::new(kotton_secret::MemorySecrets::default()),
        )
        .await
        .unwrap();
        runtime.create_user("alice", "canyon-orbit-velvet-fish-hospital").await.unwrap();
        assert!(runtime.custody().lock_identity("alice"), "her keys were held");

        let err = restore_roots_if_absent(&runtime, "alice", "lantern-quarry-meadow-socket-ribbon")
            .await
            .expect_err("a copy that does not open must refuse the restore");
        assert!(err.to_string().contains("does not open under it"), "and say so: {err}");
        let master = kotton_common::crypto::kdf_labels::master_secret_keychain_key("alice");
        assert_eq!(runtime.secrets().get_secret(&master).unwrap(), None, "nothing was restored");
    }

    mod an_end_a_read_met {
        use super::*;
        use crate::agent::*;

        const PASSPHRASE: &str = "canyon-orbit-velvet-fish-hospital";

        /// Alice created, the process gone, a daemon booted over the same
        /// keychain, and alice unlocked through the `UnlockWithPin` arm: her
        /// resident store keyed, her `agent.db` open, her event log running
        /// and her record store opened.
        pub(super) async fn alice_open(base: &Path) -> DeviceDaemon {
            let secrets: Arc<dyn SecretsStore> = Arc::new(kotton_secret::MemorySecrets::default());
            let runtime = DeviceRuntime::new_with_secrets(
                base.to_path_buf(),
                kotton_device::config::RuntimeConfig::default(),
                secrets.clone(),
            )
            .await
            .unwrap();
            runtime.create_user("alice", PASSPHRASE).await.unwrap();
            drop(runtime);
            #[cfg(unix)]
            let endpoint = IpcEndpoint::UnixSocket(base.join("kuserd.sock"));
            #[cfg(windows)]
            let endpoint = IpcEndpoint::NamedPipe(format!("kotton-test-{}", uuid::Uuid::new_v4().simple()));
            let daemon = DeviceDaemon::new_with_base_secrets_and_relay(base.to_path_buf(), endpoint, secrets, RelayChoice::None)
                .await
                .expect("the daemon boots");
            let ctx = daemon.agent_context();
            let resp = dispatch::handle_request(
                &ctx,
                UserRequest::UnlockWithPin {
                    user_id: "alice".into(),
                    pin: kotton_wire::ipc::SecretText::new(PASSPHRASE),
                    repair: false,
                },
                kotton_ipc::Caller::anonymous(),
                Arc::new(std::sync::Mutex::new(None)),
            )
            .await
            .unwrap();
            assert!(matches!(resp, UserResponse::UnlockOk { .. }), "the unlock opens: {resp:?}");
            assert!(ctx.users.get("alice").unwrap().sealing_keys().is_some(), "her store is keyed");
            assert!(ctx.event_log_tasks.lock().unwrap().contains_key("alice"), "her event log runs");
            assert!(
                matches!(ctx.user_dbs.read().unwrap().get("alice"), Some(UserDbSlot::Live(_))),
                "her agent.db is open"
            );
            ctx.record_stores
                .get_or_open(ctx.runtime.base_dir(), "alice", ctx.runtime.secrets())
                .expect("her record store opens while she is unlocked");
            daemon
        }

        /// The sweep's pass, as its timer runs it.
        pub(super) async fn pass(ctx: &AgentContext, now: i64) -> Vec<String> {
            close_expired(
                &ctx.runtime,
                &ctx.users,
                &ctx.user_dbs,
                &ctx.record_stores,
                &ctx.event_log_tasks,
                &ctx.gates,
                now,
            )
            .await
        }

        /// Her deadline in the past, and the read `GetUnlockState` makes meets it.
        pub(super) fn past_her_deadline_and_read(ctx: &AgentContext) -> i64 {
            let now = now_secs();
            assert!(ctx.runtime.custody().set_open_until("alice", now - 1));
            assert_eq!(ctx.runtime.custody().open_until("alice"), None, "the read meets the deadline");
            now
        }

        /// What a close leaves, as it leaves it when the sweep is first: the
        /// resident store holds no key, the record store and `agent.db` are
        /// forgotten, and the event log is stopped.
        pub(super) fn closed_cold(ctx: &AgentContext) {
            assert!(
                ctx.users.get("alice").expect("still resident").sealing_keys().is_none(),
                "the resident store is rebuilt with no key"
            );
            assert!(!ctx.event_log_tasks.lock().unwrap().contains_key("alice"), "the event log is stopped");
            assert!(ctx.user_dbs.read().unwrap().get("alice").is_none(), "agent.db is forgotten");
            assert!(
                ctx.record_stores
                    .get_or_open(ctx.runtime.base_dir(), "alice", ctx.runtime.secrets())
                    .is_err(),
                "the record store is forgotten, and does not open again with no key"
            );
        }

        /// **The sweep closes an end a read met first**, as it closes one it
        /// meets itself.
        #[tokio::test]
        async fn the_sweep_closes_an_end_a_read_met_first() {
            let temp = tempfile::tempdir().unwrap();
            let daemon = alice_open(temp.path()).await;
            let ctx = daemon.agent_context();
            let now = past_her_deadline_and_read(&ctx);

            let closed = pass(&ctx, now).await;

            assert_eq!(closed, vec!["alice".to_string()], "the sweep names her");
            closed_cold(&ctx);
        }

        /// **A lock on request closes an end a read met first**, at once.
        #[tokio::test]
        async fn a_lock_on_request_closes_an_end_a_read_met_first() {
            let temp = tempfile::tempdir().unwrap();
            let daemon = alice_open(temp.path()).await;
            let ctx = daemon.agent_context();
            let now = past_her_deadline_and_read(&ctx);

            let was_held = lock_now(ctx.residence(), "alice").await;

            assert!(was_held, "her end was there to close");
            closed_cold(&ctx);
            assert!(pass(&ctx, now).await.is_empty(), "and the sweep does not name it again");
        }
    }

    /// A person's close and unlock, one at a time under that person's lock.
    ///
    /// Each case that needs two calls to overlap holds one of them at a named
    /// point ([`holds`]) and reads whether the other has returned or is waiting
    /// on the person's lock, so it is red by what it reads, not by timing.
    mod one_at_a_time {
        use super::an_end_a_read_met::{alice_open, closed_cold, pass, past_her_deadline_and_read};
        use super::*;
        use crate::agent::*;
        use kotton_wire::ipc::SecretText;
        use tokio::task::JoinHandle;

        const PASSPHRASE: &str = "canyon-orbit-velvet-fish-hospital";
        const NEW_PASSPHRASE: &str = "lantern-quarry-meadow-socket-ribbon";

        type Conn = Arc<std::sync::Mutex<Option<ConnSessionData>>>;

        fn conn() -> Conn {
            Arc::new(std::sync::Mutex::new(None))
        }

        async fn send(ctx: &AgentContext, conn: &Conn, request: UserRequest) -> UserResponse {
            dispatch::handle_request(ctx, request, kotton_ipc::Caller::anonymous(), conn.clone())
                .await
                .unwrap()
        }

        fn unlock_request(user_id: &str) -> UserRequest {
            UserRequest::UnlockWithPin { user_id: user_id.into(), pin: SecretText::new(PASSPHRASE), repair: false }
        }

        /// `request` sent on `conn` by a task of its own.
        fn spawn_send(ctx: &AgentContext, conn: &Conn, request: UserRequest) -> JoinHandle<UserResponse> {
            let (ctx, conn) = (ctx.clone(), conn.clone());
            tokio::spawn(async move { send(&ctx, &conn, request).await })
        }

        /// An unlock of `user_id` through the `UnlockWithPin` arm, on a
        /// connection of its own, by a task of its own.
        fn spawn_unlock(ctx: &AgentContext, user_id: &str) -> JoinHandle<UserResponse> {
            spawn_send(ctx, &conn(), unlock_request(user_id))
        }

        /// A lock on request for `user_id`, by a task of its own.
        fn spawn_lock(ctx: &AgentContext, user_id: &str) -> JoinHandle<bool> {
            let (ctx, user_id) = (ctx.clone(), user_id.to_owned());
            tokio::spawn(async move { lock_now(ctx.residence(), &user_id).await })
        }

        fn waits(ctx: &AgentContext, user_id: &str) -> usize {
            ctx.gates.holds.waits_on(user_id)
        }

        /// `hold` is reached by `task`, which has not returned.
        async fn reached<T: std::fmt::Debug>(hold: &holds::Hold, task: &mut JoinHandle<T>) {
            tokio::select! {
                () = hold.reached() => {}
                returned = &mut *task => panic!("the call returned before it reached its hold: {returned:?}"),
            }
        }

        /// The call `spawn` starts waits on `user_id`'s lock, and has not
        /// returned. Counted from before it starts, so a wait is not missed.
        async fn waits_and_has_not_returned<T: std::fmt::Debug>(
            ctx: &AgentContext,
            user_id: &str,
            what: &str,
            spawn: impl FnOnce() -> JoinHandle<T>,
        ) -> JoinHandle<T> {
            let n = waits(ctx, user_id) + 1;
            let mut task = spawn();
            tokio::select! {
                () = ctx.gates.holds.waited_on(user_id, n) => {}
                returned = &mut task => panic!("{what} returned while {user_id}'s other call was held: {returned:?}"),
            }
            assert!(!task.is_finished(), "{what} returned while {user_id}'s other call was held");
            task
        }

        /// The call `spawn` starts returns without waiting on `user_id`'s lock.
        async fn returns_without_waiting<T>(
            ctx: &AgentContext,
            user_id: &str,
            what: &str,
            spawn: impl FnOnce() -> JoinHandle<T>,
        ) -> T {
            let n = waits(ctx, user_id) + 1;
            let task = spawn();
            tokio::select! {
                returned = task => returned.unwrap(),
                () = ctx.gates.holds.waited_on(user_id, n) => panic!("{what} waited on {user_id}'s lock"),
            }
        }

        fn keyed(ctx: &AgentContext, user_id: &str) -> bool {
            ctx.users.get(user_id).is_some_and(|s| s.sealing_keys().is_some())
        }

        fn log_runs(ctx: &AgentContext, user_id: &str) -> bool {
            ctx.event_log_tasks.lock().unwrap().contains_key(user_id)
        }

        /// What an open person's daemon holds for them: custody open, the
        /// resident store keyed, the event log running.
        fn open(ctx: &AgentContext, user_id: &str) {
            assert!(ctx.runtime.custody().open_until(user_id).is_some(), "custody is open for {user_id}");
            assert!(keyed(ctx, user_id), "{user_id}'s store is keyed");
            assert!(log_runs(ctx, user_id), "{user_id}'s event log runs");
        }

        /// Custody holds nothing of `user_id`'s, and no store keyed for them is
        /// resident: custody and the store agree.
        fn closed(ctx: &AgentContext, user_id: &str) {
            assert!(!ctx.runtime.custody().is_unlocked_for(user_id), "custody holds nothing of {user_id}'s");
            assert!(
                !ctx.runtime.custody().ending(now_secs()).iter().any(|id| id == user_id),
                "and nothing of {user_id}'s is left ending"
            );
            assert!(!keyed(ctx, user_id), "no keyed store is resident for {user_id}");
            assert!(!log_runs(ctx, user_id), "{user_id}'s event log is stopped");
        }

        fn unlocked_ok(resp: &UserResponse) {
            assert!(matches!(resp, UserResponse::UnlockOk { .. }), "the unlock opens: {resp:?}");
        }

        /// The registry file a reload reads, replaced with bytes that do not
        /// parse: every reload of a store fails until it is put back.
        struct Unloadable {
            path: PathBuf,
            whole: Vec<u8>,
        }

        impl Unloadable {
            fn make(ctx: &AgentContext) -> Self {
                let path = ctx.runtime.base_dir().join("system").join("users.json");
                let whole = std::fs::read(&path).expect("the users registry is where the case expects it");
                std::fs::write(&path, b"not a registry").unwrap();
                Self { path, whole }
            }

            fn put_back(self) {
                std::fs::write(&self.path, &self.whole).unwrap();
            }
        }

        /// What a close leaves where its reload failed: no store resident for
        /// alice — none keyed, and none at all, as for a person not loaded — her
        /// event log stopped and her databases forgotten.
        fn dropped(ctx: &AgentContext) {
            assert!(ctx.users.get("alice").is_none(), "no store is resident for her, keyed or not");
            assert!(!log_runs(ctx, "alice"), "her event log is stopped");
            assert!(ctx.user_dbs.read().unwrap().get("alice").is_none(), "agent.db is forgotten");
            assert!(
                ctx.record_stores
                    .get_or_open(ctx.runtime.base_dir(), "alice", ctx.runtime.secrets())
                    .is_err(),
                "the record store is forgotten, and does not open again with no key"
            );
        }

        /// **A close whose reload fails leaves no keyed store.** Alice is open;
        /// her store is made unloadable; the sweep closes her: the registry holds
        /// no store for her, her event log is stopped and her databases are
        /// forgotten. Held again for a lock on request. Then the store is made
        /// loadable and she unlocks: her store is resident and keyed and her
        /// event log runs.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn a_close_whose_reload_fails_leaves_no_keyed_store() {
            let temp = tempfile::tempdir().unwrap();
            let daemon = alice_open(temp.path()).await;
            let ctx = daemon.agent_context();

            let now = past_her_deadline_and_read(&ctx);
            let unloadable = Unloadable::make(&ctx);
            assert_eq!(pass(&ctx, now).await, vec!["alice".to_string()], "the sweep closes her");
            dropped(&ctx);
            unloadable.put_back();
            unlocked_ok(&send(&ctx, &conn(), unlock_request("alice")).await);
            open(&ctx, "alice");

            let unloadable = Unloadable::make(&ctx);
            assert!(lock_now(ctx.residence(), "alice").await, "the lock on request closes her");
            dropped(&ctx);
            unloadable.put_back();

            unlocked_ok(&send(&ctx, &conn(), unlock_request("alice")).await);
            open(&ctx, "alice");
        }

        /// **A close installs only a store with no key.** Alice's close is held
        /// before its reload, and custody is made to hold her roots again
        /// there, so the reload comes back holding a key: the close installs
        /// nothing, the registry holds no store for her, and her next unlock
        /// loads her store again, keyed.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn a_close_installs_only_a_store_with_no_key() {
            let temp = tempfile::tempdir().unwrap();
            let daemon = alice_open(temp.path()).await;
            let ctx = daemon.agent_context();
            let roots: Vec<(String, String)> = super::repair::roots("alice")
                .into_iter()
                .map(|label| {
                    let root = ctx.runtime.custody().held(&label).expect("custody holds her roots").0;
                    (label, root)
                })
                .collect();

            let reload = ctx.gates.holds.hold(holds::CLOSE_RELOAD, "alice");
            let mut lock = spawn_lock(&ctx, "alice");
            reached(&reload, &mut lock).await;
            for (label, root) in &roots {
                ctx.runtime.custody().take_from_copy(label, root).unwrap();
            }
            assert!(ctx.runtime.custody().is_unlocked_for("alice"), "precondition: custody holds her roots again");

            reload.release();
            assert!(lock.await.unwrap(), "the lock closed her");
            assert!(ctx.users.get("alice").is_none(), "a store that came back keyed is not installed");
            assert!(ctx.runtime.custody().lock_identity("alice"), "custody lets go of the roots the case gave it");
            dropped(&ctx);

            unlocked_ok(&send(&ctx, &conn(), unlock_request("alice")).await);
            open(&ctx, "alice");
        }

        /// **A person never loaded is not made resident by an unlock.** Bob is
        /// registered on the device after this daemon loaded who it loads; he
        /// unlocks, and the registry holds no store for him after, as before.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn a_person_never_loaded_is_not_made_resident_by_an_unlock() {
            let temp = tempfile::tempdir().unwrap();
            let daemon = alice_open(temp.path()).await;
            let ctx = daemon.agent_context();
            ctx.runtime.create_user("bob", PASSPHRASE).await.unwrap();
            assert!(ctx.runtime.custody().lock_identity("bob"), "out of memory custody, as after a restart");
            assert!(ctx.users.get("bob").is_none(), "precondition: this daemon never loaded bob");

            unlocked_ok(&send(&ctx, &conn(), unlock_request("bob")).await);

            assert!(ctx.users.get("bob").is_none(), "the unlock made a person resident who was not");
        }

        /// **A lock inside an unlock's rebuild.** Alice's unlock is held inside
        /// its rebuild. A lock on request for alice does not return while it is
        /// held. Released, both return: custody holds nothing of hers, her store
        /// holds no key, her event log is stopped. Custody and the store agree.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn a_lock_inside_an_unlocks_rebuild_waits_for_it_and_custody_and_the_store_agree() {
            let temp = tempfile::tempdir().unwrap();
            let daemon = alice_open(temp.path()).await;
            let ctx = daemon.agent_context();
            assert!(lock_now(ctx.residence(), "alice").await);
            closed_cold(&ctx);

            let rebuild = ctx.gates.holds.hold(holds::REBUILD, "alice");
            let mut unlock = spawn_unlock(&ctx, "alice");
            reached(&rebuild, &mut unlock).await;
            let lock = waits_and_has_not_returned(&ctx, "alice", "the lock on request", || spawn_lock(&ctx, "alice")).await;

            rebuild.release();
            unlocked_ok(&unlock.await.unwrap());
            assert!(lock.await.unwrap(), "the lock closes what the unlock opened");
            closed(&ctx, "alice");
            closed_cold(&ctx);
        }

        /// **An unlock inside a close's rebuild.** Alice's close is held inside
        /// its reload. Her unlock does not return while it is held. Released,
        /// both return: custody is open, her store is keyed, her event log
        /// runs, and the answer was `UnlockOk`.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn an_unlock_inside_a_closes_rebuild_waits_for_it_and_opens_her_again() {
            let temp = tempfile::tempdir().unwrap();
            let daemon = alice_open(temp.path()).await;
            let ctx = daemon.agent_context();

            let reload = ctx.gates.holds.hold(holds::CLOSE_RELOAD, "alice");
            let mut lock = spawn_lock(&ctx, "alice");
            reached(&reload, &mut lock).await;
            let unlock = waits_and_has_not_returned(&ctx, "alice", "the unlock", || spawn_unlock(&ctx, "alice")).await;

            reload.release();
            assert!(lock.await.unwrap(), "the lock closed her");
            unlocked_ok(&unlock.await.unwrap());
            open(&ctx, "alice");
        }

        /// **An unlock overlapping a sweep leaves the event log running.** A
        /// read meets alice's deadline; the pass has asked who is ending and is
        /// held before it takes her lock; she unlocks. Released, the pass names
        /// nobody, her store is keyed and her event log runs.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn an_unlock_overlapping_a_sweep_leaves_the_event_log_running() {
            let temp = tempfile::tempdir().unwrap();
            let daemon = alice_open(temp.path()).await;
            let ctx = daemon.agent_context();
            let now = past_her_deadline_and_read(&ctx);

            let asked = ctx.gates.holds.hold(holds::PASS_ASKED, "");
            let mut sweep = {
                let ctx = ctx.clone();
                tokio::spawn(async move { pass(&ctx, now).await })
            };
            reached(&asked, &mut sweep).await;
            unlocked_ok(&send(&ctx, &conn(), unlock_request("alice")).await);

            asked.release();
            assert!(sweep.await.unwrap().is_empty(), "the pass names nobody");
            open(&ctx, "alice");
        }

        /// **One person's close does not wait on another's unlock.** Alice's
        /// unlock is held inside its restore. A lock on request for bob returns,
        /// and bob is closed cold. A pass in which bob is past his deadline
        /// closes bob while alice's unlock is still held.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn one_persons_close_does_not_wait_on_anothers_unlock() {
            let temp = tempfile::tempdir().unwrap();
            let daemon = alice_and_bob_open(temp.path()).await;
            let ctx = daemon.agent_context();
            // A read meets alice's end, so the pass below names her, and her
            // close in it waits on her lock.
            past_her_deadline_and_read(&ctx);

            let restore = ctx.gates.holds.hold(holds::RESTORE, "alice");
            let mut alices = spawn_unlock(&ctx, "alice");
            reached(&restore, &mut alices).await;

            assert!(
                returns_without_waiting(&ctx, "bob", "bob's lock on request", || spawn_lock(&ctx, "bob")).await,
                "bob's lock closes him"
            );
            closed(&ctx, "bob");

            unlocked_ok(&send(&ctx, &conn(), unlock_request("bob")).await);
            open(&ctx, "bob");
            let now = now_secs();
            assert!(ctx.runtime.custody().set_open_until("bob", now - 1));
            let sweep = {
                let ctx = ctx.clone();
                tokio::spawn(async move { pass(&ctx, now).await })
            };
            let bob_closed = async {
                while keyed(&ctx, "bob") || log_runs(&ctx, "bob") {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            };
            tokio::time::timeout(Duration::from_secs(30), bob_closed)
                .await
                .expect("the pass closes bob while alice's unlock is held");
            assert!(!alices.is_finished(), "alice's unlock is still held");
            assert!(!sweep.is_finished(), "and the pass waits for her close alone");

            restore.release();
            unlocked_ok(&alices.await.unwrap());
            assert_eq!(sweep.await.unwrap(), vec!["bob".to_string()], "the pass names bob, and not alice, who reopened");
            open(&ctx, "alice");
            closed(&ctx, "bob");
        }

        /// **The sweep closes one person while another's close waits.** A read
        /// meets alice's end, and her unlock is held inside its restore, holding
        /// her lock. The sweep's tick names her, and her close waits on her
        /// lock. Bob's window ends; at the next tick the sweep closes bob while
        /// alice's close still waits, and gives alice no second close. Released,
        /// alice is open and bob is closed.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn the_sweep_closes_one_person_while_anothers_close_waits() {
            let temp = tempfile::tempdir().unwrap();
            let daemon = alice_and_bob_open(temp.path()).await;
            let ctx = daemon.agent_context();
            past_her_deadline_and_read(&ctx);
            let restore = ctx.gates.holds.hold(holds::RESTORE, "alice");
            let mut alices = spawn_unlock(&ctx, "alice");
            reached(&restore, &mut alices).await;

            let (tick, ticks) = tokio::sync::mpsc::channel(1);
            let resident = Resident {
                runtime: Arc::clone(&ctx.runtime),
                users: ctx.users.clone(),
                user_dbs: Arc::clone(&ctx.user_dbs),
                record_stores: ctx.record_stores.clone(),
                event_log_tasks: Arc::clone(&ctx.event_log_tasks),
                gates: ctx.gates.clone(),
                stands: ctx.stands.clone(),
            };
            let sweeping = tokio::spawn(sweep(resident, ticks));
            let alices_close = waits(&ctx, "alice") + 1;
            tick.send(now_secs()).await.unwrap();
            ctx.gates.holds.waited_on("alice", alices_close).await;
            assert_eq!(ctx.gates.holds.closes_started("alice"), 1, "the first tick starts one close for alice");

            let now = now_secs();
            assert!(ctx.runtime.custody().set_open_until("bob", now - 1));
            tick.send(now).await.unwrap();
            let bob_closed = async {
                while keyed(&ctx, "bob") || log_runs(&ctx, "bob") {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            };
            assert!(
                tokio::time::timeout(Duration::from_secs(30), bob_closed).await.is_ok(),
                "the sweep closes bob while alice's close waits on her lock"
            );
            // Bob is closed, so the second tick's start of closes has returned,
            // and alice, named before bob, was read against the set first.
            assert_eq!(ctx.gates.holds.closes_started("alice"), 1, "alice is given no second close");
            assert_eq!(waits(&ctx, "alice"), alices_close, "and nothing else waits on her lock");
            assert!(!alices.is_finished(), "alice's unlock is still held");

            restore.release();
            unlocked_ok(&alices.await.unwrap());
            drop(tick);
            sweeping.await.unwrap();
            open(&ctx, "alice");
            closed(&ctx, "bob");
        }

        /// **Two daemons share no lock.** With alice's unlock held in one
        /// daemon, a close of alice in a second daemon in the same process
        /// returns.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn two_daemons_share_no_lock() {
            let (one, two) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
            let (first, second) = (alice_open(one.path()).await, alice_open(two.path()).await);
            let (first, second) = (first.agent_context(), second.agent_context());

            let restore = first.gates.holds.hold(holds::RESTORE, "alice");
            let mut unlock = spawn_unlock(&first, "alice");
            reached(&restore, &mut unlock).await;

            assert!(
                returns_without_waiting(&second, "alice", "the second daemon's close", || spawn_lock(&second, "alice")).await,
                "the second daemon's alice is closed"
            );
            closed(&second, "alice");

            restore.release();
            unlocked_ok(&unlock.await.unwrap());
            open(&first, "alice");
        }

        fn state_request() -> UserRequest {
            UserRequest::GetUnlockState { user_id: "alice".into() }
        }

        fn custody_answered(resp: UserResponse) -> kotton_wire::ipc::CustodyState {
            match resp {
                UserResponse::UnlockState { custody, .. } => custody,
                other => panic!("the unlock state is answered: {other:?}"),
            }
        }

        /// **The unlock state is answered after its close, and reads the
        /// platform's store outside the lock.** Alice past her deadline: the
        /// answer is *locked* and her store is cold when it is given. Her window
        /// ending after the read and before the close: the store is cold when the
        /// answer is given, which is the window the read saw. With the platform
        /// store's read held, a lock on request for alice returns.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn the_unlock_state_is_answered_after_its_close_and_reads_the_platform_store_outside_the_lock() {
            let temp = tempfile::tempdir().unwrap();
            let daemon = alice_open(temp.path()).await;
            let ctx = daemon.agent_context();

            // Past her deadline: locked, and cold when said.
            assert!(ctx.runtime.custody().set_open_until("alice", now_secs() - 1));
            let answer = custody_answered(send(&ctx, &conn(), state_request()).await);
            closed_cold(&ctx);
            assert_eq!(answer, kotton_wire::ipc::CustodyState::Locked, "she is told she is locked");

            // Her window ends between the read and the close: the close takes
            // the end, so the store is cold when the answer is given, whatever
            // the read saw.
            unlocked_ok(&send(&ctx, &conn(), unlock_request("alice")).await);
            open(&ctx, "alice");
            let between = ctx.gates.holds.hold(holds::STATE_READ, "alice");
            let mut state = spawn_send(&ctx, &conn(), state_request());
            reached(&between, &mut state).await;
            assert!(ctx.runtime.custody().set_open_until("alice", now_secs() - 1));
            between.release();
            let answer = custody_answered(state.await.unwrap());
            closed_cold(&ctx);
            assert!(
                matches!(answer, kotton_wire::ipc::CustodyState::Open { .. }),
                "the answer is the window the read saw: {answer:?}"
            );

            // The platform's store is read outside the lock.
            unlocked_ok(&send(&ctx, &conn(), unlock_request("alice")).await);
            assert!(ctx.runtime.custody().set_open_until("alice", now_secs() - 1));
            let platform = ctx.gates.holds.hold(holds::PLATFORM_READ, "alice");
            let mut state = spawn_send(&ctx, &conn(), state_request());
            reached(&platform, &mut state).await;
            assert!(
                !returns_without_waiting(&ctx, "alice", "the lock on request", || spawn_lock(&ctx, "alice")).await,
                "the state's close already took her end"
            );
            assert!(!state.is_finished(), "the state's platform read is still held");
            platform.release();
            assert_eq!(custody_answered(state.await.unwrap()), kotton_wire::ipc::CustodyState::Locked);
            closed_cold(&ctx);
        }

        /// A `Recover` for alice with her phrase, onto the vault at a line whose
        /// address nothing listens at: the line adds a node, which never admits.
        fn recover_request(phrase: &str) -> UserRequest {
            let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]).verifying_key().to_bytes();
            let vault_line = kotton_wire::line::InstanceLine::new(kotton_wire::ipc::OperatedService::Vault, "127.0.0.1:9", key)
                .unwrap()
                .to_text();
            UserRequest::Recover {
                user_id: "alice".into(),
                recovery_key: SecretText::new(phrase.to_owned()),
                passphrase: SecretText::new(NEW_PASSPHRASE),
                vault_line,
            }
        }

        /// An unlock of alice under the passphrase her recovery chose.
        fn unlock_under_the_new_passphrase() -> UserRequest {
            UserRequest::UnlockWithPin { user_id: "alice".into(), pin: SecretText::new(NEW_PASSPHRASE), repair: false }
        }

        /// Alice's key log taken off the device, as a device that holds her name and
        /// no key history of hers has it: her recovery fetches it.
        fn without_her_key_log(ctx: &AgentContext) {
            std::fs::remove_file(ctx.runtime.base_dir().join("users").join("alice").join("identity").join("kel.json"))
                .expect("the premise: the device held her key log");
        }

        /// `hold` on a recovery's dial is reached by `task`, which has not returned.
        async fn dial_reached<T: std::fmt::Debug>(hold: &kotton_device::users::recover::dial_holds::Hold, task: &mut JoinHandle<T>) {
            tokio::select! {
                () = hold.reached() => {}
                returned = &mut *task => panic!("the call returned before it reached its dial: {returned:?}"),
            }
        }

        /// **A recovery's dials leave its person's lock free.** (a) Alice's device
        /// holds no key log of hers, and her recovery is held at its first dial, a
        /// fetch: a lock on request for her returns without waiting on her lock, and
        /// so does her unlock state. (b) Alice holds her key log and is open, the line
        /// adds a vault, and her recovery is held at its first admission: both return
        /// without waiting, and the recovery has not returned.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn a_recoverys_dials_leave_its_persons_lock_free() {
            use kotton_device::users::recover::dial_holds::Dial;
            for (case, dial) in [("(a)", Dial::Fetch), ("(b)", Dial::Admission)] {
                let temp = tempfile::tempdir().unwrap();
                let (daemon, phrase) = alice_with_a_phrase_open(temp.path(), Arc::new(kotton_secret::MemorySecrets::new())).await;
                let ctx = daemon.agent_context();
                let alices = conn();
                unlocked_ok(&send(&ctx, &alices, unlock_request("alice")).await);
                if dial == Dial::Fetch {
                    without_her_key_log(&ctx);
                }
                let held = ctx.runtime.recovery_dials.hold(dial, "alice");
                let mut recover = spawn_send(&ctx, &alices, recover_request(&phrase));
                dial_reached(&held, &mut recover).await;

                let what = format!("{case}: the lock on request");
                assert!(returns_without_waiting(&ctx, "alice", &what, || spawn_lock(&ctx, "alice")).await, "{case}: the lock closed nothing");
                let what = format!("{case}: the unlock state");
                let state = returns_without_waiting(&ctx, "alice", &what, || spawn_send(&ctx, &conn(), state_request())).await;
                assert_eq!(custody_answered(state), kotton_wire::ipc::CustodyState::Locked, "{case}");
                assert!(!recover.is_finished(), "{case}: the recovery returned while its dial was held");

                held.release();
                let answered = recover.await.unwrap();
                match dial {
                    Dial::Fetch => assert!(matches!(answered, UserResponse::Error { .. }), "(a): no node served her key log: {answered:?}"),
                    Dial::Admission => assert!(matches!(answered, UserResponse::Recovered { .. }), "(b): she is recovered: {answered:?}"),
                    Dial::Fetched => unreachable!("not one of the two dials held here"),
                }
            }
        }

        /// **A recovery's local section is under the lock.** Alice's `Recover` is
        /// held after its install. A lock on request for alice and her unlock state
        /// do not return while it is held; released, each returns, and custody and
        /// her store agree. Held again where her stand seeds, under the same lock,
        /// neither returns until it is released.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn a_recoverys_local_section_is_under_the_lock() {
            for point in [holds::RECOVER_INSTALLED, holds::STAND_SEEDING] {
                let temp = tempfile::tempdir().unwrap();
                let (daemon, phrase) = alice_with_a_phrase_open(temp.path(), Arc::new(kotton_secret::MemorySecrets::new())).await;
                let ctx = daemon.agent_context();
                let alices = conn();
                unlocked_ok(&send(&ctx, &alices, unlock_request("alice")).await);

                let installed = ctx.gates.holds.hold(point, "alice");
                let mut recover = spawn_send(&ctx, &alices, recover_request(&phrase));
                reached(&installed, &mut recover).await;
                assert!(keyed(&ctx, "alice"), "{point}: precondition: the recovery installed her keyed store");
                let what = format!("{point}: the lock on request");
                let lock = waits_and_has_not_returned(&ctx, "alice", &what, || spawn_lock(&ctx, "alice")).await;
                let what = format!("{point}: the unlock state");
                let state = waits_and_has_not_returned(&ctx, "alice", &what, || spawn_send(&ctx, &conn(), state_request())).await;

                installed.release();
                let recovered = recover.await.unwrap();
                assert!(matches!(recovered, UserResponse::Recovered { .. }), "{point}: she is recovered: {recovered:?}");
                assert!(lock.await.unwrap(), "{point}: the lock closes what the recovery opened");
                let _ = custody_answered(state.await.unwrap());
                closed(&ctx, "alice");
            }
        }

        /// **A request on a session the recovery ended is not answered for the person,
        /// whether it arrived before or after the ending.** Alice is open, and holds a
        /// session on a connection of her own opened before the recovery. Her `Recover`
        /// is held once it holds her lock, before its section: an added recovery phrase
        /// and a removal of alice, each sent on that earlier session, pass the gate and
        /// wait on her lock. Released, the recovery answers `Recovered`, and each of the
        /// two is answered as a request with no session: no phrase is handed out and
        /// alice is still on the device, open under the passphrase the recovery sealed.
        /// A request sent on that session afterwards is answered the same.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn a_request_waiting_behind_a_recovery_on_a_session_it_ended_is_refused() {
            let temp = tempfile::tempdir().unwrap();
            let (daemon, phrase) = alice_with_a_phrase_open(temp.path(), Arc::new(kotton_secret::MemorySecrets::new())).await;
            let ctx = daemon.agent_context();
            let earlier = conn();
            unlocked_ok(&send(&ctx, &earlier, unlock_request("alice")).await);

            let locked = ctx.gates.holds.hold(holds::RECOVER_LOCKED, "alice");
            let mut recover = spawn_send(&ctx, &conn(), recover_request(&phrase));
            reached(&locked, &mut recover).await;
            let phrase_added = waits_and_has_not_returned(&ctx, "alice", "the added phrase", || {
                spawn_send(&ctx, &earlier, UserRequest::AddRecoveryPhrase { user_id: "alice".into() })
            })
            .await;
            let removal = waits_and_has_not_returned(&ctx, "alice", "the removal", || {
                spawn_send(&ctx, &earlier, UserRequest::LogoutUser { user_id: "alice".into() })
            })
            .await;

            locked.release();
            let recovered = recover.await.unwrap();
            assert!(matches!(recovered, UserResponse::Recovered { .. }), "she is recovered: {recovered:?}");
            let added = phrase_added.await.unwrap();
            assert!(
                matches!(added, UserResponse::NoActiveSession),
                "a phrase was added on a session the recovery ended: {added:?}"
            );
            let removed = removal.await.unwrap();
            assert!(matches!(removed, UserResponse::NoActiveSession), "alice was removed on a session the recovery ended: {removed:?}");
            assert!(registered_exactly(&ctx.base, "alice"), "alice is still on the device");
            unlocked_ok(&send(&ctx, &conn(), unlock_under_the_new_passphrase()).await);
            let after = send(&ctx, &earlier, UserRequest::AddRecoveryPhrase { user_id: "alice".into() }).await;
            assert!(matches!(after, UserResponse::NoActiveSession), "the earlier session outlived the recovery: {after:?}");
        }

        /// How long a request on a session that ended may run on: a tick of the read
        /// (`streamed::LIVENESS_TICK`), and room.
        const ENDS_WITHIN: std::time::Duration = std::time::Duration::from_secs(10);

        /// **A request on a session that a recovery ends, which takes no lock of the
        /// person's, ends with its session.** Alice is open, with a session on a
        /// connection of her own. A listing of her files, a verb that writes nothing, is
        /// sent on it, passes the gate and is held before its verb; her recovery ends every
        /// session of hers and answers `Recovered`. The listing is answered as a request with
        /// no session, within a tick of the read, while it is still held.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn a_request_on_a_session_a_recovery_ends_ends_with_it() {
            let temp = tempfile::tempdir().unwrap();
            let (daemon, phrase) = alice_with_a_phrase_open(temp.path(), Arc::new(kotton_secret::MemorySecrets::new())).await;
            let ctx = daemon.agent_context();
            let earlier = conn();
            unlocked_ok(&send(&ctx, &earlier, unlock_request("alice")).await);
            let listing = UserRequest::ListFiles { user_id: "alice".into(), prefix: "/".into() };
            assert_eq!(dispatch::kind_of(&listing), dispatch::Kind::WritesNothing, "the premise: a listing writes nothing");

            let answering = ctx.gates.holds.hold(holds::ANSWERING, "alice");
            let mut listed = spawn_send(&ctx, &earlier, listing);
            reached(&answering, &mut listed).await;
            let recovered = send(&ctx, &conn(), recover_request(&phrase)).await;
            assert!(matches!(recovered, UserResponse::Recovered { .. }), "she is recovered: {recovered:?}");

            let ended = tokio::time::timeout(ENDS_WITHIN, &mut listed).await;
            answering.release();
            let ended = ended.expect("the listing ran on after the recovery ended its session").unwrap();
            assert!(matches!(ended, UserResponse::NoActiveSession), "the listing was answered on an ended session: {ended:?}");
        }

        /// **A verb named to run to its end does, though its session ends while it runs.**
        /// Alice registers a handler on her session. Her removal of it is held before its
        /// verb, her recovery ends her session, and the removal, released, answers its own
        /// answer, not the gate's: under the session the new passphrase opens, no handler
        /// stands.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn a_verb_named_to_run_to_its_end_does_though_its_session_ends() {
            let temp = tempfile::tempdir().unwrap();
            let (daemon, phrase) = alice_with_a_phrase_open(temp.path(), Arc::new(kotton_secret::MemorySecrets::new())).await;
            let ctx = daemon.agent_context();
            let earlier = conn();
            unlocked_ok(&send(&ctx, &earlier, unlock_request("alice")).await);
            let (app_id, nsid) = ("app.handles", "com.example.note");
            let registered = send(&ctx, &earlier, UserRequest::RegisterHandler { app_id: app_id.into(), nsid: nsid.into() }).await;
            assert!(matches!(registered, UserResponse::HandlerRegistered), "{registered:?}");
            let unregister = UserRequest::UnregisterHandler { app_id: app_id.into(), nsid: nsid.into() };

            let answering = ctx.gates.holds.hold(holds::ANSWERING, "alice");
            let mut removal = spawn_send(&ctx, &earlier, unregister);
            reached(&answering, &mut removal).await;
            let recovered = send(&ctx, &conn(), recover_request(&phrase)).await;
            assert!(matches!(recovered, UserResponse::Recovered { .. }), "she is recovered: {recovered:?}");
            tokio::time::sleep(std::time::Duration::from_millis(200) + crate::agent::streamed::LIVENESS_TICK).await;
            assert!(!removal.is_finished(), "the removal was ended with its session");
            answering.release();
            let removed = tokio::time::timeout(ENDS_WITHIN, removal).await.expect("the removal did not return").unwrap();
            assert!(matches!(removed, UserResponse::HandlerUnregistered), "the removal did not run to its end: {removed:?}");

            let later = conn();
            unlocked_ok(&send(&ctx, &later, unlock_under_the_new_passphrase()).await);
            let left = send(&ctx, &later, UserRequest::GetHandlerFor { nsid: nsid.into() }).await;
            assert!(matches!(left, UserResponse::HandlerNotFound { .. }), "the handler stands: {left:?}");
        }

        /// **A recovery ends the desk's join at once, not at the next read.** Alice is open,
        /// and the desk admits for her a code whose far side answers nothing. The join's
        /// reads of whether she holds a session, at its tick and at its first frame, are each
        /// held before they read, so no read can end it. Her recovery ends every session of
        /// hers: when it has answered `Recovered`, the join is entered no more.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn a_recovery_ends_the_desks_join_at_once() {
            let temp = tempfile::tempdir().unwrap();
            let (daemon, phrase) = alice_with_a_phrase_open(temp.path(), Arc::new(kotton_secret::MemorySecrets::new())).await;
            let ctx = daemon.agent_context();
            let (code, _udp) = crate::agent::ceremony_ends_tests::a_code_nobody_answers().await;
            let tick = ctx.gates.holds.hold(holds::PERSON_TICK, "alice");
            let frame = ctx.gates.holds.hold(holds::PERSON_FRAME, "alice");
            crate::agent::ceremony_ends_tests::the_desk_admits(&ctx, &code, &frame).await;
            tokio::time::timeout(ENDS_WITHIN, tick.reached()).await.expect("the join's tick never read whether alice holds a session");

            let recovered = send(&ctx, &conn(), recover_request(&phrase)).await;
            assert!(matches!(recovered, UserResponse::Recovered { .. }), "she is recovered: {recovered:?}");
            assert_eq!(ctx.ceremonies.runs_for("alice").await, (false, false), "the join is entered after her recovery");
        }

        /// Where a case's store fetches a pack it does not keep: the packs it was handed,
        /// and how many times it was asked.
        struct Drive {
            packs: std::sync::Mutex<std::collections::HashMap<String, kotton_store::fetch::Bytes>>,
            asked: std::sync::atomic::AtomicUsize,
        }

        #[async_trait::async_trait]
        impl kotton_store::fetch::PackSource for Drive {
            async fn fetch(&self, _user_id: &str, key: &str) -> anyhow::Result<Option<kotton_store::fetch::Bytes>> {
                self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(self.packs.lock().unwrap().get(key).cloned())
            }
        }

        /// **A read that runs to its end does, and its answer follows its session.** Alice
        /// writes a file on her session, it is packed, and its content packs are taken off
        /// the device to a drive it fetches from: the file is not kept here. Her read of it
        /// is held after the gate; every session of hers is removed and the read let go.
        /// The read runs to its end: the pack is fetched on open and kept on the shelf. Its
        /// answer is `NoActiveSession`, as her session stands when it returns.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn a_read_that_runs_to_its_end_answers_as_its_session_stands() {
            let temp = tempfile::tempdir().unwrap();
            let (daemon, _phrase) = alice_with_a_phrase_open(temp.path(), Arc::new(kotton_secret::MemorySecrets::new())).await;
            let ctx = daemon.agent_context();
            let earlier = conn();
            unlocked_ok(&send(&ctx, &earlier, unlock_request("alice")).await);
            let data = b"fetched on open, past its session".to_vec();
            let written = send(
                &ctx,
                &earlier,
                UserRequest::WriteFile {
                    user_id: "alice".into(),
                    path: "/fetched.txt".into(),
                    content_hash: blake3::hash(&data).to_hex().to_string(),
                    total_size: data.len() as u64,
                    offset: 0,
                    data: data.clone(),
                },
            )
            .await;
            assert!(matches!(written, UserResponse::Ok), "the file is written: {written:?}");

            let store = ctx.users.get("alice").expect("alice is resident");
            let local = store.get_remote("local").expect("her local mount");
            kotton_store::runtime::pack_mount(&*local, "local").await.unwrap().expect("the file is packed");
            let drive = Arc::new(Drive { packs: Default::default(), asked: Default::default() });
            let prefix = std::path::Path::new(kotton_store::packed::PACK_PREFIX);
            for held in local.list_sealed(prefix).await.unwrap() {
                if kotton_store::packed::is_content_pack(&held.key) {
                    let key = std::path::Path::new(&held.key);
                    let pack = local.get_sealed(key).await.unwrap();
                    drive.packs.lock().unwrap().insert(held.key.clone(), pack);
                    local.delete_sealed(key).await.unwrap();
                }
            }
            store.lend_pack_source(Arc::clone(&drive) as Arc<dyn kotton_store::fetch::PackSource>);
            assert!(!store.kept_here("/fetched.txt").await.unwrap(), "the premise: the file is not kept here");
            let read = UserRequest::ReadFile { user_id: "alice".into(), path: "/fetched.txt".into(), offset: 0, length: 4096 };
            assert!(dispatch::kind_of(&read).answer_follows_its_session(), "the premise: a read whose answer follows its session");

            let answering = ctx.gates.holds.hold(holds::ANSWERING, "alice");
            let mut reading = spawn_send(&ctx, &earlier, read);
            reached(&answering, &mut reading).await;
            kotton_session::service::tokens::remove_user(&ctx.sessions, "alice");
            answering.release();
            let answered = tokio::time::timeout(ENDS_WITHIN, reading).await.expect("the read did not return").unwrap();

            assert!(matches!(answered, UserResponse::NoActiveSession), "the read was answered on an ended session: {answered:?}");
            assert_eq!(drive.asked.load(std::sync::atomic::Ordering::SeqCst), 1, "the read did not run to its end: nothing was fetched");
            assert!(store.kept_here("/fetched.txt").await.unwrap(), "the read did not run to its end: what it fetched is not kept");
        }

        /// **When a recovery returns, the sealed copy, the key log and custody name
        /// one identity key, whichever of a close or an unlock ran while it dialled.**
        /// Alice's recovery is held at its first admission. In the first run a lock
        /// on request closes her and the recovery is released: it answers
        /// `Recovered`, its admission refused before any address was dialled; the
        /// sealed copy opens under the new passphrase to a key the key log installs;
        /// custody holds nothing of hers, her resident store has no key and she
        /// stands on nothing. In the second the lock is followed by an unlock under
        /// the new passphrase before the release: the three name one identity key,
        /// and she stands under the device key whose public half the recovery
        /// answered. In the third her device holds no key log and the recovery is
        /// held at a fetch that then finds no node: a lock on request and an unlock
        /// each return, the recovery is refused, and her key log, sealed copy and
        /// custody are as they were.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn a_recovery_names_one_identity_key_whichever_ran_while_it_dialled() {
            use kotton_device::users::recover::dial_holds::Dial;
            let label = kotton_common::crypto::kdf_labels::identity_signing_key("alice");
            for unlocked_after in [false, true] {
                let temp = tempfile::tempdir().unwrap();
                let (daemon, phrase) = alice_with_a_phrase_open(temp.path(), Arc::new(kotton_secret::MemorySecrets::new())).await;
                let ctx = daemon.agent_context();
                let alices = conn();
                unlocked_ok(&send(&ctx, &alices, unlock_request("alice")).await);
                let held = ctx.runtime.recovery_dials.hold(Dial::Admission, "alice");
                let mut recover = spawn_send(&ctx, &alices, recover_request(&phrase));
                dial_reached(&held, &mut recover).await;

                assert!(returns_without_waiting(&ctx, "alice", "the lock on request", || spawn_lock(&ctx, "alice")).await);
                if unlocked_after {
                    let unlock = returns_without_waiting(&ctx, "alice", "the unlock", || {
                        spawn_send(&ctx, &conn(), unlock_under_the_new_passphrase())
                    });
                    unlocked_ok(&unlock.await);
                }
                held.release();
                let new_key_hex = match recover.await.unwrap() {
                    UserResponse::Recovered { new_key_hex, .. } => new_key_hex,
                    other => panic!("she is recovered: {other:?}"),
                };
                let admissions: Vec<_> =
                    ctx.runtime.recovery_dials.came("alice").into_iter().filter(|(dial, _)| *dial == Dial::Admission).collect();
                assert_eq!(admissions.len(), 1, "{admissions:?}");

                if unlocked_after {
                    one_identity_key(&ctx, NEW_PASSPHRASE);
                    let standing = ctx.runtime.person_standing("alice").expect("she stands after the unlock");
                    assert_eq!(hex::encode(standing.public), new_key_hex, "she stands under another key than the recovery answered");
                } else {
                    let refused = admissions[0].1.clone().expect("the admission ended").expect_err("a node admitted her");
                    assert!(refused.contains("nothing is dialled"), "the admission dialled with her unlock ended: {refused}");
                    let sealed = kotton_identity::provisioning::open_vault_under(ctx.runtime.as_ref(), "alice", NEW_PASSPHRASE)
                        .expect("the sealed copy opens under the new passphrase");
                    assert!(
                        kotton_identity::provisioning::key_log_installs(ctx.runtime.base_dir(), "alice", &sealed.identity_key).unwrap(),
                        "the sealed copy holds the key the key log installs"
                    );
                    assert_eq!(hex::encode(ed25519_dalek::SigningKey::from_bytes(&sealed.identity_key).verifying_key().to_bytes()), new_key_hex);
                    assert_eq!(ctx.runtime.custody().held(&label), None, "custody holds her key after the close");
                    closed(&ctx, "alice");
                    assert!(ctx.runtime.person_standing("alice").is_none(), "she stands after the close");
                }
            }

            // The third run: a fetch that finds no node.
            let temp = tempfile::tempdir().unwrap();
            let (daemon, phrase) = alice_with_a_phrase_open(temp.path(), Arc::new(kotton_secret::MemorySecrets::new())).await;
            let ctx = daemon.agent_context();
            let alices = conn();
            unlocked_ok(&send(&ctx, &alices, unlock_request("alice")).await);
            without_her_key_log(&ctx);
            let sealed = ctx.runtime.base_dir().join("users").join("alice").join(kotton_identity::provisioning::VAULT_FILE);
            let (copy_before, held_before) = (std::fs::read(&sealed).unwrap(), ctx.runtime.custody().held(&label).map(|(root, _)| root));
            assert!(held_before.is_some(), "the premise: custody holds her key");
            let held = ctx.runtime.recovery_dials.hold(Dial::Fetch, "alice");
            let mut recover = spawn_send(&ctx, &alices, recover_request(&phrase));
            dial_reached(&held, &mut recover).await;
            assert!(returns_without_waiting(&ctx, "alice", "the lock on request", || spawn_lock(&ctx, "alice")).await);
            unlocked_ok(&returns_without_waiting(&ctx, "alice", "the unlock", || spawn_unlock(&ctx, "alice")).await);
            held.release();
            let refused = recover.await.unwrap();
            assert!(matches!(refused, UserResponse::Error { .. }), "a fetch that found no node recovered: {refused:?}");
            assert!(kotton_identity::kel_store::load_chain(ctx.runtime.base_dir(), "alice").unwrap().is_empty(), "a key log was written");
            assert_eq!(std::fs::read(&sealed).unwrap(), copy_before, "the sealed copy changed");
            assert_eq!(ctx.runtime.custody().held(&label).map(|(root, _)| root), held_before, "custody holds another key");
        }

        /// **A recovery its person's lock is refused takes back the node its fetch
        /// added.** Alice is open and holds her key log, so her recovery's fetch
        /// dials nobody and adds the line's vault; the device's list of people
        /// cannot be read when the door asks for her lock. The recovery is refused
        /// saying nothing was changed, and no node is left paired for her.
        #[tokio::test]
        async fn a_recovery_refused_its_persons_lock_takes_back_the_node_its_fetch_added() {
            let temp = tempfile::tempdir().unwrap();
            let (daemon, phrase) = alice_with_a_phrase_open(temp.path(), Arc::new(kotton_secret::MemorySecrets::new())).await;
            let ctx = daemon.agent_context();
            let alices = conn();
            unlocked_ok(&send(&ctx, &alices, unlock_request("alice")).await);
            let unloadable = Unloadable::make(&ctx);

            let refused = send(&ctx, &alices, recover_request(&phrase)).await;
            unloadable.put_back();
            let said = Refused::ListUnread.message("alice");
            assert!(
                matches!(&refused, UserResponse::Error { message } if *message == said),
                "the recovery was not refused its lock: {refused:?}"
            );
            let rows = kotton_peer::daemon::db::list_paired_nodes(&ctx.db, "alice").await.unwrap();
            assert!(rows.is_empty(), "the node the fetch added is left: {rows:?}");
        }

        /// **A recovery writes nothing naming its person once its lock is let go.**
        /// Alice's recovery is held at its first admission, after the line's vault
        /// is recorded as her drive. A removal of alice returns while it is held.
        /// Released, the recovery answers, and the device's record of people holds
        /// no entry for her, and her paired-node and drive rows are as the removal
        /// left them: nothing of hers was written after it.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn a_recovery_writes_nothing_naming_its_person_once_its_lock_is_let_go() {
            use kotton_device::users::recover::dial_holds::Dial;
            let temp = tempfile::tempdir().unwrap();
            let (daemon, phrase) = alice_with_a_phrase_open(temp.path(), Arc::new(kotton_secret::MemorySecrets::new())).await;
            let ctx = daemon.agent_context();
            let alices = conn();
            unlocked_ok(&send(&ctx, &alices, unlock_request("alice")).await);
            let rows = || async {
                let nodes = kotton_peer::daemon::db::list_paired_nodes(&ctx.db, "alice").await.unwrap();
                let drives = kotton_peer::daemon::drives::list(&ctx.db, "alice").await.unwrap();
                format!("{nodes:?} {:?}", drives.iter().map(|d| (d.vault_key, d.node.device_did.to_string())).collect::<Vec<_>>())
            };
            let held = ctx.runtime.recovery_dials.hold(Dial::Admission, "alice");
            let mut recover = spawn_send(&ctx, &alices, recover_request(&phrase));
            dial_reached(&held, &mut recover).await;
            assert!(
                crate::device_users::load(ctx.runtime.base_dir()).unwrap().contains_key("alice"),
                "the premise: the recovery recorded her under its lock"
            );
            // The recovery ended every session of hers under its lock; the removal is
            // asked on one opened after it, under the passphrase it sealed.
            let removers = conn();
            unlocked_ok(&send(&ctx, &removers, unlock_under_the_new_passphrase()).await);

            let removed = returns_without_waiting(&ctx, "alice", "the removal", || {
                spawn_send(&ctx, &removers, UserRequest::LogoutUser { user_id: "alice".into() })
            })
            .await;
            assert!(matches!(removed, UserResponse::UserLoggedOut), "she is removed: {removed:?}");
            let left = rows().await;

            held.release();
            let _ = recover.await.unwrap();
            assert!(
                !crate::device_users::load(ctx.runtime.base_dir()).unwrap().contains_key("alice"),
                "the recovery recorded her after her removal"
            );
            assert_eq!(rows().await, left, "the recovery wrote a row of hers after her removal");
        }

        /// A platform store that holds the first delete of one label until it
        /// is released: a rotation passes its deletes through to it after its
        /// append, so a rotation is held there with nothing in `core/device`
        /// changed. It blocks the thread it is called on, so the case runs on a
        /// runtime with more than one.
        #[derive(Default)]
        struct HoldsADelete {
            inner: kotton_secret::MemorySecrets,
            label: std::sync::Mutex<Option<String>>,
            reached: Option<tokio::sync::watch::Sender<bool>>,
            release: std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
        }

        impl kotton_sys::secret::SecretsStore for HoldsADelete {
            fn get_secret(&self, key: &str) -> kotton_sys::secret::SecretsResult<Option<String>> {
                self.inner.get_secret(key)
            }
            fn set_secret(&self, key: &str, value: &str) -> kotton_sys::secret::SecretsResult<()> {
                self.inner.set_secret(key, value)
            }
            fn delete_secret(&self, key: &str) -> kotton_sys::secret::SecretsResult<()> {
                let held = {
                    let mut label = self.label.lock().unwrap();
                    (label.as_deref() == Some(key)).then(|| label.take())
                };
                if held.is_some() {
                    self.reached.as_ref().unwrap().send_replace(true);
                    let release = self.release.lock().unwrap().take().unwrap();
                    release.recv().unwrap();
                }
                self.inner.delete_secret(key)
            }
        }

        /// Alice open with a sealed copy and a recovery phrase, and her rotation
        /// held after it stages its sealed copy and appends to her key log,
        /// before it settles the copy — at the platform store's delete it
        /// passes through after the append.
        struct HeldRotation {
            daemon: DeviceDaemon,
            alices: Conn,
            rotation: JoinHandle<UserResponse>,
            release: std::sync::mpsc::Sender<()>,
        }

        async fn a_held_rotation(base: &Path) -> HeldRotation {
            let (release, released) = std::sync::mpsc::channel();
            let platform = Arc::new(HoldsADelete {
                reached: Some(tokio::sync::watch::channel(false).0),
                release: std::sync::Mutex::new(Some(released)),
                ..Default::default()
            });
            let (daemon, phrase) = alice_with_a_phrase_open(base, platform.clone()).await;
            let ctx = daemon.agent_context();
            let alices = conn();
            unlocked_ok(&send(&ctx, &alices, unlock_request("alice")).await);
            assert!(
                kotton_identity::provisioning::pin_is_set(&ctx.runtime.base_dir().join("users").join("alice")),
                "precondition: alice keeps a sealed copy"
            );

            *platform.label.lock().unwrap() = Some(kotton_common::crypto::kdf_labels::written_by_an_earlier_build("alice")[0].clone());
            let mut reached = platform.reached.as_ref().unwrap().subscribe();
            let mut rotation = spawn_send(
                &ctx,
                &alices,
                UserRequest::RotateIdentity {
                    user_id: "alice".into(),
                    recovery_key: SecretText::new(phrase),
                    credential: Some(SecretText::new(PASSPHRASE)),
                },
            );
            tokio::select! {
                held = reached.wait_for(|r| *r) => { held.unwrap(); }
                returned = &mut rotation => panic!("the rotation returned before it was held: {returned:?}"),
            }
            HeldRotation { daemon, alices, rotation, release }
        }

        /// The sealed copy opens under `credential` to the key the key log,
        /// replayed, installs, and custody holds that key: the three name one
        /// identity key.
        fn one_identity_key(ctx: &AgentContext, credential: &str) {
            let sealed = kotton_identity::provisioning::open_vault_under(ctx.runtime.as_ref(), "alice", credential)
                .expect("the sealed copy opens under the credential set last");
            assert!(
                kotton_identity::provisioning::key_log_installs(ctx.runtime.base_dir(), "alice", &sealed.identity_key)
                    .expect("the key log replays"),
                "the sealed copy holds the key the key log installs"
            );
            let label = kotton_common::crypto::kdf_labels::identity_signing_key("alice");
            assert_eq!(
                ctx.runtime.custody().held(&label).map(|(root, _)| root),
                Some(hex::encode(sealed.identity_key)),
                "custody holds that key"
            );
        }

        /// **A rotation and its person's other doors run one at a time.** Alice
        /// is open with a sealed copy. Her rotation is held after it stages its
        /// sealed copy and appends to her key log, before it settles the copy —
        /// at the platform store's delete it passes through after the append. A
        /// lock on request, an unlock and a credential set for alice do not
        /// return while it is held. Released, each returns, in the order each
        /// took her lock: the sealed copy opens to the key the key log installs,
        /// and custody holds that key.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn a_rotation_and_its_persons_other_doors_run_one_at_a_time() {
            let temp = tempfile::tempdir().unwrap();
            let HeldRotation { daemon, alices, rotation, release } = a_held_rotation(temp.path()).await;
            let ctx = daemon.agent_context();

            let lock = waits_and_has_not_returned(&ctx, "alice", "the lock on request", || spawn_lock(&ctx, "alice")).await;
            let unlock = waits_and_has_not_returned(&ctx, "alice", "the unlock", || spawn_unlock(&ctx, "alice")).await;
            let set_credential = UserRequest::SetLockPolicy {
                user_id: "alice".into(),
                mode: kotton_wire::ipc::LockMode::Passphrase,
                auto_lock_minutes: 0,
                pin: Some(SecretText::new(NEW_PASSPHRASE)),
            };
            let credential = waits_and_has_not_returned(&ctx, "alice", "the credential set", || {
                spawn_send(&ctx, &alices, set_credential)
            })
            .await;
            assert!(!rotation.is_finished(), "the rotation is held");

            release.send(()).unwrap();
            let rotated = rotation.await.unwrap();
            assert!(matches!(rotated, UserResponse::IdentityRotated { .. }), "the rotation lands: {rotated:?}");
            assert!(lock.await.unwrap(), "the lock closed her");
            unlocked_ok(&unlock.await.unwrap());
            let set = credential.await.unwrap();
            assert!(matches!(set, UserResponse::LockPolicySet), "the credential is set: {set:?}");

            one_identity_key(&ctx, NEW_PASSPHRASE);
            open(&ctx, "alice");
        }

        /// **An added recovery phrase and a rotation run one at a time.** Alice's
        /// rotation is held after it appends to her key log, before it settles
        /// her sealed copy. A recovery phrase added for alice does not return
        /// while it is held. Released, both return: the key log replays, and the
        /// sealed copy, the key log and custody name one identity key.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn an_added_recovery_phrase_and_a_rotation_run_one_at_a_time() {
            let temp = tempfile::tempdir().unwrap();
            let HeldRotation { daemon, alices, rotation, release } = a_held_rotation(temp.path()).await;
            let ctx = daemon.agent_context();

            let added = waits_and_has_not_returned(&ctx, "alice", "the added recovery phrase", || {
                spawn_send(&ctx, &alices, UserRequest::AddRecoveryPhrase { user_id: "alice".into() })
            })
            .await;
            assert!(!rotation.is_finished(), "the rotation is held");

            release.send(()).unwrap();
            let rotated = rotation.await.unwrap();
            assert!(matches!(rotated, UserResponse::IdentityRotated { .. }), "the rotation lands: {rotated:?}");
            let added = added.await.unwrap();
            assert!(matches!(added, UserResponse::RecoveryPhraseAdded { .. }), "the phrase is added: {added:?}");

            one_identity_key(&ctx, PASSPHRASE);
            open(&ctx, "alice");
        }

        /// **A removal is a close first.** A read meets alice's deadline; she is
        /// removed; the next pass names nobody and the registry holds no store
        /// for her. With her unlock held, her removal does not return; released,
        /// she is not resident.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn a_removal_is_a_close_first() {
            let temp = tempfile::tempdir().unwrap();
            let daemon = alice_open(temp.path()).await;
            let ctx = daemon.agent_context();
            let alices = conn();
            unlocked_ok(&send(&ctx, &alices, unlock_request("alice")).await);
            let now = past_her_deadline_and_read(&ctx);

            let removed = send(&ctx, &alices, UserRequest::LogoutUser { user_id: "alice".into() }).await;
            assert!(matches!(removed, UserResponse::UserLoggedOut), "she is removed: {removed:?}");
            assert!(pass(&ctx, now).await.is_empty(), "the next pass names nobody");
            assert!(ctx.users.get("alice").is_none(), "no store is resident for her");

            let temp = tempfile::tempdir().unwrap();
            let daemon = alice_open(temp.path()).await;
            let ctx = daemon.agent_context();
            let alices = conn();
            unlocked_ok(&send(&ctx, &alices, unlock_request("alice")).await);
            let restore = ctx.gates.holds.hold(holds::RESTORE, "alice");
            let mut unlock = spawn_unlock(&ctx, "alice");
            reached(&restore, &mut unlock).await;
            let removal = waits_and_has_not_returned(&ctx, "alice", "the removal", || {
                spawn_send(&ctx, &alices, UserRequest::LogoutUser { user_id: "alice".into() })
            })
            .await;

            restore.release();
            unlocked_ok(&unlock.await.unwrap());
            let removed = removal.await.unwrap();
            assert!(matches!(removed, UserResponse::UserLoggedOut), "she is removed: {removed:?}");
            assert!(ctx.users.get("alice").is_none(), "she is not resident");
            assert!(!log_runs(&ctx, "alice"), "and her event log is stopped");
        }

        /// Alice and bob created, the process gone, a daemon booted over the
        /// same keychain, and both unlocked through the `UnlockWithPin` arm.
        async fn alice_and_bob_open(base: &Path) -> DeviceDaemon {
            let secrets: Arc<dyn SecretsStore> = Arc::new(kotton_secret::MemorySecrets::default());
            let runtime = DeviceRuntime::new_with_secrets(
                base.to_path_buf(),
                kotton_device::config::RuntimeConfig::default(),
                secrets.clone(),
            )
            .await
            .unwrap();
            runtime.create_user("alice", PASSPHRASE).await.unwrap();
            runtime.create_user("bob", PASSPHRASE).await.unwrap();
            drop(runtime);
            let daemon = boot(base, secrets).await;
            let ctx = daemon.agent_context();
            for user_id in ["alice", "bob"] {
                unlocked_ok(&send(&ctx, &conn(), unlock_request(user_id)).await);
                open(&ctx, user_id);
            }
            daemon
        }

        /// Alice created with a recovery phrase over `platform`, the process
        /// gone, a daemon booted over the same store, and alice unlocked.
        /// Returns the daemon and her phrase.
        async fn alice_with_a_phrase_open(
            base: &Path,
            platform: Arc<dyn SecretsStore + Send + Sync>,
        ) -> (DeviceDaemon, String) {
            let runtime = DeviceRuntime::new_with_secrets(
                base.to_path_buf(),
                kotton_device::config::RuntimeConfig::default(),
                platform.clone(),
            )
            .await
            .unwrap();
            runtime.create_user("alice", PASSPHRASE).await.unwrap();
            let phrase = kotton_device::users::commands::add_recovery_phrase(runtime.base_dir(), runtime.secrets(), "alice")
                .await
                .unwrap();
            drop(runtime);
            let daemon = boot(base, platform).await;
            let ctx = daemon.agent_context();
            unlocked_ok(&send(&ctx, &conn(), unlock_request("alice")).await);
            open(&ctx, "alice");
            (daemon, phrase)
        }

        async fn boot(base: &Path, secrets: Arc<dyn SecretsStore + Send + Sync>) -> DeviceDaemon {
            #[cfg(unix)]
            let endpoint = IpcEndpoint::UnixSocket(base.join("kuserd.sock"));
            #[cfg(windows)]
            let endpoint = IpcEndpoint::NamedPipe(format!("kotton-test-{}", uuid::Uuid::new_v4().simple()));
            DeviceDaemon::new_with_base_secrets_and_relay(base.to_path_buf(), endpoint, secrets, RelayChoice::None)
                .await
                .expect("the daemon boots")
        }
    }

    /// **A lock policy that shortens the window shortens the standing.** Alice stands with her
    /// unlock open, until the default window's end; a policy of five minutes is recorded and
    /// the window armed from it; her standing's time is the window's, with the identity it had.
    #[tokio::test]
    async fn a_lock_policy_that_shortens_the_window_shortens_the_standing() {
        const PASSPHRASE: &str = "canyon-orbit-velvet-fish-hospital";
        let temp = tempfile::tempdir().unwrap();
        let runtime = DeviceRuntime::new_with_secrets(
            temp.path().to_path_buf(),
            kotton_device::config::RuntimeConfig::default(),
            Arc::new(kotton_secret::MemorySecrets::new()),
        )
        .await
        .unwrap();
        runtime.create_user("alice", PASSPHRASE).await.unwrap();
        let handler = kotton_peer::door::PeerDoor::<(), ()>::serving(|_, ()| async {}, |_| ());
        assert!(runtime.person_stands_under_a_new_key("alice", Some(PASSPHRASE), handler).await.unwrap());
        let before = runtime.person_standing("alice").expect("alice stands");
        let until = before.until().expect("a person unlocked stands until a time");
        assert!(until > now_secs() + 5 * 60, "the default window is longer than the policy's");

        kotton_session::lock_policy::prepare_policy(
            kotton_wire::ipc::LockMode::Passphrase,
            5,
            Some(PASSPHRASE),
            kotton_sys::secret::AttemptLimiting::None,
        )
        .unwrap()
        .record(temp.path(), "alice")
        .unwrap();
        let gates = PersonGates::default();
        let held = gates.hold("alice", &Asking::NoSession).await.unwrap();
        let armed = arm(&held, &runtime, temp.path()).expect("her roots are held");

        let after = runtime.person_standing("alice").expect("alice still stands");
        assert_eq!(after.until(), Some(armed), "the standing's time is the window's");
        assert!(armed < until, "the policy shortened the window");
        assert_eq!(after.id, before.id, "the standing it was");
    }

    #[test]
    fn zero_means_the_default_bound_and_minutes_are_honoured() {
        let mut policy = LockPolicy::default();
        assert_eq!(window_secs(&policy), DEFAULT_WINDOW_SECS);
        policy.auto_lock_minutes = 30;
        assert_eq!(window_secs(&policy), 30 * 60);
    }

    /// A person with a sealed copy is opened from that copy: their store is keyed
    /// only while custody holds their roots under an end.
    mod from_the_copy {
        use super::repair::*;
        use super::*;
        use crate::agent::*;
        use kotton_app::daemon::apps::OccupantHost as _;
        use kotton_wire::ipc::{CustodyState, StandingState};

        /// Every root of alice's her copy seals, in the platform's store in the
        /// clear, as a keychain that kept them holds them.
        fn her_roots_on_the_platform(keychain: &Keychain, copy: &[(String, String)]) {
            for (label, value) in copy {
                keychain.inner.set_secret(label, value).unwrap();
            }
        }

        async fn unlock_state(ctx: &AgentContext) -> (CustodyState, Option<StandingState>) {
            let conn: Conn = Arc::new(std::sync::Mutex::new(None));
            match dispatch::handle_request(
                ctx,
                UserRequest::GetUnlockState { user_id: "alice".into() },
                kotton_ipc::Caller::anonymous(),
                conn,
            )
            .await
            .unwrap()
            {
                UserResponse::UnlockState { custody, standing, .. } => (custody, standing),
                other => panic!("the unlock state is answered: {other:?}"),
            }
        }

        fn keyed(ctx: &AgentContext) -> bool {
            ctx.users.get("alice").is_some_and(|s| s.sealing_keys().is_some())
        }

        async fn agent_db_opens(ctx: &AgentContext) -> bool {
            crate::db::user_db::user_agent_db(
                &ctx.user_dbs,
                ctx.runtime.base_dir(),
                ctx.runtime.secrets(),
                "alice",
                &ctx.runtime.schema_registry,
            )
            .await
            .is_ok()
        }

        fn record_store_opens(ctx: &AgentContext) -> bool {
            ctx.record_stores.get_or_open(ctx.runtime.base_dir(), "alice", ctx.runtime.secrets()).is_ok()
        }

        /// **Nobody with a sealed copy is keyed at start.** A daemon booted over a
        /// platform store that holds alice's three roots in the clear, alice
        /// created earlier with a passphrase: her resident store holds no key,
        /// `agent.db` and her record store do not open, her unlock state is
        /// `Locked` and she does not stand. She unlocks: open until a time, keyed,
        /// standing until that time, and the platform's store holds none of the
        /// three.
        #[tokio::test]
        async fn nobody_with_a_sealed_copy_is_keyed_at_start() {
            let temp = tempfile::tempdir().unwrap();
            let keychain = Arc::new(Keychain::default());
            let copy = alice_created(temp.path(), &keychain).await;
            her_roots_on_the_platform(&keychain, &copy);
            let daemon = booted(temp.path(), &keychain).await;
            let ctx = daemon.agent_context();

            assert!(ctx.users.get("alice").is_some(), "she is resident");
            assert!(!keyed(&ctx), "her store is keyed at start from the platform's store");
            assert!(!agent_db_opens(&ctx).await, "agent.db opens at start");
            assert!(!record_store_opens(&ctx), "her record store opens at start");
            assert_eq!(
                unlock_state(&ctx).await,
                (CustodyState::Locked, Some(StandingState::NotStanding)),
                "her unlock state at start"
            );

            let resp = unlock(&ctx, false).await;
            assert!(matches!(resp, UserResponse::UnlockOk { .. }), "she unlocks: {resp:?}");
            let until = ctx.runtime.custody().open_until("alice").expect("open until a time");
            assert_eq!(
                unlock_state(&ctx).await,
                (CustodyState::Open { until }, Some(StandingState::Until { until })),
                "her unlock state after the unlock"
            );
            assert!(keyed(&ctx), "her store is keyed after the unlock");
            for (label, _) in &copy {
                assert_eq!(keychain.inner.get_secret(label).unwrap(), None, "the platform still holds {label}");
            }
        }

        /// **An unlock restores from the copy, whatever the platform holds.** In a
        /// run for each: the platform holds nothing of hers; it holds her three
        /// roots; it holds other values under them; its master secret's entry
        /// fails every read. In each the unlock answers open, custody holds the
        /// copy's values under a deadline, and no root label was written to the
        /// platform during the unlock, the entry that cannot be read included. In
        /// a second run, memory holds her master secret and not her content key:
        /// the unlock restores, and all three are held.
        #[tokio::test]
        async fn an_unlock_restores_from_the_copy_whatever_the_platform_holds() {
            for run in ["nothing", "her roots", "other values", "an unreadable master secret"] {
                let temp = tempfile::tempdir().unwrap();
                let keychain = Arc::new(Keychain::default());
                let (daemon, copy) = alice_booted(temp.path(), &keychain).await;
                let ctx = daemon.agent_context();
                match run {
                    "her roots" => her_roots_on_the_platform(&keychain, &copy),
                    "other values" => {
                        for (label, _) in &copy {
                            keychain.inner.set_secret(label, &"0e".repeat(32)).unwrap();
                        }
                    }
                    "an unreadable master secret" => {
                        her_roots_on_the_platform(&keychain, &copy);
                        keychain.corrupt.lock().unwrap().insert(copy[0].0.clone());
                    }
                    _ => {}
                }
                keychain.watch();

                let resp = unlock(&ctx, false).await;

                assert!(matches!(resp, UserResponse::UnlockOk { .. }), "where the platform holds {run}: {resp:?}");
                holds_the_copy(&ctx, &copy, &format!("where the platform holds {run}"));
                assert_eq!(
                    Keychain::roots_in(&keychain.written, "alice"),
                    Vec::<String>::new(),
                    "where the platform holds {run}: a root was written to it"
                );
            }

            let temp = tempfile::tempdir().unwrap();
            let keychain = Arc::new(Keychain::default());
            let (daemon, copy) = alice_booted(temp.path(), &keychain).await;
            let ctx = daemon.agent_context();
            ctx.runtime.custody().take_from_copy(&copy[0].0, &copy[0].1).unwrap();
            assert!(ctx.runtime.custody().held(&copy[2].0).is_none(), "the premise: her content key is not held");

            let resp = unlock(&ctx, false).await;

            assert!(matches!(resp, UserResponse::UnlockOk { .. }), "with her master secret held: {resp:?}");
            holds_the_copy(&ctx, &copy, "with her master secret held before the unlock");
        }

        /// One unlock of alice at `door`, by a task of its own: `Ok` where it
        /// opens, and its refusal's words where it does not.
        fn spawn_unlock_at(ctx: &AgentContext, door: &'static str) -> tokio::task::JoinHandle<Result<(), String>> {
            let ctx = ctx.clone();
            tokio::spawn(async move {
                match door {
                    "UnlockWithPin" => match unlock(&ctx, false).await {
                        UserResponse::UnlockOk { .. } => Ok(()),
                        UserResponse::Error { message } => Err(message),
                        other => panic!("at {door}: {other:?}"),
                    },
                    _ => {
                        let host = occupant_host::occupant_host(
                            &ctx.runtime,
                            &ctx.users,
                            &ctx.sessions,
                            &ctx.base,
                            &ctx.db,
                            &ctx.record_stores,
                            &ctx.ceremonies,
                            &ctx.user_dbs,
                            &ctx.event_log_tasks,
                            &ctx.gates,
                            &ctx.device_db,
                            &ctx.connected_peers,
                            &ctx.surface_proxy,
                            ctx.browser_admissions(),
                        );
                        host.unlock_with_pin("alice", PASSPHRASE).await.map(drop).map_err(|e| format!("{e:?}"))
                    }
                }
            })
        }

        /// **An unlock whose arm finds nothing held is refused**, at `UnlockWithPin`.
        /// Alice's unlock is held between its rebuild and its arm, and the case
        /// takes her roots from custody there. Released, the unlock answers an
        /// error, the session it made is gone, her resident store holds no key,
        /// her databases are forgotten and she does not stand. Then she unlocks
        /// again and is open.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn an_unlock_whose_arm_finds_nothing_held_is_refused() {
            refused_at("UnlockWithPin").await;
        }

        /// The same, in its own run, at the lock screen's door.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn an_unlock_whose_arm_finds_nothing_held_is_refused_at_the_lock_screen() {
            refused_at("the lock screen").await;
        }

        async fn refused_at(door: &'static str) {
            {
                let temp = tempfile::tempdir().unwrap();
                let keychain = Arc::new(Keychain::default());
                let (daemon, copy) = alice_booted(temp.path(), &keychain).await;
                let ctx = daemon.agent_context();
                let arm = ctx.gates.holds.hold(holds::ARM, "alice");
                let mut task = spawn_unlock_at(&ctx, door);
                tokio::select! {
                    () = arm.reached() => {}
                    returned = &mut task => panic!("at {door}: the unlock returned before its arm: {returned:?}"),
                }
                assert!(keyed(&ctx), "at {door}: the premise: her store was rebuilt with the key");
                assert!(ctx.runtime.custody().lock_identity("alice"), "at {door}: the premise: her roots were held");

                arm.release();
                let refused = task.await.unwrap();

                let message = refused.expect_err(&format!("at {door}: an unlock that holds nothing answered open"));
                assert!(message.contains("could not be held"), "at {door}: the refusal says why: {message}");
                assert!(message.contains("Unlock again"), "at {door}: the refusal says what to do: {message}");
                assert!(!keyed(&ctx), "at {door}: a keyed store is left resident");
                assert!(ctx.user_dbs.read().unwrap().get("alice").is_none(), "at {door}: agent.db is left open");
                assert!(!ctx.event_log_tasks.lock().unwrap().contains_key("alice"), "at {door}: her event log runs");
                assert_eq!(sessions_of_alice(&ctx), 0, "at {door}: the session the door made is left");
                assert_eq!(ctx.runtime.standing_state("alice"), StandingState::NotStanding, "at {door}: she stands");

                let resp = unlock(&ctx, false).await;
                assert!(matches!(resp, UserResponse::UnlockOk { .. }), "at {door}: she unlocks again: {resp:?}");
                holds_the_copy(&ctx, &copy, &format!("at {door}, unlocked again"));
                assert!(keyed(&ctx), "at {door}: her store is keyed again");
            }
        }

        /// **A person opened from the copy is closed by the clock and on
        /// request.** Alice, her roots in the platform's store, unlocked: a lock
        /// on request answers that something was held, and her store is resident
        /// with no key, installed and not dropped. Unlocked again, with her
        /// deadline then set in the past, a pass names her and closes her the
        /// same way.
        #[tokio::test]
        async fn a_person_opened_from_the_copy_is_closed_by_the_clock_and_on_request() {
            let temp = tempfile::tempdir().unwrap();
            let keychain = Arc::new(Keychain::default());
            let copy = alice_created(temp.path(), &keychain).await;
            her_roots_on_the_platform(&keychain, &copy);
            let daemon = booted(temp.path(), &keychain).await;
            let ctx = daemon.agent_context();
            let installed_with_no_key = |when: &str| {
                let resident = ctx.users.get("alice").unwrap_or_else(|| panic!("{when}: her store was dropped, not installed"));
                assert!(resident.sealing_keys().is_none(), "{when}: her store holds a key");
                assert_eq!(ctx.runtime.standing_state("alice"), StandingState::NotStanding, "{when}: she stands");
            };

            assert!(matches!(unlock(&ctx, false).await, UserResponse::UnlockOk { .. }));
            assert!(keyed(&ctx), "the premise: her store is keyed");
            assert!(lock_now(ctx.residence(), "alice").await, "the lock on request found nothing held");
            installed_with_no_key("after the lock on request");

            assert!(matches!(unlock(&ctx, false).await, UserResponse::UnlockOk { .. }));
            assert!(keyed(&ctx), "the premise: her store is keyed again");
            let now = now_secs();
            assert!(ctx.runtime.custody().set_open_until("alice", now - 1));
            assert_eq!(super::an_end_a_read_met::pass(&ctx, now).await, vec!["alice".to_string()], "the pass names her");
            installed_with_no_key("after the pass");
        }
    }
}
