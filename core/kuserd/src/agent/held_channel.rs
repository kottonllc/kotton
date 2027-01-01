// SPDX-License-Identifier: AGPL-3.0-or-later
//! The channel a device holds open to each storage it dials directly, to be told of a change there.
//!
//! For each person who stands here, from their unlock to their lock, and for each storage they keep
//! drives on: one connection of its own, under their device key, opened by a direct dial alone
//! ([`Dialer::connect_itself`](kotton_peer::dialer::Dialer::connect_itself)), on which nothing is
//! said but the request to be told ([`VaultPeerRequest::BeTold`]). Nothing here goes through a
//! relay: a storage that is not reached directly is held no channel, and is tried again. Where
//! nothing answers at the address held for it, the network it was last reached on may be asked
//! where it is ([`super::find_host`]).
//!
//! **Answered changed**, the request is made again, and then one ordinary pass runs. **Answered not
//! changed**, it is made again. A channel that will not open, closes, is refused, or is not
//! answered in [`NO_ANSWER`] is tried again after [`FIRST`], doubling to [`LAST`]. The same wait
//! stands before the next request where the pass found nothing changed, and where a request was
//! answered not changed sooner than [`WAITED`]; and passes begin [`FIRST`] apart or more, whatever
//! they find, so no storage can have a device ask or pass without pause. A storage that does not
//! know the request is asked no more until the person next unlocks.
//!
//! What is missed here is a delay and never a lost change: the pass every 300 seconds, the pickup
//! every 60 and the readings at an unlock are as they are without it.
//!
//! **The end.** All of a person's channels are one task's, which ends as they leave this device's
//! doors ([`DeviceRuntime::until_person_leaves`]) or as their unlock's time passes, and drops each
//! connection with it. A dial reads their key as it is made, so none is made while they are locked.

use super::drives_told::Before;
use super::find_host::Finds;
use super::AgentContext;
use kotton_device::DeviceRuntime;
use kotton_peer::channel::PeerChannel;
use kotton_peer::daemon::drives;
use kotton_peer::nat::NatError;
use kotton_sync::engine::{AwaitResult, SyncEngine};
use kotton_wire::ipc::{StandingState, UserResponse, VaultPeerRequest, NOT_KNOWN};
use sqlx::{Row, SqlitePool};
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::Instant;

/// How long before a channel is tried again, at first.
const FIRST: Duration = Duration::from_secs(1);
/// The longest it is, doubled each time.
const LAST: Duration = Duration::from_secs(300);
/// A request not answered in this long closes its channel.
const NO_ANSWER: Duration = Duration::from_secs(300);
/// A request that waited this long was held, and the next wait is [`FIRST`] again.
const WAITED: Duration = Duration::from_secs(60);
/// How often which storages there are, and whether the person's unlock stands, is read again here.
const LOOK: Duration = Duration::from_secs(60);

/// A storage, by its key.
pub(super) type Storage = [u8; 32];

/// The channels held here, for everyone who stands.
#[derive(Clone, Default)]
pub struct Holding(Arc<Inner>);

#[derive(Default)]
struct Inner {
    /// Each person's one task.
    people: Mutex<HashMap<String, AbortHandle>>,
    /// The requests waiting now: whose, and at which storage.
    waiting: Mutex<Vec<(String, Storage)>>,
    /// Changed when a setting is, or a storage may have been added.
    look: tokio::sync::watch::Sender<()>,
    /// What ends an ask for a host, where a case says it in place of the clock.
    #[cfg(any(test, feature = "test-support"))]
    asks_end: Mutex<Option<Arc<tokio::sync::Notify>>>,
}

/// One request waiting, for as long as this is kept.
struct Waits<'a>(&'a Inner, (String, Storage));

impl Drop for Waits<'_> {
    fn drop(&mut self) {
        let mut waiting = self.0.waiting.lock().unwrap();
        if let Some(at) = waiting.iter().position(|w| *w == self.1) {
            waiting.swap_remove(at);
        }
    }
}

impl Holding {
    /// Hold `person`'s channels from now, an unlock of theirs, until it ends. What was held for
    /// them under an earlier one is let go.
    pub(super) fn begin(&self, ctx: &Arc<AgentContext>, person: &str) {
        let Some(leaves) = ctx.runtime.until_person_leaves(person) else { return };
        // What a pass is told apps through goes with the daemon, whatever is held here.
        let (held, told) = (self.clone(), Arc::downgrade(ctx));
        let (runtime, db, engine, name) = (Arc::clone(&ctx.runtime), Arc::clone(&ctx.db), Arc::clone(&ctx.sync_engine), person.to_string());
        // Boxed: a stand is made deep inside a verb's own future.
        let task: Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async move {
            tokio::select! {
                _ = leaves => {}
                _ = until_their_time(&runtime, &name) => {}
                _ = held.each_storage(&told, &runtime, &db, &engine, &name) => {}
            }
        });
        if let Some(earlier) = self.0.people.lock().unwrap().insert(person.to_string(), tokio::spawn(task).abort_handle()) {
            earlier.abort();
        }
    }

    /// Read again which storages to hold a channel to.
    pub(super) fn look(&self) {
        self.0.look.send_replace(());
    }

    /// The end of an ask for a host that is not answered, made now: `up_for` from now.
    pub(super) fn an_ask_ends(&self, up_for: Duration) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(told) = self.0.asks_end.lock().unwrap().clone() {
            return Box::pin(async move { told.notified().await });
        }
        Box::pin(tokio::time::sleep(up_for))
    }

    /// Have each ask for a host from now end as `told` is, in place of when its time has passed.
    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn asks_end_as(&self, told: Arc<tokio::sync::Notify>) {
        *self.0.asks_end.lock().unwrap() = Some(told);
    }

    /// Whether a channel of `person`'s is held to `storage` now: this device reaches it.
    pub(super) fn is_held(&self, person: &str, storage: &Storage) -> bool {
        self.0.waiting.lock().unwrap().iter().any(|(whose, at)| whose == person && at == storage)
    }

    /// The labels of the storages a channel of `person`'s is held to now.
    pub(super) async fn labels(&self, db: &Arc<SqlitePool>, person: &str) -> std::io::Result<Vec<String>> {
        let to: Vec<Storage> = self.0.waiting.lock().unwrap().iter().filter(|w| w.0 == person).map(|w| w.1).collect();
        Ok(drives::list(db, person).await?.into_iter().filter(|d| to.contains(&d.vault_key)).map(|d| d.node.id).collect())
    }

    /// One [`hold`] for each storage the person's setting holds one to, until this is dropped.
    async fn each_storage(&self, told: &Weak<AgentContext>, runtime: &Arc<DeviceRuntime>, db: &Arc<SqlitePool>, engine: &Arc<SyncEngine>, person: &str) {
        let mut look = self.0.look.subscribe();
        let mut tasks = JoinSet::new();
        let mut held: HashMap<Storage, AbortHandle> = HashMap::new();
        let finds = Arc::new(Finds { ctx: Weak::clone(told), db: Arc::clone(db), person: person.to_string(), asked: Default::default() });
        loop {
            look.borrow_and_update();
            match wanted(db, person).await {
                Ok(wanted) => {
                    // One that ended was not known there, and is not begun again in this unlock.
                    held.retain(|storage, task| {
                        let stays = wanted.contains(storage) || task.is_finished();
                        if !stays {
                            task.abort();
                        }
                        stays
                    });
                    for storage in wanted {
                        held.entry(storage).or_insert_with(|| {
                            let (this, told, runtime, db, engine, person) =
                                (self.clone(), Weak::clone(told), Arc::clone(runtime), Arc::clone(db), Arc::clone(engine), person.to_string());
                            let finds = Arc::clone(&finds);
                            tasks.spawn(async move {
                                hold(
                                    || dial(&runtime, &finds, storage),
                                    || pass(&told, &engine, &db, &person),
                                    || this.waits(&person, storage),
                                )
                                .await
                            })
                        });
                    }
                }
                Err(e) => tracing::warn!(user_id = person, error = %e, "which storages to hold a channel to could not be read; tried again"),
            }
            let _ = tokio::time::timeout(LOOK, look.changed()).await;
        }
    }

    fn waits(&self, person: &str, storage: Storage) -> Waits<'_> {
        let waits = (person.to_string(), storage);
        self.0.waiting.lock().unwrap().push(waits.clone());
        Waits(&self.0, waits)
    }
}

/// Until `person`'s unlock has ended by the clock on the wall, which a sleeping machine does not
/// stop.
async fn until_their_time(runtime: &DeviceRuntime, person: &str) {
    while let StandingState::Until { until } = runtime.standing_state(person) {
        let Some(left) = u64::try_from(until.saturating_sub(kotton_common::time::now_secs())).ok().filter(|left| *left > 0) else {
            return;
        };
        tokio::time::sleep(LOOK.min(Duration::from_secs(left))).await;
    }
}

/// The person's own connection to `storage`, at the address this device has for it now; and, where
/// nothing answers there, at the one it is found at ([`Finds::seek`]).
async fn dial(runtime: &DeviceRuntime, finds: &Finds, storage: Storage) -> anyhow::Result<Arc<dyn PeerChannel>> {
    let at = drives::list(&finds.db, &finds.person).await?.into_iter().find(|d| d.vault_key == storage);
    let mut node = at.ok_or_else(|| anyhow::anyhow!("this device has no record of the storage"))?.node;
    let mut reached = runtime.dialer().connect_itself(&node, &finds.person).await;
    // Not where the storage answered and did not admit this device, nor where this person's
    // key was not read.
    if reached.as_ref().is_err_and(|e| e.is::<NatError>()) {
        if let Some(found) = finds.seek(&storage).await {
            node.addresses = vec![found];
            reached = runtime.dialer().connect_itself(&node, &finds.person).await;
        }
    }
    if let (Ok(_), Some(at)) = (&reached, node.addresses.first()) {
        finds.reached(&storage, *at).await;
    }
    reached
}

/// One ordinary pass, as the one every 300 seconds: whether anything was found changed, by it or by
/// another that ran beside it ([`SyncEngine::finds`]), or in the drives there are. The apps are told
/// where the person's drives, or those that wait to be added, are not as they were.
async fn pass(told: &Weak<AgentContext>, engine: &Arc<SyncEngine>, db: &Arc<SqlitePool>, person: &str) -> bool {
    let there_are = || async {
        let all = drives::all(db, person).await.unwrap_or_default();
        all.into_iter().map(|d| (d.vault_key, d.tree, d.name)).collect::<Vec<_>>()
    };
    let before = (engine.finds(person), there_are().await);
    let drives = match told.upgrade() {
        Some(ctx) => Some(Before::of(&ctx, person).await),
        None => None,
    };
    let (job, _) = engine.enqueue(person).await;
    while matches!(engine.await_job(&job, LOOK).await, AwaitResult::Timeout) {}
    if let (Some(drives), Some(ctx)) = (drives, told.upgrade()) {
        drives.tell(AgentContext::clone(&ctx), None);
    }
    before != (engine.finds(person), there_are().await)
}

/// How a request to be told ended.
#[derive(Debug, PartialEq, Eq)]
enum Told {
    Changed,
    NotChanged,
    /// The storage does not know the request.
    NotKnown,
    /// Refused, closed or not answered.
    Ended,
}

/// Hold a channel to one storage: `dial` opens it, `pass` runs a pass and says whether it found
/// anything, and what `waits` gives is kept while a request waits. Returns where the storage does
/// not know the request, and otherwise never.
async fn hold<D, P, W>(dial: impl Fn() -> D, pass: impl Fn() -> P, waits: impl Fn() -> W)
where
    D: Future<Output = anyhow::Result<Arc<dyn PeerChannel>>>,
    P: Future<Output = bool>,
{
    let mut wait = FIRST;
    let mut next_pass = Instant::now();
    loop {
        if let Ok(link) = dial().await {
            // Whether a pass is owed for the last answer, and what the last pass found.
            let (mut owed, mut found) = (false, true);
            loop {
                let asked = Instant::now();
                let ask = async {
                    let _waits = waits();
                    let told = ask(link.as_ref()).await;
                    (told, asked.elapsed() >= WAITED)
                };
                // The request first, and then the pass, so that nothing falls between.
                let ((told, waited), passed) = tokio::join!(biased; ask, async {
                    if !owed {
                        return None;
                    }
                    tokio::time::sleep_until(next_pass).await;
                    next_pass = Instant::now() + FIRST;
                    Some(pass().await)
                });
                found = passed.unwrap_or(found);
                if waited || passed == Some(true) {
                    wait = FIRST;
                }
                owed = told == Told::Changed;
                match told {
                    Told::NotKnown => return,
                    Told::Ended => break,
                    Told::Changed if found => {}
                    Told::NotChanged if waited => found = true,
                    Told::Changed | Told::NotChanged => step(&mut wait).await,
                }
            }
        }
        step(&mut wait).await;
    }
}

/// Wait, and wait twice as long the next time.
async fn step(wait: &mut Duration) {
    tokio::time::sleep(*wait).await;
    *wait = (*wait * 2).min(LAST);
}

/// Make the request to be told on `link`, and wait for its answer.
async fn ask(link: &dyn PeerChannel) -> Told {
    let Ok(request) = serde_json::to_vec(&VaultPeerRequest::BeTold) else { return Told::Ended };
    let answer = match tokio::time::timeout(NO_ANSWER, link.request(&request)).await {
        Ok(Ok(answer)) => answer,
        Ok(Err(e)) => {
            tracing::debug!(error = %e, "a held channel ended");
            return Told::Ended;
        }
        Err(_) => return Told::Ended,
    };
    match serde_json::from_slice(&answer) {
        Ok(UserResponse::Told { changed: true }) => Told::Changed,
        Ok(UserResponse::Told { changed: false }) => Told::NotChanged,
        Ok(UserResponse::Error { message }) if message.starts_with(NOT_KNOWN) => Told::NotKnown,
        Ok(other) => {
            tracing::debug!(answer = %other.name(), "a request to be told was refused; it is made again later");
            Told::Ended
        }
        Err(_) => Told::Ended,
    }
}

/// The storages `person` keeps drives on that a channel is held to by their setting: a storage's
/// own row, else the row for every storage, else held.
pub(super) async fn wanted(db: &Arc<SqlitePool>, person: &str) -> std::io::Result<Vec<Storage>> {
    let rows = sqlx::query("SELECT storage, held FROM hold_settings WHERE user_id = ?").bind(person).fetch_all(db.as_ref()).await;
    let rows: HashMap<Vec<u8>, bool> =
        rows.map_err(std::io::Error::other)?.iter().map(|r| (r.get("storage"), r.get("held"))).collect();
    let held = |storage: &Storage| rows.get(&storage[..]).or_else(|| rows.get(&[][..])).copied().unwrap_or(true);
    Ok(drives::list(db, person).await?.into_iter().map(|d| d.vault_key).filter(held).collect())
}

/// `device hold on|off [<storage>]`: `person`'s setting on this device, for `storage` as they name
/// it or, with none named, for every one, in place of each set before. `Err` is what they read.
pub(super) async fn set(db: &Arc<SqlitePool>, person: &str, on: bool, storage: Option<&str>) -> std::io::Result<Result<(), String>> {
    let key = match storage {
        Some(_) => match kotton_device::users::drive_verbs::vault_named(db, person, storage, "").await? {
            Ok(named) => named.vault_key.to_vec(),
            Err(said) => return Ok(Err(said)),
        },
        None => Vec::new(),
    };
    let mut both = db.begin().await.map_err(std::io::Error::other)?;
    let cleared = sqlx::query("DELETE FROM hold_settings WHERE user_id = ? AND (storage = ? OR ?)");
    cleared.bind(person).bind(&key).bind(storage.is_none()).execute(&mut *both).await.map_err(std::io::Error::other)?;
    let kept = sqlx::query("INSERT INTO hold_settings (user_id, storage, held) VALUES (?, ?, ?)");
    kept.bind(person).bind(&key).bind(on).execute(&mut *both).await.map_err(std::io::Error::other)?;
    both.commit().await.map_err(std::io::Error::other)?;
    Ok(Ok(()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::sync::mpsc;

    const CHANGED: &str = r#"{"Told":{"changed":true}}"#;
    const NOT_CHANGED: &str = r#"{"Told":{"changed":false}}"#;

    /// What a storage does with one request to be told.
    #[derive(Clone)]
    enum Does {
        Says(&'static str),
        SaysAfter(Duration, &'static str),
        Closes,
        Nothing,
    }

    /// A storage that does `each` with the requests in turn, whatever channel they come on, and the
    /// last of them ever after; and what came of it, as it came, with the seconds since the start.
    struct Storage {
        each: Vec<Does>,
        asked: AtomicUsize,
        opens: AtomicBool,
        finds: AtomicBool,
        start: Instant,
        saw: mpsc::UnboundedSender<(u64, &'static str)>,
    }

    impl Storage {
        fn sees(&self, what: &'static str) {
            let _ = self.saw.send((self.start.elapsed().as_secs(), what));
        }
    }

    struct Channel(Arc<Storage>);

    impl Drop for Channel {
        fn drop(&mut self) {
            self.0.sees("closed");
        }
    }

    #[async_trait::async_trait]
    impl PeerChannel for Channel {
        async fn request(&self, request: &[u8]) -> anyhow::Result<Vec<u8>> {
            assert_eq!(request, br#""BeTold""#, "a held channel said something else");
            self.0.sees("asked");
            let nth = self.0.asked.fetch_add(1, Ordering::SeqCst);
            match self.0.each.get(nth).unwrap_or(self.0.each.last().unwrap()).clone() {
                Does::Says(answer) => Ok(answer.into()),
                Does::SaysAfter(wait, answer) => {
                    tokio::time::sleep(wait).await;
                    Ok(answer.into())
                }
                Does::Closes => anyhow::bail!("closed"),
                Does::Nothing => std::future::pending().await,
            }
        }
    }

    /// A channel held to a storage that does `each`, and what it sees.
    fn held(each: Vec<Does>, opens: bool, finds: bool) -> (Arc<Storage>, tokio::task::JoinHandle<()>, mpsc::UnboundedReceiver<(u64, &'static str)>) {
        let (saw, sees) = mpsc::unbounded_channel();
        let (opens, finds) = (AtomicBool::new(opens), AtomicBool::new(finds));
        let storage = Arc::new(Storage { each, asked: AtomicUsize::new(0), opens, finds, start: Instant::now(), saw });
        let at = Arc::clone(&storage);
        let task = tokio::spawn(async move {
            let dial = || async {
                at.sees("dialled");
                anyhow::ensure!(at.opens.load(Ordering::SeqCst), "it does not answer");
                Ok(Arc::new(Channel(Arc::clone(&at))) as Arc<dyn PeerChannel>)
            };
            let pass = || async {
                at.sees("passed");
                at.finds.load(Ordering::SeqCst)
            };
            hold(dial, pass, || ()).await;
        });
        (storage, task, sees)
    }

    async fn next(sees: &mut mpsc::UnboundedReceiver<(u64, &'static str)>, n: usize) -> Vec<(u64, &'static str)> {
        let mut all = Vec::new();
        for _ in 0..n {
            all.push(sees.recv().await.expect("the channel is no longer held"));
        }
        all
    }

    /// **Answered changed, the request is made again and then one pass runs, in that order**, on
    /// the one channel. After a pass that found something the request is made again at once, and the
    /// next pass begins a second after that one began.
    #[tokio::test(start_paused = true)]
    async fn told_of_a_change_it_asks_again_and_then_passes() {
        let late = Does::SaysAfter(Duration::from_secs(100), CHANGED);
        let (_storage, _task, mut sees) = held(vec![late, Does::Says(CHANGED), Does::Nothing], true, true);
        assert_eq!(
            next(&mut sees, 6).await,
            [(0, "dialled"), (0, "asked"), (100, "asked"), (100, "passed"), (100, "asked"), (101, "passed")]
        );
    }

    /// **Answered not changed, it asks again at once and runs no pass; not answered in 300 seconds,
    /// it closes the channel**, and opens another.
    #[tokio::test(start_paused = true)]
    async fn told_of_no_change_it_asks_again_and_unanswered_it_closes() {
        let (_storage, _task, mut sees) = held(vec![Does::SaysAfter(Duration::from_secs(240), NOT_CHANGED), Does::Nothing], true, true);
        assert_eq!(
            next(&mut sees, 6).await,
            [(0, "dialled"), (0, "asked"), (240, "asked"), (540, "closed"), (541, "dialled"), (541, "asked")]
        );
    }

    /// **A pass that finds nothing changed is followed by the wait a close is**, doubled each time,
    /// so a storage that answers changed for nothing is asked no faster; and by none once one finds
    /// something. One answered not changed at once is asked no faster either.
    #[tokio::test(start_paused = true)]
    async fn a_change_that_is_none_and_an_answer_too_soon_wait_as_a_close_does() {
        let each = [vec![Does::Says(CHANGED); 7], vec![Does::Nothing]].concat();
        let (storage, _task, mut sees) = held(each, true, false);
        assert_eq!(next(&mut sees, 2).await, [(0, "dialled"), (0, "asked")]);
        for at in [0, 1, 3, 7, 15] {
            assert_eq!(next(&mut sees, 2).await, [(at, "asked"), (at, "passed")]);
        }
        storage.finds.store(true, Ordering::SeqCst);
        assert_eq!(next(&mut sees, 4).await, [(31, "asked"), (31, "passed"), (31, "asked"), (32, "passed")]);

        let (_storage, _task, mut sees) = held(vec![Does::Says(NOT_CHANGED)], true, true);
        assert_eq!(next(&mut sees, 5).await, [(0, "dialled"), (0, "asked"), (1, "asked"), (3, "asked"), (7, "asked")]);
    }

    /// **A channel that will not open is tried after 1 second, doubling to 300, and never given
    /// up**; one refused in any words but not known, or closed, is tried again so. One that was
    /// held is tried after 1 second again.
    #[tokio::test(start_paused = true)]
    async fn a_channel_that_closes_or_does_not_open_is_tried_again_and_never_given_up() {
        let refused = Does::Says(r#"{"Error":{"message":"this host holds as many as it was set to; ask again later"}}"#);
        let not_paired = Does::Says(r#"{"NotPairedAs":{"message":"not paired"}}"#);
        let was_held = Does::SaysAfter(Duration::from_secs(200), "no answer");
        let (storage, _task, mut sees) = held(vec![refused, Does::Closes, not_paired, was_held, Does::Nothing], false, true);
        let mut at = 0;
        for wait in [1, 2, 4, 8, 16, 32, 64, 128, 256, 300, 300, 300] {
            assert_eq!(next(&mut sees, 1).await, [(at, "dialled")]);
            at += wait;
        }
        storage.opens.store(true, Ordering::SeqCst);
        for _ in 0..3 {
            assert_eq!(next(&mut sees, 3).await, [(at, "dialled"), (at, "asked"), (at, "closed")]);
            at += 300;
        }
        assert_eq!(next(&mut sees, 3).await, [(at, "dialled"), (at, "asked"), (at + 200, "closed")]);
        assert_eq!(next(&mut sees, 1).await, [(at + 201, "dialled")]);
    }

    /// **A storage that does not know the request is asked no more**: its channel closes and no
    /// other is opened.
    #[tokio::test(start_paused = true)]
    async fn a_storage_that_does_not_know_the_request_is_asked_no_more() {
        let not_known = Does::Says(r#"{"Error":{"message":"invalid peer request: unknown variant `BeTold`"}}"#);
        let (_storage, task, mut sees) = held(vec![not_known], true, true);
        task.await.unwrap();
        assert_eq!(next(&mut sees, 3).await, [(0, "dialled"), (0, "asked"), (0, "closed")]);
        assert!(sees.try_recv().is_err());
    }

    /// **Let go of, a held channel closes**, with nothing more said on it.
    #[tokio::test(start_paused = true)]
    async fn let_go_of_while_a_request_waits_the_channel_closes() {
        let (_storage, task, mut sees) = held(vec![Does::Nothing], true, true);
        assert_eq!(next(&mut sees, 2).await, [(0, "dialled"), (0, "asked")]);
        task.abort();
        assert_eq!(next(&mut sees, 1).await, [(0, "closed")]);
        tokio::time::sleep(LAST * 2).await;
        assert!(sees.try_recv().is_err());
    }

    /// **`device hold` sets one storage or every one**, and on is what holds with nothing set: a
    /// storage's own setting is over the one for every storage, which replaces each set before it.
    /// A name that is none of theirs is refused, and one person's setting is no other's.
    #[tokio::test]
    async fn the_setting_is_for_one_storage_or_for_every_one() {
        let base = tempfile::TempDir::new().unwrap();
        let db = Arc::new(kotton_device::db::open_machine_db(base.path().join("agent.db")).await.unwrap());
        let mut keys = Vec::new();
        for (n, label) in [(1u8, "home"), (2, "away")] {
            let key = kotton_crypto::ed25519::verifying_key(&ed25519_dalek::SigningKey::from_bytes(&[n; 32]));
            for person in ["alice", "bob"] {
                kotton_peer::daemon::db::insert_paired_node(&db, label, person, &key, "[]", 0, Some("blind-storage")).await.unwrap();
                drives::record(&db, person, key.as_bytes()).await.unwrap();
            }
            keys.push(*key.as_bytes());
        }
        let (home, away) = (keys[0], keys[1]);
        let held = || async {
            let mut held = wanted(&db, "alice").await.unwrap();
            held.sort_by_key(|k| *k != home);
            held
        };
        assert_eq!(held().await, [home, away], "on until set off");
        for (on, named, holds) in [
            (false, Some("away"), vec![home]),
            (false, None, vec![]),
            (true, Some("away"), vec![away]),
            (true, None, vec![home, away]),
        ] {
            set(&db, "alice", on, named).await.unwrap().unwrap();
            assert_eq!(held().await, holds, "{on} {named:?}");
        }
        assert!(set(&db, "alice", false, Some("nowhere")).await.unwrap().unwrap_err().contains("nowhere"));
        set(&db, "alice", false, None).await.unwrap().unwrap();
        assert_eq!(wanted(&db, "bob").await.unwrap().len(), 2, "bob's follow alice's setting");
    }
}
