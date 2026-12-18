// SPDX-License-Identifier: AGPL-3.0-or-later
//! The operator credentials on the desktop's side, which is where an
//! operator's verbs reach over the wire: kept, and spoken under.
//!
//! **One credential per service, each under its own key.** A vault's and a
//! relay's are two credentials, named by the person at the mint (`mint vault
//! <v>`, `mint relay <r>`); nothing here answers to a name spanning both,
//! because nothing on the server does.
//!
//! **Kept** as a private sealed object in the person's own store
//! (`kotton_store::runtime::private`), under their keys, in no root — so it
//! reaches no vault (not even the one it governs), no other device, no browser
//! and no app. **Spoken under** by a dialer that authenticates as a vault's
//! credential rather than as this device, to the one vault it names, saying
//! only what an [`OperatorVerb`] can name — four verbs, turned here into the
//! vault's requests of the same meaning, and a fifth, `Stand`, said as the
//! `StandAt` this desktop's own record draws. There is no other request this
//! file can send under that key, because there is no variant to carry it.
//!
//! What the vault lets that connection say is the vault's table
//! (`kvaultd::peer::reaches`); this side holds nothing that would widen it.
//!
//! **The relay, spoken to under its own key.**
//! The relay's rule is read and set with two more verbs, each an ask in a
//! channel completed under the key the relay's credential holds for it, signed
//! by the relay's credential (`kotton_net::rendezvous::say_as_operator`), and
//! answered in that channel: the relay's own word, not admitted included. A
//! credential that holds no key for its relay says nothing to it as its
//! operator. Before every set is said, the relay is marked as owed a read of
//! its rule, by its key alone, in a sealed object of its own beside the relay's
//! keys ([`READS_OWED`]); so a set said by a daemon that stopped before the
//! answer came is preceded by a read once the daemon is started again, and a
//! daemon just started says nothing to any relay as its operator for ten
//! seconds (`kotton_net::rendezvous::OwedReads`). Setting it is
//! three steps, in this order, so no rule is narrowed before the operator's own
//! machines hold a key it reads: the relay's three admission keys — *mine* and
//! *invited*, which let their holder stand and open, and the key that opens,
//! which lets its holder open and nothing else — are minted if this person keeps
//! none for that relay (the key that opens alone, where keys kept before it was
//! read carry none) and kept sealed beside the credentials (a private object, as
//! they are); every vault
//! **this desktop told to stand at that relay** is told its reach set again,
//! with the keys riding beside the relay they belong to (`StandAt`, the
//! operator's row alone) — none when there is none — and the keys are held in
//! this device's keyring; and only then is the rule set at the relay with them.
//!
//! **When a dropped pool's invited key rotates.** A pool dropped at a vault
//! rotates *invited* the same way at each relay this person operates, that
//! this desktop told the vault to stand at and that keys are kept for — once
//! the pool is gone — and the key that opens with it, which is the key the vault
//! handed that pool's devices: the vault answered the drop with `TenantDropped`, or a
//! `Tenants` answer of that vault does not list the name. Nothing else says
//! it is gone; a refusal's sentence, whatever it says, rotates nothing. A drop
//! owed a rotation is kept as waiting ([`DROPS`]) before `DropTenant` is sent,
//! and a drop whose record cannot be kept is not sent. A waiting drop is
//! looked at — one `Tenants` ask, bounded by [`WITHIN`] — at the end of a drop
//! the vault did not answer, after each verb to that vault the vault has
//! answered, and on the reach keeper's pass (`reach_keeper`: its start, a
//! reach change, the hour). The pass looks only at a vault a drop waits for;
//! it also dials a relay, and the vaults told to stand there, where a rotation
//! begun still stands, to finish it. It never says a drop: a drop is said by
//! the person. The rotation a look begins tells every vault standing at that
//! relay its keys again and hands the reach note on. One look rotates each
//! relay once for every waiting drop it finds gone, and so does one pass: it
//! reads every vault a drop waits at first, then sets each relay once with one
//! new key for the drops found gone at all of them. A rotation begun is
//! finished with the key already minted, never begun again — even where the
//! drop's record is cleared first, by an invite answered as the invite or by
//! forgetting the vault: every key minted carries the mark of a rotation begun
//! ([`RelayKeys::rotation_begun`]), whoever minted it, and the mark stands
//! until the relay answers a set. Looks, and every write to the record, are
//! one at a time for a person.
//!
//! **A rotation begun has an end**, as a waiting drop has. The mark carries
//! when its key was minted ([`RelayKeys::begun_at`]); the pass finishes the
//! rotation for seven days from then ([`A_ROTATION_IS_FINISHED_FOR`]) and then
//! dials nothing for it. The person's next verb then says, once, that the
//! relay never answered a set of it and that `relay rotate <r>` finishes it, and does
//! nothing else ([`unanswered_said`]); the mark stands for that verb, which
//! still finishes it. The pass does not send the finish to a relay a look of
//! the same pass tried and left unfinished.
//!
//! **A drop of a name the vault does not keep rotates nothing**: where no drop
//! of it waits, the vault is asked `Tenants` first, and a name it does not
//! list is answered here with nothing sent and nothing kept. **Every waiting
//! drop ends**: seven days after it was said ([`A_DROP_WAITS`]) it ends
//! unrotated, before any look dials for it; a drop whose vault no kept
//! credential names is cleared on the pass; and a relay owed that is not held
//! at the look is owed nothing more, as when it is forgotten.
//!
//! **A drop that ended unrotated is said, not logged.** A drop that ends by its
//! seven days leaves the relays it was still owed in a sealed note ([`ENDED`]):
//! each relay by its key and how many drops ended owed it, and no pool's or
//! vault's name. The person's next verb says it once — by count and relay,
//! with `relay rotate <r>` — and does nothing else; the note is then cleared,
//! and so is a relay's part of it when `relay rotate` mints a rotation there
//! that the relay answers, or that relay is forgotten.
//!
//! **`relay rotate [<r>]` rotates *invited* on the person's word**
//! ([`rotate_invited`]), and the key that opens with it, since the invited were
//! handed both: the rule the relay holds is set again with a new *invited* key
//! and a new key that opens, by the path a drop's rotation takes, one at a time with the
//! looks. Before it mints, it asks `Tenants` at each vault with a drop waiting
//! at that relay, as a look does, and answers only the drops whose pool is no
//! longer listed — none rotates it again for them — and the note of drops
//! ended there; a drop still listed, or whose vault did not answer, waits on
//! for its own rotation. A rotation begun and not finished — its own or a
//! look's — is finished, with the key already kept, not begun again: the
//! relay's kept keys carry that mark, written with the key, until the relay
//! answers a set, and the keeper's pass finishes it until its end. The verb
//! said while the mark stands finishes it too, past its end as well, and says
//! so: that it finished the earlier rotation, and that said again it rotates
//! anew. It is the
//! one act a door's drop is finished by: the vault holds no relay's
//! credential, and `kvaultd drop` says what to type here. *Mine* is not
//! rotated by it.
//!
//! **The desktop introduces the two services, and nobody else does**: it tells
//! the vault which relays to stand at. A relay is its key: the key its credential recorded when it
//! proved it. A vault's `enrol` is followed by telling the vault the reach set
//! for the relays this desktop operates, and a relay's by telling every vault
//! this desktop has told nothing yet. What was told to which vault is a dated
//! record in the person's own store ([`STANDS`]) — the vault by its key, each
//! relay by its key with its address as a hint — and it is how the vaults at a
//! relay are found: by the relay's key, never by a URL. The relay is told
//! nothing; the vault's credential names no relay.
//!
//! The keys leave this device four ways and no other: to the operator's own
//! services (the relay; and the vaults that reserve at it, *mine* and the key that
//! opens), to another of this person's own devices in its answer to `NodeRelay`
//! (*mine* and the key that opens), in a relay's invite (*invited* and the key
//! that opens), and — the key that opens alone — to their contacts, inside the
//! reach note sealed to each. No guest is ever handed one: the shell names a rule,
//! and is answered with a rule.
//!
//! **Choices taken here.** Every rotation, a drop's and `relay rotate`'s, mints the
//! invited key and the key that opens together: a dropped tenant held the key that
//! opens, and an invited person held both. *Mine* is rotated by neither. Keys kept
//! before the key that opens was read carry none: one is minted at the relay's next
//! set, and until then the reach note hands nothing and `relay invite` refuses,
//! naming `relay rule`.
//!
//! **A `kotton-operator 1` credential is dropped and said.** It
//! named a host, one credential over both services; the desktop no longer reads
//! it, and the first verb that finds one kept drops it — with the keys minted
//! in that form and the relay keys kept beside it — and answers with the
//! commands to re-make it and to revoke its key at each service
//! ([`first_form_dropped`]).
//!
//! **So is any other kept credential that stops reading**: said, not logged. The desktop
//! cannot speak under it, and its key is still enrolled at the service it
//! named; the first verb that finds one drops it and answers with which it
//! was, the re-make, and the revoke at that service with the key in it
//! ([`stopped_reading`]). Never only a log line: an enrolled key nobody is told
//! about is standing left behind.

use crate::residency::{RecordStores, UserRegistry};
use kotton_device::DeviceRuntime;
use kotton_peer::operator::{FirstForm, Operates, OperatorCredential, Unread};
use kotton_peer::relay_keys::{relay_id, RelayId};
use kotton_store::runtime::user::UserStore;
use kotton_net::rendezvous::AdmissionKey;
use kotton_wire::ipc::{
    OperatedService, OperatorVerb, UnstoodRelayState, SecretText, Unstood, UnstoodRelay, UnstoodWhy, UserResponse, VaultPeerRequest,
};
use kotton_wire::relay::{OperatorAnswer, OperatorSays};
use kotton_wire::rendezvous::AdmissionRule;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Duration;

/// The private object's name.
const KEPT: &str = "operators";

/// The private object that keeps each key minted here and not yet enrolled:
/// the text `minted_text` writes, one per service and name. A key
/// moves out of it and into [`KEPT`] when `enrol` completes it.
const MINTED: &str = "operators-minted";

/// The private object that keeps each relay's three admission keys.
const KEYS: &str = "relay-admission";

/// The private object that keeps which relays a read of the rule is owed at
/// before the next set is said there (`kotton_net::rendezvous::OwedReads`):
/// each relay by its key, 64 hex, and nothing else — no address, no rule, no
/// time and no count. **It is in no root**, sealed beside the relay's keys as
/// they are. Written before anything is said for a set to that relay, so a
/// daemon that stops while the set is in the air leaves it; **cleared** by
/// every end of that set but no answer (a channel never completed included),
/// by the rule answered to a read said on its own there, and when the relay's
/// credential is forgotten ([`drop_credential`]). Every write to it is one
/// read-then-write under [`OWED_WRITES`].
const READS_OWED: &str = "relay-reads-owed";

/// Held across every read-then-write of [`READS_OWED`], which is written from
/// the task that speaks to a relay as well as by `forget`.
static OWED_WRITES: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Every relay, by its key, this person owes a read of its rule at.
fn reads_owed(store: &UserStore) -> anyhow::Result<Vec<String>> {
    match kotton_store::runtime::private::read(store, READS_OWED)? {
        Some(bytes) => Ok(serde_json::from_slice(&bytes)?),
        None => Ok(Vec::new()),
    }
}

/// Mark a read owed at `relay`, or clear the mark, in one read-then-write. A
/// record that already says so is not written.
fn mark_read_owed(store: &UserStore, relay: &RelayId, owed: bool) -> anyhow::Result<()> {
    let _one = OWED_WRITES.lock().unwrap_or_else(|e| e.into_inner());
    let key = hex::encode(relay);
    let mut all = reads_owed(store)?;
    if all.contains(&key) == owed {
        return Ok(());
    }
    all.retain(|k| *k != key);
    if owed {
        all.push(key);
    }
    kotton_store::runtime::private::write(store, READS_OWED, &serde_json::to_vec(&all)?)
}

/// The reads a person owes at the relays they operate, kept in their own store
/// ([`READS_OWED`]) for `kotton_net::rendezvous::say_as_operator`, which calls
/// it from a task of its own: so it holds the registry and finds the store by
/// the person when it is called. `began` is when this daemon began.
struct KeptReadsOwed {
    users: UserRegistry,
    user_id: String,
    began: std::time::Instant,
}

impl kotton_net::rendezvous::OwedReads for KeptReadsOwed {
    fn owed(&self, relay: &[u8; 32]) -> bool {
        // Not open, or not read: owed, and the read is said.
        match self.users.get(&self.user_id).map(|store| reads_owed(&store)) {
            Some(Ok(all)) => all.contains(&hex::encode(relay)),
            None | Some(Err(_)) => true,
        }
    }

    fn owe(&self, relay: &[u8; 32]) -> bool {
        self.users.get(&self.user_id).is_some_and(|store| mark_read_owed(&store, relay, true).is_ok())
    }

    fn answered(&self, relay: &[u8; 32]) {
        // A person not loaded here is not written to, and what is kept for them is not known.
        let cleared = self.users.get(&self.user_id).map(|store| mark_read_owed(&store, relay, false));
        if let Some(Err(_)) = cleared {
            tracing::warn!("a relay answered as its operator, and the mark that a read is owed there stands: the next set there reads first");
        }
    }

    fn began(&self) -> std::time::Instant {
        self.began
    }
}

/// The reads `store`'s person owes, for `say_as_operator`.
fn owed_reads(users: &UserRegistry, store: &UserStore) -> Arc<dyn kotton_net::rendezvous::OwedReads> {
    Arc::new(KeptReadsOwed {
        users: users.clone(),
        user_id: store.user_id().to_string(),
        began: kotton_net::rendezvous::this_process_began(),
    })
}

/// The private object that keeps the *invited* key of each relay this person
/// stood this device at from a relay's invite, by the relay's key. Theirs, not an operator's: it is never offered on.
const INVITED: &str = "relay-invited";

/// The private object that keeps what this desktop told each vault it
/// operates about where to stand: the desktop's readout and its
/// *Move…*, and how the vaults at a relay are found. Read by nothing else.
const STANDS: &str = "stands-at";

/// The private object that keeps each drop this desktop sent that is owed a
/// rotation and has not had it: when a dropped pool's invited key rotates.
/// One [`WaitingDrop`] each — the vault by its key, the pool's name, when the
/// drop was said, and each relay owed with whether its new key is minted.
///
/// **It is in no root.** Sealed under the person's keys beside their operator
/// credentials (`kotton_store::runtime::private`), it reaches no vault, no
/// other device and no app. It holds a pool's name, which nothing else here
/// keeps, and only until the rotation. Written only where a rotation would
/// follow, before the drop is sent. **Cleared** a relay at a time by that
/// relay's answer to the set that rotates its key ([`rotated_at`]); whole by
/// an invite for the same name at the same vault that the vault answers as the
/// invite ([`invited_again`]); and with what is kept for a credential when it
/// is forgotten — a vault's drops with the vault's, a relay's part of each with
/// the relay's ([`drop_credential`]).
///
/// **Every waiting drop ends.** One said [`A_DROP_WAITS`] (seven days) ago
/// or longer ends unrotated, at the next look or pass, before anything is
/// dialled; a drop whose vault no credential kept here names is cleared on the
/// pass; and a relay owed whose credential is not held at the look is removed
/// from each drop as `forget` of that relay removes it. A refusal, a look the
/// vault does not answer and a name still listed each leave it, until one of
/// those ends. Every write to it, and every look, is one at a time for the
/// person ([`one_at_a_time`]).
const DROPS: &str = "drops-waiting";

/// How long a drop waits for its rotation: seven days from when it was said
/// ([`WaitingDrop::said_at`]). Past that the drop ends unrotated, and no look
/// dials its vault for it again.
const A_DROP_WAITS: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// The private object that keeps what drops ended by their wait
/// ([`A_DROP_WAITS`]) left unrotated: when a dropped pool's invited key
/// rotates, a drop that ended without it is said to the person at their next
/// verb, with `relay rotate`. One [`EndedAt`] each — **the relay by its key, and
/// how many drops ended owed a rotation there; no pool's name and no vault's**:
/// the sentence names the relay and the count, and nothing else is kept for it.
///
/// **It is in no root**, sealed beside the operator credentials as [`DROPS`]
/// is. Written when a drop ends by its wait, before the drop is removed, so a
/// drop never ends unsaid. **Cleared** whole when its sentence has been said
/// ([`ended_said`]); a relay at a time when a rotation `relay rotate` minted
/// at that relay is answered by the relay ([`rotate_invited`]) — not by a
/// saying that only finishes an earlier one — and when that relay's credential
/// is forgotten ([`drop_credential`]). Every write to it is one at a time for
/// the person ([`one_at_a_time`]). Because the note is written before the
/// drops are removed, a failure between the two writes leaves the drops to end
/// again at the next look, and the count may then run over the drops that
/// ended.
const ENDED: &str = "drops-ended";

/// One relay's keys, as this person keeps them — by the relay's key, 64 hex.
/// Keys kept by the relay's URL carry no key; they are not read, and the
/// relay's next `relay rule` mints its keys again.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct RelayKeys {
    #[serde(default)]
    pub key: String,
    pub mine: String,
    pub invited: String,
    /// The key that opens and nothing else, as [`AdmissionKey::to_text`] writes
    /// it; empty for keys kept before it was read, until the relay's next set
    /// mints one.
    #[serde(default)]
    pub opens: String,
    /// Whether a rotation was begun here — a new *invited* key minted, by
    /// `relay rotate` ([`rotate_invited`]) or by a look for drops found gone
    /// ([`rotate`]) — and the relay has not yet answered a set since. Written
    /// in the same sealed write as the key minted, so a key kept is never
    /// left unmarked, and it stands whatever becomes of the drops the key was
    /// minted for. While it stands, the verb said again and the keeper's pass
    /// each finish that rotation ([`finish_begun`]): they set the key kept
    /// here and mint none. Kept with the relay's keys, by the relay's key
    /// alone — no pool's name and no vault's — and cleared by the relay's
    /// answer to any set of its rule ([`set_rule_minting`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub rotation_begun: bool,
    /// When the key the mark stands for was minted, unix seconds, in the same
    /// write as the mark: the pass finishes the rotation for
    /// [`A_ROTATION_IS_FINISHED_FOR`] from then and then dials nothing for it
    /// ([`begun_has_ended`]). Cleared, the mark kept, once the person has been
    /// told that the relay never answered a set of it ([`unanswered_said`]); a mark
    /// with no date is past its end and is not said. Cleared with the mark
    /// when the relay answers a set ([`rotation_answered`]).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub begun_at: u64,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// How long the keeper's pass finishes a rotation begun
/// ([`RelayKeys::rotation_begun`]) on its own: seven days from when its key
/// was minted, as a waiting drop waits ([`A_DROP_WAITS`]). Past that only the
/// person's `relay rotate`, or a set of the relay's rule, finishes it.
const A_ROTATION_IS_FINISHED_FOR: Duration = A_DROP_WAITS;

/// Whether the rotation begun at `keys` is past its end by `now`: its date is
/// [`A_ROTATION_IS_FINISHED_FOR`] old, or it carries none.
fn begun_has_ended(keys: &RelayKeys, now: u64) -> bool {
    keys.begun_at == 0 || now.saturating_sub(keys.begun_at) >= A_ROTATION_IS_FINISHED_FOR.as_secs()
}

impl std::fmt::Debug for RelayKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayKeys").field("key", &self.key).finish_non_exhaustive()
    }
}

impl RelayKeys {
    fn relay(&self) -> Option<RelayId> {
        relay_id(Some(&self.key))
    }

    /// The key that opens, where one is kept.
    fn opens(&self) -> Option<AdmissionKey> {
        AdmissionKey::parse(&self.opens)
    }
}

/// Every relay's keys this person keeps, by relay key. An entry that names no
/// relay by its key is not read.
pub(crate) fn kept_keys(store: &UserStore) -> anyhow::Result<Vec<RelayKeys>> {
    let all: Vec<RelayKeys> = match kotton_store::runtime::private::read(store, KEYS)? {
        Some(bytes) => serde_json::from_slice(&bytes)?,
        None => Vec::new(),
    };
    Ok(all.into_iter().filter(|k| k.relay().is_some()).collect())
}

/// One relay a vault was told to stand at, as the desktop recorded it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Stood {
    /// The relay's key, 64 hex.
    pub key: String,
    /// Where it was found when the vault was told.
    pub hint: String,
}

/// What this desktop told one vault, and when.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct StandsAt {
    /// The vault's key, 64 hex — what the vault *is*.
    pub vault: String,
    /// The reach set, first relay first.
    pub relays: Vec<Stood>,
    /// Unix seconds.
    pub told_at: u64,
}

/// Every vault this desktop told where to stand.
pub(crate) fn stands(store: &UserStore) -> anyhow::Result<Vec<StandsAt>> {
    match kotton_store::runtime::private::read(store, STANDS)? {
        Some(bytes) => Ok(serde_json::from_slice(&bytes)?),
        None => Ok(Vec::new()),
    }
}

fn keep_stands(store: &UserStore, all: &[StandsAt]) -> anyhow::Result<()> {
    kotton_store::runtime::private::write(store, STANDS, &serde_json::to_vec(all)?)
}

/// What this desktop last told the vault `vault`, if anything.
pub(crate) fn stands_of(store: &UserStore, vault: &[u8; 32]) -> Option<StandsAt> {
    let want = hex::encode(vault);
    stands(store).ok()?.into_iter().find(|s| s.vault == want)
}

/// One relay a waiting drop is owed a rotation at.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct OwedAt {
    /// The relay's key, 64 hex.
    pub key: String,
    /// Whether the *invited* key that rotation sets is minted and kept here.
    /// The key is kept on this desktop first and marked minted after, and
    /// only then is any vault or relay told it, so a look that finds it set
    /// finishes the rotation with that key. Between the keeping and the
    /// relay's set, a keeper's pass may hold the kept key in this device's
    /// keyring. Where the mark cannot be written, nothing is told and the
    /// keys from before the rotation are kept again.
    pub minted: bool,
}

/// One drop this desktop sent that waits for its rotation ([`DROPS`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct WaitingDrop {
    /// The vault's key, 64 hex.
    pub vault: String,
    /// The pool's name, as the drop named it.
    pub pool: String,
    /// When the drop was said, unix seconds.
    pub said_at: u64,
    /// Each relay owed, until it answers the set.
    pub relays: Vec<OwedAt>,
}

impl WaitingDrop {
    fn is(&self, vault: &str, pool: &str) -> bool {
        self.vault == vault && self.pool == pool
    }
}

/// One relay that drops ended unrotated at ([`ENDED`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct EndedAt {
    /// The relay's key, 64 hex.
    pub key: String,
    /// How many drops ended by their wait still owed a rotation there.
    pub drops: u32,
}

/// What drops ended by their wait left unrotated, by relay.
pub(crate) fn ended_unrotated(store: &UserStore) -> anyhow::Result<Vec<EndedAt>> {
    match kotton_store::runtime::private::read(store, ENDED)? {
        Some(bytes) => Ok(serde_json::from_slice(&bytes)?),
        None => Ok(Vec::new()),
    }
}

fn keep_ended(store: &UserStore, all: &[EndedAt]) -> anyhow::Result<()> {
    kotton_store::runtime::private::write(store, ENDED, &serde_json::to_vec(all)?)
}

/// Count the drops `aged`, ended by their wait, at each relay they were still
/// owed a rotation at. Only the relays' keys are kept, and the count.
fn note_ended(store: &UserStore, aged: &[WaitingDrop]) -> anyhow::Result<()> {
    let mut all = ended_unrotated(store)?;
    for o in aged.iter().flat_map(|d| &d.relays) {
        match all.iter_mut().find(|e| e.key == o.key) {
            Some(e) => e.drops = e.drops.saturating_add(1),
            None => all.push(EndedAt { key: o.key.clone(), drops: 1 }),
        }
    }
    keep_ended(store, &all)
}

/// The relay `relay` (64 hex) was rotated or forgotten: no ended drop is said
/// of it any more.
fn ended_cleared_at(store: &UserStore, relay: &str) -> anyhow::Result<()> {
    let all = ended_unrotated(store)?;
    if !all.iter().any(|e| e.key == relay) {
        return Ok(());
    }
    let rest: Vec<EndedAt> = all.into_iter().filter(|e| e.key != relay).collect();
    keep_ended(store, &rest)
}

/// What a drop ended by its wait is said with: how many, at which relay, and
/// the verb that finishes it.
fn ended_unrotated_sentence(drops: u32, name: &str) -> String {
    let which = match drops {
        1 => "A drop you said at a vault that stands at".to_string(),
        n => format!("{n} drops you said at vaults that stand at"),
    };
    format!(
        "{which} the relay {name_quoted} waited seven days for the vault to stop listing the pool, and ended without \
         the invited key there rotating — `relay rotate {name}` rotates it.", name_quoted = kotton_wire::note::quoted(name)
    )
}

/// What a rotation begun whose relay never answered a set of it within
/// [`A_ROTATION_IS_FINISHED_FOR`] is said with: that the keeper no longer
/// finishes it, and the verb that does.
fn begun_unanswered_sentence(name: &str) -> String {
    format!(
        "The relay {name_quoted} never answered a set of the invited key's rotation begun there, and after seven days that \
         rotation is no longer tried on its own — `relay rotate {name}` finishes it with the key kept here.", name_quoted = kotton_wire::note::quoted(name)
    )
}

/// How the sentences of drops ended unrotated, and of rotations begun the
/// relay never answered, end: the verb they answered did nothing else.
const ENDED_SAID_AGAIN: &str = "Nothing else was done — say it again.";

/// Say each rotation begun whose end has come without the relay's answer
/// ([`begun_has_ended`]), once: the sentence for each relay the credentials
/// `kept` name, and the date of each such mark cleared once it is made — the
/// mark itself stands, for `relay rotate` to finish. A relay no credential
/// here names is not said, and is cleared with the rest. `None` when there is
/// none to say. The caller holds [`one_at_a_time`].
fn unanswered_said(store: &UserStore, kept: &[OperatorCredential]) -> anyhow::Result<Option<String>> {
    let mut all = kept_keys(store)?;
    let now = kotton_peer::rendezvous::unix_now();
    let mut said = String::new();
    let mut ended = false;
    for k in all.iter_mut().filter(|k| k.rotation_begun && k.begun_at != 0 && begun_has_ended(k, now)) {
        ended = true;
        k.begun_at = 0;
        match k.relay().and_then(|id| kept.iter().find(|c| relay_key(c) == Some(id))) {
            Some(relay) => {
                said.push_str(&begun_unanswered_sentence(&relay.name));
                said.push(' ');
            }
            None => tracing::info!(relay = %k.key, "a rotation begun at a relay no credential here names was never answered"),
        }
    }
    if !ended {
        return Ok(None);
    }
    keep_keys(store, &all)?;
    Ok(Some(said).filter(|s| !s.is_empty()))
}

/// Say what drops ended by their wait left unrotated ([`ENDED`]), once: the
/// sentence for each relay the credentials `kept` name, and the note cleared
/// once it is made. A relay no credential here names is not said — nothing
/// here could rotate it — and is cleared with the rest. `None` when nothing
/// ended. The caller holds [`one_at_a_time`].
fn ended_said(store: &UserStore, kept: &[OperatorCredential]) -> anyhow::Result<Option<String>> {
    let all = ended_unrotated(store)?;
    if all.is_empty() {
        return Ok(None);
    }
    let mut said = String::new();
    for e in &all {
        match relay_id(Some(&e.key)).and_then(|id| kept.iter().find(|c| relay_key(c) == Some(id))) {
            Some(relay) => {
                said.push_str(&ended_unrotated_sentence(e.drops, &relay.name));
                said.push(' ');
            }
            None => tracing::info!(relay = %e.key, ended = e.drops, "drops ended unrotated at a relay no credential here names"),
        }
    }
    keep_ended(store, &[])?;
    Ok(Some(said).filter(|s| !s.is_empty()))
}

/// Every drop waiting for its rotation.
pub(crate) fn waiting_drops(store: &UserStore) -> anyhow::Result<Vec<WaitingDrop>> {
    match kotton_store::runtime::private::read(store, DROPS)? {
        Some(bytes) => Ok(serde_json::from_slice(&bytes)?),
        None => Ok(Vec::new()),
    }
}

fn keep_waiting_drops(store: &UserStore, all: &[WaitingDrop]) -> anyhow::Result<()> {
    kotton_store::runtime::private::write(store, DROPS, &serde_json::to_vec(all)?)
}

/// Keep the drop of `pool` at the vault `vault` as waiting for its rotation at
/// `relays`, before it is sent. A drop said again while one waits is the same
/// drop: it is dated again, and keeps what was minted for it.
fn wait_for_rotation(store: &UserStore, vault: &str, pool: &str, relays: &[String]) -> anyhow::Result<()> {
    let mut all = waiting_drops(store)?;
    let now = kotton_peer::rendezvous::unix_now();
    match all.iter_mut().find(|d| d.is(vault, pool)) {
        Some(d) => {
            d.said_at = now;
            for r in relays {
                if !d.relays.iter().any(|o| &o.key == r) {
                    d.relays.push(OwedAt { key: r.clone(), minted: false });
                }
            }
        }
        None => all.push(WaitingDrop {
            vault: vault.to_string(),
            pool: pool.to_string(),
            said_at: now,
            relays: relays.iter().map(|r| OwedAt { key: r.clone(), minted: false }).collect(),
        }),
    }
    keep_waiting_drops(store, &all)
}

/// Record that the key rotated in at `relay` for the drops `drops` (vault,
/// pool) is minted and kept: what a look then finishes the rotation with.
fn mark_minted(store: &UserStore, drops: &[(String, String)], relay: &str) -> anyhow::Result<()> {
    let mut all = waiting_drops(store)?;
    for d in all.iter_mut().filter(|d| drops.iter().any(|(v, p)| d.is(v, p))) {
        for o in d.relays.iter_mut().filter(|o| o.key == relay) {
            o.minted = true;
        }
    }
    keep_waiting_drops(store, &all)
}

/// The relay `relay` answered the set that rotated its key for the drops
/// `drops`: it is owed nothing more by them, and a drop owed nothing more is
/// cleared.
fn rotated_at(store: &UserStore, drops: &[(String, String)], relay: &str) -> anyhow::Result<()> {
    let mut all = waiting_drops(store)?;
    for d in all.iter_mut().filter(|d| drops.iter().any(|(v, p)| d.is(v, p))) {
        d.relays.retain(|o| o.key != relay);
    }
    all.retain(|d| !d.relays.is_empty());
    keep_waiting_drops(store, &all)
}

/// The vault `vault` answered an invite for `pool` as the invite: the person
/// keeps that name there again, and a drop of it that waits is cleared.
fn invited_again(store: &UserStore, vault: &str, pool: &str) -> anyhow::Result<()> {
    let all = waiting_drops(store)?;
    if !all.iter().any(|d| d.is(vault, pool)) {
        return Ok(());
    }
    let rest: Vec<WaitingDrop> = all.into_iter().filter(|d| !d.is(vault, pool)).collect();
    keep_waiting_drops(store, &rest)
}

/// `drops` with the relay `relay` owed nothing by any of them, and each drop
/// then owed nothing more removed: what `forget` of that relay leaves, and
/// what a relay not held at a look leaves.
fn without_relay(drops: &mut Vec<WaitingDrop>, relay: &RelayId) {
    for d in drops.iter_mut() {
        d.relays.retain(|o| relay_id(Some(&o.key)).as_ref() != Some(relay));
    }
    drops.retain(|d| !d.relays.is_empty());
}

/// The relay `relay` is not held here at a look: no drop is owed a rotation
/// there any more ([`without_relay`]). Answers how many drops it touched.
fn relay_not_held(store: &UserStore, relay: &RelayId) -> anyhow::Result<usize> {
    let all = waiting_drops(store)?;
    let mut rest = all.clone();
    without_relay(&mut rest, relay);
    let touched = all.iter().filter(|d| !rest.contains(d)).count();
    if touched > 0 {
        keep_waiting_drops(store, &rest)?;
    }
    Ok(touched)
}

/// Whether a drop said at `said_at` has waited [`A_DROP_WAITS`] by `now`.
fn has_ended(said_at: u64, now: u64) -> bool {
    now.saturating_sub(said_at) >= A_DROP_WAITS.as_secs()
}

/// End every waiting drop whose wait is over ([`A_DROP_WAITS`]) and, when
/// `kept` is given, every one whose vault no credential in it names; answers
/// how many of each ended. A drop ended by its wait is noted, by the relays it
/// was still owed and no name, for the person's next verb to say ([`ENDED`]);
/// where that note cannot be written, nothing ends. Nothing is dialled: this
/// is read and written here alone, before any look dials.
fn end_what_is_over(store: &UserStore, kept: Option<&[OperatorCredential]>) -> anyhow::Result<(usize, usize)> {
    let all = waiting_drops(store)?;
    let now = kotton_peer::rendezvous::unix_now();
    let (aged, rest): (Vec<WaitingDrop>, Vec<WaitingDrop>) = all.into_iter().partition(|d| has_ended(d.said_at, now));
    let (unnamed, rest): (Vec<WaitingDrop>, Vec<WaitingDrop>) = match kept {
        Some(kept) => rest
            .into_iter()
            .partition(|d| !kept.iter().any(|c| vault_key(c).map(hex::encode).as_deref() == Some(d.vault.as_str()))),
        None => (Vec::new(), rest),
    };
    // What an aged drop leaves unrotated is noted before the drop is removed,
    // so the person's next verb says it ([`ENDED`]).
    if !aged.is_empty() {
        note_ended(store, &aged)?;
    }
    if !aged.is_empty() || !unnamed.is_empty() {
        keep_waiting_drops(store, &rest)?;
    }
    if !aged.is_empty() {
        tracing::info!(
            user_id = store.user_id(),
            ended = aged.len(),
            "a drop waited seven days for its rotation and no longer waits; the person's next verb says so, with `relay rotate`"
        );
    }
    if !unnamed.is_empty() {
        tracing::info!(
            user_id = store.user_id(),
            ended = unnamed.len(),
            "a drop waited at a vault no credential kept here names, and no longer waits"
        );
    }
    Ok((aged.len(), unnamed.len()))
}

/// **One look at a time for a person.** Held across every write to [`DROPS`]
/// and across every look and the rotation it decides, so a verb's look and the
/// keeper's pass never both decide a rotation from the same record, and the
/// record's read-then-write helpers never write over one another. One lock per
/// person's store on this device, kept for as long as kuserd runs.
async fn one_at_a_time(store: &UserStore) -> tokio::sync::OwnedMutexGuard<()> {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    static LOOKS: OnceLock<Mutex<HashMap<std::path::PathBuf, Arc<tokio::sync::Mutex<()>>>>> = OnceLock::new();
    let lock = {
        let mut all = LOOKS.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner());
        Arc::clone(all.entry(store.base_dir().to_path_buf()).or_default())
    };
    lock.lock_owned().await
}

/// The relays a drop at the vault `told` describes is owed a rotation at, by
/// key: each this desktop told the vault to stand at — found by the relay's
/// key in its record, never by a URL — that this person operates (`kept`)
/// and keeps keys for (`keys`). A relay nobody set a rule on reads no key, and
/// one run by someone else is not this person's to rotate.
fn relays_owed(told: Option<&StandsAt>, kept: &[OperatorCredential], keys: &[RelayKeys]) -> Vec<String> {
    let mut owed: Vec<String> = Vec::new();
    for stood in told.iter().flat_map(|t| &t.relays) {
        let Some(id) = relay_id(Some(&stood.key)) else { continue };
        if !kept.iter().any(|c| relay_key(c) == Some(id)) || !keys.iter().any(|k| k.relay() == Some(id)) {
            continue;
        }
        let key = hex::encode(id);
        if !owed.contains(&key) {
            owed.push(key);
        }
    }
    owed
}

/// The vault key of a vault's credential.
fn vault_key(c: &OperatorCredential) -> Option<[u8; 32]> {
    match c.operates {
        Operates::Vault { vault, .. } => Some(vault),
        Operates::Relay { .. } => None,
    }
}

/// The key of a relay's credential, when it recorded one.
fn relay_key(c: &OperatorCredential) -> Option<RelayId> {
    match c.operates {
        Operates::Relay { key, .. } => key,
        Operates::Vault { .. } => None,
    }
}

fn keep_keys(store: &UserStore, all: &[RelayKeys]) -> anyhow::Result<()> {
    #[cfg(test)]
    tests::a_keys_write_stops()?;
    kotton_store::runtime::private::write(store, KEYS, &serde_json::to_vec(all)?)
}

/// One relay invite's keys this person stood this device at a relay with.
#[derive(Clone, Serialize, Deserialize)]
struct InvitedKey {
    /// The relay's key, 64 hex.
    key: String,
    /// The *invited* admission key, as [`AdmissionKey::to_text`] writes it.
    invited: String,
    /// The key that opens the invite carried beside it, to offer on; absent
    /// from an invite kept before it carried one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    opens: Option<String>,
}

fn kept_invited(store: &UserStore) -> anyhow::Result<Vec<InvitedKey>> {
    Ok(match kotton_store::runtime::private::read(store, INVITED)? {
        Some(bytes) => serde_json::from_slice(&bytes)?,
        None => Vec::new(),
    })
}

/// Keep `invited` sealed in this person's store as the key they present at
/// `relay`, and `opens` beside it as the key they offer on, replacing any kept
/// for it, and hold them in this device's keyring.
pub(crate) fn keep_invited(
    runtime: &DeviceRuntime,
    store: &UserStore,
    relay: &RelayId,
    invited: AdmissionKey,
    opens: AdmissionKey,
) -> anyhow::Result<()> {
    {
        let lock = invites_of(store);
        let _one = lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut all = kept_invited(store)?;
        all.retain(|k| relay_id(Some(&k.key)).as_ref() != Some(relay));
        all.push(InvitedKey { key: hex::encode(relay), invited: invited.to_text(), opens: Some(opens.to_text()) });
        kotton_store::runtime::private::write(store, INVITED, &serde_json::to_vec(&all)?)?;
    }
    // Held once the record is let go: the keyring's keeper takes the record's lock under the
    // keyring's own, so the record's is never held while the keyring's is asked for.
    runtime.reachability().relay_keys().hold_invited(store.user_id(), relay, invited, Some(opens));
    Ok(())
}

/// **One change to a person's invites at a time.** Held across each read, change and write
/// of [`INVITED`] ([`keep_invited`], [`keep_admitted`]), so an invite stood and a pair a relay
/// admitted never write over one another, and across the read [`present_kept_keys`] holds
/// from. One lock per person's store on this device, kept
/// for as long as kuserd runs. Never held while the keyring is asked for anything.
fn invites_of(store: &UserStore) -> Arc<std::sync::Mutex<()>> {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    static INVITES: OnceLock<Mutex<HashMap<std::path::PathBuf, Arc<Mutex<()>>>>> = OnceLock::new();
    let mut all = INVITES.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner());
    Arc::clone(all.entry(store.base_dir().to_path_buf()).or_default())
}

/// Keep `key`, and `opens` beside it, sealed in `store` as the pair this person
/// presents at `relay`, in place of the invite kept for it: the pair one of their
/// own devices handed, which the relay admitted after refusing `refused`, the
/// invite's key. So the next start presents it first. Answers whether it was
/// kept: only where the record for `relay` still holds `refused`. Where there is
/// none, nothing is written — a key held only in memory stays there — and where
/// it holds another key, an invite stood since, that invite stays.
pub(crate) fn keep_admitted(
    store: &UserStore,
    relay: &RelayId,
    refused: &AdmissionKey,
    key: &AdmissionKey,
    opens: Option<&AdmissionKey>,
) -> anyhow::Result<bool> {
    let lock = invites_of(store);
    let _one = lock.lock().unwrap_or_else(|e| e.into_inner());
    let mut all = kept_invited(store)?;
    let Some(kept) = all
        .iter_mut()
        .find(|k| relay_id(Some(&k.key)).as_ref() == Some(relay) && AdmissionKey::parse(&k.invited).as_ref() == Some(refused))
    else {
        return Ok(false);
    };
    kept.invited = key.to_text();
    kept.opens = opens.map(AdmissionKey::to_text);
    kotton_store::runtime::private::write(store, INVITED, &serde_json::to_vec(&all)?)?;
    Ok(true)
}

/// Make this daemon the keeper of a pair a relay admitted in place of a key one
/// of its people held there ([`RelayKeyring::seal_admitted_with`]): sealed in
/// place of that person's invite for the relay ([`keep_admitted`]) before the
/// keyring holds it.
///
/// [`RelayKeyring::seal_admitted_with`]: kotton_peer::relay_keys::RelayKeyring::seal_admitted_with
pub(crate) fn seal_what_relays_admit(runtime: &DeviceRuntime, users: UserRegistry) {
    runtime.reachability().relay_keys().seal_admitted_with(Arc::new(move |user, relay, refused, key, opens| {
        let Some(store) = users.get(user) else {
            tracing::warn!("a relay admitted a key handed by another of a person's devices, and their store is not here to keep it");
            return;
        };
        if let Err(e) = keep_admitted(&store, relay, refused, key, opens) {
            tracing::warn!(error = %e, "a relay admitted a key handed by another of a person's devices, and it could not be kept");
        }
    }));
}

/// Hold every relay key this person keeps in this device's keyring, so its
/// reservations and opens at those relays present *mine*, and its reach note
/// offers the key that opens — and, at a relay they were invited to, the
/// *invited* key that invite carried, with the key that opens beside it. Each relay's keys are held with the address its
/// operator credential names ([`operated_url`]), so this device presents
/// *mine* at that relay as its operator's own device whether or not it stands
/// there. Called when a person's store is there to read; the
/// keys are in memory only, and this is how they come back after a restart.
pub(crate) fn present_kept_keys(runtime: &DeviceRuntime, store: &UserStore) {
    match kept_keys(store) {
        Ok(all) => {
            let kept = held(store).unwrap_or_default();
            for k in all {
                if let (Some(r), Some(m)) = (k.relay(), AdmissionKey::parse(&k.mine)) {
                    let at = operated_url(&kept, &r);
                    runtime.reachability().relay_keys().hold_as_operator(store.user_id(), &r, at, m, k.opens());
                }
            }
        }
        Err(e) => tracing::warn!(error = %e, "the relay keys kept here do not open"),
    }
    // Read under the invite record's lock, as every change to it is made, and held once the
    // lock is let go: the keyring's keeper takes that lock under the keyring's own
    // ([`seal_what_relays_admit`]), so it is never held while the keyring is asked for anything.
    let invited = {
        let lock = invites_of(store);
        let _one = lock.lock().unwrap_or_else(|e| e.into_inner());
        kept_invited(store)
    };
    #[cfg(test)]
    tests::the_invite_lock_is_let_go(store);
    match invited {
        Ok(all) => {
            for k in all {
                if let (Some(r), Some(i)) = (relay_id(Some(&k.key)), AdmissionKey::parse(&k.invited)) {
                    let opens = k.opens.as_deref().and_then(AdmissionKey::parse);
                    runtime.reachability().relay_keys().hold_invited(store.user_id(), &r, i, opens);
                }
            }
        }
        Err(e) => tracing::warn!(error = %e, "the relay invites kept here do not open"),
    }
}

/// The address the operator credential for the relay `relay` names, among
/// the credentials `kept` — this person's own record of where the relay they
/// operate is. `None` when no credential they hold names that relay's key.
fn operated_url<'a>(kept: &'a [OperatorCredential], relay: &RelayId) -> Option<&'a str> {
    kept.iter().find(|c| relay_key(c) == Some(*relay)).and_then(|c| match &c.operates {
        Operates::Relay { url, .. } => Some(url.as_str()),
        Operates::Vault { .. } => None,
    })
}

/// How long a verb may take end to end, dial included, before it is reported
/// as a service that did not answer rather than left hanging.
pub(crate) const WITHIN: Duration = Duration::from_secs(60);

/// What this module says to the services it operates: a vault's requests on a
/// connection pinned to its key, and a relay's asks in a channel completed under
/// its key, each signed by the credential it is said under. [`Live`] says them over the
/// wire; a test says them to a vault and a relay of its own, so the order a
/// drop and its rotation keep is held with no service running.
trait Wire: Sync {
    /// This device: whose keyring the relay keys are held in.
    fn runtime(&self) -> &DeviceRuntime;
    /// Send `requests` to the vault `credential` operates, dial included, at
    /// its address or at `stands_at`, the relay this desktop told it to stand
    /// at ([`in_order`]). `store` is the person's who keeps the credential: the
    /// dial presents their relay keys as an operator, and no one else's.
    fn vault(
        &self,
        store: &UserStore,
        credential: &OperatorCredential,
        stands_at: Option<&str>,
        requests: Vec<VaultPeerRequest>,
    ) -> impl std::future::Future<Output = anyhow::Result<UserResponse>> + Send;
    /// Say `says` to the relay at `url`, signed by `key`, in a channel completed
    /// under `relay`, the key the credential holds for it
    /// (`kotton_net::rendezvous::say_as_operator`), with the reads `store`'s
    /// person owes ([`READS_OWED`]).
    fn relay(
        &self,
        store: &UserStore,
        url: &str,
        relay: &[u8; 32],
        key: &ed25519_dalek::SigningKey,
        says: &OperatorSays,
    ) -> impl std::future::Future<Output = Result<OperatorAnswer, kotton_net::rendezvous::RendezvousError>> + Send;
}

/// The wire itself, from this device, for the people in its registry.
struct Live<'a>(&'a DeviceRuntime, &'a UserRegistry);

impl Wire for Live<'_> {
    fn runtime(&self) -> &DeviceRuntime {
        self.0
    }

    async fn vault(
        &self,
        store: &UserStore,
        credential: &OperatorCredential,
        stands_at: Option<&str>,
        requests: Vec<VaultPeerRequest>,
    ) -> anyhow::Result<UserResponse> {
        let dialer = credential.dialer(store.user_id(), Arc::clone(self.0.reachability()), Arc::clone(self.0.event_bus()));
        // No pool is named to the dialer: the operator stands to the vault, not to
        // anyone's pool, and the connection carries nothing but `requests`.
        // The vault is reached at its address, or at the relay this desktop told
        // it to stand at.
        let conn = dialer.connect(credential.vault_node(stands_at)?, "").await?;
        let conn = &conn;
        in_order(requests, |request| async move { conn.send_to_vault(&request).await }).await
    }

    async fn relay(
        &self,
        store: &UserStore,
        url: &str,
        relay: &[u8; 32],
        key: &ed25519_dalek::SigningKey,
        says: &OperatorSays,
    ) -> Result<OperatorAnswer, kotton_net::rendezvous::RendezvousError> {
        kotton_net::rendezvous::say_as_operator(url, relay, key, says, owed_reads(self.1, store)).await
    }
}

fn refused(message: impl Into<String>) -> UserResponse {
    UserResponse::Error {
        message: message.into(),
    }
}

/// Every operator credential this person holds that reads, from their sealed
/// object. Empty when they hold none. One that does not read — the refused
/// first form, or any other — is not dropped here and hides none of the
/// others: it stays in the store for [`drop_unread`], which every verb runs
/// first and which drops it *and says so* to the person, with its key and the
/// revoke at its service. A readout passes it over, so nobody is dropped-on
/// without being told.
pub(crate) fn held(store: &UserStore) -> anyhow::Result<Vec<OperatorCredential>> {
    let Some(bytes) = kotton_store::runtime::private::read(store, KEPT)? else {
        return Ok(Vec::new());
    };
    let texts: Vec<String> = serde_json::from_slice(&bytes)?;
    Ok(texts.iter().filter_map(|t| OperatorCredential::parse(t).ok()).collect())
}

pub(crate) fn is(c: &OperatorCredential, service: OperatedService, name: &str) -> bool {
    c.service() == service && c.name == name
}

pub(crate) fn minted(store: &UserStore) -> anyhow::Result<Vec<String>> {
    match kotton_store::runtime::private::read(store, MINTED)? {
        Some(bytes) => Ok(serde_json::from_slice(&bytes)?),
        None => Ok(Vec::new()),
    }
}

fn keep_minted(store: &UserStore, all: &[String]) -> anyhow::Result<()> {
    kotton_store::runtime::private::write(store, MINTED, &serde_json::to_vec(all)?)
}

fn minted_is(text: &str, service: OperatedService, name: &str) -> bool {
    let (waits, n, _) = kotton_peer::operator::service_name_and_secret(text);
    waits == service && n.as_deref() == Some(name) && kotton_peer::operator::first_form(text).is_none()
}

/// What `kvaultd operator revoke` and the relay's own revoke are typed as, at
/// each service's shell, for `key` — the forms `docs/use/` types the enrol in.
pub(crate) fn revoke_at_each_service(key: &str) -> [String; 2] {
    [
        format!("kvaultd operator revoke {key}"),
        format!("runuser -u kotton-relay -- kotton-relay --state-dir /var/lib/kotton-relay operator revoke {key}"),
    ]
}

/// The revoke at `service` alone, for `key` ([`revoke_at_each_service`]).
fn revoke_at(service: OperatedService, key: &str) -> String {
    let [vault, relay] = revoke_at_each_service(key);
    match service {
        OperatedService::Vault => vault,
        OperatedService::Relay => relay,
    }
}

/// The enrol of `key` as a further operator at `service`, typed at its shell
/// in the form its guide types it (`docs/use/run-a-vault.md`,
/// `docs/use/run-a-relay.md`).
fn enrol_at(service: OperatedService, key: &str) -> String {
    match service {
        OperatedService::Vault => format!("kvaultd operator enrol {key}"),
        OperatedService::Relay => {
            format!("runuser -u kotton-relay -- kotton-relay --state-dir /var/lib/kotton-relay operator enrol {key}")
        }
    }
}

/// How a sentence that drops credentials ends ([`first_form_dropped`],
/// [`stopped_reading`]): the verb it answered did nothing else.
const SAID_AGAIN: &str = "Nothing else was done — say it again once the new credential is made.";

/// What is said of each kept credential that stopped reading, without the
/// ending ([`stopped_reading`]).
fn stopped_lines(unread: &[Unread]) -> String {
    let mut out = String::new();
    for u in unread {
        let name = u.name.as_deref().unwrap_or("<name>");
        let which = match (u.service, &u.name) {
            (Some(s), Some(n)) => format!("an operator credential for the {} {n_quoted}", s.word(), n_quoted = kotton_wire::note::quoted(n)),
            (Some(s), None) => format!("an operator credential for a {} that names nothing", s.word()),
            (None, Some(n)) => format!("an operator credential named {n_quoted} that says no service", n_quoted = kotton_wire::note::quoted(n)),
            (None, None) => "an operator credential that names nothing".to_string(),
        };
        out.push_str(&format!(
            "This desktop kept {which} that it can no longer read, so it is dropped here: nothing can be said \
             under it. "
        ));
        let key = u.key.as_deref();
        match u.service {
            Some(s) => {
                let word = s.word();
                let revoke = revoke_at(s, key.unwrap_or("<key>"));
                out.push_str(&format!(
                    "Its key is still enrolled at the {word} until you revoke it there. Re-make it under a new key \
                     first — `mint {word} {name}`, paste the command it prints at the {word}'s host (`{}`), and \
                     `enrol <the {word}'s line>`, which takes no name — and then revoke the old key at the {word}: \
                     `{revoke}`. The {word} never revokes its last operator, so the new key comes first. ",
                    enrol_at(s, "<the new key>")
                ));
            }
            None => {
                let [vault, relay] = revoke_at_each_service(key.unwrap_or("<key>"));
                out.push_str(&format!(
                    "Its key is still enrolled at the service it operated until you revoke it there — `{vault}` \
                     at a vault, or `{relay}` at a relay — once a new key, minted with `mint vault {name}` or \
                     `mint relay {name}`, is enrolled there: a service never revokes its last operator. "
                ));
            }
        }
        if key.is_none() {
            out.push_str("Its key could not be read back, so revoke it by the key you enrolled. ");
        }
    }
    out
}

/// The sentence a person is told when this desktop drops kept credentials
/// that no longer read — said, not logged: which one, by
/// its service and name; that its key is still enrolled at that service until
/// it is revoked there, with that service's revoke and the old key in it; and
/// how to re-make it first, since a service never revokes its last operator.
/// Said, never only logged: the key is standing the person still holds.
pub(crate) fn stopped_reading(unread: &[Unread]) -> String {
    format!("{}{SAID_AGAIN}", stopped_lines(unread))
}

/// The sentence a person is told when this desktop drops credentials of the
/// refused first form: what was dropped, how to re-make it as the
/// two credentials it now is, and that the old key stays enrolled at both
/// services until it is revoked there — with the two commands. Said, never
/// only logged: an enrolled key nobody is told about is standing left behind.
pub(crate) fn first_form_dropped(forms: &[FirstForm]) -> String {
    let mut out = String::new();
    for f in forms {
        let name = if f.name.is_empty() { "<name>" } else { f.name.as_str() };
        out.push_str(&format!(
            "This desktop kept an operator credential for the host {name_quoted} in the `{}` form, which named one \
             host's vault and relay together; it no longer reads that form, so it is dropped here, with \
             any key minted in that form and the relay keys kept beside it. Re-make it as two credentials, \
             each under its own key: `mint vault {name}` and `mint relay {name}`, each enrolled at its own \
             service. ",
            kotton_peer::operator::FIRST_FORM, name_quoted = kotton_wire::note::quoted(name)
        ));
        match &f.key {
            Some(key) => {
                let [vault, relay] = revoke_at_each_service(key);
                out.push_str(&format!(
                    "The old key is still enrolled at both services until you revoke it there: `{vault}` at \
                     the vault, and `{relay}` at the relay. "
                ));
            }
            None => out.push_str(
                "Its key could not be read back, so revoke it at each service by the key you enrolled: \
                 `kvaultd operator revoke <key>` at the vault, and `kotton-relay … operator revoke <key>` at \
                 the relay. ",
            ),
        }
    }
    out.push_str(SAID_AGAIN);
    out
}

/// Drop every kept credential this person's desktop can no longer read — one
/// that stopped reading ([`stopped_reading`]) and one of the refused first
/// form, with the keys minted in that form and the relay keys kept for the
/// relays it reached ([`first_form_dropped`]) — and answer with the one
/// sentence that says what each was and what to revoke where; `None` when
/// there was none. Run first by every verb that reads a credential, so the
/// person is told in that verb's answer.
///
/// **Everything is read and decided before anything is written.** A part of
/// the store that does not open fails the drop with nothing written, so a
/// credential is never dropped without the sentence that names it reaching
/// the person; the next verb finds it again. The kept credentials — the
/// standing the sentence is about — are written last, so a write that fails
/// before them leaves them to be said by the next verb.
pub(crate) fn drop_unread(store: &UserStore) -> anyhow::Result<Option<String>> {
    let kept: Vec<String> = match kotton_store::runtime::private::read(store, KEPT)? {
        Some(bytes) => serde_json::from_slice(&bytes)?,
        None => Vec::new(),
    };
    let waiting = minted(store)?;
    let (stopped, kept): (Vec<String>, Vec<String>) =
        kept.into_iter().partition(|t| kotton_peer::operator::unread(t).is_some());
    let (old_kept, rest_kept): (Vec<String>, Vec<String>) =
        kept.into_iter().partition(|t| kotton_peer::operator::first_form(t).is_some());
    let (old_minted, rest_minted): (Vec<String>, Vec<String>) =
        waiting.into_iter().partition(|t| kotton_peer::operator::first_form(t).is_some());
    if stopped.is_empty() && old_kept.is_empty() && old_minted.is_empty() {
        return Ok(None);
    }
    let unread: Vec<Unread> = stopped.iter().filter_map(|t| kotton_peer::operator::unread(t)).collect();
    let forms: Vec<FirstForm> = old_kept
        .iter()
        .chain(&old_minted)
        .filter_map(|t| kotton_peer::operator::first_form(t))
        .collect();
    // The relay keys kept beside a first-form credential were kept by its
    // relay's URL; nothing reads keys kept that way any more (`kept_keys`), so
    // writing back the ones that name a relay by its key drops them.
    let keys = if forms.is_empty() { None } else { Some(kept_keys(store)?) };
    let said = match (unread.is_empty(), forms.is_empty()) {
        (false, true) => stopped_reading(&unread),
        (true, false) => first_form_dropped(&forms),
        _ => format!("{}{}", stopped_lines(&unread), first_form_dropped(&forms)),
    };

    if let Some(keys) = keys {
        keep_keys(store, &keys)?;
    }
    if !old_minted.is_empty() {
        keep_minted(store, &rest_minted)?;
    }
    if !stopped.is_empty() || !old_kept.is_empty() {
        kotton_store::runtime::private::write(store, KEPT, &serde_json::to_vec(&rest_kept)?)?;
    }
    for u in &unread {
        tracing::info!(
            user_id = store.user_id(),
            service = u.service.map(|s| s.word()),
            name = u.name.as_deref(),
            "dropped a kept operator credential that no longer reads; the person is told what to revoke"
        );
    }
    Ok(Some(said))
}

/// [`drop_unread`], answered as a verb answers: the sentence as the refusal
/// when something was dropped, or the reason the store did not open.
pub(crate) fn unread_answer(store: &UserStore) -> Option<UserResponse> {
    match drop_unread(store) {
        Ok(None) => None,
        Ok(Some(said)) => Some(refused(said)),
        Err(e) => Some(refused(format!("the operator credentials kept here do not open: {e:#}"))),
    }
}

/// Mint an operator credential for the vault or the relay `name` in this
/// person's own store, and answer with its public half
/// alone. The secret is made here and kept here, sealed — a relay's with
/// `rule` (*only my devices* when `None`) beside it; the service enrols the
/// public half at its terminal, and [`enrol`] completes the credential with
/// what the service said. Each mint is a new key: a vault's and a relay's are
/// never the same. Refused for a name whose credential for that service this
/// person already keeps — a second key would be one the service never
/// enrolled; minting again for one still waiting replaces its key.
///
/// **With no name** the instance is labelled by its kind's word, and a mint
/// with no name is refused while one of that kind waits or is kept under that
/// word, in one line naming the spelling that works. The refusal is here and not in the shell: a re-mint under a
/// name still waiting replaces its key, so only the side that holds the keys
/// can tell a second nameless mint from a mint again.
///
/// **The order it refuses in** (kottonllc/kotton#597, 49C): a name kept, then
/// the mint's rule ([`kotton_peer::operator::minted_text`]), then a relay named
/// for a rule, then a nameless mint while one waits. The kept refusal is the one
/// ahead of the mint's rule, and the name it prints is a kept one; every
/// refusal prints a name by [`kotton_wire::note::quoted`], and puts one in a
/// command only where it is one plain word.
pub(crate) fn mint(
    users: &UserRegistry,
    user_id: &str,
    service: OperatedService,
    name: Option<&str>,
    rule: Option<AdmissionRule>,
) -> UserResponse {
    let Some(store) = users.get(user_id) else {
        return refused(format!("user runtime '{user_id}' is not loaded"));
    };
    if let Some(said) = unread_answer(&store) {
        return said;
    }
    let word = service.word();
    let named = name.is_some();
    let name = name.unwrap_or(word);
    // A name kept is answered first, whatever rule a new name is held to now:
    // "you already hold it" stays true however the mint's rule narrows.
    match held(&store) {
        Ok(kept) if kept.iter().any(|c| is(c, service, name)) => {
            return refused(name_kept(word, name))
        }
        Ok(_) => {}
        Err(e) => return refused(format!("the operator credentials kept here do not open: {e:#}")),
    }
    let key = ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng);
    let text = match kotton_peer::operator::minted_text(service, name, &key, rule) {
        Ok(t) => t,
        Err(e) => return refused(format!("{e:#}")),
    };
    // `relay rule <word>` reads the rule of the relay `<word>` or sets the
    // rule `<word>`; a relay named for a rule would be both. Asked after the
    // mint's rule, of a name it has admitted (kottonllc/kotton#597, 49C).
    if service == OperatedService::Relay && is_a_rule(name) {
        return refused(relay_named_for_a_rule(name));
    }
    let mut all = match minted(&store) {
        Ok(all) => all,
        Err(e) => return refused(format!("the keys minted here do not open: {e:#}")),
    };
    if !named && all.iter().any(|t| minted_is(t, service, name)) {
        return refused(name_waiting(word, name));
    }
    all.retain(|t| !minted_is(t, service, name));
    all.push(text);
    if let Err(e) = keep_minted(&store, &all) {
        return refused(format!("could not keep the key: {e:#}"));
    }
    tracing::info!(user_id, service = word, name, "minted an operator credential; the service enrols its public half");
    UserResponse::OperatorMinted {
        name: name.to_string(),
        key: hex::encode(key.verifying_key().to_bytes()),
    }
}

/// The rules' words, as `relay rule` takes them.
const RULE_WORDS: &str = "only_my_devices, people_i_invite and anyone";

/// Whether `name` is a rule's word — as the credential and `relay rule` spell
/// it, or as the window prints it, with hyphens — which no relay is named.
fn is_a_rule(name: &str) -> bool {
    kotton_peer::operator::parse_rule(&name.replace('-', "_")).is_ok()
}

/// Each key minted here and not yet completed, by its name, its service and
/// its public half, in the order they were minted — what a bare `mint` lists. The
/// minted text holds the secret; only the `key=` line, the public half
/// [`kotton_peer::operator::minted_text`] writes beside it, is read out. A
/// text of the refused first form is not one waiting: [`drop_unread`] drops it.
pub(crate) fn mints(users: &UserRegistry, user_id: &str) -> UserResponse {
    let Some(store) = users.get(user_id) else {
        return refused(format!("user runtime '{user_id}' is not loaded"));
    };
    if let Some(said) = unread_answer(&store) {
        return said;
    }
    match minted(&store) {
        Ok(all) => UserResponse::OperatorMints { mints: all.iter().filter_map(|t| waiting(t)).collect() },
        Err(e) => refused(format!("the keys minted here do not open: {e:#}")),
    }
}

/// The name of each instance of `service` this person operates, in the order
/// its credential was kept — what an operating verb typed with no name reads,
/// once, to be said to the one there is, and to be refused with the list where
/// there are several (`UserRequest::OperatorHeld`). Names only. A credential
/// that does not read is dropped and said first, as by every verb
/// ([`unread_answer`]).
pub(crate) fn held_of(users: &UserRegistry, user_id: &str, service: OperatedService) -> UserResponse {
    let Some(store) = users.get(user_id) else {
        return refused(format!("user runtime '{user_id}' is not loaded"));
    };
    if let Some(said) = unread_answer(&store) {
        return said;
    }
    match held(&store) {
        Ok(kept) => UserResponse::OperatorHeld {
            names: kept.into_iter().filter(|c| c.service() == service).map(|c| c.name).collect(),
        },
        Err(e) => refused(format!("the operator credentials kept here do not open: {e:#}")),
    }
}

/// What an instance said when it was asked, as its operator, whether it stands
/// a key: before its credential is forgotten ([`ask_as_operator`]), and, for a
/// vault, before a line's credential is kept ([`held_by_the_vaults_answer`]).
#[derive(Debug, PartialEq, Eq)]
enum Asked {
    /// It answered as its operator under this key: it stands the key still.
    Stands,
    /// It answered under its own key, and did not say whether it stands this
    /// one: why.
    Unsure(String),
    /// It answered under its own key, and said in so many words that this key
    /// is not one of its operators — revoked there, or never enrolled there.
    Answered,
    /// A relay answered not admitted under its own key, which says one of two
    /// things and not which: this key is not one of its operators, or the
    /// relay is of a build before an operator's ask.
    NotAdmitted,
    /// Nothing answered as that instance within the bound: nothing at its
    /// address, or another key there. A host started over.
    Silent,
}

/// Ask the instance `credential` operates, as its operator, whether it still
/// stands the credential's key — what [`forget`] refuses on. A relay is asked
/// its rule under the credential's key, in a channel completed under the key
/// the credential holds for it; a credential that holds none says nothing to
/// it, and that is nothing answered. A vault is dialled pinned to its own key,
/// at its address or the relay this desktop told it to stand at, and asked the
/// operator's read. Each step is bounded ([`WITHIN`]); a step that is not
/// answered is not taken as an answer, and what each answer is, is
/// [`relay_said`]'s and [`vault_said`]'s to say.
async fn ask_as_operator(runtime: &DeviceRuntime, users: &UserRegistry, store: &UserStore, credential: &OperatorCredential) -> Asked {
    match &credential.operates {
        Operates::Relay { url, key, .. } => {
            // A device that holds no key for a relay says nothing to it as its operator.
            let Some(key) = key else { return Asked::Silent };
            let said = tokio::time::timeout(
                WITHIN,
                kotton_net::rendezvous::say_as_operator(url, key, &credential.key, &OperatorSays::Read, owed_reads(users, store)),
            )
            .await;
            relay_said(said.ok())
        }
        Operates::Vault { vault, .. } => {
            let told = stands_of(store, vault);
            let reach = told.as_ref().and_then(|t| t.relays.first()).map(|r| r.hint.as_str());
            let Ok(node) = credential.vault_node(reach) else { return Asked::Silent };
            let dialer = credential.dialer(store.user_id(), Arc::clone(runtime.reachability()), Arc::clone(runtime.event_bus()));
            // A dial the vault refused under its own key is its answer about this
            // key ([`vault_said`]). Any other failed dial does not say whether nothing
            // answered or something answered under another key; neither is the vault
            // this key operates.
            let conn = match tokio::time::timeout(WITHIN, dialer.connect(node, "")).await {
                Ok(Ok(conn)) => conn,
                Ok(Err(e)) if kotton_peer::refused_this_key(&e) => return vault_said(Some(Err(e))),
                Ok(Err(_)) | Err(_) => return Asked::Silent,
            };
            // The dial proved the vault's key. Whether it stands this one is its
            // answer to the operator's read.
            vault_said(tokio::time::timeout(WITHIN, conn.send_to_vault(&VaultPeerRequest::Tenants)).await.ok())
        }
    }
}

/// What a relay's answer to its rule, asked under the credential's key in a
/// channel completed under the relay's key, says of that key — `said` is
/// `None` when it gave none within the bound. The rule, answered to a read,
/// is the relay's word that the key is one of its operators, and the one check
/// of that: the key stands. Any other answer to a read is not the rule, and
/// says nothing either way. Not admitted is the relay's own
/// word, and says one of two things it does not tell apart ([`Asked::NotAdmitted`]).
/// A channel that completed and ended with no answer says nothing either way,
/// and is unsure. A machine that completed no channel under the key held is
/// not the relay, and nothing answered as the instance.
fn relay_said(said: Option<Result<OperatorAnswer, kotton_net::rendezvous::RendezvousError>>) -> Asked {
    use kotton_net::rendezvous::RendezvousError;
    match said {
        Some(Ok(OperatorAnswer::Rule(_))) => Asked::Stands,
        Some(Ok(_)) => Asked::Unsure("the relay answered the read as a set is answered, and not with the rule".into()),
        Some(Err(RendezvousError::NotAdmitted)) => Asked::NotAdmitted,
        Some(Err(RendezvousError::NotTheRelay(_))) => Asked::Silent,
        Some(Err(e @ (RendezvousError::NoAnswer { .. } | RendezvousError::NotRecorded))) => Asked::Unsure(format!("{e}")),
        None => Asked::Unsure(format!("no answer as its operator within {}s", WITHIN.as_secs())),
    }
}

/// What a vault's answer to the operator's read, on a connection pinned to its
/// key, says of the credential's key — `said` is `None` when it gave none
/// within the bound. The read answered is the key standing. The vault refusing
/// the key at the handshake, under keys only it holds
/// ([`kotton_peer::refused_this_key`]: its ask for events, sealed in the
/// handshake's channel, when the dial had none to offer), is the
/// key not standing there: a vault admits no key it does not hold past its
/// handshake, so that refusal is its whole answer. A wire that dropped, a
/// connection cut by whatever stands between, an answer of any other kind or
/// none says nothing about the key. The vault's `Error` is said as data, to a
/// bounded length ([`kotton_wire::note::quoted_cut`]; how another node's text
/// is printed), and any other answer by its name and no field of it
/// ([`kotton_wire::ipc::unasked`]).
fn vault_said(said: Option<anyhow::Result<UserResponse>>) -> Asked {
    match said {
        Some(Ok(UserResponse::VaultTenants { .. })) => Asked::Stands,
        Some(Err(e)) if kotton_peer::refused_this_key(&e) => Asked::Answered,
        Some(Err(e)) => Asked::Unsure(format!("{e:#}")),
        Some(Ok(UserResponse::Error { message })) => Asked::Unsure(format!("the vault answered: {}", kotton_wire::note::quoted_cut(&message))),
        Some(Ok(other)) => Asked::Unsure(format!("the vault answered {}", kotton_wire::ipc::unasked(&other))),
        None => Asked::Unsure(format!("no answer as its operator within {}s", WITHIN.as_secs())),
    }
}

/// `relay forget [<r>]`, `vault forget [<v>]` (`UserRequest::OperatorForget`):
/// forget the credential this person keeps for the `service` called `name`,
/// once its instance no longer stands the key. The instance is asked first
/// ([`ask_as_operator`]); one that answers as this key's instance is not
/// forgotten, and the refusal says to destroy it or revoke the key there, with
/// the revoke. Otherwise everything kept for it is dropped ([`drop_credential`])
/// and the answer says whether the instance answered, with the key's public
/// half for the revoke at one that may still run. A name not held is refused.
pub(crate) async fn forget(runtime: &DeviceRuntime, users: &UserRegistry, user_id: &str, service: OperatedService, name: &str) -> UserResponse {
    let Some(store) = users.get(user_id) else {
        return refused(format!("user runtime '{user_id}' is not loaded"));
    };
    if let Some(said) = unread_answer(&store) {
        return said;
    }
    let word = service.word();
    let credential = match held(&store) {
        Ok(kept) => match kept.into_iter().find(|c| is(c, service, name)) {
            Some(c) => c,
            None => {
                return refused(format!(
                    "this desktop holds no operator credential for the {word} {name_quoted}, so there is nothing to forget", name_quoted = kotton_wire::note::quoted(name)
                ))
            }
        },
        Err(e) => return refused(format!("the operator credentials kept here do not open: {e:#}")),
    };
    let key = hex::encode(credential.key.verifying_key().to_bytes());
    let revoke = revoke_at(service, &key);
    let (answered, not_admitted) = match ask_as_operator(runtime, users, &store, &credential).await {
        Asked::Stands => {
            return refused(forget_refused_running(word, name, &revoke))
        }
        Asked::Unsure(why) => {
            return refused(forget_refused_unsure(word, name, &why, &revoke))
        }
        Asked::Answered => (true, false),
        // The relay's own word, which says one of two things and not which: the
        // forget goes ahead, and the answer says both, with the revoke for the one
        // in which the key is still enrolled there.
        Asked::NotAdmitted => (false, true),
        Asked::Silent => (false, false),
    };
    let dropped = {
        let _one = one_at_a_time(&store).await;
        drop_credential(runtime, &store, &credential)
    };
    let drops_no_longer_owed = match dropped {
        Ok(n) => n,
        Err(e) => return refused(format!("the {word} {name_quoted} was not forgotten: {e:#}", name_quoted = kotton_wire::note::quoted(name))),
    };
    tracing::info!(
        user_id,
        service = word,
        name,
        answered,
        not_admitted,
        drops_no_longer_owed,
        "forgot an operator credential whose instance no longer stands its key, and no drop waits for a rotation under it"
    );
    UserResponse::OperatorForgotten { name: name.to_string(), service, key, answered, not_admitted }
}

/// Drop everything this desktop keeps for `credential`, as if it had never
/// been enrolled: the credential; a key minted under its name and not yet
/// completed; a vault's record of where it was told to stand, and the drops
/// at it that wait for a rotation ([`DROPS`]); a relay's part of every waiting
/// drop; and a relay's
/// two admission keys, which this device stops holding at once — what
/// [`present_kept_keys`] would hold after a restart, keeping a relay invite's
/// key the person stood here with. Nothing another record names is touched:
/// a vault told to stand at a relay forgotten keeps that record, which
/// `vault stand` then answers as a relay no longer held.
///
/// **Everything is read before anything is written**, and the credential is
/// written last, so a write that fails leaves the credential kept and the
/// forget can be said again. Answers how many waiting drops it cleared or
/// owed one relay fewer; the caller holds [`one_at_a_time`].
fn drop_credential(runtime: &DeviceRuntime, store: &UserStore, credential: &OperatorCredential) -> anyhow::Result<usize> {
    let service = credential.service();
    let name = credential.name.as_str();
    let relay = relay_key(credential);
    let vault = vault_key(credential);
    let kept: Vec<String> = match kotton_store::runtime::private::read(store, KEPT)? {
        Some(bytes) => serde_json::from_slice(&bytes)?,
        None => Vec::new(),
    };
    let waiting = minted(store)?;
    let keys = relay.map(|_| kept_keys(store)).transpose()?;
    let invited = relay.map(|_| kept_invited(store)).transpose()?;
    let told = vault.map(|_| stands(store)).transpose()?;
    let drops = waiting_drops(store)?;
    let ended = relay.map(|_| ended_unrotated(store)).transpose()?;
    // Read here with the rest, so a record that does not open is refused before
    // anything is written; cleared below by its own locked read-then-write.
    relay.map(|_| reads_owed(store)).transpose()?;

    // The drops waiting at a vault forgotten go with it; a relay forgotten
    // is owed nothing by any drop, and a drop left owed nothing is cleared.
    let mut rest_drops = drops.clone();
    if let Some(v) = vault {
        rest_drops.retain(|d| d.vault != hex::encode(v));
    }
    if let Some(id) = relay {
        without_relay(&mut rest_drops, &id);
    }
    let drops_touched = drops.iter().filter(|d| !rest_drops.contains(d)).count();
    if rest_drops != drops {
        keep_waiting_drops(store, &rest_drops)?;
    }
    // Nor is a drop that ended unrotated said of a relay forgotten: nothing
    // here could rotate it.
    if let (Some(id), Some(ended)) = (relay, ended) {
        let rest: Vec<EndedAt> = ended.iter().filter(|e| relay_id(Some(&e.key)) != Some(id)).cloned().collect();
        if rest != ended {
            keep_ended(store, &rest)?;
        }
    }
    if let (Some(id), Some(mut all)) = (relay, keys) {
        all.retain(|k| k.relay() != Some(id));
        keep_keys(store, &all)?;
        // Nothing here speaks to it as its operator again: no read is owed there.
        mark_read_owed(store, &id, false)?;
    }
    if let (Some(v), Some(mut all)) = (vault, told) {
        all.retain(|s| s.vault != hex::encode(v));
        keep_stands(store, &all)?;
    }
    if waiting.iter().any(|t| minted_is(t, service, name)) {
        let rest: Vec<String> = waiting.into_iter().filter(|t| !minted_is(t, service, name)).collect();
        keep_minted(store, &rest)?;
    }
    let rest: Vec<&String> = kept
        .iter()
        .filter(|t| !OperatorCredential::parse(t).is_ok_and(|c| is(&c, service, name)))
        .collect();
    kotton_store::runtime::private::write(store, KEPT, &serde_json::to_vec(&rest)?)?;

    if let Some(id) = relay {
        let keyring = runtime.reachability().relay_keys();
        keyring.release(store.user_id(), &id);
        let theirs = invited
            .unwrap_or_default()
            .into_iter()
            .find(|k| relay_id(Some(&k.key)) == Some(id))
            .and_then(|k| Some((AdmissionKey::parse(&k.invited)?, k.opens.as_deref().and_then(AdmissionKey::parse))));
        if let Some((i, opens)) = theirs {
            keyring.hold_invited(store.user_id(), &id, i, opens);
        }
        // The reach note offered this relay's key that opens as its operator's; it
        // offers only what an invite there carried, if anything.
        runtime.reach_changed().notify_one();
    }
    Ok(drops_touched)
}

/// One minted text as [`mints`] lists it: `None` for one of the first form, or
/// one that names no name or no public half.
fn waiting(text: &str) -> Option<kotton_wire::ipc::MintWaiting> {
    if kotton_peer::operator::first_form(text).is_some() {
        return None;
    }
    let (service, name, _) = kotton_peer::operator::service_name_and_secret(text);
    let key = text.lines().map(str::trim).find_map(|l| l.strip_prefix("key="))?;
    Some(kotton_wire::ipc::MintWaiting { name: name?, service, key: key.to_string() })
}

/// Keep a whole `credential` for `user_id`, replacing one for the same service
/// and name — and, when it is a relay's carrying a rule nobody has set there,
/// set that rule at the relay now. A key minted here is not completed here: its
/// instance's line completes it ([`complete`]), and text that holds no secret
/// is refused with the verb that does. The enrol is answered `Ok` whether or
/// not the relay answered: a rule not yet taken stays on the credential and is
/// set the next time this desktop speaks to the relay.
pub(crate) async fn enrol(
    runtime: &DeviceRuntime,
    users: &UserRegistry,
    record_stores: &RecordStores,
    user_id: &str,
    credential: &str,
) -> UserResponse {
    let Some(store) = users.get(user_id) else {
        return refused(format!("user runtime '{user_id}' is not loaded"));
    };
    if let Some(said) = unread_answer(&store) {
        return said;
    }
    let (_, _, whole) = kotton_peer::operator::service_name_and_secret(credential);
    if !whole {
        return refused(NOT_A_WHOLE_CREDENTIAL);
    }
    let mut parsed = match OperatorCredential::parse(credential) {
        Ok(c) => c,
        Err(e) => return refused(format!("{e:#}")),
    };
    // The relay's key, recorded beside its URL. A credential that names one
    // holds the relay to it: a channel under another key at the address is
    // refused. One that names none records none, since nothing an address
    // answers is a relay's key: the enrol is kept, and a relay whose key is
    // held is enrolled by its line.
    if let Operates::Relay { url, key, .. } = &mut parsed.operates {
        let proved = kotton_peer::relay_key::prove_relay(url, key.as_ref()).await;
        match kotton_peer::relay_key::key_to_keep(*key, proved) {
            Ok(k) => *key = k,
            Err(e) => return refused(format!("{e}")),
        }
    }
    keep(runtime, users, record_stores, &store, parsed, None).await
}

/// What a line completes, found before anything is dialled ([`completes`]).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Completes {
    /// The key minted under `name`, as its minted text.
    Key { name: String, text: String },
    /// Several keys of the line's kind wait, and nothing here tells which one
    /// its instance was created for: these are their names.
    Which(Vec<String>),
}

/// Which key this desktop minted a line completes, and under what name — read
/// before anything is dialled or written, from the credentials kept here
/// (`kept`) and the keys minted and waiting (`minted`, the texts [`MINTED`]
/// holds). `chosen` is set only when the person was asked which and answered
/// (`LineToEnrol::mint`); `enrol` takes no name, only the lines an instance
/// printed.
///
/// - **An instance this desktop already operates** — a kept credential pinning
///   the line's key — completes nothing: its line is said again at every
///   start, and pasting it again changes nothing.
/// - **The one key of the line's kind waiting** is the one it completes, and the
///   name is the mint's. Whether the instance was created for that key is the
///   instance's to say, and it says it at the dial ([`held_to_the_line`]): a
///   vault admits the key or refuses it, and a relay answers an operator's read
///   under it or does not admit it.
/// - **Several waiting, and none chosen**: [`Completes::Which`], naming each.
///   A line does not say which key its instance was created for, and trying
///   each at the instance would show it every key waiting here — a join of
///   keys to one operator — so the person is asked, and only then.
/// - **A key chosen** must be one still waiting for the line's kind. One whose
///   credential is already kept is a second instance under a key already
///   kept: one key at two instances joins them, for anyone who sees both, to
///   one operator. The refusal cannot undo that — the instance exists
///   — so it names the remedy: a key of its own for it, enrolled there, and the
///   reused one revoked there.
/// - **No key minted for its kind**: refused in words that name the mint, and,
///   when this desktop keeps a credential of that kind, the reuse it may be.
pub(crate) fn completes(
    kept: &[OperatorCredential],
    minted: &[String],
    chosen: Option<&str>,
    line: &kotton_wire::line::InstanceLine,
) -> Result<Completes, String> {
    let kind = line.kind;
    let word = kind.word();
    if let Some(c) = kept.iter().find(|c| c.service() == kind && instance_key(c) == Some(line.key)) {
        return Err(format!(
            "this desktop already operates the {word} at {} as {} — its line completes nothing more",
            line.hint(),
            kotton_wire::note::quoted(&c.name)
        ));
    }
    let waiting = |n: &str| minted.iter().find(|t| minted_is(t, kind, n)).cloned();
    let names: Vec<String> = minted
        .iter()
        .filter(|t| kotton_peer::operator::first_form(t).is_none())
        .filter_map(|t| match kotton_peer::operator::service_name_and_secret(t) {
            (s, Some(n), _) if s == kind => Some(n),
            _ => None,
        })
        .collect();
    if let Some(name) = chosen {
        if let Some(c) = kept.iter().find(|c| is(c, kind, name)) {
            return Err(reused(c, &line.hint()));
        }
        return waiting(name).map(|text| Completes::Key { name: name.to_string(), text }).ok_or_else(|| {
            format!(
                "this desktop has no key waiting for a {word} called {name_quoted} — the keys waiting for a {word} are: {}",
                if names.is_empty() {
                    "none".to_string()
                } else {
                    names.iter().map(|n| kotton_wire::note::quoted(n)).collect::<Vec<_>>().join(", ")
                }, name_quoted = kotton_wire::note::quoted(name)
            )
        });
    }
    match names.as_slice() {
        [] => match kept.iter().filter(|c| c.service() == kind).collect::<Vec<_>>().as_slice() {
            [c] => Err(none_waiting_and_maybe_reused(c, &line.hint())),
            others => Err(format!(
                "this desktop minted no key waiting for a {word}, so this line completes nothing here. A {word} is \
                 created for a key you mint first: `mint {word}{}`, then paste the line its creation returns.",
                if others.is_empty() { "" } else { " <a new name>" }
            )),
        },
        [one] => Ok(Completes::Key { name: one.clone(), text: waiting(one).expect("listed as waiting") }),
        several => Ok(Completes::Which(several.to_vec())),
    }
}

/// The instance a kept credential pins: a vault's own key, or the key a relay
/// proved.
fn instance_key(c: &OperatorCredential) -> Option<[u8; 32]> {
    match &c.operates {
        Operates::Vault { vault, .. } => Some(*vault),
        Operates::Relay { key, .. } => *key,
    }
}

/// The refusal for a second instance under a key this desktop already keeps,
/// and its remedy at that instance, in the commands each
/// kind's guide types.
fn reused(kept: &OperatorCredential, hint: &str) -> String {
    let word = kept.service().word();
    let name = &kept.name;
    format!(
        "this desktop already keeps the key it minted for the {word} {name_quoted}, and that key operates the {word} it \
         completed; the {word} at {hint} was created for the same key, so one key operates two instances, and anyone \
         who sees both can tell they are one operator's. It is not completed. {}",
        own_key(kept), name_quoted = kotton_wire::note::quoted(name)
    )
}

/// The refusal of a line for which no key of its kind waits, while this
/// desktop operates one instance of that kind (`kept`): the likely cause is
/// that instance's command run again on a second host — one key at two
/// instances — which only the instance could confirm, and asking it
/// would show it the key. So it is said as what it may be, with its remedy.
fn none_waiting_and_maybe_reused(kept: &OperatorCredential, hint: &str) -> String {
    let word = kept.service().word();
    let name = &kept.name;
    format!(
        "this desktop minted no key waiting for a {word}, so this line completes nothing here. If the {word} at {hint} \
         was created with the command printed for the {word} {name_quoted} you operate, one key now operates two \
         instances, and anyone who sees both can tell they are one operator's — {} Otherwise a {word} is created for \
         a key you mint first: `mint {word} <a new name>`, then paste the line its creation returns.",
        own_key(kept), name_quoted = kotton_wire::note::quoted(name)
    )
}

/// The remedy for an instance created for a key `kept` already completed, at
/// that instance, in the commands each kind's guide types.
fn own_key(kept: &OperatorCredential) -> String {
    let word = kept.service().word();
    let key = hex::encode(kept.key.verifying_key().to_bytes());
    let (enrol, revoke) = (enrol_at(kept.service(), "<the new key>"), revoke_at(kept.service(), &key));
    format!(
        "Give it a key of its own: `mint {word} <a new name>`, enrol the key it prints at that {word} (`{enrol}`), \
         revoke the reused key there (`{revoke}`), then `enrol <this line>`."
    )
}

/// `enrol <line> [<line>…]` (`UserRequest::OperatorEnrolLines`): complete each line on its own ([`enrol_one`]) and answer what each came
/// to, in the order given. **Relays first**, whatever order the lines came in:
/// a vault completed after the relay it will stand at is told to stand there
/// at once, so its readout says where it stands; a relay completed after a
/// vault tells every vault told nothing yet ([`after_kept`]), so the end is the
/// same either way, and only the readout would differ.
pub(crate) async fn enrol_lines(
    runtime: &DeviceRuntime,
    users: &UserRegistry,
    record_stores: &RecordStores,
    user_id: &str,
    lines: &[kotton_wire::ipc::LineToEnrol],
) -> UserResponse {
    let Some(store) = users.get(user_id) else {
        return refused(format!("user runtime '{user_id}' is not loaded"));
    };
    if let Some(said) = unread_answer(&store) {
        return said;
    }
    let vault_last = |given: &kotton_wire::ipc::LineToEnrol| {
        kotton_wire::line::InstanceLine::parse(&given.line).is_ok_and(|l| l.kind == OperatedService::Vault)
    };
    let mut order: Vec<usize> = (0..lines.len()).collect();
    order.sort_by_key(|&i| vault_last(&lines[i]));
    let mut came: Vec<Option<kotton_wire::ipc::LineEnrolled>> = vec![None; lines.len()];
    for i in order {
        came[i] = Some(enrol_one(runtime, users, record_stores, &store, &lines[i].line, lines[i].mint.as_deref()).await);
    }
    UserResponse::OperatorEnrolledLines { lines: came.into_iter().flatten().collect() }
}

/// The door's *Enrol* (`landlord.enrol`): one line, told no name, completed
/// as `enrol` completes it ([`enrol_one`]) and answered as the door has always
/// read it — `OperatorEnrolled`, or a refusal. Several keys waiting for the
/// line's kind is a refusal here, naming the terminal's `enrol`, which asks
/// which: the door's sheet does not ask yet.
pub(crate) async fn complete(
    runtime: &DeviceRuntime,
    users: &UserRegistry,
    record_stores: &RecordStores,
    user_id: &str,
    line: &str,
) -> UserResponse {
    let Some(store) = users.get(user_id) else {
        return refused(format!("user runtime '{user_id}' is not loaded"));
    };
    if let Some(said) = unread_answer(&store) {
        return said;
    }
    let one = enrol_one(runtime, users, record_stores, &store, line, None).await;
    match (one.came_to, one.kind) {
        (kotton_wire::ipc::LineCame::Kept { name, unstood, .. }, Some(service)) => {
            UserResponse::OperatorEnrolled { name, service, unstood }
        }
        (kotton_wire::ipc::LineCame::Which { names }, kind) => refused(which_at_the_door(kind, &names)),
        (kotton_wire::ipc::LineCame::Refused { why }, _) => refused(why),
        (kotton_wire::ipc::LineCame::Kept { .. }, None) => refused("a line of no kind was kept — this is a defect"),
    }
}

/// What the door says of a line whose kind has several keys waiting: it does
/// not ask, so it sends the person to the terminal's `enrol`, which does.
pub(crate) fn which_at_the_door(kind: Option<OperatedService>, names: &[String]) -> String {
    let word = kind.map_or("instance", OperatedService::word);
    format!(
        "This desktop has {} keys minted for a {word} and waiting — {} — and a line does not say which one its {word} \
         was created for. Paste it at the terminal's `enrol <line>`, which asks which.",
        names.len(),
        names.iter().map(|n| kotton_wire::note::quoted(n)).collect::<Vec<_>>().join(", ")
    )
}

/// Complete the key this desktop minted from the line its instance printed,
/// and say what it came to with the three readouts: what
/// the line names, whether the instance was reached, whether its key matched.
/// Find the key ([`completes`]) — asking which when several wait, and dialling
/// nothing then — make it a credential pinning the line's key, **hold the
/// instance to that key and to the minted one before anything is kept**
/// ([`held_to_the_line`]), and only then keep it and say what follows: a vault
/// is told where to stand ([`after_kept`]), which hands it the reach set with
/// the relay's *mine* key in it, so a stand-in at the address is never handed
/// it. Another key at the address, a key not admitted, or no answer keeps
/// nothing, and the minted key still waits. `chosen` is the person's answer
/// to which, and nothing else.
async fn enrol_one(
    runtime: &DeviceRuntime,
    users: &UserRegistry,
    record_stores: &RecordStores,
    store: &UserStore,
    given: &str,
    chosen: Option<&str>,
) -> kotton_wire::ipc::LineEnrolled {
    use kotton_wire::ipc::{LineCame, LineEnrolled};
    let line = match kotton_wire::line::InstanceLine::parse(given) {
        Ok(l) => l,
        Err(why) => {
            return LineEnrolled {
                line: given.trim().to_string(),
                kind: None,
                hint: String::new(),
                dialled: false,
                reached: None,
                matched: None,
                came_to: LineCame::Refused { why },
            }
        }
    };
    let readout = |dialled, reached, matched, came_to| LineEnrolled {
        line: line.to_text(),
        kind: Some(line.kind),
        hint: line.hint(),
        dialled,
        reached,
        matched,
        came_to,
    };
    let refused_with = |why: String| readout(false, None, None, LineCame::Refused { why });
    let kept = match held(store) {
        Ok(k) => k,
        Err(e) => return refused_with(format!("the operator credentials kept here do not open: {e:#}")),
    };
    let minted = match minted(store) {
        Ok(m) => m,
        Err(e) => return refused_with(format!("the keys minted here do not open: {e:#}")),
    };
    let (name, key) = match completes(&kept, &minted, chosen, &line) {
        Ok(Completes::Key { name, text }) => (name, text),
        Ok(Completes::Which(names)) => return readout(false, None, None, LineCame::Which { names }),
        Err(why) => return refused_with(why),
    };
    let credential = match kotton_peer::operator::complete_from_line(&key, &line)
        .and_then(|text| OperatorCredential::parse(&text))
    {
        Ok(c) => c,
        Err(e) => return refused_with(format!("{e:#}")),
    };
    if let Err(not) = held_to_the_line(runtime, store.user_id(), owed_reads(users, store), &credential, &line, chosen.is_some()).await {
        return readout(true, not.reached, not.matched_not.then_some(false), LineCame::Refused { why: not.why });
    }
    let service = credential.service();
    let untold = if service == OperatedService::Relay { untold_vaults(store) } else { Vec::new() };
    match keep(runtime, users, record_stores, store, credential, Some(&name)).await {
        UserResponse::OperatorEnrolled { name, unstood, .. } => {
            let only = held(store).map(|k| k.iter().filter(|c| c.service() == service).count() == 1).unwrap_or(false);
            let stood = now_told(store, untold);
            readout(true, Some(true), Some(true), LineCame::Kept { name, only, unstood, stood })
        }
        other => readout(true, Some(true), Some(true), LineCame::Refused { why: kept_and_answered(&other) }),
    }
}

/// Why a line [`keep`] answered with anything but the credential kept is
/// refused: `keep`'s `Error` as written, for every refusal it gives is this
/// daemon's own sentence, and any other answer by its name and no field of it
/// ([`kotton_wire::ipc::unasked`]; an answer not asked for is said by its
/// name, never by its fields).
fn kept_and_answered(answer: &UserResponse) -> String {
    match answer {
        UserResponse::Error { message } => message.clone(),
        other => format!("kept, and answered {}", kotton_wire::ipc::unasked(other)),
    }
}

/// The vaults this desktop operates and has told nothing yet, by name and
/// key: the ones a relay's enrol tells to stand there ([`tell_the_untold`]).
fn untold_vaults(store: &UserStore) -> Vec<(String, [u8; 32])> {
    held(store)
        .unwrap_or_default()
        .iter()
        .filter_map(|c| vault_key(c).map(|v| (c.name.clone(), v)))
        .filter(|(_, v)| stands_of(store, v).is_none())
        .collect()
}

/// Which of `untold` this desktop's record now says it told where to stand:
/// the vaults a relay's enrol stood, read from the record the telling wrote
/// ([`tell`]), so a vault that did not take the set is not among them.
fn now_told(store: &UserStore, untold: Vec<(String, [u8; 32])>) -> Vec<String> {
    untold.into_iter().filter(|(_, v)| stands_of(store, v).is_some()).map(|(name, _)| name).collect()
}

/// Why an instance was not held to its line, with what is known of the two
/// readouts: whether anything answered at the address (`None`: cannot be
/// told), and whether it answered under another key or refused the minted one.
#[derive(Debug)]
struct NotHeld {
    reached: Option<bool>,
    matched_not: bool,
    why: String,
}

/// Hold the instance at the line's address to the line's key and to the key [`completes`] found, before anything is kept. Each kind
/// proves its own key and then answers as its operator under the minted one:
/// a relay completes its channel under its key and answers an operator's read
/// of its rule, asked in a channel completed under that key; a vault answers the operator dial,
/// whose handshake is pinned to its key, and then the operator's read. Either
/// answer is the instance saying it was created for that key, or has it
/// enrolled at its terminal. It is shown no other key. So a line completed
/// under the wrong key — a wrong answer to *which* — keeps nothing and spends
/// no mint, and a relay's key enrolled at its terminal comes before the
/// desktop's `enrol`, as the guides order it. `Err` is why not; nothing has
/// been sent but the dial and that read.
async fn held_to_the_line(
    runtime: &DeviceRuntime,
    operator: &str,
    owed: Arc<dyn kotton_net::rendezvous::OwedReads>,
    credential: &OperatorCredential,
    line: &kotton_wire::line::InstanceLine,
    chosen: bool,
) -> Result<(), NotHeld> {
    let kept_nothing = "nothing is kept, and nothing was told to it";
    let word = line.kind.word();
    let name = &credential.name;
    match &credential.operates {
        Operates::Relay { url, .. } => {
            use kotton_peer::relay_key::RelayKeyError;
            match kotton_peer::relay_key::prove_relay(url, Some(&line.key)).await {
                Ok(_) => {}
                Err(e @ RelayKeyError::NoChannel { .. }) => {
                    return Err(NotHeld { reached: Some(false), matched_not: false, why: format!("{e} — {kept_nothing}") })
                }
                Err(e) => return Err(NotHeld { reached: Some(true), matched_not: true, why: format!("{e} — {kept_nothing}") }),
            }
            // The relay's channel completed under its key. Whether it stands the
            // minted one is its answer to an operator's ask, made under that key in
            // a channel completed under the relay's: the same read `relay rule`
            // makes, and nothing set.
            let said = tokio::time::timeout(
                WITHIN,
                kotton_net::rendezvous::say_as_operator(url, &line.key, &credential.key, &OperatorSays::Read, owed),
            )
            .await;
            held_at_the_relays_door(credential, line, chosen, said.ok())
        }
        Operates::Vault { .. } => {
            let dialer = credential.dialer(operator, Arc::clone(runtime.reachability()), Arc::clone(runtime.event_bus()));
            let node = credential
                .vault_node(None)
                .map_err(|e| NotHeld { reached: None, matched_not: false, why: format!("{e:#}") })?;
            let conn = match tokio::time::timeout(WITHIN, dialer.connect(node, "")).await {
                Ok(Ok(conn)) => conn,
                // The vault refused the minted key at its handshake, under its own
                // key: its answer, read as the operator's read is.
                Ok(Err(e)) if kotton_peer::refused_this_key(&e) => {
                    return held_by_the_vaults_answer(credential, line, Some(Err(e)))
                }
                // Any other failed dial does not say whether nothing answered or
                // something answered under another key.
                Ok(Err(e)) => return Err(NotHeld {
                    reached: None,
                    matched_not: false,
                    why: format!(
                        "the vault at {} did not answer under the key its line names, admitting the key minted for the \
                         {word} {name_quoted}: {e:#} — {kept_nothing}",
                        line.hint(), name_quoted = kotton_wire::note::quoted(name)
                    ),
                }),
                Err(_) => {
                    return Err(NotHeld {
                        reached: Some(false),
                        matched_not: false,
                        why: format!("the vault at {} did not answer within {}s — {kept_nothing}", line.hint(), WITHIN.as_secs()),
                    })
                }
            };
            // The dial proved the vault's key; whether it admits the minted
            // one is not settled by the dial returning — the client's half of
            // the handshake ends before the vault has read this key, and a
            // vault that refuses it closes the connection after. So it is
            // asked the operator's own read, `vault people`, and what its
            // answer says of the key is [`held_by_the_vaults_answer`]'s to
            // say. Nothing is said to a vault that does not stand it.
            let said = tokio::time::timeout(WITHIN, conn.send_to_vault(&VaultPeerRequest::Tenants)).await;
            held_by_the_vaults_answer(credential, line, said.ok())
        }
    }
}

/// What a relay that proved its line's key said to an operator's read, asked
/// under the key minted for `credential` ([`held_to_the_line`]) — `chosen` is
/// whether the person named that key among several waiting, and `said` is
/// `None` when it gave no answer within the bound. The rule, answered to a
/// read, is the relay's word that the key is one of its operators, and the
/// one check of that: the relay stands the key, and it is held. Any other
/// answer to a read is not the rule, and keeps nothing.
///
/// Not admitted is the relay's own word, under its key, and it says one of two
/// things and not which: this key is not one of its operators, or the relay is
/// of a build before an operator's ask. So `matched` is not told, and nothing
/// is kept, which is the side that costs a second `enrol` and never a wrong
/// credential; both are said, with what mends each ([`relay_did_not_admit_the_line`]).
/// A channel that ended with no answer, or none within the bound, does not
/// say whether it stands the key either, and keeps nothing.
fn held_at_the_relays_door(
    credential: &OperatorCredential,
    line: &kotton_wire::line::InstanceLine,
    chosen: bool,
    said: Option<Result<OperatorAnswer, kotton_net::rendezvous::RendezvousError>>,
) -> Result<(), NotHeld> {
    use kotton_net::rendezvous::RendezvousError;
    let (hint, name) = (&line.hint(), &credential.name);
    let kept_nothing = KEPT_NOTHING;
    match said {
        Some(Ok(OperatorAnswer::Rule(_))) => Ok(()),
        Some(Ok(_)) => Err(NotHeld {
            reached: Some(true),
            matched_not: false,
            why: format!(
                "the relay at {hint} proved the key its line names and answered the read made under the key minted \
                 for the relay {name_quoted} as a set is answered, and not with the rule — {kept_nothing}", name_quoted = kotton_wire::note::quoted(name)
            ),
        }),
        Some(Err(RendezvousError::NotAdmitted)) => {
            Err(NotHeld {
                reached: Some(true),
                matched_not: false,
                why: relay_did_not_admit_the_line(hint, name, &hex::encode(credential.key.verifying_key().to_bytes()), chosen),
            })
        }
        Some(Err(e)) => Err(NotHeld {
            reached: Some(true),
            matched_not: false,
            why: format!(
                "the relay at {hint} proved the key its line names and did not answer as its operator under the key \
                 minted for the relay {name_quoted} ({e}) — {kept_nothing}", name_quoted = kotton_wire::note::quoted(name)
            ),
        }),
        None => Err(NotHeld {
            reached: Some(true),
            matched_not: false,
            why: format!(
                "the relay at {hint} proved the key its line names and did not answer as its operator within {}s — \
                 {kept_nothing}",
                WITHIN.as_secs()
            ),
        }),
    }
}

/// What a vault that proved its line's key said to the operator's read, asked
/// under the key minted for `credential` ([`held_to_the_line`]) — `said` is
/// `None` when it gave no answer within the bound. What the answer says of the
/// key is [`vault_said`]'s, the reading `forget` makes of the same read, so
/// `matched` means for a vault what it means for a relay: the instance's own
/// words, and nothing else's.
///
/// The read answered is the vault standing the key as its operator: it is
/// held. The vault refusing the key at its handshake
/// ([`kotton_peer::refused_this_key`]), under keys only it holds, is the
/// vault saying it was not created for that key: `matched` is `false`, and
/// nothing is kept. A wire that dropped, a
/// connection cut by whatever stands between, an answer of any other kind, or
/// none does not say whether it stands the key: `matched` is not told, and
/// nothing is kept, which is the side that costs a second `enrol` and never a
/// wrong credential.
fn held_by_the_vaults_answer(
    credential: &OperatorCredential,
    line: &kotton_wire::line::InstanceLine,
    said: Option<anyhow::Result<UserResponse>>,
) -> Result<(), NotHeld> {
    let (hint, word, name) = (&line.hint(), line.kind.word(), &credential.name);
    let kept_nothing = "nothing is kept, and nothing was told to it";
    let presented = match &said {
        Some(Err(e)) => format!("{e:#}"),
        _ => String::new(),
    };
    let not_told = |why: String| NotHeld {
        reached: Some(true),
        matched_not: false,
        why: format!(
            "the vault at {hint} proved the key its line names and did not answer as its operator under the key \
             minted for the {word} {name_quoted} ({why}) — {kept_nothing}, and the key still waits", name_quoted = kotton_wire::note::quoted(name)
        ),
    };
    if said.is_none() {
        return Err(NotHeld {
            reached: Some(true),
            matched_not: false,
            why: format!(
                "the vault at {hint} proved its key and did not answer as its operator within {}s — {kept_nothing}",
                WITHIN.as_secs()
            ),
        });
    }
    match vault_said(said) {
        Asked::Stands => Ok(()),
        Asked::Answered => Err(NotHeld {
            reached: Some(true),
            matched_not: true,
            why: format!(
                "the vault at {hint} proved the key its line names and refused the key minted for the {word} {name_quoted}: \
                 {presented} — it was not created for that key; {kept_nothing}, and the key still waits", name_quoted = kotton_wire::note::quoted(name)
            ),
        }),
        Asked::Unsure(why) => Err(not_told(why)),
        // A vault's answer is never a relay's not admitted.
        Asked::Silent | Asked::NotAdmitted => Err(not_told("nothing answered".into())),
    }
}

/// Keep `parsed`, replacing a credential for the same service and name; drop
/// the minted key `completing` names, when it completed one; and do what
/// follows a credential kept ([`after_kept`]).
async fn keep(
    runtime: &DeviceRuntime,
    users: &UserRegistry,
    record_stores: &RecordStores,
    store: &UserStore,
    mut parsed: OperatorCredential,
    completing: Option<&str>,
) -> UserResponse {
    let mut kept = match held(store) {
        Ok(k) => k,
        Err(e) => return refused(format!("the operator credentials already kept do not open: {e:#}")),
    };
    let service = parsed.service();
    let name = parsed.name.clone();
    kept.retain(|c| !is(c, service, &name));
    tracing::info!(user_id = store.user_id(), service = service.word(), name, "kept an operator credential");
    // The mint's answer is the *first* rule, and only that: a relay this
    // person has set a rule on before keeps the rule they set there, and
    // enrolling it again does not undo it.
    if let Operates::Relay { key: Some(relay), rule, .. } = &mut parsed.operates {
        let set_before = kept_keys(store).map(|k| k.iter().any(|k| k.relay() == Some(*relay))).unwrap_or(false);
        if set_before {
            *rule = None;
        }
    }
    let pending = matches!(parsed.operates, Operates::Relay { rule: Some(_), .. });
    kept.push(parsed.clone());
    if let Err(e) = keep_credentials(store, &kept) {
        return refused(format!("could not keep the operator credential: {e:#}"));
    }
    if let Some(name) = completing {
        if let Err(e) = spend_minted(store, service, name) {
            tracing::warn!(error = %e, name, "the credential is kept, and its minted key is still listed as waiting");
        }
    }
    let told = after_kept(runtime, users, record_stores, store, &parsed, pending).await;
    kept_answer(name, service, told)
}

/// Drop the key minted for `service` and `name` from those waiting, once the
/// credential it completed is kept: it is no longer one a bare `mint` lists.
fn spend_minted(store: &UserStore, service: OperatedService, name: &str) -> anyhow::Result<()> {
    let mut all = minted(store)?;
    all.retain(|t| !minted_is(t, service, name));
    keep_minted(store, &all)
}

/// The answer once a credential is kept: kept, and, when [`after_kept`] could
/// not tell the vault where to stand, why not. Never a refusal: the service
/// enrolled this desktop's key and the credential is sealed here, so an error
/// would send the person to enrol a key already taken. The remedy is `vault stand <v>`
/// (`OperatorVerb::Stand`), which the shell names beside the reason.
fn kept_answer(name: String, service: OperatedService, told: Result<(), Unstood>) -> UserResponse {
    let unstood = told.err();
    if let Some(why) = &unstood {
        tracing::warn!(name, cause = ?why.why, %why, "the credential is kept, and the vault was not told where to stand");
    }
    UserResponse::OperatorEnrolled { name, service, unstood }
}

/// Every relay this desktop operates, by the key its credential recorded, in
/// the order the credentials were kept. A relay whose credential recorded no
/// key — one that showed none when it was enrolled — cannot be named, and is
/// not in it.
fn operated_relays(store: &UserStore) -> Vec<RelayId> {
    held(store).unwrap_or_default().iter().filter_map(relay_key).collect()
}

/// Tell every vault this desktop operates and has told nothing yet to stand at
/// the relay it operates, when it operates exactly one. With more than one,
/// where each stands is the person's to say ([`stand_as_told`] asks), so a
/// second relay operated tells nobody. A vault that does not answer is said in
/// the log and told by `vault stand <v>` ([`stand`]).
async fn tell_the_untold(net: &impl Wire, store: &UserStore) {
    let relays = operated_relays(store);
    if relays.len() != 1 {
        return;
    }
    for vault in held(store).unwrap_or_default() {
        let Some(v) = vault_key(&vault) else { continue };
        if stands_of(store, &v).is_some() {
            continue;
        }
        if let Err(e) = tell(net, store, &vault, &relays).await {
            tracing::warn!(vault = %vault.name, error = %e, "a vault this desktop operates was not told where to stand");
        }
    }
}

/// A telling that did not happen for a cause `vault stand` answers.
fn not_told(reason: String) -> Unstood {
    Unstood { why: UnstoodWhy::NotTold, reason, relays: Vec::new() }
}

/// Whether the vault called `name` took its reach set — `said` is `None` when
/// it gave no answer within the bound. The vault's `Error` is said as data, to
/// a bounded length ([`kotton_wire::note::quoted_cut`]; how another node's text
/// is printed), and any answer but `Ok` by its name and no field of it
/// ([`kotton_wire::ipc::unasked`]).
fn reach_taken(name: &str, said: Option<anyhow::Result<UserResponse>>) -> Result<(), Unstood> {
    match said {
        Some(Ok(UserResponse::Ok)) => Ok(()),
        Some(Ok(UserResponse::Error { message })) => {
            Err(not_told(format!("the vault {name_quoted} refused: {}", kotton_wire::note::quoted_cut(&message), name_quoted = kotton_wire::note::quoted(name))))
        }
        Some(Ok(other)) => Err(not_told(format!(
            "the vault {name_quoted} answered {} where it was told its reach set",
            kotton_wire::ipc::unasked(&other), name_quoted = kotton_wire::note::quoted(name)
        ))),
        Some(Err(e)) => Err(not_told(format!("the vault {name_quoted} could not be reached: {e:#}", name_quoted = kotton_wire::note::quoted(name)))),
        None => Err(not_told(format!("the vault {name_quoted} did not answer within {}s", WITHIN.as_secs(), name_quoted = kotton_wire::note::quoted(name)))),
    }
}

/// Tell the vault `vault` its whole reach set — `relays`, each by its key, as
/// this desktop operates it: the URL its credential holds as the hint, and the
/// admission keys kept for it — and record what was told, dated. A relay in
/// `relays` this desktop no longer operates is left out, and a set left with
/// none is not sent. Answers why not when nothing was sent or the vault did not
/// take it.
async fn tell(net: &impl Wire, store: &UserStore, vault: &OperatorCredential, relays: &[RelayId]) -> Result<(), Unstood> {
    let v = vault_key(vault).ok_or_else(|| not_told(format!("{} is a relay's credential", kotton_wire::note::quoted(&vault.name))))?;
    let kept = held(store).map_err(|e| not_told(format!("the operator credentials kept here do not open: {e:#}")))?;
    let keys = kept_keys(store).map_err(|e| not_told(format!("the relay keys kept here do not open: {e:#}")))?;
    let mut set = Vec::new();
    let mut told = Vec::new();
    for relay in relays {
        let Some(Operates::Relay { url, .. }) =
            kept.iter().find(|c| relay_key(c) == Some(*relay)).map(|c| &c.operates)
        else {
            continue;
        };
        let held = keys.iter().find(|k| k.relay() == Some(*relay));
        set.push(kotton_wire::rendezvous::Stand {
            key: hex::encode(relay),
            hint: url.clone(),
            mine: held.map(|k| SecretText::new(k.mine.clone())),
            // The key that opens, to hand its tenants: never *invited*, which stands.
            opens: held.and_then(RelayKeys::opens).map(|k| SecretText::new(k.to_text())),
        });
        told.push(Stood { key: hex::encode(relay), hint: url.clone() });
    }
    // A set with no relay in it is not a telling — a vault told it would stand
    // nowhere — so it is said, never answered `Ok`: the one check for both
    // causes, which differ in what the person can do, so the cause is data
    // (`UnstoodWhy`) the shell names the act by. Either this desktop operates
    // no relay, or every relay the vault was told of is one it no longer
    // operates (its credential gone, or its name re-enrolled under another
    // key). Within the second, each relay has its own state: a relay this
    // desktop holds may sit at an address the vault was told, under another
    // key. A relay is its key, so that is a relay rebuilt or replaced, and
    // standing the vault there would be a move — "hold that relay again" would
    // record the key it already holds and be refused here again. The cause is
    // the act the person can take today: `RelaysNotHeld` while any relay can be
    // held again, `Moved` only when every one moved. A move is `vault move` or
    // the door's *Move…*, not a verb yet, and this does not perform one:
    // moving a vault is an act the person takes, never a side effect of a
    // telling.
    if set.is_empty() {
        let name = &vault.name;
        return Err(if relays.is_empty() {
            Unstood {
                why: UnstoodWhy::NoRelay,
                reason: format!("this desktop operates no relay to tell the vault {name_quoted} of", name_quoted = kotton_wire::note::quoted(name)),
                relays: Vec::new(),
            }
        } else {
            // Each relay the vault was told of, by what stands between it and
            // this desktop. Its address is compared as every relay address is
            // (`same_relay_address`), and only to ask *where*: the key says
            // whether the relay there is the one told.
            let recorded: Vec<Stood> = stands_of(store, &v).map(|t| t.relays).unwrap_or_default();
            let relays: Vec<UnstoodRelay> = recorded
                .into_iter()
                .map(|r| {
                    let there = kept.iter().find(|c| {
                        matches!(&c.operates, Operates::Relay { url, key: Some(k), .. }
                            if kotton_schemas::membership::same_relay_address(url, &r.hint) && hex::encode(k) != r.key)
                    });
                    match there {
                        Some(c) => UnstoodRelay { hint: r.hint, state: UnstoodRelayState::Moved, name: Some(c.name.clone()) },
                        None => UnstoodRelay { hint: r.hint, state: UnstoodRelayState::NotHeld, name: None },
                    }
                })
                .collect();
            let hints = |state: UnstoodRelayState| -> Vec<&str> {
                relays.iter().filter(|r| r.state == state).map(|r| r.hint.as_str()).collect()
            };
            let (again, moved) = (hints(UnstoodRelayState::NotHeld), hints(UnstoodRelayState::Moved));
            // Holding a relay again leads: it stands the vault where it was
            // told, and a move changes where that is, which is a larger act.
            let (why, reason) = if again.is_empty() {
                (
                    UnstoodWhy::Moved,
                    format!(
                        "the relay at {} answers under another key than the one the vault {name_quoted} was told to stand at",
                        moved.join(", "), name_quoted = kotton_wire::note::quoted(name)
                    ),
                )
            } else {
                let mut reason = format!(
                    "none of the relays the vault {name_quoted} was told to stand at ({}) is one this desktop operates now",
                    relays.iter().map(|r| r.hint.as_str()).collect::<Vec<_>>().join(", "), name_quoted = kotton_wire::note::quoted(name)
                );
                if !moved.is_empty() {
                    reason.push_str(&format!("; the relay at {} answers under another key", moved.join(", ")));
                }
                (UnstoodWhy::RelaysNotHeld, reason)
            };
            Unstood { why, reason, relays }
        });
    }
    let before = stands_of(store, &v);
    let reach = before.as_ref().and_then(|b| b.relays.first()).map(|r| r.hint.as_str());
    let request = vec![VaultPeerRequest::StandAt { relays: set }];
    reach_taken(&vault.name, tokio::time::timeout(WITHIN, net.vault(store, vault, reach, request)).await.ok())?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mut all = stands(store).map_err(|e| not_told(format!("the record of where vaults stand does not open: {e:#}")))?;
    all.retain(|s| s.vault != hex::encode(v));
    all.push(StandsAt { vault: hex::encode(v), relays: told, told_at: now });
    keep_stands(store, &all).map_err(|e| not_told(format!("the vault was told, and the record of it was not kept: {e:#}")))?;
    tracing::info!(vault = %vault.name, relays = relays.len(), "told a vault where to stand");
    Ok(())
}

/// What follows keeping a credential, by `enrol`: a vault is told where to stand, and a relay
/// newly operated is where every untold vault stands — then, if its
/// credential carries one, its first rule. `Err` is why a vault was not told
/// where to stand; the caller says what to do about it. It is handed the
/// credential its caller kept, and looks nothing up by name, so there is no
/// case in which the credential is not there; a store that does not open is
/// [`tell`]'s `Err`, never `Ok`.
pub(crate) async fn after_kept(
    runtime: &DeviceRuntime,
    users: &UserRegistry,
    record_stores: &RecordStores,
    store: &UserStore,
    credential: &OperatorCredential,
    pending: bool,
) -> Result<(), Unstood> {
    let net = Live(runtime, users);
    match credential.service() {
        OperatedService::Vault => stand_as_told(&net, store, credential).await?,
        // A relay newly operated is where every vault this desktop has told
        // nothing yet stands; then its first rule, which tells them again with
        // the keys it mints.
        OperatedService::Relay => {
            tell_the_untold(&net, store).await;
            if pending {
                let _ = set_pending_rule(&net, users, record_stores, store, &credential.name).await;
            }
        }
    }
    Ok(())
}

/// Tell the vault `credential` operates where to stand: what this desktop told
/// it before, or, told nothing yet, every relay this desktop operates.
/// An empty set is [`tell`]'s to refuse: it is where the set is made.
///
/// **Told nothing yet, it tells only where there is one answer**: with
/// exactly one relay operated the vault is told to stand there (the person
/// moves it with *Move…*, or `vault move`); with none, [`tell`] says so; with
/// more than one it is told nothing, and the answer is [`UnstoodWhy::Several`]
/// naming each, for the person to choose with [`move_to`].
async fn stand_as_told(net: &impl Wire, store: &UserStore, credential: &OperatorCredential) -> Result<(), Unstood> {
    let relays = relays_to_tell(store, credential)?;
    tell(net, store, credential, &relays).await
}

/// Which relays the vault `credential` operates is told to stand at, before
/// anything is dialled: the set this desktop told it last, when it told it
/// one; else the Default — the relay this desktop runs, when it runs exactly
/// one — and with more than one, the question ([`several`]).
fn relays_to_tell(store: &UserStore, credential: &OperatorCredential) -> Result<Vec<RelayId>, Unstood> {
    match vault_key(credential).and_then(|v| stands_of(store, &v)) {
        Some(told) => Ok(told.relays.iter().filter_map(|r| relay_id(Some(&r.key))).collect()),
        None => {
            let operated = operated_relays(store);
            if operated.len() > 1 {
                return Err(several(store, &credential.name));
            }
            Ok(operated)
        }
    }
}

/// Why a vault told nothing yet is not told: this desktop operates several
/// relays, each listed by its address and the name `vault move` takes.
fn several(store: &UserStore, vault: &str) -> Unstood {
    let relays: Vec<UnstoodRelay> = held(store)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|c| match c.operates {
            Operates::Relay { url, key: Some(_), .. } => {
                Some(UnstoodRelay { hint: url, state: UnstoodRelayState::Operated, name: Some(c.name) })
            }
            _ => None,
        })
        .collect();
    Unstood {
        why: UnstoodWhy::Several,
        reason: format!(
            "this desktop runs {} relays, and where the vault {vault_quoted} stands is yours to choose",
            relays.len(), vault_quoted = kotton_wire::note::quoted(vault)
        ),
        relays,
    }
}

/// `vault move <v> <relay>` and the door's *Move…*: tell the vault
/// `credential` operates to stand at the relay this desktop operates as
/// `relay`, and nowhere else — `StandAt` again, with that relay's set, recorded
/// and dated as every telling is. The relay is found by its credential's name
/// and told by its key; one whose credential recorded no key cannot be named
/// to a vault, and is refused.
async fn move_to(net: &impl Wire, store: &UserStore, credential: &OperatorCredential, relay: &str) -> UserResponse {
    let name = &credential.name;
    let kept = match held(store) {
        Ok(k) => k,
        Err(e) => return refused(format!("the operator credentials kept here do not open: {e:#}")),
    };
    let Some(to) = kept.iter().find(|c| is(c, OperatedService::Relay, relay)) else {
        return refused(format!(
            "this desktop runs no relay called {relay_quoted} — the vault {name_quoted} stands where it did", name_quoted = kotton_wire::note::quoted(name), relay_quoted = kotton_wire::note::quoted(relay)
        ));
    };
    let Some(key) = relay_key(to) else {
        return refused(format!(
            "the relay {relay_quoted} showed no key when it was enrolled, so no vault can be told to stand at it — \
             the vault {name_quoted} stands where it did", name_quoted = kotton_wire::note::quoted(name), relay_quoted = kotton_wire::note::quoted(relay)
        ));
    };
    match tell(net, store, credential, &[key]).await {
        Ok(()) => UserResponse::Ok,
        Err(e) => refused(format!("the vault {name_quoted} was not moved: {e} — {}", e.remedy(name), name_quoted = kotton_wire::note::quoted(name))),
    }
}

/// `vault stand <v>`: tell the vault `credential` operates where to stand
/// again, as a kept credential does ([`after_kept`]) — the remedy an enrol
/// names when it could not. It is handed the credential [`speak`] found,
/// and looks nothing up again, so `Ok` is only ever the vault having taken a
/// set with a relay in it: with none to tell it of, [`tell`] says so, and this
/// refuses.
async fn stand(net: &impl Wire, store: &UserStore, credential: &OperatorCredential) -> UserResponse {
    let name = &credential.name;
    match stand_as_told(net, store, credential).await {
        Ok(()) => UserResponse::Ok,
        Err(e) => refused(format!("the vault {name_quoted} is still not standing at a relay: {e} — {}", e.remedy(name), name_quoted = kotton_wire::note::quoted(name))),
    }
}

pub(crate) fn keep_credentials(store: &UserStore, kept: &[OperatorCredential]) -> anyhow::Result<()> {
    let texts: Vec<String> = kept.iter().map(OperatorCredential::to_text).collect();
    kotton_store::runtime::private::write(store, KEPT, &serde_json::to_vec(&texts)?)
}

/// Set the rule asked for at the mint, if the credential for the relay `name`
/// still carries one, and keep the credential without it once the relay has
/// taken it. A relay that does not answer leaves it carried, for the next time
/// this desktop speaks to it. Answers what the set answered, or `None` when
/// there was nothing to set.
async fn set_pending_rule(
    net: &impl Wire,
    users: &UserRegistry,
    record_stores: &RecordStores,
    store: &UserStore,
    name: &str,
) -> Option<UserResponse> {
    let kept = held(store).ok()?;
    let credential = kept.iter().find(|c| is(c, OperatedService::Relay, name))?.clone();
    let Operates::Relay { rule: Some(rule), .. } = credential.operates else {
        return None;
    };
    let answer = set_rule(net, users, record_stores, store, &credential, rule).await;
    if matches!(answer, UserResponse::RelayRule { .. }) {
        if let Err(e) = set_pending_cleared(store, name) {
            tracing::warn!(error = %e, name, "the rule was set, and the credential still carries it");
        }
        tracing::info!(name, rule = ?rule, "set the relay's rule asked for at the mint");
    } else {
        rule_not_set_at_the_mint(name, &answer);
    }
    Some(answer)
}

/// This daemon's own answer as a log line says it: an `Error` as written —
/// every one [`read_rule`] and [`set_rule`] give is this daemon's sentence,
/// with the relay's text in it already quoted where it entered
/// ([`rule_answer`]) — and any other answer by its name and no field of it
/// ([`kotton_wire::ipc::unasked`]; an answer is never logged by its fields).
fn own_answer_logged(answer: &UserResponse) -> String {
    match answer {
        UserResponse::Error { message } => message.clone(),
        other => kotton_wire::ipc::unasked(other),
    }
}

/// The log line for a rule asked for at the mint that the relay has not
/// taken yet ([`own_answer_logged`]).
fn rule_not_set_at_the_mint(name: &str, answer: &UserResponse) {
    tracing::warn!(name, answer = %own_answer_logged(answer), "the relay's rule asked for at the mint is not set yet");
}

/// The log line for a relay whose rule could not be read to rotate a gone
/// pool's key ([`own_answer_logged`]).
fn rule_not_read_to_rotate(relay: &str, answer: &UserResponse) {
    tracing::warn!(relay, answer = %own_answer_logged(answer), "a pool is gone and the relay's rule could not be read to rotate its key");
}

/// The log line for a gone pool's invited key not rotated yet
/// ([`own_answer_logged`]).
fn invited_not_rotated_yet(relay: &str, answer: &UserResponse) {
    tracing::warn!(relay, answer = %own_answer_logged(answer), "a pool is gone and the invited key did not rotate yet");
}

/// The vault's requests an [`OperatorVerb`] is, in the order they are sent;
/// the first is the verb's own, and its answer is the verb's ([`in_order`]).
///
/// **An invite with a quota is the invite first, then the number.** The other
/// way round, an invite the vault refuses — a name it already keeps — would
/// already have reset that tenant's number to the sheet's. Asked this way, a refused invite
/// changes nothing. The pool is still never admitted under anything but the
/// landlord's number: the number is set on the same connection before the
/// invite's text is handed back, and nobody can take an invite they have not
/// been given.
pub(crate) fn requests_for(verb: OperatorVerb) -> Vec<VaultPeerRequest> {
    match verb {
        OperatorVerb::Invite {
            pool,
            quota,
            ttl_seconds,
        } => {
            let mut out = Vec::with_capacity(2);
            out.push(VaultPeerRequest::DeviceInvite {
                user_id: pool.clone(),
                ttl_seconds,
                as_name: None,
            });
            if let Some(quota) = quota {
                out.push(VaultPeerRequest::SetQuota { user_id: pool, quota });
            }
            out
        }
        OperatorVerb::Digits { pool } => vec![VaultPeerRequest::InviteDigits { user_id: pool }],
        OperatorVerb::Pools => vec![VaultPeerRequest::Tenants],
        OperatorVerb::SetQuota { pool, quota } => vec![VaultPeerRequest::SetQuota { user_id: pool, quota }],
        OperatorVerb::Drop { pool } => vec![VaultPeerRequest::DropTenant { user_id: pool }],
        // Said to the relay, not the vault; and `Stand` and `Move` are said as
        // `StandAt`, from this desktop's record and credentials: see [`speak`].
        OperatorVerb::ReadRule
        | OperatorVerb::SetRule { .. }
        | OperatorVerb::RelayInvite
        | OperatorVerb::RotateInvited
        | OperatorVerb::Stand
        | OperatorVerb::Move { .. } => Vec::new(),
    }
}

/// The refusal for a relay named for a rule: `relay rule <word>` would read
/// the rule of a relay called `<word>` and set the rule `<word>` both.
///
/// The name is put in the command as typed. That holds only because [`mint`]
/// reaches this refusal after the mint's rule
/// ([`kotton_peer::operator::check_minted_name`]) has admitted the name, and the
/// names both admit are nine, each one plain word
/// ([`kotton_wire::note::one_plain_word`]): the three rules' words, each `_`
/// written as `_` or `-` (kottonllc/kotton#618 clause 4, kottonllc/kotton#597,
/// 49C). Held by `tests::the_rules_words_the_mint_admits_are_nine_plain_words`,
/// and over the verb by `tests::every_refusal_of_the_mint_prints_the_name_by_quoted`.
fn relay_named_for_a_rule(name: &str) -> String {
    format!(
        "a relay is not named for a rule — {RULE_WORDS} are the rules `relay rule` sets, so `relay rule {name}` \
         would not read it; name it otherwise (`mint relay <name>`)"
    )
}

/// The refusal for a mint under a name whose credential this desktop keeps. The
/// name is printed by [`kotton_wire::note::quoted`], between its own backticks
/// (kottonllc/kotton#618, kottonllc/kotton#597, 43A).
fn name_kept(word: &str, name: &str) -> String {
    let name = kotton_wire::note::quoted(name);
    format!(
        "you already hold a {word} called {name}; name this one (`mint {word} <name>`) — its credential \
         is enrolled, and a new key under that name would be one the {word} never enrolled"
    )
}

/// The refusal for a second nameless mint while one waits under the kind's word.
/// The name is printed by [`kotton_wire::note::quoted`], as [`name_kept`] prints
/// it, so a nameless mint is refused in the same line whether the credential
/// waits or is kept (kottonllc/kotton#597, 43A).
fn name_waiting(word: &str, name: &str) -> String {
    let name = kotton_wire::note::quoted(name);
    format!("you already hold a {word} called {name}; name this one (`mint {word} <name>`)")
}

/// What `forget` says of an instance still running under the key.
fn forget_refused_running(word: &str, name: &str, revoke: &str) -> String {
    format!(
        "the {word} {name_quoted} is still running and stands this key as its operator, so it is not forgotten — \
         destroy it first, or revoke the key there: `{revoke}`", name_quoted = kotton_wire::note::quoted(name)
    )
}

/// What `forget` says of an instance that answered and did not say whether it
/// still stands the key.
fn forget_refused_unsure(word: &str, name: &str, why: &str, revoke: &str) -> String {
    format!(
        "the {word} {name_quoted} answers under its own key and did not say whether it still stands this one \
         ({why}), so it is not forgotten — say it again, or revoke the key there first: `{revoke}`", name_quoted = kotton_wire::note::quoted(name)
    )
}

/// What `enrol` says of a credential that is not a whole one.
const NOT_A_WHOLE_CREDENTIAL: &str = "this is not a whole operator credential — a key minted here is completed by the \
     line its instance printed when it was created: `enrol <line>`";

/// How [`held_at_the_relays_door`] says nothing is kept.
const KEPT_NOTHING: &str = "nothing is kept, and the key still waits";

/// What is said of a relay that proved its line's key and answered not admitted
/// to an operator's read under the key minted for it: the relay's own word, and
/// both things it may mean, with what mends each.
fn relay_did_not_admit_the_line(hint: &str, name: &str, key: &str, chosen: bool) -> String {
    let another = if chosen {
        "If that relay was created for another key you minted, `enrol` its line again and choose that one; if \
         this key is to operate it too"
    } else {
        "If this key is to operate it"
    };
    format!(
        "the relay at {hint} proved the key its line names and, asked as its operator under the key minted \
         for the relay {name_quoted}, did not admit the request, by its own word, without saying why — \
         {KEPT_NOTHING}. It means one of two things. This key may not be one of its operators: {another}, \
         enrol the key at its host first (`{}`), then `enrol` its line again. Or the relay may be of a build \
         before an operator's ask, which it does not know: upgrade it, then `enrol` its line again.",
        enrol_at(OperatedService::Relay, key), name_quoted = kotton_wire::note::quoted(name)
    )
}

/// What is said of a relay `name` that answered not admitted to what its
/// operator said, under the key `key` this desktop holds for it: the relay's
/// own word, both things it may mean and what mends each. Nothing is said by
/// any other route.
fn relay_did_not_admit(name: &str, key: &str) -> String {
    format!(
        "the relay {name_quoted} did not admit the request, by its own word, without saying why, and nothing was said \
         to it by any other route. It means one of two things. This desktop's key for it may not be one of its \
         operators: enrol it at the relay's host (`{}`). Or the relay may be of a build before an operator's \
         ask, which it does not know: upgrade the relay.",
        enrol_at(OperatedService::Relay, key), name_quoted = kotton_wire::note::quoted(name)
    )
}

/// The refusal of an admit as the operator of a vault this desktop keeps no
/// credential for.
fn no_vault_key_for_the_admit(name: &str) -> String {
    format!(
        "this desktop holds no operator credential for the vault {name_quoted}, so it has no vault key to hold \
         the admit to — `mint vault {name}` and `enrol <the vault's line>` first", name_quoted = kotton_wire::note::quoted(name)
    )
}

/// The refusal of an invite from a relay that showed no key when enrolled.
fn relay_showed_no_key_for_an_invite(name: &str) -> String {
    format!(
        "this desktop holds no key for the relay {name_quoted}: it was enrolled by its address alone, so an invite \
         could not name it — hold it by its line: `mint relay <a new name>`, then `enrol <its line>`", name_quoted = kotton_wire::note::quoted(name)
    )
}

/// The refusal of an invite from a relay with no invite key kept yet.
fn relay_has_no_invite_key(name: &str) -> String {
    format!(
        "the relay {name_quoted} has no key for the people you invite, or none to hand on to theirs, yet — \
         `relay rule {name} people_i_invite` mints them and sets the rule that reads them", name_quoted = kotton_wire::note::quoted(name)
    )
}

/// The refusal of a rotation at a relay that showed no key when enrolled.
fn relay_showed_no_key_for_a_rotation(name: &str) -> String {
    format!(
        "the relay {name_quoted} showed no key of its own when it was enrolled, so nothing can name it to rotate its \
         key — hold it under a key of its own: `mint relay <a new name>`, then `enrol <its line>`", name_quoted = kotton_wire::note::quoted(name)
    )
}

/// The refusal of a rotation at a relay with no keys kept yet.
fn relay_has_no_key_to_rotate(name: &str) -> String {
    format!(
        "the relay {name_quoted} has no key for the people you invite yet, so there is none to rotate — \
         `relay rule {name} people_i_invite` mints it and sets the rule that reads it", name_quoted = kotton_wire::note::quoted(name)
    )
}

/// The refusal of an invite from a relay whose rule admits only the operator's devices.
fn relay_admits_only_the_operators(name: &str) -> String {
    format!(
        "the relay {name_quoted} admits only your own devices, so an invite would admit nobody — \
         `relay rule {name} people_i_invite` first", name_quoted = kotton_wire::note::quoted(name)
    )
}

/// The refusal of a rule for a relay that showed no key when enrolled.
fn relay_showed_no_key_for_a_rule(name: &str, relay: &str) -> String {
    format!(
        "the relay {name_quoted} showed no key of its own when it was enrolled, so nothing can name it — a relay \
         from before 2026-09-29 at {relay}. Upgrade it; a relay of today prints its line at every start. Hold \
         it under a key of its own — `mint relay <a new name>`, enrol the key at the relay's terminal, then \
         `enrol <its line>`", name_quoted = kotton_wire::note::quoted(name)
    )
}

/// What a verb said to the service's instance `name` is refused with when this
/// desktop keeps no credential for it: how one is made today.
pub(crate) fn no_credential_sentence(service: OperatedService, name: &str) -> String {
    let word = service.word();
    format!(
        "this desktop holds no operator credential for the {word} {name_quoted} — `mint {word} {name}`, \
         paste the command it prints at the {word}'s host, then `enrol <the line its creation printed>`", name_quoted = kotton_wire::note::quoted(name)
    )
}

/// Every sentence of this file that tells a person to type a command,
/// rendered for the kind `line` is of and the name `name`, each with a label
/// for the failure message — the ones that are for a relay alone only for a
/// relay, and the one for a vault alone only for a vault. It exists for the
/// suite: the daemon's copy cannot depend on the shell, so `tests/` renders
/// these and holds every command in them to the verbs the shell has, and a
/// verb the shell retires cannot stay in the copy unseen. A sentence is
/// rendered by the builder the verb itself uses, called with the inputs that
/// bring it about, so a new sentence with a command in it is one more line
/// here.
///
/// It renders what it is handed and makes no credential: `kept` is the
/// credentials of `line`'s kind a desktop keeps — at least two, the first of
/// which is the one the sentences about a single credential name — and `line`
/// is the line an instance printed. With none kept it renders nothing.
pub fn commands_the_copy_tells_a_person_to_type(
    name: &str,
    kept: &[OperatorCredential],
    line: &kotton_wire::line::InstanceLine,
) -> Vec<(&'static str, String)> {
    use kotton_net::rendezvous::RendezvousError;
    let Some(first) = kept.first() else {
        return Vec::new();
    };
    let service = line.kind;
    let word = service.word();
    let public = hex::encode(first.key.verifying_key().to_bytes());
    let key = Some(public.clone());
    let revoke = revoke_at(service, &public);
    let stopped = |service, key| stopped_reading(&[Unread { service, name: Some(name.to_string()), key }]);
    let one = &kept[..1];
    let completing = |kept: &[OperatorCredential], chosen: Option<&str>| completes(kept, &[], chosen, line).err().unwrap_or_default();

    let mut out = vec![
        ("a stopped credential, its service known", stopped(Some(service), key.clone())),
        ("a stopped credential naming no service", stopped(None, None)),
        ("a first-form credential, key known", first_form_dropped(&[FirstForm { name: name.to_string(), key }])),
        ("a first-form credential, key unknown", first_form_dropped(&[FirstForm { name: name.to_string(), key: None }])),
        ("a mint under a name kept", name_kept(word, name)),
        ("a second nameless mint", name_waiting(word, name)),
        ("a verb said to a name with no credential", no_credential_sentence(service, name)),
        ("forget, the instance still running", forget_refused_running(word, name, &revoke)),
        ("forget, the instance unsure", forget_refused_unsure(word, name, "no answer in time", &revoke)),
        ("enrol, not a whole credential", NOT_A_WHOLE_CREDENTIAL.to_string()),
        ("enrol, no key waiting and none kept", completing(&[], None)),
        ("enrol, no key waiting and two kept", completing(kept, None)),
        ("enrol, no key waiting and one kept", completing(one, None)),
        ("enrol, a key chosen that is already kept", completing(one, Some(first.name.as_str()))),
        ("enrol at the door, several keys waiting", which_at_the_door(Some(service), &["home".to_string(), "cabin".to_string()])),
    ];
    match service {
        OperatedService::Vault => out.push(("an admit as the operator of a vault with no credential", no_vault_key_for_the_admit(name))),
        OperatedService::Relay => {
            let not_admitted = |chosen| {
                let said = Some(Err(RendezvousError::NotAdmitted));
                held_at_the_relays_door(first, line, chosen, said).err().map(|e| e.why).unwrap_or_default()
            };
            out.extend([
                ("a relay named for a rule", relay_named_for_a_rule(name)),
                ("a relay's line not admitted, its key chosen", not_admitted(true)),
                ("a relay's line not admitted, its key not chosen", not_admitted(false)),
                ("an operator's ask not admitted", relay_did_not_admit(name, &public)),
                ("an invite from a relay that showed no key", relay_showed_no_key_for_an_invite(name)),
                ("an invite from a relay with no invite key", relay_has_no_invite_key(name)),
                ("an invite from a relay for its operator's devices only", relay_admits_only_the_operators(name)),
                ("a rule for a relay that showed no key", relay_showed_no_key_for_a_rule(name, &line.hint())),
                ("a rotation at a relay that showed no key", relay_showed_no_key_for_a_rotation(name)),
                ("a rotation at a relay with no keys kept", relay_has_no_key_to_rotate(name)),
                ("a drop that ended unrotated at the relay", ended_unrotated_sentence(1, name)),
                ("drops that ended unrotated at the relay", ended_unrotated_sentence(2, name)),
                ("a rotation said again that finished the one begun", rotation_finished_sentence(name)),
                ("a rotation begun that the relay never answered", begun_unanswered_sentence(name)),
            ]);
        }
    }
    out
}

/// An operated vault's answer as [`speak`] hands it on. Its `Error` is held in
/// a sentence of kuserd's own, its text printed as data and to a bounded
/// length ([`kotton_wire::note::quoted_cut`]; another node's text is quoted
/// where it enters this device), so `speak`'s every `Error` is kuserd's own
/// sentence and its readers say it as written
/// ([`kotton_wire::ipc::own_daemon_said`]). Every other answer is handed on as
/// it came: the fields of each that print are printed by a typed sayer that
/// quotes them.
pub(crate) fn from_the_vault(answer: UserResponse) -> UserResponse {
    match answer {
        UserResponse::Error { message } => refused(format!("the vault answered: {}", kotton_wire::note::quoted_cut(&message))),
        other => other,
    }
}

/// Say `verb` to the vault or the relay `name` — the verb says which
/// (`OperatorVerb::service`) — under the credential `user_id` keeps for it,
/// and answer with what the service answered: a vault's `Error` held in
/// kuserd's sentence ([`from_the_vault`]), a relay's refusal in its
/// ([`rule_answer`]), and every refusal of kuserd's own as written.
pub(crate) async fn speak(
    runtime: &DeviceRuntime,
    users: &UserRegistry,
    record_stores: &RecordStores,
    user_id: &str,
    name: &str,
    verb: OperatorVerb,
) -> UserResponse {
    speak_by(&Live(runtime, users), users, record_stores, user_id, name, verb).await
}

/// [`speak`], over `net`.
async fn speak_by(
    net: &impl Wire,
    users: &UserRegistry,
    record_stores: &RecordStores,
    user_id: &str,
    name: &str,
    verb: OperatorVerb,
) -> UserResponse {
    let Some(store) = users.get(user_id) else {
        return refused(format!("user runtime '{user_id}' is not loaded"));
    };
    if let Some(said) = unread_answer(&store) {
        return said;
    }
    let service = verb.service();
    let kept = match held(&store) {
        Ok(kept) => kept,
        Err(e) => return refused(format!("the operator credentials kept here do not open: {e:#}")),
    };
    let Some(mut credential) = kept.iter().find(|c| is(c, service, name)).cloned() else {
        return refused(no_credential_sentence(service, name));
    };
    // A drop that ended by its wait without its rotation, and a rotation begun
    // that the relay never answered by its end, are said at the next verb,
    // once, and that verb does nothing else ([`ENDED`], [`unanswered_said`]).
    // `relay rotate` is the verb that finishes each, so it is not held up by
    // the sentence that names it.
    if verb != OperatorVerb::RotateInvited {
        let _one = one_at_a_time(&store).await;
        let mut said = String::new();
        match ended_said(&store, &kept) {
            Ok(Some(s)) => said.push_str(&s),
            Ok(None) => {}
            Err(e) => tracing::warn!(error = %e, "the note of drops ended unrotated does not open, and is not said"),
        }
        match unanswered_said(&store, &kept) {
            Ok(Some(s)) => said.push_str(&s),
            Ok(None) => {}
            Err(e) => tracing::warn!(error = %e, "the relay keys do not open, and a rotation begun the relay never answered is not said"),
        }
        if !said.is_empty() {
            said.push_str(ENDED_SAID_AGAIN);
            return refused(said);
        }
    }
    if service == OperatedService::Relay {
        // The rule asked for at the mint, if the relay has not taken it yet. A
        // set below is the person's newer word, and replaces it.
        let pending = matches!(credential.operates, Operates::Relay { rule: Some(_), .. });
        if pending && !matches!(verb, OperatorVerb::SetRule { .. }) {
            if let Some(UserResponse::RelayRule { .. }) = set_pending_rule(net, users, record_stores, &store, name).await {
                if let Operates::Relay { rule, .. } = &mut credential.operates {
                    *rule = None;
                }
            }
        }
        return match verb {
            OperatorVerb::SetRule { rule } => {
                let answer = set_rule(net, users, record_stores, &store, &credential, rule).await;
                if pending && matches!(answer, UserResponse::RelayRule { .. }) {
                    let _ = set_pending_cleared(&store, name);
                }
                answer
            }
            OperatorVerb::RelayInvite => relay_invite(net, &store, &credential).await,
            OperatorVerb::RotateInvited => rotate_invited(net, users, record_stores, &store, &credential).await,
            _ => read_rule(net, &store, &credential).await,
        };
    }
    // Every verb said to a vault is followed by a look at the drops that wait
    // there for their rotation ([`look`]), once the vault has answered it.
    if verb == OperatorVerb::Stand || matches!(verb, OperatorVerb::Move { .. }) {
        let answer = match &verb {
            OperatorVerb::Move { relay } => move_to(net, &store, &credential, relay).await,
            _ => stand(net, &store, &credential).await,
        };
        if matches!(answer, UserResponse::Ok) {
            let _one = one_at_a_time(&store).await;
            look(net, users, record_stores, &store, &credential, Seen::default()).await;
        }
        return answer;
    }
    let told = vault_key(&credential).and_then(|v| stands_of(&store, &v));
    if let OperatorVerb::Drop { pool } = &verb {
        return drop_pool(net, users, record_stores, &store, &credential, told.as_ref(), &kept, pool).await;
    }
    let invited = match &verb {
        OperatorVerb::Invite { pool, .. } => Some(pool.clone()),
        _ => None,
    };
    let reach = told.as_ref().and_then(|t| t.relays.first()).map(|r| r.hint.as_str());
    let answer = match tokio::time::timeout(WITHIN, net.vault(&store, &credential, reach, requests_for(verb))).await {
        Ok(Ok(answer)) => from_the_vault(answer),
        Ok(Err(e)) => return refused(format!("the vault {name_quoted} could not be reached: {e:#}", name_quoted = kotton_wire::note::quoted(name))),
        Err(_) => return refused(format!("the vault {name_quoted} did not answer within {}s", WITHIN.as_secs(), name_quoted = kotton_wire::note::quoted(name))),
    };
    let _one = one_at_a_time(&store).await;
    // An invite for a name a drop waits for, answered as the invite: the
    // person keeps that name there again, and the drop is not owed a rotation.
    if let (Some(pool), UserResponse::PairAdvertising { .. }, Some(v)) = (&invited, &answer, vault_key(&credential)) {
        if let Err(e) = invited_again(&store, &hex::encode(v), pool) {
            tracing::warn!(name, error = %e, "the invite was answered, and the drop of its name still waits");
        }
    }
    // `vault people` is the read a look makes: its answer is looked at, and
    // nothing more is asked.
    let seen = Seen { listed: matches!(answer, UserResponse::VaultTenants { .. }).then_some(&answer), dropped: None };
    look(net, users, record_stores, &store, &credential, seen).await;
    answer
}

/// What a look at a vault is handed by the verb it follows.
#[derive(Default)]
struct Seen<'a> {
    /// The vault's `VaultTenants`, when the verb was its read.
    listed: Option<&'a UserResponse>,
    /// The pool the vault answered a drop of with `TenantDropped`.
    dropped: Option<&'a str>,
}

/// What one look at a vault found.
#[derive(Debug, PartialEq, Eq)]
enum Looked {
    /// No drop waits at this vault, and nothing was dialled.
    Nothing,
    /// Drops wait, and the vault gave no `VaultTenants` within the bound:
    /// every one waits on.
    Unanswered,
    /// The vault was read: `gone` are the pools it no longer lists, and
    /// `finished` whether every relay they are owed answered its set.
    Read { gone: Vec<String>, finished: bool },
}

/// `vault drop <v> <name>`: the drop of `pool` at the vault `credential`
/// operates, kept as waiting for its rotation before it is sent where one is
/// owed ([`relays_owed`]), and refused, with nothing sent, where that record
/// cannot be kept. A pool dropped is a person no longer invited: *invited*
/// rotates at each relay owed once the pool is gone, so their devices are
/// refused there from the rotation after this one (the relay still reads the
/// key before the current one, for a device that has not learned the new key
/// yet), and the rotation tells every vault standing there again.
///
/// **A drop of a name the vault does not keep rotates nothing.** Where a
/// rotation would be owed and no drop of the name waits, the vault is asked
/// `Tenants` first, bounded by [`WITHIN`]: a name it does not list is answered
/// here, with nothing sent and nothing kept, and a vault that cannot be asked
/// is not sent the drop either.
///
/// The answer is the vault's. A drop the vault did not answer — the dial
/// failed, or no answer came within the bound, which covers the dial too — is
/// looked at once before the person is answered (one `Tenants` ask, bounded by
/// [`WITHIN`]), and its refusal says the drop may not have reached the vault
/// and the key rotates when the vault is next reached within seven days
/// ([`A_DROP_WAITS`]), past which the drop ends and is said with `relay
/// rotate` ([`ENDED`]). All of it is one at a time for the person
/// ([`one_at_a_time`]).
#[allow(clippy::too_many_arguments)]
async fn drop_pool(
    net: &impl Wire,
    users: &UserRegistry,
    record_stores: &RecordStores,
    store: &UserStore,
    credential: &OperatorCredential,
    told: Option<&StandsAt>,
    kept: &[OperatorCredential],
    pool: &str,
) -> UserResponse {
    let name = credential.name.as_str();
    let Some(vault) = vault_key(credential).map(hex::encode) else {
        return refused(format!("{name_quoted} is a relay's credential, and a drop is the vault's", name_quoted = kotton_wire::note::quoted(name)));
    };
    let _one = one_at_a_time(store).await;
    let keys = match kept_keys(store) {
        Ok(k) => k,
        // Keys that do not open matter only where the vault stands at a relay
        // this person operates: anywhere else no rotation is owed.
        Err(e) if stands_at_an_operated_relay(told, kept) => {
            return refused(format!(
                "the drop was not sent: the relay keys kept here do not open, so the rotation it is owed could not be kept: {e:#}"
            ))
        }
        Err(_) => Vec::new(),
    };
    let owed = relays_owed(told, kept, &keys);
    let reach = told.and_then(|t| t.relays.first()).map(|r| r.hint.as_str());
    if !owed.is_empty() {
        let waits = match waiting_drops(store) {
            Ok(all) => all.iter().any(|d| d.is(&vault, pool)),
            Err(e) => {
                return refused(format!(
                    "the drop was not sent: the record that keeps it until the invited key rotates could not be kept: {e:#}"
                ))
            }
        };
        if !waits {
            if let Some(not_kept) = kept_there(net, store, credential, reach, pool).await {
                return not_kept;
            }
        }
        if let Err(e) = wait_for_rotation(store, &vault, pool, &owed) {
            return refused(format!(
                "the drop was not sent: the record that keeps it until the invited key rotates could not be kept: {e:#}"
            ));
        }
    }
    let requests = requests_for(OperatorVerb::Drop { pool: pool.to_string() });
    let (answer, unanswered) = match tokio::time::timeout(WITHIN, net.vault(store, credential, reach, requests)).await {
        Ok(Ok(answer)) => (from_the_vault(answer), None),
        Ok(Err(e)) => (
            refused(format!("the vault {name_quoted} could not be reached: {e:#}", name_quoted = kotton_wire::note::quoted(name))),
            Some(format!(
                "the vault {name_quoted} could not be reached: {e:#} — the drop may not have reached it, and the invited key \
                 rotates when the vault is next reached within seven days and no longer lists '{pool}'; a drop still \
                 waiting then ends, and your next verb says so, with `relay rotate`", name_quoted = kotton_wire::note::quoted(name)
            )),
        ),
        Err(_) => (
            refused(format!("the vault {name_quoted} did not answer within {}s", WITHIN.as_secs(), name_quoted = kotton_wire::note::quoted(name))),
            Some(format!(
                "the vault {name_quoted} did not answer the drop within {}s — the drop may not have reached it, and the invited \
                 key rotates when the vault is next reached within seven days and no longer lists '{pool}'; a drop \
                 still waiting then ends, and your next verb says so, with `relay rotate`",
                WITHIN.as_secs(), name_quoted = kotton_wire::note::quoted(name)
            )),
        ),
    };
    let dropped = a_drop_rotates_on(&answer).then_some(pool);
    let looked = look(net, users, record_stores, store, credential, Seen { listed: None, dropped }).await;
    match unanswered {
        Some(_) if owed.is_empty() => answer,
        Some(_) if matches!(&looked, Looked::Read { gone, finished: true } if gone.iter().any(|g| g == pool)) => refused(format!(
            "the vault {name_quoted} gave no answer to the drop, and no longer lists '{pool}': the invited key rotated at each \
             relay it stands at that you operate", name_quoted = kotton_wire::note::quoted(name)
        )),
        Some(waits) => refused(waits),
        None => answer,
    }
}

/// Whether the vault `told` describes stands at a relay this person operates
/// (`kept`), by the relay's key in this desktop's record.
fn stands_at_an_operated_relay(told: Option<&StandsAt>, kept: &[OperatorCredential]) -> bool {
    told.iter()
        .flat_map(|t| &t.relays)
        .filter_map(|s| relay_id(Some(&s.key)))
        .any(|id| kept.iter().any(|c| relay_key(c) == Some(id)))
}

/// Ask the vault `credential` operates whether it keeps `pool`, before a drop
/// of it is kept or sent: `None` when its `Tenants` lists the name, and
/// otherwise the person's answer, with nothing sent and nothing kept — a name
/// it does not list, or a vault that could not be asked within [`WITHIN`].
async fn kept_there(net: &impl Wire, store: &UserStore, credential: &OperatorCredential, reach: Option<&str>, pool: &str) -> Option<UserResponse> {
    let name = credential.name.as_str();
    let asked = tokio::time::timeout(WITHIN, net.vault(store, credential, reach, vec![VaultPeerRequest::Tenants])).await;
    Some(refused(match asked {
        Ok(Ok(UserResponse::VaultTenants { tenants })) => {
            if tenants.iter().any(|t| t.user_id == pool) {
                return None;
            }
            format!("the vault {name_quoted} keeps no pool named '{pool}' — nothing was dropped and nothing is kept, so no key rotates", name_quoted = kotton_wire::note::quoted(name))
        }
        Ok(Ok(other)) => format!(
            "the drop was not sent: the vault {name_quoted} was asked whether it keeps '{pool}' and answered: {}",
            kotton_wire::ipc::answer_said(&other), name_quoted = kotton_wire::note::quoted(name)
        ),
        Ok(Err(e)) => format!("the drop was not sent: the vault {name_quoted} could not be asked whether it keeps '{pool}': {e:#}", name_quoted = kotton_wire::note::quoted(name)),
        Err(_) => format!(
            "the drop was not sent: the vault {name_quoted} was asked whether it keeps '{pool}' and did not answer within {}s",
            WITHIN.as_secs(), name_quoted = kotton_wire::note::quoted(name)
        ),
    }))
}

/// Look at the drops waiting at the vault `credential` operates: find which
/// pools are gone ([`gone_at`]), and rotate *invited* for them ([`rotate`]). A pool is gone
/// when the vault answered its drop with `TenantDropped` (`seen.dropped`), or
/// when a `Tenants` answer of the vault's — the verb's own (`seen.listed`), or
/// one asked here, once, bounded by [`WITHIN`] — does not list its name.
/// Nothing else is read as gone: a refusal says nothing either way, and a
/// vault that does not answer leaves every drop waiting. A drop whose wait is
/// over ([`A_DROP_WAITS`]) ends first, with nothing dialled for it; with no
/// drop waiting at this vault nothing is dialled. The caller holds
/// [`one_at_a_time`], so the record a rotation is decided from is the one
/// written last.
async fn look(
    net: &impl Wire,
    users: &UserRegistry,
    record_stores: &RecordStores,
    store: &UserStore,
    credential: &OperatorCredential,
    seen: Seen<'_>,
) -> Looked {
    if vault_key(credential).is_none() {
        return Looked::Nothing;
    }
    // A drop whose wait is over ends here, before anything is dialled.
    if let Err(e) = end_what_is_over(store, None) {
        tracing::warn!(vault = %credential.name, error = %e, "the drops waiting for a rotation do not open");
        return Looked::Unanswered;
    }
    match gone_at(net, store, credential, seen).await {
        Found::Nothing => Looked::Nothing,
        Found::Unanswered => Looked::Unanswered,
        Found::Read(gone) if gone.is_empty() => Looked::Read { gone: Vec::new(), finished: true },
        Found::Read(gone) => {
            let finished = rotate(net, users, record_stores, store, &gone).await.is_empty();
            Looked::Read { gone: gone.into_iter().map(|d| d.pool).collect(), finished }
        }
    }
}

/// What reading one vault for the drops waiting there found ([`gone_at`]).
enum Found {
    /// No drop waits at this vault, and nothing was dialled.
    Nothing,
    /// Drops wait, and the vault gave no `VaultTenants` within the bound:
    /// every one waits on, unminted where it was.
    Unanswered,
    /// The vault was read: the drops waiting there whose pool is gone.
    Read(Vec<WaitingDrop>),
}

/// The read half of a look at the vault `credential` operates: which of the
/// drops waiting there are gone, by `seen` or by one `Tenants` ask bounded by
/// [`WITHIN`]. Nothing is written and nothing rotates here, so a look rotates
/// what this finds ([`look`]) and the keeper's pass rotates once for what it
/// finds at every vault ([`look_at_every_vault`]). The caller holds
/// [`one_at_a_time`].
async fn gone_at(net: &impl Wire, store: &UserStore, credential: &OperatorCredential, seen: Seen<'_>) -> Found {
    let Some(key) = vault_key(credential) else {
        return Found::Nothing;
    };
    let vault = hex::encode(key);
    let waiting: Vec<WaitingDrop> = match waiting_drops(store) {
        Ok(all) => all.into_iter().filter(|d| d.vault == vault).collect(),
        Err(e) => {
            tracing::warn!(vault = %credential.name, error = %e, "the drops waiting for a rotation do not open");
            return Found::Unanswered;
        }
    };
    if waiting.is_empty() {
        return Found::Nothing;
    }
    let (mut gone, rest): (Vec<WaitingDrop>, Vec<WaitingDrop>) =
        waiting.into_iter().partition(|d| Some(d.pool.as_str()) == seen.dropped);
    let mut read = true;
    if !rest.is_empty() {
        let asked;
        let listed = match seen.listed {
            Some(listed) => listed,
            None => {
                let told = stands_of(store, &key);
                let reach = told.as_ref().and_then(|t| t.relays.first()).map(|r| r.hint.as_str());
                asked = match tokio::time::timeout(WITHIN, net.vault(store, credential, reach, vec![VaultPeerRequest::Tenants])).await {
                    Ok(Ok(answer)) => answer,
                    Ok(Err(e)) => refused(format!("{e:#}")),
                    Err(_) => refused(format!("no answer within {}s", WITHIN.as_secs())),
                };
                &asked
            }
        };
        match listed {
            UserResponse::VaultTenants { tenants } => {
                gone.extend(rest.into_iter().filter(|d| !tenants.iter().any(|t| t.user_id == d.pool)));
            }
            other => {
                read = false;
                tracing::info!(vault = %credential.name, answer = %kotton_wire::ipc::unasked(other), "the vault was not read, and its drops wait for their rotation");
            }
        }
    }
    if gone.is_empty() && !read {
        return Found::Unanswered;
    }
    Found::Read(gone)
}

/// Rotate *invited* at every relay the drops `gone` are owed it at, once per
/// relay however many of them are owed it there — the drops one look found,
/// or those the keeper's pass found at every vault it read. A relay owed by a drop whose
/// key is not minted yet is rotated with a new key; one where every drop's key
/// is minted is set with the key already kept, which finishes the rotation
/// begun and begins none. A key minted before a pool was found gone is not
/// that pool's rotation, so one drop not minted there mints anew. A key
/// minted here carries the mark of a rotation begun
/// ([`RelayKeys::rotation_begun`]), so the rotation is finished even when
/// these drops' record is cleared before the relay answers. Answers each
/// relay (64 hex) tried and left unfinished — empty when every relay answered
/// its set; each that did is owed nothing more by these drops
/// ([`rotated_at`]), and one that did not leaves them waiting.
async fn rotate(
    net: &impl Wire,
    users: &UserRegistry,
    record_stores: &RecordStores,
    store: &UserStore,
    gone: &[WaitingDrop],
) -> Vec<String> {
    let drops: Vec<(String, String)> = gone.iter().map(|d| (d.vault.clone(), d.pool.clone())).collect();
    let mut relays: Vec<String> = Vec::new();
    for o in gone.iter().flat_map(|d| &d.relays) {
        if !relays.contains(&o.key) {
            relays.push(o.key.clone());
        }
    }
    let kept = match held(store) {
        Ok(k) => k,
        Err(e) => {
            tracing::warn!(error = %e, "a pool is gone and the operator credentials to rotate its key under do not open");
            return relays;
        }
    };
    let mut unfinished = Vec::new();
    for r in relays {
        let fresh = gone.iter().any(|d| d.relays.iter().any(|o| o.key == r && !o.minted));
        let Some(id) = relay_id(Some(&r)) else { continue };
        let Some(relay) = kept.iter().find(|c| relay_key(c) == Some(id)) else {
            // Nothing is held here to rotate there with: no drop is owed a
            // rotation at that relay any more, as when it is forgotten.
            match relay_not_held(store, &id) {
                Ok(n) => tracing::warn!(
                    relay = %r,
                    drops_no_longer_owed = n,
                    "a pool is gone and the relay it is owed a rotation at is not held here, so no drop waits for one there"
                ),
                Err(e) => {
                    tracing::warn!(relay = %r, error = %e, "a pool is gone, the relay it is owed a rotation at is not held here, and the drops still name it");
                    unfinished.push(r);
                }
            }
            continue;
        };
        let rule = match read_rule(net, store, relay).await {
            UserResponse::RelayRule { rule } => rule,
            other => {
                rule_not_read_to_rotate(&relay.name, &other);
                unfinished.push(r);
                continue;
            }
        };
        let minted = || mark_minted(store, &drops, &r);
        let invited = if fresh { Invited::New } else { Invited::Kept };
        match set_rule_minting(net, users, record_stores, store, relay, rule, invited, minted).await {
            UserResponse::RelayRule { .. } => {
                if let Err(e) = rotated_at(store, &drops, &r) {
                    tracing::warn!(relay = %relay.name, error = %e, "the invited key rotated, and the drops it was owed for still wait");
                }
            }
            other => {
                invited_not_rotated_yet(&relay.name, &other);
                unfinished.push(r);
            }
        }
    }
    unfinished
}

/// The reach keeper's look ([`super::reach_keeper`]): every vault a drop waits
/// at, read once ([`gone_at`]) — and no other vault is asked `Tenants`. The
/// pass reads every vault before it rotates, then rotates once for the drops
/// found gone at all of them ([`rotate`]): one key minted at each relay they
/// are owed, every vault standing there told that key, and the relay set once
/// a pass, however many of those vaults had a drop found gone. A pass that
/// stops after a read and before the rotation has written nothing for the
/// drops it read: they wait, unminted, and the next look or pass reads them
/// again. With no drop waiting and no rotation begun still standing within
/// its end ([`begun_has_ended`]), nothing is dialled; where such a rotation
/// stands, its relay, and the vaults told to stand there, are dialled to
/// finish it. It reads `Tenants` and rotates; it never says a drop.
/// Each look is an operator's act at the vault, which keeps one row of it under
/// the operator's key, as it keeps every act said under that key. Before any
/// dial, a drop whose wait is over ([`A_DROP_WAITS`]) ends, and so does one
/// whose vault no credential kept here names. The rotation a look begins
/// tells every vault standing at that relay, not only the one looked at, and
/// hands the reach note on. A rotation begun — by `relay rotate` or by a
/// look, whatever became of the drops it was minted for — whose relay has not
/// answered is finished after the looks, with the key already kept and none
/// minted ([`finish_begun`]), for seven days from its mint
/// ([`A_ROTATION_IS_FINISHED_FOR`]) and not at a relay a look of this pass
/// tried and left unfinished. Answers whether a rotation it began or finishes
/// is left unfinished.
pub(crate) async fn look_on_the_pass(
    runtime: &DeviceRuntime,
    users: &UserRegistry,
    record_stores: &RecordStores,
    store: &UserStore,
) -> bool {
    look_at_every_vault(&Live(runtime, users), users, record_stores, store).await
}

async fn look_at_every_vault(net: &impl Wire, users: &UserRegistry, record_stores: &RecordStores, store: &UserStore) -> bool {
    let _one = one_at_a_time(store).await;
    let kept = match held(store) {
        Ok(k) => k,
        Err(e) => {
            tracing::debug!(error = %e, "the operator credentials are not read this pass, and no drop is looked at");
            return false;
        }
    };
    if let Err(e) = end_what_is_over(store, Some(&kept)) {
        tracing::debug!(error = %e, "the drops waiting for a rotation are not read this pass");
        return false;
    }
    let waiting = match waiting_drops(store) {
        Ok(w) => w,
        Err(e) => {
            tracing::debug!(error = %e, "the drops waiting for a rotation are not read this pass");
            return false;
        }
    };
    let mut vaults: Vec<&str> = Vec::new();
    for d in &waiting {
        if !vaults.contains(&d.vault.as_str()) {
            vaults.push(&d.vault);
        }
    }
    // Every vault is read first, and the pass then rotates once for what it
    // found gone at all of them (when a dropped pool's invited key rotates: one
    // rotation at a relay answers every waiting drop found gone on that look),
    // so each relay is set once a pass however many vaults stand there. A vault
    // that did not answer leaves its drops waiting, unminted, for a later pass.
    let mut gone: Vec<WaitingDrop> = Vec::new();
    for v in vaults {
        let Some(credential) = kept.iter().find(|c| vault_key(c).map(hex::encode).as_deref() == Some(v)) else { continue };
        if let Found::Read(found) = gone_at(net, store, credential, Seen::default()).await {
            gone.extend(found);
        }
    }
    let tried = if gone.is_empty() { Vec::new() } else { rotate(net, users, record_stores, store, &gone).await };
    let mut unfinished = !tried.is_empty();
    // A rotation begun whose relay has not answered is finished with the key
    // already kept ([`finish_begun`]): after the looks, so a look that mints
    // at that relay sets its own newer key once and the relay is not handed
    // two. Not at a relay a look of this pass tried and left unfinished: a
    // key the relay did not take is not sent again in the same pass. Not past
    // its end ([`begun_has_ended`]): the pass dials nothing for it, and the
    // person's next verb says so ([`unanswered_said`]).
    let now = kotton_peer::rendezvous::unix_now();
    let begun: Vec<RelayId> = match kept_keys(store) {
        Ok(keys) => keys
            .iter()
            .filter(|k| k.rotation_begun && !tried.iter().any(|t| relay_id(Some(t)) == k.relay()))
            .filter(|k| {
                let ended = begun_has_ended(k, now);
                if ended {
                    tracing::debug!(relay = %k.key, "a rotation begun is past its end, and the pass dials nothing for it");
                }
                !ended
            })
            .filter_map(RelayKeys::relay)
            .collect(),
        Err(e) => {
            tracing::debug!(error = %e, "the relay keys are not read this pass, and no rotation begun is finished");
            Vec::new()
        }
    };
    for id in begun {
        let Some(relay) = kept.iter().find(|c| relay_key(c) == Some(id)) else { continue };
        let answer = finish_begun(net, users, record_stores, store, relay).await;
        if !matches!(answer, UserResponse::RelayRule { .. }) {
            tracing::warn!(relay = %relay.name, answer = %own_answer_logged(&answer), "the rotation begun here is not finished yet");
            unfinished = true;
        }
    }
    unfinished
}

/// The vault an admit is held to when this person admits an invite as the
/// operator of the vault `name` (`vault invite <v> --me`): the key
/// their credential for it pins. Read from the sealed object and handed to the
/// ceremony as a public key only — the operator's own key stays here, and the
/// tenant key the admit pairs is this device's, so the two standings stay two
/// credentials.
pub(crate) fn pinned_vault(
    users: &UserRegistry,
    user_id: &str,
    name: &str,
) -> Result<kotton_device::users::pairing::PinnedVault, String> {
    let store = users
        .get(user_id)
        .ok_or_else(|| format!("user runtime '{user_id}' is not loaded"))?;
    if let Some(said) = drop_unread(&store).map_err(|e| format!("the operator credentials kept here do not open: {e:#}"))? {
        return Err(said);
    }
    let kept = held(&store).map_err(|e| format!("the operator credentials kept here do not open: {e:#}"))?;
    let credential = kept.into_iter().find(|c| is(c, OperatedService::Vault, name)).ok_or_else(|| {
        no_vault_key_for_the_admit(name)
    })?;
    let Operates::Vault { vault, .. } = credential.operates else {
        unreachable!("found as a vault's credential");
    };
    Ok(kotton_device::users::pairing::PinnedVault { vault: name.to_string(), key: vault })
}

/// Whether the vault's answer to a drop is one *invited* rotates on: the
/// drop's own answer, [`UserResponse::TenantDropped`], and no other.
///
/// **Rotation follows the drop itself, not the absence of a refusal**, the
/// rule [`in_order`] reads its answers by. A refusal ([`UserResponse::Error`],
/// or a vault's refusal to keep for this key under the pool named,
/// [`UserResponse::NotPairedAs`]) is not the drop, and neither is an answer
/// this desktop did not ask for or does not know: none of them says the person
/// is no longer kept there, so none rotates the key their devices are
/// admitted by.
fn a_drop_rotates_on(answer: &UserResponse) -> bool {
    matches!(answer, UserResponse::TenantDropped { .. })
}

fn set_pending_cleared(store: &UserStore, name: &str) -> anyhow::Result<()> {
    let cleared: Vec<OperatorCredential> = held(store)?
        .into_iter()
        .map(|mut c| {
            if c.name == name {
                if let Operates::Relay { rule, .. } = &mut c.operates {
                    *rule = None;
                }
            }
            c
        })
        .collect();
    keep_credentials(store, &cleared)
}

/// The relay's answer to what its operator said, in the desktop's words, under
/// `key`, the operator's key this desktop holds for it. *The rule* is shown; a
/// set not kept is said by name, which of the three, and that nothing changed;
/// not admitted is the relay's own word, with both things it may mean and what
/// mends each ([`relay_did_not_admit`]); a channel that ended with no answer is
/// said so, and of a set that it may have been kept. No relay's text enters
/// any of it: an answer to an operator carries a kind, a rule and three counts.
fn rule_answer(said: Result<OperatorAnswer, kotton_net::rendezvous::RendezvousError>, name: &str, key: &ed25519_dalek::SigningKey) -> UserResponse {
    use kotton_net::rendezvous::RendezvousError;
    let not_kept = |why: &str, held: &kotton_wire::relay::RuleHeld| {
        refused(format!(
            "the relay {name_quoted} did not keep the set, and nothing changed there: {why}; it holds {}",
            rule_word(held.rule), name_quoted = kotton_wire::note::quoted(name)
        ))
    };
    match said {
        Ok(OperatorAnswer::Rule(held)) => UserResponse::RelayRule { rule: held.rule },
        Ok(OperatorAnswer::NoKeyTheRuleReads(held)) => {
            not_kept("the rule named reads a key for which the relay would then hold none", &held)
        }
        Ok(OperatorAnswer::OpensStands(held)) => not_kept("the key to open is a key that stands there", &held),
        Ok(OperatorAnswer::CouldNotKeep(held)) => not_kept("the relay could not keep it", &held),
        Err(RendezvousError::NotAdmitted) => refused(relay_did_not_admit(name, &hex::encode(key.verifying_key().to_bytes()))),
        Err(RendezvousError::NoAnswer { set: true }) => refused(format!(
            "the relay {name_quoted} did not answer, so the set may have been kept there: said again, the rule is read \
             there first", name_quoted = kotton_wire::note::quoted(name)
        )),
        Err(RendezvousError::NoAnswer { set: false }) => refused(format!("the relay {name_quoted} did not answer", name_quoted = kotton_wire::note::quoted(name))),
        Err(e @ RendezvousError::NotTheRelay(_)) => refused(format!("the relay {name_quoted} could not be reached: {e}", name_quoted = kotton_wire::note::quoted(name))),
        Err(e @ RendezvousError::NotRecorded) => refused(format!("the relay {name_quoted} was not set: {e}", name_quoted = kotton_wire::note::quoted(name))),
    }
}

/// What a set to the relay `name` that had no answer within [`WITHIN`] says.
/// The set goes on without the verb: it was said, or is said once what this
/// device said to relays before it is answered or its wait has passed, and a
/// set left unanswered is said again only after a read there.
fn set_not_answered_within(name: &str) -> String {
    format!(
        "the relay {name_quoted} gave no answer within {}s, so the set may have been kept there, or may yet be said: \
         what this device says to it as its operator after that set waits until the set is answered or its wait \
         has passed, and a set it did not answer is said again only after the rule is read there",
        WITHIN.as_secs(), name_quoted = kotton_wire::note::quoted(name)
    )
}

/// A rule as the person types it (`relay rule <r> <rule>`).
fn rule_word(rule: AdmissionRule) -> &'static str {
    match rule {
        AdmissionRule::OnlyMyDevices => "only_my_devices",
        AdmissionRule::PeopleIInvite => "people_i_invite",
        AdmissionRule::Anyone => "anyone",
    }
}

/// An invite to the relay a relay's `credential` names, in the one code
/// grammar (`InviteCode::Relay`): its key, its address, the *invited*
/// admission key this desktop keeps for it — a bearer at member level, the same
/// key every person this operator invites holds — and with it the relay's key
/// that opens, for the invited to hand on. Refused, naming `relay rule`, where
/// no key that opens is kept yet. Refused, with the act that mends it, for a relay that showed
/// no key, one with no keys kept here yet, and one whose rule admits only its
/// operator's devices: under that rule an invite would admit nobody. The rule
/// is asked of the relay; nothing else is said to it.
async fn relay_invite(net: &impl Wire, store: &UserStore, credential: &OperatorCredential) -> UserResponse {
    let name = credential.name.as_str();
    let Operates::Relay { url, key, .. } = &credential.operates else {
        return refused(format!("{name_quoted} is a vault's credential, and a relay's invite is the relay's", name_quoted = kotton_wire::note::quoted(name)));
    };
    let Some(id) = *key else {
        return refused(relay_showed_no_key_for_an_invite(name));
    };
    let kept = match kept_keys(store) {
        Ok(k) => k,
        Err(e) => return refused(format!("the relay keys kept here do not open: {e:#}")),
    };
    let Some((invited, opens)) = kept
        .iter()
        .find(|k| k.relay() == Some(id))
        .and_then(|k| Some((AdmissionKey::parse(&k.invited)?, k.opens()?)))
    else {
        return refused(relay_has_no_invite_key(name));
    };
    // The relay by the one address this credential holds for it, in the one writing
    // (kotton-protocol, "An address says its kind, and a key may have more than one"), checked
    // before the relay is asked anything.
    let addresses = match kotton_wire::address::AddressList::of_relay_url(url) {
        Ok(addresses) => addresses,
        Err(why) => return refused(format!("the relay {name_quoted} is held at an address that is none of a relay's: {why}", name_quoted = kotton_wire::note::quoted(name))),
    };
    match read_rule(net, store, credential).await {
        UserResponse::RelayRule { rule: AdmissionRule::OnlyMyDevices } => refused(relay_admits_only_the_operators(name)),
        UserResponse::RelayRule { .. } => UserResponse::RelayInvite {
            invite: SecretText::new(
                kotton_wire::line::InviteCode::Relay { key: id, addresses, invited: invited.to_bytes(), opens: opens.to_bytes() }
                    .to_text(),
            ),
        },
        other => other,
    }
}

/// `relay rotate [<r>]`: *invited* rotated at the relay a relay's `credential`
/// names, on the person's word — the rule the relay holds, read from it, set
/// again with a new *invited* key by the path a drop's rotation takes
/// ([`set_rule_minting`]): kept here first, every vault this desktop told to
/// stand at that relay told again, the reach note handed on, then the relay
/// set. *Mine* is not rotated. One at a time with the looks
/// ([`one_at_a_time`]).
///
/// **A rotation begun is finished, not begun again.** The new key is kept
/// with the mark that a rotation was begun there, dated
/// ([`RelayKeys::rotation_begun`]), in one write, before any vault or relay is
/// told it, as a look's key is. While the mark stands — a vault did not take
/// the key, or the relay's answer did not arrive — the verb said again
/// finishes that rotation ([`finish_begun`]), past the mark's end as well: it
/// sets the key kept here, mints none and asks no vault `Tenants`, and
/// answers in this desktop's words that it finished the earlier rotation and
/// that saying it again rotates anew ([`rotation_finished_sentence`]). The
/// keeper's pass finishes it the same way until the mark's end
/// ([`look_at_every_vault`]). The relay's answer to any set of its rule
/// clears the mark.
///
/// **It answers only the drops found gone.** Before a new key is minted, each
/// vault with a drop waiting at that relay is asked `Tenants`, once, bounded by
/// [`WITHIN`], as a look asks; a drop whose pool it no longer lists is marked
/// minted with the key before any vault is told, and is owed nothing more
/// there once the relay answers the set. A drop whose pool is still listed, or
/// whose vault did not answer, stays waiting and unminted, and gets its own
/// rotation when it is found gone: a key minted before a pool was found gone
/// is not that pool's rotation. A drop already marked minted there was found
/// gone before, and is answered without asking. Once the relay answers a
/// rotation minted on this word, the note of drops ended there ([`ENDED`]) is
/// cleared; a saying that only finishes an earlier rotation leaves it, for the
/// saying that rotates anew. Refused, with the act that mends it and nothing
/// sent, for a relay whose credential recorded no key, and for one this
/// desktop keeps no keys for yet.
async fn rotate_invited(
    net: &impl Wire,
    users: &UserRegistry,
    record_stores: &RecordStores,
    store: &UserStore,
    credential: &OperatorCredential,
) -> UserResponse {
    let name = credential.name.as_str();
    let Operates::Relay { key, .. } = &credential.operates else {
        return refused(format!("{name_quoted} is a vault's credential, and a relay's key is the relay's", name_quoted = kotton_wire::note::quoted(name)));
    };
    let Some(id) = *key else {
        return refused(relay_showed_no_key_for_a_rotation(name));
    };
    let _one = one_at_a_time(store).await;
    let begun = match kept_keys(store) {
        Ok(k) => match k.iter().find(|k| k.relay() == Some(id)) {
            Some(k) => k.rotation_begun,
            None => return refused(relay_has_no_key_to_rotate(name)),
        },
        Err(e) => return refused(format!("the relay keys kept here do not open: {e:#}")),
    };
    if begun {
        return match finish_begun(net, users, record_stores, store, credential).await {
            UserResponse::RelayRule { .. } => refused(rotation_finished_sentence(name)),
            other => other,
        };
    }
    let r = hex::encode(id);
    let (minted_here, unminted): (Vec<WaitingDrop>, Vec<WaitingDrop>) = match waiting_drops(store) {
        Ok(all) => all
            .into_iter()
            .filter(|d| d.relays.iter().any(|o| o.key == r))
            .partition(|d| d.relays.iter().any(|o| o.key == r && o.minted)),
        Err(e) => {
            return refused(format!(
                "the relay's key was not rotated: the drops waiting for a rotation do not open, and a rotation here \
                 answers those waiting at this relay that are gone: {e:#}"
            ))
        }
    };
    let mut owed: Vec<(String, String)> = minted_here.iter().map(|d| (d.vault.clone(), d.pool.clone())).collect();
    if !unminted.is_empty() {
        let kept = match held(store) {
            Ok(k) => k,
            Err(e) => return refused(format!("the operator credentials kept here do not open: {e:#}")),
        };
        owed.extend(found_gone(net, store, &kept, &unminted).await);
    }
    let rule = match read_rule(net, store, credential).await {
        UserResponse::RelayRule { rule } => rule,
        other => return other,
    };
    let minted = || if owed.is_empty() { Ok(()) } else { mark_minted(store, &owed, &r) };
    let answer = set_rule_minting(net, users, record_stores, store, credential, rule, Invited::New, minted).await;
    if matches!(answer, UserResponse::RelayRule { .. }) {
        if !owed.is_empty() {
            if let Err(e) = rotated_at(store, &owed, &r) {
                tracing::warn!(relay = %name, error = %e, "the invited key rotated, and the drops waiting there still name it");
            }
        }
        if let Err(e) = ended_cleared_at(store, &r) {
            tracing::warn!(relay = %name, error = %e, "the invited key rotated, and the drops ended there are still noted");
        }
    }
    answer
}

/// Finish the rotation begun — by `relay rotate` or by a look — at the relay
/// a relay's `credential` names and the relay has not answered
/// ([`RelayKeys::rotation_begun`]): a rotation begun is finished, not begun
/// again. The rule the relay holds is read and set again with the *invited*
/// key already kept — every vault this desktop told to stand at that relay
/// told it again first, as the rotation's own path tells them — and no key is
/// minted and no vault is asked `Tenants`. The relay's answer clears the mark
/// ([`set_rule_minting`]), and the drops already marked minted there, each
/// found gone before that key was minted, are owed nothing more there
/// ([`rotated_at`]); a drop not marked minted there waits on, unminted, for
/// its own rotation. Each dial is bounded by [`WITHIN`], as a look's is. The
/// caller holds [`one_at_a_time`]. Answers what the set answered.
async fn finish_begun(
    net: &impl Wire,
    users: &UserRegistry,
    record_stores: &RecordStores,
    store: &UserStore,
    credential: &OperatorCredential,
) -> UserResponse {
    let name = credential.name.as_str();
    let Operates::Relay { key: Some(id), .. } = &credential.operates else {
        return refused(relay_showed_no_key_for_a_rotation(name));
    };
    let r = hex::encode(id);
    let owed: Vec<(String, String)> = match waiting_drops(store) {
        Ok(all) => all
            .into_iter()
            .filter(|d| d.relays.iter().any(|o| o.key == r && o.minted))
            .map(|d| (d.vault, d.pool))
            .collect(),
        Err(e) => {
            return refused(format!(
                "the rotation begun at the relay {name_quoted} was not finished: the drops waiting for a rotation do not \
                 open, and finishing it answers those marked minted there: {e:#}", name_quoted = kotton_wire::note::quoted(name)
            ))
        }
    };
    let rule = match read_rule(net, store, credential).await {
        UserResponse::RelayRule { rule } => rule,
        other => return other,
    };
    let answer = set_rule_minting(net, users, record_stores, store, credential, rule, Invited::Kept, || Ok(())).await;
    if matches!(answer, UserResponse::RelayRule { .. }) && !owed.is_empty() {
        if let Err(e) = rotated_at(store, &owed, &r) {
            tracing::warn!(relay = %name, error = %e, "the rotation begun was finished, and the drops waiting there still name it");
        }
    }
    answer
}

/// What `relay rotate` said while a rotation begun waits for the relay's
/// answer is answered with, once the relay has answered: it finished that
/// rotation with the key kept here since — an earlier saying's, or a look's —
/// and minted none; and when to say it again, and what that costs. The verb
/// did not do what it is said for, a new key, so this is its whole answer, as
/// the note of drops ended is.
fn rotation_finished_sentence(name: &str) -> String {
    format!(
        "the relay {name_quoted} now holds the invited key kept here since an earlier rotation the relay had not \
         answered: this saying finished that rotation and minted no new key — say `relay rotate {name}` again only \
         to rotate anew, for a pool dropped since, and a rotation that follows this one refuses a device still \
         invited that has not reconnected to its vault", name_quoted = kotton_wire::note::quoted(name)
    )
}

/// Of the drops `waiting`, each (vault, pool) whose vault no longer lists the
/// pool: every vault among them asked `Tenants` once, bounded by [`WITHIN`],
/// as a look asks. A drop whose vault no credential in `kept` names, or whose
/// vault gives no `VaultTenants`, is not among them, and waits on.
async fn found_gone(
    net: &impl Wire,
    store: &UserStore,
    kept: &[OperatorCredential],
    waiting: &[WaitingDrop],
) -> Vec<(String, String)> {
    let mut gone = Vec::new();
    let mut asked: Vec<&str> = Vec::new();
    for d in waiting {
        if asked.contains(&d.vault.as_str()) {
            continue;
        }
        asked.push(&d.vault);
        let Some(credential) = kept.iter().find(|c| vault_key(c).map(hex::encode).as_deref() == Some(d.vault.as_str())) else {
            continue;
        };
        let reach = vault_key(credential).and_then(|k| stands_of(store, &k)).and_then(|t| t.relays.first().map(|r| r.hint.clone()));
        let listed = tokio::time::timeout(WITHIN, net.vault(store, credential, reach.as_deref(), vec![VaultPeerRequest::Tenants])).await;
        match listed {
            Ok(Ok(UserResponse::VaultTenants { tenants })) => gone.extend(
                waiting
                    .iter()
                    .filter(|w| w.vault == d.vault && !tenants.iter().any(|t| t.user_id == w.pool))
                    .map(|w| (w.vault.clone(), w.pool.clone())),
            ),
            Ok(Ok(other)) => tracing::info!(vault = %credential.name, answer = %kotton_wire::ipc::unasked(&other), "the vault was not read, and its drops wait for their own rotation"),
            Ok(Err(e)) => tracing::info!(vault = %credential.name, error = %e, "the vault was not read, and its drops wait for their own rotation"),
            Err(_) => tracing::info!(vault = %credential.name, "the vault did not answer within the bound, and its drops wait for their own rotation"),
        }
    }
    gone
}

/// Ask the relay a relay's credential names which rule it holds, in a channel
/// completed under the key the credential holds for it. A credential that holds
/// none says nothing to the relay, and names the act that mends it.
async fn read_rule(net: &impl Wire, store: &UserStore, credential: &OperatorCredential) -> UserResponse {
    let Operates::Relay { url, key, .. } = &credential.operates else {
        return refused(format!("{} is a vault's credential, and a rule is the relay's", kotton_wire::note::quoted(&credential.name)));
    };
    let Some(key) = key else {
        return refused(relay_showed_no_key_for_a_rule(&credential.name, url));
    };
    let said = tokio::time::timeout(WITHIN, net.relay(store, url, key, &credential.key, &OperatorSays::Read))
        .await
        .unwrap_or(Err(kotton_net::rendezvous::RendezvousError::NoAnswer { set: false }));
    rule_answer(said, &credential.name, &credential.key)
}

/// Set the relay's rule to `rule`, under the relay's `credential`: keys first
/// (minted if none are kept for the relay's key), kept sealed; then every vault this desktop told to stand
/// at that relay is told its reach set again with them — none when there is
/// none — and they go into this device's keyring; then the rule, at the relay.
/// Refused for a relay whose credential recorded no key: nothing could name it.
async fn set_rule(
    net: &impl Wire,
    users: &UserRegistry,
    record_stores: &RecordStores,
    store: &UserStore,
    credential: &OperatorCredential,
    rule: AdmissionRule,
) -> UserResponse {
    // One at a time with the looks: a rotation's keys are written by the same
    // read-then-write, and neither is written over by the other.
    let _one = one_at_a_time(store).await;
    set_rule_minting(net, users, record_stores, store, credential, rule, Invited::Kept, || Ok(())).await
}

/// What a set does with the *invited* key, and the key that opens, kept for its
/// relay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Invited {
    /// Sets the keys kept, each minted only where none is kept: a rule set, and
    /// a rotation being finished.
    Kept,
    /// Mints a new pair — a look's rotation, or `relay rotate`'s — and marks
    /// the rotation begun, dated now ([`RelayKeys::rotation_begun`],
    /// [`RelayKeys::begun_at`]), in the same sealed write as the key, so no
    /// stop leaves the key kept unmarked. A mark already standing stays, with
    /// the newer key and its date.
    New,
}

/// [`set_rule`], with `minted` run once the keys are kept and before any vault
/// or relay is told them: a rotation owed to a waiting drop records there that
/// its key is minted ([`mark_minted`]). Where that cannot be recorded nothing
/// is told, the keys from before are kept again, and the set is refused. The
/// keys, and the mark of a rotation begun with its date ([`Invited`]), are
/// one write. The caller holds [`one_at_a_time`].
#[allow(clippy::too_many_arguments)]
async fn set_rule_minting(
    net: &impl Wire,
    users: &UserRegistry,
    record_stores: &RecordStores,
    store: &UserStore,
    credential: &OperatorCredential,
    rule: AdmissionRule,
    invited: Invited,
    minted: impl FnOnce() -> anyhow::Result<()> + Send,
) -> UserResponse {
    let runtime = net.runtime();
    let name = credential.name.as_str();
    let Operates::Relay { url: relay, key, .. } = &credential.operates else {
        return refused(format!("{name_quoted} is a vault's credential, and a rule is the relay's", name_quoted = kotton_wire::note::quoted(name)));
    };
    let Some(id) = *key else {
        return refused(relay_showed_no_key_for_a_rule(name, relay));
    };
    let relay = relay.clone();
    // 1. The keys, kept before anything is sent anywhere — with the mark of a
    // rotation begun, and its date, in the same write where a key is minted.
    let mut all = match kept_keys(store) {
        Ok(a) => a,
        Err(e) => return refused(format!("the relay keys kept here do not open: {e:#}")),
    };
    let before = all.clone();
    let existing = all.iter().find(|k| k.relay() == Some(id)).cloned();
    let minting = invited == Invited::New;
    let begun_at = if minting { kotton_peer::rendezvous::unix_now() } else { 0 };
    let keys = match existing {
        Some(mut k) => {
            if minting {
                k.invited = AdmissionKey::generate().to_text();
                k.opens = AdmissionKey::generate().to_text();
                k.rotation_begun = true;
                k.begun_at = begun_at;
            } else if k.opens().is_none() {
                // Kept before the key that opens was read: one is minted now.
                k.opens = AdmissionKey::generate().to_text();
            }
            k
        }
        None => RelayKeys {
            key: hex::encode(id),
            mine: AdmissionKey::generate().to_text(),
            invited: AdmissionKey::generate().to_text(),
            opens: AdmissionKey::generate().to_text(),
            rotation_begun: minting,
            begun_at,
        },
    };
    all.retain(|k| k.relay() != Some(id));
    all.push(keys.clone());
    if let Err(e) = keep_keys(store, &all) {
        return refused(format!("could not keep the relay's keys: {e:#}"));
    }
    if let Err(e) = minted() {
        // Nothing was told: the keys from before are kept again, and the next
        // look mints its own.
        let put_back = match keep_keys(store, &before) {
            Ok(()) => "the keys from before are kept again".to_string(),
            Err(back) => format!("the new keys stay kept, as the keys from before could not be put back: {back:#}"),
        };
        return refused(format!(
            "the relay's key was not rotated and no vault or relay was told anything: the record that its new invited key \
             is minted could not be kept ({e:#}); {put_back}"
        ));
    }
    // 2. To every vault this desktop told to stand at this relay — its whole
    // reach set again, the keys riding with the relay they belong to — and into
    // this device's keyring. A vault needs *mine* to go on reserving at its
    // relay under *only my devices*, and the key that opens to hand its tenants.
    // Found by
    // the relay's key in the desktop's own record: a relay no vault was told to
    // stand at tells none.
    let kept = match held(store) {
        Ok(k) => k,
        Err(e) => return refused(format!("the operator credentials kept here do not open: {e:#}")),
    };
    let told = stands(store).unwrap_or_default();
    for vault in &kept {
        let Some(v) = vault_key(vault) else { continue };
        let Some(at) = told.iter().find(|t| t.vault == hex::encode(v)) else { continue };
        let set: Vec<RelayId> = at.relays.iter().filter_map(|r| relay_id(Some(&r.key))).collect();
        if !set.contains(&id) {
            continue;
        }
        if let Err(e) = tell(net, store, vault, &set).await {
            return refused(format!("the vault {} did not take the relay's keys: {e}", kotton_wire::note::quoted(&vault.name)));
        }
    }
    if let Some(m) = AdmissionKey::parse(&keys.mine) {
        runtime.reachability().relay_keys().hold_as_operator(store.user_id(), &id, Some(relay.as_str()), m, keys.opens());
    }
    // A new key that opens is a new note for every contact. Under *the people I
    // invite* — the one rule that reads it — handed over before the relay is
    // told: the set drops every
    // reservation it refuses, and a contact whose own reach is this relay and
    // who holds no key yet could be handed the note carrying it only while the
    // relay still admits them. A
    // contact not reached now is not waited for; the keeper tries again, and
    // reaches them only if their reach is somewhere this rule does not govern.
    runtime.reach_changed().notify_one();
    if rule == AdmissionRule::PeopleIInvite {
        super::reach_keeper::hand_to_contacts(runtime, users, record_stores, store.user_id()).await;
    }
    // 3. The rule, with the keys, at the relay. A key the relay already holds
    // is not a rotation there, so sending both every time changes nothing but
    // what did change.
    let key_of = |text: &str| AdmissionKey::parse(text).map(|k| k.to_bytes());
    let (Some(mine), Some(invited), Some(opens)) = (key_of(&keys.mine), key_of(&keys.invited), key_of(&keys.opens)) else {
        return refused(format!("the keys kept here for the relay {name_quoted} do not read, so nothing was said to it", name_quoted = kotton_wire::note::quoted(name)));
    };
    let set = OperatorSays::Set { rule, mine: Some(mine), invited: Some(invited), opens: Some(opens) };
    let Ok(said) = tokio::time::timeout(WITHIN, net.relay(store, &relay, &id, &credential.key, &set)).await else {
        return refused(set_not_answered_within(name));
    };
    let answer = rule_answer(said, name, &credential.key);
    // The relay answered a set: a rotation begun here — by `relay rotate` or
    // by a look — is finished, and the verb said again mints anew.
    if matches!(answer, UserResponse::RelayRule { .. }) {
        if let Err(e) = rotation_answered(store, &id) {
            tracing::warn!(relay = %name, error = %e, "the relay answered the set, and its keys still say a rotation was begun");
        }
    }
    answer
}

/// The relay `relay` answered a set of its rule: the mark that a rotation was
/// begun there ([`RelayKeys::rotation_begun`]) is cleared, and its date
/// ([`RelayKeys::begun_at`]) with it, in one write: the date stands only while
/// its mark does.
fn rotation_answered(store: &UserStore, relay: &RelayId) -> anyhow::Result<()> {
    let mut all = kept_keys(store)?;
    let Some(k) = all.iter_mut().find(|k| k.relay() == Some(*relay) && (k.rotation_begun || k.begun_at != 0)) else {
        return Ok(());
    };
    k.rotation_begun = false;
    k.begun_at = 0;
    keep_keys(store, &all)
}

/// Send `requests` one after another, each only once the one before it was
/// answered with what it asked for ([`as_asked`]). The answer is the first
/// request's — the verb's own, the invite's text for an invite — unless one
/// is answered otherwise, and then it is that answer, handed back unread, and
/// nothing after it is sent.
///
/// **The number follows the invite itself, not the absence of a refusal**
/// (#114). Read the other way, by a list of refusals (`Error`, then
/// `VaultKeepsAlready`), any refusal a release added and the list missed let
/// `SetQuota` follow it and reset a kept tenant's number, which is what
/// [`requests_for`]'s order exists to prevent. Read this way there is no list
/// to miss: an answer this desktop does not know is not the invite, so
/// nothing follows it, and its reader says it.
async fn in_order<F, Fut>(requests: Vec<VaultPeerRequest>, mut send: F) -> anyhow::Result<UserResponse>
where
    F: FnMut(VaultPeerRequest) -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<UserResponse>>,
{
    let mut answer = None;
    for request in requests {
        let said = send(request.clone()).await?;
        if !as_asked(&request, &said) {
            return Ok(said);
        }
        answer.get_or_insert(said);
    }
    Ok(answer.unwrap_or_else(|| refused("no request was sent")))
}

/// Whether `said` is what `request` asked the vault for, so the requests after
/// it in [`requests_for`] may follow: an invite's answer is the invite, a
/// number's is the pool's readout. Every other answer is not, and nor is any
/// answer to a request no other follows — [`in_order`] hands it back as it is.
fn as_asked(request: &VaultPeerRequest, said: &UserResponse) -> bool {
    matches!(
        (request, said),
        (VaultPeerRequest::DeviceInvite { .. }, UserResponse::PairAdvertising { .. })
            | (VaultPeerRequest::SetQuota { .. }, UserResponse::VaultCapacityResult { .. })
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// **A kept credential whose vault was not told where to stand is answered
    /// as kept, carrying why** — never a refusal, which would send the person
    /// to enrol a key already taken.
    #[test]
    fn a_vault_not_told_where_to_stand_is_answered_kept_with_why() {
        let why = || {
            Err::<(), _>(Unstood {
                why: UnstoodWhy::NotTold,
                reason: "the vault `kotton` could not be reached".into(),
                relays: Vec::new(),
            })
        };
        match kept_answer("kotton".into(), OperatedService::Vault, why()) {
            UserResponse::OperatorEnrolled { name, service, unstood } => {
                assert_eq!((name.as_str(), service), ("kotton", OperatedService::Vault));
                assert_eq!(unstood.map(|u| (u.why, u.reason)), Some((UnstoodWhy::NotTold, "the vault `kotton` could not be reached".into())));
            }
            other => panic!("a kept enrol was answered {other:?}"),
        }
        assert!(matches!(
            kept_answer("gate".into(), OperatedService::Relay, Ok(())),
            UserResponse::OperatorEnrolled { unstood: None, .. }
        ));
    }

    fn a_store(temp: &tempfile::TempDir) -> UserStore {
        UserStore::create(
            "lee",
            "did:key:z6MkLeeDesk",
            temp.path().to_path_buf(),
            kotton_store::runtime::UserKeys::new(Some([7u8; 32])),
            &kotton_store::LocalShelves(kotton_fs::OsFilesystem),
        )
        .expect("a store")
    }

    async fn a_runtime(temp: &tempfile::TempDir) -> DeviceRuntime {
        let secrets: Arc<dyn kotton_sys::secret::SecretsStore + Send + Sync> = Arc::new(kotton_secret::MemorySecrets::new());
        DeviceRuntime::new_with_secrets(temp.path().join("device"), kotton_device::config::RuntimeConfig::default(), secrets)
            .await
            .expect("a device runtime")
    }

    fn a_vault(name: &str) -> OperatorCredential {
        OperatorCredential {
            name: name.into(),
            key: ed25519_dalek::SigningKey::from_bytes(&[1u8; 32]),
            operates: Operates::Vault { vault: [2u8; 32], addr: None },
        }
    }

    fn a_relay(name: &str, url: &str, key: [u8; 32]) -> OperatorCredential {
        OperatorCredential {
            name: name.into(),
            key: ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]),
            operates: Operates::Relay { url: url.into(), key: Some(key), rule: None },
        }
    }

    /// **Which minted key a line completes, decided before anything is
    /// dialled, with no name given.** The one key waiting for the
    /// line's kind is the one, and the name is the mint's — never a key of the
    /// other kind, so this is red when a line is matched to the wrong mint.
    /// Several of its kind waiting is a question, never a guess, and asked only
    /// then: a key of the other kind waiting beside one of this kind is not.
    /// The answer must name a key still waiting for the line's kind. A line for
    /// an instance already operated completes nothing; an answer naming a key
    /// already kept is a second instance under it, refused with the remedy; and
    /// a line for which nothing waits names the mint, and the reuse it may be.
    #[test]
    fn a_line_completes_the_one_key_waiting_for_its_kind_and_asks_only_between_several() {
        use kotton_wire::line::InstanceLine;
        let minted = |kind, name: &str, seed: u8| {
            kotton_peer::operator::minted_text(kind, name, &ed25519_dalek::SigningKey::from_bytes(&[seed; 32]), None).unwrap()
        };
        let line = InstanceLine::new(OperatedService::Vault, "203.0.113.9:7710", [9u8; 32]).unwrap();
        let relay_line = InstanceLine::new(OperatedService::Relay, "http://203.0.113.9:7700", [8u8; 32]).unwrap();
        let key = |name: &str, text: &str| Completes::Key { name: name.into(), text: text.into() };

        // One of each kind waiting: each line completes its own kind's key, under the mint's name.
        let waiting = vec![minted(OperatedService::Relay, "gate", 5), minted(OperatedService::Vault, "attic", 4)];
        assert_eq!(completes(&[], &waiting, None, &line), Ok(key("attic", &waiting[1])), "the vault's key, by the mint's name");
        assert_eq!(completes(&[], &waiting, None, &relay_line), Ok(key("gate", &waiting[0])), "the relay's key, by the mint's name");
        // A line never completes a key of the other kind, named or not.
        let relays_only = &waiting[..1];
        assert!(completes(&[], relays_only, None, &line).is_err(), "a vault's line completed the relay's key");
        assert!(completes(&[], relays_only, Some("gate"), &line).is_err(), "a vault's line completed the relay's key by its name");

        // Two of its kind: asked, never guessed — and the answer is held to a key still waiting.
        let several = [waiting.clone(), vec![minted(OperatedService::Vault, "home", 6)]].concat();
        assert_eq!(completes(&[], &several, None, &line), Ok(Completes::Which(vec!["attic".into(), "home".into()])));
        assert_eq!(completes(&[], &several, Some("home"), &line), Ok(key("home", &several[2])));
        assert_eq!(completes(&[], &several, Some("attic"), &line), Ok(key("attic", &several[1])));
        let nope = completes(&[], &several, Some("nope"), &line).unwrap_err();
        assert!(nope.contains("no key waiting for a vault called `nope`") && nope.contains(&format!("{}, {}", kotton_wire::note::quoted("attic"), kotton_wire::note::quoted("home"))), "{nope}");
        assert_eq!(completes(&[], &several, None, &relay_line), Ok(key("gate", &several[0])), "a relay's line is not asked about vaults");

        let operated = OperatorCredential { operates: Operates::Vault { vault: [9u8; 32], addr: None }, ..a_vault("old") };
        let again = completes(&[operated], &waiting, None, &line).unwrap_err();
        assert!(again.contains("already operates the vault at 203.0.113.9:7710 as `old`"), "{again}");

        let kept = a_vault("kotton");
        let revoke = format!("`kvaultd operator revoke {}`", hex::encode(kept.key.verifying_key().to_bytes()));
        let reused = completes(std::slice::from_ref(&kept), &[minted(OperatedService::Vault, "kotton", 7)], Some("kotton"), &line).unwrap_err();
        assert!(reused.contains("one key operates two instances") && reused.contains(&revoke), "{reused}");
        assert!(reused.contains("`mint vault <a new name>`") && reused.contains("then `enrol <this line>`"), "{reused}");

        let maybe = completes(&[kept], relays_only, None, &line).unwrap_err();
        assert!(maybe.contains("minted no key waiting for a vault") && maybe.contains("If the vault at 203.0.113.9:7710"), "{maybe}");
        assert!(maybe.contains("one key now operates two instances") && maybe.contains(&revoke), "{maybe}");
        let nothing = completes(&[], relays_only, None, &line).unwrap_err();
        assert!(nothing.contains("minted no key waiting for a vault") && nothing.contains("`mint vault`,"), "{nothing}");
        for said in [&nope, &again, &reused, &maybe, &nothing] {
            assert!(!said.contains("vault enrol") && !said.contains("relay enrol"), "a verb that is gone: {said}");
        }
    }

    /// **`enrol` answers each line, in the order given, and a question dials
    /// nothing.** Three things pasted at once — a vault's line with
    /// two vault keys waiting, a relay's line with no relay key waiting, and a
    /// word — come back as three readouts in that order: the vault's asks
    /// which, naming both and dialling nothing; the relay's is refused before
    /// any dial, naming the mint; the word is no line. An answer that names no
    /// key waiting is refused undialled too, and every key still waits.
    #[tokio::test]
    async fn the_lines_are_answered_in_the_order_given_and_a_question_dials_nothing() {
        use kotton_wire::ipc::{LineCame, LineToEnrol};
        use kotton_wire::line::InstanceLine;
        let temp = tempfile::tempdir().unwrap();
        let store = std::sync::Arc::new(a_store(&temp));
        let runtime = a_runtime(&temp).await;
        let (users, stores) = (UserRegistry::new(), RecordStores::new());
        users.install_for_a_case("lee".to_string(), store.clone());
        for name in ["home", "attic"] {
            assert!(matches!(mint(&users, "lee", OperatedService::Vault, Some(name), None), UserResponse::OperatorMinted { .. }));
        }
        let vault = InstanceLine::new(OperatedService::Vault, "203.0.113.9:7710", [9u8; 32]).unwrap().to_text();
        let relay = InstanceLine::new(OperatedService::Relay, "http://203.0.113.9:7700", [8u8; 32]).unwrap().to_text();
        let given = |line: &str, mint: Option<&str>| LineToEnrol { line: line.into(), mint: mint.map(str::to_string) };
        let answer = enrol_lines(&runtime, &users, &stores, "lee", &[given(&vault, None), given(&relay, None), given("kotton", None)]).await;
        let UserResponse::OperatorEnrolledLines { lines } = answer else { panic!("{answer:?}") };
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert_eq!((lines[0].line.as_str(), lines[0].kind), (vault.as_str(), Some(OperatedService::Vault)));
        assert_eq!(lines[0].came_to, LineCame::Which { names: vec!["home".into(), "attic".into()] });
        assert_eq!((lines[1].line.as_str(), lines[1].kind), (relay.as_str(), Some(OperatedService::Relay)));
        assert!(matches!(&lines[1].came_to, LineCame::Refused { why } if why.contains("minted no key waiting for a relay")), "{lines:?}");
        assert_eq!((lines[2].line.as_str(), lines[2].kind), ("kotton", None));
        assert!(matches!(lines[2].came_to, LineCame::Refused { .. }), "{lines:?}");
        for l in &lines {
            assert_eq!((l.dialled, l.reached, l.matched), (false, None, None), "dialled: {l:?}");
        }
        let answer = enrol_lines(&runtime, &users, &stores, "lee", &[given(&vault, Some("nope"))]).await;
        let UserResponse::OperatorEnrolledLines { lines } = answer else { panic!("{answer:?}") };
        assert!(matches!(&lines[0].came_to, LineCame::Refused { why } if why.contains("`home`, `attic`")) && !lines[0].dialled, "{lines:?}");
        let UserResponse::OperatorMints { mints } = mints(&users, "lee") else { panic!() };
        assert_eq!(mints.len(), 2, "a key was spent: {mints:?}");
    }

    /// **A relay that proved its line's key is held to the minted key by its
    /// answer to an operator's read, and not admitted keeps nothing.** The
    /// rule is the relay standing the key; a read answered as a set is
    /// answered is not the rule, and keeps nothing. Not admitted is the relay's own word and says one of
    /// two things and not which, so it is not told as the key not matching: it
    /// is said with both, the enrol at the host for the first, the upgrade for
    /// the second, and, only when the key was chosen among several, the line
    /// enrolled again under another. A channel that ended with no answer, or
    /// none, cannot say, and keeps nothing either.
    #[test]
    fn a_relay_is_held_to_the_minted_key_by_its_answer_to_an_operators_read() {
        use kotton_net::rendezvous::RendezvousError;
        use kotton_wire::line::InstanceLine;
        use kotton_wire::relay::RuleHeld;
        let credential = a_relay("gate", "http://203.0.113.9:7700", [8u8; 32]);
        let line = InstanceLine::new(OperatedService::Relay, "http://203.0.113.9:7700", [8u8; 32]).unwrap();
        let held = RuleHeld { rule: AdmissionRule::OnlyMyDevices, mine: 0, invited: 0, opens: 0 };
        assert!(held_at_the_relays_door(&credential, &line, false, Some(Ok(OperatorAnswer::Rule(held)))).is_ok());
        for not_the_rule in [OperatorAnswer::NoKeyTheRuleReads(held), OperatorAnswer::OpensStands(held), OperatorAnswer::CouldNotKeep(held)] {
            let not = held_at_the_relays_door(&credential, &line, false, Some(Ok(not_the_rule))).unwrap_err();
            assert_eq!((not.reached, not.matched_not), (Some(true), false), "{not:?}");
            assert!(not.why.contains("not with the rule") && not.why.contains("nothing is kept"), "{}", not.why);
        }

        let not_admitted = || Some(Err(RendezvousError::NotAdmitted));
        let key = hex::encode(credential.key.verifying_key().to_bytes());
        let chosen = held_at_the_relays_door(&credential, &line, true, not_admitted()).unwrap_err();
        assert_eq!((chosen.reached, chosen.matched_not), (Some(true), false), "{chosen:?}");
        assert!(
            chosen.why.contains("the relay at http://203.0.113.9:7700 proved the key its line names and, asked as its operator under the key minted for the relay `gate`, did not admit the request, by its own word"),
            "{}",
            chosen.why
        );
        assert!(chosen.why.contains("nothing is kept, and the key still waits"), "{}", chosen.why);
        assert!(chosen.why.contains("choose that one") && chosen.why.contains(&format!("`{}`", enrol_at(OperatedService::Relay, &key))), "{}", chosen.why);
        let only = held_at_the_relays_door(&credential, &line, false, not_admitted()).unwrap_err();
        assert!(!only.why.contains("choose that one") && only.why.contains(&enrol_at(OperatedService::Relay, &key)), "{}", only.why);
        for said in [&chosen.why, &only.why] {
            assert!(said.contains("may not be one of its operators") && said.contains("a build before an operator's ask"), "both meanings: {said}");
            assert!(said.contains("upgrade it"), "what mends the second: {said}");
        }

        let unanswered = held_at_the_relays_door(&credential, &line, true, Some(Err(RendezvousError::NoAnswer { set: false }))).unwrap_err();
        assert_eq!((unanswered.reached, unanswered.matched_not), (Some(true), false), "{unanswered:?}");
        assert!(unanswered.why.contains("did not answer as its operator") && unanswered.why.contains("nothing is kept"), "{}", unanswered.why);
        let silent = held_at_the_relays_door(&credential, &line, true, None).unwrap_err();
        assert_eq!((silent.reached, silent.matched_not), (Some(true), false), "{silent:?}");
        assert!(silent.why.contains(&format!("within {}s", WITHIN.as_secs())), "{}", silent.why);
    }

    /// **A vault that proved its line's key is held to the minted key by its
    /// own answer to the operator's read, and only its handshake refusal is
    /// told as the key not matching** (#114: every error after the dial was).
    /// The read answered is the vault standing the key. Its refusal at the
    /// handshake, under keys only the vault holds, is `matched: false`, said as
    /// the vault not created for that key. A wire cut after the dial — by the
    /// vault or by whatever stands between — an error answered, an answer of
    /// another kind, or none does not say: it is never told as the key not
    /// matching, is said as the vault not answering as its operator, and keeps
    /// nothing.
    #[test]
    fn a_vault_is_held_to_the_minted_key_by_its_own_refusal_alone() {
        use kotton_wire::line::InstanceLine;
        let credential = a_vault("home");
        let line = InstanceLine::new(OperatedService::Vault, "203.0.113.7:7444", [2u8; 32]).unwrap();
        let read = UserResponse::VaultTenants { tenants: Vec::new() };
        assert!(held_by_the_vaults_answer(&credential, &line, Some(Ok(read))).is_ok());

        let not_admitted = anyhow::Error::new(kotton_sys::net::TransportError::NotAdmitted).context("relay dial");
        let not_here = held_by_the_vaults_answer(&credential, &line, Some(Err(not_admitted))).unwrap_err();
        assert_eq!((not_here.reached, not_here.matched_not), (Some(true), true), "{not_here:?}");
        assert!(
            not_here.why.contains("the vault at 203.0.113.7:7444 proved the key its line names and refused the key minted for the vault `home`"),
            "{}",
            not_here.why
        );
        assert!(not_here.why.contains("it was not created for that key") && not_here.why.contains("nothing is kept"), "{}", not_here.why);

        let unsaid: [(&str, Option<anyhow::Result<UserResponse>>); 4] = [
            ("a cut wire", Some(Err(anyhow::anyhow!("read response length failed: closed by peer: 0")))),
            ("an error answered", Some(Ok(UserResponse::Error { message: "no".into() }))),
            ("an answer of another kind", Some(Ok(UserResponse::Ok))),
            ("no answer", None),
        ];
        for (what, said) in unsaid {
            let unsure = held_by_the_vaults_answer(&credential, &line, said).unwrap_err();
            assert_eq!((unsure.reached, unsure.matched_not), (Some(true), false), "{what} was told as the key not matching: {unsure:?}");
            assert!(unsure.why.contains("the vault at 203.0.113.7:7444 proved"), "{what}: {}", unsure.why);
            assert!(unsure.why.contains("did not answer as its operator") && unsure.why.contains("nothing is kept"), "{what}: {}", unsure.why);
            assert!(!unsure.why.contains("not created for that key"), "{what} was said as the vault's refusal: {}", unsure.why);
        }
    }

    fn refusal(answer: UserResponse) -> String {
        match answer {
            UserResponse::Error { message } => message,
            other => panic!("`vault stand` answered {other:?} where it told nothing"),
        }
    }

    /// **`after_kept` answers why when the store does not open, never `Ok`.**
    /// It is handed the credential its caller kept, so a credential not
    /// there is no case it has; a kept list that does not open tells nothing,
    /// and [`tell`] answers why.
    #[tokio::test]
    async fn after_kept_answers_why_when_the_vaults_credential_does_not_read_back() {
        let temp = tempfile::tempdir().unwrap();
        let store = a_store(&temp);
        let runtime = a_runtime(&temp).await;
        let (users, stores) = (UserRegistry::new(), RecordStores::new());
        kotton_store::runtime::private::write(&store, KEPT, b"not the kept list").unwrap();
        let unread = after_kept(&runtime, &users, &stores, &store, &a_vault("kotton"), false).await;
        let unread = unread.expect_err("a store that does not open was answered as told");
        assert_eq!(unread.why, UnstoodWhy::NotTold, "{unread}");
        assert!(unread.reason.contains("do not open"), "{unread}");
    }

    /// **`vault stand` tells the vault by the credential it is handed**, and
    /// answers *told* only when the vault took a set. `speak` found it; `stand` looks nothing up again, so a credential
    /// the store no longer returns cannot turn into *told where to stand*. Here
    /// the store holds nothing at all and the credential is handed in: the
    /// telling is made for it, finds no relay, and is refused for that cause.
    #[tokio::test]
    async fn vault_stand_tells_by_the_credential_it_is_handed() {
        let temp = tempfile::tempdir().unwrap();
        let store = a_store(&temp);
        let runtime = a_runtime(&temp).await;
        let message = refusal(stand(&Live(&runtime, &UserRegistry::new()), &store, &a_vault("kotton")).await);
        assert!(message.contains("operates no relay to tell the vault `kotton` of"), "{message}");
        assert!(message.contains("`enrol <the relay's line>`"), "{message}");
    }

    /// **A held relay at the address the vault was told, under another key, is
    /// a move, said as one.** The vault was told to stand at the relay whose key is
    /// `[4; 32]`, found at `U`; the relay this desktop holds at `U` now is
    /// `[5; 32]` — rebuilt. "Hold that relay again" would record `[5; 32]` and
    /// be refused here again, so the cause is `Moved`, with the address, and
    /// the refusal names the move by the held relay's name. Nothing is sent:
    /// the vault's record is what it was.
    #[tokio::test]
    async fn a_relay_rebuilt_at_the_told_address_is_a_move_and_is_said_as_one() {
        const U: &str = "http://203.0.113.9:7700";
        let temp = tempfile::tempdir().unwrap();
        let store = a_store(&temp);
        let runtime = a_runtime(&temp).await;
        let vault = a_vault("kotton");
        keep_credentials(&store, &[vault.clone(), a_relay("gate", U, [5u8; 32])]).unwrap();
        let before = StandsAt {
            vault: hex::encode([2u8; 32]),
            relays: vec![Stood { key: hex::encode([4u8; 32]), hint: format!("{U}/") }],
            told_at: 1,
        };
        keep_stands(&store, std::slice::from_ref(&before)).unwrap();

        let why = stand_as_told(&Live(&runtime, &UserRegistry::new()), &store, &vault).await.expect_err("a rebuilt relay is not a telling");
        assert_eq!(why.why, UnstoodWhy::Moved, "{why}");
        assert_eq!(
            why.relays,
            vec![UnstoodRelay { hint: format!("{U}/"), state: UnstoodRelayState::Moved, name: Some("gate".into()) }]
        );
        let message = refusal(stand(&Live(&runtime, &UserRegistry::new()), &store, &vault).await);
        assert!(message.contains("`vault move kotton gate`"), "the move, by the held relay's name: {message}");
        assert!(message.contains("to stand the vault 'kotton' there"), "{message}");
        assert!(message.contains("*Move…*"), "{message}");
        assert!(!message.contains("hold that relay again"), "the act that loops: {message}");
        assert_eq!(stands(&store).unwrap(), vec![before], "nothing was told");

        // The same relay somewhere else is not a move: it is a relay no longer
        // held, and holding it again is the act.
        keep_credentials(&store, &[vault.clone(), a_relay("gate", "http://198.51.100.4:7700", [5u8; 32])]).unwrap();
        let why = stand_as_told(&Live(&runtime, &UserRegistry::new()), &store, &vault).await.expect_err("no relay the vault was told of is held");
        assert_eq!(why.why, UnstoodWhy::RelaysNotHeld, "{why}");
    }

    /// **A relay address is compared by `same_relay_address`, the one
    /// comparison of an address.** A hint recorded with space around it is the same address
    /// as the credential's: the relay rebuilt there is a move. A comparator of
    /// its own that trims only `/` said otherwise, and sent the person to hold
    /// again a relay they already hold.
    #[tokio::test]
    async fn a_told_address_is_compared_as_every_relay_address_is() {
        const U: &str = "http://203.0.113.9:7700";
        let temp = tempfile::tempdir().unwrap();
        let store = a_store(&temp);
        let runtime = a_runtime(&temp).await;
        let vault = a_vault("kotton");
        keep_credentials(&store, &[vault.clone(), a_relay("gate", U, [5u8; 32])]).unwrap();
        let told = vec![Stood { key: hex::encode([4u8; 32]), hint: format!(" {U} ") }];
        keep_stands(&store, &[StandsAt { vault: hex::encode([2u8; 32]), relays: told, told_at: 1 }]).unwrap();
        let why = stand_as_told(&Live(&runtime, &UserRegistry::new()), &store, &vault).await.expect_err("a rebuilt relay is not a telling");
        assert_eq!(why.why, UnstoodWhy::Moved, "{why}");
    }

    /// **One relay rebuilt and another no longer held: the one that can be
    /// held again leads** (the driver's ruling on `3f8911bf`). Holding that
    /// relay again and `vault stand` works today; a move does not exist yet,
    /// so the cause is the one the person can act on, and each relay keeps its
    /// own state.
    #[tokio::test]
    async fn a_relay_rebuilt_beside_one_no_longer_held_leads_with_holding_again() {
        const U: &str = "http://203.0.113.9:7700";
        const GONE: &str = "http://198.51.100.4:7700";
        let temp = tempfile::tempdir().unwrap();
        let store = a_store(&temp);
        let runtime = a_runtime(&temp).await;
        let vault = a_vault("kotton");
        keep_credentials(&store, &[vault.clone(), a_relay("gate", U, [5u8; 32])]).unwrap();
        let told = vec![
            Stood { key: hex::encode([4u8; 32]), hint: U.into() },
            Stood { key: hex::encode([6u8; 32]), hint: GONE.into() },
        ];
        keep_stands(&store, &[StandsAt { vault: hex::encode([2u8; 32]), relays: told, told_at: 1 }]).unwrap();
        let why = stand_as_told(&Live(&runtime, &UserRegistry::new()), &store, &vault).await.expect_err("no relay the vault was told of is held");
        assert_eq!(why.why, UnstoodWhy::RelaysNotHeld, "{why}");
        let act = why.remedy("kotton");
        assert!(act.starts_with("hold that relay again"), "the act that works now leads: {act}");
        assert!(act.contains(GONE), "{act}");
        assert_eq!(
            why.relays,
            vec![
                UnstoodRelay { hint: U.into(), state: UnstoodRelayState::Moved, name: Some("gate".into()) },
                UnstoodRelay { hint: GONE.into(), state: UnstoodRelayState::NotHeld, name: None },
            ],
            "each relay keeps its own state"
        );
        assert!(act.contains("*Move…*"), "the rebuilt relay's act is still named: {act}");
    }

    /// **A vault told nothing, by a desktop that runs exactly one relay, is
    /// told to stand at that relay without asking** — the Default's first arm,
    /// decided before anything is dialled. With none it is told no relay; with
    /// a second it is asked (the test below). Once told, the set it was told is
    /// told again whatever this desktop runs now.
    #[tokio::test]
    async fn a_vault_told_nothing_by_a_desktop_running_one_relay_is_told_to_stand_there() {
        let temp = tempfile::tempdir().unwrap();
        let store = a_store(&temp);
        let vault = a_vault("kotton");
        keep_credentials(&store, std::slice::from_ref(&vault)).unwrap();
        assert_eq!(relays_to_tell(&store, &vault).expect("no relay is no question"), Vec::<RelayId>::new());

        keep_credentials(&store, &[vault.clone(), a_relay("gate", "http://203.0.113.9:7700", [4u8; 32])]).unwrap();
        assert_eq!(
            relays_to_tell(&store, &vault).expect("one relay is a telling, not a question"),
            vec![[4u8; 32]],
            "the one relay run here"
        );

        keep_stands(
            &store,
            &[StandsAt { vault: hex::encode([2u8; 32]), relays: vec![Stood { key: hex::encode([4u8; 32]), hint: "x".into() }], told_at: 1 }],
        )
        .unwrap();
        keep_credentials(
            &store,
            &[vault.clone(), a_relay("gate", "http://203.0.113.9:7700", [4u8; 32]), a_relay("attic", "http://198.51.100.4:7700", [5u8; 32])],
        )
        .unwrap();
        assert_eq!(
            relays_to_tell(&store, &vault).expect("a vault told once is told again, not asked"),
            vec![[4u8; 32]]
        );
    }

    /// **A vault told nothing, by a desktop that runs two relays, is asked and
    /// told nothing**: with exactly one relay
    /// the vault is told to stand there, and with more the person chooses. The
    /// cause is `Several`, listing each relay by its address and the name
    /// `vault move` takes; nothing is recorded as told.
    #[tokio::test]
    async fn a_vault_told_nothing_by_a_desktop_running_two_relays_is_asked_where_to_stand() {
        const A: &str = "http://203.0.113.9:7700";
        const B: &str = "http://198.51.100.4:7700";
        let temp = tempfile::tempdir().unwrap();
        let store = a_store(&temp);
        let runtime = a_runtime(&temp).await;
        let vault = a_vault("kotton");
        keep_credentials(&store, &[vault.clone(), a_relay("gate", A, [4u8; 32]), a_relay("attic", B, [5u8; 32])]).unwrap();
        let why = stand_as_told(&Live(&runtime, &UserRegistry::new()), &store, &vault).await.expect_err("two relays is a question, not a telling");
        assert_eq!(why.why, UnstoodWhy::Several, "{why}");
        assert_eq!(
            why.relays,
            vec![
                UnstoodRelay { hint: A.into(), state: UnstoodRelayState::Operated, name: Some("gate".into()) },
                UnstoodRelay { hint: B.into(), state: UnstoodRelayState::Operated, name: Some("attic".into()) },
            ]
        );
        assert!(stands(&store).unwrap().is_empty(), "nothing was told");
        let message = refusal(stand(&Live(&runtime, &UserRegistry::new()), &store, &vault).await);
        assert!(message.contains("`vault move kotton <relay>` with one of: gate, attic"), "{message}");
    }

    /// **`vault move` names a relay this desktop runs, by a key it recorded,
    /// or nothing is told.** A name it holds no relay credential under, and a
    /// relay whose credential recorded no key, are each refused in words, and
    /// the vault's record is what it was.
    #[tokio::test]
    async fn a_move_to_a_relay_not_run_here_or_with_no_key_is_refused_and_tells_nothing() {
        let temp = tempfile::tempdir().unwrap();
        let store = a_store(&temp);
        let runtime = a_runtime(&temp).await;
        let vault = a_vault("kotton");
        let keyless = OperatorCredential {
            name: "old".into(),
            key: ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]),
            operates: Operates::Relay { url: "http://192.0.2.1:7700".into(), key: None, rule: None },
        };
        keep_credentials(&store, &[vault.clone(), keyless]).unwrap();
        let message = refusal(move_to(&Live(&runtime, &UserRegistry::new()), &store, &vault, "gate").await);
        assert!(message.contains("runs no relay called `gate`"), "{message}");
        let message = refusal(move_to(&Live(&runtime, &UserRegistry::new()), &store, &vault, "old").await);
        assert!(message.contains("showed no key"), "{message}");
        assert!(stands(&store).unwrap().is_empty(), "nothing was told");
    }

    /// **A kept `kotton-operator 1` credential is dropped, and the person is
    /// told the re-make and revoke commands.** The first verb that
    /// finds one — here the mint that would re-make it — answers with the
    /// sentence and does nothing else; the credential goes, with the key
    /// minted in that form and the relay keys kept for its relay, and what is
    /// of the current form stays. The sentence names both new mints and the
    /// revoke at each service with the old key in it; a second verb finds
    /// nothing to drop and does what it was asked.
    #[test]
    fn a_first_form_credential_is_dropped_and_the_person_is_told_what_to_type() {
        use kotton_peer::operator::{FIRST_FORM, FIRST_FORM_NAME};
        let temp = tempfile::tempdir().unwrap();
        let store = std::sync::Arc::new(a_store(&temp));
        let users = UserRegistry::new();
        users.install_for_a_case("lee".to_string(), std::sync::Arc::clone(&store));

        let old = ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]);
        let old_public = hex::encode(old.verifying_key().to_bytes());
        let first = format!(
            "{FIRST_FORM}\n{FIRST_FORM_NAME}=kotton\noperator={}\nkey={old_public}\nvault={}\nrelay=http://203.0.113.9:7700\n",
            hex::encode(old.to_bytes()),
            hex::encode([9u8; 32])
        );
        let current = kotton_peer::operator::minted_text(OperatedService::Vault, "attic", &old, None).unwrap();
        let other_vault = format!(
            "{}vault={}\naddr=198.51.100.4:7710\n",
            current.replace("operates=vault\n", ""),
            hex::encode([8u8; 32])
        );
        let first_minted = format!("{FIRST_FORM}\n{FIRST_FORM_NAME}=kotton\noperator={}\nrule=anyone\n", hex::encode(old.to_bytes()));
        kotton_store::runtime::private::write(&store, KEPT, &serde_json::to_vec(&[first, other_vault]).unwrap()).unwrap();
        keep_minted(&store, &[first_minted, current.clone()]).unwrap();
        // Keys kept then, by the relay's URL, and keys kept now, by a
        // relay's key.
        let by_url = serde_json::json!({ "relay": "http://203.0.113.9:7700", "mine": "m", "invited": "i" });
        let by_key = serde_json::json!({ "key": hex::encode([4u8; 32]), "mine": "m", "invited": "i" });
        kotton_store::runtime::private::write(&store, KEYS, &serde_json::to_vec(&[by_url, by_key]).unwrap()).unwrap();

        let said = match mint(&users, "lee", OperatedService::Vault, Some("kotton"), None) {
            UserResponse::Error { message } => message,
            other => panic!("the mint went ahead over a first-form credential: {other:?}"),
        };
        let [at_vault, at_relay] = revoke_at_each_service(&old_public);
        for words in [
            "kotton-operator 1",
            "the host `kotton`",
            "`mint vault kotton`",
            "`mint relay kotton`",
            &format!("`{at_vault}`"),
            &format!("`{at_relay}`"),
            "Nothing else was done",
        ] {
            assert!(said.contains(words), "the sentence does not say {words:?}: {said}");
        }
        assert_eq!(at_vault, format!("kvaultd operator revoke {old_public}"));
        assert!(at_relay.ends_with(&format!("kotton-relay --state-dir /var/lib/kotton-relay operator revoke {old_public}")));

        // Dropped: the first form's credential, minted key and relay keys; the
        // current form's stay.
        let kept = held(&store).unwrap();
        assert_eq!(kept.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(), ["attic"]);
        assert_eq!(minted(&store).unwrap(), vec![current]);
        let relays: Vec<String> = kept_keys(&store).unwrap().into_iter().map(|k| k.key).collect();
        assert_eq!(relays, [hex::encode([4u8; 32])]);

        // Said once: the next verb does what it was asked.
        assert!(drop_unread(&store).unwrap().is_none());
        assert!(matches!(
            mint(&users, "lee", OperatedService::Vault, Some("kotton"), None),
            UserResponse::OperatorMinted { ref name, .. } if name == "kotton"
        ));
    }

    /// **A kept credential that stops reading is dropped and said, not logged.**
    /// A readout
    /// passes it over and drops nothing. The first verb that finds one — here a
    /// mint for another name — answers with the sentence and does nothing else:
    /// which credential, by its service and name; that its key is still
    /// enrolled there; the re-make, first, since a service never revokes its
    /// last operator; and that service's revoke with the old key in it — read
    /// from `key=`, or from the secret when the text has no `key=`. What reads
    /// stays, and a second verb finds nothing to drop. With a first-form
    /// credential beside it, one sentence says both and ends once.
    #[test]
    fn a_credential_that_stops_reading_is_dropped_and_the_person_is_told_its_revoke() {
        let temp = tempfile::tempdir().unwrap();
        let store = std::sync::Arc::new(a_store(&temp));
        let users = UserRegistry::new();
        users.install_for_a_case("lee".to_string(), std::sync::Arc::clone(&store));
        let kept_texts = |store: &UserStore| -> Vec<String> {
            serde_json::from_slice(&kotton_store::runtime::private::read(store, KEPT).unwrap().unwrap()).unwrap()
        };

        // A vault's credential with no address: a form this desktop no longer
        // reads. A relay's with a line the form does not have, and no `key=`.
        let vault = a_vault("kotton");
        let vault_public = hex::encode(vault.key.verifying_key().to_bytes());
        let stopped_vault = vault.to_text();
        assert!(OperatorCredential::parse(&stopped_vault).is_err(), "the fixture is a credential that does not read");
        let porch = ed25519_dalek::SigningKey::from_bytes(&[6u8; 32]);
        let porch_public = hex::encode(porch.verifying_key().to_bytes());
        let stopped_relay = format!(
            "{}\nname=porch\noperator={}\nrelay=http://203.0.113.9:7700\ncolour=blue\n",
            kotton_peer::operator::MAGIC,
            hex::encode(porch.to_bytes())
        );
        let readable = a_relay("gate", "http://198.51.100.7:7700", [4u8; 32]).to_text();
        kotton_store::runtime::private::write(
            &store,
            KEPT,
            &serde_json::to_vec(&[stopped_vault, readable.clone(), stopped_relay]).unwrap(),
        )
        .unwrap();

        // The readout passes them over, and drops nothing.
        assert_eq!(held(&store).unwrap().iter().map(|c| c.name.as_str()).collect::<Vec<_>>(), ["gate"]);
        assert_eq!(kept_texts(&store).len(), 3);

        let said = match mint(&users, "lee", OperatedService::Vault, Some("cellar"), None) {
            UserResponse::Error { message } => message,
            other => panic!("the mint went ahead over a credential that stopped reading: {other:?}"),
        };
        let [vault_revoke, _] = revoke_at_each_service(&vault_public);
        let [_, relay_revoke] = revoke_at_each_service(&porch_public);
        for words in [
            "the vault `kotton`",
            "still enrolled at the vault",
            &format!("`{vault_revoke}`"),
            "`mint vault kotton`",
            "`kvaultd operator enrol <the new key>`",
            "`enrol <the vault's line>`",
            "the relay `porch`",
            "still enrolled at the relay",
            &format!("`{relay_revoke}`"),
            "`mint relay porch`",
            "`enrol <the relay's line>`",
            "never revokes its last operator",
            "Nothing else was done",
        ] {
            assert!(said.contains(words), "the sentence does not say {words:?}: {said}");
        }
        assert_eq!(vault_revoke, format!("kvaultd operator revoke {vault_public}"));
        assert!(relay_revoke.ends_with(&format!("operator revoke {porch_public}")));

        // Dropped: the two that stopped reading; what reads stays.
        assert_eq!(kept_texts(&store), vec![readable]);
        assert!(drop_unread(&store).unwrap().is_none());
        assert!(matches!(
            mint(&users, "lee", OperatedService::Vault, Some("cellar"), None),
            UserResponse::OperatorMinted { ref name, .. } if name == "cellar"
        ));

        // Beside a first-form credential: one sentence, ending once.
        let first = format!(
            "{}\n{}=attic\nkey={porch_public}\n",
            kotton_peer::operator::FIRST_FORM,
            kotton_peer::operator::FIRST_FORM_NAME
        );
        kotton_store::runtime::private::write(&store, KEPT, &serde_json::to_vec(&[first, a_vault("kotton").to_text()]).unwrap())
            .unwrap();
        let both = drop_unread(&store).unwrap().expect("both are said");
        assert!(both.contains("the vault `kotton`") && both.contains("the host `attic`"), "{both}");
        assert_eq!(both.matches(SAID_AGAIN).count(), 1, "{both}");
        assert_eq!(kept_texts(&store), Vec::<String>::new());
    }

    /// **A drop that cannot read everything it decides on writes nothing.**
    /// A credential that stopped reading
    /// sits beside a list of minted keys that will not open, then beside a
    /// first-form credential and relay keys that will not open: each time the
    /// drop fails, and the kept credentials are as they were, so the next verb
    /// can still say them. Once the store opens, the drop says the credential,
    /// with its key and its revoke.
    #[test]
    fn a_drop_that_cannot_read_everything_writes_nothing() {
        let temp = tempfile::tempdir().unwrap();
        let store = a_store(&temp);
        let kept_texts = |store: &UserStore| -> Vec<String> {
            serde_json::from_slice(&kotton_store::runtime::private::read(store, KEPT).unwrap().unwrap()).unwrap()
        };
        let vault = a_vault("kotton");
        let stopped = vault.to_text();
        kotton_store::runtime::private::write(&store, KEPT, &serde_json::to_vec(std::slice::from_ref(&stopped)).unwrap()).unwrap();

        kotton_store::runtime::private::write(&store, MINTED, b"not the minted list").unwrap();
        assert!(drop_unread(&store).is_err(), "a minted list that does not open is a store that does not open");
        assert_eq!(kept_texts(&store), vec![stopped.clone()], "the credential went unsaid");
        keep_minted(&store, &[]).unwrap();

        let first = format!(
            "{}\n{}=attic\nkey={}\n",
            kotton_peer::operator::FIRST_FORM,
            kotton_peer::operator::FIRST_FORM_NAME,
            hex::encode([5u8; 32])
        );
        let both = vec![stopped.clone(), first];
        kotton_store::runtime::private::write(&store, KEPT, &serde_json::to_vec(&both).unwrap()).unwrap();
        kotton_store::runtime::private::write(&store, KEYS, b"not the relay keys").unwrap();
        assert!(drop_unread(&store).is_err(), "relay keys that do not open are a store that does not open");
        assert_eq!(kept_texts(&store), both, "a credential went unsaid");

        keep_keys(&store, &[]).unwrap();
        let said = drop_unread(&store).unwrap().expect("both are said once the store opens");
        let [revoke, _] = revoke_at_each_service(&hex::encode(vault.key.verifying_key().to_bytes()));
        assert!(said.contains(&format!("`{revoke}`")) && said.contains("the host `attic`"), "{said}");
        assert_eq!(kept_texts(&store), Vec::<String>::new());
    }

    /// **`mint vault` and `mint relay` make different keys**, and a
    /// vault's mint takes no rule — the rule is the relay's.
    #[test]
    fn a_vault_and_a_relay_minted_under_one_name_are_two_keys() {
        let temp = tempfile::tempdir().unwrap();
        let store = std::sync::Arc::new(a_store(&temp));
        let users = UserRegistry::new();
        users.install_for_a_case("lee".to_string(), store);
        let key = |answer| match answer {
            UserResponse::OperatorMinted { key, .. } => key,
            other => panic!("{other:?}"),
        };
        let vault = key(mint(&users, "lee", OperatedService::Vault, Some("kotton"), None));
        let relay = key(mint(&users, "lee", OperatedService::Relay, Some("kotton"), Some(AdmissionRule::PeopleIInvite)));
        assert_ne!(vault, relay);
        assert!(matches!(
            mint(&users, "lee", OperatedService::Vault, Some("kotton"), Some(AdmissionRule::Anyone)),
            UserResponse::Error { .. }
        ));
    }

    /// **A bare `mint` lists each key minted and not yet enrolled, by name and
    /// kind, with its public half and never its secret.** Minting again under a name replaces the key it waited with, and a
    /// key whose credential is kept is no longer listed.
    #[test]
    fn the_keys_minted_and_not_yet_enrolled_are_listed_by_name_and_kind() {
        let temp = tempfile::tempdir().unwrap();
        let store = std::sync::Arc::new(a_store(&temp));
        let users = UserRegistry::new();
        users.install_for_a_case("lee".to_string(), store.clone());
        let key = |answer| match answer {
            UserResponse::OperatorMinted { key, .. } => key,
            other => panic!("{other:?}"),
        };
        let listed = |users: &UserRegistry| match mints(users, "lee") {
            UserResponse::OperatorMints { mints } => mints,
            other => panic!("{other:?}"),
        };
        assert_eq!(listed(&users), Vec::new(), "nothing minted, nothing waiting");

        let first = key(mint(&users, "lee", OperatedService::Vault, Some("kotton"), None));
        let gate = key(mint(&users, "lee", OperatedService::Relay, Some("gate"), None));
        let again = key(mint(&users, "lee", OperatedService::Vault, Some("kotton"), None));
        assert_ne!(first, again, "a mint again is a new key");
        let waiting = |name: &str, service, key: &str| kotton_wire::ipc::MintWaiting {
            name: name.into(),
            service,
            key: key.into(),
        };
        assert_eq!(
            listed(&users),
            vec![waiting("gate", OperatedService::Relay, &gate), waiting("kotton", OperatedService::Vault, &again)],
            "one per kind and name, the newest key for each"
        );
        let said = serde_json::to_string(&mints(&users, "lee")).unwrap();
        for text in minted(&store).unwrap() {
            let secret = text.lines().find_map(|l| l.strip_prefix("operator=")).unwrap().to_string();
            assert!(!said.contains(&secret), "a secret listed: {said}");
        }

        spend_minted(&store, OperatedService::Vault, "kotton").unwrap();
        // A kind's word is the name a nameless mint is held under; once one is
        // kept under it, a mint under it again is refused naming the spelling
        // that works.
        keep_credentials(&store, &[a_relay("relay", "http://203.0.113.9:7700", [5u8; 32])]).unwrap();
        match mint(&users, "lee", OperatedService::Relay, Some("relay"), None) {
            UserResponse::Error { message } => assert!(
                message.starts_with("you already hold a relay called `relay`; name this one (`mint relay <name>`)"),
                "{message}"
            ),
            other => panic!("a second relay under `relay`: {other:?}"),
        }
        assert_eq!(listed(&users), vec![waiting("gate", OperatedService::Relay, &gate)], "the completed key is not waiting");
        assert!(matches!(mints(&users, "sam"), UserResponse::Error { .. }), "no runtime, no list");
    }

    /// **A relay is not minted under a rule's word**, so `relay rule <word>`
    /// is never a relay held and a rule both: each rule's word, as the
    /// credential spells it and as the window prints it, is refused in one line
    /// naming the words, and nothing is minted. A vault may take one, since
    /// `vault` has no rule; a name that merely contains a rule's word is not
    /// refused.
    #[test]
    fn a_relay_is_not_minted_under_a_rules_word() {
        let temp = tempfile::tempdir().unwrap();
        let store = std::sync::Arc::new(a_store(&temp));
        let users = UserRegistry::new();
        users.install_for_a_case("lee".to_string(), store.clone());
        for name in ["only_my_devices", "people_i_invite", "anyone", "only-my-devices", "people-i-invite"] {
            match mint(&users, "lee", OperatedService::Relay, Some(name), None) {
                UserResponse::Error { message } => {
                    assert!(message.starts_with("a relay is not named for a rule"), "{message}");
                    assert!(message.contains(RULE_WORDS) && !message.contains('\n'), "{message}");
                }
                other => panic!("a relay minted as '{name}': {other:?}"),
            }
        }
        assert!(minted(&store).unwrap().is_empty(), "a refused mint kept a key");
        assert!(matches!(mint(&users, "lee", OperatedService::Relay, Some("anyone-home"), None), UserResponse::OperatorMinted { .. }));
        assert!(matches!(mint(&users, "lee", OperatedService::Vault, Some("anyone"), None), UserResponse::OperatorMinted { .. }));
    }

    /// The rules' words in each spelling `is_a_rule` reads: each `_` written as `_`
    /// or `-`.
    fn rules_words_spelled() -> Vec<String> {
        let mut out = Vec::new();
        for word in ["only_my_devices", "people_i_invite", "anyone"] {
            let mut spellings = vec![String::new()];
            for c in word.chars() {
                let next: &[char] = if c == '_' { &['_', '-'] } else { &[c] };
                spellings = spellings.iter().flat_map(|s| next.iter().map(move |n| format!("{s}{n}"))).collect();
            }
            out.extend(spellings);
        }
        out
    }

    /// **The names the rule's refusal is reached for are nine, each one plain word**
    /// (kottonllc/kotton#618 clause 4, kottonllc/kotton#597, 49C). `is_a_rule`
    /// accepts a name that, with each `-` read as `_` and the whitespace around it
    /// trimmed, is a rule's word: so one of the rules' words, each `_` written as `_`
    /// or `-`, with or without whitespace before and after it. The mint refuses a
    /// name holding any whitespace, so one character of each kind on either side
    /// stands for every run of it. Of all of these, the mint admits exactly the nine
    /// spellings, and each is one plain word — which is what lets
    /// `relay_named_for_a_rule` put the name in its command as typed.
    #[test]
    fn the_rules_words_the_mint_admits_are_nine_plain_words() {
        let spelled = rules_words_spelled();
        assert_eq!(spelled.len(), 9);
        let spaces: Vec<String> = std::iter::once(String::new())
            .chain((0..=0x10_ffff).filter_map(char::from_u32).filter(|c| c.is_whitespace()).map(String::from))
            .collect();
        let mut admitted = Vec::new();
        for word in &spelled {
            for before in &spaces {
                for after in &spaces {
                    let name = format!("{before}{word}{after}");
                    assert!(is_a_rule(&name), "{name:?} is read as a rule's word");
                    if kotton_peer::operator::check_minted_name(&name).is_ok() {
                        admitted.push(name);
                    }
                }
            }
        }
        assert_eq!(admitted, spelled, "the mint admits a rule's word only as one of the nine spellings");
        for name in &admitted {
            assert!(kotton_wire::note::one_plain_word(name), "{name:?}");
        }
    }

    /// **Every refusal of the mint prints the name by `quoted`, and puts it in a
    /// command only where it is one plain word** (kottonllc/kotton#618 clause 4,
    /// kottonllc/kotton#597, 43A, 49C). `mint` for a vault and a relay, with the
    /// store empty, with a credential of each kind kept under the name where one can
    /// be kept, and with a key of each kind waiting under the kind's word, over a
    /// name of each class `shown` escapes, a name that holds a backtick, and each
    /// rule's word alone and with a character before or after it; and a mint with
    /// no name in each. For every error: outside its backticks the line holds the
    /// name nowhere but in the rules' own words; a backtick span is the name as
    /// `quoted` prints it, or a command that holds the name only where it is one
    /// plain word; and nothing is kept or minted. The order adds three: a rule's
    /// word that is not one plain word is refused by the mint's own message; a relay
    /// kept under a rule's word is refused a mint by `name_kept`; and a mint with no
    /// name where one waits is refused naming the kind's word between backticks.
    #[test]
    fn every_refusal_of_the_mint_prints_the_name_by_quoted() {
        use kotton_wire::note::{one_plain_word, quoted};
        let mut names: Vec<String> = [
            "bell\u{7}",
            "two\nlines",
            "tab\there",
            "cr\rhere",
            "\u{202e}enohp",
            "ph\u{200d}one",
            "ph\u{e000}one",
            "ph\u{378}one",
            "ph\u{2029}one",
            "ph\u{115f}one",
            "ph\u{2800}one",
            "\u{301}phone",
            "a\\b",
            "a`b",
            "`",
        ]
        .iter()
        .map(|n| n.to_string())
        .collect();
        for word in ["only_my_devices", "people_i_invite", "anyone", "only-my-devices", "people-i-invite"] {
            names.push(word.into());
            for c in [' ', '\t', '\n', '`', '\u{200d}', '\u{3000}'] {
                names.push(format!("{c}{word}"));
                names.push(format!("{word}{c}"));
            }
        }
        // Each error line, held to clause 4 for `name`.
        let held_to_clause_4 = |message: &str, name: &str| {
            let parts: Vec<&str> = message.split('`').collect();
            assert!(parts.len() % 2 == 1, "{name:?}: a backtick of the name was printed as one: {message:?}");
            for (i, part) in parts.iter().enumerate() {
                if i % 2 == 0 {
                    assert!(
                        !part.replace(RULE_WORDS, "").contains(name),
                        "{name:?}: the name printed as typed outside its backticks: {message:?}"
                    );
                } else if format!("`{part}`") != quoted(name) && part.contains(name) {
                    assert!(one_plain_word(name), "{name:?}: a command holds a name that is not one plain word: {message:?}");
                }
            }
        };
        let kinds = [OperatedService::Vault, OperatedService::Relay];
        for name in &names {
            for state in ["empty", "kept", "waiting"] {
                if state == "kept" && kotton_peer::operator::check_name(name).is_err() {
                    continue; // no credential is kept under it to be told of
                }
                let temp = tempfile::tempdir().unwrap();
                let store = std::sync::Arc::new(a_store(&temp));
                let users = UserRegistry::new();
                users.install_for_a_case("lee".to_string(), store.clone());
                match state {
                    "kept" => {
                        let vault = OperatorCredential {
                            operates: Operates::Vault { vault: [2u8; 32], addr: Some("192.0.2.1:7710".parse().unwrap()) },
                            ..a_vault(name)
                        };
                        keep_credentials(&store, &[vault, a_relay(name, "http://203.0.113.9:7700", [5u8; 32])]).unwrap()
                    }
                    "waiting" => {
                        for service in kinds {
                            assert!(matches!(mint(&users, "lee", service, None, None), UserResponse::OperatorMinted { .. }));
                        }
                    }
                    _ => {}
                }
                let kept = |store: &UserStore| kotton_store::runtime::private::read(store, KEPT).unwrap();
                let kept_before = kept(&store);
                for service in kinds {
                    let word = service.word();
                    for typed in [Some(name.as_str()), None] {
                        let minted_before = minted(&store).unwrap();
                        let UserResponse::Error { message } = mint(&users, "lee", service, typed, None) else {
                            let to_mint = typed.is_none_or(|n| {
                                state != "kept"
                                    && kotton_peer::operator::check_minted_name(n).is_ok()
                                    && !(service == OperatedService::Relay && is_a_rule(n))
                            });
                            assert!(to_mint && !(typed.is_none() && state == "waiting"), "{name:?} {state}: minted {typed:?}");
                            continue;
                        };
                        assert_eq!(minted(&store).unwrap(), minted_before, "{name:?} {state}: a refused mint kept a key");
                        assert_eq!(kept(&store), kept_before, "{name:?} {state}: a refused mint changed what is kept");
                        let Some(name) = typed else {
                            assert_eq!(state, "waiting", "{name:?}: a nameless mint refused: {message:?}");
                            assert_eq!(
                                message,
                                format!("you already hold a {word} called `{word}`; name this one (`mint {word} <name>`)"),
                            );
                            continue;
                        };
                        held_to_clause_4(&message, name);
                        if state == "kept" {
                            assert!(
                                message.starts_with(&format!("you already hold a {word} called {}; ", quoted(name))),
                                "{name:?}: a mint under a kept name is told it is held: {message:?}"
                            );
                        }
                        if service == OperatedService::Relay && state != "kept" && is_a_rule(name) && one_plain_word(name) {
                            assert_eq!(message, relay_named_for_a_rule(name), "{name:?}");
                        }
                        if is_a_rule(name) && !one_plain_word(name) {
                            assert!(
                                message.starts_with(&format!("{} is not a name for a new vault or relay", quoted(name))),
                                "{name:?}: a rule's word that is not one plain word is refused by the mint's message: {message:?}"
                            );
                        }
                    }
                }
            }
        }
    }

    /// **The instances of a kind this person operates are read by name, in
    /// the order kept, and the other kind's are not among them** — what an
    /// operating verb typed with no name reads once to be said to the one
    /// there is, or refused listing several. Names only: nothing of a key or
    /// an address is said.
    #[test]
    fn the_instances_of_a_kind_held_are_read_by_name_and_kind() {
        let temp = tempfile::tempdir().unwrap();
        let store = std::sync::Arc::new(a_store(&temp));
        let users = UserRegistry::new();
        users.install_for_a_case("lee".to_string(), store.clone());
        let names = |service| match held_of(&users, "lee", service) {
            UserResponse::OperatorHeld { names } => names,
            other => panic!("{other:?}"),
        };
        assert_eq!(names(OperatedService::Vault), Vec::<String>::new(), "none held, none read");
        // A vault's credential reads back only with the address it is reached at.
        let vault = |name: &str| OperatorCredential {
            operates: Operates::Vault { vault: [2u8; 32], addr: Some("203.0.113.9:7710".parse().unwrap()) },
            ..a_vault(name)
        };
        keep_credentials(&store, &[vault("home"), a_relay("gate", "http://203.0.113.9:7700", [5u8; 32]), vault("attic")]).unwrap();
        assert_eq!(names(OperatedService::Vault), vec!["home".to_string(), "attic".to_string()]);
        assert_eq!(names(OperatedService::Relay), vec!["gate".to_string()]);
        let said = serde_json::to_string(&held_of(&users, "lee", OperatedService::Relay)).unwrap();
        assert!(!said.contains("203.0.113.9") && !said.contains(&hex::encode([5u8; 32])), "more than a name: {said}");
        assert!(matches!(held_of(&users, "sam", OperatedService::Vault), UserResponse::Error { .. }), "no runtime, nothing read");
    }

    /// A relay at a loopback address, under the Ed25519 key `relay`, that completes its channel
    /// and reads one ask in each: answered with the rule where `answers`, closed without an
    /// answer where not. Each ask it read, and when it wrote each second message.
    async fn a_relay_at_loopback(
        relay: &ed25519_dalek::SigningKey,
        answers: bool,
    ) -> (String, Arc<std::sync::Mutex<Vec<OperatorSays>>>, Arc<std::sync::Mutex<Vec<std::time::Instant>>>) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (asks, seconds) = (Arc::new(std::sync::Mutex::new(Vec::new())), Arc::new(std::sync::Mutex::new(Vec::new())));
        let key = kotton_crypto::x25519::ed25519_priv_to_x25519(relay);
        let (a, w) = (Arc::clone(&asks), Arc::clone(&seconds));
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let (key, asks, seconds) = (key.clone(), Arc::clone(&a), Arc::clone(&w));
                tokio::spawn(async move {
                    let Ok(ws) = tokio_tungstenite::accept_async(tcp).await else { return };
                    let mut s = kotton_net::transport::relayed::WsByteStream::new(ws);
                    let mut first = [0u8; 3];
                    if s.read_exact(&mut first).await.is_err() {
                        return;
                    }
                    let mut body = vec![0u8; usize::from(u16::from_be_bytes([first[1], first[2]]))];
                    if s.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    let Ok((mut rc, second)) = kotton_handshake::relay::RelayChannel::answer(&key, first[0], &body) else { return };
                    seconds.lock().unwrap().push(std::time::Instant::now());
                    let _ = s.write_all(&second).await;
                    let _ = s.flush().await;
                    let mut len = [0u8; 2];
                    if s.read_exact(&mut len).await.is_err() {
                        return;
                    }
                    let mut frame = vec![0u8; usize::from(u16::from_be_bytes(len))];
                    if s.read_exact(&mut frame).await.is_err() {
                        return;
                    }
                    let Ok(ask) = rc.channel().open(&frame) else { return };
                    let Ok(ask) = kotton_wire::relay::OperatorAsk::decode(&ask) else { return };
                    asks.lock().unwrap().push(ask.says);
                    if answers {
                        let rule = OperatorAnswer::Rule(kotton_wire::relay::RuleHeld { rule: AdmissionRule::Anyone, mine: 0, invited: 0, opens: 0 });
                        if let Ok(sealed) = rc.channel().seal(&kotton_wire::relay::Answer::Operator(rule).encode()) {
                            let _ = s.write_all(&sealed).await;
                            let _ = s.flush().await;
                        }
                    }
                });
            }
        });
        (url, asks, seconds)
    }

    /// **A daemon keeps, across a restart, which relays it owes a read before its next set.** A
    /// set is said to a relay that reads it and closes without an answer, and the daemon stops
    /// before its wait has passed: the person's own store holds, sealed, that a read is owed
    /// there, by the relay's key and nothing else. A daemon started again on a fresh runtime, over
    /// that store, says nothing to the relay as its operator for ten seconds from its start, and
    /// then says the next set after a read, in a channel of its own; the relay's answers clear the
    /// mark.
    #[test]
    fn a_read_owed_at_a_relay_is_kept_across_a_restart_and_made_before_the_next_set() {
        let a_daemon = || tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let temp = tempfile::tempdir().unwrap();
        let relay = ed25519_dalek::SigningKey::from_bytes(&[0x71; 32]);
        let operator = ed25519_dalek::SigningKey::from_bytes(&[0x72; 32]);
        let id = relay.verifying_key().to_bytes();
        let set = OperatorSays::Set { rule: AdmissionRule::Anyone, mine: None, invited: None, opens: None };
        let owed = |users: &UserRegistry, began: std::time::Instant| -> Arc<dyn kotton_net::rendezvous::OwedReads> {
            Arc::new(KeptReadsOwed { users: users.clone(), user_id: "lee".into(), began })
        };
        let long_ago = std::time::Instant::now().checked_sub(kotton_net::rendezvous::OPERATOR_ANSWER_WAIT).unwrap_or_else(std::time::Instant::now);

        let first = a_daemon();
        first.block_on(async {
            let users = UserRegistry::new();
            users.install_for_a_case("lee".into(), Arc::new(a_store(&temp)));
            let (silent, heard, _) = a_relay_at_loopback(&relay, false).await;
            let (owed, operator, set) = (owed(&users, long_ago), operator.clone(), set.clone());
            let said = tokio::spawn(async move { kotton_net::rendezvous::say_as_operator(&silent, &id, &operator, &set, owed).await });
            while heard.lock().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert!(!said.is_finished(), "the silent relay answered");
        });
        // The daemon stops with the set in the air.
        first.shutdown_background();

        let store = a_store(&temp);
        assert_eq!(reads_owed(&store).unwrap(), vec![hex::encode(id)], "the read owed is not kept by the relay's key alone");
        let sealed = std::fs::read(temp.path().join("private").join(format!("{READS_OWED}.sealed"))).expect("kept in the person's private objects");
        assert!(!String::from_utf8_lossy(&sealed).contains(&hex::encode(id)), "the read owed is kept in the clear");
        assert!(!sealed.windows(id.len()).any(|w| w == id), "the relay's key is kept in the clear");

        a_daemon().block_on(async {
            let users = UserRegistry::new();
            users.install_for_a_case("lee".into(), Arc::new(store));
            let (url, asks, seconds) = a_relay_at_loopback(&relay, true).await;
            let began = std::time::Instant::now();
            let got = kotton_net::rendezvous::say_as_operator(&url, &id, &operator, &set, owed(&users, began)).await;
            assert!(matches!(got, Ok(OperatorAnswer::Rule(_))), "{got:?}");
            let kinds: Vec<bool> = asks.lock().unwrap().iter().map(|s| matches!(s, OperatorSays::Set { .. })).collect();
            assert_eq!(kinds, [false, true], "the next set after a restart was not said after a read");
            let first = seconds.lock().unwrap()[0];
            assert!(
                first.duration_since(began) >= kotton_net::rendezvous::OPERATOR_ANSWER_WAIT,
                "a daemon just started said something as an operator before ten seconds: {:?}",
                first.duration_since(began)
            );
            let store = users.get("lee").unwrap();
            assert!(reads_owed(&store).unwrap().is_empty(), "the mark stands after the relay answered");
        });
    }

    /// **`relay rule`, said by the daemon, is said after a read where the daemon that said the
    /// set before it stopped unanswered.** The verb is said through the wire itself ([`Live`]) to
    /// a relay at a loopback address that reads the set and closes without an answer, and the
    /// daemon stops with the set in the air. Started again on a fresh runtime, over the same
    /// store, with the relay answering at another address under the same key, the verb says a
    /// read and then the set, each in a channel of its own; the rule is shown and the mark is
    /// cleared.
    #[test]
    fn relay_rule_said_after_a_restart_where_its_set_went_unanswered_is_said_after_a_read() {
        let a_daemon = || tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let temp = tempfile::tempdir().unwrap();
        let relay = ed25519_dalek::SigningKey::from_bytes(&[0x73; 32]);
        let id = relay.verifying_key().to_bytes();
        let set_rule = || OperatorVerb::SetRule { rule: AdmissionRule::Anyone };

        let first = a_daemon();
        first.block_on(async {
            let runtime = a_runtime(&temp).await;
            let users = UserRegistry::new();
            let store = Arc::new(a_store(&temp));
            users.install_for_a_case("lee".into(), Arc::clone(&store));
            let (silent, heard, _) = a_relay_at_loopback(&relay, false).await;
            keep_credentials(&store, &[a_relay("gate", &silent, id)]).unwrap();
            let read = async {
                while heard.lock().unwrap().is_empty() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            let stores = RecordStores::new();
            tokio::select! {
                said = speak(&runtime, &users, &stores, "lee", "gate", set_rule()) => panic!("the silent relay answered: {said:?}"),
                () = read => {}
            }
            assert!(matches!(heard.lock().unwrap().as_slice(), [OperatorSays::Set { .. }]), "the set was not what was said");
        });
        // The daemon stops with the set in the air.
        first.shutdown_background();

        let elsewhere = tempfile::tempdir().unwrap();
        a_daemon().block_on(async {
            let runtime = a_runtime(&elsewhere).await;
            let users = UserRegistry::new();
            let store = Arc::new(a_store(&temp));
            users.install_for_a_case("lee".into(), Arc::clone(&store));
            assert_eq!(reads_owed(&store).unwrap(), vec![hex::encode(id)], "no read is owed after the daemon stopped");
            let (url, asks, _) = a_relay_at_loopback(&relay, true).await;
            keep_credentials(&store, &[a_relay("gate", &url, id)]).unwrap();
            let said = speak(&runtime, &users, &RecordStores::new(), "lee", "gate", set_rule()).await;
            assert!(matches!(said, UserResponse::RelayRule { rule: AdmissionRule::Anyone }), "{said:?}");
            assert!(
                matches!(asks.lock().unwrap().as_slice(), [OperatorSays::Read, OperatorSays::Set { .. }]),
                "relay rule after a restart was not said as a read, then the set"
            );
            assert!(reads_owed(&store).unwrap().is_empty(), "the mark stands after the relay answered");
        });
    }

    /// **A person not loaded here owes a read, and no set is said for them.** The record is
    /// theirs and cannot be reached: a read is said to be owed, no mark is kept, and a set ends
    /// in its refusal with nothing said to the relay, not even a read.
    #[tokio::test]
    async fn a_person_not_loaded_owes_a_read_and_no_set_is_said_for_them() {
        use kotton_net::rendezvous::OwedReads as _;
        let relay = ed25519_dalek::SigningKey::from_bytes(&[0x74; 32]);
        let id = relay.verifying_key().to_bytes();
        let long_ago = std::time::Instant::now().checked_sub(kotton_net::rendezvous::OPERATOR_ANSWER_WAIT).unwrap_or_else(std::time::Instant::now);
        let not_loaded = KeptReadsOwed { users: UserRegistry::new(), user_id: "lee".into(), began: long_ago };
        assert!(not_loaded.owed(&id), "a person not loaded is said to owe no read");
        assert!(!not_loaded.owe(&id), "a mark was said kept for a person not loaded");
        let (url, asks, _) = a_relay_at_loopback(&relay, true).await;
        let set = OperatorSays::Set { rule: AdmissionRule::Anyone, mine: None, invited: None, opens: None };
        let operator = ed25519_dalek::SigningKey::from_bytes(&[0x75; 32]);
        let got = kotton_net::rendezvous::say_as_operator(&url, &id, &operator, &set, Arc::new(not_loaded)).await;
        assert!(matches!(got, Err(kotton_net::rendezvous::RendezvousError::NotRecorded)), "{got:?}");
        assert!(asks.lock().unwrap().is_empty(), "the relay was said something for a person not loaded");
    }

    /// The sealed record of reads owed, made so it does not open.
    fn spoil_reads_owed(temp: &tempfile::TempDir) {
        let dir = temp.path().join("private");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(format!("{READS_OWED}.sealed")), b"not sealed under these keys").unwrap();
    }

    /// **A record of reads owed that does not open owes a read and keeps no mark**, and a set
    /// over it ends in its refusal with nothing said to the relay.
    #[tokio::test]
    async fn a_record_of_reads_owed_that_does_not_open_owes_a_read_and_keeps_no_mark() {
        use kotton_net::rendezvous::OwedReads as _;
        let temp = tempfile::tempdir().unwrap();
        let users = UserRegistry::new();
        users.install_for_a_case("lee".into(), Arc::new(a_store(&temp)));
        spoil_reads_owed(&temp);
        let relay = ed25519_dalek::SigningKey::from_bytes(&[0x76; 32]);
        let id = relay.verifying_key().to_bytes();
        let long_ago = std::time::Instant::now().checked_sub(kotton_net::rendezvous::OPERATOR_ANSWER_WAIT).unwrap_or_else(std::time::Instant::now);
        let spoiled = KeptReadsOwed { users, user_id: "lee".into(), began: long_ago };
        assert!(spoiled.owed(&id), "a record that does not open is said to owe no read");
        assert!(!spoiled.owe(&id), "a mark was said kept in a record that does not open");
        let (url, asks, _) = a_relay_at_loopback(&relay, true).await;
        let set = OperatorSays::Set { rule: AdmissionRule::Anyone, mine: None, invited: None, opens: None };
        let operator = ed25519_dalek::SigningKey::from_bytes(&[0x77; 32]);
        let got = kotton_net::rendezvous::say_as_operator(&url, &id, &operator, &set, Arc::new(spoiled)).await;
        assert!(matches!(got, Err(kotton_net::rendezvous::RendezvousError::NotRecorded)), "{got:?}");
        assert!(asks.lock().unwrap().is_empty(), "the relay was said something over a record that does not open");
    }

    /// **A forget whose record of reads owed does not open writes nothing.** Everything is read
    /// before anything is written: the relay's keys and its credential stay kept, and the forget
    /// can be said again.
    #[tokio::test]
    async fn a_forget_whose_record_of_reads_owed_does_not_open_writes_nothing() {
        let temp = tempfile::tempdir().unwrap();
        let store = a_store(&temp);
        let runtime = a_runtime(&temp).await;
        let gate = [5u8; 32];
        let keys = RelayKeys {
            key: hex::encode(gate),
            mine: AdmissionKey::from_bytes([20; 32]).to_text(),
            invited: AdmissionKey::from_bytes([21; 32]).to_text(),
            opens: AdmissionKey::from_bytes([22; 32]).to_text(),
            rotation_begun: false,
            begun_at: 0,
        };
        keep_keys(&store, &[keys]).unwrap();
        let credential = a_relay("gate", GATE_URL, gate);
        keep_credentials(&store, std::slice::from_ref(&credential)).unwrap();
        spoil_reads_owed(&temp);
        assert!(drop_credential(&runtime, &store, &credential).is_err(), "a forget went on over a record that does not open");
        assert_eq!(kept_keys(&store).unwrap().len(), 1, "the relay's keys were dropped before the record was read");
        assert_eq!(held(&store).unwrap().len(), 1, "the credential was dropped");
    }

    /// **A relay forgotten is owed no read.** The mark that a read is owed goes with what is kept
    /// for the relay's credential when it is forgotten; another relay's stays.
    #[tokio::test]
    async fn a_read_owed_goes_with_the_relay_forgotten() {
        let temp = tempfile::tempdir().unwrap();
        let store = a_store(&temp);
        let runtime = a_runtime(&temp).await;
        let (gate, yard) = ([5u8; 32], [6u8; 32]);
        mark_read_owed(&store, &gate, true).unwrap();
        mark_read_owed(&store, &yard, true).unwrap();
        drop_credential(&runtime, &store, &a_relay("gate", GATE_URL, gate)).unwrap();
        assert_eq!(reads_owed(&store).unwrap(), vec![hex::encode(yard)], "a read is still owed at a relay forgotten");
    }

    /// **A pair the relay admitted in place of an invite is sealed in the
    /// invite's place, and a restart presents it first.** The person stood this
    /// device at a relay with an invite; one of their own devices handed it a
    /// pair, which the relay admitted after refusing the invite's key. The
    /// daemon's keeper seals that pair in place of the invite, and a fresh
    /// runtime holding what is kept presents it and offers its key to pass on.
    /// Where no invite is kept for the relay, nothing is written: a key held
    /// only in memory stays there.
    #[tokio::test]
    async fn a_pair_the_relay_admitted_is_sealed_in_place_of_the_invite_and_presented_first_after_a_restart() {
        let temp = tempfile::tempdir().unwrap();
        let store = a_store(&temp);
        let runtime = a_runtime(&temp).await;
        let (gate, yard) = ([5u8; 32], [6u8; 32]);
        let key = |b: u8| AdmissionKey::from_bytes([b; 32]);
        keep_invited(&runtime, &store, &gate, key(30), key(31)).unwrap();
        keep_invited(&runtime, &store, &yard, key(40), key(41)).unwrap();

        // What the daemon's keeper does when the keyring tells it the relay admitted the pair
        // (`seal_what_relays_admit`), before the keyring holds it.
        let ring = runtime.reachability().relay_keys();
        assert!(!keep_admitted(&store, &gate, &key(29), &key(32), Some(&key(33))).unwrap(), "a pair was kept over a key the relay did not refuse");
        assert!(keep_admitted(&store, &gate, &key(30), &key(32), Some(&key(33))).unwrap());
        assert!(!keep_admitted(&store, &[7u8; 32], &key(30), &key(32), Some(&key(33))).unwrap(), "a pair was kept where no invite was");
        assert!(!keep_admitted(&store, &gate, &key(30), &key(34), None).unwrap(), "a second admission wrote over the first");
        let kept: Vec<_> = kept_invited(&store).unwrap().into_iter().map(|k| (k.key, k.invited, k.opens)).collect();
        assert_eq!(
            kept,
            vec![
                (hex::encode(gate), key(32).to_text(), Some(key(33).to_text())),
                (hex::encode(yard), key(40).to_text(), Some(key(41).to_text())),
            ],
            "the admitted pair is not what is kept, in the invite's place, and nothing else"
        );
        assert_eq!(ring.present_for("lee", &gate), Some(key(30)), "keeping the pair held it: the keyring holds it, after");

        let elsewhere = tempfile::tempdir().unwrap();
        let restarted = a_runtime(&elsewhere).await;
        present_kept_keys(&restarted, &store);
        let again = restarted.reachability().relay_keys();
        assert_eq!(again.at("lee", &gate).present.map(|(k, t)| (k.to_text(), t)), Some((key(32).to_text(), kotton_peer::relay_keys::Tier::Invited)));
        assert_eq!(again.offer_for("lee", &gate), Some(key(33)));
        assert_eq!(again.present_for("lee", &yard), Some(key(40)), "another relay's invite changed");
    }

    /// **A credential forgotten takes what was kept for it, and nothing else**
    /// (decision 0006). A vault's credential goes with its record of where it
    /// was told to stand and a key minted under its name; a relay's with its
    /// two admission keys, which this device stops presenting and offering at
    /// once — as a restart with the credential gone holds them — keeping the
    /// key a relay invite carried there. The other vault, the other relay, their
    /// keys, a vault's record that names the forgotten relay and a key minted
    /// under another name are untouched.
    #[tokio::test]
    async fn a_credential_forgotten_takes_what_was_kept_for_it_and_nothing_else() {
        let temp = tempfile::tempdir().unwrap();
        let store = a_store(&temp);
        let runtime = a_runtime(&temp).await;
        let (gate, yard) = ([5u8; 32], [6u8; 32]);
        let vault = |name: &str, key: u8| OperatorCredential {
            operates: Operates::Vault { vault: [key; 32], addr: Some("203.0.113.9:7710".parse().unwrap()) },
            ..a_vault(name)
        };
        let (home, attic) = (vault("home", 2), vault("attic", 4));
        let (g, y) = (a_relay("gate", "http://203.0.113.9:7700", gate), a_relay("yard", "http://203.0.113.9:7701", yard));
        keep_credentials(&store, &[home.clone(), g.clone(), attic.clone(), y.clone()]).unwrap();
        let keys = |relay: [u8; 32], b: u8| RelayKeys {
            key: hex::encode(relay),
            mine: AdmissionKey::from_bytes([b; 32]).to_text(),
            invited: AdmissionKey::from_bytes([b + 1; 32]).to_text(),
            opens: AdmissionKey::from_bytes([b + 2; 32]).to_text(),
            rotation_begun: false,
            begun_at: 0,
        };
        keep_keys(&store, &[keys(gate, 10), keys(yard, 20)]).unwrap();
        let stood = |vault: u8| StandsAt { vault: hex::encode([vault; 32]), relays: vec![Stood { key: hex::encode(gate), hint: "http://203.0.113.9:7700".into() }], told_at: 1 };
        keep_stands(&store, &[stood(2), stood(4)]).unwrap();
        let text = |name| kotton_peer::operator::minted_text(OperatedService::Vault, name, &ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]), None).unwrap();
        keep_minted(&store, &[text("home"), text("cellar")]).unwrap();
        let ring = runtime.reachability().relay_keys();
        keep_invited(&runtime, &store, &gate, AdmissionKey::from_bytes([30u8; 32]), AdmissionKey::from_bytes([31u8; 32])).unwrap();
        present_kept_keys(&runtime, &store);
        assert_eq!(ring.present_for("lee", &gate), Some(AdmissionKey::from_bytes([10u8; 32])), "the operator's own key, before");

        drop_credential(&runtime, &store, &home).unwrap();
        let names = |service| held(&store).unwrap().into_iter().filter(|c| c.service() == service).map(|c| c.name).collect::<Vec<_>>();
        assert_eq!(names(OperatedService::Vault), vec!["attic".to_string()]);
        assert_eq!(stands(&store).unwrap(), vec![stood(4)], "the forgotten vault's record went, and only it");
        let waiting: Vec<_> = minted(&store).unwrap().iter().map(|t| kotton_peer::operator::service_name_and_secret(t).1).collect();
        assert_eq!(waiting, vec![Some("cellar".to_string())], "the key minted under the forgotten name went, and only it");

        drop_credential(&runtime, &store, &g).unwrap();
        assert_eq!(names(OperatedService::Relay), vec!["yard".to_string()]);
        assert_eq!(kept_keys(&store).unwrap().iter().map(|k| k.key.clone()).collect::<Vec<_>>(), vec![hex::encode(yard)]);
        assert_eq!(stands(&store).unwrap(), vec![stood(4)], "a vault's record naming the forgotten relay is the vault's");
        assert_eq!(ring.present_for("lee", &gate), Some(AdmissionKey::from_bytes([30u8; 32])), "only the invite's key is presented there now");
        assert_eq!(
            ring.offer_for("lee", &gate),
            Some(AdmissionKey::from_bytes([31u8; 32])),
            "after the relay was forgotten, the key that opens offered is not the one the invite carried"
        );
        assert!(ring.at("lee", &gate).operated_at.is_none(), "the forgotten relay's address is still read as own");
        assert_eq!(ring.present_for("lee", &yard), Some(AdmissionKey::from_bytes([20u8; 32])));
        let elsewhere = tempfile::tempdir().unwrap();
        let restarted = a_runtime(&elsewhere).await;
        present_kept_keys(&restarted, &store);
        let again = restarted.reachability().relay_keys();
        for relay in [gate, yard] {
            let (now, after) = (ring.at("lee", &relay), again.at("lee", &relay));
            assert_eq!(
                (now.present.map(|(k, t)| (k.to_text(), t)), now.offer.map(|k| k.to_text()), now.operated_at),
                (after.present.map(|(k, t)| (k.to_text(), t)), after.offer.map(|k| k.to_text()), after.operated_at),
                "what is held now is not what a restart holds"
            );
        }
    }

    /// **A verb said to a name this desktop keeps no credential for is refused
    /// with the verbs that make one today**: `mint <word> <name>`, the command
    /// it prints pasted at the host, then `enrol <the line its creation
    /// printed>` — which takes no name — and no verb the shell has retired.
    #[tokio::test]
    async fn a_name_with_no_credential_is_told_the_mint_and_the_enrol_that_exist() {
        let temp = tempfile::tempdir().unwrap();
        let store = std::sync::Arc::new(a_store(&temp));
        let runtime = a_runtime(&temp).await;
        let users = UserRegistry::new();
        users.install_for_a_case("lee".to_string(), store);
        let record_stores = RecordStores::new();
        for (word, verb) in [("vault", OperatorVerb::Pools), ("relay", OperatorVerb::ReadRule)] {
            let said = match speak(&runtime, &users, &record_stores, "lee", "attic", verb).await {
                UserResponse::Error { message } => message,
                other => panic!("a name with no credential was answered {other:?}"),
            };
            for words in [
                format!("no operator credential for the {word} `attic`"),
                format!("`mint {word} attic`"),
                format!("paste the command it prints at the {word}'s host"),
                "`enrol <the line its creation printed>`".to_string(),
            ] {
                assert!(said.contains(&words), "the refusal does not say {words:?}: {said}");
            }
        }
    }

    /// **`forget` asks the instance first, and forgets one that does not
    /// answer, saying so; a name not held is refused** (decision 0006). Nothing
    /// listens where this vault and this relay were, as after a host started
    /// over: each is forgotten, answered as not having answered, with its key's
    /// public half for the revoke.
    #[tokio::test]
    async fn an_instance_that_does_not_answer_is_forgotten_and_a_name_not_held_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let store = std::sync::Arc::new(a_store(&temp));
        let runtime = a_runtime(&temp).await;
        let users = UserRegistry::new();
        users.install_for_a_case("lee".to_string(), store.clone());
        let nobody = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap()
        };
        let home = OperatorCredential { operates: Operates::Vault { vault: [2u8; 32], addr: Some(nobody) }, ..a_vault("home") };
        let gate = a_relay("gate", &format!("http://{nobody}"), [5u8; 32]);
        keep_credentials(&store, &[home.clone(), gate.clone()]).unwrap();

        match forget(&runtime, &users, "lee", OperatedService::Vault, "attic").await {
            UserResponse::Error { message } => assert!(message.contains(&format!("no operator credential for the vault {}", kotton_wire::note::quoted("attic"))), "{message}"),
            other => panic!("a name not held was forgotten: {other:?}"),
        }
        for (service, name, credential) in [(OperatedService::Vault, "home", &home), (OperatedService::Relay, "gate", &gate)] {
            match tokio::time::timeout(WITHIN * 2, forget(&runtime, &users, "lee", service, name)).await.expect("bounded") {
                UserResponse::OperatorForgotten { name: n, service: s, key, answered, .. } => {
                    assert_eq!((n.as_str(), s, answered), (name, service, false));
                    assert_eq!(key, hex::encode(credential.key.verifying_key().to_bytes()));
                }
                other => panic!("{name} was not forgotten: {other:?}"),
            }
        }
        assert!(held(&store).unwrap().is_empty());
    }

    /// **A kept vault credential and a kept relay credential whose key names no Ed25519 key are
    /// each listed in the network readout with the sentence and the verb that removes it, and
    /// that verb, run, removes them** (kottonllc/kotton#605), for every key vector the rule
    /// refuses. The relay's card carries no key, nothing standing and is not here; after the
    /// two forgets the readout lists neither.
    #[tokio::test]
    async fn a_kept_credential_that_names_no_key_is_listed_and_its_forget_removes_it() {
        use super::super::network_readout::{operated_relay_rows, vault_rows, Operated, RELAY_FORGET, VAULT_FORGET};
        let nobody = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap()
        };
        let readout = |store: &UserStore| {
            let (mut relays, mut vaults) = (Vec::new(), Vec::new());
            for c in held(store).unwrap() {
                match c.operates {
                    Operates::Relay { url, key, .. } => relays.push((c.name, key, url)),
                    Operates::Vault { vault, .. } => {
                        vaults.push(Operated { vault, name: c.name, relay: None, relay_key: None, told_at: None })
                    }
                }
            }
            let told = |_: &[u8; 32]| Vec::new();
            let at = relays.first().and_then(|(_, k, _): &(String, Option<[u8; 32]>, String)| *k);
            let cards = operated_relay_rows(&relays, &vaults, &told, at.map(|k| ("PC", k)));
            (cards, vault_rows(&[], &[], &[], &|_| true, &vaults, &[]))
        };
        for (name, bytes) in kotton_crypto::ed25519::refused_keys() {
            let temp = tempfile::tempdir().unwrap();
            let store = std::sync::Arc::new(a_store(&temp));
            let runtime = a_runtime(&temp).await;
            let users = UserRegistry::new();
            users.install_for_a_case("lee".to_string(), store.clone());
            let attic = OperatorCredential { operates: Operates::Vault { vault: bytes, addr: Some(nobody) }, ..a_vault("attic") };
            let gate = a_relay("gate", &format!("http://{nobody}"), bytes);
            keep_credentials(&store, &[attic, gate]).unwrap();

            let (cards, rows) = readout(&store);
            assert_eq!(cards.len(), 1, "{name}");
            let card = &cards[0];
            assert_eq!((card.key.as_deref(), card.standing.len(), card.here), (None, 0, false), "{name}: {card:?}");
            let said = card.no_key.as_deref().unwrap_or_else(|| panic!("{name}: the card says nothing"));
            assert!(said.contains("names no Ed25519 key") && said.contains(&format!("`{RELAY_FORGET} gate`")), "{name}: {said}");
            assert_eq!(rows.len(), 1, "{name}");
            assert!(rows[0].holds.contains(&format!("`{VAULT_FORGET} attic`")), "{name}: {}", rows[0].holds);

            for (service, word, verb) in [(OperatedService::Vault, "attic", VAULT_FORGET), (OperatedService::Relay, "gate", RELAY_FORGET)] {
                assert_eq!(verb.split_once(' '), Some((service.word(), "forget")), "{name}");
                match tokio::time::timeout(WITHIN * 2, forget(&runtime, &users, "lee", service, word)).await.expect("bounded") {
                    UserResponse::OperatorForgotten { name: n, .. } => assert_eq!(n, word, "{name}"),
                    other => panic!("{name}: {word} was not forgotten: {other:?}"),
                }
            }
            let (cards, rows) = readout(&store);
            assert!(cards.is_empty() && rows.is_empty(), "{name}: {cards:?} {rows:?}");
        }
    }

    /// **A kept credential whose name is not one plain word is told the verb that removes it,
    /// by that name, and given no command; it is still held and listed, a mint under it is
    /// refused by `name_kept`, and that verb given the name whole forgets it**
    /// (kottonllc/kotton#618, kottonllc/kotton#644; kottonllc/kotton#597, 23A, 24B, 40A, 41A,
    /// 44A, 45A, 49C): a name in another script, one with a quote, one that starts with `-`,
    /// one that holds a format character, one in decomposed form, and one with a symbol and
    /// one with a punctuation mark outside ASCII, which the mint admitted before 45A. The mint
    /// now refuses all but the first, and a kept credential is read by the rule as it was, so
    /// each is held as before.
    #[tokio::test]
    async fn a_kept_credential_with_no_plain_name_is_told_its_verb_and_forgotten_by_that_name() {
        use super::super::network_readout::{keyless_relay_words, keyless_vault_words, RELAY_FORGET, VAULT_FORGET};
        let nobody = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap()
        };
        let (_, bytes) = kotton_crypto::ed25519::refused_keys().into_iter().next().unwrap();
        let key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        for (name, minted) in [
            ("\u{5c4b}\u{6839}\u{88cf}", true),
            ("it's", false),
            ("-attic", false),
            ("ph\u{200d}one", false),
            ("cafe\u{301}", false),
            ("a\u{2603}", false),
            ("a\u{3001}b", false),
        ] {
            assert_eq!(
                kotton_peer::operator::minted_text(OperatedService::Vault, name, &key, None).is_ok(),
                minted,
                "{name}: the mint's rule"
            );
            for (verb, said) in [(VAULT_FORGET, keyless_vault_words(name)), (RELAY_FORGET, keyless_relay_words(name))] {
                assert!(said.contains(&format!("`{verb}` is the verb that removes it, by this name, as recorded")), "{said}");
                let quoted = kotton_wire::note::quoted(name);
                assert!(said.contains(&format!("{quoted} names no Ed25519 key")), "{said}");
                assert!(!said.contains(&format!("{verb} ")), "a command was composed: {said}");
            }

            let temp = tempfile::tempdir().unwrap();
            let store = std::sync::Arc::new(a_store(&temp));
            let runtime = a_runtime(&temp).await;
            let users = UserRegistry::new();
            users.install_for_a_case("lee".to_string(), store.clone());
            let vault = OperatorCredential { operates: Operates::Vault { vault: bytes, addr: Some(nobody) }, ..a_vault(name) };
            let relay = a_relay(name, &format!("http://{nobody}"), bytes);
            keep_credentials(&store, &[vault, relay]).unwrap();
            for service in [OperatedService::Vault, OperatedService::Relay] {
                match held_of(&users, "lee", service) {
                    UserResponse::OperatorHeld { names } => assert_eq!(names, vec![name.to_string()], "{name}: not held"),
                    other => panic!("{name}: {other:?}"),
                }
                match mint(&users, "lee", service, Some(name), None) {
                    UserResponse::Error { message } => {
                        assert_eq!(message, name_kept(service.word(), name), "{name}: a mint under it")
                    }
                    other => panic!("{name}: a mint under a name kept: {other:?}"),
                }
                match tokio::time::timeout(WITHIN * 2, forget(&runtime, &users, "lee", service, name)).await.expect("bounded") {
                    UserResponse::OperatorForgotten { name: n, .. } => assert_eq!(n, name),
                    other => panic!("{name}: not forgotten by its name: {other:?}"),
                }
            }
            assert!(held(&store).unwrap().is_empty(), "{name}");
        }
    }

    /// **A mint under a name already kept is refused with the name printed between its own
    /// backticks** (kottonllc/kotton#618 clause 4, kottonllc/kotton#597, 43A): for a kept
    /// name that holds a character `shown` escapes, or a backtick, the refusal is
    /// `name_kept`'s, reached before the mint's own rule, and prints the name by `quoted`
    /// and never as stored.
    #[test]
    fn a_mint_under_a_name_kept_prints_the_name_by_quoted() {
        for name in ["ph\u{200d}one", "ph\u{e000}one", "\u{202e}enohp", "a`b", "a\\b"] {
            let temp = tempfile::tempdir().unwrap();
            let store = std::sync::Arc::new(a_store(&temp));
            let users = UserRegistry::new();
            users.install_for_a_case("lee".to_string(), store.clone());
            let vault = OperatorCredential {
                operates: Operates::Vault { vault: [2u8; 32], addr: Some("192.0.2.1:7710".parse().unwrap()) },
                ..a_vault(name)
            };
            keep_credentials(&store, &[vault, a_relay(name, "http://203.0.113.9:7700", [5u8; 32])]).unwrap();
            for service in [OperatedService::Vault, OperatedService::Relay] {
                let word = service.word();
                match mint(&users, "lee", service, Some(name), None) {
                    UserResponse::Error { message } => {
                        assert_eq!(message, name_kept(word, name), "{name:?}");
                        let quoted = kotton_wire::note::quoted(name);
                        assert!(
                            message.starts_with(&format!("you already hold a {word} called {quoted}; name this one")),
                            "{message}"
                        );
                        assert!(!message.contains(name), "the name was printed as stored: {message:?}");
                    }
                    other => panic!("{name:?}: a mint under a name kept: {other:?}"),
                }
            }
            assert!(minted(&store).unwrap().is_empty(), "{name:?}: a key was minted");
        }
    }

    /// **Every refusal of an operator verb that names a credential prints the name by
    /// `quoted`** (kottonllc/kotton#637; kottonllc/kotton#597, 43A), not between apostrophes
    /// as stored: the verbs' refusals of a name not held, of a forget that is not done, of a
    /// line that completes nothing or for a key already kept, of a relay or vault that did
    /// not admit, show a key, answer or rotate, and of a credential of the other service. Over
    /// a name of each class `shown` escapes: each line holds `quoted(name)`, and outside its
    /// backticks the name is printed nowhere, as typed or between apostrophes.
    #[tokio::test]
    async fn every_refusal_of_an_operator_verb_that_names_a_credential_prints_it_by_quoted() {
        use kotton_wire::note::quoted;
        let names = ["\u{202e}enohp", "ph\u{200d}one", "ph\u{e000}one", "ph\u{378}one", "ph\u{115f}one", "ph\u{2800}one", "\u{301}phone", "a\\b", "a`b", "it's"];
        let key = hex::encode([4u8; 32]);
        let revoke = "kvaultd operator revoke <key>";
        for name in names {
            let temp = tempfile::tempdir().unwrap();
            let store = std::sync::Arc::new(a_store(&temp));
            let runtime = a_runtime(&temp).await;
            let users = UserRegistry::new();
            users.install_for_a_case("lee".to_string(), store.clone());
            let vault = a_vault(name);
            let relay = a_relay(name, "http://203.0.113.9:7700", [5u8; 32]);
            let mut said: Vec<(&str, String)> = vec![
                ("ended_unrotated_sentence", ended_unrotated_sentence(1, name)),
                ("ended_unrotated_sentence", ended_unrotated_sentence(2, name)),
                ("begun_unanswered_sentence", begun_unanswered_sentence(name)),
                ("forget_refused_running", forget_refused_running("vault", name, revoke)),
                ("forget_refused_unsure", forget_refused_unsure("relay", name, "it said nothing", revoke)),
                ("relay_did_not_admit_the_line", relay_did_not_admit_the_line("203.0.113.9:7700", name, &key, true)),
                ("relay_did_not_admit_the_line", relay_did_not_admit_the_line("203.0.113.9:7700", name, &key, false)),
                ("relay_did_not_admit", relay_did_not_admit(name, &key)),
                ("no_vault_key_for_the_admit", no_vault_key_for_the_admit(name)),
                ("relay_showed_no_key_for_an_invite", relay_showed_no_key_for_an_invite(name)),
                ("relay_has_no_invite_key", relay_has_no_invite_key(name)),
                ("relay_showed_no_key_for_a_rotation", relay_showed_no_key_for_a_rotation(name)),
                ("relay_has_no_key_to_rotate", relay_has_no_key_to_rotate(name)),
                ("relay_admits_only_the_operators", relay_admits_only_the_operators(name)),
                ("relay_showed_no_key_for_a_rule", relay_showed_no_key_for_a_rule(name, "http://203.0.113.9:7700")),
                ("no_credential_sentence", no_credential_sentence(OperatedService::Vault, name)),
                ("rotation_finished_sentence", rotation_finished_sentence(name)),
                ("set_not_answered_within", set_not_answered_within(name)),
                ("reused", reused(&vault, "203.0.113.9:7710")),
                ("none_waiting_and_maybe_reused", none_waiting_and_maybe_reused(&relay, "http://203.0.113.9:7700")),
                ("which_at_the_door", which_at_the_door(Some(OperatedService::Vault), &[name.to_string(), "home".to_string()])),
            ];
            match forget(&runtime, &users, "lee", OperatedService::Relay, name).await {
                UserResponse::Error { message } => said.push(("forget of a name not held", message)),
                other => panic!("{name:?}: a name not held was forgotten: {other:?}"),
            }
            for (from, line) in &said {
                assert!(line.contains(&quoted(name)), "{name:?}: {from} did not print the name by quoted: {line:?}");
                assert!(!line.contains(&format!("'{name}'")), "{name:?}: {from} printed the name between apostrophes: {line:?}");
                let parts: Vec<&str> = line.split('`').collect();
                if !name.contains('`') {
                    assert!(parts.len() % 2 == 1, "{name:?}: {from}: {line:?}");
                    for part in parts.iter().step_by(2) {
                        assert!(!part.contains(name), "{name:?}: {from} printed the name as stored outside its backticks: {line:?}");
                    }
                }
            }
        }
    }

    /// **A kept relay credential that showed no key reads as it did**: no sentence.
    #[test]
    fn a_kept_relay_that_showed_no_key_carries_no_sentence() {
        let relays = vec![("old".to_owned(), None, "http://192.0.2.1:7700".to_owned())];
        let cards = super::super::network_readout::operated_relay_rows(&relays, &[], &|_| Vec::new(), None);
        assert_eq!(cards[0].no_key, None);
        assert_eq!(cards[0].key, None);
    }

    /// **What a relay's answer says of the key** (decision 0006). The rule,
    /// answered to a read, is the relay's word that the key is one of its
    /// operators: the key stands. A read answered as a set is answered is not
    /// the rule, and is unsure. Not admitted is the relay's own word, said in
    /// a channel completed under its key, and says one of two things and not
    /// which: it is neither the key standing nor the key revoked. A channel
    /// that completed and ended with no answer, and no answer within the bound,
    /// say nothing about the key and are unsure; a machine that completed no
    /// channel under the key held is not the instance.
    #[test]
    fn a_relays_answer_is_the_key_standing_not_admitted_or_unsaid() {
        use kotton_net::rendezvous::RendezvousError;
        use kotton_wire::relay::RuleHeld;
        let held = RuleHeld { rule: AdmissionRule::OnlyMyDevices, mine: 0, invited: 0, opens: 0 };
        assert_eq!(relay_said(Some(Ok(OperatorAnswer::Rule(held)))), Asked::Stands);
        for not_the_rule in [OperatorAnswer::NoKeyTheRuleReads(held), OperatorAnswer::OpensStands(held), OperatorAnswer::CouldNotKeep(held)] {
            assert!(matches!(relay_said(Some(Ok(not_the_rule))), Asked::Unsure(_)), "only the rule is the key standing");
        }
        assert_eq!(relay_said(Some(Err(RendezvousError::NotAdmitted))), Asked::NotAdmitted);
        assert!(matches!(relay_said(Some(Err(RendezvousError::NoAnswer { set: false }))), Asked::Unsure(_)));
        assert!(matches!(relay_said(None), Asked::Unsure(_)), "no answer within the bound");
        assert_eq!(relay_said(Some(Err(RendezvousError::NotTheRelay("another key".into())))), Asked::Silent);
    }

    /// **What a vault's answer says of the key** (decision 0006). The read
    /// answered is the key standing; the vault refusing the key at its
    /// handshake is the key revoked there. A connection cut after the
    /// handshake, an error answered, an answer of another kind and no answer
    /// say nothing about the key, and are refused as unsure — never said as the
    /// vault having answered, which would print no revoke for a key that may
    /// still be enrolled.
    #[test]
    fn a_vaults_answer_is_the_key_standing_revoked_or_unsaid() {
        assert_eq!(vault_said(Some(Ok(UserResponse::VaultTenants { tenants: Vec::new() }))), Asked::Stands);
        // On the handshake's path the refusal is the vault's ask, under its key, when the
        // dial had nothing to offer; it reads the same however the dialer wraps it.
        let not_admitted = anyhow::Error::new(kotton_sys::net::TransportError::NotAdmitted)
            .context("peer 'vault' answered at the address held and did not admit this dial");
        assert_eq!(vault_said(Some(Err(not_admitted))), Asked::Answered);
        let said_so = anyhow::anyhow!("{}", kotton_sys::net::TransportError::NotAdmitted);
        assert!(matches!(vault_said(Some(Err(said_so))), Asked::Unsure(_)), "text that names the refusal is not the refusal");
        let cut = anyhow::anyhow!("read response length failed: closed by peer: 0");
        assert!(matches!(vault_said(Some(Err(cut))), Asked::Unsure(_)), "a cut wire was said as the vault answering");
        assert!(matches!(vault_said(Some(Ok(UserResponse::Error { message: "no".into() }))), Asked::Unsure(_)));
        assert!(matches!(vault_said(Some(Ok(UserResponse::Ok))), Asked::Unsure(_)));
        assert!(matches!(vault_said(None), Asked::Unsure(_)));
    }

    /// **What an operated vault said is quoted where it enters** (how another
    /// node's text is printed): a vault's `Error` is held in kuserd's sentence,
    /// with a backtick and a line break escaped, and one past
    /// `MAX_SAID_CHARS` cut. Every other answer of a vault is handed on as it
    /// came. A relay's answer to its operator carries no text of the relay's.
    #[test]
    fn speak_quotes_what_an_operated_vault_said_where_it_enters() {
        use kotton_wire::note::{quoted_cut, MAX_SAID_CHARS};
        let long = "f".repeat(MAX_SAID_CHARS + 4);
        for text in ["no `key`\nhere", long.as_str()] {
            let UserResponse::Error { message } = from_the_vault(UserResponse::Error { message: text.to_string() }) else {
                panic!("a vault's `Error` was handed on as another answer")
            };
            assert_eq!(message, format!("the vault answered: {}", quoted_cut(text)));
            assert!(!message.contains('\n') && !message.contains(text), "{message}");
        }
        let UserResponse::Error { message } = from_the_vault(UserResponse::Error { message: "no `key`\nhere".into() }) else {
            panic!()
        };
        assert_eq!(message, "the vault answered: `no \\u{60}key\\u{60}\\nhere`");
        assert!(matches!(
            from_the_vault(UserResponse::VaultKeepsAlready { user_id: "s`am".into() }),
            UserResponse::VaultKeepsAlready { ref user_id } if user_id == "s`am"
        ));
        assert!(matches!(from_the_vault(UserResponse::VaultFull { held: 17, quota: 9 }), UserResponse::VaultFull { held: 17, quota: 9 }));
    }

    /// **Each answer to what an operator says is said by name** (kotton-protocol,
    /// "What an operator says to a relay is an ask, and the relay's answer is
    /// the channel's"). The rule is shown; each of the three that say a set was
    /// not kept is said by which, and that nothing changed; not admitted is said
    /// as the relay's own word, with both things it may mean and what mends
    /// each, and no other route; a channel that ended with no answer is said so,
    /// and of a set that it may have been kept.
    #[test]
    fn each_answer_to_an_operator_is_said_by_name() {
        use kotton_net::rendezvous::RendezvousError;
        use kotton_wire::relay::RuleHeld;
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x4b; 32]);
        let held = RuleHeld { rule: AdmissionRule::PeopleIInvite, mine: 1, invited: 2, opens: 3 };
        assert!(matches!(
            rule_answer(Ok(OperatorAnswer::Rule(held)), "gate", &key),
            UserResponse::RelayRule { rule: AdmissionRule::PeopleIInvite }
        ));
        let said = |said: Result<OperatorAnswer, RendezvousError>| match rule_answer(said, "gate", &key) {
            UserResponse::Error { message } => message,
            other => panic!("{other:?}"),
        };
        for (answer, which) in [
            (OperatorAnswer::NoKeyTheRuleReads(held), "the rule named reads a key for which the relay would then hold none"),
            (OperatorAnswer::OpensStands(held), "the key to open is a key that stands there"),
            (OperatorAnswer::CouldNotKeep(held), "the relay could not keep it"),
        ] {
            let message = said(Ok(answer));
            assert!(message.contains("did not keep the set, and nothing changed there") && message.contains(which), "{message}");
            assert!(message.ends_with("it holds people_i_invite"), "{message}");
        }
        let message = said(Err(RendezvousError::NotAdmitted));
        assert!(message.contains("did not admit the request, by its own word"), "{message}");
        assert!(message.contains("may not be one of its operators") && message.contains("a build before an operator's ask"), "both meanings: {message}");
        let public = hex::encode(key.verifying_key().to_bytes());
        assert!(message.contains(&format!("`{}`", enrol_at(OperatedService::Relay, &public))) && message.contains("upgrade the relay"), "what mends each: {message}");
        assert!(message.contains("nothing was said to it by any other route"), "{message}");
        assert!(said(Err(RendezvousError::NoAnswer { set: true })).contains("the set may have been kept"));
        assert!(!said(Err(RendezvousError::NoAnswer { set: false })).contains("set"));
    }

    /// **A vault's `Error` to the operator's read, and to its reach set, is
    /// said as data and to the bound; an answer not asked for by its name and
    /// no field** (how another node's text is printed; how an answer not asked
    /// for is said).
    #[test]
    fn a_vaults_refusal_to_its_operator_is_printed_as_data_and_to_the_bound() {
        use kotton_wire::note::{quoted_cut, MAX_SAID_CHARS};
        let long = "v".repeat(MAX_SAID_CHARS + 6);
        for text in ["no `key`\nhere", long.as_str()] {
            let refused = || Some(Ok(UserResponse::Error { message: text.to_string() }));
            let Asked::Unsure(read) = vault_said(refused()) else { panic!("an `Error` was said as the key standing or revoked") };
            assert_eq!(read, format!("the vault answered: {}", quoted_cut(text)));
            let told = reach_taken("home", refused()).expect_err("an `Error` took the reach set").reason;
            assert_eq!(told, format!("the vault `home` refused: {}", quoted_cut(text)));
            for said in [&read, &told] {
                assert!(!said.contains('\n') && !said.contains(text), "{said}");
            }
        }
        let Asked::Unsure(read) = vault_said(Some(Ok(UserResponse::Error { message: "no `key`\nhere".into() }))) else { panic!() };
        assert_eq!(read, "the vault answered: `no \\u{60}key\\u{60}\\nhere`");
        let unasked = || Some(Ok(UserResponse::VaultFull { held: 17, quota: 9 }));
        assert_eq!(vault_said(unasked()), Asked::Unsure("the vault answered `VaultFull`".into()));
        let told = reach_taken("home", unasked()).expect_err("an answer not asked for took the reach set").reason;
        assert_eq!(told, "the vault `home` answered `VaultFull` where it was told its reach set");
        assert!(reach_taken("home", Some(Ok(UserResponse::Ok))).is_ok());
    }

    /// **A line kept and answered with anything but the credential kept is
    /// said by the answer's name and no field; `keep`'s own `Error` as
    /// written** (an answer not asked for is said by its name; this daemon's
    /// own `Error` is said as written).
    #[test]
    fn a_line_kept_and_answered_otherwise_says_the_answer_by_its_name() {
        let said = kept_and_answered(&UserResponse::VaultKeepsAlready { user_id: "FIELD-6a1c`\nx".into() });
        assert_eq!(said, "kept, and answered `VaultKeepsAlready`");
        let own = "could not keep the operator credential: the store is `full`\nnow";
        assert_eq!(kept_and_answered(&UserResponse::Error { message: own.into() }), own);
    }

    /// **The relay's rule's log lines say this daemon's answer by its name, or
    /// its own `Error` as written, and never a field of it** (an answer not
    /// asked for is said by its name and no field; this daemon's own `Error`
    /// is said as written).
    #[test]
    fn a_relays_rule_not_set_is_logged_by_the_answers_name_or_its_own_words() {
        let lines: [fn(&str, &UserResponse); 3] = [rule_not_set_at_the_mint, rule_not_read_to_rotate, invited_not_rotated_yet];
        for line in lines {
            let unasked = UserResponse::VaultKeepsAlready { user_id: "FIELD-9e2d".into() };
            let said = crate::logged(|| line("gate", &unasked));
            assert!(!said.contains("FIELD-9e2d") && !said.contains("user_id"), "a field of the answer was logged: {said}");
            assert!(said.contains("answer=`VaultKeepsAlready`"), "the answer was not named: {said}");
            let held = kotton_wire::relay::RuleHeld { rule: AdmissionRule::Anyone, mine: 0, invited: 0, opens: 0 };
            let key = ed25519_dalek::SigningKey::from_bytes(&[0x4b; 32]);
            let own = rule_answer(Ok(OperatorAnswer::CouldNotKeep(held)), "gate", &key);
            let said = crate::logged(|| line("gate", &own));
            assert!(said.contains("answer=the relay `gate` did not keep the set, and nothing changed there: the relay could not keep it"), "{said}");
            assert!(!said.contains("Error {") && !said.contains("message:"), "the answer was logged by its fields: {said}");
        }
    }

    /// **`mint relay` twice is refused the second time, naming the spelling
    /// that works; a named mint is not.** A nameless mint is labelled by its kind's word; a second
    /// one of that kind, waiting or kept, is refused here, where the keys are,
    /// and leaves the first key as it was. A named mint again under a waiting
    /// name still replaces its key, and the other kind is not refused.
    #[test]
    fn a_second_nameless_mint_of_a_kind_is_refused_and_a_named_one_is_not() {
        let temp = tempfile::tempdir().unwrap();
        let store = std::sync::Arc::new(a_store(&temp));
        let users = UserRegistry::new();
        users.install_for_a_case("lee".to_string(), store.clone());
        let key = |answer| match answer {
            UserResponse::OperatorMinted { name, key } => (name, key),
            other => panic!("{other:?}"),
        };
        let line = "you already hold a relay called `relay`; name this one (`mint relay <name>`)";
        let (label, first) = key(mint(&users, "lee", OperatedService::Relay, None, None));
        assert_eq!(label, "relay", "a nameless mint is labelled by its kind's word");
        match mint(&users, "lee", OperatedService::Relay, None, None) {
            UserResponse::Error { message } => assert_eq!(message, line),
            other => panic!("a second `mint relay` was minted: {other:?}"),
        }
        let waiting = |users: &UserRegistry| match mints(users, "lee") {
            UserResponse::OperatorMints { mints } => mints.into_iter().map(|m| (m.name, m.key)).collect::<Vec<_>>(),
            other => panic!("{other:?}"),
        };
        assert_eq!(waiting(&users), vec![("relay".to_string(), first.clone())], "the refusal replaced nothing");

        let (named, _) = key(mint(&users, "lee", OperatedService::Relay, Some("gate"), None));
        assert_eq!(named, "gate", "`mint relay gate` names it and is not refused");
        let (_, vault) = key(mint(&users, "lee", OperatedService::Vault, None, None));
        assert!(!vault.is_empty(), "the other kind is not refused");
        let (_, again) = key(mint(&users, "lee", OperatedService::Relay, Some("relay"), None));
        assert_ne!(again, first, "a named mint again under a waiting name replaces its key, as before");

        // Kept under the kind's word, a nameless mint is refused in the same line.
        spend_minted(&store, OperatedService::Relay, "relay").unwrap();
        keep_credentials(&store, &[a_relay("relay", "http://203.0.113.9:7700", [5u8; 32])]).unwrap();
        match mint(&users, "lee", OperatedService::Relay, None, None) {
            UserResponse::Error { message } => assert!(message.starts_with(line), "{message}"),
            other => panic!("a nameless relay over a kept one: {other:?}"),
        }
    }

    /// An invite with a number is the invite, then the number, for the same
    /// pool; without one it is the invite alone. The other three are one
    /// request each, and no verb becomes anything a tenant says.
    #[test]
    fn each_verb_is_the_vaults_request_of_the_same_meaning() {
        let with = requests_for(OperatorVerb::Invite {
            pool: "sam".into(),
            quota: Some(5),
            ttl_seconds: 60,
        });
        assert!(matches!(
            with.as_slice(),
            [VaultPeerRequest::DeviceInvite { user_id: a, ttl_seconds: 60, as_name: None }, VaultPeerRequest::SetQuota { user_id: b, quota: 5 }]
                if a == "sam" && b == "sam"
        ));
        let without = requests_for(OperatorVerb::Invite {
            pool: "sam".into(),
            quota: None,
            ttl_seconds: 60,
        });
        assert!(matches!(without.as_slice(), [VaultPeerRequest::DeviceInvite { .. }]));
        assert!(matches!(requests_for(OperatorVerb::Pools).as_slice(), [VaultPeerRequest::Tenants]));
        assert!(
            matches!(
                requests_for(OperatorVerb::Digits { pool: "sam".into() }).as_slice(),
                [VaultPeerRequest::InviteDigits { user_id }] if user_id == "sam"
            ),
            "the digits are asked of the vault for the pool named, and nothing else is said"
        );
        assert!(matches!(
            requests_for(OperatorVerb::SetQuota { pool: "sam".into(), quota: 9 }).as_slice(),
            [VaultPeerRequest::SetQuota { quota: 9, .. }]
        ));
        assert!(matches!(
            requests_for(OperatorVerb::Drop { pool: "sam".into() }).as_slice(),
            [VaultPeerRequest::DropTenant { .. }]
        ));
    }

    /// **A drop the vault refuses rotates no key**, in either shape of its
    /// refusal, and neither does an answer the drop did not ask for; the
    /// drop's own answer does.
    #[test]
    fn a_drop_the_vault_refuses_rotates_no_key() {
        use kotton_wire::ipc::NotPairedAsKind;
        for kind in [NotPairedAsKind::AsAnother, NotPairedAsKind::Unsaid] {
            let refused = UserResponse::NotPairedAs {
                kind,
                message: "this device is not paired with this vault".into(),
            };
            assert!(!a_drop_rotates_on(&refused), "{kind:?}: a refused drop rotated the invited key");
        }
        assert!(!a_drop_rotates_on(&UserResponse::Error {
            message: "no such tenant".into()
        }));
        for unasked in [
            UserResponse::Ok,
            UserResponse::VaultKeepsAlready { user_id: "sam".into() },
            UserResponse::VaultCapacityResult { held: 0, quota: None },
        ] {
            assert!(
                !a_drop_rotates_on(&unasked),
                "{unasked:?}: an answer the drop did not ask for rotated the invited key"
            );
        }
        let dropped = UserResponse::TenantDropped {
            tenant: kotton_wire::ipc::VaultTenant {
                user_id: "sam".into(),
                held: 0,
                quota: None,
                devices: 1,
            },
        };
        assert!(a_drop_rotates_on(&dropped), "the drop's own answer rotates the invited key");
    }

    /// Drive an invite with a number through [`in_order`] against a vault that
    /// answers `invite` to the invite and `quota` to the number, and say what
    /// was sent and what came back.
    async fn an_invite_answered(invite: UserResponse, quota: UserResponse) -> (Vec<&'static str>, UserResponse) {
        let sent = std::sync::Mutex::new(Vec::new());
        let requests = requests_for(OperatorVerb::Invite {
            pool: "sam".into(),
            quota: Some(25),
            ttl_seconds: 60,
        });
        let answer = in_order(requests, |request| {
            sent.lock().unwrap().push(request.variant_name());
            let said = match &request {
                VaultPeerRequest::DeviceInvite { .. } => invite.clone(),
                VaultPeerRequest::SetQuota { .. } => quota.clone(),
                other => panic!("an invite sent {}", other.variant_name()),
            };
            async move { Ok(said) }
        })
        .await
        .expect("the fake vault answers");
        (sent.into_inner().unwrap(), answer)
    }

    /// **A refused invite resets nobody's number.** The vault refuses an invite
    /// naming a pool it already keeps (`VaultKeepsAlready`), or for any other
    /// cause in words; the number is asked for only after the invite is
    /// answered, so a refusal is the whole answer and no `SetQuota` is sent. An invite the vault mints
    /// is answered with the invite's text — not the number's readout, which
    /// comes second — and a number refused after it is what the landlord reads.
    #[tokio::test]
    async fn a_refused_invite_sends_no_number_and_a_minted_one_answers_with_the_invite() {
        let refusal = UserResponse::VaultKeepsAlready { user_id: "sam".into() };
        let minted = UserResponse::PairAdvertising {
            code: SecretText::new("http://relay#three-words-here"),
            expires_at: 1,
        };
        let readout = UserResponse::VaultCapacityResult { held: 0, quota: Some(25) };

        let (sent, answer) = an_invite_answered(refusal.clone(), readout.clone()).await;
        assert_eq!(sent, ["DeviceInvite"], "a refused invite sent the number after it");
        assert!(matches!(answer, UserResponse::VaultKeepsAlready { ref user_id } if user_id == "sam"));
        let other_refusal = UserResponse::Error { message: "this vault stands at no relay".into() };
        let (sent, _) = an_invite_answered(other_refusal, readout.clone()).await;
        assert_eq!(sent, ["DeviceInvite"], "an invite refused in words sent the number after it");

        let (sent, answer) = an_invite_answered(minted.clone(), readout).await;
        assert_eq!(sent, ["DeviceInvite", "SetQuota"]);
        assert!(
            matches!(answer, UserResponse::PairAdvertising { ref code, .. } if code.expose().ends_with("three-words-here")),
            "the answer is the invite: {answer:?}"
        );

        let number_refused = UserResponse::Error { message: "the number does not fit".into() };
        let (_, answer) = an_invite_answered(minted, number_refused).await;
        assert!(matches!(answer, UserResponse::Error { .. }), "a refused number is not hidden behind the invite");
    }

    /// **An invite answered with anything but the invite sends no number, and
    /// hands that answer back** (#114). The vault here answers with a typed
    /// refusal no reader of an invite names (`VaultFull`, standing in for one
    /// a later release adds): nothing follows it, and it is the answer the
    /// verb's reader says — in `answer_said`, by its name, where a refusal list
    /// would have let the number through.
    #[tokio::test]
    async fn an_invite_answered_with_a_refusal_nobody_names_sends_no_number() {
        let unnamed = UserResponse::VaultFull { held: 3, quota: 2 };
        let readout = UserResponse::VaultCapacityResult { held: 0, quota: Some(25) };
        let (sent, answer) = an_invite_answered(unnamed, readout).await;
        assert_eq!(sent, ["DeviceInvite"], "an invite answered otherwise sent the number after it");
        assert!(matches!(answer, UserResponse::VaultFull { held: 3, quota: 2 }), "{answer:?}");
        assert!(
            kotton_wire::ipc::answer_said(&answer).starts_with("the answer was `VaultFull`"),
            "the answer handed back is not said"
        );
    }

    /// **A credential that names the relay's key refuses another key at the
    /// address.** A named key the relay's channel does not complete under, with
    /// no channel at all, is kept as named; a channel under it keeps it; and a
    /// credential that names none records none, whatever answered at the
    /// address.
    #[test]
    fn an_enrol_that_names_the_relays_key_refuses_another() {
        use kotton_peer::relay_key::{key_to_keep, Proved, RelayKeyError};
        let named = [1u8; 32];
        let url = || "http://relay".to_string();
        let stranger = || RelayKeyError::Stranger { url: url(), expected: hex::encode(named) };
        let no_channel = |expected| RelayKeyError::NoChannel { url: url(), expected };
        assert!(
            matches!(key_to_keep(Some(named), Err(stranger())), Err(RelayKeyError::Stranger { .. })),
            "another key at the address refuses the enrol"
        );
        assert_eq!(key_to_keep(Some(named), Err(no_channel(Some(hex::encode(named))))), Ok(Some(named)), "a silent relay keeps the named key");
        assert_eq!(key_to_keep(Some(named), Ok(Proved::Held)), Ok(Some(named)));
        assert_eq!(key_to_keep(None, Ok(Proved::Delivered([2u8; 32]))), Ok(None), "an address records no key");
        assert_eq!(key_to_keep(None, Err(no_channel(None))), Ok(None));
    }

    /// What one vault lists, by its credential's name ([`Fake::lists_at`]).
    type ListedAt = (String, Option<Vec<&'static str>>);

    /// One `StandAt` a vault took: its credential's name, and the invited key
    /// for each relay, by the relay's key ([`Fake::told_at`]).
    type ToldAt = (String, Vec<(String, String)>);

    /// A vault and a relay of the test's own, said to through [`Wire`]: what
    /// each was asked, in order, and the answers each is set to give.
    struct Fake<'a> {
        runtime: &'a DeviceRuntime,
        store: Arc<UserStore>,
        said: std::sync::Mutex<Vec<&'static str>>,
        /// The vault's answer to `DropTenant`; `None` for none within any bound.
        drop: std::sync::Mutex<Option<UserResponse>>,
        /// The vault's answer to `DeviceInvite`.
        invite: std::sync::Mutex<UserResponse>,
        /// The names the vault lists; `None` for no answer within any bound.
        lists: std::sync::Mutex<Option<Vec<&'static str>>>,
        /// How many sets the relay refuses before it takes one.
        refuse_sets: std::sync::atomic::AtomicUsize,
        /// How many sets the relay takes whose answer is then lost.
        lose_sets: std::sync::atomic::AtomicUsize,
        /// How many sets the relay takes whose answer does not come within any bound.
        hang_sets: std::sync::atomic::AtomicUsize,
        /// How many `StandAt` the vault refuses before it takes one.
        refuse_stands: std::sync::atomic::AtomicUsize,
        /// How many sets never reach the relay, which takes nothing.
        unreached_sets: std::sync::atomic::AtomicUsize,
        /// The key that opens each set at the relay named.
        set_with: std::sync::Mutex<Vec<String>>,
        /// The invited key each set at the relay named, beside it.
        set_invited: std::sync::Mutex<Vec<String>>,
        /// The key that opens each set the relay took held, in order.
        took: std::sync::Mutex<Vec<String>>,
        /// The drops that waited when `DropTenant` was sent.
        waiting_at_drop: std::sync::Mutex<Option<Vec<WaitingDrop>>>,
        /// The names a vault lists, by its credential's name, where it lists
        /// other than [`Fake::lists`]; `None` for no answer within any bound.
        lists_at: std::sync::Mutex<Vec<ListedAt>>,
        /// Each `StandAt` taken: the vault's credential name, and the invited
        /// key it was told for each relay, by the relay's key.
        told: std::sync::Mutex<Vec<ToldAt>>,
        /// The relay each set at a relay was sent to, by its address.
        set_at: std::sync::Mutex<Vec<String>>,
    }

    impl<'a> Fake<'a> {
        fn new(runtime: &'a DeviceRuntime, store: &Arc<UserStore>) -> Self {
            Self {
                runtime,
                store: Arc::clone(store),
                said: Default::default(),
                drop: std::sync::Mutex::new(Some(dropped("sam"))),
                invite: std::sync::Mutex::new(UserResponse::VaultKeepsAlready { user_id: "sam".into() }),
                lists: std::sync::Mutex::new(Some(Vec::new())),
                refuse_sets: Default::default(),
                lose_sets: Default::default(),
                hang_sets: Default::default(),
                refuse_stands: Default::default(),
                unreached_sets: Default::default(),
                set_with: Default::default(),
                set_invited: Default::default(),
                took: Default::default(),
                waiting_at_drop: Default::default(),
                lists_at: Default::default(),
                told: Default::default(),
                set_at: Default::default(),
            }
        }

        /// The vault `vault` lists `names`, whatever the others list.
        fn lists_at(&self, vault: &str, names: Option<&[&'static str]>) {
            let mut all = self.lists_at.lock().unwrap();
            all.retain(|(v, _)| v != vault);
            all.push((vault.to_string(), names.map(<[_]>::to_vec)));
        }

        /// The invited key each `StandAt` the vault `vault` took named for
        /// the relay `relay`.
        fn told_at(&self, vault: &str, relay: [u8; 32]) -> Vec<String> {
            let relay = hex::encode(relay);
            let told = self.told.lock().unwrap();
            told.iter()
                .filter(|(v, _)| v == vault)
                .filter_map(|(_, keys)| keys.iter().find(|(r, _)| *r == relay).map(|(_, k)| k.clone()))
                .collect()
        }

        fn said(&self) -> Vec<&'static str> {
            self.said.lock().unwrap().clone()
        }

        fn lists(&self, names: Option<&[&'static str]>) {
            *self.lists.lock().unwrap() = names.map(<[_]>::to_vec);
        }

        async fn answer(&self, vault: &str, request: VaultPeerRequest) -> anyhow::Result<UserResponse> {
            // Each answer lets another task run first, as a real wire would.
            tokio::task::yield_now().await;
            self.said.lock().unwrap().push(request.variant_name());
            let now = match &request {
                VaultPeerRequest::DropTenant { .. } => {
                    *self.waiting_at_drop.lock().unwrap() = Some(waiting_drops(&self.store).unwrap_or_default());
                    self.drop.lock().unwrap().clone()
                }
                VaultPeerRequest::Tenants => {
                    let at = self.lists_at.lock().unwrap().iter().find(|(v, _)| v == vault).map(|(_, l)| l.clone());
                    at.unwrap_or_else(|| self.lists.lock().unwrap().clone())
                        .map(|names| UserResponse::VaultTenants { tenants: names.into_iter().map(tenant).collect() })
                }
                VaultPeerRequest::DeviceInvite { .. } => Some(self.invite.lock().unwrap().clone()),
                VaultPeerRequest::SetQuota { quota, .. } => Some(UserResponse::VaultCapacityResult { held: 0, quota: Some(*quota) }),
                VaultPeerRequest::StandAt { relays } => Some(if take_one(&self.refuse_stands) {
                    UserResponse::Error { message: "not now".into() }
                } else {
                    let keys = relays
                        .iter()
                        .map(|r| (r.key.clone(), r.opens.as_ref().map(|k| k.expose().to_string()).unwrap_or_default()))
                        .collect();
                    self.told.lock().unwrap().push((vault.to_string(), keys));
                    UserResponse::Ok
                }),
                other => panic!("the vault was sent {}", other.variant_name()),
            };
            match now {
                Some(answer) => Ok(answer),
                None => {
                    tokio::time::sleep(WITHIN * 10).await;
                    anyhow::bail!("the vault never answered")
                }
            }
        }
    }

    impl Wire for Fake<'_> {
        fn runtime(&self) -> &DeviceRuntime {
            self.runtime
        }

        async fn vault(
            &self,
            _store: &UserStore,
            credential: &OperatorCredential,
            _stands_at: Option<&str>,
            requests: Vec<VaultPeerRequest>,
        ) -> anyhow::Result<UserResponse> {
            let vault = credential.name.as_str();
            in_order(requests, |request| async move { self.answer(vault, request).await }).await
        }

        async fn relay(
            &self,
            _store: &UserStore,
            url: &str,
            _relay: &[u8; 32],
            _key: &ed25519_dalek::SigningKey,
            says: &OperatorSays,
        ) -> Result<OperatorAnswer, kotton_net::rendezvous::RendezvousError> {
            tokio::task::yield_now().await;
            let rule = OperatorAnswer::Rule(kotton_wire::relay::RuleHeld { rule: AdmissionRule::Anyone, mine: 0, invited: 0, opens: 0 });
            let text = |k: &Option<[u8; 32]>| k.map(|k| AdmissionKey::from_bytes(k).to_text()).unwrap_or_default();
            match says {
                OperatorSays::Read => {
                    self.said.lock().unwrap().push("ReadRule");
                    Ok(rule)
                }
                OperatorSays::Set { opens, invited, .. } => {
                    self.said.lock().unwrap().push("SetRule");
                    self.set_at.lock().unwrap().push(url.to_string());
                    self.set_with.lock().unwrap().push(text(opens));
                    self.set_invited.lock().unwrap().push(text(invited));
                    if take_one(&self.unreached_sets) {
                        return Err(kotton_net::rendezvous::RendezvousError::NotTheRelay("the relay was not reached".into()));
                    }
                    if take_one(&self.refuse_sets) {
                        return Ok(OperatorAnswer::CouldNotKeep(*rule.held()));
                    }
                    self.took.lock().unwrap().push(text(opens));
                    if take_one(&self.lose_sets) {
                        // The relay took it; its answer never arrives.
                        return Err(kotton_net::rendezvous::RendezvousError::NoAnswer { set: true });
                    }
                    if take_one(&self.hang_sets) {
                        tokio::time::sleep(WITHIN * 10).await;
                        return Err(kotton_net::rendezvous::RendezvousError::NoAnswer { set: true });
                    }
                    Ok(rule)
                }
            }
        }
    }


    /// Whether `left` had one more to spend, spending it.
    fn take_one(left: &std::sync::atomic::AtomicUsize) -> bool {
        use std::sync::atomic::Ordering::SeqCst;
        left.fetch_update(SeqCst, SeqCst, |n| n.checked_sub(1)).is_ok()
    }

    fn tenant(name: &str) -> kotton_wire::ipc::VaultTenant {
        kotton_wire::ipc::VaultTenant { user_id: name.into(), held: 0, quota: None, devices: 1 }
    }

    fn dropped(name: &str) -> UserResponse {
        UserResponse::TenantDropped { tenant: tenant(name) }
    }

    const GATE: [u8; 32] = [5u8; 32];
    const GATE_URL: &str = "http://203.0.113.9:7700";
    /// The key that opens the desk keeps for the relay before any rotation, which
    /// every rotation mints anew beside *invited*, and which the vault is told.
    fn first_opens() -> String {
        AdmissionKey::from_bytes([11u8; 32]).to_text()
    }

    fn home() -> OperatorCredential {
        OperatorCredential {
            operates: Operates::Vault { vault: [2u8; 32], addr: Some("203.0.113.9:7710".parse().unwrap()) },
            ..a_vault("home")
        }
    }

    /// A desktop operating the vault `home` and the relay `gate`, keys kept
    /// for the relay and the vault told to stand there.
    async fn a_desk(temp: &tempfile::TempDir) -> (Arc<UserStore>, DeviceRuntime, UserRegistry) {
        let store = Arc::new(a_store(temp));
        let runtime = a_runtime(temp).await;
        keep_credentials(&store, &[home(), a_relay("gate", GATE_URL, GATE)]).unwrap();
        let keys = RelayKeys {
            key: hex::encode(GATE),
            mine: AdmissionKey::from_bytes([10u8; 32]).to_text(),
            invited: first_invited(),
            opens: first_opens(),
            rotation_begun: false,
            begun_at: 0,
        };
        keep_keys(&store, &[keys]).unwrap();
        let stood = Stood { key: hex::encode(GATE), hint: GATE_URL.into() };
        keep_stands(&store, &[StandsAt { vault: hex::encode([2u8; 32]), relays: vec![stood], told_at: 1 }]).unwrap();
        let users = UserRegistry::new();
        users.install_for_a_case("lee".to_string(), Arc::clone(&store));
        (store, runtime, users)
    }

    /// The *invited* key the desk keeps for the relay before any rotation.
    fn first_invited() -> String {
        AdmissionKey::from_bytes([15u8; 32]).to_text()
    }

    fn invited_kept(store: &UserStore) -> String {
        kept_keys(store).unwrap().into_iter().find(|k| k.key == hex::encode(GATE)).expect("the relay's keys").invited
    }

    fn opens_kept(store: &UserStore) -> String {
        kept_keys(store).unwrap().into_iter().find(|k| k.key == hex::encode(GATE)).expect("the relay's keys").opens
    }

    fn pools_waiting(store: &UserStore) -> Vec<(String, Vec<bool>)> {
        waiting_drops(store).unwrap().into_iter().map(|d| (d.pool, d.relays.iter().map(|o| o.minted).collect())).collect()
    }

    fn drop_of(pool: &str) -> OperatorVerb {
        OperatorVerb::Drop { pool: pool.into() }
    }

    const ROTATION: [&str; 3] = ["ReadRule", "StandAt", "SetRule"];

    /// **A drop whose waiting record cannot be kept is not sent.** The record
    /// is written before `DropTenant`, so one that does not open refuses the
    /// drop in kuserd's words, and the vault is told nothing.
    #[tokio::test]
    async fn a_drop_whose_waiting_record_cannot_be_kept_is_not_sent() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk(&temp).await;
        kotton_store::runtime::private::write(&store, DROPS, b"not the list").unwrap();
        let fake = Fake::new(&runtime, &store);
        let message = refusal(speak_by(&fake, &users, &RecordStores::new(), "lee", "home", drop_of("sam")).await);
        assert!(message.starts_with("the drop was not sent"), "{message}");
        assert!(fake.said().is_empty(), "a drop with no record was sent: {:?}", fake.said());
    }

    /// **The record is written only where a rotation would follow.** With no
    /// keys kept for the relay the vault stands at, a drop is sent as before
    /// and nothing is kept or rotated.
    #[tokio::test]
    async fn a_drop_owed_no_rotation_keeps_no_record() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk(&temp).await;
        keep_keys(&store, &[]).unwrap();
        let fake = Fake::new(&runtime, &store);
        let answer = speak_by(&fake, &users, &RecordStores::new(), "lee", "home", drop_of("sam")).await;
        assert!(matches!(answer, UserResponse::TenantDropped { .. }), "{answer:?}");
        assert_eq!(fake.said(), ["DropTenant"]);
        assert!(kotton_store::runtime::private::read(&store, DROPS).unwrap().is_none(), "a record was written for no rotation");
    }

    /// **A drop answered `TenantDropped` rotates at once, and the relay's
    /// answer clears its record.** The record waited when the drop was sent;
    /// no `Tenants` is asked after it for the drop's own pool — only the one
    /// before, which finds the name kept; one new key is set.
    #[tokio::test]
    async fn a_drop_answered_rotates_and_the_relays_answer_clears_its_record() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk(&temp).await;
        let fake = Fake::new(&runtime, &store);
        fake.lists(Some(&["sam"]));
        let answer = speak_by(&fake, &users, &RecordStores::new(), "lee", "home", drop_of("sam")).await;
        assert!(matches!(answer, UserResponse::TenantDropped { .. }), "{answer:?}");
        let at_drop = fake.waiting_at_drop.lock().unwrap().clone().unwrap();
        assert_eq!(at_drop.iter().map(|d| d.pool.as_str()).collect::<Vec<_>>(), ["sam"], "the record was not kept before the drop was sent");
        assert_eq!(fake.said(), [&["Tenants", "DropTenant"][..], &ROTATION[..]].concat());
        let now = opens_kept(&store);
        assert_ne!(now, first_opens(), "the key that opens did not rotate");
        assert_eq!(*fake.set_with.lock().unwrap(), [now]);
        let invited = invited_kept(&store);
        assert_ne!(invited, first_invited(), "the invited key did not rotate");
        assert_eq!(*fake.set_invited.lock().unwrap(), [invited], "the relay was not set the new invited key");
        assert!(pools_waiting(&store).is_empty(), "the relay answered and the record stays");
    }

    /// **A refusal alone rotates nothing, the vault's "keeps nothing" sentence
    /// included, and a drop whose name is still listed waits.** The look after
    /// the refused drop reads `Tenants`; while it lists the name nothing is
    /// set at the relay and the record stays. Where a drop waits from one the
    /// vault never answered, a refusal of the drop said again rotates only
    /// once the vault no longer lists the name — the rotation follows that
    /// read, not the sentence.
    #[tokio::test(start_paused = true)]
    async fn a_refusals_sentence_rotates_nothing_and_a_listed_name_waits() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk(&temp).await;
        let fake = Fake::new(&runtime, &store);
        let keeps_nothing = || Some(UserResponse::Error { message: "this vault keeps nothing under 'sam'".into() });
        *fake.drop.lock().unwrap() = keeps_nothing();
        fake.lists(Some(&["sam"]));
        let stores = RecordStores::new();
        let message = refusal(speak_by(&fake, &users, &stores, "lee", "home", drop_of("sam")).await);
        assert!(message.starts_with("the vault answered: "), "the vault's refusal is not held in kuserd's sentence: {message}");
        assert_eq!(fake.said(), ["Tenants", "DropTenant", "Tenants"], "a refusal with the name listed rotated the key");
        assert_eq!(opens_kept(&store), first_opens());
        assert_eq!(pools_waiting(&store), [("sam".to_string(), vec![false])], "a refusal cleared the record");

        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk(&temp).await;
        let fake = Fake::new(&runtime, &store);
        *fake.drop.lock().unwrap() = None;
        fake.lists(Some(&["sam"]));
        let _ = speak_by(&fake, &users, &stores, "lee", "home", drop_of("sam")).await;
        assert_eq!(pools_waiting(&store), [("sam".to_string(), vec![false])], "the unanswered drop does not wait");
        *fake.drop.lock().unwrap() = keeps_nothing();
        let _ = speak_by(&fake, &users, &stores, "lee", "home", drop_of("sam")).await;
        assert_eq!(fake.said(), ["Tenants", "DropTenant", "Tenants", "DropTenant", "Tenants"], "a refusal rotated the key");
        assert_eq!(opens_kept(&store), first_opens());
        fake.lists(Some(&[]));
        let _ = speak_by(&fake, &users, &stores, "lee", "home", drop_of("sam")).await;
        assert_eq!(
            fake.said(),
            [&["Tenants", "DropTenant", "Tenants", "DropTenant", "Tenants", "DropTenant", "Tenants"][..], &ROTATION[..]].concat()
        );
        assert_ne!(opens_kept(&store), first_opens(), "a name no longer listed did not rotate the key");
        assert!(pools_waiting(&store).is_empty());
    }

    /// **A drop whose answer outlasts [`WITHIN`] waits, and rotates once the
    /// vault no longer lists the name.** The drop is kept before it is sent;
    /// the vault does not answer it; the one `Tenants` asked before the
    /// person is answered still lists the name, so the refusal says the drop
    /// may not have reached the vault and the key rotates when the vault is
    /// next reached, and the record is kept. The next look finds the name gone: the key rotates and
    /// the record is cleared.
    #[tokio::test(start_paused = true)]
    async fn a_drop_whose_answer_outlasts_within_rotates_once_the_name_is_not_listed() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk(&temp).await;
        let fake = Fake::new(&runtime, &store);
        *fake.drop.lock().unwrap() = None;
        fake.lists(Some(&["sam"]));
        let stores = RecordStores::new();
        let message = refusal(speak_by(&fake, &users, &stores, "lee", "home", drop_of("sam")).await);
        assert!(message.contains("the drop may not have reached it, and the invited key rotates when the vault is next reached"), "{message}");
        assert_eq!(fake.said(), ["Tenants", "DropTenant", "Tenants"]);
        assert_eq!(pools_waiting(&store), [("sam".to_string(), vec![false])], "the unanswered drop is not kept as waiting");
        assert_eq!(opens_kept(&store), first_opens());

        fake.lists(Some(&[]));
        assert!(!look_at_every_vault(&fake, &users, &stores, &store).await, "the rotation was not finished");
        assert_eq!(fake.said(), [&["Tenants", "DropTenant", "Tenants", "Tenants"][..], &ROTATION[..]].concat());
        assert_ne!(opens_kept(&store), first_opens(), "the key did not rotate once the name was gone");
        assert!(pools_waiting(&store).is_empty(), "the record outlived its rotation");
    }

    /// **An unanswered drop asks `Tenants` once, bounded by [`WITHIN`], before
    /// the person is answered** — one bound for the drop and one for the ask,
    /// and nothing else is sent. Said again while its drop waits, the drop is
    /// not preceded by an ask. Where the ask finds the name gone, the key
    /// rotates and the refusal says so.
    #[tokio::test(start_paused = true)]
    async fn an_unanswered_drop_asks_the_vault_once_within_the_bound() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk(&temp).await;
        wait_for_rotation(&store, &hex::encode([2u8; 32]), "sam", &[hex::encode(GATE)]).unwrap();
        let fake = Fake::new(&runtime, &store);
        *fake.drop.lock().unwrap() = None;
        fake.lists(None);
        let started = tokio::time::Instant::now();
        let message = refusal(speak_by(&fake, &users, &RecordStores::new(), "lee", "home", drop_of("sam")).await);
        assert!(started.elapsed() <= WITHIN * 2 + Duration::from_secs(1), "{:?}", started.elapsed());
        assert_eq!(fake.said(), ["DropTenant", "Tenants"]);
        assert!(message.contains("the drop may not have reached it, and the invited key rotates when the vault is next reached"), "{message}");
        assert_eq!(pools_waiting(&store).len(), 1);

        let fake = Fake::new(&runtime, &store);
        *fake.drop.lock().unwrap() = None;
        let message = refusal(speak_by(&fake, &users, &RecordStores::new(), "lee", "home", drop_of("sam")).await);
        assert_eq!(fake.said(), [&["DropTenant", "Tenants"][..], &ROTATION[..]].concat());
        assert!(message.contains("gave no answer to the drop, and no longer lists 'sam': the invited key rotated"), "{message}");
        assert!(pools_waiting(&store).is_empty());
    }

    /// **A drop of a name the vault does not keep rotates nothing.** Where no
    /// drop of the name waits, `Tenants` is asked first; a name it does not
    /// list is answered in kuserd's words, with no `DropTenant` sent and no
    /// record kept.
    #[tokio::test]
    async fn a_drop_of_a_name_never_kept_sends_no_drop_and_keeps_no_record() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk(&temp).await;
        let fake = Fake::new(&runtime, &store);
        fake.lists(Some(&["kim"]));
        let answer = speak_by(&fake, &users, &RecordStores::new(), "lee", "home", drop_of("sam")).await;
        assert_eq!(fake.said(), ["Tenants"], "a drop of a name never kept was sent");
        assert_eq!(
            refusal(answer),
            "the vault `home` keeps no pool named 'sam' — nothing was dropped and nothing is kept, so no key rotates"
        );
        assert!(kotton_store::runtime::private::read(&store, DROPS).unwrap().is_none(), "a record was kept for a name never kept");
        assert_eq!(opens_kept(&store), first_opens());
    }

    /// **A drop said twice sets the relay once.** The first is answered and
    /// rotates; said again once the vault no longer lists the name, it is
    /// answered here and nothing is sent, kept or rotated.
    #[tokio::test]
    async fn a_drop_said_twice_sets_the_relay_once() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk(&temp).await;
        let stores = RecordStores::new();
        let fake = Fake::new(&runtime, &store);
        fake.lists(Some(&["sam"]));
        let _ = speak_by(&fake, &users, &stores, "lee", "home", drop_of("sam")).await;
        let rotated = opens_kept(&store);
        fake.lists(Some(&[]));
        let answer = speak_by(&fake, &users, &stores, "lee", "home", drop_of("sam")).await;
        assert_eq!(*fake.set_with.lock().unwrap(), std::slice::from_ref(&rotated), "a drop said again set the relay again");
        let message = refusal(answer);
        assert!(message.contains("keeps no pool named 'sam'"), "{message}");
        assert_eq!(fake.said(), [&["Tenants", "DropTenant"][..], &ROTATION[..], &["Tenants"][..]].concat());
        assert_eq!(opens_kept(&store), rotated);
        assert!(pools_waiting(&store).is_empty());
    }

    /// **A device that holds no key for a relay says nothing to it as its
    /// operator** (kotton-protocol, "What an operator says to a relay is an ask,
    /// and the relay's answer is the channel's"). A kept relay's credential that
    /// recorded no key for its relay: `relay rule` read, `relay rule` set,
    /// `relay invite` and `relay rotate` each say nothing to the relay, and the
    /// refusal names `enrol` of the relay's line; `relay forget` says nothing
    /// to it either, and forgets the credential as one nothing answered for.
    #[tokio::test]
    async fn a_device_that_holds_no_key_for_a_relay_says_nothing_to_it_as_its_operator() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk(&temp).await;
        let stores = RecordStores::new();
        let fake = Fake::new(&runtime, &store);
        // The relay's address is a listener that counts every connection made to it.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        let reached = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&reached);
        tokio::spawn(async move {
            while listener.accept().await.is_ok() {
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        });
        let mut keyless = a_relay("bare", &format!("http://{at}"), [0x2b; 32]);
        if let Operates::Relay { key, .. } = &mut keyless.operates {
            *key = None;
        }
        let mut kept = held(&store).unwrap();
        kept.push(keyless.clone());
        keep_credentials(&store, &kept).unwrap();
        for verb in [
            OperatorVerb::ReadRule,
            OperatorVerb::SetRule { rule: AdmissionRule::Anyone },
            OperatorVerb::RelayInvite,
            OperatorVerb::RotateInvited,
        ] {
            let message = refusal(speak_by(&fake, &users, &stores, "lee", "bare", verb.clone()).await);
            assert!(message.contains("`enrol <its line>`"), "{verb:?}: {message}");
        }
        match forget(&runtime, &users, "lee", OperatedService::Relay, "bare").await {
            UserResponse::OperatorForgotten { name, answered, not_admitted, .. } => {
                assert_eq!((name.as_str(), answered, not_admitted), ("bare", false, false));
            }
            other => panic!("the keyless relay was not forgotten: {other:?}"),
        }
        assert!(!held(&store).unwrap().iter().any(|c| c.name == "bare"), "the credential is still kept");
        assert!(fake.said().is_empty(), "something was said to the relay: {:?}", fake.said());
        assert!(fake.set_at.lock().unwrap().is_empty());
        tokio::task::yield_now().await;
        assert_eq!(reached.load(std::sync::atomic::Ordering::SeqCst), 0, "the relay's address was connected to");
    }

    /// **A set with no answer within the bound is said as what is true of it
    /// either way.** The relay takes the set and its answer does not come
    /// within [`WITHIN`]: the verb says the set may have been kept or may yet
    /// be said, that what is said to the relay as its operator after that set
    /// waits until it is answered or its wait has passed, and that a set it did
    /// not answer is said again only after a read; it never says the set was
    /// kept.
    #[tokio::test(start_paused = true)]
    async fn a_set_with_no_answer_within_the_bound_is_said_as_what_is_true_either_way() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk(&temp).await;
        let stores = RecordStores::new();
        let fake = Fake::new(&runtime, &store);
        fake.hang_sets.store(1, std::sync::atomic::Ordering::SeqCst);
        let started = tokio::time::Instant::now();
        let set = OperatorVerb::SetRule { rule: AdmissionRule::Anyone };
        let message = refusal(speak_by(&fake, &users, &stores, "lee", "gate", set).await);
        assert!(started.elapsed() <= WITHIN + Duration::from_secs(1), "{:?}", started.elapsed());
        assert_eq!(message, set_not_answered_within("gate"));
        assert!(message.contains("may have been kept there, or may yet be"), "{message}");
        assert!(message.contains("said again only after the rule is read there"), "{message}");
        assert_eq!(fake.set_at.lock().unwrap().len(), 1, "the set was said other than once");
    }

    /// **A vault that cannot be asked whether it keeps the name is not sent
    /// the drop.** The ask is bounded by [`WITHIN`]; nothing is kept.
    #[tokio::test(start_paused = true)]
    async fn a_drop_whose_vault_cannot_be_asked_is_not_sent() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk(&temp).await;
        let fake = Fake::new(&runtime, &store);
        fake.lists(None);
        let started = tokio::time::Instant::now();
        let message = refusal(speak_by(&fake, &users, &RecordStores::new(), "lee", "home", drop_of("sam")).await);
        assert!(started.elapsed() <= WITHIN + Duration::from_secs(1), "{:?}", started.elapsed());
        assert!(message.starts_with("the drop was not sent: the vault `home` was asked whether it keeps 'sam'"), "{message}");
        assert_eq!(fake.said(), ["Tenants"]);
        assert!(kotton_store::runtime::private::read(&store, DROPS).unwrap().is_none());
    }

    /// **A waiting drop ends seven days after it was said**, unrotated, before
    /// anything is dialled for it — on the pass and in a verb's look alike.
    /// The record is dated back: `said_at` is the wall clock, kept across
    /// restarts, which a paused clock does not move.
    #[tokio::test]
    async fn a_drop_that_has_waited_seven_days_ends_unrotated_and_dials_nothing() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk(&temp).await;
        let stores = RecordStores::new();
        let now = kotton_peer::rendezvous::unix_now();
        assert!(has_ended(now - A_DROP_WAITS.as_secs(), now) && !has_ended(now - A_DROP_WAITS.as_secs() + 1, now));
        let aged = || WaitingDrop {
            vault: hex::encode([2u8; 32]),
            pool: "sam".into(),
            said_at: kotton_peer::rendezvous::unix_now() - A_DROP_WAITS.as_secs(),
            relays: vec![OwedAt { key: hex::encode(GATE), minted: false }],
        };
        keep_waiting_drops(&store, &[aged()]).unwrap();
        let fake = Fake::new(&runtime, &store);
        assert!(!look_at_every_vault(&fake, &users, &stores, &store).await);
        assert!(fake.said().is_empty(), "the pass dialled for a drop whose wait is over: {:?}", fake.said());
        assert!(pools_waiting(&store).is_empty(), "a drop outlived its wait");
        // What it left unrotated is said at the next verb, which its own test
        // holds; cleared here so the verb below is the one this test reads.
        keep_ended(&store, &[]).unwrap();

        keep_waiting_drops(&store, &[aged()]).unwrap();
        let fake = Fake::new(&runtime, &store);
        let _ = speak_by(&fake, &users, &stores, "lee", "home", OperatorVerb::SetQuota { pool: "kim".into(), quota: 9 }).await;
        assert_eq!(fake.said(), ["SetQuota"], "a verb's look dialled for a drop whose wait is over");
        assert!(pools_waiting(&store).is_empty());
        assert_eq!(opens_kept(&store), first_opens());
    }

    /// **A drop whose vault no kept credential names is cleared on the pass**,
    /// with nothing dialled.
    #[tokio::test]
    async fn a_drop_at_a_vault_no_credential_names_is_cleared_on_the_pass() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk(&temp).await;
        wait_for_rotation(&store, &hex::encode([9u8; 32]), "sam", &[hex::encode(GATE)]).unwrap();
        let fake = Fake::new(&runtime, &store);
        assert!(!look_at_every_vault(&fake, &users, &RecordStores::new(), &store).await);
        assert!(fake.said().is_empty(), "{:?}", fake.said());
        assert!(pools_waiting(&store).is_empty(), "a drop at a vault nobody holds still waits");
    }

    /// **A relay owed whose credential is not held at the look is owed
    /// nothing more**, as `forget` of it leaves the drop: the relay held is
    /// rotated, and the drop is then owed nothing and cleared. A drop owed only
    /// a relay not held is cleared with no set.
    #[tokio::test]
    async fn a_relay_owed_that_is_not_held_at_the_look_is_owed_nothing_more() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk(&temp).await;
        let stores = RecordStores::new();
        let (vault, gate, yard) = (hex::encode([2u8; 32]), hex::encode(GATE), hex::encode([6u8; 32]));
        wait_for_rotation(&store, &vault, "sam", &[gate.clone(), yard.clone()]).unwrap();
        let fake = Fake::new(&runtime, &store);
        assert!(!look_at_every_vault(&fake, &users, &stores, &store).await, "a relay not held left the rotation unfinished");
        assert_eq!(fake.said(), [&["Tenants"][..], &ROTATION[..]].concat());
        assert!(pools_waiting(&store).is_empty(), "the drop still waits on a relay not held");

        wait_for_rotation(&store, &vault, "kim", std::slice::from_ref(&yard)).unwrap();
        let fake = Fake::new(&runtime, &store);
        let _ = look_at_every_vault(&fake, &users, &stores, &store).await;
        assert_eq!(fake.said(), ["Tenants"]);
        assert!(pools_waiting(&store).is_empty());
    }

    /// **Two looks started together mint one key and set the relay once.**
    /// One look at a time for a person: the second decides from the record
    /// the first left, which owes nothing more.
    #[tokio::test]
    async fn two_looks_started_together_mint_one_key_and_set_the_relay_once() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk(&temp).await;
        let stores = RecordStores::new();
        wait_for_rotation(&store, &hex::encode([2u8; 32]), "sam", &[hex::encode(GATE)]).unwrap();
        let fake = Fake::new(&runtime, &store);
        let quota = || OperatorVerb::SetQuota { pool: "kim".into(), quota: 9 };
        let _ = tokio::join!(
            look_at_every_vault(&fake, &users, &stores, &store),
            speak_by(&fake, &users, &stores, "lee", "home", quota()),
            look_at_every_vault(&fake, &users, &stores, &store),
        );
        let set_with = fake.set_with.lock().unwrap().clone();
        assert_eq!(set_with.len(), 1, "two looks set the relay {} times", set_with.len());
        assert_eq!(set_with, [opens_kept(&store)], "the key set is not the one kept");
        assert!(pools_waiting(&store).is_empty());
    }

    /// **The pass dials no vault while no drop waits, and never says a drop.**
    /// With a drop waiting it reads `Tenants` and nothing else while the name
    /// is listed, and rotates once it is not.
    #[tokio::test]
    async fn the_pass_dials_no_vault_while_no_drop_waits_and_never_says_a_drop() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk(&temp).await;
        let stores = RecordStores::new();
        let fake = Fake::new(&runtime, &store);
        assert!(!look_at_every_vault(&fake, &users, &stores, &store).await);
        assert!(fake.said().is_empty(), "the pass dialled with no drop waiting: {:?}", fake.said());

        wait_for_rotation(&store, &hex::encode([2u8; 32]), "sam", &[hex::encode(GATE)]).unwrap();
        fake.lists(Some(&["sam"]));
        let _ = look_at_every_vault(&fake, &users, &stores, &store).await;
        assert_eq!(fake.said(), ["Tenants"]);
        fake.lists(Some(&[]));
        let _ = look_at_every_vault(&fake, &users, &stores, &store).await;
        assert_eq!(fake.said(), [&["Tenants", "Tenants"][..], &ROTATION[..]].concat());
        assert!(!fake.said().contains(&"DropTenant"), "the pass said a drop");
        assert!(pools_waiting(&store).is_empty());
    }

    /// **A rotation begun is finished with the key already minted.** The
    /// relay refuses the first set, after the vaults were told the new key: the
    /// record stays, marked minted. The next look sets the key already kept,
    /// so the relay is handed one new key, not two, and the record goes.
    #[tokio::test]
    async fn a_rotation_stopped_after_the_vaults_are_told_is_finished_with_the_key_minted() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk(&temp).await;
        let stores = RecordStores::new();
        let fake = Fake::new(&runtime, &store);
        fake.refuse_sets.store(1, std::sync::atomic::Ordering::SeqCst);
        fake.lists(Some(&["sam"]));
        let answer = speak_by(&fake, &users, &stores, "lee", "home", drop_of("sam")).await;
        assert!(matches!(answer, UserResponse::TenantDropped { .. }), "the drop's answer is the vault's: {answer:?}");
        assert_eq!(fake.said(), [&["Tenants", "DropTenant"][..], &ROTATION[..]].concat(), "the vaults were not told before the set");
        fake.lists(Some(&[]));
        assert_eq!(pools_waiting(&store), [("sam".to_string(), vec![true])], "a set the relay refused cleared the record");
        let minted = opens_kept(&store);
        assert_ne!(minted, first_opens());

        assert!(!look_at_every_vault(&fake, &users, &stores, &store).await);
        let set_with = fake.set_with.lock().unwrap().clone();
        assert_eq!(set_with, [minted.clone(), minted.clone()], "the rotation was begun again rather than finished");
        assert_eq!(opens_kept(&store), minted, "a second key was minted");
        assert!(pools_waiting(&store).is_empty(), "the relay answered and the record stays");
    }

    /// **One look that finds two waiting drops gone at one relay rotates it
    /// once**, with a new key while either drop's key is not minted, and with
    /// the key already kept when both are.
    #[tokio::test]
    async fn one_look_finding_two_drops_gone_at_one_relay_rotates_it_once() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk(&temp).await;
        let stores = RecordStores::new();
        let (vault, gate) = (hex::encode([2u8; 32]), hex::encode(GATE));
        for pool in ["sam", "kim"] {
            wait_for_rotation(&store, &vault, pool, std::slice::from_ref(&gate)).unwrap();
        }
        mark_minted(&store, &[(vault.clone(), "sam".into())], &gate).unwrap();
        let fake = Fake::new(&runtime, &store);
        let _ = look_at_every_vault(&fake, &users, &stores, &store).await;
        assert_eq!(fake.said(), [&["Tenants"][..], &ROTATION[..]].concat(), "two drops gone rotated the relay twice");
        assert_ne!(opens_kept(&store), first_opens(), "a drop whose key was not minted was finished with the old one");
        assert!(pools_waiting(&store).is_empty());

        for pool in ["sam", "kim"] {
            wait_for_rotation(&store, &vault, pool, std::slice::from_ref(&gate)).unwrap();
            mark_minted(&store, &[(vault.clone(), pool.into())], &gate).unwrap();
        }
        let kept = opens_kept(&store);
        let fake = Fake::new(&runtime, &store);
        let _ = look_at_every_vault(&fake, &users, &stores, &store).await;
        assert_eq!(*fake.set_with.lock().unwrap(), std::slice::from_ref(&kept), "both minted: the key kept is set, once");
        assert_eq!(opens_kept(&store), kept);
    }

    /// **A waiting drop is cleared by an invite for its name answered as the
    /// invite, and by nothing short of that.** A refused invite leaves it,
    /// and a verb said to the vault while the name is listed leaves it; an
    /// invite answered clears it before the look, so nothing rotates.
    #[tokio::test]
    async fn a_waiting_drop_is_cleared_by_an_invite_answered_as_the_invite() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk(&temp).await;
        let stores = RecordStores::new();
        wait_for_rotation(&store, &hex::encode([2u8; 32]), "sam", &[hex::encode(GATE)]).unwrap();
        let fake = Fake::new(&runtime, &store);
        fake.lists(Some(&["sam"]));
        let invite = || OperatorVerb::Invite { pool: "sam".into(), quota: None, ttl_seconds: 60 };
        let _ = speak_by(&fake, &users, &stores, "lee", "home", invite()).await;
        let _ = speak_by(&fake, &users, &stores, "lee", "home", OperatorVerb::SetQuota { pool: "sam".into(), quota: 9 }).await;
        assert_eq!(pools_waiting(&store).len(), 1, "a refused invite or a verb cleared the record");

        *fake.invite.lock().unwrap() = UserResponse::PairAdvertising { code: SecretText::new("http://relay#three-words-here"), expires_at: 1 };
        fake.lists(Some(&[]));
        let _ = speak_by(&fake, &users, &stores, "lee", "home", invite()).await;
        assert!(pools_waiting(&store).is_empty(), "an invite answered as the invite left the record");
        assert!(!fake.said().contains(&"SetRule"), "a cleared drop rotated the key");
    }

    /// **A waiting drop goes with the vault's credential**, and a relay's part
    /// of each with the relay's: a drop owed nothing more is cleared, one
    /// owed another relay keeps that one, and a drop at another vault stays.
    #[tokio::test]
    async fn a_waiting_drop_is_cleared_with_the_vaults_credential() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, _users) = a_desk(&temp).await;
        let (gate, yard) = (hex::encode(GATE), hex::encode([6u8; 32]));
        wait_for_rotation(&store, &hex::encode([2u8; 32]), "sam", std::slice::from_ref(&gate)).unwrap();
        wait_for_rotation(&store, &hex::encode([4u8; 32]), "kim", &[gate.clone(), yard.clone()]).unwrap();
        assert_eq!(drop_credential(&runtime, &store, &home()).unwrap(), 1);
        assert_eq!(pools_waiting(&store), [("kim".to_string(), vec![false, false])], "the forgotten vault's drop stays, or another's went");
        assert_eq!(drop_credential(&runtime, &store, &a_relay("gate", GATE_URL, GATE)).unwrap(), 1);
        let left = waiting_drops(&store).unwrap();
        assert_eq!(left.iter().flat_map(|d| d.relays.iter().map(|o| o.key.clone())).collect::<Vec<_>>(), [yard]);
    }

    /// **Each verb said to a vault looks at the drops waiting there.** A
    /// number set is followed by one `Tenants` ask; `vault people` is that
    /// read itself, and nothing more is asked.
    #[tokio::test]
    async fn a_verb_said_to_a_vault_looks_at_the_drops_waiting_there() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk(&temp).await;
        let stores = RecordStores::new();
        let (vault, gate) = (hex::encode([2u8; 32]), hex::encode(GATE));
        wait_for_rotation(&store, &vault, "sam", std::slice::from_ref(&gate)).unwrap();
        let fake = Fake::new(&runtime, &store);
        let _ = speak_by(&fake, &users, &stores, "lee", "home", OperatorVerb::SetQuota { pool: "kim".into(), quota: 9 }).await;
        assert_eq!(fake.said(), [&["SetQuota", "Tenants"][..], &ROTATION[..]].concat());
        assert!(pools_waiting(&store).is_empty());

        wait_for_rotation(&store, &vault, "sam", std::slice::from_ref(&gate)).unwrap();
        let fake = Fake::new(&runtime, &store);
        let answer = speak_by(&fake, &users, &stores, "lee", "home", OperatorVerb::Pools).await;
        assert!(matches!(answer, UserResponse::VaultTenants { .. }), "{answer:?}");
        assert_eq!(fake.said(), [&["Tenants"][..], &ROTATION[..]].concat(), "`vault people` asked twice");
    }

    /// A drop of `pool` at `home`, owed a rotation at `gate`, said seven days ago.
    fn aged_drop(pool: &str) -> WaitingDrop {
        WaitingDrop {
            vault: hex::encode([2u8; 32]),
            pool: pool.into(),
            said_at: kotton_peer::rendezvous::unix_now() - A_DROP_WAITS.as_secs(),
            relays: vec![OwedAt { key: hex::encode(GATE), minted: false }],
        }
    }

    /// **A drop ended by its wait is said once, at the person's next verb, by
    /// count and relay, with `relay rotate`** — and that verb does nothing
    /// else. What is kept for it until then names the relay by its key and the
    /// count, and no pool; the verb after it is said as it always is.
    #[tokio::test]
    async fn a_drop_ended_by_its_wait_is_said_once_at_the_next_verb_by_count_and_relay() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk(&temp).await;
        let stores = RecordStores::new();
        keep_waiting_drops(&store, &[aged_drop("sam"), aged_drop("kim")]).unwrap();
        let fake = Fake::new(&runtime, &store);
        assert!(!look_at_every_vault(&fake, &users, &stores, &store).await);
        assert!(pools_waiting(&store).is_empty());
        assert_eq!(ended_unrotated(&store).unwrap(), [EndedAt { key: hex::encode(GATE), drops: 2 }]);
        let kept = kotton_store::runtime::private::read(&store, ENDED).unwrap().expect("the note is kept");
        let kept = String::from_utf8(kept).unwrap();
        assert!(!kept.contains("sam") && !kept.contains("kim") && !kept.contains(&hex::encode([2u8; 32])), "{kept}");

        let message = refusal(speak_by(&fake, &users, &stores, "lee", "home", OperatorVerb::Pools).await);
        assert!(message.contains("2 drops") && message.contains("the relay `gate`"), "{message}");
        assert!(message.contains("`relay rotate gate`") && message.ends_with(ENDED_SAID_AGAIN), "{message}");
        assert!(fake.said().is_empty(), "the verb that said it did more: {:?}", fake.said());
        assert!(ended_unrotated(&store).unwrap().is_empty(), "the note outlived its saying");

        let answer = speak_by(&fake, &users, &stores, "lee", "home", OperatorVerb::Pools).await;
        assert!(matches!(answer, UserResponse::VaultTenants { .. }), "said twice: {answer:?}");
        assert_eq!(opens_kept(&store), first_opens(), "nothing rotated while it was said");
    }

    /// **`relay rotate` rotates *invited* by the rotation's own path and answers
    /// what waits there and is gone.** The vault is asked `Tenants` first; the
    /// rule the relay holds is read and set again with a new key, the vaults
    /// told first; a drop waiting at that relay whose pool is no longer listed
    /// is owed nothing more, so a later look does not rotate the relay again;
    /// and the note of drops ended there is cleared. It is not held up by that
    /// note.
    #[tokio::test]
    async fn relay_rotate_rotates_invited_and_answers_what_waits_at_that_relay() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk(&temp).await;
        let stores = RecordStores::new();
        wait_for_rotation(&store, &hex::encode([2u8; 32]), "sam", &[hex::encode(GATE)]).unwrap();
        keep_ended(&store, &[EndedAt { key: hex::encode(GATE), drops: 1 }]).unwrap();
        let fake = Fake::new(&runtime, &store);
        let answer = speak_by(&fake, &users, &stores, "lee", "gate", OperatorVerb::RotateInvited).await;
        assert!(matches!(answer, UserResponse::RelayRule { rule: AdmissionRule::Anyone }), "{answer:?}");
        let path = [&["Tenants"][..], &ROTATION[..]].concat();
        assert_eq!(fake.said(), path, "the rotation took another path");
        let rotated = opens_kept(&store);
        assert_ne!(rotated, first_opens(), "the key that opens did not rotate");
        assert_eq!(fake.set_with.lock().unwrap().clone(), std::slice::from_ref(&rotated));
        let invited = invited_kept(&store);
        assert_ne!(invited, first_invited(), "the invited key did not rotate");
        assert_eq!(fake.set_invited.lock().unwrap().clone(), std::slice::from_ref(&invited), "the relay was not set the new invited key");
        assert!(pools_waiting(&store).is_empty(), "a drop waiting at the relay is still owed its rotation");
        assert!(ended_unrotated(&store).unwrap().is_empty(), "the note of drops ended there outlived the rotation");

        fake.lists(Some(&[]));
        assert!(!look_at_every_vault(&fake, &users, &stores, &store).await);
        assert_eq!(fake.said(), path, "a look rotated the relay again");
        assert_eq!(opens_kept(&store), rotated);
    }

    /// Whether the relay's kept keys say a rotation was begun there.
    fn rotation_begun(store: &UserStore) -> bool {
        kept_keys(store).unwrap().into_iter().find(|k| k.key == hex::encode(GATE)).expect("the relay's keys").rotation_begun
    }

    /// **`relay rotate` said again after a stop finishes the rotation begun,
    /// and begins no other** (when a dropped pool's invited key rotates: a
    /// rotation begun is finished, not begun again). Stopped after the key is
    /// kept, by `stop`, the verb said again sets the key already kept: the
    /// relay is handed one new key, not two, and the drop found gone at the
    /// first saying is answered, and the saying says it finished the earlier
    /// rotation. The relay's answer clears the mark, so the verb said after
    /// that mints anew.
    async fn said_again_after(stop: &str, counter: for<'f, 'r> fn(&'f Fake<'r>) -> &'f std::sync::atomic::AtomicUsize) {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk(&temp).await;
        let stores = RecordStores::new();
        wait_for_rotation(&store, &hex::encode([2u8; 32]), "sam", &[hex::encode(GATE)]).unwrap();
        let fake = Fake::new(&runtime, &store);
        counter(&fake).store(1, std::sync::atomic::Ordering::SeqCst);
        let answer = speak_by(&fake, &users, &stores, "lee", "gate", OperatorVerb::RotateInvited).await;
        assert!(!matches!(answer, UserResponse::RelayRule { .. }), "{stop}: the stop was answered as a rotation");
        let minted = opens_kept(&store);
        assert_ne!(minted, first_opens(), "{stop}: no key was kept");
        assert!(rotation_begun(&store), "{stop}: the rotation begun is not marked");
        assert_eq!(pools_waiting(&store), [("sam".to_string(), vec![true])], "{stop}: the drop found gone is not marked minted");

        let message = refusal(speak_by(&fake, &users, &stores, "lee", "gate", OperatorVerb::RotateInvited).await);
        assert_eq!(message, rotation_finished_sentence("gate"), "{stop}: the finishing saying did not say so");
        assert_eq!(opens_kept(&store), minted, "{stop}: the verb said again minted a second key");
        let set_with = fake.set_with.lock().unwrap().clone();
        assert!(!set_with.is_empty() && set_with.iter().all(|k| *k == minted), "{stop}: the relay was handed {set_with:?}");
        assert!(!rotation_begun(&store), "{stop}: the relay answered and the mark stays");
        assert!(pools_waiting(&store).is_empty(), "{stop}: the drop found gone still waits");

        let answer = speak_by(&fake, &users, &stores, "lee", "gate", OperatorVerb::RotateInvited).await;
        assert!(matches!(answer, UserResponse::RelayRule { .. }), "{stop}: {answer:?}");
        assert_ne!(opens_kept(&store), minted, "{stop}: a finished rotation was finished again");
    }

    /// [`said_again_after`] the relay refused the set, after the vaults were
    /// told the key.
    #[tokio::test]
    async fn relay_rotate_said_again_after_the_vaults_are_told_finishes_the_rotation_begun() {
        said_again_after("the relay refused the set after the vaults were told", |f| &f.refuse_sets).await;
    }

    /// [`said_again_after`] the relay took the set and its answer was lost.
    #[tokio::test]
    async fn relay_rotate_said_again_after_the_relays_answer_is_lost_finishes_the_rotation_begun() {
        said_again_after("the relay's answer to the set was lost", |f| &f.lose_sets).await;
    }

    /// [`said_again_after`] a vault did not take the key.
    #[tokio::test]
    async fn relay_rotate_said_again_after_a_vault_did_not_take_the_key_finishes_the_rotation_begun() {
        said_again_after("a vault did not take the key", |f| &f.refuse_stands).await;
    }

    /// **`relay rotate` answers only the drops whose pool is no longer listed**
    /// (when a dropped pool's invited key rotates: a record for a name the
    /// vault still lists stays, and a key minted before a pool was found gone
    /// is not that pool's rotation). Two drops wait at the relay and the vault
    /// lists one: after the verb the listed one still waits, unminted, and a
    /// later look that finds it gone rotates the relay once more. A drop whose
    /// vault does not answer waits the same way.
    #[tokio::test(start_paused = true)]
    async fn relay_rotate_answers_only_the_drops_whose_pool_is_no_longer_listed() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk(&temp).await;
        let stores = RecordStores::new();
        let (vault, gate) = (hex::encode([2u8; 32]), hex::encode(GATE));
        for pool in ["sam", "kim"] {
            wait_for_rotation(&store, &vault, pool, std::slice::from_ref(&gate)).unwrap();
        }
        let fake = Fake::new(&runtime, &store);
        fake.lists(Some(&["kim"]));
        let answer = speak_by(&fake, &users, &stores, "lee", "gate", OperatorVerb::RotateInvited).await;
        assert!(matches!(answer, UserResponse::RelayRule { .. }), "{answer:?}");
        assert_eq!(fake.said(), [&["Tenants"][..], &ROTATION[..]].concat());
        assert_eq!(pools_waiting(&store), [("kim".to_string(), vec![false])], "a drop still listed was answered");
        let rotated = opens_kept(&store);
        assert_ne!(rotated, first_opens());

        fake.lists(Some(&[]));
        assert!(!look_at_every_vault(&fake, &users, &stores, &store).await);
        assert_eq!(fake.said(), [&["Tenants"][..], &ROTATION[..], &["Tenants"][..], &ROTATION[..]].concat());
        assert_ne!(opens_kept(&store), rotated, "the drop found gone later was finished with the verb's key");
        assert!(pools_waiting(&store).is_empty());

        wait_for_rotation(&store, &vault, "sam", std::slice::from_ref(&gate)).unwrap();
        fake.lists(None);
        let answer = speak_by(&fake, &users, &stores, "lee", "gate", OperatorVerb::RotateInvited).await;
        assert!(matches!(answer, UserResponse::RelayRule { .. }), "{answer:?}");
        assert_eq!(pools_waiting(&store), [("sam".to_string(), vec![false])], "a drop whose vault did not answer was answered");
    }

    /// **Forgetting a relay's credential clears what is noted of drops ended
    /// there**, and nothing noted of another relay: nothing here could rotate
    /// it.
    #[tokio::test]
    async fn forgetting_a_relay_clears_the_drops_ended_there() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, _users) = a_desk(&temp).await;
        let other = EndedAt { key: hex::encode([6u8; 32]), drops: 2 };
        keep_ended(&store, &[EndedAt { key: hex::encode(GATE), drops: 1 }, other.clone()]).unwrap();
        drop_credential(&runtime, &store, &a_relay("gate", GATE_URL, GATE)).unwrap();
        assert_eq!(ended_unrotated(&store).unwrap(), [other], "the relay forgotten is still noted, or another relay is not");
    }

    /// **`relay rotate` at a relay with no keys kept, or one whose credential
    /// recorded no key, is refused with the act that mends it**, and nothing is
    /// said to the relay or to any vault.
    #[tokio::test]
    async fn relay_rotate_with_nothing_to_rotate_is_refused_with_the_act_that_mends_it() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk(&temp).await;
        let stores = RecordStores::new();
        keep_keys(&store, &[]).unwrap();
        let fake = Fake::new(&runtime, &store);
        let message = refusal(speak_by(&fake, &users, &stores, "lee", "gate", OperatorVerb::RotateInvited).await);
        assert_eq!(message, relay_has_no_key_to_rotate("gate"));
        assert!(message.contains("`relay rule gate people_i_invite`"), "{message}");

        let keyless = OperatorCredential {
            operates: Operates::Relay { url: GATE_URL.into(), key: None, rule: None },
            ..a_relay("old", GATE_URL, GATE)
        };
        keep_credentials(&store, &[home(), a_relay("gate", GATE_URL, GATE), keyless]).unwrap();
        let message = refusal(speak_by(&fake, &users, &stores, "lee", "old", OperatorVerb::RotateInvited).await);
        assert_eq!(message, relay_showed_no_key_for_a_rotation("old"));
        assert!(message.contains("`mint relay <a new name>`"), "{message}");
        assert!(fake.said().is_empty(), "a refused rotation said something: {:?}", fake.said());
    }

    /// Whether the invite record's lock was let go each time [`present_kept_keys`] was about
    /// to hold what it read, by the store's directory.
    static LET_GO: std::sync::Mutex<Vec<(std::path::PathBuf, bool)>> = std::sync::Mutex::new(Vec::new());

    /// The seam [`present_kept_keys`] passes between reading the invite record and holding
    /// what it read: records whether the record's lock is let go by then. Asked without
    /// waiting, so a guard still held is recorded, not waited on.
    pub(super) fn the_invite_lock_is_let_go(store: &UserStore) {
        let free = !matches!(invites_of(store).try_lock(), Err(std::sync::TryLockError::WouldBlock));
        LET_GO.lock().unwrap_or_else(|e| e.into_inner()).push((store.base_dir().to_path_buf(), free));
    }

    /// **The invites kept are read under their record's lock, and held once it is let go.**
    /// While the lock is held, as an invite stood or a pair admitted holds it, a start's
    /// reading of the record waits and holds nothing; let go, it reads and holds the invite,
    /// and the seam it passes before holding finds the lock let go.
    #[tokio::test]
    async fn the_invites_kept_are_read_under_their_lock_and_held_once_it_is_let_go() {
        let temp = tempfile::tempdir().unwrap();
        let store = a_store(&temp);
        let runtime = a_runtime(&temp).await;
        let gate = [5u8; 32];
        let key = |b: u8| AdmissionKey::from_bytes([b; 32]);
        keep_invited(&runtime, &store, &gate, key(30), key(31)).unwrap();

        let elsewhere = tempfile::tempdir().unwrap();
        let restarted = a_runtime(&elsewhere).await;
        let ring = restarted.reachability().relay_keys();
        let lock = invites_of(&store);
        let one = lock.lock().unwrap();
        std::thread::scope(|scope| {
            let reading = scope.spawn(|| present_kept_keys(&restarted, &store));
            std::thread::sleep(std::time::Duration::from_millis(300));
            assert_eq!(ring.present_for("lee", &gate), None, "the record was read while its lock was held");
            drop(one);
            reading.join().expect("the start's reading of the record");
        });
        assert_eq!(ring.present_for("lee", &gate), Some(key(30)));
        assert_eq!(ring.offer_for("lee", &gate), Some(key(31)));
        let let_go: Vec<bool> =
            LET_GO.lock().unwrap().iter().filter(|(at, _)| at.as_path() == store.base_dir()).map(|(_, free)| *free).collect();
        assert_eq!(let_go, [true], "the keyring was asked while the invite record's lock was held");
    }

    thread_local! {
        /// How many more writes of the relay keys are made before the desktop
        /// stops and makes none; `None` for no stop. A test's runtime runs on
        /// its own thread, so a stop set here is that test's alone.
        static KEYS_WRITES_LEFT: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    }

    /// The seam [`keep_keys`] passes before it writes: refused once the
    /// writes [`KEYS_WRITES_LEFT`] allows are spent.
    pub(super) fn a_keys_write_stops() -> anyhow::Result<()> {
        KEYS_WRITES_LEFT.with(|left| match left.get() {
            None => Ok(()),
            Some(0) => anyhow::bail!("the desktop stopped before this write"),
            Some(n) => {
                left.set(Some(n - 1));
                Ok(())
            }
        })
    }

    fn stop_after_keys_writes(n: Option<usize>) {
        KEYS_WRITES_LEFT.with(|left| left.set(n));
    }

    /// `relay rotate` said at `gate` while the relay is not reached: the key
    /// it kept, marked as a rotation begun.
    async fn begun_and_unreached(fake: &Fake<'_>, users: &UserRegistry, stores: &RecordStores, store: &UserStore) -> String {
        fake.unreached_sets.store(1, std::sync::atomic::Ordering::SeqCst);
        let before = kotton_peer::rendezvous::unix_now();
        let answer = speak_by(fake, users, stores, "lee", "gate", OperatorVerb::RotateInvited).await;
        let after = kotton_peer::rendezvous::unix_now();
        assert!(!matches!(answer, UserResponse::RelayRule { .. }), "a relay not reached was answered as a rotation: {answer:?}");
        let minted = opens_kept(store);
        assert_ne!(minted, first_opens(), "no key was kept");
        assert!(rotation_begun(store), "the rotation begun is not marked");
        let dated = kept_keys(store).unwrap().into_iter().find(|k| k.key == hex::encode(GATE)).expect("the relay's keys").begun_at;
        assert!((before..=after).contains(&dated), "the verb's mint is dated {dated} outside {before}..={after}");
        minted
    }

    /// **The keeper's pass finishes a rotation `relay rotate` began** (when a
    /// dropped pool's invited key rotates: a rotation begun is finished, not
    /// begun again), as it finishes a look's. The relay is not reached at the
    /// verb and is at the pass: the pass sets the key the verb kept, asks no
    /// vault `Tenants` for it, and the relay's answer clears the mark — one new
    /// key at the relay, not two. A drop the verb found gone and marked minted
    /// is owed nothing more; a drop not found gone, whose vault does not answer
    /// the pass, stays waiting and unminted. A pass after that dials nothing.
    #[tokio::test(start_paused = true)]
    async fn the_pass_finishes_a_rotation_relay_rotate_began_and_clears_its_mark() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk(&temp).await;
        let stores = RecordStores::new();
        let (vault, gate) = (hex::encode([2u8; 32]), hex::encode(GATE));
        wait_for_rotation(&store, &vault, "sam", std::slice::from_ref(&gate)).unwrap();
        let fake = Fake::new(&runtime, &store);
        let minted = begun_and_unreached(&fake, &users, &stores, &store).await;
        assert_eq!(pools_waiting(&store), [("sam".to_string(), vec![true])]);
        wait_for_rotation(&store, &vault, "kim", std::slice::from_ref(&gate)).unwrap();
        fake.lists(None);
        let at_the_verb = fake.said().len();

        assert!(!look_at_every_vault(&fake, &users, &stores, &store).await, "the pass left the rotation unfinished");
        assert_eq!(fake.said()[at_the_verb..], [&["Tenants"][..], &ROTATION[..]].concat(), "the pass took another path");
        assert_eq!(*fake.took.lock().unwrap(), std::slice::from_ref(&minted), "the relay was handed another key");
        assert_eq!(opens_kept(&store), minted, "the pass minted a key");
        assert!(!rotation_begun(&store), "the relay answered and the mark stays");
        assert_eq!(pools_waiting(&store), [("kim".to_string(), vec![false])], "the pass cleared a drop not found gone, or left one found gone");

        keep_waiting_drops(&store, &[]).unwrap();
        let after = fake.said().len();
        assert!(!look_at_every_vault(&fake, &users, &stores, &store).await);
        assert_eq!(fake.said().len(), after, "a pass with nothing begun and nothing waiting dialled");
    }

    /// **A saying of `relay rotate` that only finishes an earlier rotation
    /// says so, dials no `Tenants`, and leaves an unminted drop waiting.** It
    /// answers in kuserd's own words that it finished the earlier rotation and
    /// that said again it rotates anew — not as a rotation of its own — and
    /// leaves the note of drops ended there for that saying. Said again, it
    /// rotates anew, asks `Tenants` first and answers the drop found gone.
    #[tokio::test]
    async fn a_finishing_saying_says_so_dials_no_tenants_and_leaves_an_unminted_drop_waiting() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk(&temp).await;
        let stores = RecordStores::new();
        let fake = Fake::new(&runtime, &store);
        let minted = begun_and_unreached(&fake, &users, &stores, &store).await;
        wait_for_rotation(&store, &hex::encode([2u8; 32]), "kim", &[hex::encode(GATE)]).unwrap();
        keep_ended(&store, &[EndedAt { key: hex::encode(GATE), drops: 1 }]).unwrap();
        let at_the_verb = fake.said().len();

        let answer = speak_by(&fake, &users, &stores, "lee", "gate", OperatorVerb::RotateInvited).await;
        let message = refusal(answer);
        assert_eq!(message, rotation_finished_sentence("gate"));
        assert!(message.contains("finished that rotation") && message.contains("minted no new key"), "{message}");
        assert!(message.contains("say `relay rotate gate` again only to rotate anew"), "{message}");
        assert_eq!(fake.said()[at_the_verb..], ROTATION, "the finishing saying asked a vault or took another path");
        assert_eq!(*fake.took.lock().unwrap(), std::slice::from_ref(&minted));
        assert_eq!(opens_kept(&store), minted, "the finishing saying minted a key");
        assert!(!rotation_begun(&store));
        assert_eq!(pools_waiting(&store), [("kim".to_string(), vec![false])], "a drop not asked about was answered");
        assert_eq!(ended_unrotated(&store).unwrap().len(), 1, "a saying that minted nothing cleared the note of drops ended");

        let answer = speak_by(&fake, &users, &stores, "lee", "gate", OperatorVerb::RotateInvited).await;
        assert!(matches!(answer, UserResponse::RelayRule { .. }), "said again it did not rotate anew: {answer:?}");
        assert_ne!(opens_kept(&store), minted);
        assert!(pools_waiting(&store).is_empty(), "the drop found gone at the new rotation still waits");
        assert!(ended_unrotated(&store).unwrap().is_empty());
    }

    /// **A look that mints while the mark stands keeps the newer key, and the
    /// mark still means what it says.** A drop found gone after the verb kept
    /// its key is not that key's to answer (a key minted before a pool was
    /// found gone is not that pool's rotation), so the look mints anew; the
    /// relay is not reached by the look, the pass does not send it the finish
    /// in the same pass, and the mark stands with the newer key. The verb said
    /// again then sets that key — the one kept — and mints none: the relay is
    /// handed it alone, never the verb's first.
    #[tokio::test]
    async fn a_look_that_mints_while_the_mark_stands_keeps_the_newer_key_marked() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk(&temp).await;
        let stores = RecordStores::new();
        let fake = Fake::new(&runtime, &store);
        let first = begun_and_unreached(&fake, &users, &stores, &store).await;
        wait_for_rotation(&store, &hex::encode([2u8; 32]), "sam", &[hex::encode(GATE)]).unwrap();
        fake.unreached_sets.store(1, std::sync::atomic::Ordering::SeqCst);

        assert!(look_at_every_vault(&fake, &users, &stores, &store).await, "a rotation not reached was said finished");
        let newer = opens_kept(&store);
        assert_ne!(newer, first, "the look finished the drop found gone with a key minted before it was found gone");
        assert!(rotation_begun(&store), "the look's key cleared the mark the relay has not answered");
        assert_eq!(pools_waiting(&store), [("sam".to_string(), vec![true])]);
        assert!(fake.took.lock().unwrap().is_empty());

        let message = refusal(speak_by(&fake, &users, &stores, "lee", "gate", OperatorVerb::RotateInvited).await);
        assert_eq!(message, rotation_finished_sentence("gate"));
        assert_eq!(opens_kept(&store), newer, "the verb said again minted a key");
        assert_eq!(*fake.took.lock().unwrap(), std::slice::from_ref(&newer), "the relay was handed a key not kept");
        assert!(!rotation_begun(&store));
        assert!(pools_waiting(&store).is_empty(), "the drop marked minted with the key kept still waits");
    }

    /// **The pass looks before it finishes** (when a dropped pool's invited
    /// key rotates: a relay is not handed the verb's key and then a look's in
    /// one pass). The mark stands, a drop is found gone on the pass and the
    /// relay is reached: the look mints anew for that drop and the relay's
    /// answer clears the mark, so there is nothing left to finish. The relay
    /// takes one key, the look's newer one, never the verb's first.
    #[tokio::test]
    async fn the_pass_looks_before_it_finishes_and_the_relay_takes_the_newer_key_alone() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk(&temp).await;
        let stores = RecordStores::new();
        let fake = Fake::new(&runtime, &store);
        let first = begun_and_unreached(&fake, &users, &stores, &store).await;
        wait_for_rotation(&store, &hex::encode([2u8; 32]), "sam", &[hex::encode(GATE)]).unwrap();
        fake.lists(Some(&[]));
        let at_the_verb = fake.said().len();

        assert!(!look_at_every_vault(&fake, &users, &stores, &store).await, "the pass left a rotation unfinished");
        let newer = opens_kept(&store);
        assert_ne!(newer, first, "the drop found gone was finished with a key minted before it was found gone");
        assert_eq!(*fake.took.lock().unwrap(), std::slice::from_ref(&newer), "the relay took another key, or two");
        assert_eq!(fake.said()[at_the_verb..], [&["Tenants"][..], &ROTATION[..]].concat(), "the pass took another path");
        assert!(!rotation_begun(&store), "the relay answered and the mark stays");
        assert!(pools_waiting(&store).is_empty(), "the drop found gone still waits");
    }

    /// **A rule set clears the mark.** The relay's answer to any set of its
    /// rule finishes a rotation `relay rotate` began, with the key already
    /// kept: `relay rule` sets that key, mints none, and the verb said after
    /// it rotates anew.
    #[tokio::test]
    async fn a_rule_set_clears_the_mark_of_a_rotation_begun() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk(&temp).await;
        let stores = RecordStores::new();
        let fake = Fake::new(&runtime, &store);
        let minted = begun_and_unreached(&fake, &users, &stores, &store).await;

        let set = OperatorVerb::SetRule { rule: AdmissionRule::Anyone };
        let answer = speak_by(&fake, &users, &stores, "lee", "gate", set).await;
        assert!(matches!(answer, UserResponse::RelayRule { .. }), "{answer:?}");
        assert_eq!(opens_kept(&store), minted, "the rule set minted a key");
        assert_eq!(*fake.took.lock().unwrap(), std::slice::from_ref(&minted));
        assert!(!rotation_begun(&store), "the relay answered the rule set and the mark stays");

        let answer = speak_by(&fake, &users, &stores, "lee", "gate", OperatorVerb::RotateInvited).await;
        assert!(matches!(answer, UserResponse::RelayRule { .. }), "{answer:?}");
        assert_ne!(opens_kept(&store), minted, "a rotation the rule set finished was finished again");
    }

    /// **The mark is written in the same write as the key it marks.** A write
    /// that fails leaves neither: the keys from before stand, unmarked, and no
    /// vault or relay is told anything. A desktop that stops right after that
    /// one write — no write after it is made, and the relay is not reached —
    /// leaves the key kept and marked together, never a kept key unmarked.
    #[tokio::test]
    async fn the_mark_is_kept_in_the_one_write_that_keeps_the_key() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk(&temp).await;
        let stores = RecordStores::new();
        let fake = Fake::new(&runtime, &store);

        stop_after_keys_writes(Some(0));
        let message = refusal(speak_by(&fake, &users, &stores, "lee", "gate", OperatorVerb::RotateInvited).await);
        stop_after_keys_writes(None);
        assert!(message.starts_with("could not keep the relay's keys"), "{message}");
        assert_eq!(opens_kept(&store), first_opens(), "a failed write kept a key");
        assert!(!rotation_begun(&store), "a failed write kept a mark");
        assert_eq!(fake.said(), ["ReadRule"], "a key not kept was told");

        stop_after_keys_writes(Some(1));
        fake.unreached_sets.store(1, std::sync::atomic::Ordering::SeqCst);
        let answer = speak_by(&fake, &users, &stores, "lee", "gate", OperatorVerb::RotateInvited).await;
        stop_after_keys_writes(None);
        assert!(!matches!(answer, UserResponse::RelayRule { .. }), "{answer:?}");
        assert_ne!(opens_kept(&store), first_opens(), "the one write did not keep the key");
        assert!(rotation_begun(&store), "a stop after the write that kept the key left it unmarked");
    }

    const YARD: [u8; 32] = [6u8; 32];
    const YARD_URL: &str = "http://203.0.113.10:7700";

    fn barn() -> OperatorCredential {
        OperatorCredential {
            operates: Operates::Vault { vault: [3u8; 32], addr: Some("203.0.113.9:7711".parse().unwrap()) },
            ..a_vault("barn")
        }
    }

    /// [`a_desk`] with a second vault, `barn`, and a second relay, `yard`,
    /// keys kept for both relays, and both vaults told to stand at `at`.
    async fn a_desk_of_two(temp: &tempfile::TempDir, at: &[[u8; 32]]) -> (Arc<UserStore>, DeviceRuntime, UserRegistry) {
        let (store, runtime, users) = a_desk(temp).await;
        keep_credentials(&store, &[home(), barn(), a_relay("gate", GATE_URL, GATE), a_relay("yard", YARD_URL, YARD)]).unwrap();
        let mut keys = kept_keys(&store).unwrap();
        keys.push(RelayKeys {
            key: hex::encode(YARD),
            mine: AdmissionKey::from_bytes([12u8; 32]).to_text(),
            invited: AdmissionKey::from_bytes([13u8; 32]).to_text(),
            opens: AdmissionKey::from_bytes([14u8; 32]).to_text(),
            rotation_begun: false,
            begun_at: 0,
        });
        keep_keys(&store, &keys).unwrap();
        let stood: Vec<Stood> = at
            .iter()
            .map(|r| Stood { key: hex::encode(r), hint: if *r == GATE { GATE_URL } else { YARD_URL }.into() })
            .collect();
        let told: Vec<StandsAt> =
            [[2u8; 32], [3u8; 32]].iter().map(|v| StandsAt { vault: hex::encode(v), relays: stood.clone(), told_at: 1 }).collect();
        keep_stands(&store, &told).unwrap();
        (store, runtime, users)
    }

    /// A drop of `sam` waiting at `home` and one of `kim` at `barn`, each
    /// owed a rotation at `at`.
    fn a_drop_waiting_at_each(store: &UserStore, at: &[[u8; 32]]) {
        let relays: Vec<String> = at.iter().map(hex::encode).collect();
        wait_for_rotation(store, &hex::encode([2u8; 32]), "sam", &relays).unwrap();
        wait_for_rotation(store, &hex::encode([3u8; 32]), "kim", &relays).unwrap();
    }

    fn opens_kept_at(store: &UserStore, relay: [u8; 32]) -> String {
        kept_keys(store).unwrap().into_iter().find(|k| k.key == hex::encode(relay)).expect("the relay's keys").opens
    }

    /// **One pass sets each relay once for the drops of every vault it finds
    /// gone** (when a dropped pool's invited key rotates: one rotation at a
    /// relay answers every waiting drop found gone on that look). Two vaults
    /// stand at one relay, and a drop waits at each: the pass reads both
    /// vaults first, then mints one key, tells each vault that key and sets the
    /// relay once. Both drops are owed nothing more.
    #[tokio::test]
    async fn one_pass_finding_drops_gone_at_two_vaults_sets_their_relay_once() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk_of_two(&temp, &[GATE]).await;
        let stores = RecordStores::new();
        a_drop_waiting_at_each(&store, &[GATE]);
        let fake = Fake::new(&runtime, &store);

        assert!(!look_at_every_vault(&fake, &users, &stores, &store).await, "the pass left the rotation unfinished");
        let new = opens_kept(&store);
        assert_ne!(new, first_opens(), "the key that opens did not rotate");
        assert_eq!(*fake.took.lock().unwrap(), std::slice::from_ref(&new), "the relay took more than the one new key");
        assert_eq!(*fake.set_with.lock().unwrap(), std::slice::from_ref(&new), "the relay was set more than once");
        assert_eq!(fake.told_at("home", GATE), std::slice::from_ref(&new), "home was not told the one key");
        assert_eq!(fake.told_at("barn", GATE), std::slice::from_ref(&new), "barn was not told the one key");
        assert_eq!(fake.said(), ["Tenants", "Tenants", "ReadRule", "StandAt", "StandAt", "SetRule"], "the pass rotated before it read every vault");
        assert!(pools_waiting(&store).is_empty(), "a drop found gone still waits");
    }

    /// **A vault that does not answer the pass leaves its drop waiting,
    /// unminted, for its own rotation** (a key minted before a pool was found
    /// gone is not that pool's rotation). The pass reads both vaults before it
    /// rotates; the one that answers is rotated for once, and the silent one's
    /// drop is not marked minted. A later pass that finds it gone mints anew
    /// for it.
    #[tokio::test(start_paused = true)]
    async fn a_vault_silent_on_the_pass_leaves_its_drop_unminted_for_its_own_rotation() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk_of_two(&temp, &[GATE]).await;
        let stores = RecordStores::new();
        a_drop_waiting_at_each(&store, &[GATE]);
        let fake = Fake::new(&runtime, &store);
        fake.lists_at("barn", None);

        assert!(!look_at_every_vault(&fake, &users, &stores, &store).await);
        assert_eq!(fake.said(), ["Tenants", "Tenants", "ReadRule", "StandAt", "StandAt", "SetRule"], "the pass rotated before it read every vault");
        let first = opens_kept(&store);
        assert_ne!(first, first_opens());
        assert_eq!(*fake.took.lock().unwrap(), std::slice::from_ref(&first), "one vault answering rotated the relay more than once");
        assert_eq!(pools_waiting(&store), [("kim".to_string(), vec![false])], "the silent vault's drop was answered or marked minted");

        fake.lists_at("barn", Some(&[]));
        assert!(!look_at_every_vault(&fake, &users, &stores, &store).await);
        let second = opens_kept(&store);
        assert_ne!(second, first, "the drop found gone later was finished with a key minted before it was found gone");
        assert_eq!(*fake.took.lock().unwrap(), [first, second.clone()]);
        assert_eq!(fake.told_at("barn", GATE).last(), Some(&second));
        assert!(pools_waiting(&store).is_empty());
    }

    /// **One pass sets each of two relays once.** Both vaults stand at both
    /// relays, and each drop is owed a rotation at both: each relay takes one
    /// new key, and every vault is last told the key each relay took.
    #[tokio::test]
    async fn one_pass_sets_each_of_two_relays_once() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk_of_two(&temp, &[GATE, YARD]).await;
        let stores = RecordStores::new();
        a_drop_waiting_at_each(&store, &[GATE, YARD]);
        let yard_before = opens_kept_at(&store, YARD);
        let fake = Fake::new(&runtime, &store);

        assert!(!look_at_every_vault(&fake, &users, &stores, &store).await);
        let mut set_at = fake.set_at.lock().unwrap().clone();
        set_at.sort();
        let mut each = vec![GATE_URL.to_string(), YARD_URL.to_string()];
        each.sort();
        assert_eq!(set_at, each, "a relay was set other than once");
        let (gate, yard) = (opens_kept(&store), opens_kept_at(&store, YARD));
        assert!(gate != first_opens() && yard != yard_before, "a relay's key that opens did not rotate");
        let mut took = fake.took.lock().unwrap().clone();
        took.sort();
        let mut want = vec![gate.clone(), yard.clone()];
        want.sort();
        assert_eq!(took, want, "the relays took other keys than the two minted");
        for vault in ["home", "barn"] {
            assert_eq!(fake.told_at(vault, GATE).last(), Some(&gate), "{vault} was not told the key gate took");
            assert_eq!(fake.told_at(vault, YARD).last(), Some(&yard), "{vault} was not told the key yard took");
        }
        assert!(pools_waiting(&store).is_empty());
    }

    /// **With the mark of a rotation begun standing — here `relay rotate`'s — one pass
    /// that finds drops gone at two vaults hands the relay one key** (the
    /// pass looks before it finishes): the newer key, minted once for both
    /// drops; the relay's answer clears the mark, and nothing is left to
    /// finish.
    #[tokio::test]
    async fn a_mark_standing_and_drops_gone_at_two_vaults_hand_the_relay_one_key() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk_of_two(&temp, &[GATE]).await;
        let stores = RecordStores::new();
        let fake = Fake::new(&runtime, &store);
        let first = begun_and_unreached(&fake, &users, &stores, &store).await;
        a_drop_waiting_at_each(&store, &[GATE]);
        let at_the_verb = fake.said().len();

        assert!(!look_at_every_vault(&fake, &users, &stores, &store).await, "the pass left a rotation unfinished");
        let newer = opens_kept(&store);
        assert_ne!(newer, first, "a drop found gone was finished with a key minted before it was found gone");
        assert_eq!(*fake.took.lock().unwrap(), std::slice::from_ref(&newer), "the relay took another key, or two");
        assert_eq!(fake.said()[at_the_verb..], ["Tenants", "Tenants", "ReadRule", "StandAt", "StandAt", "SetRule"]);
        assert_eq!(fake.told_at("home", GATE).last(), Some(&newer));
        assert_eq!(fake.told_at("barn", GATE).last(), Some(&newer));
        assert!(!rotation_begun(&store), "the relay answered and the mark stays");
        assert!(pools_waiting(&store).is_empty());
    }

    /// **A pass that stops after the keys write and before the relay is set
    /// is finished by the next, which mints nothing** (a rotation begun is
    /// finished, not begun again). The one key is kept and both drops found
    /// gone are marked minted under it; the relay is not reached. The next
    /// pass reads both vaults again and sets that key: the relay takes it
    /// alone, and both drops are owed nothing more.
    #[tokio::test]
    async fn a_pass_stopped_before_the_relay_is_set_is_finished_by_the_next_without_minting() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk_of_two(&temp, &[GATE]).await;
        let stores = RecordStores::new();
        a_drop_waiting_at_each(&store, &[GATE]);
        let fake = Fake::new(&runtime, &store);

        stop_after_keys_writes(Some(1));
        fake.unreached_sets.store(1, std::sync::atomic::Ordering::SeqCst);
        let unfinished = look_at_every_vault(&fake, &users, &stores, &store).await;
        stop_after_keys_writes(None);
        assert!(unfinished, "a relay not reached was said finished");
        let minted = opens_kept(&store);
        assert_ne!(minted, first_opens(), "the one write did not keep the key");
        assert_eq!(*fake.set_with.lock().unwrap(), std::slice::from_ref(&minted), "the stopped pass sent more than the one key");
        assert!(fake.took.lock().unwrap().is_empty());
        assert_eq!(
            pools_waiting(&store),
            [("sam".to_string(), vec![true]), ("kim".to_string(), vec![true])],
            "a drop found gone was not marked minted under the one key"
        );
        let stopped = fake.said().len();

        assert!(!look_at_every_vault(&fake, &users, &stores, &store).await, "the next pass left the rotation unfinished");
        assert_eq!(fake.said()[stopped..], ["Tenants", "Tenants", "ReadRule", "StandAt", "StandAt", "SetRule"]);
        assert_eq!(opens_kept(&store), minted, "the next pass minted again");
        assert_eq!(*fake.took.lock().unwrap(), std::slice::from_ref(&minted), "the relay took a key other than the one kept");
        assert!(pools_waiting(&store).is_empty(), "the relay answered and a drop still waits");
    }

    /// How the record of a drop is cleared before the relay answered its
    /// rotation ([`a_rotation_stopped_then_cleared`]).
    #[derive(Clone, Copy, Debug)]
    enum Cleared {
        /// By an invite for its name the vault answers as the invite.
        ByAnInvite,
        /// By forgetting the vault's credential.
        ByForgettingTheVault,
    }

    /// **A rotation begun for a waiting drop is finished even when the drop's
    /// record is cleared first** (when a dropped pool's invited key rotates: a
    /// rotation begun is finished, not begun again). The pass finds the drop
    /// gone and mints; the vault is told the new key and the relay refuses the
    /// set. The record is then cleared, `by`, before the relay has answered:
    /// the key's own mark stands, so the next pass sets the key kept at the
    /// relay, mints none and asks no vault `Tenants`.
    async fn a_rotation_stopped_then_cleared(by: Cleared) {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk(&temp).await;
        let stores = RecordStores::new();
        wait_for_rotation(&store, &hex::encode([2u8; 32]), "sam", &[hex::encode(GATE)]).unwrap();
        let fake = Fake::new(&runtime, &store);
        fake.refuse_sets.store(1, std::sync::atomic::Ordering::SeqCst);
        assert!(look_at_every_vault(&fake, &users, &stores, &store).await, "{by:?}: a set refused was said finished");
        assert_eq!(fake.said(), [&["Tenants"][..], &ROTATION[..]].concat(), "{by:?}: the pass took another path");
        let minted = opens_kept(&store);
        assert_ne!(minted, first_opens(), "{by:?}: no key was minted");
        assert_eq!(fake.told_at("home", GATE), std::slice::from_ref(&minted), "{by:?}: the vault was not told the key");
        assert!(fake.took.lock().unwrap().is_empty(), "{by:?}: the relay took a set it refused");
        assert_eq!(pools_waiting(&store), [("sam".to_string(), vec![true])]);

        match by {
            Cleared::ByAnInvite => {
                *fake.invite.lock().unwrap() =
                    UserResponse::PairAdvertising { code: SecretText::new("http://relay#three-words-here"), expires_at: 1 };
                let invite = OperatorVerb::Invite { pool: "sam".into(), quota: None, ttl_seconds: 60 };
                let answer = speak_by(&fake, &users, &stores, "lee", "home", invite).await;
                assert!(matches!(answer, UserResponse::PairAdvertising { .. }), "{by:?}: {answer:?}");
            }
            Cleared::ByForgettingTheVault => {
                drop_credential(&runtime, &store, &home()).unwrap();
            }
        }
        assert!(pools_waiting(&store).is_empty(), "{by:?}: the drop's record was not cleared");
        assert!(fake.took.lock().unwrap().is_empty(), "{by:?}: the clearing set the relay");
        let cleared = fake.said().len();

        assert!(!look_at_every_vault(&fake, &users, &stores, &store).await, "{by:?}: the pass left the rotation unfinished");
        assert!(!fake.said()[cleared..].contains(&"Tenants"), "{by:?}: the finish asked a vault: {:?}", fake.said());
        assert_eq!(*fake.took.lock().unwrap(), std::slice::from_ref(&minted), "{by:?}: the relay did not take the key kept");
        assert_eq!(opens_kept(&store), minted, "{by:?}: the pass minted a key");
        assert!(!rotation_begun(&store), "{by:?}: the relay answered and the mark stays");
        let kept = String::from_utf8(kotton_store::runtime::private::read(&store, KEYS).unwrap().expect("the keys are kept")).unwrap();
        assert!(
            !kept.contains("rotation_begun") && !kept.contains("begun_at"),
            "{by:?}: the relay answered and the kept keys still hold the mark or its date: {kept}"
        );
    }

    /// [`a_rotation_stopped_then_cleared`] by an invite answered as the invite.
    #[tokio::test]
    async fn a_rotation_begun_is_finished_after_an_invite_clears_its_drop() {
        a_rotation_stopped_then_cleared(Cleared::ByAnInvite).await;
    }

    /// [`a_rotation_stopped_then_cleared`] by forgetting the vault.
    #[tokio::test]
    async fn a_rotation_begun_is_finished_after_forgetting_the_vault_clears_its_drop() {
        a_rotation_stopped_then_cleared(Cleared::ByForgettingTheVault).await;
    }

    /// **The mark carries when its key was minted, and no name.** A look's
    /// mint marks the rotation begun and dates it, in the relay's keys, which
    /// name no pool and no vault.
    #[tokio::test]
    async fn a_rotation_begun_carries_its_date_and_no_name() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk(&temp).await;
        let stores = RecordStores::new();
        wait_for_rotation(&store, &hex::encode([2u8; 32]), "sam", &[hex::encode(GATE)]).unwrap();
        let fake = Fake::new(&runtime, &store);
        fake.refuse_sets.store(1, std::sync::atomic::Ordering::SeqCst);
        let before = kotton_peer::rendezvous::unix_now();
        assert!(look_at_every_vault(&fake, &users, &stores, &store).await);
        let after = kotton_peer::rendezvous::unix_now();
        let keys = kept_keys(&store).unwrap().into_iter().find(|k| k.key == hex::encode(GATE)).expect("the relay's keys");
        assert!(keys.rotation_begun, "a look's mint is not marked");
        assert!((before..=after).contains(&keys.begun_at), "the mark is dated {} outside {before}..={after}", keys.begun_at);
        let kept = String::from_utf8(kotton_store::runtime::private::read(&store, KEYS).unwrap().expect("the keys are kept")).unwrap();
        assert!(!kept.contains("sam") && !kept.contains(&hex::encode([2u8; 32])), "{kept}");
    }

    /// Mark a rotation begun at `gate` whose key was minted seven days ago:
    /// its end has come. Answers the key kept.
    fn begun_seven_days_ago(store: &UserStore) -> String {
        let mut keys = kept_keys(store).unwrap();
        let k = keys.iter_mut().find(|k| k.key == hex::encode(GATE)).expect("the relay's keys");
        k.invited = AdmissionKey::from_bytes([14u8; 32]).to_text();
        k.opens = AdmissionKey::from_bytes([16u8; 32]).to_text();
        k.rotation_begun = true;
        k.begun_at = kotton_peer::rendezvous::unix_now() - A_ROTATION_IS_FINISHED_FOR.as_secs();
        let opens = k.opens.clone();
        keep_keys(store, &keys).unwrap();
        opens
    }

    /// **A rotation begun past its end is not dialled for, and is said once**
    /// (a rotation begun has an end, as a waiting drop has). The pass dials
    /// nothing for it; the person's next verb says, in kuserd's words, that
    /// the relay never answered it and that `relay rotate gate` finishes it,
    /// and does nothing else; the verb after that is said as it always is.
    /// The mark stands through the saying, and `relay rotate` then finishes it
    /// with the key kept, minting none.
    #[tokio::test]
    async fn a_rotation_begun_past_its_end_is_not_dialled_for_and_is_said_once() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk(&temp).await;
        let stores = RecordStores::new();
        let now = kotton_peer::rendezvous::unix_now();
        let dated = |begun_at| RelayKeys { begun_at, ..kept_keys(&store).unwrap().remove(0) };
        let end = A_ROTATION_IS_FINISHED_FOR.as_secs();
        assert!(begun_has_ended(&dated(now - end), now) && !begun_has_ended(&dated(now - end + 1), now));
        assert!(begun_has_ended(&dated(0), now), "a mark with no date is within its end");
        let kept = begun_seven_days_ago(&store);
        let fake = Fake::new(&runtime, &store);

        assert!(!look_at_every_vault(&fake, &users, &stores, &store).await, "a mark past its end left the pass unfinished");
        assert!(fake.said().is_empty(), "the pass dialled for a mark past its end: {:?}", fake.said());
        assert!(rotation_begun(&store));

        let message = refusal(speak_by(&fake, &users, &stores, "lee", "home", OperatorVerb::Pools).await);
        assert!(message.contains(&begun_unanswered_sentence("gate")), "{message}");
        assert!(message.contains("never answered a set of") && message.contains("`relay rotate gate`"), "{message}");
        assert!(message.ends_with(ENDED_SAID_AGAIN), "{message}");
        assert!(fake.said().is_empty(), "the verb that said it did more: {:?}", fake.said());
        assert!(rotation_begun(&store), "the saying cleared the mark the verb finishes");

        let answer = speak_by(&fake, &users, &stores, "lee", "home", OperatorVerb::Pools).await;
        assert!(matches!(answer, UserResponse::VaultTenants { .. }), "said twice: {answer:?}");
        assert!(!look_at_every_vault(&fake, &users, &stores, &store).await);
        assert_eq!(fake.said(), ["Tenants"], "the pass dialled for a mark past its end once it was said");

        let message = refusal(speak_by(&fake, &users, &stores, "lee", "gate", OperatorVerb::RotateInvited).await);
        assert_eq!(message, rotation_finished_sentence("gate"));
        assert_eq!(*fake.took.lock().unwrap(), std::slice::from_ref(&kept), "the relay was not handed the key kept");
        assert_eq!(opens_kept(&store), kept, "the verb minted a key");
        assert!(!rotation_begun(&store));
    }

    /// **`relay rotate` said after the mark's end, before it is said, still
    /// finishes the rotation and says so**: it is not held up by the sentence
    /// that names it, sets the key kept and mints none.
    #[tokio::test]
    async fn relay_rotate_said_past_the_marks_end_still_finishes_it() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk(&temp).await;
        let stores = RecordStores::new();
        let kept = begun_seven_days_ago(&store);
        let fake = Fake::new(&runtime, &store);
        let message = refusal(speak_by(&fake, &users, &stores, "lee", "gate", OperatorVerb::RotateInvited).await);
        assert_eq!(message, rotation_finished_sentence("gate"));
        assert_eq!(fake.said(), ROTATION, "the finish took another path");
        assert_eq!(*fake.took.lock().unwrap(), std::slice::from_ref(&kept));
        assert_eq!(opens_kept(&store), kept, "the verb minted a key");
        assert!(!rotation_begun(&store));
        let answer = speak_by(&fake, &users, &stores, "lee", "home", OperatorVerb::Pools).await;
        assert!(matches!(answer, UserResponse::VaultTenants { .. }), "a finished rotation was said as unanswered: {answer:?}");
    }

    /// **The pass does not send the finish to a relay a look of the same pass
    /// tried and left unfinished.** A mark stands, a drop is found gone and
    /// the relay refuses the look's set: the pass dials the relay by the
    /// look's rotation alone. The next pass sets the key kept, once.
    #[tokio::test]
    async fn the_pass_skips_the_finish_at_a_relay_its_look_left_unfinished() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk(&temp).await;
        let stores = RecordStores::new();
        let fake = Fake::new(&runtime, &store);
        let _first = begun_and_unreached(&fake, &users, &stores, &store).await;
        wait_for_rotation(&store, &hex::encode([2u8; 32]), "sam", &[hex::encode(GATE)]).unwrap();
        fake.refuse_sets.store(1, std::sync::atomic::Ordering::SeqCst);
        let at_the_verb = fake.said().len();

        assert!(look_at_every_vault(&fake, &users, &stores, &store).await, "a set refused was said finished");
        assert_eq!(fake.said()[at_the_verb..], [&["Tenants"][..], &ROTATION[..]].concat(), "the finish followed the look's set");
        let newer = opens_kept(&store);
        assert!(rotation_begun(&store));
        let after_the_pass = fake.said().len();

        assert!(!look_at_every_vault(&fake, &users, &stores, &store).await);
        assert_eq!(fake.said()[after_the_pass..], [&["Tenants"][..], &ROTATION[..]].concat(), "the next pass set the relay other than once");
        assert_eq!(*fake.took.lock().unwrap(), std::slice::from_ref(&newer), "the relay took another key");
        assert!(!rotation_begun(&store));
    }

    /// **A newer mint dates the mark anew, and a mark already said is live
    /// again.** A mark past its end is said, which clears its date; a look
    /// then mints for a drop found gone and the relay refuses the set. The
    /// mark stands, dated at that mint and within its end, so the pass
    /// finishes it again.
    #[tokio::test]
    async fn a_newer_mint_dates_the_mark_anew_and_a_mark_said_is_live_again() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk(&temp).await;
        let stores = RecordStores::new();
        let fake = Fake::new(&runtime, &store);
        begun_seven_days_ago(&store);
        let _ = refusal(speak_by(&fake, &users, &stores, "lee", "home", OperatorVerb::Pools).await);
        let keys = || kept_keys(&store).unwrap().into_iter().find(|k| k.key == hex::encode(GATE)).expect("the relay's keys");
        assert!(keys().rotation_begun && keys().begun_at == 0, "the saying did not leave the mark undated");

        wait_for_rotation(&store, &hex::encode([2u8; 32]), "sam", &[hex::encode(GATE)]).unwrap();
        fake.refuse_sets.store(1, std::sync::atomic::Ordering::SeqCst);
        let before = kotton_peer::rendezvous::unix_now();
        assert!(look_at_every_vault(&fake, &users, &stores, &store).await);
        let after = kotton_peer::rendezvous::unix_now();
        let k = keys();
        assert!(k.rotation_begun, "the newer mint left the mark");
        assert!((before..=after).contains(&k.begun_at), "the newer mint is dated {} outside {before}..={after}", k.begun_at);
        assert!(!begun_has_ended(&k, after), "a mark dated anew is past its end");

        let at = fake.said().len();
        assert!(!look_at_every_vault(&fake, &users, &stores, &store).await, "the pass left the rotation unfinished");
        assert_eq!(fake.said()[at..], [&["Tenants"][..], &ROTATION[..]].concat(), "the pass did not finish the mark live again");
        assert!(!rotation_begun(&store));
    }

    /// **A drop ended and a rotation past its end are said in one refusal,
    /// with the closing line once.**
    #[tokio::test]
    async fn both_sentences_are_said_in_one_refusal_with_the_closing_line_once() {
        let temp = tempfile::tempdir().unwrap();
        let (store, runtime, users) = a_desk(&temp).await;
        let stores = RecordStores::new();
        keep_ended(&store, &[EndedAt { key: hex::encode(GATE), drops: 1 }]).unwrap();
        begun_seven_days_ago(&store);
        let fake = Fake::new(&runtime, &store);
        let message = refusal(speak_by(&fake, &users, &stores, "lee", "home", OperatorVerb::Pools).await);
        assert!(message.contains(&ended_unrotated_sentence(1, "gate")), "{message}");
        assert!(message.contains(&begun_unanswered_sentence("gate")), "{message}");
        assert_eq!(message.matches(ENDED_SAID_AGAIN).count(), 1, "{message}");
        assert!(message.ends_with(ENDED_SAID_AGAIN), "{message}");
        assert!(fake.said().is_empty(), "the verb that said them did more: {:?}", fake.said());
    }
}
