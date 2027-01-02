// SPDX-License-Identifier: AGPL-3.0-or-later
//! `recover` — take the account back on a device with the phrase: one that holds nothing of
//! the person, one that joined them, or one that holds the identity.
//!
//! Two verbs, not one: `login` is the ordinary sign-in and stays non-destructive; on a device
//! that has never held the identity it can only claim a locked slot, because there is
//! nothing local to verify the phrase against. This is the verb that makes the claim
//! good, in the order the constitution requires — **prove before install**:
//!
//! 1. Ask the user's paired nodes for the identity's public chain and phrase-sealed
//!    recovery copy. A node serves those only to a device that proved, at the
//!    handshake, that it holds a recovery authority the chain committed: inside the
//!    handshake's channel, on every path the dial takes — so a guessed phrase learns
//!    nothing, not even whom the node hosts. The node serves the person the claim names and
//!    says the name it keeps them under, so the words and the line are enough. The
//!    authority's key stays here: the dial is handed `AuthorityClaim`, which makes
//!    one claim for the connection it is asked about.
//! 2. Replay the chain and check the phrase against its committed recovery set.
//!    Whatever handed the chain over cannot lie: the check is against the commitment.
//! 3. Open the recovery copy with the phrase; install the data roots.
//! 4. Rotate the identity onto **this device's own key**. The rotation
//!    event is the proof every node admits the device on, so it must name the key
//!    the device's handshake proves — its operational key, not a fresh random one. A copy of the
//!    identity key this device kept sealed under the person's old passphrase seals
//!    the key just replaced, so it is removed ([`Recovered::sealed_copy_removed`])
//!    with that passphrase's record, and the roots are sealed under the passphrase
//!    the person chose for this device before the recovery began, with the lock
//!    policy set to it. A recovered device is never held without a sealed copy.
//! 5. Dial each node, offering the log's latest events, that one last, as every dial for a
//!    person does ([`DeviceRuntime::dialer`]). The node's door admits by proof
//!    and its handler persists membership, after which the device is an ordinary
//!    paired device there and the next sync pulls everything back. A node that keeps a
//!    recovery copy is handed, on the same connection, the copies this device keeps
//!    since, and keeps by its own log.
//!
//! No node vouches for anything, issues anything, or learns a secret: the chain is
//! public by construction, the copy opens under the phrase alone, and the phrase never
//! leaves this device. Article XIII holds — a node reachable directly needs no third
//! party for any of this.
//!
//! **A device that holds the person's key log asks first.** Its recovery asks the line's vault,
//! and no other node, for the log and the copy, before it opens a copy it keeps and before it
//! refuses words its own log does not answer, since either may be behind the vault. It is refused,
//! with nothing written, unless of the log held and the log served one is the other's beginning
//! ([`longer_of`]), the words are an authority in the longer, and they open a copy, the one kept
//! here or the vault's. The longer log is the one rotated and kept. Where it was the one held, the
//! vault is offered the events it had not seen with the rotation, as the log's latest; a device
//! that keeps no copy the words open is refused where one connection does not carry them all.
//!
//! Where nothing answers as the vault within [`ASK_WITHIN`], or it answers with no log of the
//! person's for the words, the device recovers by the log and the copy it holds: the words are an
//! authority in that log and open that copy, or the recovery is refused. The person is told that
//! they were recovered from this device alone ([`Recovered::alone`]). The vault is offered the
//! rotation when it is next reached. Every computer of a person's holds the copy: it is handed it
//! when it joins and takes it from a host at each pass. One that holds none recovers by the
//! vault's alone.
//!
//! ## Three calls, and which of them dials
//!
//! A recovery is given to its door as three calls, so that the door holds the person's
//! lock from the recovery's first write on the device to its arm and dials no node under
//! it ("A recovery holds its person's lock from its first write on the device to its arm,
//! and dials no node under it"):
//!
//! - [`fetch`] reads what was asked and the line, points a paired-node row at the line's
//!   vault, makes the person's device key, and dials for the key log and the recovery copy
//!   (steps 1 and 2) and checks what it fetched. It writes nothing a
//!   person's lock orders: their key log, recovery copy, roots, device key, sealed copy and
//!   its record, the registry's DID for them and their resident store are as they were
//!   when it returns. What it fetched and made is carried in [`Fetched`], which a door can
//!   hold and hand on and nothing else, and which is wiped when it is dropped. Its dialer
//!   has the made key in hand and is dropped, with every client it made, before it returns.
//! - [`install`] is the local section, in a file of its own that names no connection: it
//!   reads the person's key log and what attempts are limited to again, saves what was
//!   fetched, rotates, stores, seals and installs the store it reloads (steps 3 and 4),
//!   records the line's vault as the person's drive, and dials nobody. Where the device's
//!   key history changed while the recovery fetched, it is refused there, and nothing of
//!   the person's keys or key history was changed. It ends there: the arm and the stand
//!   are the door's.
//! - [`admit`] dials each node to be admitted (step 5) through the runtime's dialer for
//!   people, offering the rotation: each dial reads the person's device key as custody
//!   holds it then, which is the key the rotation names. Where the person's unlock has
//!   ended by a dial, that dial is refused before any address is dialled and the node is
//!   counted as not admitting. A node that keeps a recovery copy is handed the ones
//!   [`install`] wrote. It writes nothing on the device.
//!
//! The door takes the person's lock after [`fetch`], holds it across [`install`], the arm,
//! the stand and the device's record of the person, and lets it go before [`admit`], so
//! nothing naming the person is written on the device after the lock is let go. The
//! paired-node row for the line's vault is written by [`fetch`] under no person's lock,
//! as `peer add` writes one; the record of the drive is written under it, by [`install`].
//!
//! **The vault the person's line names, and the drive.** The request carries the line
//! given beside the words, typed or from a host file (`kotton-instance:vault:<key>@<ip>:<port>`),
//! and [`fetch`] reads it here, in the daemon, for every door that recovers —
//! `kotton id recover` and the REPL's `id recover` send the same request:
//!
//! - **Before anything is written**, the words are read as a phrase, the passphrase is
//!   held to the bar, and the line is read as a vault's, its key put to the Ed25519
//!   rule before any row is read: a line under bytes the rule refuses changes nothing,
//!   whatever this device pairs under them. Where the device holds the person's key log, the
//!   vault is asked and the words proved then too. A line whose key this device
//!   pairs for the person under a posture other than `blind-storage` (one of their own
//!   devices, a gateway) is refused here: a drive is a vault, and this recovery
//!   relabels no row.
//! - **The node to dial.** Unless the person pairs a node under the line's key already,
//!   the vault is added under `vault` (or `vault-` and eight hex of its key, when that
//!   label is taken) at the line's address. One paired under the key at another address
//!   is re-addressed by [`kotton_peer::daemon::nodes::peer_readdress`], which finds the
//!   row by its key and keeps its DID as stored, its label, its posture and its relay
//!   route; only its address and the time it was paired change: the line is where the
//!   person says the vault is now. `peer add` is for a new row only. Where two rows
//!   of the person's hold the key, the one read, re-addressed and recorded as the
//!   drive's node is one row, the one [`kotton_peer::daemon::db::reached_through`]
//!   gives.
//! - **Steps 1 to 5**, against every node the person pairs, the vault among them.
//! - **Refused: the node added is taken back.** Everything the steps can fail on comes
//!   before the rotation is presented to any node, so a refused recovery has changed
//!   nothing anywhere but here, and here the node this request added is removed
//!   ([`kotton_peer::daemon::nodes::take_back_added`]), by [`fetch`] and [`install`] where
//!   they refuse, and by [`withdraw`] where the door refuses between them. A node
//!   re-addressed is left at the line's address, and the refusal says so. A row added and
//!   since used is kept: one whose posture is set, or that a drive is recorded through,
//!   as another recovery of the person may have done while this one fetched; the refusal
//!   says it is kept. Whether the row was used and its removal are one transaction, the
//!   kind a drive's record takes, so a drive is recorded wholly before a take-back or
//!   wholly after it. No door claims the name first: a recovery runs with no session,
//!   and the local section records a person the device held no record of. Every recovery
//!   ends every session held for the name once its rotation is written and before the
//!   person's keys are held ([`crate::users::residency::Sessions`]), so a session opened
//!   before it, by a claim or under the passphrase it replaces, is never answered for the
//!   person.
//! - **Proved: the vault is recorded as the person's drive**, by [`install`], through the one writer
//!   ([`kotton_peer::daemon::drives::record`]), with the row's posture `blind-storage`,
//!   the record enrolling the vault writes. Only after the proof, so words that prove
//!   nothing make no node a drive and there is no drive to take back. A record that
//!   cannot be written then is said beside the success ([`Recovered::drive_not_recorded`]),
//!   never as a refusal: the identity is already rotated, and recovering again would
//!   rotate it again.
//!
//! This is one of the four places a device records a drive, each naming a vault:
//! enrolment, this, the membership projection, and the join
//! (`kotton_device::users::pairing::record_handed_drives`; `kotton_peer::daemon::drives`).
//! Until #80 a door added the vault itself and then said "this is a drive" with
//! `PeerAdd { drive: true }`, a flag any local session could set on any key; the
//! REPL's door never said it (#76). Both are gone: the drive is recorded where the
//! proof is.

use crate::users::commands::phrase_holds_authority;
use crate::DeviceRuntime;
use anyhow::{anyhow, Context, Result};
use kotton_crypto::kel_verify::{resolve_current_key, LocalArbiter};
use kotton_crypto::try_mnemonic_to_seed32;
use kotton_identity::kel_store;
use kotton_identity::provisioning::{open_recovery_bundle, read_recovery_bundle};
use kotton_net::transport::{AwaitingAnswer, MakesClaim};
use kotton_wire::ipc::{SealedVerb, UserResponse, CLAIM_REFUSAL, RECOVERY_NEEDS_THE_NAME};
use kotton_peer::daemon::nodes::TakenBack;
use kotton_wire::kel::KelEvent;
use kotton_wire::peer::PairedNode;
use kotton_wire::RecoverStop;
use sqlx::SqlitePool;
use std::sync::Arc;
use zeroize::Zeroizing;

pub use crate::users::recover_local::install;

/// How many rungs of the phrase's ladder a fetch tries before giving up on a node.
///
/// A device with only the phrase cannot know which rung the chain is standing on —
/// that is in the chain it is trying to fetch. Rung 0 is always enough for a node that
/// holds the whole chain: it answers words by their first rung, however many
/// recoveries they have made (`kel_verify::claimable_authorities`). The rest cover a node
/// that has collapsed to its tip after that many recoveries.
const CLAIM_RUNGS: u64 = 4;

/// How long a host is given: to answer the ask of a device that holds a log and a copy that
/// recover the person without it, and, after the install, to admit the device and take its copy.
/// What is given it is boxed: a recovery runs inside the future of whoever asked for it, and a
/// dial held in that by value is more than a thread's stack has room for.
const ASK_WITHIN: std::time::Duration = std::time::Duration::from_secs(60);

/// A refusal with its kind beside its sentence, for a door that says it in words of its own.
#[derive(Debug)]
struct Stopped {
    why: RecoverStop,
    said: String,
}

impl std::fmt::Display for Stopped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.said)
    }
}

impl std::error::Error for Stopped {}

/// What kind of refusal `refused` is, of [`fetch`] or [`install`]: [`RecoverStop::Failed`] where
/// it is none that is told apart.
pub fn stopped_by(refused: &anyhow::Error) -> RecoverStop {
    refused.downcast_ref::<Stopped>().map_or(RecoverStop::Failed, |stopped| stopped.why)
}

/// The refusal `said`, of the kind `why`.
fn stopped(why: RecoverStop, said: String) -> anyhow::Error {
    Stopped { why, said }.into()
}

/// `refused` said as `said`, and of the kind it was.
fn said_as(refused: &anyhow::Error, said: String) -> anyhow::Error {
    stopped(stopped_by(refused), said)
}

/// What a recovery leaves behind, as [`admit`] answers it.
#[derive(Debug)]
pub struct Recovered {
    /// The `did:kel` AID, unchanged by recovery.
    pub did: String,
    /// The identity's new operational key — this device's own, hex.
    pub new_key_hex: String,
    /// How many of the user's paired nodes admitted this device on the rotation.
    pub nodes_admitted: usize,
    /// For each paired node that did not, what the person is told: which it is, by its label,
    /// that it was not reached where that is what happened, and that the next dial offers it again.
    pub not_taken: Vec<String>,
    /// Whether this device kept a copy of the identity key sealed under the
    /// person's old passphrase, now replaced: it sealed the key the rotation
    /// replaced. Either way the roots are sealed under the new passphrase.
    pub sealed_copy_removed: bool,
    /// How many other sets of recovery words the identity's log committed until this
    /// recovery's rotation retired them.
    pub words_retired: u32,
    /// Why the vault the line names was not recorded as the person's drive, when
    /// the phrase proved and the record could not be written; `None` when it is
    /// recorded.
    pub drive_not_recorded: Option<String>,
    /// Whether the recovery was by the log and the copy this device held, the host having given
    /// neither.
    pub alone: bool,
    /// The drive this device made for the person ([`crate::users::residency::Arrived`]).
    pub first_drive: Option<kotton_wire::ipc::FirstDrive>,
}

/// What a node served a recovery's fetch: the key log, and the recovery copies it keeps.
pub(super) type Material = (Vec<KelEvent>, Option<Zeroizing<String>>);

/// What [`fetch`] read, fetched and made, carried to [`install`]: the words, their seed and
/// the passphrase chosen for this device; the person's device key the rotation is onto; the
/// key log and recovery copy the line's vault served, carried and not saved;
/// the nodes to be admitted; and the line's vault.
///
/// A door can hold one and hand it on, and read whose it is ([`Fetched::user_id`]), and nothing
/// else: it has no public field, no other call that answers what it carries, and no `Debug`,
/// `Clone` or serialisation, derived or written. What it carries of a secret is wiped when it is
/// dropped: the words, the seed, the passphrase and the copy are zeroed, and the device key, of
/// which it is the one holder once the fetch has returned, zeroes itself.
pub struct Fetched {
    pub(super) user_id: String,
    pub(super) recovery_key: Zeroizing<String>,
    /// The passphrase the person chose for this device, which the local section seals the
    /// roots under.
    pub(super) credential: Zeroizing<String>,
    pub(super) seed32: Zeroizing<[u8; 32]>,
    pub(super) device_key: Arc<kotton_device_key::DeviceKey>,
    /// The key log and recovery copy fetched; `None` where the vault gave none and the device
    /// recovers by the ones it holds, which the local section reads again.
    pub(super) material: Option<Material>,
    /// Whether the material was fetched on a device that held a key log for the person.
    pub(super) beside_a_held_log: bool,
    /// The person's paired nodes, the line's vault among them: those the fetch asked, and
    /// those [`admit`] offers the rotation to.
    pub(super) nodes: Vec<PairedNode>,
    /// The line's vault; `None` for a case that runs the steps with no line.
    pub(super) vault: Option<LineVault>,
}

impl Fetched {
    /// Whose recovery this is, which the door takes the lock of: the name asked for, or, where
    /// nobody was named, the one these words were found to be of ([`fetch`]). A name, not a key.
    pub fn user_id(&self) -> &str {
        &self.user_id
    }
}

/// What [`install`] leaves for [`admit`]: the rotation to offer, the nodes to offer it to, and
/// what the answer says. It carries no key. A door can hold one and hand it on, and read the
/// identity it installed ([`Installed::did`]), and nothing else: it has no public field and no
/// `Debug`, `Clone` or serialisation, derived or written.
pub struct Installed {
    pub(super) user_id: String,
    pub(super) did: String,
    pub(super) new_key_hex: String,
    pub(super) rotation: KelEvent,
    /// The key of the line's vault, by which [`admit`] says a node is a vault.
    pub(super) vault_key: Option<[u8; 32]>,
    /// The recovery copies the local section wrote, as they stand in their file, for [`admit`] to
    /// hand to each node that keeps one.
    pub(super) copy: Option<String>,
    pub(super) nodes: Vec<PairedNode>,
    pub(super) sealed_copy_removed: bool,
    pub(super) words_retired: u32,
    /// Whether the fetch carried nothing, so that the log and the copy held here recovered.
    pub(super) alone: bool,
    pub(super) drive_not_recorded: Option<String>,
    pub(super) first_drive: Option<kotton_wire::ipc::FirstDrive>,
}

impl Installed {
    /// The `did:kel` AID of the identity the local section installed, which the door
    /// records beside the person's name under their lock. An identifier, not a key.
    pub fn did(&self) -> &str {
        &self.did
    }
}

/// The vault the person's line names: the paired-node row a recovery dials it through, and
/// its key, which the drive is recorded under once the phrase has proved.
pub(super) struct LineVault {
    node: VaultNode,
    key: [u8; 32],
}

impl LineVault {
    /// The vault's key: the line's, which the row the recovery dials it through carries.
    pub(super) fn key(&self) -> &[u8; 32] {
        &self.key
    }
}

/// The first of a recovery's three calls (module doc): read the words, the passphrase and the
/// line, fetch the key log and the recovery copy from the line's vault and check them, point a
/// paired-node row at the vault, and make the person's device key.
/// It writes nothing `user_id`'s lock orders; what it fetched and made is in the [`Fetched`]
/// it answers. On a refusal it takes back the node it added.
///
/// The words, the passphrase and the line are read, and the passphrase held to the
/// bar, before anything is fetched or written, so a refusal of any of them changes
/// nothing. Where the device holds the person's key log, the line's vault is asked before any
/// row is written or any copy opened ([`fetch_beside_a_held_log`]), and a refusal there changes
/// nothing: words neither log answers write no row.
///
/// **With nobody named**, the person is the one whose key log here commits the words, and the
/// recovery is theirs as if named. Where no log here does, the line's vault says whose they are
/// ([`fetch_by_the_line`]).
///
/// **Not idempotent, deliberately.** A second recovery rotates again and climbs the
/// reserve ladder a rung; the first one's local state is complete on its own, and every later
/// dial for the person offers the log it left ([`DeviceRuntime::dialer`]), so a node that did
/// not admit is offered it by the next dial that reaches it, a sync's among them, and takes it
/// where it follows the node's own log and one handshake carries it; not by recovering again.
pub async fn fetch(
    runtime: &DeviceRuntime,
    db: &Arc<SqlitePool>,
    user_id: impl Into<Option<&str>>,
    recovery_key: &str,
    passphrase: &str,
    vault_line: &str,
) -> Result<Fetched> {
    let named = user_id.into().map(str::to_owned);
    let theirs = named.or_else(|| crate::users::commands::whose_log_commits(runtime.base_dir(), recovery_key).ok());
    match theirs {
        Some(user_id) => fetch_for(runtime, db, &user_id, recovery_key, passphrase, vault_line).await,
        None => fetch_by_the_line(runtime, db, recovery_key, passphrase, vault_line).await,
    }
}

/// [`fetch`] with nobody named and no key log here the words are an authority in: the line's
/// vault is asked, at the line's address and before any row is written, who its claim names.
///
/// The vault's name for the person is its own word, which nothing the words commit covers. So
/// it is taken only from an answer whose log the words prove and whose sealed copy they open,
/// and before a path is made or a row read or written under it, it is held to the rule every
/// name here passes ([`crate::registry::validate_user_id`]) and refused where this device has
/// that name for anyone it cannot tell is this person. A refusal changes nothing. Then the
/// recovery is one by that name, onto a device that holds nothing of it.
async fn fetch_by_the_line(
    runtime: &DeviceRuntime,
    db: &Arc<SqlitePool>,
    recovery_key: &str,
    passphrase: &str,
    vault_line: &str,
) -> Result<Fetched> {
    let mut asked = what_was_asked(runtime, None, recovery_key, passphrase)?;
    let (key, addr) = the_lines_vault(vault_line)?;
    let device_key = Arc::new(kotton_identity::provisioning::make_device_key());
    let node = node_at_the_line("vault".to_string(), key, addr)?;
    let served = fetch_material(runtime, &device_key, &[node], None, &asked.seed32)
        .await
        .map_err(|e| match e.to_string() {
            needs if needs == RECOVERY_NEEDS_THE_NAME => e,
            why => said_as(&e, format!("the line does not name a host that answered for these words: {why}; nothing was changed")),
        })?;
    let (user_id, material) = named_by_the_answer(served, &asked.seed32)?;
    let held = kel_store::load_chain(runtime.base_dir(), &user_id)?;
    match held.first() {
        // Theirs already, by a log behind the words: a recovery by the name, as it stands.
        Some(first) if first.aid == material.0[0].aid => {
            return fetch_for(runtime, db, &user_id, recovery_key, passphrase, vault_line).await;
        }
        Some(_) => {
            return Err(anyhow!(
                "the host keeps you under the name '{user_id}', and that name is someone else's on this device; \
                 nothing was changed"
            ))
        }
        None if !holds_nothing_of(runtime, &user_id) => {
            return Err(anyhow!(
                "the host keeps you under the name '{user_id}', which this device has already, with nothing to show \
                 whether it is yours. If it is, `kotton id recover {user_id}` recovers it; nothing was changed"
            ))
        }
        None => {}
    }
    asked.made = Some((device_key, material));
    recovered_from(runtime, db, &user_id, recovery_key, passphrase, asked, key, addr, true).await
}

/// The name `served` gives and what it serves, once the words have proved its log and opened
/// its copy, and the name has passed the rule every name here passes.
fn named_by_the_answer(served: Served, seed32: &[u8; 32]) -> Result<(String, Material)> {
    let Served { log, bundle, from, user_id } = served;
    let whose = "the person these words are of";
    let unchanged = |e: anyhow::Error| said_as(&e, format!("{e:#}; nothing was changed"));
    replays(&log, &from).and_then(|()| proved_by_the_log(&log, &from, whose, seed32)).map_err(unchanged)?;
    opened_by_the_words(bundle.as_ref(), &from, whose, seed32).map_err(unchanged)?;
    let user_id = user_id.ok_or_else(needs_the_name)?;
    crate::registry::validate_user_id(&user_id).map_err(|e| {
        let why = kotton_wire::note::quoted_cut(&e.to_string());
        anyhow!("the host keeps you under a name this device cannot use ({why}); nothing was changed")
    })?;
    Ok((user_id, (log, bundle)))
}

/// The refusal of a recovery that named nobody, by a host that does not say whom it keeps.
fn needs_the_name() -> anyhow::Error {
    stopped(RecoverStop::HostSaysNoName, RECOVERY_NEEDS_THE_NAME.to_string())
}

/// The key and address of the vault `vault_line` names. The key is put to the Ed25519 rule
/// before any row is read (kottonllc/kotton#597, 31A): bytes it refuses are no key, so nothing
/// is admitted, indexed or re-addressed by them, whatever this device stores.
fn the_lines_vault(vault_line: &str) -> Result<([u8; 32], std::net::SocketAddr)> {
    let (key, addr) =
        kotton_wire::line::InstanceLine::vault(vault_line).map_err(|why| anyhow!("{why}; nothing was changed"))?;
    kotton_crypto::ed25519::VerifyingKey::from_bytes(&key)
        .map_err(|e| anyhow!("the line's key is not a vault's key: {e}; nothing was changed"))?;
    Ok((key, addr))
}

/// The line's vault as a node to dial, with no row written for it.
fn node_at_the_line(label: String, key: [u8; 32], addr: std::net::SocketAddr) -> Result<PairedNode> {
    Ok(PairedNode {
        id: label,
        device_did: kotton_crypto::DidKeyMethod::from_public_key_bytes(&key)
            .map_err(|e| anyhow!("the line's key is not a vault's key: {e}; nothing was changed"))?,
        public_key: key,
        paired_at: 0,
        addresses: vec![addr],
        relay_url: None,
        posture: None,
    })
}

/// [`fetch`] for `user_id`.
async fn fetch_for(
    runtime: &DeviceRuntime,
    db: &Arc<SqlitePool>,
    user_id: &str,
    recovery_key: &str,
    passphrase: &str,
    vault_line: &str,
) -> Result<Fetched> {
    let mut asked = what_was_asked(runtime, Some(user_id), recovery_key, passphrase)?;
    let (vault_key, vault_addr) = the_lines_vault(vault_line)?;
    let held = kel_store::load_chain(runtime.base_dir(), user_id)?;
    // Where the device holds no key log of the name (no record of it, or a claim's), the name
    // is not held here: the recovery plans from the line alone, and reads no row standing
    // under the name but the one under the line's key, dials the line's vault and nobody else,
    // and carries that vault alone to the admissions.
    let from_the_line = held.is_empty();
    // Where it holds one, the vault is asked before the words are refused or a copy opened: this
    // device may be behind it.
    if !from_the_line {
        asked.made = fetch_beside_a_held_log(runtime, db, user_id, &held, &asked.seed32, vault_key, vault_addr).await?;
    }
    recovered_from(runtime, db, user_id, recovery_key, passphrase, asked, vault_key, vault_addr, from_the_line).await
}

/// The end of a fetch for `user_id`: a row pointed at the line's vault, what was not yet
/// fetched gathered, and the node added taken back where that is refused.
#[allow(clippy::too_many_arguments)]
async fn recovered_from(
    runtime: &DeviceRuntime,
    db: &Arc<SqlitePool>,
    user_id: &str,
    recovery_key: &str,
    passphrase: &str,
    asked: Asked,
    vault_key: [u8; 32],
    vault_addr: std::net::SocketAddr,
    from_the_line: bool,
) -> Result<Fetched> {
    let vault = LineVault {
        node: point_at_the_vault(runtime, db, user_id, vault_key, vault_addr, from_the_line).await?,
        key: vault_key,
    };
    let fetched = gather(runtime, db, user_id, recovery_key, passphrase, asked, from_the_line.then_some(&vault_key)).await;
    #[cfg(any(test, feature = "test-support"))]
    if fetched.is_ok() {
        runtime.recovery_dials.held_at(dial_holds::Dial::Fetched, user_id).await;
    }
    match fetched {
        Ok(fetched) => Ok(Fetched { vault: Some(vault), ..fetched }),
        Err(refused) => Err(taken_back(runtime, db, user_id, Some(&vault), refused).await),
    }
}

/// A recovery its door ends between [`fetch`] and [`install`], where the person's lock is
/// refused it: what it fetched and made is wiped, and the node the fetch added for the line
/// is taken back, as a refusal of either call takes it back. Answers what the request
/// changed, as a refusal's first words: "nothing was changed" where it changed nothing, and
/// otherwise what of the person's it left changed or paired.
pub async fn withdraw(runtime: &DeviceRuntime, db: &Arc<SqlitePool>, fetched: Fetched) -> String {
    let (user_id, vault) = wiped(fetched);
    let left = take_back(runtime, db, &user_id, vault.as_ref()).await;
    match (left, vault.as_ref().filter(|v| v.node.readdressed)) {
        (Ok(Left::Nothing), None) => "nothing was changed".to_string(),
        (left, _) => format!("{}{}", unchanged(&user_id, vault.as_ref()), said_of(left)),
    }
}

/// What a recovery ended before its install holds on to: whose it was and the line's vault.
/// Everything secret `fetched` carries is dropped here, before any wait that needs none of it.
pub(super) fn wiped(fetched: Fetched) -> (String, Option<LineVault>) {
    let Fetched { user_id, vault, .. } = fetched;
    (user_id, vault)
}

/// What a refusal after the line's vault was pointed at says changed: nothing of the person's
/// keys or key history, and, where the fetch re-addressed a row the person paired already,
/// that the vault is now at the line's address.
pub(super) fn unchanged(user_id: &str, vault: Option<&LineVault>) -> String {
    match vault.filter(|v| v.node.readdressed) {
        Some(v) => format!(
            "nothing of '{user_id}''s keys or key history was changed, and the vault '{}' is now at the line's address",
            v.node.label
        ),
        None => format!("nothing of '{user_id}''s keys or key history was changed"),
    }
}

/// The node the line added, taken back after `refused`, which is answered with what was left:
/// where the device then holds nothing of the person, the refusal says so.
pub(super) async fn taken_back(
    runtime: &DeviceRuntime,
    db: &Arc<SqlitePool>,
    user_id: &str,
    vault: Option<&LineVault>,
    refused: anyhow::Error,
) -> anyhow::Error {
    match take_back(runtime, db, user_id, vault).await {
        Ok(Left::Nothing) if holds_nothing_of(runtime, user_id) => {
            said_as(&refused, format!("{refused:#}; nothing of '{user_id}' is left on this device"))
        }
        Ok(Left::Nothing) => refused,
        left => said_as(&refused, format!("{refused:#}{}", said_of(left))),
    }
}

/// Whether this device holds nothing of `user_id`: no record of them, and no directory of
/// theirs. A registry that cannot be read is not nothing.
pub(super) fn holds_nothing_of(runtime: &DeviceRuntime, user_id: &str) -> bool {
    let recorded = crate::registry::load_users(&runtime.base_dir().join("system"))
        .map_or(true, |registry| registry.users.iter().any(|u| u.user_id == user_id));
    !recorded && !runtime.base_dir().join("users").join(user_id).exists()
}

/// What a take-back left of the node the line added.
pub(super) enum Left {
    /// Nothing: no node was added, or the one added is gone.
    Nothing,
    /// The node added is kept, because it has been used since: its label.
    Kept(String),
}

/// The words a refusal ends with for what a take-back left: none where it left nothing.
fn said_of(left: Result<Left>) -> String {
    match left {
        Ok(Left::Nothing) => String::new(),
        Ok(Left::Kept(label)) => format!(
            "; the node '{label}' this recovery added for the line is kept, because it has been used since this recovery added it"
        ),
        Err(e) => format!("; and {e:#}"),
    }
}

/// Take back the node a recovery added for the line, where it added one and it is as it was
/// added ([`kotton_peer::daemon::nodes::take_back_added`]); a node it re-addressed or found is
/// left. A row added and used since is kept: one whose posture is set, which recording a
/// drive through it sets, or that a drive of the person's is recorded through. Whether it
/// was used and its removal are one transaction there; nothing is read here.
async fn take_back(runtime: &DeviceRuntime, db: &Arc<SqlitePool>, user_id: &str, vault: Option<&LineVault>) -> Result<Left> {
    let Some(node) = vault.map(|v| &v.node).filter(|n| n.added) else {
        return Ok(Left::Nothing);
    };
    let still_paired = |e: &dyn std::fmt::Display| {
        anyhow!(
            "the node '{}' this recovery added for the line is still paired here ({e}) — \
             `kotton peer --user {user_id} revoke {}` removes it",
            node.label,
            node.label
        )
    };
    let taken = kotton_peer::daemon::nodes::take_back_added(db, &set_of(runtime, user_id), user_id, &node.did)
        .await
        .map_err(|e| still_paired(&e))?;
    Ok(match taken {
        TakenBack::Kept => Left::Kept(node.label.clone()),
        TakenBack::Absent | TakenBack::Removed => Left::Nothing,
    })
}

/// What [`fetch`] reads before anything is written: the words as a phrase's seed, with the
/// passphrase held to the bar what attempts are limited to here sets. The local section
/// holds the passphrase to that bar again, as it reads it then.
struct Asked {
    seed32: Zeroizing<[u8; 32]>,
    /// What [`fetch_beside_a_held_log`] or [`fetch_by_the_line`] made, fetched and checked,
    /// before anything is written.
    made: Option<(Arc<kotton_device_key::DeviceKey>, Material)>,
}

/// With nobody named, nothing here is known to limit attempts, so the passphrase is held to
/// the highest bar.
fn what_was_asked(runtime: &DeviceRuntime, user_id: Option<&str>, recovery_key: &str, passphrase: &str) -> Result<Asked> {
    let seed32 = Zeroizing::new(try_mnemonic_to_seed32(recovery_key).map_err(|e| anyhow!(e))?);
    let limiting = user_id.map_or(kotton_sys::secret::AttemptLimiting::None, |user_id| {
        kotton_identity::provisioning::attempt_limiting_for_user(runtime, user_id)
    });
    kotton_crypto::daily_credential::assess(
        passphrase,
        kotton_crypto::daily_credential::required_entropy_bits_for(limiting),
    )
    .map_err(|weak| anyhow!("{weak}; nothing was changed"))?;
    Ok(Asked { seed32, made: None })
}

/// The node a recovery dials for the line's vault: its label, whether this recovery
/// added it (and so takes it back on a refusal), and whether it re-addressed a row the
/// person paired already (which a refusal leaves at the line's address, and says so).
pub(super) struct VaultNode {
    label: String,
    /// The row's key with the person's: its DID, which names it when it is
    /// taken back, whatever other row carries its label.
    did: String,
    added: bool,
    readdressed: bool,
}

/// Make the line's vault a node `user_id` pairs here (module doc): kept where it is
/// paired at the line's address, re-addressed where it is paired at another, added
/// where it is not paired. Refused, with nothing written, where its key is paired
/// under a posture other than `blind-storage`.
async fn point_at_the_vault(
    runtime: &DeviceRuntime,
    db: &Arc<SqlitePool>,
    user_id: &str,
    key: [u8; 32],
    addr: std::net::SocketAddr,
    from_the_line: bool,
) -> Result<VaultNode> {
    // A name not held here is planned from the line alone: the one row read is the one under
    // the line's key. Otherwise every row of the person's is read, for the label too.
    let nodes = rows_read(db, user_id, from_the_line.then_some(&key)).await?;
    // The row the key is reached through, by the one function: the row whose
    // posture is read is the row re-addressed and the row the drive is then
    // recorded through (`drives::record`).
    let paired = kotton_peer::daemon::db::reached_through(&nodes, &key);
    if let Some(n) = paired {
        paired_as_a_vault(n)?;
        if n.addresses.first() == Some(&addr) {
            return Ok(VaultNode { label: n.id.clone(), did: n.device_did.to_string(), added: false, readdressed: false });
        }
    }
    // A row already pairing the key stands by its bytes, whatever DID is stored
    // beside them (kottonllc/kotton#597, 5B): it is re-addressed, by its key,
    // under its DID as stored, and no row is added.
    if paired.is_some() {
        return match kotton_peer::daemon::nodes::peer_readdress(db, &set_of(runtime, user_id), user_id, &key, addr)
            .await
            .map_err(|e| anyhow!("{e}; nothing was changed"))?
        {
            Some(n) => Ok(VaultNode { label: n.id, did: n.device_did.to_string(), added: false, readdressed: true }),
            None => Err(anyhow!("the line's key is no longer paired here; nothing was changed")),
        };
    }
    // A new row is the line key's DID.
    let did = kotton_crypto::DidKeyMethod::from_public_key_bytes(&key)
        .map_err(|e| anyhow!("the line's key is not a vault's key: {e}; nothing was changed"))?
        .to_string();
    let (label, added) = (label_for(&nodes, &key), true);
    match kotton_peer::daemon::nodes::peer_add(
        db,
        &set_of(runtime, user_id),
        user_id.to_string(),
        label.clone(),
        did.clone(),
        hex::encode(key),
        addr,
    )
    .await?
    {
        UserResponse::NodePaired { .. } => Ok(VaultNode { label, did, added, readdressed: false }),
        UserResponse::Error { message } => Err(anyhow!("{message}; nothing was changed")),
        // This daemon's own answer, not asked for: by its name and no field (an
        // answer not asked for is said by its name and no field).
        other => Err(unexpected_reply(&other)),
    }
}

/// Refused where the row the line's key is paired under says it is something other than a vault.
fn paired_as_a_vault(n: &PairedNode) -> Result<()> {
    match n.posture.as_deref().filter(|p| *p != kotton_schemas::membership::Posture::BlindStorage.as_str()) {
        Some(other) => Err(anyhow!(
            "the line's key is '{}' here, paired as {other} and not as a vault, so it is not the vault \
             that keeps your things — check the line against what you wrote down; nothing was changed",
            n.id
        )),
        None => Ok(()),
    }
}

/// The paired-node rows a recovery of `user_id` reads, dials and offers its rotation to: for a
/// name this device holds no key log of, the one row under the line's key (`line_key`) and no
/// other, so nothing a claim of the name paired is read, asked or offered anything; otherwise
/// every row the person pairs.
///
/// Of that one row only that it stands, its key and its label are read: on a name with no
/// key log it is a claim's or nobody's, and records no device or choice of a person. So its
/// posture refuses nothing, and its relay is not dialled: the line's address is.
pub(super) async fn rows_read(db: &Arc<SqlitePool>, user_id: &str, line_key: Option<&[u8; 32]>) -> Result<Vec<PairedNode>> {
    match line_key {
        Some(key) => Ok(kotton_peer::daemon::db::paired_node_for_key(db, user_id, key)
            .await
            .context("read the row under the line's key")?
            .into_iter()
            .map(|mut row| {
                row.posture = None;
                row.relay_url = None;
                row
            })
            .collect()),
        None => kotton_peer::daemon::db::list_paired_nodes(db, user_id).await.context("list paired nodes"),
    }
}

/// The set `user_id`'s paired keys are admitted from ([`DeviceRuntime::set_for`]): their
/// standing's where they stand, and otherwise one shared with no door, since the rows a
/// recovery writes seed their set when they next stand.
fn set_of(
    runtime: &DeviceRuntime,
    user_id: &str,
) -> Arc<std::sync::RwLock<std::collections::HashSet<kotton_crypto::ed25519::VerifyingKey>>> {
    runtime.set_for(user_id).unwrap_or_default()
}

/// The dialer [`fetch`] dials with, and the one dialer of a recovery that holds a key in hand:
/// `key`, the device key its rotation names, for `user_id` alone
/// ([`DeviceRuntime::dialer_with_key_in_hand`]), so where a relay carries a dial it presents
/// what a dial for that person presents. Each fetch dials with a clone of it, and the fetch
/// drops it, with every client it made, before it returns: none outlives [`fetch`].
fn fetch_dialer(runtime: &DeviceRuntime, key: &Arc<kotton_device_key::DeviceKey>, user_id: &str) -> kotton_peer::dialer::Dialer {
    runtime.dialer_with_key_in_hand(Arc::clone(key), user_id)
}

/// What a re-pairing says of `peer_add`'s answer when it is not the one asked
/// for: said by its name and no field ([`kotton_wire::ipc::unasked`]).
fn unexpected_reply(other: &UserResponse) -> anyhow::Error {
    anyhow!("unexpected reply {}", kotton_wire::ipc::unasked(other))
}

/// The label a vault the line names is added under: `vault`, or, when the person
/// pairs a node under that label already, `vault-` and the first eight hex of its key.
/// Not to keep a row from being replaced — a label keys no row, so the vault
/// added under `vault` would sit beside the other — but so the person can
/// still name each of them by label.
fn label_for(taken: &[PairedNode], key: &[u8; 32]) -> String {
    if taken.iter().any(|n| n.id == "vault") {
        format!("vault-{}", &hex::encode(key)[..8])
    } else {
        "vault".to_string()
    }
}

/// Steps 1 and 2 of the module doc, against every node `user_id` pairs here, for
/// [`fetch`]: the person's device key made, and the key log the device holds checked
/// against the words, or, where it holds none, fetched with the made key in hand and
/// checked. What was fetched before a row was written ([`Asked`]) is carried on as it is.
/// Nothing is written.
async fn gather(
    runtime: &DeviceRuntime,
    db: &Arc<SqlitePool>,
    user_id: &str,
    recovery_key: &str,
    passphrase: &str,
    asked: Asked,
    line_key: Option<&[u8; 32]>,
) -> Result<Fetched> {
    let Asked { seed32, made } = asked;
    // Material in hand beside a line's key alone is of a name not held here.
    let beside_a_held_log = made.is_some() && line_key.is_none();
    let (made, in_hand) = made.unzip();
    // The person's device key on this device, made before the first dial: every dial of the
    // fetch proves it, the rotation is onto it, and the local section keeps it with the roots
    // only once the rotation is written. A recovery that ends before then keeps none of it.
    let device_key = made.unwrap_or_else(|| Arc::new(kotton_identity::provisioning::make_device_key()));

    // The nodes asked and offered the rotation: for a name not held here, the line's vault
    // alone (`line_key`), read by its key; otherwise every node the person pairs.
    let nodes = rows_read(db, user_id, line_key).await?;

    // 1–2. The chain: whatever this device already holds, which the local section reads
    // again, else fetched and proven, and carried to it.
    let chain = kel_store::load_chain(runtime.base_dir(), user_id)?;
    let material = if in_hand.is_some() {
        in_hand
    } else if chain.is_empty() {
        if nodes.is_empty() {
            return Err(anyhow!(
                "'{user_id}' has no key history on this device and no paired node to fetch it \
                 from. Recover with the line of the vault that keeps your data."
            ));
        }
        let served = fetch_material(runtime, &device_key, &nodes, Some(user_id), &seed32).await?;
        let whose = format!("'{user_id}'");
        replays(&served.log, &served.from)?;
        proved_by_the_log(&served.log, &served.from, &whose, &seed32)?;
        opened_by_the_words(served.bundle.as_ref(), &served.from, &whose, &seed32)?;
        kept_under(&served, user_id)?;
        Some((served.log, served.bundle))
    } else if !phrase_holds_authority(&chain, &seed32) {
        return Err(anyhow!(
            "this recovery phrase is not an authority for '{user_id}'"
        ));
    } else {
        None
    };
    Ok(Fetched {
        user_id: user_id.to_string(),
        recovery_key: Zeroizing::new(recovery_key.to_string()),
        credential: Zeroizing::new(passphrase.to_string()),
        seed32,
        device_key,
        material,
        beside_a_held_log,
        nodes,
        vault: None,
    })
}

/// Steps 1 and 2 on a device that holds a key log for the person: the line's vault is asked for
/// the log and the copy, at the line's address and before any row is written, with the device key
/// made here in hand. What it serves is taken only where its log and `held` are one the beginning
/// of the other, the words are an authority in the longer, and they open a copy, the vault's or
/// the one kept here. `None` where the vault gives no log of this person's for the words, whether
/// nothing answers as it, it has not answered within [`ASK_WITHIN`], or it answers with none, and
/// the words are an authority in `held` and open the copy kept here: the recovery is then by those
/// two.
///
/// Nothing was changed by a refusal. Where the words are an authority in `held`, it names the
/// vault asked and says what it answered; where they are not, and until the vault's log has proved
/// them, every refusal is one sentence, which says nothing of what this device pairs or holds.
async fn fetch_beside_a_held_log(
    runtime: &DeviceRuntime,
    db: &Arc<SqlitePool>,
    user_id: &str,
    held: &[KelEvent],
    seed32: &[u8; 32],
    key: [u8; 32],
    addr: std::net::SocketAddr,
) -> Result<Option<(Arc<kotton_device_key::DeviceKey>, Material)>> {
    let proved = phrase_holds_authority(held, seed32);
    ask_the_lines_vault(runtime, db, user_id, held, proved, seed32, key, addr).await.map_err(|e| {
        if proved {
            e
        } else {
            said_as(&e, "the line does not name a host that answered for these words; nothing was changed".to_string())
        }
    })
}

/// [`fetch_beside_a_held_log`], with every refusal said in full. `proved` is whether the words are
/// an authority in `held`.
#[allow(clippy::too_many_arguments)]
async fn ask_the_lines_vault(
    runtime: &DeviceRuntime,
    db: &Arc<SqlitePool>,
    user_id: &str,
    held: &[KelEvent],
    proved: bool,
    seed32: &[u8; 32],
    key: [u8; 32],
    addr: std::net::SocketAddr,
) -> Result<Option<(Arc<kotton_device_key::DeviceKey>, Material)>> {
    let nodes = rows_read(db, user_id, None).await?;
    let node = match kotton_peer::daemon::db::reached_through(&nodes, &key) {
        Some(n) => {
            paired_as_a_vault(n)?;
            PairedNode { addresses: vec![addr], ..n.clone() }
        }
        None => node_at_the_line(label_for(&nodes, &key), key, addr)?,
    };
    let label = node.id.clone();
    let opens_here = proved && matches!(read_recovery_bundle(runtime.base_dir(), user_id, seed32), Ok(Some(_)));
    let refused = |e: anyhow::Error| {
        let said = match opens_here {
            true => format!(
                "the host the line names, '{label}' at {addr}, was asked before the recovery copy on this device \
                 was opened: {e:#}; nothing was changed"
            ),
            false => format!(
                "this device holds no recovery copy of '{user_id}' that these words open, and the host the line \
                 names, '{label}' at {addr}, was asked for one: {e:#}; nothing was changed"
            ),
        };
        said_as(&e, said)
    };
    let device_key = Arc::new(kotton_identity::provisioning::make_device_key());
    let asked = Box::pin(theirs_at(runtime, &device_key, node, user_id, held, seed32));
    // A device that can go on without the host waits for it so long and no longer.
    let asked = match opens_here {
        true => tokio::time::timeout(ASK_WITHIN, asked)
            .await
            .unwrap_or_else(|_| Err(anyhow!("'{label}' did not answer within {} seconds", ASK_WITHIN.as_secs()))),
        false => asked.await,
    };
    let served = match asked {
        Ok(served) => served,
        Err(why) if opens_here => {
            tracing::warn!(user_id, "recover: by the key log and recovery copy on this device, the host giving neither: {why:#}");
            return Ok(None);
        }
        Err(why) => return Err(refused(why)),
    };
    let taken = || {
        let whose = format!("'{user_id}'");
        let longer = longer_of(held, &served.log).ok_or_else(|| {
            anyhow!("the key history it serves for '{user_id}' and the one this device holds part, so neither was taken")
        })?;
        proved_by_the_log(longer, &served.from, &whose, seed32)?;
        if !opens_here {
            opened_by_the_words(served.bundle.as_ref(), &served.from, &whose, seed32)?;
            kept_under(&served, user_id)?;
        }
        Ok(())
    };
    taken().map_err(refused)?;
    Ok(Some((device_key, (served.log, served.bundle))))
}

/// What `node` serves for the words of `user_id`, whose log here is `held`: a log that replays,
/// and is of the same identity.
async fn theirs_at(
    runtime: &DeviceRuntime,
    device_key: &Arc<kotton_device_key::DeviceKey>,
    node: PairedNode,
    user_id: &str,
    held: &[KelEvent],
    seed32: &[u8; 32],
) -> Result<Served> {
    let served = fetch_material(runtime, device_key, &[node], Some(user_id), seed32).await?;
    replays(&served.log, &served.from)?;
    if served.log[0].aid != held[0].aid {
        let said = format!("the key history '{}' serves for these words is not of '{user_id}'", served.from);
        return Err(stopped(RecoverStop::NothingForTheseWords, said));
    }
    Ok(served)
}

/// Of two key logs of one identity, the longer, where the other is its beginning; `None` where
/// they part.
pub(super) fn longer_of<'a>(held: &'a [KelEvent], served: &'a [KelEvent]) -> Option<&'a [KelEvent]> {
    if served.starts_with(held) {
        Some(served)
    } else {
        held.starts_with(served).then_some(held)
    }
}

/// Step 2, of the log `from` served: that it replays.
fn replays(served: &[KelEvent], from: &str) -> Result<()> {
    resolve_current_key(served, &LocalArbiter, false).map(drop).map_err(|e| anyhow!("the chain '{from}' served does not replay: {e}"))
}

/// Step 2: the words are an authority in `stands`, the log the recovery would rotate, which
/// replays. `whose` is the person, as a refusal says them.
fn proved_by_the_log(stands: &[KelEvent], from: &str, whose: &str, seed32: &[u8; 32]) -> Result<()> {
    if !phrase_holds_authority(stands, seed32) {
        let said = format!("this recovery phrase is not an authority for the identity '{from}' serves as {whose}");
        return Err(stopped(RecoverStop::NothingForTheseWords, said));
    }
    Ok(())
}

/// That one of the recovery copies `from` served opens under the words. A copy that does not
/// read is no word on whose it is.
fn opened_by_the_words(bundle: Option<&Zeroizing<String>>, from: &str, whose: &str, seed32: &[u8; 32]) -> Result<()> {
    let nothing = |said| stopped(RecoverStop::NothingForTheseWords, said);
    let opened = match bundle {
        Some(bundle) => open_recovery_bundle(bundle, seed32)
            .map_err(|e| anyhow!("the recovery copy '{from}' served does not open: {e:#}"))?,
        None => return Err(nothing(format!("'{from}' served the key history of {whose} and keeps no recovery copy"))),
    };
    opened.map(|_| ()).ok_or_else(|| nothing(format!("'{from}' keeps no recovery copy of {whose} that these words open")))
}

/// That `served`, whose copy the words have opened, is kept there under `user_id`, the name
/// asked for, or by a host that does not say. Every later request names that space, so under
/// another name this device could reach nothing there.
fn kept_under(served: &Served, user_id: &str) -> Result<()> {
    match served.user_id.as_deref().filter(|answered| *answered != user_id) {
        Some(answered) => Err(anyhow!(
            "the host keeps you under the name {}, not '{user_id}': `kotton id recover`, with no name, recovers you",
            kotton_wire::note::quoted_cut(answered)
        )),
        None => Ok(()),
    }
}

/// The third of a recovery's three calls (module doc), made once the door has let the
/// person's lock go: each node is dialled to be admitted on the rotation, through the
/// runtime's dialer for people ([`admissions_dialer`]). A node that does not admit, a dial
/// refused because the person's unlock has ended among them, is named in what this answers
/// ([`Recovered::not_taken`]): the device is recovered, and the next dial that reaches the node
/// offers it the same events. A node that admits and keeps a recovery copy is handed the ones
/// this recovery wrote. It writes nothing on the device.
pub async fn admit(runtime: &DeviceRuntime, installed: Installed) -> Recovered {
    let user_id = installed.user_id.as_str();
    let dialer = admissions_dialer(runtime);
    // 5. Be admitted where the data is.
    let mut nodes_admitted = 0;
    let mut not_taken = Vec::new();
    for node in &installed.nodes {
        let label = node.id.clone();
        #[cfg(any(test, feature = "test-support"))]
        runtime.recovery_dials.at(dial_holds::Dial::Admission, user_id, &label).await;
        let admitted = Box::pin(admit_at(&dialer, node.clone(), user_id, &installed.rotation, installed.copy.as_deref()));
        let admitted = tokio::time::timeout(ASK_WITHIN, admitted)
            .await
            .unwrap_or_else(|_| Err(anyhow!("the node did not answer within {} seconds", ASK_WITHIN.as_secs())));
        #[cfg(any(test, feature = "test-support"))]
        runtime.recovery_dials.went(dial_holds::Dial::Admission, user_id, &admitted);
        match admitted {
            Ok(()) => nodes_admitted += 1,
            Err(e) => {
                tracing::warn!(user_id, node = %label, error = %e, "recover: node did not admit this device");
                let vault = installed.vault_key == Some(node.public_key)
                    || node.posture.as_deref() == Some(kotton_schemas::membership::Posture::BlindStorage.as_str());
                not_taken.push(did_not_take(&label, vault, e.is::<kotton_peer::dialer::NotReached>()));
            }
        }
    }
    drop(dialer);
    Recovered {
        did: installed.did.clone(),
        new_key_hex: installed.new_key_hex.clone(),
        nodes_admitted,
        not_taken,
        sealed_copy_removed: installed.sealed_copy_removed,
        words_retired: installed.words_retired,
        alone: installed.alone,
        drive_not_recorded: installed.drive_not_recorded.clone(),
        first_drive: installed.first_drive.clone(),
    }
}

/// What a person is told of a node that did not take their recovery: named as a host where it
/// is one, and as not reached where nothing answered as it. A sync dials vaults alone, so
/// `kotton sync` is named for one alone.
fn did_not_take(label: &str, vault: bool, not_reached: bool) -> String {
    let (which, sync) = if vault { ("The host ", "; `kotton sync` does it now") } else { ("", "") };
    let why = if not_reached { ": it was not reached" } else { "" };
    format!(
        "{which}'{label}' did not take the recovery{why}. Nothing is lost, and this device offers it the recovery \
         again the next time it reaches it{sync}. Do not recover again for this."
    )
}

/// Record the line's vault as `user_id`'s drive, now the phrase has proved: by the local
/// section, under the person's lock. `Some` says why it was not recorded.
pub(super) async fn record_the_drive(db: &Arc<SqlitePool>, user_id: &str, vault: Option<&LineVault>) -> Option<String> {
    let vault = vault?;
    kotton_peer::daemon::drives::record(db, user_id, &vault.key)
        .await
        .err()
        .map(|e| format!("the vault at '{}' was not recorded as one of yours ({e})", vault.node.label))
}

/// The dialer a recovery's admissions dial with: the runtime's dialer for people
/// ([`DeviceRuntime::dialer`]), which reads the person's device key as custody holds it at
/// each dial and is refused before any address where none reads. It holds no key in hand.
fn admissions_dialer(runtime: &DeviceRuntime) -> kotton_peer::dialer::Dialer {
    runtime.dialer()
}

/// A recovery authority, held here, that makes a circuit's claim: one claim for the
/// connection whose handshake it is shown, and no other. The transport is handed this and
/// never the key.
struct AuthorityClaim(ed25519_dalek::SigningKey);

impl MakesClaim for AuthorityClaim {
    fn claim(&self, awaiting: &AwaitingAnswer) -> Option<kotton_net::transport::RecoveryClaim> {
        awaiting.claim(
            &kotton_crypto::x25519::ed25519_priv_to_x25519(&self.0),
            self.0.verifying_key().to_bytes(),
        )
    }
}

/// What one node's answer to the fetch carried, none of it checked: its key log and copies,
/// the node's label, and the name it says it keeps the person under.
struct Served {
    log: Vec<KelEvent>,
    bundle: Option<Zeroizing<String>>,
    from: String,
    user_id: Option<String>,
}

/// Step 1: the chain and copy, from the first node that serves them, dialled with
/// `device_key` in hand ([`fetch_dialer`]). The dialer, and every client it made, is
/// dropped before this returns. With no `user_id` the request names nobody, and the node
/// answers for the person the claim names.
///
/// Every refusal a node gives is the same string by design (`admit_by_proof`), so
/// this cannot tell "wrong rung" from "wrong node" — it tries the next and reports
/// the last. That opacity is the node's, not an inconvenience to route around.
///
/// A node that nothing answers as is told from one that answers and refuses
/// ([`kotton_peer::dialer::NotReached`], [`kotton_peer::dialer::AnsweredNotAdmitted`]), by
/// this device's own handshake and by no word of the node's. The first is dialled once: which
/// rung is claimed makes no difference to nobody.
async fn fetch_material(
    runtime: &DeviceRuntime,
    device_key: &Arc<kotton_device_key::DeviceKey>,
    nodes: &[PairedNode],
    named: Option<&str>,
    seed32: &[u8; 32],
) -> Result<Served> {
    let user_id = named.unwrap_or_default();
    let dialer = fetch_dialer(runtime, device_key, user_id);
    let mut last_err: Option<anyhow::Error> = None;
    for node in nodes {
        for rung in 0..CLAIM_RUNGS {
            let reserve = ed25519_dalek::SigningKey::from_bytes(
                &kotton_crypto::kdf::derive_kel_recovery_key(seed32, rung),
            );
            let dialer = dialer.clone().with_recovery_claim(Arc::new(AuthorityClaim(reserve)));
            #[cfg(any(test, feature = "test-support"))]
            runtime.recovery_dials.showing(dial_holds::Dial::Fetch, user_id, &node.id, device_key.public_bytes()).await;
            let connected = dialer.connect(node.clone(), user_id).await;
            #[cfg(any(test, feature = "test-support"))]
            runtime.recovery_dials.went(dial_holds::Dial::Fetch, user_id, &connected);
            let client = match connected {
                Ok(c) => c,
                Err(e) => {
                    let said = format!("{}: {e}", node.id);
                    if e.is::<kotton_peer::dialer::NotReached>() {
                        last_err = Some(stopped(RecoverStop::NotReached, said));
                        break;
                    }
                    last_err = Some(match e.is::<kotton_peer::dialer::AnsweredNotAdmitted>() {
                        true => stopped(RecoverStop::NothingForTheseWords, said),
                        false => anyhow!(said),
                    });
                    continue;
                }
            };
            let req = SealedVerb::RecoveryFetch {
                user_id: user_id.to_string(),
            };
            match client.send_sealed(req).await {
                Ok(answer) => match material_in(&node.id, named, answer) {
                    Ok(served) => return Ok(served),
                    Err(e) => last_err = Some(e),
                },
                Err(e) => last_err = Some(anyhow!("{}: {e}", node.id)),
            }
            // The connection was admitted; a refusal now is the node's answer, not
            // the rung's. Move to the next node.
            break;
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("no paired node served the recovery material")))
}

/// The authority these words hold at their first rung: what a host knows them by, however many
/// recoveries they have made ([`CLAIM_RUNGS`]).
pub(super) fn first_authority(seed32: &[u8; 32]) -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&kotton_crypto::kdf::derive_kel_recovery_key(seed32, 0))
}

/// How long the log is that the host `key` at `addr` serves for these words, where they prove it
/// and open the copy beside it, and the host says a name this device can use. One connection, to
/// that address and no other way, with one claim on it, under a key made for it alone. Nothing of
/// what was served is kept.
pub(super) async fn keeps_a_copy(runtime: &DeviceRuntime, key: [u8; 32], addr: std::net::SocketAddr, seed32: &[u8; 32]) -> Result<usize> {
    let node = node_at_the_line(addr.to_string(), key, addr)?;
    let once = Arc::new(kotton_identity::provisioning::make_device_key());
    let dialer = fetch_dialer(runtime, &once, "").with_recovery_claim(Arc::new(AuthorityClaim(first_authority(seed32))));
    #[cfg(any(test, feature = "test-support"))]
    runtime.recovery_dials.showing(dial_holds::Dial::Found, "", &node.id, once.public_bytes()).await;
    let link = dialer.connect_itself(&node, "").await?;
    let asked = SealedVerb::RecoveryFetch { user_id: String::new() }.to_wire()?;
    let answer = serde_json::from_slice(&link.request(&asked).await?)?;
    let (_, (log, _)) = named_by_the_answer(material_in(&node.id, None, answer)?, seed32)?;
    Ok(log.len())
}

/// What a node's answer to the recovery fetch gives: the key history and the
/// sealed copy, or why not. The node's `Error` is printed as data, to a
/// bounded length ([`kotton_wire::note::quoted_cut`]; how another node's text
/// is printed), and an answer not asked for by its name and no field of it
/// ([`kotton_wire::ipc::unasked`]). A node that refuses a fetch naming nobody as an older one
/// does is one that needs the name.
fn material_in(node_id: &str, named: Option<&str>, answer: UserResponse) -> Result<Served> {
    match answer {
        UserResponse::RecoveryMaterial { kel, bundle, user_id } if !kel.is_empty() => {
            Ok(Served { log: kel, bundle: bundle.map(Zeroizing::new), from: node_id.to_owned(), user_id })
        }
        UserResponse::RecoveryMaterial { .. } => Err(stopped(
            RecoverStop::NothingForTheseWords,
            match named {
                Some(user_id) => format!("{node_id}: holds no key history for '{user_id}'"),
                None => format!("{node_id}: holds no key history for these words"),
            },
        )),
        UserResponse::Error { message } if named.is_none() && message == CLAIM_REFUSAL => Err(needs_the_name()),
        UserResponse::Error { message } => Err(anyhow!("{node_id}: the node answered: {}", kotton_wire::note::quoted_cut(&message))),
        other => Err(anyhow!("{node_id}: the node answered {}", kotton_wire::ipc::unasked(&other))),
    }
}

/// Step 5, at one node: dial it, which offers the person's log, the rotation its last event,
/// confirm the node now stands on the rotation, and, where it keeps a recovery copy, hand it
/// `copy`, which it keeps by its own log. The node is admitted at whether or not it takes the
/// copy: the one it keeps already opens under the words used.
async fn admit_at(
    dialer: &kotton_peer::dialer::Dialer,
    node: PairedNode,
    user_id: &str,
    rotation: &KelEvent,
    copy: Option<&str>,
) -> Result<()> {
    let label = node.id.clone();
    let client = dialer.connect(node, user_id).await?;
    let req = SealedVerb::RecoveryFetch {
        user_id: user_id.to_string(),
    };
    let answer = client.send_sealed(req).await?;
    let keeps_one = matches!(&answer, UserResponse::RecoveryMaterial { bundle: Some(_), .. });
    rotation_recorded(answer, rotation)?;
    if let Some(copy) = copy.filter(|_| keeps_one) {
        let store = SealedVerb::RecoveryStore {
            user_id: user_id.to_string(),
            bundle: copy.to_string(),
            kel: vec![rotation.clone()],
        };
        let taken = client.send_sealed(store).await.and_then(|answer| copy_taken(answer).map_err(|why| anyhow!(why)));
        if let Err(e) = taken {
            tracing::warn!(user_id, node = %label, error = %e, "recover: the node did not take the recovery copy");
        }
    }
    Ok(())
}

/// Whether a node took the recovery copy handed to it, read from its answer to
/// `RecoveryStore`. Its `Error` is said as data, to a bounded length
/// ([`kotton_wire::note::quoted_cut`]; how another node's text is printed),
/// and any answer but `Ok` by its name and no field of it
/// ([`kotton_wire::ipc::unasked`]; how an answer not asked for is said): the
/// log line that says the copy was not delivered prints this and nothing
/// else of the answer.
pub fn copy_taken(answer: UserResponse) -> Result<(), String> {
    match answer {
        UserResponse::Ok => Ok(()),
        UserResponse::Error { message } => Err(format!("the node answered: {}", kotton_wire::note::quoted_cut(&message))),
        other => Err(format!("the node answered {}", kotton_wire::ipc::unasked(&other))),
    }
}

/// Whether a node's answer to the fetch after the rotation stands on it. The
/// node's `Error` is printed as data, to a bounded length
/// ([`kotton_wire::note::quoted_cut`]; how another node's text is printed), and
/// an answer not asked for by its name and no field of it
/// ([`kotton_wire::ipc::unasked`]).
fn rotation_recorded(answer: UserResponse, rotation: &KelEvent) -> Result<()> {
    match answer {
        UserResponse::RecoveryMaterial { kel, .. } => {
            if kel.last() != Some(rotation) {
                return Err(anyhow!(
                    "the node admitted this device but did not record the rotation"
                ));
            }
            Ok(())
        }
        UserResponse::Error { message } => Err(anyhow!("the node answered: {}", kotton_wire::note::quoted_cut(&message))),
        other => Err(anyhow!("the node answered {}", kotton_wire::ipc::unasked(&other))),
    }
}

/// Record the person recovered as `did`: on the device's record of them, where it holds
/// one (a cold `login` may have registered the name with no identity behind it, and the
/// fetched chain says which identity that is); otherwise in a record made now, with their
/// directory, their store and this machine on their list of devices, as a claim made them, since a
/// recovery runs with no claim before it.
pub(super) fn record_the_person(runtime: &DeviceRuntime, user_id: &str, did: &str) -> Result<()> {
    let system_dir = runtime.base_dir().join("system");
    let mut registry = crate::registry::load_users(&system_dir)?;
    if !registry.users.iter().any(|u| u.user_id == user_id) {
        let now = std::time::SystemTime::now();
        registry.users.push(crate::registry::UserRecord {
            user_id: user_id.to_string(),
            did: did.to_string(),
            did_method: "kel".to_string(),
            aliases: vec![],
            created_at: now,
            last_active: now,
            versions: crate::registry::ComponentVersions::default(),
        });
        crate::registry::save_users(&system_dir, &registry)?;
        crate::registry::create_user_directory(runtime.base_dir(), user_id)
            .with_context(|| format!("make the directory of '{user_id}'"))?;
        // The person's store, made under their DID with no keys, as a claim made it: the
        // reload that follows opens it with the keys just sealed.
        let user_dir = runtime.base_dir().join("users").join(user_id);
        crate::users::commands::create_user_store(
            runtime.shelves(),
            user_id,
            did,
            user_dir,
            kotton_store::runtime::UserKeys::new(None),
        )
        .with_context(|| format!("make the store of '{user_id}'"))?
        .save_config()?;
        crate::users::commands::register_this_device(runtime, user_id, None)?;
        return Ok(());
    }
    let record = registry
        .users
        .iter_mut()
        .find(|u| u.user_id == user_id)
        .expect("the record was found above");
    if !record.did.is_empty() && record.did != did {
        return Err(anyhow!(
            "'{user_id}' on this device is a different identity than the one recovered"
        ));
    }
    record.did = did.to_string();
    crate::registry::save_users(&system_dir, &registry)?;
    Ok(())
}

/// Where a case holds a recovery at its dials, so a case reads what the person's other doors
/// do while it dials, and is red by what it reads, not by timing. Each fetch and each admission
/// comes here where it is about to dial, and is held there where a case armed a hold for it,
/// until the case releases it. Compiled for cases alone: no daemon's build holds a dial.
#[cfg(any(test, feature = "test-support"))]
pub mod dial_holds {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use tokio::sync::watch;

    /// Which of a recovery's dials.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum Dial {
        /// A dial of the fetch, for the key log the device does not hold.
        Fetch,
        /// A dial of a host that answered an ask made from the words, which names nobody.
        Found,
        /// A dial of the admissions, offering the rotation.
        Admission,
        /// Not a dial: the fetch, returned, before the door takes the person's lock.
        Fetched,
    }

    /// One hold: reached once, then waits for its release.
    pub struct Hold {
        reached: watch::Sender<bool>,
        released: watch::Sender<bool>,
    }

    impl Hold {
        /// Wait until a dial reaches the hold.
        pub async fn reached(&self) {
            let mut rx = self.reached.subscribe();
            rx.wait_for(|r| *r).await.unwrap();
        }

        /// Let the dial go on.
        pub fn release(&self) {
            self.released.send_replace(true);
        }
    }

    /// How a dial ended: `Ok` where it connected (and, for an admission, was admitted),
    /// and otherwise what it was refused with; `None` while it has not.
    pub type Ended = Option<Result<(), String>>;

    /// The holds a case armed on a runtime, and the dials that came to them.
    #[derive(Default)]
    pub struct DialHolds {
        armed: Mutex<HashMap<(Dial, String), Arc<Hold>>>,
        came: Mutex<Vec<(String, Dial, Ended)>>,
        nodes: Mutex<Vec<(String, Dial, String)>>,
        shown: Mutex<Vec<(Dial, [u8; 32])>>,
    }

    impl DialHolds {
        /// Hold the next dial of `dial`'s kind of a recovery of `user_id`.
        pub fn hold(&self, dial: Dial, user_id: &str) -> Arc<Hold> {
            let hold = Arc::new(Hold { reached: watch::channel(false).0, released: watch::channel(false).0 });
            self.armed.lock().unwrap().insert((dial, user_id.to_owned()), Arc::clone(&hold));
            hold
        }

        /// Every dial of a recovery of `user_id` that came here, held or not, in order, with
        /// how it ended ([`Ended`]).
        pub fn came(&self, user_id: &str) -> Vec<(Dial, Ended)> {
            let came = self.came.lock().unwrap();
            came.iter().filter(|(who, ..)| who == user_id).map(|(_, dial, ended)| (*dial, ended.clone())).collect()
        }

        /// The labels of the nodes each dial of `dial`'s kind of a recovery of `user_id` was
        /// about to dial, in order, one for each dial.
        pub fn nodes_dialled(&self, user_id: &str, dial: Dial) -> Vec<String> {
            let nodes = self.nodes.lock().unwrap();
            nodes.iter().filter(|(who, d, _)| who == user_id && *d == dial).map(|(.., node)| node.clone()).collect()
        }

        /// The public half of the key each dial of `dial`'s kind had in hand, in order.
        pub fn keys_shown(&self, dial: Dial) -> Vec<[u8; 32]> {
            self.shown.lock().unwrap().iter().filter(|(d, _)| *d == dial).map(|(_, key)| *key).collect()
        }

        /// [`Self::at`], for a dial with the key whose public half is `key` in hand.
        pub(crate) async fn showing(&self, dial: Dial, user_id: &str, node: &str, key: [u8; 32]) {
            self.shown.lock().unwrap().push((dial, key));
            self.at(dial, user_id, node).await;
        }

        /// Held where a case armed a hold for `dial`, recording nothing: for a point that is
        /// not a dial ([`Dial::Fetched`]).
        pub(crate) async fn held_at(&self, dial: Dial, user_id: &str) {
            let hold = self.armed.lock().unwrap().remove(&(dial, user_id.to_owned()));
            if let Some(hold) = hold {
                let mut released = hold.released.subscribe();
                hold.reached.send_replace(true);
                released.wait_for(|r| *r).await.unwrap();
            }
        }

        pub(crate) async fn at(&self, dial: Dial, user_id: &str, node: &str) {
            self.came.lock().unwrap().push((user_id.to_owned(), dial, None));
            self.nodes.lock().unwrap().push((user_id.to_owned(), dial, node.to_owned()));
            let hold = self.armed.lock().unwrap().remove(&(dial, user_id.to_owned()));
            if let Some(hold) = hold {
                let mut released = hold.released.subscribe();
                hold.reached.send_replace(true);
                released.wait_for(|r| *r).await.unwrap();
            }
        }

        pub(crate) fn went<T>(&self, dial: Dial, user_id: &str, ended: &anyhow::Result<T>) {
            let mut came = self.came.lock().unwrap();
            if let Some(last) = came.iter_mut().rev().find(|(who, d, e)| who == user_id && *d == dial && e.is_none()) {
                last.2 = Some(ended.as_ref().map(|_| ()).map_err(|e| format!("{e:#}")));
            }
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::users::residency::Residency;
    use crate::users::DeviceUsers as _;
    use crate::users::commands::{add_recovery_phrase, create_user, key_being_retired};
    use kotton_identity::provisioning::{
        open_vault_under, stage_rotated_vault, STAGED_VAULT_FILE, VAULT_FILE,
    };
    use kotton_session::lock_policy::{self, PinAttempt};
    use kotton_store::runtime::user::UserStore;
    use kotton_wire::ipc::OperatedService;
    use kotton_wire::line::InstanceLine;
    use kotton_common::crypto::kdf_labels;
    use kotton_identity::provisioning::read_recovery_bundle_raw;

    /// **An answer not asked for is said by its name and no field**: a
    /// re-pairing answered with something else names the answer, and says
    /// nothing it carries.
    #[test]
    fn a_reply_not_asked_for_is_said_by_its_name_alone() {
        let said = unexpected_reply(&UserResponse::VaultKeepsAlready { user_id: "FIELD-e4a7".into() }).to_string();
        assert!(!said.contains("FIELD-e4a7"), "a field of the answer was said: {said}");
        assert!(said.contains("`VaultKeepsAlready`"), "the answer was not named: {said}");
    }

    /// **A recovery's fetch proves its key in hand, and its admissions read it.** The dialer
    /// the fetch dials with proves the key the rotation names, for alice and for nobody else,
    /// and where a relay carries its dial it presents what a dial for alice presents: the relay
    /// key she holds there, not another's. After the install, the dialer the admissions dial
    /// with proves for alice the key that reads for her, which is the key the fetch made; once
    /// her unlock has ended it proves nothing for her, and the admission that dials then is
    /// refused before any address is dialled.
    #[tokio::test]
    async fn a_recoverys_fetch_proves_its_key_in_hand_and_its_admissions_read_it() {
        use kotton_net::rendezvous::AdmissionKey;
        let temp = tempfile::tempdir().unwrap();
        let (rt, phrase) = a_device_that_kept_its_sealed_copy(&temp).await;
        let (relay_id, relay_url) = ([7u8; 32], "ws://127.0.0.1:9".to_string());
        let nat = kotton_peer::nat::NatNetworkConfig { relay_url: relay_url.clone(), relay_key: Some(hex::encode(relay_id)), ..Default::default() };
        rt.reconfigure_network(nat).await.unwrap();
        let key = |n: u8| AdmissionKey::from_bytes([n; 32]);
        let keys = rt.reachability().relay_keys();
        keys.hold_as_operator("alice", &relay_id, Some(&relay_url), key(1), Some(key(2)));
        keys.hold_as_operator("bob", &relay_id, Some(&relay_url), key(3), Some(key(4)));

        let device_key = Arc::new(kotton_identity::provisioning::make_device_key());
        let dialer = fetch_dialer(&rt, &device_key, "alice");
        assert_eq!(dialer.proves_for("alice"), Some(device_key.public_bytes()), "the fetch's dial proves another key");
        assert_eq!(dialer.proves_for("bob"), None, "the fetch's dialer dials for another person");
        let vault = PairedNode {
            id: "vault".into(),
            device_did: kotton_wire::did::Did::new("key", "vault"),
            public_key: [9; 32],
            paired_at: 0,
            addresses: vec![],
            relay_url: Some(relay_url.clone()),
            posture: None,
        };
        let presented = dialer.presents_on_a_relayed_dial_to(&vault, "alice");
        assert!(presented.is_some(), "the fetch's dial carried by the device's relay presents nothing");
        assert_eq!(presented, rt.dialer().presents_on_a_relayed_dial_to(&vault, "alice"), "not what a dial for alice presents");
        assert_ne!(presented, rt.dialer().presents_on_a_relayed_dial_to(&vault, "bob"), "what a dial for bob presents");
        drop(dialer);

        let pool = agent_db().await;
        let fetched = fetch(&rt, &pool, "alice", &phrase, NEW_PASSPHRASE, &line_of(self::key(9), ADDR)).await.unwrap();
        let installed = install(&rt, &NobodyResident, &crate::users::residency::NoSessions, &crate::users::residency::NoClaims, &pool, fetched).await.unwrap();
        let made = *rt.device_public_key("alice").expect("the made key reads for her").as_bytes();
        assert_eq!(hex::encode(made), installed.new_key_hex, "the key that reads for her is the one the fetch made");
        assert_eq!(admissions_dialer(&rt).proves_for("alice"), Some(made), "the admissions prove another key");

        assert!(rt.custody().lock_identity("alice"), "the premise: her unlock was open");
        assert_eq!(admissions_dialer(&rt).proves_for("alice"), None, "the admissions prove a key once her unlock has ended");
        let done = admit(&rt, installed).await;
        assert_eq!(done.nodes_admitted, 0);
        let [said] = &done.not_taken[..] else { panic!("one vault did not admit: {:?}", done.not_taken) };
        assert!(said.starts_with("The host 'vault' did not take the recovery. "), "a dial that was not made is said as one: {said}");
        let came = rt.recovery_dials.came("alice");
        let [(dial_holds::Dial::Fetch, _), (dial_holds::Dial::Admission, ended)] = &came[..] else { panic!("{came:?}") };
        let refused = ended.clone().expect("the admission ended").expect_err("the admission was admitted");
        assert!(refused.contains("nothing is dialled"), "the admission dialled an address: {refused}");
    }

    /// A door stood by a test, in a private module, which `channel-check` reads as no acceptor.
    #[cfg(test)]
    mod at_a_door {
        use super::*;

        /// **A dial for a person that is asked offers the latest events of their log.** Once
        /// alice's recovery is written, her device's ordinary dial reaches a door whose log of hers
        /// stops before the rotation, and which holds no key of hers. The door asks, and admits the
        /// device by the rotation, which is what it records.
        #[tokio::test]
        async fn an_ordinary_dial_that_is_asked_offers_the_logs_latest_events() {
            use kotton_net::transport::Admitted;
            let temp = tempfile::tempdir().unwrap();
            let (rt, phrase) = a_device_that_kept_its_sealed_copy(&temp).await;
            let pool = agent_db().await;
            let fetched = fetch(&rt, &pool, "alice", &phrase, NEW_PASSPHRASE, &line_of(key(9), ADDR)).await.unwrap();
            let (sessions, claims) = (crate::users::residency::NoSessions, crate::users::residency::NoClaims);
            install(&rt, &NobodyResident, &sessions, &claims, &pool, fetched).await.unwrap();
            let log = kel_store::load_chain(rt.base_dir(), "alice").unwrap();
            let (rotation, before) = log.split_last().unwrap();

            let door = ed25519_dalek::SigningKey::from_bytes(&[8; 32]);
            let public = door.verifying_key().to_bytes();
            let there = kotton_peer::Reachability::new(Default::default());
            there.stand_node(door).unwrap();
            there.serve_standing(&public, kotton_peer::door::PeerDoor::<(), ()>::serving(|_, ()| async {}, |_| ()));
            let admission = there.admission_of(&public).unwrap();
            admission.learn_chain(before);
            let listener = there.bind_peer_listener(0).await.unwrap();
            let node = PairedNode {
                id: "vault".into(),
                device_did: kotton_crypto::DidKeyMethod::from_public_key_bytes(&public).unwrap(),
                public_key: public,
                paired_at: 0,
                addresses: vec![(std::net::Ipv4Addr::LOCALHOST, listener.local_addr().port()).into()],
                relay_url: None,
                posture: None,
            };
            // The connection is let go once admitted: what the dial then asks is not answered.
            let accepts = tokio::spawn(async move { while listener.accept().await.is_some() {} });
            let dialled = rt.dialer().connect(node, "alice").await;
            accepts.abort();
            dialled.expect("the door admits the dial by what it offered");
            let named = *rt.device_public_key("alice").unwrap().as_bytes();
            let recorded = Admitted::ByProof { aid: rotation.aid.to_string(), events: vec![rotation.clone()] };
            assert_eq!(admission.admitted(&named), Some(recorded));
        }

        /// **A host nothing answers as is told at the first dial**, as not reached, and a door that
        /// answers and holds nobody of these words as holding nothing for them. The sentences are
        /// the terminal's, and are not what tells them apart.
        #[tokio::test]
        async fn a_host_not_reached_is_told_from_one_that_holds_nothing_for_the_words() {
            let temp = tempfile::tempdir().unwrap();
            let rt = DeviceRuntime::new_with_secrets(
                temp.path().to_path_buf(),
                crate::config::RuntimeConfig::default(),
                Arc::new(kotton_secret::MemorySecrets::new()),
            )
            .await
            .unwrap();
            let pool = agent_db().await;
            let refused = async |line: String| {
                let before = rt.recovery_dials.came("").len();
                let e = fetch(&rt, &pool, None, NOT_THEIRS, NEW_PASSPHRASE, &line).await.map(drop).expect_err("nobody is theirs");
                assert!(e.to_string().ends_with("nothing was changed"), "{e}");
                (stopped_by(&e), rt.recovery_dials.came("").len() - before)
            };
            assert_eq!(refused(line_of(key(9), ADDR)).await, (RecoverStop::NotReached, 1));

            let door = ed25519_dalek::SigningKey::from_bytes(&[8; 32]);
            let there = kotton_peer::Reachability::new(Default::default());
            there.stand_node(door).unwrap();
            there.serve_standing(&key(8), kotton_peer::door::PeerDoor::<(), ()>::serving(|_, ()| async {}, |_| ()));
            let listener = there.bind_peer_listener(0).await.unwrap();
            let at = format!("127.0.0.1:{}", listener.local_addr().port());
            let accepts = tokio::spawn(async move { while listener.accept().await.is_some() {} });
            assert_eq!(refused(line_of(key(8), &at)).await, (RecoverStop::NothingForTheseWords, CLAIM_RUNGS as usize));
            // The same door under another host's line is not that host.
            assert_eq!(refused(line_of(key(9), &at)).await, (RecoverStop::NotReached, 1));
            accepts.abort();
        }
    }

    /// A recovery on a device that holds the person's key log, and a host that answers it.
    #[cfg(test)]
    mod asks_first {
        use super::*;
        use dial_holds::Dial;

        /// The only thing a case's host says, whatever it is asked, to a claim by words of `known`.
        struct Host {
            line: String,
            _dir: tempfile::TempDir,
            _runtime: Arc<DeviceRuntime>,
        }

        async fn a_host(known: &[KelEvent], says: UserResponse) -> Host {
            let says = serde_json::to_value(says).unwrap();
            let door = kotton_peer::door::PeerDoor::<serde_json::Value, serde_json::Value>::serving(
                move |_, _| {
                    let says = says.clone();
                    async move { says }
                },
                serde_json::Value::String,
            );
            a_host_serving(known, door).await
        }

        async fn a_host_serving(known: &[KelEvent], door: kotton_peer::PeerHandler) -> Host {
            let dir = tempfile::tempdir().unwrap();
            let secrets = Arc::new(kotton_secret::MemorySecrets::new());
            let config = crate::config::RuntimeConfig::default();
            let runtime = Arc::new(DeviceRuntime::new_with_secrets(dir.path().to_path_buf(), config, secrets).await.unwrap());
            runtime.stand_node(door);
            let public = runtime.machine_key_bytes();
            runtime.reachability().admission_of(&public).unwrap().learn_chain(known);
            runtime.start_peer_listener(0).await.unwrap();
            let line = line_of(public, &format!("127.0.0.1:{}", runtime.peer_listen_addr().unwrap().port()));
            Host { line, _dir: dir, _runtime: runtime }
        }

        /// A host that serves `log` and `copy`, and says it keeps the person under `name`.
        async fn a_host_that_serves(log: &[KelEvent], copy: Option<&String>, name: Option<&str>) -> Host {
            let (kel, bundle, user_id) = (log.to_vec(), copy.cloned(), name.map(str::to_owned));
            a_host(log, UserResponse::RecoveryMaterial { kel, bundle, user_id }).await
        }

        /// Alice's device, with her log and the copies kept beside it as they stood after one set
        /// of words and after two, and a log of hers that parts from the second.
        struct Alice {
            _temp: tempfile::TempDir,
            rt: DeviceRuntime,
            pool: Arc<SqlitePool>,
            first: String,
            second: String,
            one: (Vec<KelEvent>, String),
            two: (Vec<KelEvent>, String),
            parted: (Vec<KelEvent>, String),
        }

        impl Alice {
            async fn with_two_sets_of_words() -> Self {
                let temp = tempfile::tempdir().unwrap();
                let (rt, first) = a_device_that_kept_its_sealed_copy(&temp).await;
                let stands = || {
                    let copies = read_recovery_bundle_raw(rt.base_dir(), "alice").unwrap().expect("a copy");
                    (kel_store::load_chain(rt.base_dir(), "alice").unwrap(), copies)
                };
                let one = stands();
                add_recovery_phrase(rt.base_dir(), rt.secrets(), "alice").await.unwrap();
                let parted = stands();
                put(&rt, &one);
                let second = add_recovery_phrase(rt.base_dir(), rt.secrets(), "alice").await.unwrap();
                let two = stands();
                let pool = agent_db().await;
                Self { _temp: temp, rt, pool, first, second, one, two, parted }
            }

            /// Every file a recovery writes, as it is.
            fn files(&self) -> Vec<Vec<u8>> {
                let dir = self.rt.base_dir().join("users").join("alice");
                [
                    dir.join("identity").join("kel.json"),
                    kotton_identity::provisioning::recovery_bundle_path(self.rt.base_dir(), "alice"),
                    dir.join(VAULT_FILE),
                    self.rt.base_dir().join("system").join("users.json"),
                ]
                .iter()
                .map(|file| std::fs::read(file).unwrap())
                .collect()
            }

            async fn is_given(&self, words: &str, line: &str) -> Result<Recovered> {
                recover(&self.rt, &NobodyResident, &self.pool, "alice", words, NEW_PASSPHRASE, line).await
            }

            /// She is in: the log is `log` and one rotation, a copy opens under `words`, and her
            /// device opens under the passphrase she chose and under the one before it no more.
            fn is_in(&self, case: &str, log: &[KelEvent], words: &str) {
                let stands = kel_store::load_chain(self.rt.base_dir(), "alice").unwrap();
                assert!(stands.starts_with(log) && stands.len() == log.len() + 1, "{case}: not the log and one rotation");
                let seed = try_mnemonic_to_seed32(words).unwrap();
                assert!(read_recovery_bundle(self.rt.base_dir(), "alice", &seed).unwrap().is_some(), "{case}: no copy opens");
                assert!(open_vault_under(&self.rt, "alice", NEW_PASSPHRASE).is_ok(), "{case}: the new passphrase opens nothing");
                assert!(open_vault_under(&self.rt, "alice", OLD_PASSPHRASE).is_err(), "{case}: the old passphrase opens her still");
            }
        }

        /// Her device as it stood with this log and these copies.
        fn put(rt: &DeviceRuntime, (log, copies): &(Vec<KelEvent>, String)) {
            kel_store::save_chain(rt.base_dir(), "alice", log).unwrap();
            std::fs::write(kotton_identity::provisioning::recovery_bundle_path(rt.base_dir(), "alice"), copies).unwrap();
        }

        /// **A recovery asks the host before it opens the copy held here.** With the fetch's dial
        /// held, it is the first dial, no node is paired for her, and her files and her key are as
        /// they were. Let go, it is the only dial of the fetch, and the fetch carries what the host
        /// served, on a device whose own log and copy would do.
        #[tokio::test]
        async fn a_recovery_asks_the_host_before_it_opens_the_copy_held_here() {
            let alice = Alice::with_two_sets_of_words().await;
            let host = a_host_that_serves(&alice.two.0, Some(&alice.two.1), Some("alice")).await;
            let (files, key) = (alice.files(), alice.rt.device_public_key("alice"));
            let held = alice.rt.recovery_dials.hold(Dial::Fetch, "alice");
            let fetching = fetch(&alice.rt, &alice.pool, "alice", &alice.first, NEW_PASSPHRASE, &host.line);
            tokio::pin!(fetching);
            tokio::select! {
                () = held.reached() => {}
                done = &mut fetching => panic!("the fetch asked nobody: {:?}", done.map(drop)),
            }
            assert!(rows(&alice.pool).await.is_empty(), "a row was written before the host was asked");
            assert!(alice.files() == files && alice.rt.device_public_key("alice") == key, "a file or a key changed");
            held.release();
            let fetched = fetching.await.expect("the host answers");
            assert_eq!(alice.rt.recovery_dials.came("alice"), [(Dial::Fetch, Some(Ok(())))]);
            assert!(fetched.material.is_some_and(|(log, _)| log == alice.two.0), "what the host served is not carried");
            assert!(alice.files() == files, "the fetch wrote a file");
        }

        /// **The longer log a host serves is the one rotated, and the copy held here still opens.**
        /// Her device is behind: the host's log has an event hers has not. The host keeps no copy,
        /// then one these words do not open, then one that does not read, and the last keeps her
        /// under another name. Each time the host's log stands under one rotation. The words
        /// the event added recover too, from a device whose own log does not answer them.
        #[tokio::test]
        async fn a_host_that_serves_a_longer_log_is_the_log_rotated_and_the_held_copy_still_opens() {
            let alice = Alice::with_two_sets_of_words().await;
            let (other_dir, unread) = (tempfile::tempdir().unwrap(), "not a copy".to_string());
            let (other, _) = a_device_that_kept_its_sealed_copy(&other_dir).await;
            let anothers = read_recovery_bundle_raw(other.base_dir(), "alice").unwrap().unwrap();
            let sealed = std::fs::read(alice.rt.base_dir().join("users").join("alice").join(VAULT_FILE)).unwrap();
            for (case, words, copy, name) in [
                ("no copy", &alice.first, None, "alice"),
                ("a copy under other words", &alice.first, Some(&anothers), "alice"),
                ("a copy that does not read", &alice.first, Some(&unread), "alice"),
                ("another name", &alice.first, Some(&alice.two.1), "u09b2"),
                ("the words the device has not heard of", &alice.second, Some(&alice.two.1), "alice"),
            ] {
                put(&alice.rt, &alice.one);
                std::fs::write(alice.rt.base_dir().join("users").join("alice").join(VAULT_FILE), &sealed).unwrap();
                let host = a_host_that_serves(&alice.two.0, copy, Some(name)).await;
                let done = alice.is_given(words, &host.line).await.unwrap_or_else(|e| panic!("{case}: {e:#}"));
                assert!(!done.alone, "{case}: the host's log is said not to have come");
                alice.is_in(case, &alice.two.0, words);
            }
        }

        /// **A host that is not reached, or that gives no log of hers for the words, leaves the
        /// recovery to the log and the copy held here.** Nothing answers at the line's address; a
        /// host answers and holds nothing for the words; one answers the claim with a refusal; and
        /// one serves another person's log.
        #[tokio::test]
        async fn a_host_not_reached_leaves_the_recovery_to_the_log_and_copy_held() {
            let alice = Alice::with_two_sets_of_words().await;
            let other_dir = tempfile::tempdir().unwrap();
            let (other, _) = a_device_that_kept_its_sealed_copy(&other_dir).await;
            let kel = kel_store::load_chain(other.base_dir(), "alice").unwrap();
            let anothers = UserResponse::RecoveryMaterial { kel, bundle: None, user_id: Some("alice".into()) };
            let hosts = [
                ("nothing for the words", a_host(&[], UserResponse::Ok).await),
                ("a refusal", a_host(&alice.two.0, UserResponse::Error { message: CLAIM_REFUSAL.into() }).await),
                ("another's log", a_host(&alice.two.0, anothers).await),
            ];
            let nobody = line_of(key(9), ADDR);
            let lines = [("not reached", &nobody)].into_iter().chain(hosts.iter().map(|(case, host)| (*case, &host.line)));
            let sealed = std::fs::read(alice.rt.base_dir().join("users").join("alice").join(VAULT_FILE)).unwrap();
            for (case, line) in lines {
                put(&alice.rt, &alice.two);
                std::fs::write(alice.rt.base_dir().join("users").join("alice").join(VAULT_FILE), &sealed).unwrap();
                let before = alice.rt.recovery_dials.nodes_dialled("alice", Dial::Fetch).len();
                let done = alice.is_given(&alice.first, line).await.unwrap_or_else(|e| panic!("{case}: {e:#}"));
                assert!(alice.rt.recovery_dials.nodes_dialled("alice", Dial::Fetch).len() > before, "{case}: the host was not asked");
                assert!(done.alone && !done.not_taken.is_empty(), "{case}: it is not said that the host gave nothing");
                alice.is_in(case, &alice.two.0, &alice.first);
            }
        }

        /// **A host that admits and never answers does not hold a recovery that can go on without
        /// it.** The host has the request of the ask, and after the install the one of the
        /// admission, and answers neither; only then is the clock moved past the time it is given.
        /// She is in by the log and the copy held here.
        #[tokio::test]
        async fn a_host_that_admits_and_never_answers_leaves_the_recovery_to_the_copy_held() {
            let alice = Alice::with_two_sets_of_words().await;
            let (asked, mut was_asked) = tokio::sync::mpsc::unbounded_channel();
            let host = a_host_serving(
                &alice.two.0,
                kotton_peer::door::PeerDoor::<serde_json::Value, serde_json::Value>::serving(
                    move |_, _| {
                        asked.send(()).unwrap();
                        std::future::pending()
                    },
                    serde_json::Value::String,
                ),
            )
            .await;
            let time_passes = async {
                for _ in 0..2 {
                    was_asked.recv().await.expect("the host is asked");
                    tokio::time::pause();
                    tokio::time::advance(ASK_WITHIN).await;
                    tokio::time::resume();
                }
            };
            let (done, ()) = tokio::join!(alice.is_given(&alice.first, &host.line), time_passes);
            let done = done.expect("the copy held here recovers");
            assert!(done.alone && done.nodes_admitted == 0, "{done:?}");
            alice.is_in("a silent host", &alice.two.0, &alice.first);
            // The ask never ended, and was let go of.
            let [(Dial::Fetch, None), (Dial::Admission, Some(Err(why)))] = &alice.rt.recovery_dials.came("alice")[..] else {
                panic!("{:?}", alice.rt.recovery_dials.came("alice"))
            };
            assert!(why.contains("did not answer within"), "{why}");
        }

        /// **Words the log held here does not answer are refused once the host is asked, and touch
        /// no row.** The host is not reached, or answers that it holds nothing for them, and the
        /// refusal is of that kind, in the one sentence. No node is added for the line, its key is
        /// not on the live allowlist, and a node she paired already under the line's key at another
        /// address is left there. A line that is no line is refused before anything is asked.
        #[tokio::test]
        async fn words_the_held_log_does_not_answer_are_refused_once_the_host_is_asked_and_touch_no_row() {
            let alice = Alice::with_two_sets_of_words().await;
            let files = alice.files();
            let host = a_host(&alice.two.0, UserResponse::Ok).await;
            let (at_the_host, _) = kotton_wire::line::InstanceLine::vault(&host.line).unwrap();
            let fetches = || alice.rt.recovery_dials.nodes_dialled("alice", Dial::Fetch).len();
            let refused = async |line: &str| {
                let before = fetches();
                let e = alice.is_given(NOT_THEIRS, line).await.expect_err("words that prove nothing recovered");
                (stopped_by(&e), e.to_string(), fetches() - before)
            };
            let one = "the line does not name a host that answered for these words; nothing was changed".to_string();
            let nobody = (RecoverStop::NotReached, one.clone(), 1);
            let nothing = (RecoverStop::NothingForTheseWords, one, CLAIM_RUNGS as usize);

            assert_eq!(refused(&line_of(key(9), ADDR)).await, nobody);
            assert_eq!(refused(&host.line).await, nothing);
            assert!(rows(&alice.pool).await.is_empty(), "the node the line added was left");
            assert!(alice.rt.node_set().read().unwrap().is_empty(), "the line's key was left on the allowlist");

            let elsewhere: std::net::SocketAddr = "127.0.0.1:7000".parse().unwrap();
            let set = alice.rt.node_set();
            let (did, hex_key) = (did_of(&at_the_host), hex::encode(at_the_host));
            kotton_peer::daemon::nodes::peer_add(&alice.pool, &set, "alice".into(), "home".into(), did, hex_key, elsewhere).await.unwrap();
            assert_eq!(refused(&host.line).await, nothing);
            let left = rows(&alice.pool).await;
            assert_eq!(left.len(), 1, "{left:?}");
            assert_eq!((left[0].id.as_str(), left[0].addresses[0]), ("home", elsewhere), "the row was re-addressed: {left:?}");

            let (_, said, asked) = refused("no line at all").await;
            assert!(said.ends_with("nothing was changed") && asked == 0, "{said}");
            assert!(kotton_peer::daemon::drives::list(&alice.pool, "alice").await.unwrap().is_empty(), "a refusal recorded a drive");
            assert!(alice.files() == files, "a file changed");
        }

        /// **Logs that part are refused with the copy held**, and so are words the host's longer
        /// log has retired: the host is asked so that neither is rotated here. Her files are as
        /// they were and no row is left.
        #[tokio::test]
        async fn logs_that_part_are_refused_with_the_copy_held() {
            let alice = Alice::with_two_sets_of_words().await;
            let seed = try_mnemonic_to_seed32(&alice.first).unwrap();
            let onto = ed25519_dalek::SigningKey::from_bytes(&[5; 32]);
            let rotation = kotton_crypto::kel_verify::rotation_by_phrase(&alice.two.0, &seed, &onto, 0).unwrap();
            let retired = [&alice.two.0[..], &[rotation]].concat();
            let files = alice.files();
            // Known to the host by the log that answers them, as a claim is, and served the other.
            let serves = |kel: &Vec<KelEvent>| UserResponse::RecoveryMaterial { kel: kel.clone(), bundle: None, user_id: None };
            for (case, words, served, says, kind) in [
                ("parted", &alice.first, &alice.parted.0, "part, so neither was taken", RecoverStop::Failed),
                ("retired", &alice.second, &retired, "not an authority", RecoverStop::NothingForTheseWords),
            ] {
                let host = a_host(&alice.two.0, serves(served)).await;
                let e = alice.is_given(words, &host.line).await.expect_err(case);
                let said = e.to_string();
                assert!(said.contains(says) && said.ends_with("nothing was changed"), "{case}: {said}");
                assert!(said.starts_with("the host the line names"), "{case}: {said}");
                assert_eq!(stopped_by(&e), kind, "{case}");
                assert!(alice.files() == files && rows(&alice.pool).await.is_empty(), "{case}: something changed");
            }
        }
    }

    /// **What is said of a node that did not take a recovery is what is known of it**: it is
    /// called a host where it is one, a sync is named for a vault alone, and it was not reached
    /// only where that is so.
    #[test]
    fn a_node_that_did_not_take_a_recovery_is_said_as_it_is() {
        assert_eq!(
            did_not_take("vault", true, true),
            "The host 'vault' did not take the recovery: it was not reached. Nothing is lost, and this device \
             offers it the recovery again the next time it reaches it; `kotton sync` does it now. Do not recover again for this."
        );
        let other = did_not_take("laptop", false, false);
        assert!(other.starts_with("'laptop' did not take the recovery. "), "{other}");
        assert!(!other.contains("host") && !other.contains("reached.") && !other.contains("sync"), "{other}");
    }

    /// **The local section's source names no connection.** `recover_local.rs`, its cases
    /// included, names no dialer, no connect, no sealed verb, and neither of the calls that
    /// dial, so the local section can dial no node whichever way it would. The case is here,
    /// beside the calls that dial, so the file it reads holds none of the words it looks for.
    #[test]
    fn the_local_sections_source_names_no_connection() {
        let lower = include_str!("recover_local.rs").to_lowercase();
        for word in ["dialer", ".connect(", "send_sealed", "fetch_material", "admit_at"] {
            assert!(!lower.contains(word), "the local section names `{word}`");
        }
    }

    /// **A fetch writes nothing the person's lock orders.** On a device that holds alice's key
    /// log, `fetch` answers with her key log, recovery copy, sealed copy, lock policy and the
    /// device's registry byte for byte as they were, and custody and the store beneath it
    /// answering what they answered for her; it is handed no host to install a store in. The
    /// node the line names is paired. Nothing answers there; the fetch that is served
    /// a key log and carries it is held to writing nothing by the suite's recovery onto a
    /// fresh device (`vault::recovering_on_a_fresh_device_seals_under_the_passphrase_chosen_there`),
    /// where a key log the fetch saved would refuse the local section.
    #[tokio::test]
    async fn a_fetch_writes_nothing_the_lock_orders() {
        use kotton_sys::secret::SecretsStore as _;
        let temp = tempfile::tempdir().unwrap();
        let platform = Arc::new(kotton_secret::MemorySecrets::new());
        let rt = DeviceRuntime::new_with_secrets(temp.path().to_path_buf(), crate::config::RuntimeConfig::default(), platform.clone())
            .await
            .unwrap();
        create_user(&rt, "alice", OLD_PASSPHRASE).await.unwrap();
        let phrase = add_recovery_phrase(rt.base_dir(), rt.secrets(), "alice").await.unwrap();
        let dir = rt.base_dir().join("users").join("alice");
        let files = [
            dir.join("identity").join("kel.json"),
            kotton_identity::provisioning::recovery_bundle_path(rt.base_dir(), "alice"),
            dir.join(VAULT_FILE),
            rt.base_dir().join("system").join("users.json"),
        ];
        let read = |files: &[std::path::PathBuf]| files.iter().map(|f| std::fs::read(f).unwrap()).collect::<Vec<_>>();
        let policy = || format!("{:?}", lock_policy::load(rt.base_dir(), "alice").unwrap());
        let labels = [
            kdf_labels::master_secret_keychain_key("alice"),
            kdf_labels::identity_signing_key("alice"),
            kdf_labels::operational_cek("alice"),
            kdf_labels::seed32_keychain_key("alice"),
        ];
        let answered = || {
            let custody: Vec<_> = labels.iter().map(|l| rt.custody().held(l)).collect();
            let on_the_platform: Vec<_> = labels.iter().map(|l| platform.get_secret(l).unwrap()).collect();
            (custody, on_the_platform, rt.device_public_key("alice").map(|k| *k.as_bytes()))
        };
        let (bytes, policy_before, answered_before) = (read(&files), policy(), answered());
        assert!(answered_before.0[1].is_some(), "the premise: custody holds her identity key");
        let pool = agent_db().await;

        let fetched = fetch(&rt, &pool, "alice", &phrase, NEW_PASSPHRASE, &line_of(key(9), ADDR)).await;
        let fetched = fetched.expect("the fetch answers");

        assert!(read(&files) == bytes, "the fetch wrote a file the lock orders");
        assert_eq!(policy(), policy_before, "the fetch changed her lock policy");
        assert!(answered() == answered_before, "custody or the store beneath it answers otherwise after the fetch");
        assert!(fetched.material.is_none(), "the premise: nothing was served");
        let left = rows(&pool).await;
        assert_eq!(left.len(), 1, "{left:?}");
        assert_eq!((left[0].public_key, left[0].addresses[0]), (key(9), ADDR.parse().unwrap()), "{left:?}");
    }

    /// Five BIP-39 words, above the bar `create_user` holds a credential to.
    pub(in crate::users) const OLD_PASSPHRASE: &str = "canyon-orbit-velvet-fish-hospital";
    /// The passphrase chosen for this device at the recovery.
    pub(in crate::users) const NEW_PASSPHRASE: &str = "abandon-ability-able-about-above";

    pub(in crate::users) struct NobodyResident;
    #[async_trait::async_trait]
    impl Residency for NobodyResident {
        async fn install(&self, _: &str, _: Arc<UserStore>) -> std::io::Result<()> {
            Ok(())
        }
        async fn reload_and_install(
            &self,
            runtime: &DeviceRuntime,
            user_id: &str,
            first: crate::users::residency::First<'_>,
        ) -> std::io::Result<crate::users::residency::Arrived> {
            first()?;
            let store = runtime.reload_user_runtime(user_id).await.map_err(std::io::Error::other)?;
            Ok(crate::users::residency::Arrived { store, first_drive: None })
        }
        fn get(&self, _: &str) -> Option<Arc<UserStore>> {
            None
        }
    }

    pub(in crate::users) async fn a_device_that_kept_its_sealed_copy(temp: &tempfile::TempDir) -> (DeviceRuntime, String) {
        let rt = DeviceRuntime::new_with_secrets(
            temp.path().to_path_buf(),
            crate::config::RuntimeConfig::default(),
            Arc::new(kotton_secret::MemorySecrets::new()),
        )
        .await
        .unwrap();
        create_user(&rt, "alice", OLD_PASSPHRASE).await.unwrap();
        let phrase = add_recovery_phrase(rt.base_dir(), rt.secrets(), "alice").await.unwrap();
        (rt, phrase)
    }

    /// **A recovery that ends before its rotation keeps no key.** Words that prove nothing are
    /// refused after the recovery made the key its dials prove and before its rotation: the
    /// key that reads for the person is the one they held before.
    #[tokio::test]
    async fn a_recovery_that_ends_before_its_rotation_keeps_no_key() {
        let temp = tempfile::tempdir().unwrap();
        let (rt, _phrase) = a_device_that_kept_its_sealed_copy(&temp).await;
        let before = rt.device_public_key("alice").expect("the premise: her key from the create");
        let pool = agent_db().await;
        assert!(proved(&rt, &pool, NOT_THEIRS).await.is_err(), "words that prove nothing recovered");
        assert_eq!(rt.device_public_key("alice"), Some(before), "a recovery that ended before its rotation kept its key");
    }

    /// **A recovery where the person stood leaves one standing**, under the key it made, and
    /// **the store beneath custody holds no device key of theirs**: the key is in their
    /// sealed copy and in memory custody alone.
    #[tokio::test]
    async fn a_recovery_where_the_person_stood_leaves_one_standing_and_no_key_beneath_custody() {
        let temp = tempfile::tempdir().unwrap();
        let platform = Arc::new(kotton_secret::MemorySecrets::new());
        let rt = DeviceRuntime::new_with_secrets(temp.path().to_path_buf(), crate::config::RuntimeConfig::default(), platform.clone())
            .await
            .unwrap();
        create_user(&rt, "alice", OLD_PASSPHRASE).await.unwrap();
        let phrase = add_recovery_phrase(rt.base_dir(), rt.secrets(), "alice").await.unwrap();
        rt.reachability.holds_people();
        assert!(rt.person_registers("alice").unwrap(), "the premise: she stands");
        let before = rt.person_standing("alice").unwrap().public;
        let pool = agent_db().await;

        proved(&rt, &pool, &phrase).await.unwrap();
        assert!(rt.person_registers("alice").unwrap(), "she stands after the recovery");

        let after = rt.device_public_key("alice").expect("the recovery's key reads");
        assert_ne!(*after.as_bytes(), before, "the premise: the recovery made another key");
        let log = kotton_identity::kel_store::load_chain(rt.base_dir(), "alice").unwrap();
        let did = kotton_wire::did::Did::parse(&log[0].aid.to_string()).unwrap();
        let grant = kotton_wire::GrantEnvelope {
            id: "a grant".into(),
            issuer_did: did.clone(),
            subject_did: did,
            node_did: None,
            grants: vec![],
            issued_at: 0,
            expires_at: None,
            app_id: Some("com.example.notes".into()),
            issuer_signature: String::new(),
            log_event: None,
        };
        let grant = rt.sign_app_grant_for("alice", grant).expect("the recovered device signs a grant to an app");
        assert!(kotton_crypto::app_grant::verify(&grant, &after), "and signs it by the recovery's key");
        assert_eq!(rt.reachability.standing_keys(), vec![*after.as_bytes()], "one standing is left, under the key the recovery made");
        assert_eq!(kotton_sys::SecretsStore::get_secret(&*platform, "kotton:device_key:alice").unwrap(), None, "beneath custody");
    }

    /// **A recovery brings a copy behind the key log up to date.** Alice's copy seals an
    /// identity key her key log does not install: an unlock opens her from it, and her held
    /// key is not the one the log installs. After the recovery it is.
    #[tokio::test]
    async fn a_recovery_brings_a_copy_behind_the_key_log_up_to_date() {
        let temp = tempfile::tempdir().unwrap();
        let (rt, phrase) = a_device_that_kept_its_sealed_copy(&temp).await;
        let live = open_vault_under(&rt, "alice", OLD_PASSPHRASE).unwrap();
        let stale = kotton_identity::provisioning::ThreeRoots {
            master_secret: live.master_secret,
            identity_key: [9u8; 32],
            cek: live.cek,
        };
        kotton_identity::provisioning::seal_copy_for_cases(&rt, "alice", OLD_PASSPHRASE, &stale).unwrap();
        assert!(rt.custody().lock_identity("alice"));
        let current = || kotton_identity::provisioning::held_key_log_installs(&rt, "alice").map(|said| said.unwrap());

        rt.unlock_with_pin("alice", OLD_PASSPHRASE).await.expect("the unlock opens her from the copy");
        assert_eq!(current(), Some(false), "the premise: her copy is behind her key log");

        let pool = agent_db().await;
        proved(&rt, &pool, &phrase).await.unwrap();
        assert_eq!(current(), Some(true), "after the recovery the copy is the one her key log installs");
    }

    /// **After a recovery the recovery copies open under the words used and the words the log
    /// committed before them, and under none it committed after.** Three sets of words have a
    /// copy, and the second recovers.
    #[tokio::test]
    async fn after_a_recovery_the_recovery_copies_open_under_the_words_the_log_answers() {
        let temp = tempfile::tempdir().unwrap();
        let (rt, first) = a_device_that_kept_its_sealed_copy(&temp).await;
        let second = add_recovery_phrase(rt.base_dir(), rt.secrets(), "alice").await.unwrap();
        let third = add_recovery_phrase(rt.base_dir(), rt.secrets(), "alice").await.unwrap();
        let opens = |phrase: &str| {
            let seed = try_mnemonic_to_seed32(phrase).unwrap();
            kotton_identity::provisioning::read_recovery_bundle(rt.base_dir(), "alice", &seed).unwrap().is_some()
        };
        assert_eq!([&first, &second, &third].map(|w| opens(w)), [true; 3], "the premise");
        let pool = agent_db().await;
        proved(&rt, &pool, &second).await.unwrap();
        assert_eq!([&first, &second, &third].map(|w| opens(w)), [true, true, false]);
    }

    /// **A recovery where the device held the person keeps the key it retires.**
    /// On a device that kept alice's sealed copy with her unlock open, the key
    /// held before the recovery is among the retired keys the recovered key opens.
    #[tokio::test]
    async fn a_recovery_where_the_device_held_the_person_keeps_the_key_it_retires() {
        let temp = tempfile::tempdir().unwrap();
        let (rt, phrase) = a_device_that_kept_its_sealed_copy(&temp).await;
        let label = kdf_labels::identity_signing_key("alice");
        let (before, _) = rt.custody().held(&label).expect("the premise: her unlock is open");
        let pool = agent_db().await;

        proved(&rt, &pool, &phrase).await.unwrap();

        let (after, _) = rt.custody().held(&label).expect("the recovered key is held");
        assert_ne!(after, before, "the premise: the recovery rotated");
        let kept = kotton_identity::retired_keys::open(rt.base_dir(), "alice", &key_being_retired(&after).unwrap()).unwrap();
        assert!(
            kept.iter().any(|key| hex::encode(key.to_bytes()) == before),
            "the key held before the recovery is kept"
        );
    }

    pub(in crate::users) async fn agent_db() -> Arc<SqlitePool> {
        let pool = Arc::new(SqlitePool::connect("sqlite::memory:").await.unwrap());
        crate::db::MIGRATOR.run(pool.as_ref()).await.unwrap();
        pool
    }

    /// **A device that kept its sealed copy is sealed again, in the same act, under
    /// the passphrase chosen for it.** The copy under the old passphrase, and a staged
    /// one beside it, seal the key the recovery replaced. When `recover` answers, the
    /// copy on disk opens under the new passphrase to this device's key and under the
    /// old one to nothing, no staged copy is left, the old passphrase is refused as
    /// wrong, and `Recovered` says a copy was replaced. A second recovery on the same
    /// device finds none of the old kind and says so.
    #[tokio::test]
    async fn recovering_where_a_sealed_copy_was_kept_reseals_under_the_new_passphrase() {
        let temp = tempfile::tempdir().unwrap();
        let (rt, phrase) = a_device_that_kept_its_sealed_copy(&temp).await;
        let dir = rt.base_dir().join("users").join("alice");
        let (sealed, staged) = (dir.join(VAULT_FILE), dir.join(STAGED_VAULT_FILE));
        stage_rotated_vault(&rt, "alice", OLD_PASSPHRASE, &[9u8; 32]).unwrap();
        assert!(sealed.exists() && staged.exists(), "the premise: this device kept sealed copies");
        let pool = agent_db().await;

        let done = proved(&rt, &pool, &phrase).await.unwrap();

        assert!(done.sealed_copy_removed, "the replacement is reported");
        assert!(!staged.exists(), "the staged copy is gone");
        let device_key = *rt.device_public_key("alice").expect("the person's device key, kept by the recovery").as_bytes();
        assert_ne!(device_key, rt.machine_key_bytes(), "the recovery made the person a key of their own");
        assert_eq!(done.new_key_hex, hex::encode(device_key), "the identity signs with the person's device key");
        let opened = open_vault_under(&rt, "alice", NEW_PASSPHRASE).expect("the copy opens under the new passphrase");
        assert_eq!(
            ed25519_dalek::SigningKey::from_bytes(&opened.identity_key).verifying_key().to_bytes(),
            device_key,
            "the copy seals the recovered key"
        );
        assert!(open_vault_under(&rt, "alice", OLD_PASSPHRASE).is_err(), "the old passphrase opens a copy");
        let sessions: kotton_session::service::tokens::SessionMap = Default::default();
        assert!(
            matches!(
                lock_policy::try_unlock_with_pin(rt.base_dir(), "alice", OLD_PASSPHRASE, &sessions),
                Ok(PinAttempt::Wrong { .. })
            ),
            "the old passphrase is not refused as wrong"
        );
        assert!(sessions.read().unwrap().is_empty(), "the old passphrase opened a session");

        let again = proved(&rt, &pool, &phrase).await.unwrap();
        assert!(again.sealed_copy_removed, "the copy under the first recovery's passphrase is replaced too");
    }

    /// A passphrase below the bar, and a line that is not a vault's, are refused
    /// before anything happens: no node added, no rotation, and the sealed copy and
    /// the old passphrase are as they were.
    #[tokio::test]
    async fn a_weak_passphrase_or_a_line_that_is_no_vaults_is_refused_before_the_recovery_begins() {
        let temp = tempfile::tempdir().unwrap();
        let (rt, phrase) = a_device_that_kept_its_sealed_copy(&temp).await;
        let sealed = rt.base_dir().join("users").join("alice").join(VAULT_FILE);
        let (chain_before, copy_before) =
            (kel_store::load_chain(rt.base_dir(), "alice").unwrap().len(), std::fs::read(&sealed).unwrap());
        let pool = agent_db().await;

        let relay = InstanceLine::new(OperatedService::Relay, "http://127.0.0.1:7700", key(9)).unwrap().to_text();
        for (passphrase, line) in [("hunter2", line_of(key(9), ADDR)), (NEW_PASSPHRASE, relay)] {
            let refused = recover(&rt, &NobodyResident, &pool, "alice", &phrase, passphrase, &line).await;
            let e = refused.expect_err("a weak passphrase or a relay's line recovered");
            assert!(e.to_string().contains("nothing was changed"), "{e}");
        }
        assert_eq!(kel_store::load_chain(rt.base_dir(), "alice").unwrap().len(), chain_before, "a rotation was appended");
        assert_eq!(std::fs::read(&sealed).unwrap(), copy_before, "the sealed copy changed");
        assert!(open_vault_under(&rt, "alice", OLD_PASSPHRASE).is_ok(), "the old passphrase no longer opens its copy");
        assert!(rows(&pool).await.is_empty(), "a refusal before the recovery added a node");
    }

    /// **A line whose key is one of the person's own devices is refused before
    /// anything, and the device is not relabelled.** A drive is a vault; a row
    /// paired as `full` is the person's device, and recovery does not make it a
    /// sync target. The right words do not change that.
    #[tokio::test]
    async fn a_line_naming_a_device_of_the_persons_is_refused_and_the_row_kept() {
        let temp = tempfile::tempdir().unwrap();
        let (rt, phrase) = a_device_that_kept_its_sealed_copy(&temp).await;
        let pool = agent_db().await;
        kotton_peer::daemon::db::insert_paired_node(&pool, "laptop", "alice", &kotton_crypto::ed25519::VerifyingKey::from_bytes(&key(6)).unwrap(), "[]", 0, Some("full"))
            .await
            .unwrap();
        let chain_before = kel_store::load_chain(rt.base_dir(), "alice").unwrap().len();

        // On the device as it is, and as one that joined, which keeps no copy and would ask.
        for joined in [false, true] {
            if joined {
                std::fs::remove_file(kotton_identity::provisioning::recovery_bundle_path(rt.base_dir(), "alice")).unwrap();
            }
            let refused = recover(&rt, &NobodyResident, &pool, "alice", &phrase, NEW_PASSPHRASE, &line_of(key(6), ADDR)).await;
            let e = refused.expect_err("a device's key recovered as a vault");
            assert!(e.to_string().contains("not as a vault") && e.to_string().contains("nothing was changed"), "{e}");
            assert!(rt.recovery_dials.came("alice").is_empty(), "the device was dialled as a vault");
        }
        // Words her log does not commit are answered one sentence, whatever the line's key is here.
        let one = "the line does not name a host that answered for these words; nothing was changed";
        for (what, line) in [("her device", line_of(key(6), ADDR)), ("no node of hers", line_of(key(9), "127.0.0.1:1"))] {
            let refused = recover(&rt, &NobodyResident, &pool, "alice", NOT_THEIRS, NEW_PASSPHRASE, &line).await;
            assert_eq!(refused.expect_err(what).to_string(), one, "{what}");
        }
        let row = &rows(&pool).await[0];
        assert_eq!((row.id.as_str(), row.posture.as_deref()), ("laptop", Some("full")));
        assert!(row.addresses.is_empty(), "the device was re-addressed to the line's address");
        assert_eq!(kel_store::load_chain(rt.base_dir(), "alice").unwrap().len(), chain_before, "a rotation was appended");
    }

    /// **A row that stands by its bytes is re-addressed, under its DID as stored,
    /// whatever that DID is** (kottonllc/kotton#597, 5B). Three rows hold the keys
    /// of three lines, each paired somewhere other than its line's address: one
    /// under another spelling of its key's `did:key`, one under a DID of another
    /// method, one with no address at all. A recovery's fetch with each line and the
    /// right words, withdrawn as a door withdraws it, re-addresses the row, and
    /// afterwards the key is held by exactly one row, under the DID it was stored
    /// under, at the line's address, with its label and posture kept; no row is
    /// added, and the key is on the live allowlist.
    #[tokio::test]
    async fn a_row_under_any_did_beside_the_lines_key_is_re_addressed_as_it_stands() {
        let temp = tempfile::tempdir().unwrap();
        let (rt, phrase) = a_device_that_kept_its_sealed_copy(&temp).await;
        let pool = agent_db().await;
        let elsewhere = serde_json::to_string(&["127.0.0.1:7000".parse::<std::net::SocketAddr>().unwrap()]).unwrap();
        let stood = [
            ("spelled", kotton_crypto::DidKeyMethod::spelled_otherwise(&key(21)).to_string(), key(21), elsewhere.as_str(), Some("blind-storage")),
            ("web", "did:web:vault.example".to_string(), key(22), elsewhere.as_str(), None),
            ("addressless", did_of(&key(23)), key(23), "[]", Some("blind-storage")),
        ];
        for (label, did, k, addresses, posture) in &stood {
            kotton_peer::daemon::db::seed_paired_node_as_stored(&pool, label, "alice", did, k, addresses, 0, *posture)
                .await
                .unwrap();
        }

        for (label, did, k, _, posture) in &stood {
            let fetched = fetch(&rt, &pool, "alice", &phrase, NEW_PASSPHRASE, &line_of(*k, ADDR)).await;
            let said = withdraw(&rt, &pool, fetched.expect("the fetch")).await;
            assert!(said.contains("re-address") || said.contains("line's address"), "{label}: the withdrawal says: {said}");

            let all = rows(&pool).await;
            assert_eq!(all.len(), stood.len(), "{label}: a row was added or removed: {all:?}");
            let held: Vec<_> = all.iter().filter(|n| n.public_key == *k).collect();
            assert_eq!(held.len(), 1, "{label}: {held:?}");
            let n = held[0];
            assert_eq!(n.device_did.to_string(), *did, "{label}: the DID stored was changed");
            assert_eq!(n.id, *label, "{label}: the label was changed");
            assert_eq!(n.posture.as_deref(), *posture, "{label}: the posture was changed");
            assert_eq!(n.addresses, vec![ADDR.parse::<std::net::SocketAddr>().unwrap()], "{label}: not at the line's address");
            assert!(
                rt.node_set().read().unwrap().contains(&kotton_crypto::ed25519::VerifyingKey::from_bytes(k).unwrap()),
                "{label}: the key is not on the live allowlist"
            );
        }
        assert!(kotton_peer::daemon::drives::list(&pool, "alice").await.unwrap().is_empty(), "a refusal recorded a drive");
    }

    /// **A line under bytes the Ed25519 rule refuses changes nothing**
    /// (kottonllc/kotton#597, 31A), for every vector in `kotton_ed25519::refused`
    /// and the right words: where no row holds the bytes, where a row holds them
    /// at another address, and where a row holds them at the line's address. The
    /// line's key is put to the rule before any row is read, so each is refused
    /// saying nothing was changed: the rows are as they were, nothing is
    /// admitted, no rotation is appended and the sealed copy is untouched.
    #[tokio::test]
    async fn a_line_under_bytes_the_rule_refuses_changes_nothing() {
        let temp = tempfile::tempdir().unwrap();
        let (rt, phrase) = a_device_that_kept_its_sealed_copy(&temp).await;
        let sealed = rt.base_dir().join("users").join("alice").join(VAULT_FILE);
        let (chain_before, copy_before) =
            (kel_store::load_chain(rt.base_dir(), "alice").unwrap().len(), std::fs::read(&sealed).unwrap());
        let elsewhere = serde_json::to_string(&["127.0.0.1:7000".parse::<std::net::SocketAddr>().unwrap()]).unwrap();
        let at_the_line = serde_json::to_string(&[ADDR.parse::<std::net::SocketAddr>().unwrap()]).unwrap();
        for (name, bytes) in kotton_crypto::ed25519::refused_keys() {
            for (case, stored) in [("no row", None), ("a row elsewhere", Some(&elsewhere)), ("a row at the line's address", Some(&at_the_line))] {
                let pool = agent_db().await;
                if let Some(addresses) = stored {
                    let did = kotton_crypto::DidKeyMethod::spelled_over(&bytes).to_string();
                    kotton_peer::daemon::db::seed_paired_node_as_stored(&pool, "vault", "alice", &did, &bytes, addresses, 5, Some("blind-storage"))
                        .await
                        .unwrap();
                }
                let before = format!("{:?}", rows(&pool).await);

                let refused = recover(&rt, &NobodyResident, &pool, "alice", &phrase, NEW_PASSPHRASE, &line_of(bytes, ADDR)).await;
                let e = refused.expect_err("a line under refused bytes recovered");
                assert!(e.to_string().contains("nothing was changed"), "{name}, {case}: {e:#}");
                assert_eq!(format!("{:?}", rows(&pool).await), before, "{name}, {case}: a row changed");
                assert!(kotton_peer::daemon::drives::list(&pool, "alice").await.unwrap().is_empty(), "{name}, {case}: a drive was recorded");
                assert!(rt.node_set().read().unwrap().is_empty(), "{name}, {case}: something was admitted");
                assert_eq!(kel_store::load_chain(rt.base_dir(), "alice").unwrap().len(), chain_before, "{name}, {case}: a rotation was appended");
                assert_eq!(std::fs::read(&sealed).unwrap(), copy_before, "{name}, {case}: the sealed copy changed");
            }
        }
    }

    /// **Where two rows hold the line's key, the row re-addressed is the row the
    /// drive is reached through** (kottonllc/kotton#597, 31A;
    /// kottonllc/kotton#622). Two rows of the person's hold the vault's key, as
    /// only an earlier build can have stored them: the more recently paired
    /// under the higher DID and at another address, the other at the line's
    /// address, so the row read, the row re-addressed and the drive's node would
    /// differ if any were found otherwise. The right words recover; afterwards
    /// the row the one function gave is at the line's address, its label and
    /// DID as they were, the drive is recorded and reached through it, and the
    /// other row is as it was.
    #[tokio::test]
    async fn of_two_rows_for_the_lines_key_the_row_re_addressed_is_the_drives() {
        let temp = tempfile::tempdir().unwrap();
        let (rt, phrase) = a_device_that_kept_its_sealed_copy(&temp).await;
        let pool = agent_db().await;
        let k = key(24);
        let (a, b) = (did_of(&k), kotton_crypto::DidKeyMethod::spelled_otherwise(&k).to_string());
        let (low, high) = if a < b { (a, b) } else { (b, a) };
        let elsewhere = serde_json::to_string(&["127.0.0.1:7000".parse::<std::net::SocketAddr>().unwrap()]).unwrap();
        let at_the_line = serde_json::to_string(&[ADDR.parse::<std::net::SocketAddr>().unwrap()]).unwrap();
        kotton_peer::daemon::db::seed_paired_node_as_stored(&pool, "home", "alice", &high, &k, &elsewhere, 200, Some("blind-storage")).await.unwrap();
        kotton_peer::daemon::db::seed_paired_node_as_stored(&pool, "home-before", "alice", &low, &k, &at_the_line, 100, Some("blind-storage")).await.unwrap();
        let other_before = kotton_peer::daemon::db::get_paired_node(&pool, "alice", &low).await.unwrap().unwrap();

        let done = recover(&rt, &NobodyResident, &pool, "alice", &phrase, NEW_PASSPHRASE, &line_of(k, ADDR)).await.unwrap();
        assert_eq!(done.drive_not_recorded, None);

        let readdressed = kotton_peer::daemon::db::get_paired_node(&pool, "alice", &high).await.unwrap().unwrap();
        assert_eq!(readdressed.id, "home");
        assert_eq!(readdressed.addresses, vec![ADDR.parse::<std::net::SocketAddr>().unwrap()], "the row the key is reached through was not re-addressed");
        let drives = kotton_peer::daemon::drives::list(&pool, "alice").await.unwrap();
        assert_eq!(drives.len(), 1, "{drives:?}");
        assert_eq!(drives[0].node.device_did.to_string(), high, "the drive is reached through a row other than the one re-addressed");
        assert_eq!(drives[0].node.id, "home");
        let other = kotton_peer::daemon::db::get_paired_node(&pool, "alice", &low).await.unwrap().unwrap();
        assert_eq!(format!("{other:?}"), format!("{other_before:?}"), "the other row changed");
        assert_eq!(rows(&pool).await.len(), 2, "a row was added or removed");
    }

    /// **A node's `Error` to the recovery fetch, before and after the
    /// rotation, is printed as data and to the bound, and an answer not asked
    /// for by its name and no field** (how another node's text is printed; how
    /// an answer not asked for is said).
    #[test]
    fn a_nodes_refusal_of_the_recovery_fetch_is_printed_as_data_and_to_the_bound() {
        use kotton_wire::kel::{Aid, Authorization, EventKind, KeyState};
        use kotton_wire::note::{quoted_cut, MAX_SAID_CHARS};
        let rotation = KelEvent {
            aid: Aid("aid".into()),
            seq: 1,
            prev_event_digest: None,
            kind: EventKind::RotationMnemonic,
            key_state: KeyState { group_key: [1; 32], threshold: 1, participants: 1 },
            recovery_commitment: [2; 32],
            recovery_set: Vec::new(),
            authorization: Authorization::Quorum { sig: Vec::new() },
            contest_window: None,
        };
        let long = "n".repeat(MAX_SAID_CHARS + 3);
        for text in ["no `history`\nhere", long.as_str()] {
            let refused = || UserResponse::Error { message: text.to_string() };
            let fetched = material_in("vault", Some("alice"), refused()).map(drop).expect_err("an `Error` gave material").to_string();
            assert_eq!(fetched, format!("vault: the node answered: {}", quoted_cut(text)));
            let admitted = rotation_recorded(refused(), &rotation).expect_err("an `Error` admitted").to_string();
            assert_eq!(admitted, format!("the node answered: {}", quoted_cut(text)));
            for said in [&fetched, &admitted] {
                assert!(!said.contains('\n') && !said.contains(text), "{said}");
            }
        }
        let fetched = material_in("vault", Some("alice"), UserResponse::Error { message: "no `history`\nhere".into() }).map(drop).unwrap_err();
        assert_eq!(fetched.to_string(), "vault: the node answered: `no \\u{60}history\\u{60}\\nhere`");
        let unasked = || UserResponse::VaultFull { held: 17, quota: 9 };
        assert_eq!(material_in("vault", Some("alice"), unasked()).map(drop).unwrap_err().to_string(), "vault: the node answered `VaultFull`");
        assert_eq!(rotation_recorded(unasked(), &rotation).unwrap_err().to_string(), "the node answered `VaultFull`");
        let stands = UserResponse::RecoveryMaterial { kel: vec![rotation.clone()], bundle: None, user_id: None };
        assert!(rotation_recorded(stands, &rotation).is_ok());
    }

    /// **A host's name for the person is taken only with a copy the words open, and only as a
    /// name.** From an answer whose copy is sealed for other words nothing is taken, its name
    /// not said; a name that is no user id is refused; and an answer that says none, or an
    /// older host's refusal of a fetch that names nobody, is the refusal a name is asked for on.
    #[tokio::test]
    async fn a_hosts_name_is_taken_only_with_a_copy_the_words_open_and_only_as_a_name() {
        let (temp, others) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (rt, phrase) = a_device_that_kept_its_sealed_copy(&temp).await;
        let (other, _) = a_device_that_kept_its_sealed_copy(&others).await;
        let seed32 = Zeroizing::new(try_mnemonic_to_seed32(&phrase).unwrap());
        let log = kel_store::load_chain(rt.base_dir(), "alice").unwrap();
        let copy_of = |rt: &DeviceRuntime| read_recovery_bundle_raw(rt.base_dir(), "alice").unwrap().expect("a copy");
        let answered = |copy: String, user_id: Option<&str>| {
            let user_id = user_id.map(str::to_owned);
            let answer = UserResponse::RecoveryMaterial { kel: log.clone(), bundle: Some(copy), user_id };
            named_by_the_answer(material_in("vault", None, answer).unwrap(), &seed32)
        };
        let refused = |copy, user_id| answered(copy, user_id).map(drop).expect_err("a name was taken").to_string();

        assert_eq!(answered(copy_of(&rt), Some("u09b2")).unwrap().0, "u09b2");
        let why = refused(copy_of(&other), Some("u09b2"));
        assert!(why.contains("that these words open; nothing was changed") && !why.contains("u09b2"), "{why}");
        for bad in ["Ana", "", "..", "a/b", "nul", "a\nb"] {
            let why = refused(copy_of(&rt), Some(bad));
            assert!(why.contains("a name this device cannot use") && why.ends_with("nothing was changed"), "{bad:?}: {why}");
        }
        assert_eq!(refused(copy_of(&rt), None), RECOVERY_NEEDS_THE_NAME);
        let kind = |copy, user_id| stopped_by(&answered(copy, user_id).map(drop).unwrap_err());
        assert_eq!(kind(copy_of(&other), Some("u09b2")), RecoverStop::NothingForTheseWords);
        assert_eq!(kind(copy_of(&rt), None), RecoverStop::HostSaysNoName);
        assert_eq!(kind("not a copy".into(), Some("u09b2")), RecoverStop::Failed, "a copy that does not read");
        let older = |named| material_in("vault", named, UserResponse::Error { message: CLAIM_REFUSAL.into() }).map(drop).unwrap_err().to_string();
        assert_eq!(older(None), RECOVERY_NEEDS_THE_NAME);
        assert_ne!(older(Some("alice")), RECOVERY_NEEDS_THE_NAME);
    }

    /// The vault is added as `vault`, or beside a `vault` already there under its key.
    #[test]
    fn the_vault_is_added_as_vault_unless_that_label_is_taken() {
        assert_eq!(label_for(&[], &key(9)), "vault");
        let taken = PairedNode {
            id: "vault".to_string(),
            device_did: kotton_wire::did::Did::new("key", "z6MktGLn5v9bCrdxWgRojExample"),
            public_key: key(4),
            paired_at: 0,
            addresses: vec![],
            relay_url: None,
            posture: None,
        };
        assert_eq!(label_for(&[taken], &key(9)), format!("vault-{}", &hex::encode(key(9))[..8]));
    }

    /// Twenty-four words of the list, with the checksum right, that are no
    /// authority in alice's log.
    const NOT_THEIRS: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                              abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                              abandon abandon abandon art";
    /// Where the test lines say their vault is: nothing listens there, and nothing
    /// here dials it.
    pub(in crate::users) const ADDR: &str = "127.0.0.1:9";

    pub(in crate::users) fn key(seed: u8) -> [u8; 32] {
        ed25519_dalek::SigningKey::from_bytes(&[seed; 32]).verifying_key().to_bytes()
    }

    fn did_of(key: &[u8; 32]) -> String {
        kotton_crypto::DidKeyMethod::from_public_key_bytes(key).unwrap().to_string()
    }

    pub(in crate::users) fn line_of(key: [u8; 32], addr: &str) -> String {
        InstanceLine::new(OperatedService::Vault, addr, key).unwrap().to_text()
    }

    pub(in crate::users) async fn rows(pool: &Arc<SqlitePool>) -> Vec<PairedNode> {
        kotton_peer::daemon::db::list_paired_nodes(pool, "alice").await.unwrap()
    }

    /// Steps 1 to 5 alone, by the three calls, for a device that holds the log and pairs no
    /// node: what the sealing tests are about, with no vault to add or record.
    async fn proved(rt: &DeviceRuntime, pool: &Arc<SqlitePool>, phrase: &str) -> Result<Recovered> {
        let asked = what_was_asked(rt, Some("alice"), phrase, NEW_PASSPHRASE)?;
        let fetched = gather(rt, pool, "alice", phrase, NEW_PASSPHRASE, asked, None).await?;
        let installed = install(rt, &NobodyResident, &crate::users::residency::NoSessions, &crate::users::residency::NoClaims, pool, fetched).await?;
        Ok(admit(rt, installed).await)
    }

    /// A recovery's three calls one after the other, with no lock: for the cases about what
    /// a whole recovery leaves. No door calls them so; the `Recover` door takes the person's
    /// lock between them.
    async fn recover(
        rt: &DeviceRuntime,
        users: &dyn Residency,
        pool: &Arc<SqlitePool>,
        user_id: &str,
        phrase: &str,
        passphrase: &str,
        line: &str,
    ) -> Result<Recovered> {
        let fetched = fetch(rt, pool, user_id, phrase, passphrase, line).await?;
        let installed = install(rt, users, &crate::users::residency::NoSessions, &crate::users::residency::NoClaims, pool, fetched).await?;
        Ok(admit(rt, installed).await)
    }
}
