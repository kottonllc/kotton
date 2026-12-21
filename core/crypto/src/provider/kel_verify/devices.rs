// SPDX-License-Identifier: AGPL-3.0-or-later
//! The log that names devices: its digest, its device root, its validation, the devices it
//! admits, the event a side names, and how two chains are settled (kotton-protocol's *One
//! handshake admits a device, by the identity's log*, and *One rule for every Ed25519 key and
//! signature* for what is a key).
//!
//! The form is [`kotton_wire::kel::DeviceKelEvent`], whose module doc holds the byte table. This
//! module is what that crate cannot do without a hash or a key:
//!
//! - **The digest** is SHA-256 over the signed message, the tag `kotton-kel-event-v1`, a zero
//!   byte and the 216 covered bytes (kotton-protocol's *every signature says what it is*). The
//!   identifier is the inception's digest. A signature is checked over those 236 bytes, so one
//!   over the bare 216 is refused.
//! - **The device root** is the protocol's: a blind for each key by HMAC-SHA256 under the
//!   event's salt, a leaf for each key, the leaves sorted once, and rows of pairs, each pair's
//!   lower value first, an unpaired last value carried up. A copy is whole where its salt and
//!   values make the root; one that does not is kept by its root and no device is read from it.
//! - **Validation** ([`check_inception`], [`check`], [`verify_chain`]) reads what the digest
//!   covers, the signature, the carried authorities and the path, and never a device value: an
//!   event stands whether or not its copy is whole, and whatever its values are.
//! - **The devices** ([`devices_as_of`]) are the keys the last recovery rotation admits, or the
//!   inception where there is none, with each device event since applied in the log's order. A
//!   value that is no key is dropped first; two keys one event names with one Montgomery form are
//!   neither admitted; a device event admits a key unless it is admitted already or a key of its
//!   Montgomery form is. The reference acts on a recovery rotation as soon as it holds one, as
//!   the protocol records: the contest window is not enforced.
//! - **Two chains** ([`settle`]) by the protocol's whole rule.

use std::collections::BTreeMap;

use ed25519_dalek::{Signer as _, SigningKey};
use kotton_sys::crypto::RandomSource as _;
use kotton_wire::handshake::EventRef;
use kotton_wire::kel::{
    Change, Covered, DeviceCopy, DeviceKelEvent, DeviceKelKind, KeyState, WholeCopy, SIGNATURE_LEN,
};
use ring::hmac;
use sha2::{Digest as _, Sha256};

use super::{recovery_proof, recovery_root, verify_recovery_inclusion, Verdict};
use crate::ed25519::{Signature, VerifyingKey};
use crate::os_random::OsRandom;
use crate::x25519::ed25519_pub_to_x25519;

// ── The digest ───────────────────────────────────────────────────────────────

/// SHA-256 over the event's signed message: the tag, a zero byte and the covered bytes.
pub fn digest(event: &DeviceKelEvent) -> [u8; 32] {
    Sha256::digest(event.covered.signed_message()).into()
}

/// The identifier of the identity whose log `event` is in: its own digest for an inception, the
/// identifier it covers otherwise.
pub fn identifier_of(event: &DeviceKelEvent) -> [u8; 32] {
    match event.covered.kind {
        DeviceKelKind::Inception => digest(event),
        _ => event.covered.identifier,
    }
}

// ── The device root ──────────────────────────────────────────────────────────

const BLIND_LABEL: &[u8] = b"kotton-device-blind";
const LEAF_LABEL: &[u8] = b"kotton-device-leaf";
const NODE_LABEL: &[u8] = b"kotton-device-node";

/// A key's blind: HMAC-SHA256 keyed with the salt, over `kotton-device-blind`, the change's byte
/// and the key's 32 bytes.
pub fn blind(salt: &[u8; 32], change: Change, value: &[u8; 32]) -> [u8; 32] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, salt);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(BLIND_LABEL);
    ctx.update(&[change.byte()]);
    ctx.update(value);
    ctx.sign().as_ref().try_into().expect("HMAC-SHA256 is 32 bytes")
}

/// A key's leaf: SHA-256 over `kotton-device-leaf`, the change's byte, the key and its blind.
pub fn leaf(change: Change, value: &[u8; 32], blind: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(LEAF_LABEL);
    h.update([change.byte()]);
    h.update(value);
    h.update(blind);
    h.finalize().into()
}

/// One value of the next row: SHA-256 over `kotton-device-node` and the pair, the lower first.
pub fn node(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    let mut h = Sha256::new();
    h.update(NODE_LABEL);
    h.update(lo);
    h.update(hi);
    h.finalize().into()
}

/// Everything a device root is made of, for the vectors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceTree {
    /// Each value's blind, in the values' order.
    pub blinds: Vec<[u8; 32]>,
    /// Each value's leaf, in the values' order.
    pub leaves: Vec<[u8; 32]>,
    /// The rows: the first is the leaves sorted once, ascending; the last holds the root alone.
    pub rows: Vec<Vec<[u8; 32]>>,
}

impl DeviceTree {
    /// The root: the one value of the last row.
    pub fn root(&self) -> [u8; 32] {
        self.rows.last().expect("a tree has a row")[0]
    }
}

/// The tree over `values`, each named with `change` under `salt`. `values` is not empty.
pub fn device_tree(salt: &[u8; 32], change: Change, values: &[[u8; 32]]) -> DeviceTree {
    assert!(!values.is_empty(), "a device root is over at least one value");
    let blinds: Vec<[u8; 32]> = values.iter().map(|v| blind(salt, change, v)).collect();
    let leaves: Vec<[u8; 32]> = values.iter().zip(&blinds).map(|(v, b)| leaf(change, v, b)).collect();
    let mut first = leaves.clone();
    first.sort_unstable();
    let mut rows = vec![first];
    while rows.last().expect("a row").len() > 1 {
        let next = rows
            .last()
            .expect("a row")
            .chunks(2)
            .map(|pair| match pair {
                [a, b] => node(a, b),
                [a] => *a,
                _ => unreachable!("chunks(2) yields 1 or 2"),
            })
            .collect();
        rows.push(next);
    }
    DeviceTree { blinds, leaves, rows }
}

/// The device root over `values`, each named with `change` under `salt`.
pub fn device_root(salt: &[u8; 32], change: Change, values: &[[u8; 32]]) -> [u8; 32] {
    device_tree(salt, change, values).root()
}

/// The whole copy `event` carries, where its salt and values make the root its digest covers;
/// otherwise nothing, and no device is read from the event. A copy that names no value makes no
/// root, so it is not whole.
pub fn whole(event: &DeviceKelEvent) -> Option<&WholeCopy> {
    match (&event.devices, event.covered.device_root) {
        (DeviceCopy::Whole(w), Some(root)) if !w.values.is_empty() && device_root(&w.salt, w.change, &w.values) == root => {
            Some(w)
        }
        _ => None,
    }
}

// ── The carried authorities ──────────────────────────────────────────────────

/// The recovery authorities `event` carries, where its kind sets a commitment (1, 3, 4, 5) and
/// they make it: none makes the empty commitment and no other. Otherwise nothing.
///
/// This is the one reader of [`DeviceKelEvent::carried_authorities`] outside the form's own
/// byte checks; `cargo xtask recovery-set-check` holds that.
pub fn committed_authorities(event: &DeviceKelEvent) -> Option<&[[u8; 32]]> {
    let set = event.carried_authorities.as_slice();
    (event.covered.kind.sets_commitment() && recovery_root(set) == event.covered.recovery_commitment).then_some(set)
}

// ── Validation ───────────────────────────────────────────────────────────────

/// What a holder knows of a chain after one of its events: what the next event is checked
/// against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Standing {
    /// The event's digest.
    pub digest: [u8; 32],
    /// The identity's identifier.
    pub identifier: [u8; 32],
    pub seq: u64,
    pub kind: DeviceKelKind,
    /// The identity key the event leaves.
    pub key: VerifyingKey,
    pub key_state: KeyState,
    pub commitment: [u8; 32],
    /// The set the event commits: the one carried by the last event of kind 1, 3, 4 or 5 at or
    /// before it.
    pub committed: Vec<[u8; 32]>,
    /// The covered authority of a recovery rotation.
    pub authority: Option<[u8; 32]>,
}

fn key(bytes: &[u8; 32], what: &str) -> Result<VerifyingKey, String> {
    VerifyingKey::from_bytes(bytes).map_err(|_| format!("{what} is no Ed25519 key"))
}

fn signed_by(key: &VerifyingKey, event: &DeviceKelEvent) -> bool {
    key.verify(&event.covered.signed_message(), &Signature::from_bytes(&event.signature)).is_ok()
}

/// The set `event` commits, its members each a key that passes, or why it is refused.
fn commits(event: &DeviceKelEvent) -> Result<Vec<[u8; 32]>, String> {
    let set = committed_authorities(event)
        .ok_or_else(|| "the authorities the event carries do not make its commitment".to_string())?;
    for m in set {
        key(m, "a recovery authority the event carries")?;
    }
    Ok(set.to_vec())
}

/// Validate an inception: the form, its own key, the authorities that make its commitment, and
/// its signature under its own key.
pub fn check_inception(event: &DeviceKelEvent) -> Result<Standing, String> {
    event.well_formed().map_err(|e| format!("not the form: {e}"))?;
    if event.covered.kind != DeviceKelKind::Inception {
        return Err("the first event is not an inception".into());
    }
    let k = key(&event.covered.key_state.group_key, "the identity key")?;
    let committed = commits(event)?;
    if !signed_by(&k, event) {
        return Err("the inception is not signed by its own key".into());
    }
    let d = digest(event);
    Ok(Standing {
        digest: d,
        identifier: d,
        seq: 0,
        kind: DeviceKelKind::Inception,
        key: k,
        key_state: event.covered.key_state.clone(),
        commitment: event.covered.recovery_commitment,
        committed,
        authority: None,
    })
}

/// Validate `event` after the event `prev` stands for. `Valid`, or `PendingRecovery` for a
/// recovery rotation, as today's form answers; and what the next event is checked against.
pub fn check(prev: &Standing, event: &DeviceKelEvent) -> Result<(Verdict, Standing), String> {
    event.well_formed().map_err(|e| format!("not the form: {e}"))?;
    let c = &event.covered;
    if c.identifier != prev.identifier {
        return Err("the event is another identity's".into());
    }
    if c.seq != prev.seq + 1 {
        return Err("the sequence number does not follow".into());
    }
    if c.prev != prev.digest {
        return Err("the previous digest is not the predecessor's".into());
    }
    let k = key(&c.key_state.group_key, "the identity key")?;
    let under_prev = |what: &str| -> Result<(), String> {
        if signed_by(&prev.key, event) {
            Ok(())
        } else {
            Err(format!("{what} is not signed by the predecessor's key"))
        }
    };
    let keeps_commitment = || -> Result<(), String> {
        if c.recovery_commitment == prev.commitment {
            Ok(())
        } else {
            Err("the event does not keep its predecessor's commitment".into())
        }
    };
    let keeps_key_state = || -> Result<(), String> {
        if c.key_state == prev.key_state {
            Ok(())
        } else {
            Err("the event does not keep its predecessor's key state".into())
        }
    };
    let (verdict, committed) = match c.kind {
        DeviceKelKind::Inception => return Err("an inception follows no event".into()),
        DeviceKelKind::Cooperative => {
            under_prev("a cooperative rotation")?;
            keeps_commitment()?;
            (Verdict::Valid, prev.committed.clone())
        }
        DeviceKelKind::Interaction | DeviceKelKind::Device => {
            under_prev(if c.kind == DeviceKelKind::Device { "a device event" } else { "an interaction" })?;
            keeps_key_state()?;
            keeps_commitment()?;
            (Verdict::Valid, prev.committed.clone())
        }
        DeviceKelKind::AddRecovery => {
            under_prev("an addition of recovery authorities")?;
            keeps_key_state()?;
            let set = commits(event)?;
            if !prev.committed.iter().all(|m| set.contains(m)) {
                return Err("an addition of recovery authorities drops one its predecessor committed".into());
            }
            (Verdict::Valid, set)
        }
        DeviceKelKind::GuardianRecovery | DeviceKelKind::PhraseRecovery => {
            let authority = c.authority.expect("the form puts an authority on a recovery rotation");
            let a = key(&authority, "the covered authority")?;
            if !verify_recovery_inclusion(&prev.commitment, &authority, &event.path) {
                return Err("the covered authority is not under the predecessor's commitment".into());
            }
            if !signed_by(&a, event) {
                return Err("the recovery rotation is not signed by its covered authority".into());
            }
            (Verdict::PendingRecovery, commits(event)?)
        }
    };
    Ok((
        verdict,
        Standing {
            digest: digest(event),
            identifier: prev.identifier,
            seq: c.seq,
            kind: c.kind,
            key: k,
            key_state: c.key_state.clone(),
            commitment: c.recovery_commitment,
            committed,
            authority: c.authority,
        },
    ))
}

/// Validate a whole chain from its inception, returning what each event stands for.
pub fn verify_chain(chain: &[DeviceKelEvent]) -> Result<Vec<Standing>, String> {
    let first = chain.first().ok_or_else(|| "the chain is empty".to_string())?;
    let mut out = vec![check_inception(first).map_err(|why| format!("invalid inception: {why}"))?];
    for e in &chain[1..] {
        let (_, next) = check(out.last().expect("one"), e)
            .map_err(|why| format!("invalid event at seq {}: {why}", e.covered.seq))?;
        out.push(next);
    }
    Ok(out)
}

// ── The devices ──────────────────────────────────────────────────────────────

/// The devices a chain admits, and the events that name devices and are held without a whole
/// copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Devices {
    /// The admitted keys, ascending as bytes.
    pub admitted: Vec<VerifyingKey>,
    /// The sequence numbers of the events that name devices and are held without a whole copy:
    /// the events this holder lacks.
    pub not_whole: Vec<u64>,
}

fn montgomery(k: &VerifyingKey) -> [u8; 32] {
    ed25519_pub_to_x25519(k).to_bytes()
}

/// The devices `chain` admits as of its last event. The chain is validated first.
///
/// Where the event the devices start from, the last recovery rotation or the inception where
/// there is none, is held without a whole copy, the admitted set is empty. A device event held
/// without one is passed over, and later ones are applied.
pub fn devices_as_of(chain: &[DeviceKelEvent]) -> Result<Devices, String> {
    verify_chain(chain)?;
    let not_whole: Vec<u64> = chain
        .iter()
        .filter(|e| e.covered.kind.names_devices() && whole(e).is_none())
        .map(|e| e.covered.seq)
        .collect();
    let start = chain
        .iter()
        .rposition(|e| e.covered.kind == DeviceKelKind::Inception || e.covered.kind.is_recovery())
        .expect("a verified chain begins with its inception");
    let Some(named) = whole(&chain[start]) else {
        return Ok(Devices { admitted: Vec::new(), not_whole });
    };
    // A value that is no key is dropped first; then, among the keys, one whose Montgomery form
    // another key the event names shares is not admitted, and neither is that other.
    let keys: Vec<VerifyingKey> = named.values.iter().filter_map(|v| VerifyingKey::from_bytes(v).ok()).collect();
    let mut forms: BTreeMap<[u8; 32], usize> = BTreeMap::new();
    for k in &keys {
        *forms.entry(montgomery(k)).or_default() += 1;
    }
    let mut admitted: Vec<VerifyingKey> = keys.into_iter().filter(|k| forms[&montgomery(k)] == 1).collect();
    for e in &chain[start + 1..] {
        if e.covered.kind != DeviceKelKind::Device {
            continue;
        }
        let Some(w) = whole(e) else { continue };
        let Ok(k) = VerifyingKey::from_bytes(&w.values[0]) else { continue };
        match w.change {
            Change::Admitted => {
                let form = montgomery(&k);
                if !admitted.iter().any(|a| montgomery(a) == form) {
                    admitted.push(k);
                }
            }
            Change::Withdrawn => admitted.retain(|a| a != &k),
        }
    }
    admitted.sort();
    Ok(Devices { admitted, not_whole })
}

/// The event a side names as the latest it holds of `chain`: the last event before the first it
/// cannot make whole, or the last event where it can make every one. Where the inception is the
/// first it cannot make whole, it names none, as a side that holds no log does. So a side counts
/// an event it cannot make whole among those it lacks, by no byte the handshake does not already
/// carry.
pub fn latest_to_name(chain: &[DeviceKelEvent]) -> Result<Option<EventRef>, String> {
    let standings = verify_chain(chain)?;
    let upto = chain
        .iter()
        .position(|e| e.covered.kind.names_devices() && whole(e).is_none())
        .unwrap_or(chain.len());
    Ok(upto.checked_sub(1).map(|i| EventRef {
        seq: standings[i].seq,
        digest: standings[i].digest,
    }))
}

// ── Two chains ───────────────────────────────────────────────────────────────

/// What a side that holds one chain does when it is shown another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Settled {
    /// It keeps the chain it holds.
    Keep,
    /// It replaces the chain it holds with the one it was shown, from the parting on.
    Replace,
}

/// How a chain is weighed against another from where they part.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Weight {
    NoRecovery,
    RecoveryThatDoesNotCount,
    RecoveryThatCounts,
}

/// Settle the chain a side holds against one it is shown, by the protocol's rule. Both are
/// validated, and must be one identity's.
///
/// A chain that extends another replaces it. Two that part are weighed by the first recovery
/// rotation each holds at or after the parting, and no later one: it counts only if the last
/// event they share committed the authority that signed it. A chain whose rotation counts stands
/// over one whose does not; then one that holds a recovery rotation over one that holds none;
/// where neither holds one, the chain whose first unshared event has the lower digest stands.
/// Two whose rotations both count, or both do not, are left to the side that holds one: it keeps
/// it.
pub fn settle(held: &[DeviceKelEvent], shown: &[DeviceKelEvent]) -> Result<Settled, String> {
    let h = verify_chain(held).map_err(|why| format!("the held chain: {why}"))?;
    let s = verify_chain(shown).map_err(|why| format!("the shown chain: {why}"))?;
    if h[0].identifier != s[0].identifier {
        return Err("the two chains are not one identity's".into());
    }
    let parting = h.iter().zip(&s).take_while(|(a, b)| a.digest == b.digest).count();
    if parting == s.len() {
        return Ok(Settled::Keep);
    }
    if parting == h.len() {
        return Ok(Settled::Replace);
    }
    let shared = &h[parting - 1].committed;
    let weigh = |chain: &[Standing]| match chain[parting..].iter().find(|e| e.kind.is_recovery()) {
        None => Weight::NoRecovery,
        Some(r) if shared.contains(&r.authority.expect("a recovery rotation covers its authority")) => {
            Weight::RecoveryThatCounts
        }
        Some(_) => Weight::RecoveryThatDoesNotCount,
    };
    let (wh, ws) = (weigh(&h), weigh(&s));
    Ok(match ws.cmp(&wh) {
        std::cmp::Ordering::Greater => Settled::Replace,
        std::cmp::Ordering::Less => Settled::Keep,
        std::cmp::Ordering::Equal if wh == Weight::NoRecovery && s[parting].digest < h[parting].digest => {
            Settled::Replace
        }
        std::cmp::Ordering::Equal => Settled::Keep,
    })
}

// ── Building events ──────────────────────────────────────────────────────────

/// A salt for one event, from the system's random source.
fn fresh_salt() -> Result<[u8; 32], String> {
    let bytes = OsRandom::new()
        .random_bytes(32)
        .map_err(|e| format!("the system's random source: {e}"))?;
    Ok(bytes.try_into().expect("32 bytes asked for"))
}

fn ascending(values: &[[u8; 32]]) -> Vec<[u8; 32]> {
    let mut v = values.to_vec();
    v.sort_unstable();
    v.dedup();
    v
}

fn whole_copy(salt: [u8; 32], change: Change, values: &[[u8; 32]]) -> ([u8; 32], DeviceCopy) {
    let values = ascending(values);
    let root = device_root(&salt, change, &values);
    (root, DeviceCopy::Whole(WholeCopy { salt, change, values }))
}

fn signed(covered: Covered, path: Vec<[u8; 32]>, carried: Vec<[u8; 32]>, devices: DeviceCopy, by: &SigningKey) -> DeviceKelEvent {
    let signature: [u8; SIGNATURE_LEN] = by.sign(&covered.signed_message()).to_bytes();
    DeviceKelEvent {
        covered,
        signature,
        path,
        carried_authorities: carried,
        devices,
    }
}

fn following(prev: &DeviceKelEvent, kind: DeviceKelKind) -> Covered {
    Covered {
        identifier: identifier_of(prev),
        seq: prev.covered.seq + 1,
        prev: digest(prev),
        kind,
        key_state: prev.covered.key_state.clone(),
        recovery_commitment: prev.covered.recovery_commitment,
        contest_window: None,
        device_root: None,
        authority: None,
    }
}

fn one_of_one(key: [u8; 32]) -> KeyState {
    KeyState {
        group_key: key,
        threshold: 1,
        participants: 1,
    }
}

/// An inception under `identity`, committing `authorities` and naming the key of the device it
/// is made on.
pub fn build_inception(identity: &SigningKey, authorities: &[[u8; 32]], device: &[u8; 32]) -> Result<DeviceKelEvent, String> {
    Ok(build_inception_salted(identity, authorities, device, fresh_salt()?))
}

fn build_inception_salted(identity: &SigningKey, authorities: &[[u8; 32]], device: &[u8; 32], salt: [u8; 32]) -> DeviceKelEvent {
    let carried = ascending(authorities);
    let (root, copy) = whole_copy(salt, Change::Admitted, &[*device]);
    let covered = Covered {
        identifier: [0; 32],
        seq: 0,
        prev: [0; 32],
        kind: DeviceKelKind::Inception,
        key_state: one_of_one(identity.verifying_key().to_bytes()),
        recovery_commitment: recovery_root(&carried),
        contest_window: None,
        device_root: Some(root),
        authority: None,
    };
    signed(covered, Vec::new(), carried, copy, identity)
}

/// A cooperative rotation onto `next`, signed by `current`, the predecessor's key.
pub fn build_cooperative(prev: &DeviceKelEvent, current: &SigningKey, next: &[u8; 32]) -> DeviceKelEvent {
    let mut covered = following(prev, DeviceKelKind::Cooperative);
    covered.key_state = one_of_one(*next);
    signed(covered, Vec::new(), Vec::new(), DeviceCopy::RootAlone, current)
}

/// An interaction, signed by `current`, the predecessor's key.
pub fn build_interaction(prev: &DeviceKelEvent, current: &SigningKey) -> DeviceKelEvent {
    signed(following(prev, DeviceKelKind::Interaction), Vec::new(), Vec::new(), DeviceCopy::RootAlone, current)
}

/// An addition of recovery authorities committing `set`, which holds every member the
/// predecessor committed, signed by `current`, the predecessor's key.
pub fn build_add_recovery(prev: &DeviceKelEvent, current: &SigningKey, set: &[[u8; 32]]) -> DeviceKelEvent {
    let carried = ascending(set);
    let mut covered = following(prev, DeviceKelKind::AddRecovery);
    covered.recovery_commitment = recovery_root(&carried);
    signed(covered, Vec::new(), carried, DeviceCopy::RootAlone, current)
}

/// A device event admitting or withdrawing `device`, signed by `current`, the predecessor's key.
pub fn build_device_event(prev: &DeviceKelEvent, current: &SigningKey, change: Change, device: &[u8; 32]) -> Result<DeviceKelEvent, String> {
    Ok(build_device_event_salted(prev, current, change, device, fresh_salt()?))
}

fn build_device_event_salted(prev: &DeviceKelEvent, current: &SigningKey, change: Change, device: &[u8; 32], salt: [u8; 32]) -> DeviceKelEvent {
    let (root, copy) = whole_copy(salt, change, &[*device]);
    let mut covered = following(prev, DeviceKelKind::Device);
    covered.device_root = Some(root);
    signed(covered, Vec::new(), Vec::new(), copy, current)
}

/// What a recovery rotation installs.
pub struct Rotation<'a> {
    /// Guardian or phrase.
    pub kind: DeviceKelKind,
    /// The authority that signs, one the predecessor committed.
    pub authority: &'a SigningKey,
    /// The set the predecessor commits, from which the path is made.
    pub prior_set: &'a [[u8; 32]],
    /// The identity key the rotation installs.
    pub identity: [u8; 32],
    /// The authorities the rotation commits.
    pub next_set: &'a [[u8; 32]],
    /// Every device key that stands after it.
    pub devices: &'a [[u8; 32]],
    /// The contest window's seconds.
    pub window: u64,
}

/// A recovery rotation over `prev`. Refused, before any salt is drawn, where `r` is not a
/// guardian or phrase rotation, names no device or more than a whole copy's count can hold, or
/// its authority is not one of `r.prior_set`.
pub fn build_recovery_rotation(prev: &DeviceKelEvent, r: &Rotation<'_>) -> Result<DeviceKelEvent, String> {
    rotation_refusal(r)?;
    build_recovery_rotation_salted(prev, r, fresh_salt()?)
}

/// Why `r` is no recovery rotation a holder would stand on, if it is not.
fn rotation_refusal(r: &Rotation<'_>) -> Result<Vec<[u8; 32]>, String> {
    if !r.kind.is_recovery() {
        return Err(format!("a recovery rotation is a guardian or phrase rotation, not {:?}", r.kind));
    }
    let named = ascending(r.devices).len();
    if named == 0 {
        return Err("a recovery rotation names every device that stands after it, and names none".into());
    }
    if named > usize::from(u8::MAX) {
        return Err(format!("a whole copy names at most {} values, and this names {named}", u8::MAX));
    }
    recovery_proof(r.prior_set, &r.authority.verifying_key().to_bytes())
        .ok_or_else(|| "the authority is not one of the set its predecessor commits".to_string())
}

fn build_recovery_rotation_salted(prev: &DeviceKelEvent, r: &Rotation<'_>, salt: [u8; 32]) -> Result<DeviceKelEvent, String> {
    let path = rotation_refusal(r)?;
    let authority = r.authority.verifying_key().to_bytes();
    let carried = ascending(r.next_set);
    let (root, copy) = whole_copy(salt, Change::Admitted, r.devices);
    let mut covered = following(prev, r.kind);
    covered.key_state = one_of_one(r.identity);
    covered.recovery_commitment = recovery_root(&carried);
    covered.contest_window = Some(r.window);
    covered.device_root = Some(root);
    covered.authority = Some(authority);
    Ok(signed(covered, path, carried, copy, r.authority))
}

#[cfg(test)]
mod tests {
    // The log that names devices, held to kotton-protocol's *One handshake admits a device, by the
    // identity's log* and *One rule for every Ed25519 key and signature*, and its committed golden
    // encodings (`core/wire/vectors/kel-event-216.txt`).

    use super::*;
    use crate::ed25519::refused;
    use kotton_wire::kel::{FormError, EVENT_TAG};

    fn sk(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }

    fn pk(n: u8) -> [u8; 32] {
        sk(n).verifying_key().to_bytes()
    }

    fn vk(n: u8) -> VerifyingKey {
        VerifyingKey::from_bytes(&pk(n)).expect("an honest key passes")
    }

    /// The negative of a key: the same `y`, the other sign of `x`. It has the key's Montgomery form.
    fn negative(key: &[u8; 32]) -> [u8; 32] {
        let mut k = *key;
        k[31] ^= 0x80;
        k
    }

    const SALT: [u8; 32] = [0x5a; 32];

    fn inception(identity: u8, authorities: &[[u8; 32]], device: &[u8; 32]) -> DeviceKelEvent {
        build_inception_salted(&sk(identity), authorities, device, SALT)
    }

    fn device(prev: &DeviceKelEvent, signer: u8, change: Change, key: &[u8; 32]) -> DeviceKelEvent {
        build_device_event_salted(prev, &sk(signer), change, key, SALT)
    }

    /// A recovery rotation of `kind` over `prev`, under `authority`, which `prior` commits,
    /// installing identity key `identity`, committing `next` and naming `devices`.
    fn rotation(
        prev: &DeviceKelEvent,
        kind: DeviceKelKind,
        authority: u8,
        prior: &[[u8; 32]],
        identity: u8,
        next: &[[u8; 32]],
        devices: &[[u8; 32]],
    ) -> DeviceKelEvent {
        build_recovery_rotation_salted(
            prev,
            &Rotation {
                kind,
                authority: &sk(authority),
                prior_set: prior,
                identity: pk(identity),
                next_set: next,
                devices,
                window: 86_400,
            },
            SALT,
        )
        .expect("a rotation the test means to stand")
    }

    fn admitted(chain: &[DeviceKelEvent]) -> Vec<[u8; 32]> {
        devices_as_of(chain).expect("the chain stands").admitted.iter().map(|k| *k.as_bytes()).collect()
    }

    fn sorted(mut v: Vec<[u8; 32]>) -> Vec<[u8; 32]> {
        v.sort();
        v
    }

    /// Re-sign `event`'s covered bytes as they now are under `by`.
    fn resigned(mut event: DeviceKelEvent, by: &SigningKey) -> DeviceKelEvent {
        event.signature = by.sign(&event.covered.signed_message()).to_bytes();
        event
    }

    /// The identifier is the inception's digest, and that digest covers the device root, so it
    /// covers the first device's key: two inceptions alike but for the device they name have two
    /// identifiers. A copy with the root alone has the same digest as the whole copy, and a whole
    /// copy whose values do not make the root keeps the event's place and admits nothing.
    #[test]
    fn the_identifier_covers_the_first_devices_key() {
        let one = inception(1, &[pk(20)], &pk(30));
        let other = inception(1, &[pk(20)], &pk(31));
        assert_ne!(identifier_of(&one), identifier_of(&other), "the device's key is under the identifier");
        assert_eq!(identifier_of(&one), digest(&one));
        assert_eq!(digest(&one.root_alone()), digest(&one), "one digest for both shapes of copy");
        assert_eq!(check_inception(&one.root_alone()).map(|s| s.identifier), Ok(digest(&one)));
        // The other's whole copy carried under one's root: the same event, not made whole.
        let mut swapped = one.clone();
        swapped.devices = other.devices.clone();
        assert_eq!(digest(&swapped), digest(&one));
        assert!(whole(&swapped).is_none());
        assert_eq!(admitted(std::slice::from_ref(&swapped)), Vec::<[u8; 32]>::new());
        assert_eq!(admitted(std::slice::from_ref(&one)), vec![pk(30)]);
    }

    /// A device event admits or withdraws one key and changes nothing else: the identity key, its
    /// threshold, the commitment and the set committed are the predecessor's after it. One that
    /// would change the key state or the commitment is refused.
    #[test]
    fn a_device_event_changes_the_devices_and_nothing_else() {
        let inc = inception(1, &[pk(20)], &pk(30));
        let add = device(&inc, 1, Change::Admitted, &pk(31));
        let drop = device(&add, 1, Change::Withdrawn, &pk(30));
        let chain = vec![inc.clone(), add.clone(), drop.clone()];
        let s = verify_chain(&chain).expect("the chain stands");
        for later in &s[1..] {
            assert_eq!((&later.key, &later.key_state, later.commitment, &later.committed), (&s[0].key, &s[0].key_state, s[0].commitment, &s[0].committed));
        }
        assert_eq!(admitted(&chain[..1]), vec![pk(30)]);
        assert_eq!(admitted(&chain[..2]), sorted(vec![pk(30), pk(31)]));
        assert_eq!(admitted(&chain), vec![pk(31)]);
        // A withdrawal of a key not admitted changes nothing, and the event stands.
        let nothing = device(&drop, 1, Change::Withdrawn, &pk(30));
        assert_eq!(admitted(&[chain.clone(), vec![nothing]].concat()), vec![pk(31)]);

        let mut key = add.clone();
        key.covered.key_state.group_key = pk(2);
        let mut threshold = add.clone();
        threshold.covered.key_state.threshold = 2;
        let mut commitment = add.clone();
        commitment.covered.recovery_commitment = recovery_root(&[pk(21)]);
        for (what, e) in [("key", key), ("threshold", threshold), ("commitment", commitment)] {
            let e = resigned(e, &sk(1));
            let why = check(&s[0], &e).expect_err(what);
            assert!(why.contains("keep its predecessor's"), "{what}: {why}");
        }
    }

    /// A device event acts under the identity's current key: one signed by another key, by the key
    /// it names, by a recovery authority, or by a key a cooperative rotation retired is refused,
    /// and the same event signed by the current key stands.
    #[test]
    fn a_device_event_not_under_the_identitys_keys_is_refused() {
        let inc = inception(1, &[pk(20)], &pk(30));
        let coop = build_cooperative(&inc, &sk(1), &pk(2));
        let chain = vec![inc.clone(), coop.clone()];
        let s = verify_chain(&chain).expect("the chain stands");
        let honest = device(&coop, 2, Change::Admitted, &pk(31));
        assert_eq!(check(&s[1], &honest).map(|(v, _)| v), Ok(Verdict::Valid));
        for (who, signer) in [("a stranger", 9), ("the device it names", 31), ("a recovery authority", 20), ("the retired key", 1)] {
            let e = device(&coop, signer, Change::Admitted, &pk(31));
            let why = check(&s[1], &e).expect_err(who);
            assert!(why.contains("not signed by the predecessor's key"), "{who}: {why}");
            assert!(devices_as_of(&[chain.clone(), vec![e]].concat()).is_err(), "{who}: no devices are read");
        }
    }

    /// A recovery rotation names every key that stands after it; a key admitted before it and not
    /// named is withdrawn by it, whether the inception or a device event admitted it.
    #[test]
    fn a_recovery_rotation_withdraws_every_key_it_does_not_name() {
        let inc = inception(1, &[pk(20)], &pk(30));
        let a = device(&inc, 1, Change::Admitted, &pk(31));
        let b = device(&a, 1, Change::Admitted, &pk(32));
        let chain = vec![inc, a, b.clone()];
        assert_eq!(admitted(&chain), sorted(vec![pk(30), pk(31), pk(32)]));
        for kind in [DeviceKelKind::PhraseRecovery, DeviceKelKind::GuardianRecovery] {
            let r = rotation(&b, kind, 20, &[pk(20)], 3, &[pk(21)], &[pk(31), pk(33)]);
            let after = [chain.clone(), vec![r]].concat();
            assert_eq!(admitted(&after), sorted(vec![pk(31), pk(33)]), "{kind:?}");
        }
    }

    /// Two keys with one Montgomery form, a key and its negative: the event that names them stands,
    /// and neither is admitted by an inception or a recovery rotation that names both; a device
    /// event that admits one while the other is admitted admits nothing.
    #[test]
    fn two_admitted_keys_with_one_montgomery_form_are_refused() {
        let k = pk(30);
        let neg = negative(&k);
        let neg_key = VerifyingKey::from_bytes(&neg).expect("a key's negative is a key");
        assert_ne!(k, neg);
        assert_eq!(montgomery(&vk(30)), montgomery(&neg_key), "one Montgomery form");

        let inc = inception(1, &[pk(20)], &pk(31));
        // A recovery rotation naming both, and a third key.
        let r = rotation(&inc, DeviceKelKind::PhraseRecovery, 20, &[pk(20)], 2, &[pk(21)], &[k, neg, pk(32)]);
        assert!(whole(&r).is_some());
        let chain = vec![inc.clone(), r];
        assert_eq!(admitted(&chain), vec![pk(32)], "neither of the two is admitted; the event stands");

        // An inception naming both, and a third key.
        let (root, copy) = whole_copy(SALT, Change::Admitted, &[k, neg, pk(32)]);
        let mut both = inception(1, &[pk(20)], &pk(31));
        both.covered.device_root = Some(root);
        both.devices = copy;
        let both = resigned(both, &sk(1));
        assert!(whole(&both).is_some());
        assert_eq!(admitted(std::slice::from_ref(&both)), vec![pk(32)], "neither of the two is admitted; the inception stands");

        // A device event admitting the negative of an admitted key.
        let then = device(&inc, 1, Change::Admitted, &negative(&pk(31)));
        let chain = vec![inc.clone(), then.clone()];
        assert!(verify_chain(&chain).is_ok(), "the device event stands");
        assert_eq!(admitted(&chain), vec![pk(31)], "the negative is not admitted");
        // Withdrawing the negative withdraws nothing: it is not the admitted key.
        let gone = device(&then, 1, Change::Withdrawn, &negative(&pk(31)));
        assert_eq!(admitted(&[chain, vec![gone]].concat()), vec![pk(31)]);
    }

    /// The event *One rule for every Ed25519 key and signature* lists as owed: a recovery
    /// rotation, whole, naming two keys that pass, one value of small order and one canonically
    /// encoded value outside the subgroup. The copy is whole, over every value as bytes; the
    /// event stands; and the devices are the two keys.
    #[test]
    fn a_device_value_that_is_no_key_is_no_device_and_the_event_stands() {
        let (chain, values) = owed_chain();
        let r = chain.last().unwrap();
        let DeviceCopy::Whole(w) = &r.devices else { panic!("whole") };
        assert_eq!(w.values, sorted(values.to_vec()), "every value travels with the event");
        assert!(whole(r).is_some(), "the root is made over every value, as bytes");
        assert!(VerifyingKey::from_bytes(&values[2]).is_err() && VerifyingKey::from_bytes(&values[3]).is_err());
        assert_eq!(verify_chain(&chain).map(|s| s.len()), Ok(2), "the event stands");
        assert_eq!(admitted(&chain), sorted(vec![pk(32), pk(33)]));
        // A device event naming a value that is no key admits nothing and stands.
        let d = device(r, 2, Change::Admitted, &values[3]);
        let more = [chain.clone(), vec![d]].concat();
        assert_eq!(admitted(&more), sorted(vec![pk(32), pk(33)]));
    }

    /// The owed event's chain: an inception, then a phrase recovery rotation naming two keys that
    /// pass, one value of small order and one canonically encoded outside the subgroup.
    fn owed_chain() -> (Vec<DeviceKelEvent>, [[u8; 32]; 4]) {
        let inc = inception(1, &[pk(20)], &pk(31));
        let values = [pk(32), pk(33), refused::SMALL_ORDER_KEYS[4], refused::mixed_order_key()];
        let r = rotation(&inc, DeviceKelKind::PhraseRecovery, 20, &[pk(20)], 2, &[pk(21)], &values);
        (vec![inc, r], values)
    }

    /// The signed message begins with the tag and a zero byte: an event of each kind signed over the
    /// bare 216 bytes is refused, and the same event signed over the tagged bytes stands.
    #[test]
    fn a_signature_over_the_untagged_bytes_is_refused() {
        let v = vector_events();
        let mut stood = Vec::new();
        for (name, prev, event, signer) in &v.signed {
            let mut bare = event.clone();
            bare.signature = signer.sign(&event.covered.encode()).to_bytes();
            let outcome = match prev {
                None => check_inception(&bare).map(|_| ()),
                Some(p) => check(p, &bare).map(|_| ()),
            };
            if outcome.is_ok() {
                stood.push(name.clone());
            }
            let tagged = match prev {
                None => check_inception(event).map(|_| ()),
                Some(p) => check(p, event).map(|_| ()),
            };
            assert_eq!(tagged, Ok(()), "{name}: the tagged signature stands");
        }
        assert!(stood.is_empty(), "stood over the bare bytes: {stood:?}");
        assert_eq!(&v.signed[0].2.covered.signed_message()[..20], b"kotton-kel-event-v1\0");
        assert_eq!(EVENT_TAG, b"kotton-kel-event-v1");
    }

    /// An event of each kind that carries recovery authorities its commitment does not make is
    /// refused: kinds 1, 3, 4 and 5 by the commitment, and kinds 2, 6 and 7, which carry none, by the
    /// form. The carried authorities are outside the digest, so each refused event is the honest
    /// one, signature and all, with only what it carries changed.
    #[test]
    fn an_event_of_each_kind_carrying_a_set_its_commitment_does_not_make_is_refused() {
        let v = vector_events();
        let mut stood = Vec::new();
        for (name, prev, event, _) in &v.signed {
            let mut carried = event.carried_authorities.clone();
            carried.push([0xff; 32]);
            let mut wrong = event.clone();
            wrong.carried_authorities = carried;
            let outcome = match prev {
                None => check_inception(&wrong).map(|_| ()),
                Some(p) => check(p, &wrong).map(|_| ()),
            };
            let expected = if event.covered.kind.sets_commitment() { "do not make its commitment" } else { "not the form" };
            match outcome {
                Err(why) if why.contains(expected) => {}
                other => stood.push(format!("{name}: {other:?}")),
            }
            // Where the kind sets a commitment that is not the empty one, carrying none is refused.
            if event.covered.kind.sets_commitment() {
                let mut none = event.clone();
                none.carried_authorities.clear();
                let outcome = match prev {
                    None => check_inception(&none).map(|_| ()),
                    Some(p) => check(p, &none).map(|_| ()),
                };
                let expected = if event.covered.kind == DeviceKelKind::AddRecovery { "not the form" } else { "do not make its commitment" };
                if !matches!(&outcome, Err(why) if why.contains(expected)) {
                    stood.push(format!("{name} carrying none: {outcome:?}"));
                }
            }
        }
        assert!(stood.is_empty(), "{stood:?}");
        // None makes the empty commitment.
        let empty = inception(1, &[], &pk(30));
        assert_eq!(empty.covered.recovery_commitment, super::super::empty_recovery_root());
        assert!(check_inception(&empty).is_ok());
    }

    /// A side names the last event before the first it cannot make whole, and none where that is
    /// the inception. The devices are read the same way: a device event not yet whole is passed over
    /// and later ones applied, and where the inception or the last recovery rotation is not whole no
    /// device is admitted.
    #[test]
    fn a_side_names_the_last_event_before_the_first_it_cannot_make_whole() {
        let inc = inception(1, &[pk(20)], &pk(30));
        let d1 = device(&inc, 1, Change::Admitted, &pk(31));
        let i = build_interaction(&d1, &sk(1));
        let d2 = device(&i, 1, Change::Admitted, &pk(32));
        let d3 = device(&d2, 1, Change::Admitted, &pk(33));
        let all = vec![inc.clone(), d1.clone(), i.clone(), d2.clone(), d3.clone()];
        let named = |chain: &[DeviceKelEvent]| latest_to_name(chain).expect("the chain stands");
        let at = |e: &DeviceKelEvent| Some(EventRef { seq: e.covered.seq, digest: digest(e) });

        assert_eq!(named(&all), at(&d3), "every event whole: the tip");
        let mut missing = all.clone();
        missing[3] = d2.root_alone();
        assert_eq!(named(&missing), at(&i), "the last before the first not whole");
        let devices = devices_as_of(&missing).unwrap();
        assert_eq!(devices.not_whole, vec![3]);
        assert_eq!(
            devices.admitted.iter().map(|k| *k.as_bytes()).collect::<Vec<_>>(),
            sorted(vec![pk(30), pk(31), pk(33)]),
            "the device event not whole is passed over and the later one applied"
        );

        let mut no_inception = all.clone();
        no_inception[0] = inc.root_alone();
        assert_eq!(named(&no_inception), None, "the inception not whole: none");
        let devices = devices_as_of(&no_inception).unwrap();
        assert_eq!((devices.admitted.len(), devices.not_whole), (0, vec![0]));

        // A recovery rotation held as its root alone: no device is admitted from it on.
        let r = rotation(&d3, DeviceKelKind::PhraseRecovery, 20, &[pk(20)], 2, &[pk(21)], &[pk(34)]);
        let after = device(&r, 2, Change::Admitted, &pk(35));
        let chain = [all.clone(), vec![r.root_alone(), after]].concat();
        assert_eq!(named(&chain), at(&d3));
        assert_eq!(devices_as_of(&chain).unwrap().admitted.len(), 0);
    }

    // ── Two chains ───────────────────────────────────────────────────────────────

    /// The chain a holder ends on when shown `chains` in `order`.
    fn holder_ends_on(chains: &[Vec<DeviceKelEvent>], order: &[usize]) -> usize {
        let mut held = order[0];
        for &next in &order[1..] {
            if settle(&chains[held], &chains[next]).expect("one identity's chains") == Settled::Replace {
                held = next;
            }
        }
        held
    }

    /// A case: its name, three chains, and the one every holder ends on.
    type Case = (&'static str, Vec<Vec<DeviceKelEvent>>, Option<usize>);

    const ORDERS: [[usize; 3]; 6] = [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]];

    /// Every holder shown the same three chains, in whichever of the six orders, ends on the same
    /// chain, for chains that part every way the rule weighs: a rotation that counts against one
    /// that does not and against none; a rotation that does not count against none; the lower
    /// digest; one chain extending another; and the shape the protocol's decision found a circle
    /// in before only the first rotation was weighed.
    #[test]
    fn every_holder_settles_on_one_chain_in_whatever_order_it_was_shown() {
        let p0 = inception(1, &[pk(20)], &pk(30));
        let mut cases: Vec<Case> = Vec::new();

        // A rotation under the committed authority counts; one under an authority added after the
        // parting does not, but stands over a chain with none.
        let counts = vec![p0.clone(), rotation(&p0, DeviceKelKind::PhraseRecovery, 20, &[pk(20)], 2, &[pk(21)], &[pk(31)])];
        let add_t = build_add_recovery(&p0, &sk(1), &[pk(20), pk(22)]);
        let under_t = vec![p0.clone(), add_t.clone(), rotation(&add_t, DeviceKelKind::GuardianRecovery, 22, &[pk(20), pk(22)], 3, &[pk(23)], &[pk(32)])];
        let none = vec![p0.clone(), build_interaction(&p0, &sk(1))];
        cases.push(("counts, does not count, none", vec![counts.clone(), under_t.clone(), none.clone()], Some(0)));
        cases.push(("does not count, none, extended none", vec![under_t.clone(), none.clone(), [none.clone(), vec![build_interaction(&none[1], &sk(1))]].concat()], Some(0)));

        // No recovery anywhere: the lowest first unshared digest.
        let lowest: Vec<Vec<DeviceKelEvent>> = (2..5).map(|n| vec![p0.clone(), build_cooperative(&p0, &sk(1), &pk(n))]).collect();
        let min = (0..3).min_by_key(|&i| digest(&lowest[i][1])).unwrap();
        cases.push(("the lower digest", lowest, Some(min)));

        // A chain extending another, and a third parting below both.
        let base = vec![p0.clone(), build_interaction(&p0, &sk(1))];
        let longer = [base.clone(), vec![build_interaction(&base[1], &sk(1))]].concat();
        let below = vec![p0.clone(), device(&p0, 1, Change::Admitted, &pk(31))];
        let expect = if digest(&below[1]) < digest(&base[1]) { 2 } else { 1 };
        cases.push(("extension", vec![base, longer, below], Some(expect)));

        // The protocol's decision's three chains: P0 commits α; S adds T and rotates under T to T2;
        // X = P0 + S + a rotation under T2; Y = P0 + S + adding α + a rotation under α; Z = P0 + an
        // ordinary event. Weighing only the first rotation after each parting, X stands over both.
        let s1 = build_add_recovery(&p0, &sk(1), &[pk(20), pk(22)]);
        let s2 = rotation(&s1, DeviceKelKind::GuardianRecovery, 22, &[pk(20), pk(22)], 3, &[pk(24)], &[pk(32)]);
        let x = vec![p0.clone(), s1.clone(), s2.clone(), rotation(&s2, DeviceKelKind::PhraseRecovery, 24, &[pk(24)], 4, &[pk(25)], &[pk(33)])];
        let add_alpha = build_add_recovery(&s2, &sk(3), &[pk(24), pk(20)]);
        let y = vec![p0.clone(), s1, s2, add_alpha.clone(), rotation(&add_alpha, DeviceKelKind::PhraseRecovery, 20, &[pk(20), pk(24)], 5, &[pk(26)], &[pk(34)])];
        let z = vec![p0.clone(), build_cooperative(&p0, &sk(1), &pk(6))];
        cases.push(("the decision's three chains", vec![x, y, z], Some(0)));

        // Only the first recovery rotation after the parting is weighed, and no later one in its
        // place: a chain whose first rotation is under an authority added after the parting, and
        // whose later one is under an authority the shared event committed, does not count.
        let p1 = inception(1, &[pk(20), pk(21)], &pk(30));
        let add = build_add_recovery(&p1, &sk(1), &[pk(20), pk(21), pk(22)]);
        let under_added = rotation(&add, DeviceKelKind::GuardianRecovery, 22, &[pk(20), pk(21), pk(22)], 3, &[pk(20)], &[pk(32)]);
        let later = vec![p1.clone(), add, under_added.clone(), rotation(&under_added, DeviceKelKind::PhraseRecovery, 20, &[pk(20)], 4, &[pk(23)], &[pk(33)])];
        let first_counts = vec![p1.clone(), rotation(&p1, DeviceKelKind::PhraseRecovery, 21, &[pk(20), pk(21)], 2, &[pk(24)], &[pk(31)])];
        let ordinary = vec![p1.clone(), build_interaction(&p1, &sk(1))];
        cases.push(("the first rotation alone is weighed", vec![later, first_counts, ordinary], Some(1)));

        let mut differ = Vec::new();
        for (name, chains, expected) in &cases {
            for c in chains {
                verify_chain(c).unwrap_or_else(|why| panic!("{name}: {why}"));
            }
            let ends: Vec<usize> = ORDERS.iter().map(|o| holder_ends_on(chains, o)).collect();
            if ends.iter().any(|&e| Some(e) != *expected) {
                differ.push(format!("{name}: {ends:?}, expected {expected:?}"));
            }
        }
        assert!(differ.is_empty(), "{differ:?}");
    }

    /// A holder of a taken key adds an authority of its own after the parting and rotates under it;
    /// the person rotates under the phrase the inception committed. The person's rotation counts and
    /// the holder's does not, so the person's chain stands over it whoever was shown first; and two
    /// rotations that both count are left to whoever holds one.
    #[test]
    fn a_rotation_under_an_authority_added_after_the_parting_does_not_stand_over_the_persons() {
        let p0 = inception(1, &[pk(20)], &pk(30));
        let added = build_add_recovery(&p0, &sk(1), &[pk(20), pk(29)]);
        let thief = vec![p0.clone(), added.clone(), rotation(&added, DeviceKelKind::PhraseRecovery, 29, &[pk(20), pk(29)], 9, &[pk(28)], &[pk(39)])];
        let person = vec![p0.clone(), rotation(&p0, DeviceKelKind::PhraseRecovery, 20, &[pk(20)], 2, &[pk(21)], &[pk(31)])];
        assert_eq!(settle(&thief, &person), Ok(Settled::Replace));
        assert_eq!(settle(&person, &thief), Ok(Settled::Keep));
        // Two that both count: each keeps what it holds.
        let other = vec![p0.clone(), rotation(&p0, DeviceKelKind::GuardianRecovery, 20, &[pk(20)], 3, &[pk(22)], &[pk(32)])];
        assert_eq!(settle(&person, &other), Ok(Settled::Keep));
        assert_eq!(settle(&other, &person), Ok(Settled::Keep));
        // Another identity's chain is not settled against.
        assert!(settle(&person, &[inception(2, &[pk(20)], &pk(30))]).is_err());
    }

    /// Three chains of which two are of the same standing and the third under both: shown them in
    /// any order, no holder ends on a chain another of the three stands over. A pair whose
    /// rotations both count over a chain with none, and a pair whose rotations both do not count
    /// over a chain with none.
    #[test]
    fn no_holder_ends_on_a_chain_another_stands_over_where_two_are_of_one_standing() {
        let p0 = inception(1, &[pk(20)], &pk(30));
        let none = vec![p0.clone(), build_interaction(&p0, &sk(1))];
        let both_count = vec![
            vec![p0.clone(), rotation(&p0, DeviceKelKind::PhraseRecovery, 20, &[pk(20)], 2, &[pk(21)], &[pk(31)])],
            vec![p0.clone(), rotation(&p0, DeviceKelKind::GuardianRecovery, 20, &[pk(20)], 3, &[pk(22)], &[pk(32)])],
            none.clone(),
        ];
        let neither_counts = {
            let added = build_add_recovery(&p0, &sk(1), &[pk(20), pk(27)]);
            let added2 = build_add_recovery(&p0, &sk(1), &[pk(20), pk(28)]);
            vec![
                vec![p0.clone(), added.clone(), rotation(&added, DeviceKelKind::PhraseRecovery, 27, &[pk(20), pk(27)], 4, &[pk(23)], &[pk(33)])],
                vec![p0.clone(), added2.clone(), rotation(&added2, DeviceKelKind::PhraseRecovery, 28, &[pk(20), pk(28)], 5, &[pk(24)], &[pk(34)])],
                none,
            ]
        };
        let mut stood_over = Vec::new();
        for (name, chains) in [("both count", both_count), ("neither counts", neither_counts)] {
            for c in &chains {
                verify_chain(c).unwrap_or_else(|why| panic!("{name}: {why}"));
            }
            for order in ORDERS {
                let end = holder_ends_on(&chains, &order);
                for other in 0..3 {
                    if settle(&chains[end], &chains[other]) == Ok(Settled::Replace) {
                        stood_over.push(format!("{name}, shown {order:?}: ends on {end}, which {other} stands over"));
                    }
                }
            }
        }
        assert!(stood_over.is_empty(), "{stood_over:#?}");
    }

    /// An addition of recovery authorities that drops a member its predecessor committed is
    /// refused, though it carries the set it commits and is signed by the predecessor's key.
    #[test]
    fn an_addition_that_drops_a_member_of_its_predecessors_set_is_refused() {
        let p0 = inception(1, &[pk(20), pk(21)], &pk(30));
        let keeps = build_add_recovery(&p0, &sk(1), &[pk(20), pk(21), pk(22)]);
        verify_chain(&[p0.clone(), keeps]).expect("an addition that keeps every member stands");
        let drops = build_add_recovery(&p0, &sk(1), &[pk(20), pk(22)]);
        assert!(committed_authorities(&drops).is_some(), "it carries the set it commits");
        let why = verify_chain(&[p0, drops]).expect_err("an addition that drops a member was accepted");
        assert!(why.contains("drops one its predecessor committed"), "{why}");
    }

    /// A whole copy that names no value makes no root and is not whole; nothing panics.
    #[test]
    fn a_whole_copy_naming_no_value_is_not_whole() {
        let mut event = inception(1, &[pk(20)], &pk(30));
        let DeviceCopy::Whole(w) = &mut event.devices else { panic!("the inception is whole") };
        w.values.clear();
        assert!(whole(&event).is_none());
    }

    /// The recovery-rotation builder refuses, and does not panic or build an event the check would
    /// refuse, where the rotation names no device, more values than a whole copy's count holds, an
    /// authority its predecessor's set does not hold, or a kind that is no recovery rotation; and
    /// it builds one that names as many as a count holds.
    #[test]
    fn a_recovery_rotation_the_builder_cannot_make_is_refused() {
        let p0 = inception(1, &[pk(20), pk(21)], &pk(30));
        let many: Vec<[u8; 32]> = (0..=255u16).map(|i| {
            let mut v = [0u8; 32];
            v[..2].copy_from_slice(&i.to_be_bytes());
            v
        }).collect();
        let (s20, s29) = (sk(20), sk(29));
        let (prior, next) = ([pk(20), pk(21)], [pk(22)]);
        let rotation_of = |kind, authority, devices| Rotation {
            kind,
            authority,
            prior_set: &prior,
            identity: pk(2),
            next_set: &next,
            devices,
            window: 86_400,
        };
        let one = [pk(31)];
        let cases = [
            ("no device", rotation_of(DeviceKelKind::PhraseRecovery, &s20, &[][..]), "names none"),
            ("256 values", rotation_of(DeviceKelKind::PhraseRecovery, &s20, &many[..]), "at most 255"),
            ("an authority not in the prior set", rotation_of(DeviceKelKind::GuardianRecovery, &s29, &one[..]), "not one of the set"),
            ("a cooperative rotation", rotation_of(DeviceKelKind::Cooperative, &s20, &one[..]), "guardian or phrase"),
        ];
        let mut wrong = Vec::new();
        for (what, r, says) in &cases {
            match build_recovery_rotation(&p0, r) {
                Err(why) if why.contains(says) => {}
                other => wrong.push(format!("{what}: {:?}", other.map(|e| e.covered.kind))),
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
        let r = rotation_of(DeviceKelKind::PhraseRecovery, &s20, &many[..255]);
        let full = build_recovery_rotation(&p0, &r).expect("255 values fit a count");
        verify_chain(&[p0, full]).expect("and the rotation stands");
    }

    // ── The vectors ──────────────────────────────────────────────────────────────

    struct Vectors {
        /// (name, the predecessor's standing or none for the inception, the event, its signer).
        signed: Vec<(String, Option<Standing>, DeviceKelEvent, SigningKey)>,
    }

    /// One event of each kind, and a withdrawal, from fixed seeds and the fixed salt.
    fn vector_events() -> Vectors {
        let inc = inception(0x11, &[pk(0x21), pk(0x22)], &pk(0x31));
        let coop = build_cooperative(&inc, &sk(0x11), &pk(0x12));
        let add = build_add_recovery(&coop, &sk(0x12), &[pk(0x21), pk(0x22), pk(0x23)]);
        let inter = build_interaction(&add, &sk(0x12));
        let admit = device(&inter, 0x12, Change::Admitted, &pk(0x32));
        let withdraw = device(&admit, 0x12, Change::Withdrawn, &pk(0x31));
        let all = [pk(0x21), pk(0x22), pk(0x23)];
        let phrase = rotation(&withdraw, DeviceKelKind::PhraseRecovery, 0x21, &all, 0x13, &[pk(0x24)], &[pk(0x32), pk(0x33), pk(0x34)]);
        let guardian = rotation(&withdraw, DeviceKelKind::GuardianRecovery, 0x22, &all, 0x14, &[pk(0x25), pk(0x26)], &[pk(0x33)]);
        let chain = vec![inc.clone(), coop.clone(), add.clone(), inter.clone(), admit.clone(), withdraw.clone()];
        let s = verify_chain(&chain).expect("the vector chain stands");
        Vectors {
            signed: vec![
                ("inception".into(), None, inc, sk(0x11)),
                ("cooperative".into(), Some(s[0].clone()), coop, sk(0x11)),
                ("add_recovery".into(), Some(s[1].clone()), add, sk(0x12)),
                ("interaction".into(), Some(s[2].clone()), inter, sk(0x12)),
                ("device_admitted".into(), Some(s[3].clone()), admit, sk(0x12)),
                ("device_withdrawn".into(), Some(s[4].clone()), withdraw, sk(0x12)),
                ("phrase_recovery".into(), Some(s[5].clone()), phrase, sk(0x21)),
                ("guardian_recovery".into(), Some(s[5].clone()), guardian, sk(0x22)),
            ],
        }
    }

    const VECTORS: &str = include_str!("../../../../wire/vectors/kel-event-216.txt");

    fn rows_hex(rows: &[[u8; 32]]) -> String {
        rows.iter().map(hex::encode).collect()
    }

    /// Everything the vectors file holds, made here.
    fn made() -> Vec<(String, String)> {
        let mut made = Vec::new();
        let mut put = |k: &str, v: String| made.push((k.to_string(), v));
        put("salt", hex::encode(SALT));
        for n in [0x11u8, 0x12, 0x13, 0x14, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x31, 0x32, 0x33, 0x34] {
            put(&format!("key_{n:02x}"), hex::encode(pk(n)));
        }
        let v = vector_events();
        for (name, prev, event, _) in &v.signed {
            let outcome = match prev {
                None => check_inception(event).map(|_| Verdict::Valid),
                Some(p) => check(p, event).map(|(v, _)| v),
            };
            let expected = if event.covered.kind.is_recovery() { Verdict::PendingRecovery } else { Verdict::Valid };
            assert_eq!(outcome, Ok(expected), "{name} stands");
            put(&format!("{name}_covered"), hex::encode(event.covered.encode()));
            put(&format!("{name}_digest"), hex::encode(digest(event)));
            put(&format!("{name}_signature"), hex::encode(event.signature));
            put(&format!("{name}_event"), hex::encode(event.encode().expect("the form")));
            if event.covered.kind.names_devices() {
                assert!(whole(event).is_some(), "{name} is whole");
                put(&format!("{name}_event_root_alone"), hex::encode(event.root_alone().encode().expect("the form")));
            }
        }
        // One root with its blinds, leaves and rows: the phrase recovery's three values.
        let values = [pk(0x32), pk(0x33), pk(0x34)];
        let tree = device_tree(&SALT, Change::Admitted, &values);
        put("tree_change", "01".into());
        for (i, ((value, b), l)) in values.iter().zip(&tree.blinds).zip(&tree.leaves).enumerate() {
            put(&format!("tree_value_{i}"), hex::encode(value));
            put(&format!("tree_blind_{i}"), hex::encode(b));
            put(&format!("tree_leaf_{i}"), hex::encode(l));
        }
        for (r, row) in tree.rows.iter().enumerate() {
            put(&format!("tree_row_{r}"), rows_hex(row));
        }
        put("tree_root", hex::encode(tree.root()));
        let phrase = &v.signed[6].2;
        assert_eq!(phrase.covered.device_root, Some(tree.root()), "the tree is the phrase recovery's");
        // The event *One rule for every Ed25519 key and signature* lists as owed.
        let (chain, _) = owed_chain();
        let owed = &chain[1];
        put("owed_predecessor_event", hex::encode(chain[0].encode().unwrap()));
        put("owed_covered", hex::encode(owed.covered.encode()));
        put("owed_digest", hex::encode(digest(owed)));
        put("owed_event", hex::encode(owed.encode().unwrap()));
        put("owed_devices", rows_hex(&admitted(&chain)));
        made
    }

    /// The committed golden encodings are what is made here: every covered form, digest, signature
    /// and event, both shapes of copy under one digest, the root with its blinds, leaves and rows,
    /// and the event *One rule for every Ed25519 key and signature* lists as owed, with the
    /// devices it admits.
    #[test]
    fn the_committed_event_vectors_are_what_is_made() {
        let vectors: Vec<(String, String)> = VECTORS
            .lines()
            .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
            .map(|l| {
                let (k, v) = l.split_once(" = ").expect("a vector line is `name = hex`");
                (k.to_string(), v.to_string())
            })
            .collect();
        let made = made();
        let printed: String = made.iter().map(|(k, v)| format!("{k} = {v}\n")).collect();
        assert_eq!(vectors, made, "kel-event-216.txt differs from what is made:\n{printed}");
        // Both shapes of a copy read back to one digest.
        for (k, v) in &vectors {
            if let Some(name) = k.strip_suffix("_event_root_alone") {
                let alone = DeviceKelEvent::decode(&hex::decode(v).unwrap()).expect("the form");
                let whole_hex = &vectors.iter().find(|(n, _)| n == &format!("{name}_event")).unwrap().1;
                let whole_event = DeviceKelEvent::decode(&hex::decode(whole_hex).unwrap()).expect("the form");
                assert_eq!(digest(&alone), digest(&whole_event), "{name}");
                assert!(whole(&alone).is_none() && whole(&whole_event).is_some(), "{name}");
            }
        }
        // A value read back that is not the form is refused as bytes.
        assert_eq!(DeviceKelEvent::decode(&[]), Err(FormError::Short));
    }
}
