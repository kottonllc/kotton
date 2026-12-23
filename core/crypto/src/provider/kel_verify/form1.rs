// SPDX-License-Identifier: AGPL-3.0-or-later
//! The identity log's form 1, checked: whether an event takes its place after the one before
//! it, where a holder is behind, and which of two chains stands over the other (kotton-protocol's
//! *One handshake admits a device, by the identity's log*). The bytes are
//! [`kotton_wire::kel::form1`]'s; this module is what that crate cannot do without a signature.
//!
//! - **Who signs.** An event that is neither an inception nor a recovery rotation carries as many
//!   signers as the count the event before carries for its kind, and a count event's where its
//!   own counts differ and that is more. A signer is a device whose key, shown with its blind and
//!   six values beside its path, is under the signers' root of the event before; one, and no more
//!   than one, may be an authority that event commits, under the key it shows; at least one is a
//!   device. A key counts once however often it signs, and a signature under a key neither root
//!   shows, of a kind or in a way not known, or that does not check, counts for nothing and
//!   spoils nothing.
//! - **An inception** is signed by a device under its own signers' root.
//! - **A recovery rotation** is one authority's signature under the key it kept, carried with it
//!   and checked against the leaf the rotation's digest covers before the signature is, under an
//!   authority the event before commits, and under no count. It commits neither the leaf it was
//!   signed under nor any leaf a rotation of its chain was signed under. One that says it was
//!   made beside a device carries a device's signature under the signers' root of the event
//!   before; a device's signature beside one made alone counts for nothing.
//! - **Behind.** A holder meets what it does not know only where enough was checked to change the
//!   identity: an event of a kind not known with as many signers as a count event needs, a
//!   rotation whose authority's signature checks and that says a way not known, or a rotation
//!   under an authority of a kind not known whose kept key makes a leaf the event before
//!   commits. There it keeps the event, marked, and holds the log as far as the event before
//!   ([`Chain::marked`]). After an event that names a form not known it takes and keeps nothing,
//!   and is behind there ([`Chain::behind`]). An event with too few signers is refused and puts
//!   no holder behind. An event that is not form 1 as bytes is refused before anything is read.
//! - **Two chains** ([`settle`]) by the form's order, and between two it leaves equal, nothing:
//!   [`Settled::Neither`]. What a side does then is its version's ([`Holder`]).
//!
//! Every value read is in what a digest covers or is carried with a signature, or is what an
//! event carries of its authorities; no salt and no key a whole copy names but did not sign. So a
//! holder of the roots alone reaches the answer a holder of whole copies does on every event.

use std::collections::{BTreeMap, BTreeSet};

use kotton_wire::kel::form1::{
    commitment_path, under_commitment, under_signers_root, Authority, Counts, Covered, Devices, Event, Kept, Kind,
    Made, Signed, Signer, AUTHORITY_PHRASE, FORM, KEY_ED25519, SIGNED_LEN,
};

use crate::ed25519::{Signature, VerifyingKey};
use crate::kept_pair::{KeptKey, KeptSignature};

// ── What a holder holds ──────────────────────────────────────────────────────

/// What a holder holds of an event it took: what the next event is checked against, and what
/// two chains are weighed by. Its debug form shows kinds and numbers, no root, leaf or digest.
#[derive(Clone, PartialEq, Eq)]
pub struct Standing {
    covered: Covered,
    digest: [u8; 32],
    /// The identity's 32 bytes: the inception's digest.
    identity: [u8; 32],
    /// The leaves the event commits, ascending.
    leaves: Vec<[u8; 32]>,
    /// Every leaf a recovery rotation of the chain, up to and with this event, was signed under.
    spent: BTreeSet<[u8; 32]>,
}

impl Standing {
    /// The event's digest.
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }

    /// What the event's digest covers.
    pub fn covered(&self) -> &Covered {
        &self.covered
    }

    /// Whether the event commits the authority whose leaf is `leaf`.
    pub fn commits(&self, leaf: &[u8; 32]) -> bool {
        self.leaves.binary_search(leaf).is_ok()
    }

    /// The leaves the event commits, ascending.
    pub fn leaves(&self) -> &[[u8; 32]] {
        &self.leaves
    }
}

impl std::fmt::Debug for Standing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Standing")
            .field("covered", &self.covered)
            .field("leaves", &self.leaves.len())
            .field("spent", &self.spent.len())
            .finish_non_exhaustive()
    }
}

/// Why a holder is behind at an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Behind {
    /// The event is of a kind not known, and carries as many signers as a count event needs.
    KindNotKnown(u8),
    /// A recovery rotation under an authority of a kind not known, whose kept key makes a leaf
    /// the event before commits.
    AuthorityKindNotKnown(u8),
    /// A recovery rotation whose authority's signature checked, made in a way not known.
    MadeNotKnown(u8),
    /// The last event taken names a form not known: the holder takes no event after it, and
    /// keeps none ([`Chain::behind`]).
    FormNotKnown(u8),
}

/// An event a holder is behind at: kept, marked, and not taken.
#[derive(Clone, PartialEq, Eq)]
pub struct Marked {
    covered: Covered,
    digest: [u8; 32],
    why: Behind,
}

impl Marked {
    /// Why the holder is behind.
    pub fn why(&self) -> Behind {
        self.why
    }

    /// What the event's digest covers.
    pub fn covered(&self) -> &Covered {
        &self.covered
    }

    /// The event's digest.
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }
}

impl std::fmt::Debug for Marked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Marked").field("covered", &self.covered).field("why", &self.why).finish_non_exhaustive()
    }
}

/// What a holder answers on one event, read after the one before it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The event takes its place.
    Valid(Standing),
    /// The holder is behind there.
    Behind(Marked),
    /// The event before names this form, which is not known: the holder neither takes nor keeps
    /// the event, and is behind at the event before.
    NotRead(u8),
}

/// Why an event has no place after the one before it. It puts no holder behind. No variant holds
/// a byte of what it refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("the event is not form 1 as bytes: a count, bound, order, shape or place the form does not allow")]
    NotThisForm,
    #[error("the first event is no inception, or an inception follows another event")]
    NotAnInception,
    #[error("the event does not follow the one before: its identity, sequence number or digest before")]
    NotNext,
    #[error("the event names another form than the one in force, or a form event names no higher form")]
    Form,
    #[error("the authorities carried do not make the commitment")]
    CommitmentNotMade,
    #[error("the event changes what its kind does not change")]
    ChangesWhatItsKindKeeps,
    #[error("an event that adds authorities drops a leaf of the event before, or adds none")]
    DropsALeaf,
    #[error("the event commits a leaf a recovery rotation of its chain was signed under")]
    CommitsASpentLeaf,
    #[error("fewer signers than the event needs, or no device among them")]
    TooFewSigners {
        /// Whether signers of a kind or in a way not known would have made up the number: the log
        /// may have gone on in a way a later version reads.
        noted: bool,
    },
    #[error("no kept key carried with the rotation makes the leaf its digest covers")]
    KeptKeyMakesNoLeaf,
    #[error("the authority that signed the rotation is not one the event before commits")]
    AuthorityNotCommitted,
    #[error("the kept key's signature does not check, both halves")]
    KeptSignature,
    #[error("a rotation made beside a device carries no device's signature that checks")]
    NoDeviceBeside,
}

/// A chain a holder took: the events it took, in order, and the one it is behind at, if any.
/// Nothing after a marked event is read, and nothing after a taken event that names a form not
/// known: the holder is behind there, and keeps no event after it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain {
    taken: Vec<Standing>,
    marked: Option<Marked>,
}

impl Chain {
    /// The events taken, in order.
    pub fn taken(&self) -> &[Standing] {
        &self.taken
    }

    /// The event the holder is behind at, kept and marked.
    pub fn marked(&self) -> Option<&Marked> {
        self.marked.as_ref()
    }

    /// Why the holder is behind on this chain, if it is: at the marked event, or after the last
    /// event taken where that event names a form not known, whether or not anything followed it.
    pub fn behind(&self) -> Option<Behind> {
        if let Some(m) = &self.marked {
            return Some(m.why);
        }
        let last = &self.taken.last()?.covered;
        (last.form_after != FORM).then_some(Behind::FormNotKnown(last.form_after))
    }

    /// How many events the chain holds, a marked one among them.
    pub fn len(&self) -> usize {
        self.taken.len() + usize::from(self.marked.is_some())
    }

    /// Whether the chain holds no event; never, for a chain [`check_chain`] made.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// What the `i`-th event's digest covers, and its digest.
    fn at(&self, i: usize) -> (&Covered, [u8; 32]) {
        match self.taken.get(i) {
            Some(s) => (&s.covered, s.digest),
            None => {
                let m = self.marked.as_ref().filter(|_| i == self.taken.len()).expect("an event of the chain");
                (&m.covered, m.digest)
            }
        }
    }
}

/// An event that has no place in a chain: its index, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("event {at}: {why}")]
pub struct ChainRefused {
    pub at: usize,
    pub why: Refusal,
}

// ── Checking ─────────────────────────────────────────────────────────────────

/// Whether a kept key's signature is checked. Every holder checks it; the property tests over
/// [`settle`] read the rest of the rule alike and take the pair as checked, so that a generated
/// log needs no SLH-DSA signing.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pair {
    Check,
    #[cfg(test)]
    Assume,
}

/// An inception, checked: the first event of a chain.
pub fn check_inception(event: &Event) -> Result<Standing, Refusal> {
    inception(event)
}

/// `event` checked after `prev`, the event a holder took before it.
pub fn check(prev: &Standing, event: &Event) -> Result<Verdict, Refusal> {
    check_as(prev, event, Pair::Check)
}

/// A chain checked from its inception: the events taken, and the one the holder is behind at,
/// after which nothing is read. It stops at an event that names a form not known, and reads
/// nothing after it ([`Chain::behind`]).
pub fn check_chain(events: &[Event]) -> Result<Chain, ChainRefused> {
    chain_as(events, Pair::Check)
}

fn chain_as(events: &[Event], pair: Pair) -> Result<Chain, ChainRefused> {
    let first = events.first().ok_or(ChainRefused { at: 0, why: Refusal::NotAnInception })?;
    let mut taken = vec![inception(first).map_err(|why| ChainRefused { at: 0, why })?];
    for (i, event) in events.iter().enumerate().skip(1) {
        if taken.last().expect("the inception").covered.form_after != FORM {
            break;
        }
        match check_as(taken.last().expect("the inception"), event, pair).map_err(|why| ChainRefused { at: i, why })? {
            Verdict::Valid(s) => taken.push(s),
            Verdict::Behind(m) => return Ok(Chain { taken, marked: Some(m) }),
            Verdict::NotRead(_) => unreachable!("stopped above"),
        }
    }
    Ok(Chain { taken, marked: None })
}

/// The leaves `event` commits, ascending, where what it carries makes its commitment.
fn committed_leaves(event: &Event) -> Result<Vec<[u8; 32]>, Refusal> {
    let authorities = event.committed_authorities().ok_or(Refusal::CommitmentNotMade)?;
    let mut leaves: Vec<[u8; 32]> = authorities.iter().map(Authority::leaf).collect();
    leaves.sort_unstable();
    Ok(leaves)
}

/// An Ed25519 key by the rule, from bytes carried in the length they came with.
fn ed25519_key(bytes: &[u8]) -> Option<VerifyingKey> {
    VerifyingKey::from_bytes(bytes.try_into().ok()?).ok()
}

/// Whether `signature` is `key`'s over `message`, by the rule.
fn ed25519_checks(key: &VerifyingKey, message: &[u8], signature: &[u8]) -> bool {
    let Ok(bytes) = <[u8; 64]>::try_from(signature) else { return false };
    key.verify(message, &Signature::from_bytes(&bytes)).is_ok()
}

/// Who signed an event, counted under the roots of the event before.
struct Signers {
    /// The devices' keys whose signatures check, each once.
    devices: BTreeSet<[u8; 32]>,
    /// Whether an authority the event before commits signed under the key it shows.
    authority: bool,
    /// Signatures of a kind or in a way not known, which count for nothing.
    not_known: usize,
}

impl Signers {
    /// How many count: each device once, and one authority whose key is no device's.
    fn counted(&self) -> usize {
        self.devices.len() + usize::from(self.authority)
    }
}

/// The signers of `signatures` over `message`, under `signers_root` and `commitment`, the roots
/// of the event before.
fn signers(signatures: &[Signed], message: &[u8; SIGNED_LEN], signers_root: &[u8; 32], commitment: &[u8; 32]) -> Signers {
    let mut out = Signers { devices: BTreeSet::new(), authority: false, not_known: 0 };
    let mut authorities: BTreeSet<[u8; 32]> = BTreeSet::new();
    for s in signatures {
        match &s.signer {
            Signer::Device { key, blind, path } => {
                if key.kind != KEY_ED25519 {
                    out.not_known += 1;
                    continue;
                }
                if !under_signers_root(key, blind, path, signers_root) {
                    continue;
                }
                if let Some(k) = ed25519_key(&key.bytes).filter(|k| ed25519_checks(k, message, &s.signature)) {
                    out.devices.insert(*k.as_bytes());
                }
            }
            Signer::Authority { kind, shown, kept: Kept::Digest(kept_digest), path } => {
                if *kind != AUTHORITY_PHRASE {
                    out.not_known += 1;
                    continue;
                }
                let leaf = Authority { kind: *kind, shown: shown.clone(), kept_digest: *kept_digest }.leaf();
                if !under_commitment(&leaf, path, commitment) {
                    continue;
                }
                if let Some(k) = ed25519_key(shown).filter(|k| ed25519_checks(k, message, &s.signature)) {
                    authorities.insert(*k.as_bytes());
                }
            }
            // A kept key signs a recovery rotation and nothing else.
            Signer::Authority { kept: Kept::Key(_), .. } => {}
            Signer::NotKnown { .. } => out.not_known += 1,
        }
    }
    // One authority counts, and a key counts once: an authority whose shown key is a device's
    // that signed adds nothing.
    out.authority = authorities.iter().any(|a| !out.devices.contains(a));
    out
}

/// How many signers an event of `kind` with `own` counts needs after an event that carries
/// `before`: its kind's count, and a count event's where the counts change and that is more. A
/// kind not known, and a form event, are held to a count event's.
fn needed(before: &Counts, kind: Kind, own: &Counts) -> usize {
    let base = match kind {
        Kind::Device => before.device,
        Kind::AddsAuthorities => before.authorities,
        Kind::Count | Kind::Form | Kind::NotKnown(_) => before.count,
        Kind::Inception | Kind::RecoveryRotation => 0,
    };
    usize::from(if own != before { base.max(before.count) } else { base })
}

fn inception(event: &Event) -> Result<Standing, Refusal> {
    event.well_formed().map_err(|_| Refusal::NotThisForm)?;
    let c = &event.covered;
    if c.kind != Kind::Inception {
        return Err(Refusal::NotAnInception);
    }
    if c.form_after != FORM {
        return Err(Refusal::Form);
    }
    let leaves = committed_leaves(event)?;
    let message = c.signed_message();
    // The one key under its signers' root; an authority's signature counts for nothing here.
    let s = signers(&event.signatures, &message, &c.signers_root, &[0; 32]);
    if s.devices.is_empty() {
        return Err(Refusal::TooFewSigners { noted: s.not_known > 0 });
    }
    let digest = c.digest();
    Ok(Standing { covered: c.clone(), digest, identity: digest, leaves, spent: BTreeSet::new() })
}

fn check_as(prev: &Standing, event: &Event, pair: Pair) -> Result<Verdict, Refusal> {
    let c = &event.covered;
    let p = &prev.covered;
    let digest = c.digest();
    if p.form_after != FORM {
        return Ok(Verdict::NotRead(p.form_after));
    }
    event.well_formed().map_err(|_| Refusal::NotThisForm)?;
    if c.kind == Kind::Inception {
        return Err(Refusal::NotAnInception);
    }
    if c.identity != prev.identity || Some(c.seq) != p.seq.checked_add(1) || c.prev != prev.digest {
        return Err(Refusal::NotNext);
    }
    let form_kept = c.form_after == p.form_after;
    let standing = |leaves: Vec<[u8; 32]>, spent: BTreeSet<[u8; 32]>| Standing {
        covered: c.clone(),
        digest,
        identity: prev.identity,
        leaves,
        spent,
    };
    let message = c.signed_message();
    let enough = |needed: usize| -> Result<(), Refusal> {
        let s = signers(&event.signatures, &message, &p.signers_root, &p.commitment);
        if s.devices.is_empty() || s.counted() < needed {
            return Err(Refusal::TooFewSigners { noted: s.counted() + s.not_known >= needed.max(1) });
        }
        Ok(())
    };
    let need = needed(&p.counts, c.kind, &c.counts);
    match c.kind {
        Kind::Inception => unreachable!("refused above"),
        Kind::RecoveryRotation => rotation(prev, event, pair),
        Kind::NotKnown(n) => {
            enough(need)?;
            Ok(Verdict::Behind(Marked { covered: c.clone(), digest, why: Behind::KindNotKnown(n) }))
        }
        Kind::Device => {
            if !form_kept {
                return Err(Refusal::Form);
            }
            if c.commitment != p.commitment {
                return Err(Refusal::ChangesWhatItsKindKeeps);
            }
            enough(need)?;
            Ok(Verdict::Valid(standing(prev.leaves.clone(), prev.spent.clone())))
        }
        Kind::AddsAuthorities => {
            if !form_kept {
                return Err(Refusal::Form);
            }
            if c.signers_root != p.signers_root {
                return Err(Refusal::ChangesWhatItsKindKeeps);
            }
            let leaves = committed_leaves(event)?;
            if leaves.len() <= prev.leaves.len() || prev.leaves.iter().any(|l| leaves.binary_search(l).is_err()) {
                return Err(Refusal::DropsALeaf);
            }
            if leaves.iter().any(|l| prev.spent.contains(l)) {
                return Err(Refusal::CommitsASpentLeaf);
            }
            enough(need)?;
            Ok(Verdict::Valid(standing(leaves, prev.spent.clone())))
        }
        Kind::Count => {
            if !form_kept {
                return Err(Refusal::Form);
            }
            if c.signers_root != p.signers_root || c.commitment != p.commitment {
                return Err(Refusal::ChangesWhatItsKindKeeps);
            }
            enough(need)?;
            Ok(Verdict::Valid(standing(prev.leaves.clone(), prev.spent.clone())))
        }
        Kind::Form => {
            if c.form_after <= p.form_after {
                return Err(Refusal::Form);
            }
            if c.signers_root != p.signers_root || c.commitment != p.commitment || c.counts != p.counts {
                return Err(Refusal::ChangesWhatItsKindKeeps);
            }
            enough(need)?;
            Ok(Verdict::Valid(standing(prev.leaves.clone(), prev.spent.clone())))
        }
    }
}

/// A recovery rotation after `prev`.
fn rotation(prev: &Standing, event: &Event, pair: Pair) -> Result<Verdict, Refusal> {
    let c = &event.covered;
    let p = &prev.covered;
    if c.form_after != p.form_after {
        return Err(Refusal::Form);
    }
    let leaf = c.authority_leaf.expect("a recovery rotation's digest covers a leaf, by the form");
    let leaves = committed_leaves(event)?;
    if leaves.binary_search(&leaf).is_ok() || leaves.iter().any(|l| prev.spent.contains(l)) {
        return Err(Refusal::CommitsASpentLeaf);
    }
    let message = c.signed_message();

    // The authority's signature under its kept key: the key checked against the leaf first, then
    // that the event before commits the leaf, then the signature.
    let mut refusal = Refusal::KeptKeyMakesNoLeaf;
    let mut by: Option<u8> = None;
    for s in &event.signatures {
        let Signer::Authority { kind, shown, kept: Kept::Key(kept), path } = &s.signer else { continue };
        let carried = Authority { kind: *kind, shown: shown.clone(), kept_digest: Authority::kept_digest_of(*kind, kept) };
        if carried.leaf() != leaf {
            continue;
        }
        if !under_commitment(&leaf, path, &p.commitment) {
            refusal = Refusal::AuthorityNotCommitted;
            continue;
        }
        if *kind != AUTHORITY_PHRASE {
            by.get_or_insert(*kind);
            continue;
        }
        let checks = match pair {
            Pair::Check => KeptKey::from_bytes(kept)
                .and_then(|k| KeptSignature::from_bytes(&s.signature).and_then(|sig| k.verify_rotation(c, &sig)))
                .is_ok(),
            #[cfg(test)]
            Pair::Assume => true,
        };
        if checks {
            by = Some(AUTHORITY_PHRASE);
            break;
        }
        refusal = Refusal::KeptSignature;
    }
    let Some(kind) = by else { return Err(refusal) };

    if c.made == Made::BesideDevice {
        let s = signers(&event.signatures, &message, &p.signers_root, &p.commitment);
        if s.devices.is_empty() {
            return Err(Refusal::NoDeviceBeside);
        }
    }
    let mut spent = prev.spent.clone();
    spent.insert(leaf);
    let digest = c.digest();
    let marked = |why| Ok(Verdict::Behind(Marked { covered: c.clone(), digest, why }));
    if kind != AUTHORITY_PHRASE {
        return marked(Behind::AuthorityKindNotKnown(kind));
    }
    if let Made::NotKnown(v) = c.made {
        return marked(Behind::MadeNotKnown(v));
    }
    Ok(Verdict::Valid(Standing { covered: c.clone(), digest, identity: prev.identity, leaves, spent }))
}

// ── Writing a recovery rotation ──────────────────────────────────────────────

/// What a recovery rotation sets anew, beside the event it follows.
#[derive(Clone)]
pub struct RotationDraft {
    /// The signers' root over the devices that stand after it.
    pub signers_root: [u8; 32],
    /// Its device root, and what is carried of the devices it names.
    pub device_root: [u8; 32],
    pub devices: Devices,
    pub counts: Counts,
    /// The authorities it commits, ascending by leaf.
    pub authorities: Vec<Authority>,
    /// How it was made. One that says 1 is given its device's signature by the caller.
    pub made: Made,
}

/// A recovery rotation after `prev`, signed under the key `authority` kept: the one place a kept
/// key signs. It is refused unless `authority` is of kind 1, keeps the key `kept` signs under,
/// is committed by `prev`, and is not among the authorities the draft commits. Signing takes
/// about 0.8 s: a caller in async code runs this under `spawn_blocking`.
pub fn write_recovery_rotation(
    prev: &Standing,
    draft: RotationDraft,
    authority: &Authority,
    kept: &crate::kept_pair::KeptSigningKey,
) -> Result<Event, Refusal> {
    let p = &prev.covered;
    let kept_bytes = kept.kept_key().to_bytes();
    if authority.kind != AUTHORITY_PHRASE || authority.kept_digest != Authority::kept_digest_of(authority.kind, &kept_bytes) {
        return Err(Refusal::KeptKeyMakesNoLeaf);
    }
    let leaf = authority.leaf();
    let path = commitment_path(&prev.leaves, &leaf).ok_or(Refusal::AuthorityNotCommitted)?;
    let covered = Covered {
        identity: prev.identity,
        seq: p.seq + 1,
        prev: prev.digest,
        kind: Kind::RecoveryRotation,
        signers_root: draft.signers_root,
        counts: draft.counts,
        commitment: kotton_wire::kel::form1::commitment(&draft.authorities.iter().map(Authority::leaf).collect::<Vec<_>>())
            .map_err(|_| Refusal::CommitmentNotMade)?,
        device_root: Some(draft.device_root),
        authority_leaf: Some(leaf),
        made: draft.made,
        form_after: p.form_after,
    };
    if draft.authorities.iter().any(|a| a.leaf() == leaf || prev.spent.contains(&a.leaf())) {
        return Err(Refusal::CommitsASpentLeaf);
    }
    let signature = kept.sign_rotation(&covered).map_err(|_| Refusal::KeptSignature)?;
    let signer = Signer::Authority {
        kind: authority.kind,
        shown: authority.shown.clone(),
        kept: Kept::Key(kept_bytes.to_vec()),
        path,
    };
    Ok(Event::new(covered, vec![Signed { signer, signature: signature.as_bytes().to_vec() }], draft.authorities, draft.devices))
}

// ── Two chains ───────────────────────────────────────────────────────────────

/// Which of two chains stands, by the form's order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Settled {
    /// The first stands over the second.
    First,
    /// The second stands over the first.
    Second,
    /// The order leaves the two equal, or they are one chain. Nothing is chosen.
    Neither,
}

/// Why two chains were not settled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unsettled {
    #[error("the two chains are not one identity's")]
    NotOneIdentity,
}

/// The place of the first recovery rotation at or after `from`, one a holder is behind at among
/// them.
fn first_rotation_at(chain: &Chain, from: usize) -> Option<usize> {
    (from..chain.len()).find(|&i| chain.at(i).0.kind == Kind::RecoveryRotation)
}

/// The first recovery rotation at or after `parting`, and whether it counts: whether `shared`
/// commits the authority that signed it.
fn first_rotation(chain: &Chain, parting: usize, shared: &Standing) -> Option<bool> {
    first_rotation_at(chain, parting).map(|i| {
        shared.commits(&chain.at(i).0.authority_leaf.expect("a recovery rotation's digest covers a leaf, by the form"))
    })
}

/// Which of two chains stands where one of them at least holds a recovery rotation from the parting
/// on, by the first each holds: whether it counts, or none. No event before a rotation is read.
fn by_rotations(x: Option<bool>, y: Option<bool>) -> Settled {
    // None before one that does not count, and that before one that does.
    match x.cmp(&y) {
        std::cmp::Ordering::Greater => Settled::First,
        std::cmp::Ordering::Less => Settled::Second,
        std::cmp::Ordering::Equal => Settled::Neither,
    }
}

/// Settle two chains of one identity by the form's order. A chain that extends another stands
/// over it. Two that part are weighed at the first event they do not share: on each, the first
/// recovery rotation at or after it, which counts only where the last event they share commits
/// its authority. A chain whose rotation counts stands over one whose does not, strictly and
/// whatever backed either; then one with a rotation over one with none. Where neither holds one,
/// the first unshared events are weighed: the one that needed more signers, by the counts the
/// last shared event carries; then a form event over one that is not; then the lower digest.
/// Where both hold a rotation that counts, or both one that does not, the order leaves them
/// equal and this answers [`Settled::Neither`]: it never chooses between them.
///
/// An event a holder is behind at is weighed by what its digest covers: a kind not known as a
/// count event, a rotation as a rotation, whose leaf says whether it counts.
pub fn settle(first: &Chain, second: &Chain) -> Result<Settled, Unsettled> {
    let (a, b) = (first, second);
    if a.is_empty() || b.is_empty() || a.at(0).1 != b.at(0).1 {
        return Err(Unsettled::NotOneIdentity);
    }
    let parting = (0..a.len().min(b.len())).take_while(|&i| a.at(i).1 == b.at(i).1).count();
    if parting == a.len() && parting == b.len() {
        return Ok(Settled::Neither);
    }
    if parting == b.len() {
        return Ok(Settled::First);
    }
    if parting == a.len() {
        return Ok(Settled::Second);
    }
    // A chain holds nothing after an event that names a form not known, so the last shared
    // event, which both chains go on from, names this form.
    let shared = a.taken.get(parting - 1).expect("a shared event before a parting is taken");
    debug_assert_eq!(shared.covered.form_after, FORM);
    let by = |ord: std::cmp::Ordering| match ord {
        std::cmp::Ordering::Greater => Settled::First,
        std::cmp::Ordering::Less => Settled::Second,
        std::cmp::Ordering::Equal => Settled::Neither,
    };
    let (x, y) = (first_rotation(a, parting, shared), first_rotation(b, parting, shared));
    if x.is_some() || y.is_some() {
        return Ok(by_rotations(x, y));
    }
    let (ea, eb) = (a.at(parting).0, b.at(parting).0);
    let need = |e: &Covered| needed(&shared.covered.counts, e.kind, &e.counts);
    let signers = need(ea).cmp(&need(eb));
    let form = (ea.kind == Kind::Form).cmp(&(eb.kind == Kind::Form));
    // The lower digest stands: reversed, so that the greater answer is the first's.
    let digest = b.at(parting).1.cmp(&a.at(parting).1);
    Ok(by(signers.then(form).then(digest)))
}

// ── A side shown chains: version 1's rule ───────────────────────────────────

/// The most chains a side keeps beside the one it holds. Where one more would be kept it drops
/// one ([`Holder`]), and counts it among the chains it was shown and did not keep.
pub const MAX_KEPT_CHAINS: usize = 16;
/// The most events a side keeps of what an initiator it has not admitted shows it of a chain, from
/// the parting on, or from where that chain leaves one the side left at a recovery less than 30 days
/// ago and keeps, as the side held it; and, from the parting on, of a chain it counts again. Of any
/// other it keeps every event ([`Holder`]).
pub const MAX_KEPT_EVENTS: usize = 64;

/// A day, in the seconds a side's clock counts.
const DAY: u64 = 86_400;
/// How long a side holds a recovery rotation whose backing is not current before it acts on it.
const HOLD: u64 = 7 * DAY;
/// How long after a signers' root was replaced at a side it still honours a backing shown under
/// it: the days in which an answer made beside a device is taken.
const ANSWER: u64 = 30 * DAY;

/// What a side did when shown a chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shown {
    /// It holds the chain already, or one that extends it.
    Held,
    /// The chain extends the one it holds, which it took in its place, as far as it acts on now.
    Extended,
    /// It left the chain it held for one the order stands over it, or for an equal whose backing
    /// it honours, from the parting on, and keeps the one it held beside it.
    Replaced,
    /// The chain it holds stands over the one shown, which it keeps beside it.
    KeptBeside,
    /// The order leaves the two equal: it keeps the one it holds, keeps the other beside it, and
    /// tells its person.
    LeftEqual,
    /// It holds the chain's recovery rotation through seven days and goes on meanwhile with the
    /// chain it holds ([`Holder::answer`]).
    Holding,
    /// It cannot check the chain's recovery rotation: it keeps the chain beside, marked, has not
    /// acted on it and runs no period for it.
    Behind(Behind),
    /// It keeps the most chains it keeps, and dropped this one: it is among those it was shown and
    /// did not keep ([`Holder::not_kept`]).
    NotKept,
}

/// What a side answers for a chain ([`Holder::answer`]). Every instant is in the time the side has
/// counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// It keeps nothing of the chain, or a beginning of it and not its first recovery rotation from
    /// the parting on.
    NotKept,
    /// It is behind at the chain's recovery rotation: it has not acted on it, and no period runs
    /// for it there.
    Behind(Behind),
    /// It holds the chain's recovery rotation, first shown at `shown`, until `until`, and then
    /// acts on it if the order then stands it over the chain it holds.
    Held { shown: u64, until: u64 },
    /// It holds the chain, or one that extends it. `acted` is when it acted on the last recovery
    /// rotation the chain holds: none where it took that rotation with a log first taken whole, or
    /// the chain holds none. `answer_until` is when it stops taking, in that rotation's place, an
    /// equal made beside a device: none where it takes none, having honoured the rotation's backing.
    Holds { acted: Option<u64>, answer_until: Option<u64> },
    /// It keeps the chain beside the one it holds, or a beginning of it with its first recovery
    /// rotation from the parting on where it holds one, and holds nothing of it through days. It is
    /// said too of a chain that extends one kept by events the side was never shown. So it says
    /// neither that the chain need not be shown again nor that the side can give it whole.
    Kept,
}

/// Why what a side wrote was not read back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NotReadBack {
    #[error("the bytes are not all of what a side wrote, and nothing else")]
    NotWhole,
    #[error("the bytes are whole, and in form {0}, which this code does not read")]
    AnotherForm(u8),
    #[error("the chains are not those the side held and kept when it wrote")]
    OtherChains,
}

/// When a side acted on a recovery rotation of the chain it holds, and whether it honoured the
/// rotation's backing then. One it took with a log first taken whole is held as honoured.
#[derive(Clone, Copy)]
struct Acted {
    on: Option<u64>,
    honoured: bool,
}

/// When a side was first shown a chain it keeps, as its bound orders it: an instant, and how many
/// chains it had then been shown; the first of these for the chain's first recovery rotation, the
/// second for the chain.
type Order = ((u64, u64), (u64, u64));

/// That a side left a chain at a recovery ([`Holder`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Left {
    /// When it last did.
    on: u64,
    /// How many chains it had then left so, this one among them: of two left at one instant the
    /// greater was left last.
    nth: u64,
    /// How many of the chain's events, from the inception, the side held when it left it: the most,
    /// where it left it more than once. Set at the leaving, and moved by nothing the side is shown.
    held_to: usize,
}

impl Left {
    /// Which of two was left last.
    fn order(self) -> (u64, u64) {
        (self.on, self.nth)
    }

    /// Of one chain left twice, or of a chain and an extension of it: the later leaving, and the
    /// most the side held of it at either.
    fn with(self, other: Self) -> Self {
        let last = if self.order() < other.order() { other } else { self };
        Self { held_to: self.held_to.max(other.held_to), ..last }
    }

    /// The same of two chains of which either may have been left at no recovery.
    fn of_both(a: Option<Self>, b: Option<Self>) -> Option<Self> {
        a.into_iter().chain(b).reduce(Self::with)
    }
}

/// What a side keeps of a recovery rotation above events it does not keep: what the order reads of
/// it and what tells it when it is shown again. It is not the event, which cannot be checked without
/// those beneath it: the side acts on nothing kept so and gives it to no one. When it was first
/// shown is kept with every other rotation's ([`Holder::first_shown`]).
#[derive(Clone, PartialEq, Eq)]
struct Above {
    digest: [u8; 32],
    /// Its place in its chain.
    at: usize,
    /// The leaf of the authority that signed it.
    leaf: [u8; 32],
}

/// A chain a side keeps beside the one it holds.
#[derive(Clone)]
struct KeptChain {
    /// Every event it keeps of it, in a row from the inception.
    chain: Chain,
    /// The first recovery rotation from the parting on, where the side counted the chain again and
    /// that lies above the events it keeps.
    above: Option<Above>,
    /// When it, or a beginning of it, was first kept: the instant, and how many chains the side
    /// had then been shown.
    shown: (u64, u64),
    /// When the side last left it at a recovery ([`Holder`]), and what it held of it, where it did.
    left: Option<Left>,
}

impl KeptChain {
    fn whole(chain: Chain, shown: (u64, u64), left: Option<Left>) -> Self {
        Self { chain, above: None, shown, left }
    }

    /// Whether `c` holds all that is kept of it.
    fn is_in(&self, c: &Chain) -> bool {
        is_prefix(&self.chain, c) && self.above.as_ref().is_none_or(|a| a.is_in(c))
    }

    /// Whether all that is kept of `other` is kept of this one.
    fn holds(&self, other: &Self) -> bool {
        is_prefix(&other.chain, &self.chain)
            && other.above.as_ref().is_none_or(|a| a.is_in(&self.chain) || self.above.as_ref() == Some(a))
    }
}

impl Above {
    /// The recovery rotation at `at` of `c`.
    fn of(c: &Chain, at: usize) -> Self {
        let (covered, digest) = c.at(at);
        Self { digest, at, leaf: covered.authority_leaf.expect("a recovery rotation's digest covers a leaf, by the form") }
    }

    /// Whether `c` holds it.
    fn is_in(&self, c: &Chain) -> bool {
        self.at < c.len() && c.at(self.at).1 == self.digest
    }
}

/// A chain a side keeps, as it writes it: its last event, and the rest of [`KeptChain`].
type KeptRow = ([u8; 32], Option<Above>, (u64, u64), Option<Left>);

/// A side that holds one chain of an identity and is shown others: version 1's rule.
///
/// Its clock is handed to it, in seconds, and is one that only runs and that nobody sets: how long
/// the side, or its machine, has been running, and never the date. It counts only what passes
/// between one reading and the next. A reading earlier than one it was handed counts as that one,
/// so a clock set back opens no period again. What it keeps outlasts a restart
/// ([`Holder::written`], [`Holder::read_back`]), and it then goes on from the time it had counted:
/// the days it was off it did not see pass and does not count, and a clock set forward meanwhile
/// ends no hold early. It keeps when it was first shown each recovery rotation, and each signers'
/// root it has had in force with when that root was replaced there; a root is in force while the
/// chain it holds ends under it. It names a root by the event that set it, never by its bytes: two
/// events that carry the same bytes set two roots, each in force, replaced and in reach by its own
/// event.
///
/// It acts at once on an event that is no recovery rotation, as the order has it, and on a
/// rotation whose backing is current. Any other rotation that extends the chain it holds, or that
/// the order stands over it, it holds seven days from when it was first shown it, going on
/// meanwhile with the chain it holds and taking that chain's further events; when the days end it
/// acts on it if the order then stands it over what it holds. Between two the order leaves equal
/// it keeps the one it holds but for one move, made once at a parting: it leaves a rotation it
/// acted on without honouring a backing for an equal whose backing it honours, as soon as it holds
/// both and keeps, with every event beneath it, no rotation first shown it seven days ago or more
/// that stands over that equal. It never leaves a rotation whose backing it honoured when it acted,
/// nor one in a log it first took whole. When it is shown a chain, and when a period of its own
/// ends, it makes the moves this gives, one after another, and stops where it gives none. Of two it
/// may act on at once it acts on the one it was first shown; it prefers by nothing a writer
/// chooses. A rotation it cannot check it keeps beside, marked, and it takes nothing from it. It
/// reads only what it was shown and when, and asks no other holder.
///
/// Of a chain it keeps beside the one it holds it keeps the events from the parting on that it was
/// shown, in a row, with none left out between the first and the last. It keeps every event shown
/// it by a device it admits by the log it holds, or by a responder it checked, and every event it
/// has itself held, whatever their number and whatever their size, for as long as one of three
/// things is so: the chain it holds does not stand over that chain; it honours the backing of the
/// first recovery rotation that chain holds from the parting on; or it left the chain at a recovery
/// less than 30 days ago. A chain of which none is so it counts again: it keeps the first
/// [`MAX_KEPT_EVENTS`] events from the parting, and, where the first recovery rotation from the
/// parting on lies past them, that rotation with the day it was first shown, and no event between.
/// It keeps of that rotation what the order reads and what tells it when it is shown again. It does
/// not act on a rotation it keeps so. It counts again whenever the chain it holds changes and as
/// each of the three ends, from where each chain then parts from the one it holds.
///
/// Of what an initiator it has not admitted shows it, it keeps no event past the
/// [`MAX_KEPT_EVENTS`]th from the parting as that stands at the showing. Where the chain shown
/// follows, past the parting, a chain the side left at a recovery less than 30 days ago and keeps,
/// they are counted from where it leaves that chain as the side held it when it left it, which
/// nothing shown since moves. So of a kept chain at most [`MAX_KEPT_EVENTS`] events are ones the side
/// never held and was shown by no device it admits and no responder it checked. An event it does not
/// keep is to it an event it has not been shown, which it takes when it is next shown. So while one of
/// the three is so it keeps every recovery rotation a device it admits or a responder it checked
/// showed it, and every event beneath it, and when a rotation's days end it holds all that the act
/// takes. Who showed it a chain decides that and nothing else, and it keeps no record of who did.
///
/// It keeps at most [`MAX_KEPT_CHAINS`] such chains, one chain for a chain and any extension of it,
/// and one where what it keeps of one is all kept of the other. Where one more would be kept it
/// drops one: first a chain that the chain it holds stands over and that holds no recovery rotation
/// from the parting on, the last shown first; then one the chain it holds stands over that holds
/// one, the last shown first; then the last shown of the rest. It never drops a rotation it is
/// holding through its seven days that is the first it was shown of those it is holding of that
/// standing, the first chain it was shown whose backing it honours among those the chain it holds
/// does not stand over, nor a chain it left at a recovery less than 30 days ago, which is one it
/// left when it acted on a recovery it held or moved between two equals, and may be more than one.
/// Such a chain is one for its 30 days though the side holds it again in them and leaves it by
/// another move. A recovery it held is one whose backing was not current when it acted. A chain it
/// left for a rotation whose backing was current, or by a move that takes no rotation, is counted
/// as any. A rotation is of one standing however many kept chains hold it, and with each the order
/// leaves it equal to. Were every chain kept one it never drops, it drops, of the rotations it is
/// holding, the last shown of those another it is holding stands over, and never one no kept chain
/// stands over, the first whose backing it honours, nor a chain it left at a recovery in those
/// days; and where there is none of those, of the chains it left so, other than the first whose
/// backing it honours and the one it left first, the one it left last. A chain is shown when it, or
/// a beginning of it, was first kept, and a rotation when it was first shown.
#[derive(Clone)]
pub struct Holder {
    held: Chain,
    /// When the chain held, or a beginning of it it acted on, was first kept: its place among the
    /// chains kept should it leave it.
    held_shown: (u64, u64),
    /// Each chain it left at a recovery less than 30 days ago that the chain held now holds, by how
    /// many events it has: left again, whatever the move, it is still one left then. Left again at a
    /// recovery it takes the mark of that leaving, which is the later, and so it is wherever the side
    /// came back to it by a rotation past its end: a chain that parts within it and stands over that
    /// rotation, or equals it, holds one whose backing is not current, since the root in force was set
    /// at that rotation or after it. So this mark decides only where the side came back by a rotation
    /// the chain itself holds.
    held_left: BTreeMap<usize, Left>,
    /// The chains kept beside the one held, those shown first first.
    beside: Vec<KeptChain>,
    /// How much time it has counted: an instant of the side's own, from the first reading it was
    /// handed on, across every restart.
    now: u64,
    /// The latest reading it was handed since it last began.
    reading: u64,
    /// How many chains it has been shown: the order among those shown at one instant.
    shows: u64,
    /// How many chains it was shown and did not keep.
    not_kept: u64,
    /// How many chains it left at a recovery: the order among those left at one instant.
    lefts: u64,
    /// When it was first shown each recovery rotation it keeps, by digest, and in what order.
    first_shown: BTreeMap<[u8; 32], (u64, u64)>,
    /// Each signers' root it has had in force, by the digest of the event that set it: none while
    /// in force, or when it was replaced.
    roots: BTreeMap<[u8; 32], Option<u64>>,
    /// The recovery rotations of the chain it holds, by digest.
    acted: BTreeMap<[u8; 32], Acted>,
    /// How long it holds a recovery rotation whose backing is not current.
    hold_for: u64,
    /// How long after a root was replaced it honours a backing shown under it.
    answer_for: u64,
    /// How many events it keeps from the parting on where it does not keep every one.
    most_events: usize,
    /// Each move it made: when, from which chain, to which.
    #[cfg(test)]
    moves: Vec<(u64, Chain, Chain)>,
    /// Whether it counts no chain again: the side the rule is held against.
    #[cfg(test)]
    keeps_every_event: bool,
}

impl std::fmt::Debug for Holder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Holder")
            .field("held", &self.held)
            .field("beside", &self.beside.len())
            .field("not_kept", &self.not_kept)
            .field("now", &self.now)
            .field("first_shown", &self.first_shown.len())
            .field("roots", &self.roots.len())
            .finish_non_exhaustive()
    }
}

impl Holder {
    /// A side that first takes `chain` whole, at pairing or at enrolment, at `now`: it has had in
    /// force only the signers' root the chain ends under, and holds every recovery rotation in it
    /// as settled. A rotation in it that it cannot check it keeps beside, marked.
    pub fn new(chain: Chain, now: u64) -> Self {
        Self::with_periods(chain, now, HOLD, ANSWER)
    }

    /// The same, holding a rotation for `hold` and honouring a backing under a replaced root for
    /// `answer` where version 1 says seven days and 30.
    fn with_periods(chain: Chain, now: u64, hold: u64, answer: u64) -> Self {
        let held = checked_part(&chain);
        let shown = (now, 0);
        let beside = if held == chain { Vec::new() } else { vec![KeptChain::whole(chain, shown, None)] };
        let roots = BTreeMap::from([(set_by(&held, held.taken.len() - 1), None)]);
        let acted = rotations(&held, 0).map(|(_, d)| (d, Acted { on: None, honoured: true })).collect();
        Self {
            held,
            held_shown: shown,
            held_left: BTreeMap::new(),
            beside,
            now,
            reading: now,
            shows: 0,
            not_kept: 0,
            lefts: 0,
            first_shown: BTreeMap::new(),
            roots,
            acted,
            hold_for: hold,
            answer_for: answer,
            most_events: MAX_KEPT_EVENTS,
            #[cfg(test)]
            moves: Vec::new(),
            #[cfg(test)]
            keeps_every_event: false,
        }
    }

    /// What it keeps for the rule beside its chains, as bytes to keep with its log: how much time it
    /// has counted, when it was first shown each recovery rotation it keeps, each signers' root it
    /// has had in force and when that was replaced, when it acted on each rotation it holds and
    /// whether it honoured its backing, which chains it keeps, since when, when it left one at a
    /// recovery, in what order and how many of its events it then held, and what it keeps of a
    /// rotation above the events it keeps. It names each by an event's digest: the chains are the
    /// log's to keep. A digest of the bytes ends them, which tells what is damaged from what is whole,
    /// and not who wrote it.
    pub fn written(&self) -> Vec<u8> {
        let mut out = vec![WRITTEN];
        out.extend(last(&self.held));
        put_pair(&mut out, self.held_shown);
        for n in [self.now, self.shows, self.not_kept, self.lefts] {
            put(&mut out, n);
        }
        put(&mut out, self.beside.len() as u64);
        for k in &self.beside {
            out.extend(last(&k.chain));
            out.push(u8::from(k.above.is_some()));
            if let Some(a) = &k.above {
                out.extend(a.digest);
                put(&mut out, a.at as u64);
                out.extend(a.leaf);
            }
            put_pair(&mut out, k.shown);
            out.push(u8::from(k.left.is_some()));
            if let Some(left) = k.left {
                put_left(&mut out, left);
            }
        }
        put(&mut out, self.held_left.len() as u64);
        for (&len, &left) in &self.held_left {
            put(&mut out, len as u64);
            put_left(&mut out, left);
        }
        put(&mut out, self.first_shown.len() as u64);
        for (d, &t) in &self.first_shown {
            out.extend(d);
            put_pair(&mut out, t);
        }
        put(&mut out, self.roots.len() as u64);
        for (d, &t) in &self.roots {
            out.extend(d);
            put_instant(&mut out, t);
        }
        put(&mut out, self.acted.len() as u64);
        for (d, a) in &self.acted {
            out.extend(d);
            put_instant(&mut out, a.on);
            out.push(u8::from(a.honoured));
        }
        let whole = blake3::hash(&out);
        out.extend(whole.as_bytes());
        out
    }

    /// The side that wrote `bytes`, begun again: `held` is the chain it held and `beside` those it
    /// kept, each as [`Holder::beside`] gives it, in any order, and `now` what its clock reads as
    /// it begins. It goes on from the time it had counted when it wrote. What passed since is not
    /// counted, whatever the clock reads, for it did not see it pass. It is refused unless the
    /// bytes are whole and are what this side would write for those chains, and the chains given
    /// are the ones the bytes name. Whole bytes in another form are refused by that form's number
    /// ([`NotReadBack::AnotherForm`]) and read no further. One before this says less than this side
    /// keeps: neither says how much the side held of a chain it left at a recovery.
    pub fn read_back(bytes: &[u8], held: Chain, beside: Vec<Chain>, now: u64) -> Result<Self, NotReadBack> {
        let (body, whole) = bytes.split_last_chunk::<32>().ok_or(NotReadBack::NotWhole)?;
        if blake3::hash(body).as_bytes() != whole {
            return Err(NotReadBack::NotWhole);
        }
        match body.first() {
            Some(&WRITTEN) => {}
            Some(&form) => return Err(NotReadBack::AnotherForm(form)),
            None => return Err(NotReadBack::NotWhole),
        }
        let given = last(&held);
        let (tip, kept, mut side) = Self::parsed(&mut Reader(body), held, now).ok_or(NotReadBack::NotWhole)?;
        if given != tip || kept.len() != beside.len() {
            return Err(NotReadBack::OtherChains);
        }
        // Two may end at one event: those that hold different rotations above the events kept.
        let mut beside: Vec<([u8; 32], Chain)> = beside.into_iter().map(|c| (last(&c), c)).collect();
        for (tip, above, shown, left) in kept {
            let i = beside.iter().position(|(t, _)| *t == tip).ok_or(NotReadBack::OtherChains)?;
            let (_, chain) = beside.swap_remove(i);
            side.beside.push(KeptChain { chain, above, shown, left });
        }
        // A side held no more of a chain than the chain has.
        let within = |(len, left): (usize, Left)| left.held_to <= len;
        let marks = side.beside.iter().filter_map(|k| Some((k.chain.len(), k.left?)));
        if !marks.chain(side.held_left.iter().map(|(&len, &left)| (len.min(side.held.len()), left))).all(within) {
            return Err(NotReadBack::NotWhole);
        }
        // What it would write again is what was read: nothing follows it, and each value is in the
        // one shape and place it is written in.
        if side.written() != bytes {
            return Err(NotReadBack::NotWhole);
        }
        Ok(side)
    }

    /// What `r` holds: the last event of the chain held, each chain kept by its last event with the
    /// rest of what is kept of it, and the side, with no chain beside `held` yet.
    fn parsed(r: &mut Reader<'_>, held: Chain, now: u64) -> Option<([u8; 32], Vec<KeptRow>, Self)> {
        if r.take()? != [WRITTEN] {
            return None;
        }
        let mut side = Self::with_periods(held, now, HOLD, ANSWER);
        side.beside.clear();
        side.first_shown.clear();
        side.roots.clear();
        side.acted.clear();
        let tip = r.take()?;
        side.held_shown = r.pair()?;
        (side.now, side.shows, side.not_kept, side.lefts) = (r.number()?, r.number()?, r.number()?, r.number()?);
        let mut kept = Vec::new();
        for _ in 0..r.number()? {
            let tip = r.take()?;
            let above = if r.flag()? { Some(Above { digest: r.take()?, at: r.count()?, leaf: r.take()? }) } else { None };
            let shown = r.pair()?;
            let left = if r.flag()? { Some(r.left()?) } else { None };
            kept.push((tip, above, shown, left));
        }
        for _ in 0..r.number()? {
            side.held_left.insert(r.count()?, r.left()?);
        }
        for _ in 0..r.number()? {
            side.first_shown.insert(r.take()?, r.pair()?);
        }
        for _ in 0..r.number()? {
            side.roots.insert(r.take()?, r.instant()?);
        }
        for _ in 0..r.number()? {
            side.acted.insert(r.take()?, Acted { on: r.instant()?, honoured: r.flag()? });
        }
        Some((tip, kept, side))
    }

    /// The chain it holds.
    pub fn held(&self) -> &Chain {
        &self.held
    }

    /// The chains it keeps beside it, those shown first first: of one it counted again, the events
    /// it keeps in a row.
    pub fn beside(&self) -> impl ExactSizeIterator<Item = &Chain> + '_ {
        self.beside.iter().map(|k| &k.chain)
    }

    /// How many chains it was shown and did not keep: each it dropped, once kept or when shown.
    pub fn not_kept(&self) -> u64 {
        self.not_kept
    }

    /// The side told its clock reads `now`: it counts what passed since the latest reading it was
    /// handed. Each hold that ends by then is weighed at the instant it ends, the earliest first, and
    /// each chain counted again at the instant its 30 days, or those of its backing, end.
    pub fn at(&mut self, now: u64) {
        let passed = now.saturating_sub(self.reading);
        self.reading = self.reading.max(now);
        let now = self.now.saturating_add(passed);
        loop {
            let holds = self.first_shown.values().map(|&(t, _)| t.saturating_add(self.hold_for));
            let answers = self.roots.values().copied().flatten().chain(self.beside.iter().filter_map(|k| k.left).map(|l| l.on));
            let ends = holds.chain(answers.map(|t| t.saturating_add(self.answer_for)));
            let Some(due) = ends.filter(|&d| d > self.now && d <= now).min() else { break };
            self.now = due;
            self.settle();
        }
        self.now = now;
        self.settle();
    }

    /// The side shown `chain` at `now`. `admitted` is false only where an initiator the side has not
    /// admitted shows it, and true of a device it admits by the log it holds and of a responder it
    /// checked. It decides what is kept of the chain and nothing else: where it is false the side is
    /// shown no event past the [`MAX_KEPT_EVENTS`]th from the parting as that now stands, or from where
    /// the chain leaves one it left at a recovery less than 30 days ago and keeps, as the side held it.
    pub fn shown(&mut self, chain: Chain, now: u64, admitted: bool) -> Result<Shown, Unsettled> {
        settle(&chain, &self.held)?;
        self.at(now);
        let chain = if admitted { chain } else { beginning(&chain, self.counted_from(&chain) + self.most_events) };
        if is_prefix(&chain, &self.held) {
            return Ok(Shown::Held);
        }
        let before = self.held.clone();
        self.shows = self.shows.saturating_add(1);
        for (_, d) in rotations(&chain, parting(&chain, &self.held)) {
            self.first_shown.entry(d).or_insert((self.now, self.shows));
        }
        self.keep(KeptChain::whole(chain.clone(), (self.now, self.shows), None));
        self.settle();
        if self.held != before {
            return Ok(if is_prefix(&before, &self.held) { Shown::Extended } else { Shown::Replaced });
        }
        // Counted again, what is kept of it may be a beginning of what is kept of another.
        let whole = KeptChain::whole(chain, (0, 0), None);
        let counted = self.counted(&whole);
        if !self.beside.iter().any(|k| k.holds(counted.as_ref().unwrap_or(&whole))) {
            return Ok(Shown::NotKept);
        }
        let chain = whole.chain;
        Ok(match self.answer_beside(&chain) {
            Answer::Held { .. } => Shown::Holding,
            Answer::Behind(why) => Shown::Behind(why),
            _ if same_standing(&checked_part(&chain), &self.held) => Shown::LeftEqual,
            _ => Shown::KeptBeside,
        })
    }

    /// How many events of `chain` lie before the first of the [`MAX_KEPT_EVENTS`] the side keeps of it
    /// where an initiator it has not admitted shows it: those to the parting, or, where `chain`
    /// follows past the parting a chain the side left at a recovery less than 30 days ago and keeps,
    /// those to where it leaves that chain as the side held it when it left it. Each of them is one the
    /// side held.
    fn counted_from(&self, chain: &Chain) -> usize {
        let left = self.beside.iter().filter_map(|k| Some((&k.chain, k.left.filter(|l| self.within_answer(l.on))?)));
        left.map(|(c, l)| parting(chain, c).min(l.held_to)).fold(parting(chain, &self.held), usize::max)
    }

    /// What the side answers for `chain`: held until when, or acted on when and an answer taken
    /// until when.
    pub fn answer(&self, chain: &Chain) -> Answer {
        if is_prefix(chain, &self.held) {
            let Some((_, d)) = rotations(chain, 0).last() else { return Answer::Holds { acted: None, answer_until: None } };
            let a = self.acted.get(&d).copied().unwrap_or(Acted { on: None, honoured: true });
            let answer_until = a.on.filter(|_| !a.honoured).map(|t| t.saturating_add(self.answer_for));
            return Answer::Holds { acted: a.on, answer_until };
        }
        if !self.beside.iter().any(|k| self.keeps(k, chain)) {
            return Answer::NotKept;
        }
        self.answer_beside(chain)
    }

    /// What the side answers for `chain`, which it keeps beside.
    fn answer_beside(&self, chain: &Chain) -> Answer {
        if let Some(m) = chain.marked.as_ref().filter(|m| m.covered.kind == Kind::RecoveryRotation) {
            return Answer::Behind(m.why);
        }
        match self.holding(chain) {
            Some(t) => Answer::Held { shown: t, until: t.saturating_add(self.hold_for) },
            None => Answer::Kept,
        }
    }

    /// Whether `k` is what the side keeps of `c`: all of it, or a beginning of it that goes past the
    /// parting, and its first recovery rotation from there on where it holds one.
    fn keeps(&self, k: &KeptChain, c: &Chain) -> bool {
        if is_prefix(c, &k.chain) {
            return true;
        }
        let p = parting(c, &self.held);
        let above = |j: usize| k.above.as_ref().is_some_and(|a| a.digest == c.at(j).1);
        is_prefix(&k.chain, c)
            && match first_rotation_at(c, p) {
                Some(j) => (p..k.chain.len()).contains(&j) || above(j),
                None => k.chain.len() > p,
            }
    }

    /// When the side was first shown the rotation of `c` it is holding through its seven days:
    /// the first after the parting, whose backing is not current, by which the order stands `c`
    /// over the chain it holds.
    fn holding(&self, c: &Chain) -> Option<u64> {
        let (j, d) = rotations(c, parting(c, &self.held)).next()?;
        let (t, _) = *self.first_shown.get(&d)?;
        let held = self.now < t.saturating_add(self.hold_for)
            && !self.current(c, j)
            && settle(&beginning(c, j + 1), &self.held) == Ok(Settled::First);
        held.then_some(t)
    }

    /// Make the moves the rule gives now, one after another, and stop where it gives none. What it
    /// then counts again or drops is to it not shown, so where that leaves a move the rule gives it
    /// goes on. At the end it keeps beside it what the bound allows, and forgets what no kept chain
    /// needs.
    fn settle(&mut self) {
        let mut back = false;
        loop {
            // Until it drops a chain or counts one again it comes back to no chain it left: by the
            // order it goes only to a chain that stands over the one it holds, which never runs in a
            // circle, and a rotation it took between equals it then leaves only to go on past it, or
            // for an equal that parts before it. Once it has, the same is so from there to the next.
            let mut held = BTreeSet::from([self.held.at(self.held.len() - 1).1]);
            while let Some(to) = self.next_move() {
                let fresh = held.insert(to.at(to.len() - 1).1);
                debug_assert!(fresh, "a side came back to a chain it held at this instant");
                if !fresh {
                    back = true;
                    break;
                }
                self.act(to);
            }
            self.count_again();
            self.bound();
            if back || self.next_move().is_none() {
                break;
            }
        }
        self.prune();
    }

    /// The chain the rule moves the side to from the one it holds, if it gives a move.
    fn next_move(&self) -> Option<Chain> {
        self.by_the_order().or_else(|| self.between_equals())
    }

    /// The shortest beginning of a kept chain that the order stands over the one held and that
    /// the side acts on now: one that adds no recovery rotation, or adds one whose backing is
    /// current or whose seven days have ended. One that adds no rotation first, then the one
    /// whose rotation was first shown.
    fn by_the_order(&self) -> Option<Chain> {
        // Ordered by: whether it adds a rotation, when that was first shown, how long it is.
        type Key = (bool, (u64, u64), usize);
        let mut best: Option<(Key, Chain)> = None;
        for k in &self.beside {
            let c = &k.chain;
            let p = parting(c, &self.held);
            // Past what it can act on of the chain, it holds a rotation it could not check or nothing.
            if p == c.len() || (p == c.taken.len() && first_rotation_at(c, p).is_some()) {
                continue;
            }
            // Before the chain's first rotation after the parting every beginning weighs alike
            // against the one held, and so does every beginning from that rotation on.
            let first = rotations(c, p).next();
            let found = if first.map(|(j, _)| j) != Some(p) && settle(&beginning(c, p + 1), &self.held) == Ok(Settled::First) {
                Some(((false, (0, 0), p + 1), beginning(c, p + 1)))
            } else {
                first.and_then(|(j, d)| {
                    let to = beginning(c, j + 1);
                    let shown = self.first_shown.get(&d).copied();
                    let acts = self.current(c, j) || self.days_ended(&d);
                    (acts && settle(&to, &self.held) == Ok(Settled::First))
                        .then(|| ((true, shown.unwrap_or((self.now, self.shows)), j + 1), to))
                })
            };
            if let Some((key, to)) = found {
                if best.as_ref().is_none_or(|(b, _)| key < *b) {
                    best = Some((key, to));
                }
            }
        }
        best.map(|(_, to)| to)
    }

    /// The one move between equals: from a rotation the side acted on without honouring a
    /// backing, to the beginning, through its rotation, of a kept chain the order leaves equal
    /// whose backing it honours, where the side keeps, with every event beneath it, no rotation first
    /// shown it seven days ago or more that stands over that equal. Of those, the one whose rotation
    /// it was first shown.
    fn between_equals(&self) -> Option<Chain> {
        let mut best: Option<(Order, Chain)> = None;
        for k in &self.beside {
            let p = parting(&k.chain, &self.held);
            let (Some((j, _)), Some((_, held))) = (rotations(&k.chain, p).next(), rotations(&self.held, p).next()) else { continue };
            let leaves = self.acted.get(&held).is_some_and(|a| !a.honoured);
            let c = checked_part(&k.chain);
            if !leaves || !same_standing(&c, &self.held) {
                continue;
            }
            let order = self.order(k);
            if best.as_ref().is_some_and(|(b, _)| order >= *b) || !self.honours(&c, j) {
                continue;
            }
            let to = beginning(&c, j + 1);
            if !self.left_at_once(&to) {
                best = Some((order, to));
            }
        }
        best.map(|(_, to)| to)
    }

    /// Whether the side keeps, with every event beneath it, a rotation first shown it seven days ago
    /// or more that stands over `to`, a chain through a rotation: one it would leave `to` for at once,
    /// by the order. A rotation kept above events the side no longer keeps is not read, since it does
    /// not act on one. One that parts beneath the end of `to` is not written under the root `to` ends
    /// under, so none is read for a current backing. The chain held is not read: `to` is an equal of
    /// it, so no rotation of it stands over `to`.
    fn left_at_once(&self, to: &Chain) -> bool {
        self.beside.iter().any(|k| {
            let c = &k.chain;
            let p = parting(c, to);
            // One that goes on past `to` replaces none of it.
            p < to.len()
                && rotations(c, p).next().is_some_and(|(j, d)| {
                    self.days_ended(&d) && settle(&beginning(c, j + 1), to) == Ok(Settled::First)
                })
        })
    }

    /// Whether the side was first shown the rotation `d` seven days ago or more.
    fn days_ended(&self, d: &[u8; 32]) -> bool {
        self.first_shown.get(d).is_some_and(|&(t, _)| t.saturating_add(self.hold_for) <= self.now)
    }

    /// Take `to` in place of the chain held, from the parting on, and keep the one held beside,
    /// in its place among those kept by when it was first kept, marked where the side left it at a
    /// recovery.
    fn act(&mut self, to: Chain) {
        #[cfg(test)]
        self.moves.push((self.now, self.held.clone(), to.clone()));
        let p = parting(&self.held, &to);
        let taken: Vec<_> = rotations(&to, p).collect();
        // It leaves a chain at a recovery where it acts on a rotation it held, one whose backing is
        // not current, or moves between two equals. The second is of the first: the chain held then
        // holds a rotation after the parting, so the root in force is that one's or a later one,
        // which the equal, that parts before it, is not under.
        let at_a_recovery = taken.iter().any(|&(j, _)| !self.current(&to, j));
        for (j, d) in taken {
            let honoured = self.honours(&to, j);
            self.acted.insert(d, Acted { on: Some(self.now), honoured });
        }
        let (was, is) = (set_by(&self.held, self.held.taken.len() - 1), set_by(&to, to.taken.len() - 1));
        if was != is {
            self.roots.insert(was, Some(self.now));
            self.roots.insert(is, None);
        }
        // `to` is a beginning of a kept chain, or of the one held.
        let shown = self.beside.iter().find(|k| is_prefix(&to, &k.chain)).map_or(self.held_shown, |k| k.shown);
        let left = std::mem::replace(&mut self.held, to);
        let left_shown = std::mem::replace(&mut self.held_shown, shown);
        // A mark follows its chain: with the one left where that holds more of it than the one
        // taken does, and with the one taken where that holds all that is kept of it.
        let mut mark = self.held_left.split_off(&(p + 1)).into_values().reduce(Left::with);
        let (taken, beside): (Vec<_>, Vec<_>) = std::mem::take(&mut self.beside).into_iter().partition(|k| k.is_in(&self.held));
        self.beside = beside;
        for k in taken {
            if let Some(m) = k.left {
                let e = self.held_left.entry(k.chain.len()).or_insert(m);
                *e = e.with(m);
            }
        }
        if !is_prefix(&left, &self.held) {
            if at_a_recovery {
                self.lefts = self.lefts.saturating_add(1);
                mark = Some(Left { on: self.now, nth: self.lefts, held_to: left.len() });
            }
            self.keep(KeptChain::whole(left, left_shown, mark));
        }
    }

    /// Whether the root the event `root` set is in force at the side, or was replaced there less
    /// than 30 days ago.
    fn in_reach(&self, root: &[u8; 32]) -> bool {
        match self.roots.get(root) {
            Some(None) => true,
            Some(Some(t)) => self.within_answer(*t),
            None => false,
        }
    }

    /// Whether less than 30 days have passed since `t`.
    fn within_answer(&self, t: u64) -> bool {
        self.now.saturating_sub(t) < self.answer_for
    }

    /// Whether the side honours the backing of the rotation at `j` of `c`: the root its device is
    /// shown under, the event before's, is in reach, or is reached from a root in reach by
    /// events of `c` that are no recovery rotation, each checked as any event is. A root a
    /// recovery rotation set is reached only through that rotation: the walk stops at it.
    fn honours(&self, c: &Chain, j: usize) -> bool {
        if c.at(j).0.made != Made::BesideDevice {
            return false;
        }
        // Each event of `c` is visited once: an event that sets no root is under the root of the
        // nearest one before it that does, which the walk reaches next.
        for s in c.taken.iter().take(j).rev() {
            if !sets_a_root(s.covered.kind) {
                continue;
            }
            if self.in_reach(&s.digest) {
                return true;
            }
            if s.covered.kind == Kind::RecoveryRotation {
                return false;
            }
        }
        false
    }

    /// Whether the backing of the rotation at `j` of `c` is current: the root its device is shown
    /// under is in force at the side.
    fn current(&self, c: &Chain, j: usize) -> bool {
        c.at(j).0.made == Made::BesideDevice && j > 0 && self.roots.get(&set_by(c, j - 1)) == Some(&None)
    }

    /// Which stands, of what is kept of `k` and the chain held. With a rotation kept above, that is
    /// the first `k` holds from the parting on where the events kept in a row hold none, and the
    /// order reads no event before it.
    fn stands(&self, k: &KeptChain) -> Settled {
        let p = parting(&k.chain, &self.held);
        match &k.above {
            Some(a) if first_rotation_at(&k.chain, p).is_none() => {
                if p == self.held.len() {
                    return Settled::First;
                }
                let shared = self.held.taken.get(p - 1).expect("a shared event before a parting is taken");
                by_rotations(Some(shared.commits(&a.leaf)), first_rotation(&self.held, p, shared))
            }
            _ => settle(&k.chain, &self.held).expect("the chains a side keeps are one identity's"),
        }
    }

    /// Whether the side honours the backing of the first recovery rotation kept of `k` from the
    /// parting on. One it cannot check it honours none of, nor one it keeps above events it does
    /// not: it honoured none when it counted the chain again.
    fn honours_kept(&self, k: &KeptChain) -> bool {
        rotations(&k.chain, parting(&k.chain, &self.held)).next().is_some_and(|(j, _)| self.honours(&k.chain, j))
    }

    /// What the side keeps of `k` when it counts it again: the first [`MAX_KEPT_EVENTS`] events from
    /// the parting, and what tells the first recovery rotation from there on where that lies past
    /// them. None where it does not count `k` again.
    fn counted(&self, k: &KeptChain) -> Option<KeptChain> {
        if k.left.is_some_and(|l| self.within_answer(l.on)) || self.stands(k) != Settled::Second || self.honours_kept(k) {
            return None;
        }
        let p = parting(&k.chain, &self.held);
        let end = p + self.most_events;
        let above = match first_rotation_at(&k.chain, p) {
            Some(j) => (j >= end).then(|| Above::of(&k.chain, j)),
            None => k.above.clone(),
        };
        let chain = if k.chain.len() > end { beginning(&k.chain, end) } else { k.chain.clone() };
        // Where the side held more of it than it now keeps, what it held is no more than that.
        let left = k.left.map(|l| Left { held_to: l.held_to.min(chain.len()), ..l });
        Some(KeptChain { chain, above, left, ..*k })
    }

    /// Count again each chain the rule counts again, from where it now parts from the one held. Two
    /// of which the same is then kept are one chain kept, first kept when the first of them was.
    fn count_again(&mut self) {
        #[cfg(test)]
        if self.keeps_every_event {
            return;
        }
        for i in 0..self.beside.len() {
            if let Some(counted) = self.counted(&self.beside[i]) {
                self.beside[i] = counted;
            }
        }
        let mut kept: Vec<KeptChain> = Vec::with_capacity(self.beside.len());
        for mut k in std::mem::take(&mut self.beside) {
            while let Some(i) = kept.iter().position(|e| e.holds(&k) || k.holds(e)) {
                let e = kept.remove(i);
                let (shown, left) = (e.shown.min(k.shown), Left::of_both(e.left, k.left));
                k = KeptChain { shown, left, ..if e.holds(&k) { e } else { k } };
            }
            let at = kept.partition_point(|e| e.shown <= k.shown);
            kept.insert(at, k);
        }
        self.beside = kept;
    }

    /// Forget a root replaced 30 days ago or more, which no backing is honoured under again, when a
    /// chain the one held holds was left at a recovery as long ago, and what was kept of a rotation
    /// no kept chain holds.
    fn prune(&mut self) {
        let roots = std::mem::take(&mut self.roots);
        self.roots = roots.into_iter().filter(|(_, r)| r.is_none_or(|t| self.within_answer(t))).collect();
        let marks = std::mem::take(&mut self.held_left);
        self.held_left = marks.into_iter().filter(|(_, l)| self.within_answer(l.on)).collect();
        let mut kept: BTreeSet<[u8; 32]> =
            std::iter::once(&self.held).chain(self.beside.iter().map(|k| &k.chain)).flat_map(|c| rotations(c, 0).map(|(_, d)| d)).collect();
        kept.extend(self.beside.iter().filter_map(|k| k.above.as_ref()).map(|a| a.digest));
        self.first_shown.retain(|d, _| kept.contains(d));
        let held: BTreeSet<[u8; 32]> = rotations(&self.held, 0).map(|(_, d)| d).collect();
        self.acted.retain(|d, _| held.contains(d));
    }

    /// Keep `k`, whole, beside the one held: in the place of a kept chain it extends, and not at all
    /// where it is a beginning of one kept or of the one held. It extends one counted again where it
    /// holds the rotation kept above, and that one is then whole again. A chain and its extension are
    /// one chain kept, first kept when the first of them was.
    fn keep(&mut self, k: KeptChain) {
        if is_prefix(&k.chain, &self.held) {
            return;
        }
        if let Some(e) = self.beside.iter_mut().find(|e| e.holds(&k) || k.holds(e)) {
            if e.chain.len() < k.chain.len() {
                (e.chain, e.above) = (k.chain, None);
            }
            e.left = Left::of_both(e.left, k.left);
            return;
        }
        let at = self.beside.partition_point(|e| e.shown <= k.shown);
        self.beside.insert(at, k);
    }

    /// When the side was first shown `k`, as the bound orders it: when it was first shown the
    /// first recovery rotation `k` holds from the parting on, where it keeps that, in its place or
    /// above the events it keeps, and then when it first kept `k`.
    fn order(&self, k: &KeptChain) -> Order {
        let first = rotations(&k.chain, parting(&k.chain, &self.held)).next().map(|(_, d)| d);
        let rotation = first.or(k.above.as_ref().map(|a| a.digest)).and_then(|d| self.first_shown.get(&d).copied());
        (rotation.unwrap_or(k.shown), k.shown)
    }

    /// Keep at most [`MAX_KEPT_CHAINS`] beside the chain held, dropping one at a time in the
    /// order [`Holder`] gives, and count each dropped among those shown and not kept.
    fn bound(&mut self) {
        while self.beside.len() > MAX_KEPT_CHAINS {
            let i = self.to_drop();
            self.beside.remove(i);
            self.not_kept = self.not_kept.saturating_add(1);
        }
    }

    /// The kept chain the bound drops next. Its work is in the chains kept, which the bound holds
    /// to one more than it keeps, and never in how many chains the side has been shown.
    fn to_drop(&self) -> usize {
        let kept = &self.beside;
        let n = kept.len();
        let orders: Vec<Order> = kept.iter().map(|k| self.order(k)).collect();
        let checked: Vec<Chain> = kept.iter().map(|k| checked_part(&k.chain)).collect();
        // What it never drops: each chain it left at a recovery, for 30 days after it left it.
        let left: Vec<Option<(u64, u64)>> = kept.iter().map(|k| k.left.filter(|l| self.within_answer(l.on)).map(Left::order)).collect();
        let mut never: Vec<bool> = left.iter().map(Option::is_some).collect();
        // The first chain it was shown whose backing it honours, among those the chain it holds does
        // not stand over.
        let under: Vec<bool> = kept.iter().map(|k| self.stands(k) == Settled::Second).collect();
        let honoured = (0..n).filter(|&i| !under[i] && self.honours_kept(&kept[i])).min_by_key(|&i| orders[i]);
        if let Some(i) = honoured {
            never[i] = true;
        }
        let always = never.clone();
        // Each rotation it is holding through its days, as the chain through it that the side
        // would act on: chains that hold one rotation hold it as one.
        let holding: Vec<(usize, Chain)> = (0..n)
            .filter(|&i| self.holding(&kept[i].chain).is_some())
            .filter_map(|i| rotations(&checked[i], parting(&checked[i], &self.held)).next().map(|(j, _)| (i, beginning(&checked[i], j + 1))))
            .collect();
        // Of those, each it was shown first of its standing: one rotation, and rotations the order
        // leaves equal, are of one standing.
        for &(i, ref r) in &holding {
            let earlier = holding.iter().any(|(o, s)| orders[*o] < orders[i] && settle(s, r) == Ok(Settled::Neither));
            never[i] |= !earlier;
        }
        let class = |i: usize| {
            let k = &kept[i];
            let rotation = k.above.is_some() || first_rotation_at(&k.chain, parting(&k.chain, &self.held)).is_some();
            match (under[i], rotation) {
                (true, false) => 2,
                (true, true) => 1,
                (false, _) => 0,
            }
        };
        // The highest class first, and in it the last shown. Were every chain kept one it never
        // drops, it drops, of the rotations it is holding, the last shown of those another it is
        // holding stands over: never one no kept chain stands over, the first whose backing it
        // honours, nor a chain it left at a recovery. Where there is none of those, at most one kept
        // is a rotation it is holding and at most one is there for its backing, so the rest, 15 or
        // more, it left at recoveries: it drops the one it left last, and never the one it left
        // first. Of two it left at one instant, how many it had left says which was left last.
        let stood_over = |r: &Chain| holding.iter().any(|(_, s)| settle(s, r) == Ok(Settled::First));
        let left_first = (0..n).filter(|&i| left[i].is_some()).min_by_key(|&i| left[i]);
        (0..n)
            .filter(|&i| !never[i])
            .max_by_key(|&i| (class(i), orders[i]))
            .or_else(|| holding.iter().filter(|(i, r)| !always[*i] && stood_over(r)).map(|(i, _)| *i).max_by_key(|&i| orders[i]))
            .or_else(|| (0..n).filter(|&i| left[i].is_some() && Some(i) != honoured && Some(i) != left_first).max_by_key(|&i| left[i]))
            .expect("the bound drops only from more than it keeps")
    }

    /// The digests of the events it keeps of the `i`-th chain beside the one held, in a row from the
    /// parting on. A rotation it keeps above them is not among them: it gives that to no one.
    pub fn kept_events(&self, i: usize) -> Vec<[u8; 32]> {
        let c = &self.beside[i].chain;
        (parting(c, &self.held)..c.len()).map(|j| c.at(j).1).collect()
    }
}

/// The first byte of what a side writes: the shape of the rest.
const WRITTEN: u8 = 3;

fn put(out: &mut Vec<u8>, n: u64) {
    out.extend(n.to_be_bytes());
}

fn put_pair(out: &mut Vec<u8>, (t, n): (u64, u64)) {
    put(out, t);
    put(out, n);
}

fn put_left(out: &mut Vec<u8>, left: Left) {
    put_pair(out, left.order());
    put(out, left.held_to as u64);
}

fn put_instant(out: &mut Vec<u8>, t: Option<u64>) {
    out.push(u8::from(t.is_some()));
    put(out, t.unwrap_or(0));
}

/// What is left to read of what a side wrote. Each value is none where the bytes end before it.
struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (first, rest) = self.0.split_first_chunk::<N>()?;
        self.0 = rest;
        Some(*first)
    }

    fn number(&mut self) -> Option<u64> {
        self.take().map(u64::from_be_bytes)
    }

    fn pair(&mut self) -> Option<(u64, u64)> {
        Some((self.number()?, self.number()?))
    }

    /// A number of events, or a place among them.
    fn count(&mut self) -> Option<usize> {
        usize::try_from(self.number()?).ok()
    }

    fn left(&mut self) -> Option<Left> {
        Some(Left { on: self.number()?, nth: self.number()?, held_to: self.count()? })
    }

    fn flag(&mut self) -> Option<bool> {
        match self.take()? {
            [0] => Some(false),
            [1] => Some(true),
            _ => None,
        }
    }

    fn instant(&mut self) -> Option<Option<u64>> {
        let is = self.flag()?;
        let t = self.number()?;
        Some(is.then_some(t))
    }
}

/// The digest of the last event `c` holds, which covers every event before it.
fn last(c: &Chain) -> [u8; 32] {
    c.at(c.len() - 1).1
}

/// How many events `a` and `b` share from their inception.
fn parting(a: &Chain, b: &Chain) -> usize {
    (0..a.len().min(b.len())).take_while(|&i| a.at(i).1 == b.at(i).1).count()
}

/// The first `end` events of `c`.
fn beginning(c: &Chain, end: usize) -> Chain {
    if end > c.taken.len() {
        return c.clone();
    }
    Chain { taken: c.taken[..end].to_vec(), marked: None }
}

/// What of `c` a side can act on: all of it, but a recovery rotation it could not check.
fn checked_part(c: &Chain) -> Chain {
    match &c.marked {
        Some(m) if m.covered.kind == Kind::RecoveryRotation => beginning(c, c.taken.len()),
        _ => c.clone(),
    }
}

/// Whether an event of `kind` sets a signers' root: an inception, a recovery rotation and a
/// device event do, a device event whether or not its change is applied. Every other event is
/// under the root the event before it is under. By kind, never by the bytes it carries.
fn sets_a_root(kind: Kind) -> bool {
    matches!(kind, Kind::Inception | Kind::RecoveryRotation | Kind::Device)
}

/// The digest of the event that set the root the `i`-th event of `c` is under: the last event
/// taken at or before `i` that sets one.
fn set_by(c: &Chain, i: usize) -> [u8; 32] {
    c.taken.iter().take(i.saturating_add(1)).rev().find(|s| sets_a_root(s.covered.kind)).expect("a chain holds its inception").digest
}

/// The recovery rotations `c` took at or after `from`: each index and digest.
fn rotations(c: &Chain, from: usize) -> impl Iterator<Item = (usize, [u8; 32])> + '_ {
    c.taken.iter().enumerate().skip(from).filter(|(_, s)| s.covered.kind == Kind::RecoveryRotation).map(|(i, s)| (i, s.digest))
}

/// Whether `short` is `long` or a beginning of it.
fn is_prefix(short: &Chain, long: &Chain) -> bool {
    short.len() <= long.len() && (0..short.len()).all(|i| short.at(i).1 == long.at(i).1)
}

/// Whether `kept` holds a rotation the order leaves equal to the one `held` holds.
fn same_standing(kept: &Chain, held: &Chain) -> bool {
    settle(kept, held) == Ok(Settled::Neither) && !is_prefix(kept, held) && !is_prefix(held, kept)
}

#[cfg(test)]
mod tests;
