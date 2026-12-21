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

use std::collections::BTreeSet;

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

/// The first recovery rotation at or after `parting`, and whether it counts: whether `shared`
/// commits the authority that signed it.
fn first_rotation(chain: &Chain, parting: usize, shared: &Standing) -> Option<bool> {
    (parting..chain.len()).map(|i| chain.at(i).0).find(|c| c.kind == Kind::RecoveryRotation).map(|c| {
        shared.commits(&c.authority_leaf.expect("a recovery rotation's digest covers a leaf, by the form"))
    })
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
    match (first_rotation(a, parting, shared), first_rotation(b, parting, shared)) {
        (Some(x), Some(y)) => return Ok(by(x.cmp(&y))),
        (Some(_), None) => return Ok(Settled::First),
        (None, Some(_)) => return Ok(Settled::Second),
        (None, None) => {}
    }
    let (ea, eb) = (a.at(parting).0, b.at(parting).0);
    let need = |e: &Covered| needed(&shared.covered.counts, e.kind, &e.counts);
    let signers = need(ea).cmp(&need(eb));
    let form = (ea.kind == Kind::Form).cmp(&(eb.kind == Kind::Form));
    // The lower digest stands: reversed, so that the greater answer is the first's.
    let digest = b.at(parting).1.cmp(&a.at(parting).1);
    Ok(by(signers.then(form).then(digest)))
}

// ── A side shown chains: the conduct until the first release's rule ─────────

/// The most chains a side keeps beside the one it holds.
pub const MAX_KEPT_CHAINS: usize = 16;
/// The most events a side keeps of each.
pub const MAX_KEPT_EVENTS: usize = 64;

/// What a side did when shown a chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shown {
    /// It holds the chain already, or one that extends it.
    Held,
    /// The chain extends the one it holds, which it took in its place.
    Extended,
    /// The chain stands over the one it holds: it took it from the parting on, and keeps the one
    /// it held beside it.
    Replaced,
    /// The chain it holds stands over the one shown, which it keeps beside it.
    KeptBeside,
    /// The order leaves the two equal: it keeps the one it holds, keeps the other beside it, and
    /// tells its person.
    LeftEqual,
}

/// A side that holds one chain of an identity and is shown others.
///
/// Where the order leaves two equal, this is not the first release's rule, which the change that
/// builds the settling states: until then a side keeps the chain it holds, keeps the other beside
/// it and tells its person ([`Shown::LeftEqual`]). It reads no clock, asks no other holder and
/// prefers by nothing. A chain that stands over the one it holds replaces it, from the parting on,
/// and so does any it keeps that stands over the one it then holds.
#[derive(Debug, Clone)]
pub struct Holder {
    held: Chain,
    /// The chains kept beside the one held, those shown first first.
    beside: Vec<Chain>,
}

impl Holder {
    /// A side that holds `chain`.
    pub fn new(chain: Chain) -> Self {
        Self { held: chain, beside: Vec::new() }
    }

    /// The chain it holds.
    pub fn held(&self) -> &Chain {
        &self.held
    }

    /// The chains it keeps beside it, those shown first first.
    pub fn beside(&self) -> &[Chain] {
        &self.beside
    }

    /// The side shown `chain`.
    pub fn shown(&mut self, chain: Chain) -> Result<Shown, Unsettled> {
        let answer = match settle(&chain, &self.held)? {
            Settled::Neither if is_prefix(&chain, &self.held) => return Ok(Shown::Held),
            Settled::Second => {
                if is_prefix(&chain, &self.held) {
                    return Ok(Shown::Held);
                }
                self.keep(chain);
                Shown::KeptBeside
            }
            Settled::Neither => {
                self.keep(chain);
                Shown::LeftEqual
            }
            Settled::First if is_prefix(&self.held, &chain) => {
                self.held = chain;
                Shown::Extended
            }
            Settled::First => {
                let was = std::mem::replace(&mut self.held, chain);
                self.keep(was);
                Shown::Replaced
            }
        };
        // A chain kept beside that stands over the one now held replaces it in turn. Standing
        // over never runs in a circle, so this ends.
        while let Some(i) = self.beside.iter().position(|k| settle(k, &self.held) == Ok(Settled::First)) {
            let k = self.beside.remove(i);
            let was = std::mem::replace(&mut self.held, k);
            self.keep(was);
        }
        Ok(answer)
    }

    /// Keep `chain` beside the one held: at most [`MAX_KEPT_CHAINS`], those shown first kept
    /// longest, never dropping one whose rotation is of the same standing as the held chain's.
    fn keep(&mut self, chain: Chain) {
        if self.beside.iter().any(|k| k == &chain) || chain == self.held {
            return;
        }
        self.beside.push(chain);
        if self.beside.len() > MAX_KEPT_CHAINS {
            let held = &self.held;
            if let Some(i) = self.beside.iter().rposition(|k| !same_standing(k, held)) {
                self.beside.remove(i);
            }
        }
    }

    /// The digests of the events kept of the `i`-th chain beside the one held: from the parting
    /// on, at most [`MAX_KEPT_EVENTS`], the first and every recovery rotation always.
    pub fn kept_events(&self, i: usize) -> Vec<[u8; 32]> {
        let k = &self.beside[i];
        let parting = (0..k.len().min(self.held.len())).take_while(|&j| k.at(j).1 == self.held.at(j).1).count();
        let from: Vec<usize> = (parting..k.len()).collect();
        let always: Vec<usize> = from
            .iter()
            .copied()
            .filter(|&j| j == parting || k.at(j).0.kind == Kind::RecoveryRotation)
            .take(MAX_KEPT_EVENTS)
            .collect();
        let room = MAX_KEPT_EVENTS - always.len();
        let mut kept: Vec<usize> = always.clone();
        kept.extend(from.iter().copied().filter(|j| !always.contains(j)).take(room));
        kept.sort_unstable();
        kept.into_iter().map(|j| k.at(j).1).collect()
    }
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
