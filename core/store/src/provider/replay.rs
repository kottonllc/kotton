// SPDX-License-Identifier: AGPL-3.0-or-later
//! Replaying the sealed history log into state.
//!
//! Segments are facts; this is what turns them back into "what does the tree
//! look like now". It is deliberately a **pure function** over a set of
//! segments — no storage, no IO, no clock — so the reconciliation rules can be
//! tested exhaustively without a store, and so the same rules apply whether the
//! segments came off a local pack, a peer, or a blind bucket.
//!
//! # What makes this different from comparing two listings
//!
//! Object replication today unions two key listings and moves whatever differs.
//! That cannot express a delete — an absence is indistinguishable from "not
//! copied yet" — and it cannot tell a concurrent edit from a sequential one,
//! because a timestamp answers *when* and never *whether the writer had seen
//! the other change*.
//!
//! Entries carry a `parent`: the version of that path the writer held when it
//! wrote. So:
//!
//! - **Sequential** — B's parent is A's version. B saw A. B wins, no conflict.
//! - **Concurrent** — A and B claim the *same* parent. Neither saw the other.
//!   That is a conflict as a matter of fact, not a guess about clocks.
//!
//! Time picks which concurrent version is shown first, and the losing version
//! is retained rather than overwritten.
//!
//! A parent names **contents**, and one path can be written with the same
//! contents more than once: written, deleted, and put back. An entry supersedes
//! the writes of those contents its writer had seen, never one made after it,
//! and time is what tells those apart ([`superseded`]).

use crate::history::{Entry, Segment, SegmentName};
use std::collections::{BTreeMap, BTreeSet};

/// One version of one path, as some writer recorded it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    /// Content digest, or `None` when this version is a deletion.
    pub digest: Option<String>,
    /// True (unpadded) size; zero for a deletion.
    pub size: u64,
    /// DID of the writer that recorded it.
    pub writer: String,
    /// Wall-clock seconds the writer stamped.
    pub at: u64,
    /// The version this writer held when it wrote — `None` means it believed
    /// the path did not exist.
    pub parent: Option<String>,
}

impl Version {
    /// Whether this version deletes the path.
    pub fn is_delete(&self) -> bool {
        self.digest.is_none()
    }
}

/// A [`Version`] and where in the log it was recorded.
struct Recorded<'a> {
    version: Version,
    segment: &'a SegmentName,
    /// The segment's `seq`, then the entry's place in it: the order one writer
    /// recorded its versions in.
    order: (u64, usize),
}

impl Recorded<'_> {
    /// Newest last. The writer DID breaks a tie on the clock, so every device
    /// picks the same version without coordinating; one writer's versions
    /// inside one second are in the order it recorded them.
    fn moment(&self) -> (u64, &str, (u64, usize)) {
        (self.version.at, &self.version.writer, self.order)
    }

    /// Whether this was recorded after `other`: by the clock, and inside one
    /// second only where one writer recorded both.
    fn is_after(&self, other: &Self) -> bool {
        self.version.at > other.version.at
            || (self.version.at == other.version.at
                && self.version.writer == other.version.writer
                && self.order > other.order)
    }
}

/// Which of one path's `versions` another of them has superseded, by index.
///
/// An entry that names contents as its parent supersedes every write of those
/// contents except one made after it: a file put back after its delete, with
/// the contents it had, is not what the delete removed.
///
/// If every such write is stamped after the entry, its writer's clock was
/// behind, for it had seen one of them: the earliest is superseded. That does
/// not hold where the write it saw may have been collected, which is where a
/// snapshot names the entry's segment and not the write's, nor for a later
/// write by the entry's own writer. The clock stands there.
fn superseded(versions: &[Recorded<'_>], snapshots: &[&Segment]) -> BTreeSet<usize> {
    let mut writes: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (i, v) in versions.iter().enumerate() {
        if let Some(digest) = v.version.digest.as_deref() {
            writes.entry(digest).or_default().push(i);
        }
    }

    let mut out = BTreeSet::new();
    for (i, v) in versions.iter().enumerate() {
        let Some(named) = v.version.parent.as_deref().and_then(|p| writes.get(p)) else {
            continue;
        };
        let (after, seen): (Vec<usize>, Vec<usize>) = named
            .iter()
            .copied()
            .filter(|&w| w != i)
            .partition(|&w| versions[w].is_after(v));
        if !seen.is_empty() {
            out.extend(seen);
            continue;
        }
        let Some(earliest) = after.iter().map(|&w| versions[w].version.at).min() else {
            continue;
        };
        out.extend(after.into_iter().filter(|&w| {
            let w = &versions[w];
            let own_later = w.version.writer == v.version.writer && w.order > v.order;
            let seen_may_be_collected = snapshots
                .iter()
                .any(|s| s.parents.contains(v.segment) && !s.parents.contains(w.segment));
            w.version.at == earliest && !own_later && !seen_may_be_collected
        }));
    }
    out
}

/// The result of replaying a set of segments.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReplayState {
    /// path → the version currently shown. Deletions are present here as
    /// versions with no digest, because "deleted" is a fact the log records and
    /// not an absence to be inferred.
    pub current: BTreeMap<String, Version>,
    /// path → the versions that lost a concurrent write and were **kept**.
    ///
    /// Non-empty means a real conflict: two writers who had not seen each
    /// other. Nothing here has been discarded — retaining the loser is the
    /// invariant that separates this from the LWW-on-mtime path it replaces.
    pub conflicts: BTreeMap<String, Vec<Version>>,
    /// Opaque record payloads, in the order encountered, for the record layer
    /// to interpret. This module deliberately does not look inside them.
    pub records: Vec<Vec<u8>>,
    /// Segment [names](SegmentName) named as parents by some
    /// segment but never supplied.
    ///
    /// A non-empty set means the replay is over a **partial** view: it still
    /// converges, but a reader that cares should fetch these before trusting
    /// the result. Detecting this is the whole reason segments carry `parents`.
    pub missing_segments: BTreeSet<SegmentName>,
}

impl ReplayState {
    /// Paths whose current version is a live file, with their digests.
    pub fn live(&self) -> impl Iterator<Item = (&str, &Version)> {
        self.current
            .iter()
            .filter(|(_, v)| !v.is_delete())
            .map(|(p, v)| (p.as_str(), v))
    }

    /// Whether any path ended with a retained losing version.
    pub fn has_conflicts(&self) -> bool {
        !self.conflicts.is_empty()
    }
}

/// Replay `segments` into state.
///
/// Each segment is supplied beside its [name](SegmentName), so `parents`
/// pointing outside the set can be reported as missing. Order does not matter:
/// reconciliation is by causal parent and by timestamp, never by the order
/// segments happen to arrive in, which is what lets a device pull them in any
/// order from any source.
pub fn replay(segments: &[(SegmentName, Segment)]) -> ReplayState {
    let available: BTreeSet<&SegmentName> = segments.iter().map(|(name, _)| name).collect();
    let mut state = ReplayState::default();

    for (_, seg) in segments {
        // A snapshot's parents are what it *subsumed*, so their absence is
        // collection working as designed rather than a gap to report.
        if seg.snapshot {
            continue;
        }
        for parent in &seg.parents {
            if !available.contains(parent) {
                state.missing_segments.insert(parent.clone());
            }
        }
    }

    // Gather every version claimed for every path, then reconcile per path.
    // Two passes rather than one so the outcome cannot depend on the order
    // segments were handed in.
    let mut by_path: BTreeMap<String, Vec<Recorded<'_>>> = BTreeMap::new();
    for (name, seg) in segments {
        for (place, entry) in seg.entries.iter().enumerate() {
            let (path, digest, size, parent, at) = match entry {
                Entry::ObjectWrite {
                    path,
                    digest,
                    size,
                    parent,
                    at,
                    ..
                } => (path, Some(digest.clone()), *size, parent, *at),
                Entry::ObjectDelete { path, parent, at } => (path, None, 0, parent, *at),
                Entry::Record { payload, .. } => {
                    state.records.push(payload.clone());
                    continue;
                }
            };
            by_path.entry(path.clone()).or_default().push(Recorded {
                version: Version {
                    digest,
                    size,
                    writer: seg.writer.clone(),
                    at,
                    parent: parent.clone(),
                },
                segment: name,
                order: (seg.seq, place),
            });
        }
    }

    let snapshots: Vec<&Segment> =
        segments.iter().map(|(_, seg)| seg).filter(|seg| seg.snapshot).collect();
    for (path, mut versions) in by_path {
        // Deterministic: newest first, the same on every device.
        versions.sort_by(|a, b| b.moment().cmp(&a.moment()));

        // What remains are the heads: the versions nobody built on. Deletes
        // are never named as a parent (a writer that saw a delete records
        // `None`), so a delete is always a head, and a later write wins over
        // it by its moment.
        let superseded = superseded(&versions, &snapshots);
        // Every version superseded by another is a cycle: two devices each
        // writing over the other's contents inside one second, or with clocks
        // apart. Fall back to the whole set rather than dropping the path.
        let whole = superseded.len() == versions.len();
        let mut heads = versions
            .into_iter()
            .enumerate()
            .filter(|(i, _)| whole || !superseded.contains(i))
            .map(|(_, v)| v.version);

        let Some(winner) = heads.next() else {
            continue;
        };
        let losers: Vec<Version> = heads.collect();
        state.current.insert(path.clone(), winner);
        if !losers.is_empty() {
            state.conflicts.insert(path, losers);
        }
    }

    state
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seg(writer: &str, seq: u64, entries: Vec<Entry>) -> (SegmentName, Segment) {
        let mut s = Segment::new(writer, seq);
        s.entries = entries;
        (SegmentName::from_hex(&format!("{writer}:{seq}")), s)
    }

    fn write(path: &str, digest: &str, parent: Option<&str>, at: u64) -> Entry {
        Entry::ObjectWrite {
            path: path.into(),
            digest: digest.into(),
            size: 1,
            parent: parent.map(Into::into),
            at,
            written_from: parent.map(Into::into),
        }
    }

    fn delete(path: &str, parent: Option<&str>, at: u64) -> Entry {
        Entry::ObjectDelete {
            path: path.into(),
            parent: parent.map(Into::into),
            at,
        }
    }

    #[test]
    fn a_single_write_becomes_the_current_version() {
        let s = replay(&[seg("did:a", 1, vec![write("notes/a.md", "d1", None, 10)])]);
        assert_eq!(s.current["notes/a.md"].digest.as_deref(), Some("d1"));
        assert!(!s.has_conflicts());
    }

    /// The sequential case: B saw A, so B simply wins and nothing is a
    /// conflict — even though two writers touched the same path.
    #[test]
    fn a_write_that_saw_its_predecessor_is_not_a_conflict() {
        let s = replay(&[
            seg("did:a", 1, vec![write("f", "d1", None, 10)]),
            seg("did:b", 1, vec![write("f", "d2", Some("d1"), 20)]),
        ]);
        assert_eq!(s.current["f"].digest.as_deref(), Some("d2"));
        assert!(!s.has_conflicts(), "sequential edits must not conflict");
    }

    /// The concurrent case: both claim the same parent, so neither saw the
    /// other. That is a conflict as a fact, and the loser is kept.
    #[test]
    fn concurrent_writes_conflict_and_the_loser_is_retained() {
        let s = replay(&[
            seg("did:a", 1, vec![write("f", "base", None, 5)]),
            seg("did:a", 2, vec![write("f", "mine", Some("base"), 10)]),
            seg("did:b", 1, vec![write("f", "theirs", Some("base"), 20)]),
        ]);
        assert_eq!(s.current["f"].digest.as_deref(), Some("theirs"));
        let kept = &s.conflicts["f"];
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].digest.as_deref(), Some("mine"));
    }

    /// Ordering of the input must not change the outcome — segments arrive in
    /// whatever order a pull happens to produce.
    #[test]
    fn the_result_does_not_depend_on_segment_order() {
        let a = seg("did:a", 1, vec![write("f", "base", None, 5)]);
        let b = seg("did:a", 2, vec![write("f", "mine", Some("base"), 10)]);
        let c = seg("did:b", 1, vec![write("f", "theirs", Some("base"), 20)]);
        let forward = replay(&[a.clone(), b.clone(), c.clone()]);
        let backward = replay(&[c, b, a]);
        assert_eq!(forward, backward);
    }

    /// A tie on the clock still resolves the same way everywhere, because the
    /// writer DID breaks it.
    #[test]
    fn a_timestamp_tie_is_broken_deterministically() {
        let s = replay(&[
            seg("did:aaa", 1, vec![write("f", "x", None, 10)]),
            seg("did:zzz", 1, vec![write("f", "y", None, 10)]),
        ]);
        assert_eq!(s.current["f"].writer, "did:zzz");
        assert_eq!(s.conflicts["f"][0].writer, "did:aaa");
    }

    /// The defect this whole mechanism exists to fix: a delete is a recorded
    /// fact, so it survives replay instead of being re-inferred as "missing
    /// and therefore copy it back".
    #[test]
    fn a_delete_survives_replay_and_does_not_resurrect() {
        let s = replay(&[
            seg("did:a", 1, vec![write("gone", "d1", None, 10)]),
            seg("did:a", 2, vec![delete("gone", Some("d1"), 20)]),
        ]);
        let v = &s.current["gone"];
        assert!(v.is_delete());
        assert_eq!(s.live().count(), 0);
    }

    /// Delete on one device, edit on another, neither having seen the other.
    /// Both are heads; the newer shows, and the other is kept rather than lost.
    #[test]
    fn a_delete_concurrent_with_a_write_is_a_conflict() {
        let s = replay(&[
            seg("did:a", 1, vec![write("f", "base", None, 5)]),
            seg("did:a", 2, vec![delete("f", Some("base"), 10)]),
            seg("did:b", 1, vec![write("f", "edited", Some("base"), 20)]),
        ]);
        assert_eq!(s.current["f"].digest.as_deref(), Some("edited"));
        assert!(s.conflicts["f"][0].is_delete());
    }

    /// A file put back after its delete, with the contents it had: the delete
    /// names those contents, and it is the write before it that it removed.
    /// The second case is all in one second, where one writer's own order
    /// says which came last.
    #[test]
    fn a_write_after_a_delete_stays_with_the_same_contents() {
        for (first, gone, again) in [(10, 20, 30), (10, 10, 10)] {
            let mut log = vec![
                seg("did:a", 1, vec![write("f", "d1", None, first)]),
                seg("did:a", 2, vec![delete("f", Some("d1"), gone)]),
                seg("did:a", 3, vec![write("f", "d1", None, again)]),
            ];
            assert_eq!(replay(&log).current["f"].digest.as_deref(), Some("d1"));
            log.reverse();
            assert_eq!(replay(&log).current["f"].digest.as_deref(), Some("d1"));
        }
    }

    /// An edit names the first contents too, and is no more able to remove a
    /// write made after the delete than the delete is.
    #[test]
    fn a_write_after_an_edit_and_a_delete_stays_with_the_first_contents() {
        let s = replay(&[
            seg("did:a", 1, vec![write("f", "d1", None, 10)]),
            seg("did:a", 2, vec![write("f", "d2", Some("d1"), 20)]),
            seg("did:a", 3, vec![delete("f", Some("d2"), 30)]),
            seg("did:a", 4, vec![write("f", "d1", None, 40)]),
        ]);
        assert_eq!(s.current["f"].digest.as_deref(), Some("d1"));
    }

    /// A delete made on a device whose clock is behind still removes the write
    /// it names: the clock tells two writes of one content apart, and there is
    /// only one here.
    #[test]
    fn a_delete_stamped_before_the_write_it_names_still_removes_it() {
        let mut log = vec![
            seg("did:a", 1, vec![write("f", "d1", None, 100)]),
            seg("did:b", 1, vec![delete("f", Some("d1"), 90)]),
        ];
        assert!(replay(&log).current["f"].is_delete());

        // Put back after it, the file stays.
        log.push(seg("did:a", 2, vec![write("f", "d1", None, 110)]));
        assert_eq!(replay(&log).current["f"].digest.as_deref(), Some("d1"));
    }

    /// A snapshot can fold away the write a delete removed and leave the
    /// delete. The write that put the file back is then the only one with
    /// those contents, and is still not the one the delete removed.
    #[test]
    fn a_write_after_a_delete_stays_when_the_first_write_was_collected() {
        let gone = seg("did:b", 1, vec![delete("f", Some("d1"), 20)]);
        let mut snapshot = Segment::new("did:a", 2);
        snapshot.snapshot = true;
        snapshot.parents = vec![SegmentName::from_hex("did:a:1"), gone.0.clone()];
        let s = replay(&[
            (SegmentName::from_hex("did:a:2"), snapshot),
            gone,
            seg("did:a", 3, vec![write("f", "d1", None, 30)]),
        ]);
        assert_eq!(s.current["f"].digest.as_deref(), Some("d1"));
    }

    #[test]
    fn parents_outside_the_supplied_set_are_reported_missing() {
        let mut s = Segment::new("did:a", 2);
        s.parents = vec![SegmentName::from_hex("not-here")];
        s.entries = vec![write("f", "d", None, 10)];
        let out = replay(&[(SegmentName::from_hex("did:a:2"), s)]);
        assert!(out.missing_segments.contains(&SegmentName::from_hex("not-here")));
        // It still converges — a partial view is usable, just flagged.
        assert_eq!(out.current["f"].digest.as_deref(), Some("d"));
    }

    #[test]
    fn record_payloads_pass_through_uninterpreted() {
        let s = replay(&[seg(
            "did:a",
            1,
            vec![Entry::Record {
                payload: b"row".to_vec(),
                at: 1,
            }],
        )]);
        assert_eq!(s.records, vec![b"row".to_vec()]);
        assert!(s.current.is_empty());
    }

    #[test]
    fn independent_paths_do_not_interfere() {
        let s = replay(&[seg(
            "did:a",
            1,
            vec![write("a", "d1", None, 10), write("b", "d2", None, 11)],
        )]);
        assert_eq!(s.live().count(), 2);
        assert!(!s.has_conflicts());
    }
}
