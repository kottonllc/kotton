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
//! contents more than once: written, deleted, and put back. A write that names
//! no parent, stamped after a delete of its path, stands though the delete
//! names the contents it has ([`since_put_back`]).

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
    segment: &'a Segment,
    /// The entry's place in its segment.
    place: usize,
}

impl Recorded<'_> {
    /// Newest last. The writer DID breaks a tie on the clock, so every device
    /// picks the same version without coordinating; one writer's versions
    /// inside one second are in the order it recorded them.
    fn moment(&self) -> (u64, &str, (u64, usize)) {
        (
            self.version.at,
            &self.version.writer,
            (self.segment.seq, self.place),
        )
    }

    /// Whether one writer recorded this after `other`, by its own order. A
    /// snapshot's `seq` says when it was taken and not when its entries were
    /// made, so it is compared with none.
    fn is_own_later(&self, other: &Self) -> bool {
        if std::ptr::eq(self.segment, other.segment) {
            return self.place > other.place;
        }
        self.version.writer == other.version.writer
            && !self.segment.snapshot
            && !other.segment.snapshot
            && self.segment.seq > other.segment.seq
    }

    /// Whether this was recorded after `other`: by the clock, and inside one
    /// second only by one writer's own order.
    fn is_after(&self, other: &Self) -> bool {
        self.version.at > other.version.at
            || (self.version.at == other.version.at && self.is_own_later(other))
    }

    fn names(&self, other: &Self) -> bool {
        other.version.digest.is_some() && self.version.parent == other.version.digest
    }
}

/// The heads by name alone, by index: the versions whose contents no entry
/// names. Deletes are never named as a parent (a writer that saw a delete
/// records `None`), so every delete is one.
fn unnamed(versions: &[Recorded<'_>]) -> BTreeSet<usize> {
    let named: BTreeSet<&str> = versions
        .iter()
        .filter_map(|v| v.version.parent.as_deref())
        .collect();
    let heads: BTreeSet<usize> = (0..versions.len())
        .filter(|&i| {
            versions[i]
                .version
                .digest
                .as_deref()
                .is_none_or(|d| !named.contains(d))
        })
        .collect();
    if heads.is_empty() {
        // Contents that went back and forth: every one is named. Fall back to
        // the whole set rather than dropping the path.
        return (0..versions.len()).collect();
    }
    heads
}

/// The heads among what was written since the path's newest delete, by index,
/// where a write put the path back; none where nothing did. `versions` is
/// newest first.
///
/// A write puts the path back if it names no parent and comes after the
/// delete, and the delete can be told to have removed something else: an
/// earlier write of the contents it names, or, where that has been collected,
/// anything its own writer had made by then. A snapshot carries other writers'
/// entries, so its order says nothing of that. Otherwise the only write a
/// delete can mean is the one stamped after it, by a clock ahead of the
/// delete's, and the delete holds.
fn since_put_back(versions: &[Recorded<'_>]) -> Vec<usize> {
    let Some(delete) = versions.iter().find(|v| v.version.is_delete()) else {
        return Vec::new();
    };
    let puts_back = |w: &Recorded<'_>| {
        w.version.parent.is_none()
            && w.is_after(delete)
            && ((!w.segment.snapshot && w.is_own_later(delete))
                || versions.iter().any(|removed| {
                    delete.names(removed)
                        && (removed.version.at < w.version.at || !removed.is_after(delete))
                }))
    };
    if !versions.iter().any(puts_back) {
        return Vec::new();
    }
    let since: Vec<usize> = (0..versions.len())
        .filter(|&i| versions[i].is_after(delete))
        .collect();
    since
        .iter()
        .copied()
        .filter(|&w| {
            let w = &versions[w];
            !since
                .iter()
                .any(|&v| versions[v].names(w) && versions[v].is_after(w))
        })
        .collect()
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
    for (_, seg) in segments {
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
                segment: seg,
                place,
            });
        }
    }

    for (path, mut versions) in by_path {
        // Deterministic: newest first, the same on every device.
        versions.sort_by(|a, b| b.moment().cmp(&a.moment()));

        // What remains are the heads: the versions nobody built on, and what
        // stands since the path was put back.
        let mut kept = unnamed(&versions);
        kept.extend(since_put_back(&versions));
        let mut heads = versions
            .into_iter()
            .enumerate()
            .filter(|(i, _)| kept.contains(i))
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

    fn snapshot(
        writer: &str,
        seq: u64,
        parents: &[&str],
        entries: Vec<Entry>,
    ) -> (SegmentName, Segment) {
        let (name, mut s) = seg(writer, seq, entries);
        s.snapshot = true;
        s.parents = parents.iter().map(|p| SegmentName::from_hex(p)).collect();
        (name, s)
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
    /// it names, where that is the only one with those contents.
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
    /// delete. Where one writer made the delete and then the file again, its
    /// own order says so, and the file stays.
    #[test]
    fn a_write_after_a_delete_stays_when_the_first_write_was_collected() {
        let s = replay(&[
            snapshot(
                "did:a",
                3,
                &["did:a:1", "did:a:2"],
                vec![write("f", "d1", None, 30)],
            ),
            seg("did:a", 2, vec![delete("f", Some("d1"), 20)]),
            seg("did:a", 4, vec![write("f", "d1", None, 30)]),
        ]);
        assert_eq!(s.current["f"].digest.as_deref(), Some("d1"));
    }

    /// Contents that go back and forth between two devices whose clocks are
    /// apart, with no delete: every write's contents are named, and all are
    /// held.
    #[test]
    fn contents_that_go_back_and_forth_are_all_held() {
        let s = replay(&[
            seg("did:a", 1, vec![write("f", "d1", None, 100)]),
            seg("did:b", 1, vec![write("f", "d2", Some("d1"), 90)]),
            seg("did:a", 2, vec![write("f", "d1", Some("d2"), 120)]),
            seg("did:b", 2, vec![write("f", "d2", Some("d1"), 105)]),
        ]);
        assert_eq!(s.current["f"].at, 120);
        let kept: Vec<u64> = s.conflicts["f"].iter().map(|v| v.at).collect();
        assert_eq!(kept, [105, 100, 90]);
    }

    /// A snapshot can carry an edit ahead of the write it names. The place in
    /// a snapshot does not bring the old write back.
    #[test]
    fn an_edit_carried_ahead_of_the_write_it_names_stands() {
        for edited in [90, 100] {
            let s = replay(&[snapshot(
                "did:a",
                3,
                &["did:a:1", "did:b:1"],
                vec![
                    write("f", "d2", Some("d1"), edited),
                    write("f", "d1", None, 100),
                ],
            )]);
            assert_eq!(
                s.current["f"].digest.as_deref(),
                Some("d2"),
                "edited at {edited}"
            );
            assert!(!s.has_conflicts());
        }
    }

    /// A delete from a device whose clock is behind holds against the write it
    /// removed and against a snapshot's restatement of that write, whichever
    /// of them a device still has.
    #[test]
    fn a_delete_stamped_before_its_write_holds_through_two_snapshots() {
        let first = seg("did:a", 1, vec![write("f", "d1", None, 100)]);
        let restated = snapshot("did:a", 2, &["did:a:1"], vec![write("f", "d1", None, 100)]);
        let gone = seg("did:b", 1, vec![delete("f", Some("d1"), 90)]);
        let after = snapshot("did:a", 3, &["did:a:2", "did:b:1"], vec![]);
        for held in [
            vec![first.clone(), restated.clone(), gone.clone(), after.clone()],
            vec![first, gone.clone(), after.clone()],
            vec![restated, gone, after],
            // Both carried in one snapshot, the delete first.
            vec![snapshot(
                "did:a",
                4,
                &[],
                vec![delete("f", Some("d1"), 90), write("f", "d1", None, 100)],
            )],
        ] {
            assert!(replay(&held).current["f"].is_delete());
        }
    }

    /// Edits on top of a file put back are edits of that file, though they
    /// come back to contents it had before the delete.
    #[test]
    fn edits_after_a_put_back_show_the_last_of_them() {
        let mut log = vec![
            seg("did:a", 1, vec![write("f", "d1", None, 10)]),
            seg("did:a", 2, vec![delete("f", Some("d1"), 20)]),
            seg("did:a", 3, vec![write("f", "d1", None, 30)]),
            seg("did:a", 4, vec![write("f", "d1", Some("d1"), 40)]),
        ];
        assert_eq!(replay(&log).current["f"].at, 40);
        log.push(seg("did:a", 5, vec![write("f", "d2", Some("d1"), 50)]));
        log.push(seg("did:a", 6, vec![write("f", "d1", Some("d2"), 60)]));
        assert_eq!(replay(&log).current["f"].at, 60);
        log.push(seg("did:a", 7, vec![delete("f", Some("d1"), 70)]));
        assert!(replay(&log).current["f"].is_delete());
    }

    /// The versions held by the rule this one adds to: every version whose
    /// contents no entry names, or all of them where there is none. Newest
    /// first.
    fn held_by_names_alone(log: &[(SegmentName, Segment)]) -> Vec<(Option<String>, u64, String)> {
        let mut all = Vec::new();
        for (_, s) in log {
            for e in &s.entries {
                let (digest, parent) = match e {
                    Entry::ObjectWrite { digest, parent, .. } => {
                        (Some(digest.clone()), parent.clone())
                    }
                    Entry::ObjectDelete { parent, .. } => (None, parent.clone()),
                    Entry::Record { .. } => continue,
                };
                all.push(((digest, e.at(), s.writer.clone()), parent));
            }
        }
        let named: BTreeSet<&str> = all.iter().filter_map(|(_, p)| p.as_deref()).collect();
        let mut heads: Vec<_> = all
            .iter()
            .filter(|((d, ..), _)| d.as_deref().is_none_or(|d| !named.contains(d)))
            .map(|(v, _)| v.clone())
            .collect();
        if heads.is_empty() {
            heads = all.iter().map(|(v, _)| v.clone()).collect();
        }
        heads.sort_by(|a, b| (b.1, &b.2).cmp(&(a.1, &a.2)));
        heads
    }

    /// Over histories of two devices, each act made after seeing the one
    /// before, with clocks that agree and clocks up to 30 seconds apart, some
    /// folded into a snapshot that a device holds with or without what it
    /// folded, carrying entries in any order:
    ///
    /// - nothing the names alone hold is dropped;
    /// - a delete they show is undone only where a write that names no parent
    ///   is stamped after it;
    /// - where the clocks agree and nothing was folded, the last act shows;
    /// - the order the segments and the entries of a snapshot arrive in does
    ///   not matter to the first two.
    #[test]
    fn over_random_histories_nothing_held_is_dropped_and_no_delete_undone() {
        use rand::{rngs::StdRng, seq::SliceRandom, Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(1156);
        for run in 0..6000 {
            let agree = run % 2 == 0;
            let apart = if agree { 0 } else { rng.gen_range(-30i64..=30) };
            let mut now = 1000i64;
            let mut held: Option<String> = None;
            let mut last = (None, 0);
            let mut log: Vec<(SegmentName, Segment)> = Vec::new();
            for seq in 1..=rng.gen_range(2..8u64) {
                now += rng.gen_range(1..=20);
                let b = rng.gen_bool(0.5);
                let (writer, at) = if b {
                    ("did:b", now + apart)
                } else {
                    ("did:a", now)
                };
                let at = at as u64;
                let entry = if held.is_some() && rng.gen_bool(0.35) {
                    delete("f", held.take().as_deref(), at)
                } else {
                    let d = ["d1", "d2", "d3"][rng.gen_range(0..3)];
                    let e = write("f", d, held.as_deref(), at);
                    held = Some(d.into());
                    e
                };
                last = (held.clone(), at);
                log.push(seg(writer, seq, vec![entry]));
            }
            let folded = run % 3 == 0;
            if folded {
                let upto = rng.gen_range(1..=log.len());
                let names: Vec<SegmentName> = log[..upto].iter().map(|(n, _)| n.clone()).collect();
                let mut carried: Vec<Entry> = log[..upto]
                    .iter()
                    .flat_map(|(_, s)| s.entries.clone())
                    .collect();
                carried.shuffle(&mut rng);
                let mut s = Segment::new("did:a", 100);
                s.snapshot = true;
                s.parents = names;
                s.entries = carried;
                // A device holds what was folded, or some of it.
                let mut place = 0;
                let gone = rng.gen_range(0..=upto);
                log.retain(|_| {
                    place += 1;
                    place > gone
                });
                log.push((SegmentName::from_hex("did:a:100"), s));
            }
            log.shuffle(&mut rng);

            let s = replay(&log);
            let shown = &s.current["f"];
            let now_held: Vec<(Option<String>, u64, String)> = std::iter::once(shown)
                .chain(s.conflicts.get("f").into_iter().flatten())
                .map(|v| (v.digest.clone(), v.at, v.writer.clone()))
                .collect();
            let before = held_by_names_alone(&log);
            for v in &before {
                assert!(now_held.contains(v), "run {run}: dropped {v:?} of {log:?}");
            }
            if before[0].0.is_none() && !shown.is_delete() {
                let later = log.iter().flat_map(|(_, s)| &s.entries).any(|e| {
                    matches!(e, Entry::ObjectWrite { parent: None, at, .. } if *at > before[0].1)
                });
                assert!(
                    later,
                    "run {run}: undid the delete at {} of {log:?}",
                    before[0].1
                );
            }
            if agree && !folded {
                assert_eq!((shown.digest.clone(), shown.at), last, "run {run}: {log:?}");
            }
        }
    }

    #[test]
    fn parents_outside_the_supplied_set_are_reported_missing() {
        let mut s = Segment::new("did:a", 2);
        s.parents = vec![SegmentName::from_hex("not-here")];
        s.entries = vec![write("f", "d", None, 10)];
        let out = replay(&[(SegmentName::from_hex("did:a:2"), s)]);
        assert!(out
            .missing_segments
            .contains(&SegmentName::from_hex("not-here")));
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
