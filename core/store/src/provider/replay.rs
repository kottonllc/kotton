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
//! Between a write and a delete of contents made without seeing each other the
//! write stands, whatever the clocks say: the delete did not remove it
//! ([`settle_unseen`]). Between two writes time picks which is shown first, and
//! the losing version is retained rather than overwritten.
//!
//! A parent names **contents**, and one path can be written with the same
//! contents more than once: written, deleted, and put back. A write that names
//! no parent, stamped after a delete of its path, stands though the delete
//! names the contents it has ([`since_put_back`]).
//!
//! A parent can instead name a **delete**, by the delete's own id
//! ([`delete_id`]), and that link is exact: the version came after that
//! delete, whatever a clock says, so the delete is superseded and did not
//! remove it. A delete is superseded in no other way. A put back is a write
//! that names the delete it undoes; a delete for good is a delete that names
//! the delete whose file it lets go. [`heads_by_id`] settles a path where any
//! entry names a delete; the rest of this settles every other.
//!
//! A file **renamed** is a write at the path it has and a delete at the one it
//! had, each naming the other's path, and is read as one only as that pair
//! ([`Segment::renames_in_pairs`]). Both settle as any write and any delete
//! do, so a write made at the old path without seeing the rename stands there
//! beside the file at its new one. Only what follows from a delete differs: a
//! rename's is never among those a person can undo ([`ReplayState::deleted`]),
//! and what the file kept is at the path it went to ([`ReplayState::went_to`]).

use crate::history::{delete_id, is_delete_id, Entry, Segment, SegmentName};
use std::collections::{BTreeMap, BTreeSet};

/// One version of one path, as some writer recorded it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    /// What a later version names as its `parent`: the content digest, or a
    /// deletion's own id ([`delete_id`]).
    pub id: String,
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
    /// Where the file went, when this version is the delete of a rename.
    pub renamed_to: Option<String>,
}

impl Version {
    /// Whether this version deletes the path.
    pub fn is_delete(&self) -> bool {
        self.digest.is_none()
    }

    /// The id of the delete this version names as its parent, if it names one.
    fn names_delete(&self) -> Option<&str> {
        self.parent.as_deref().filter(|p| is_delete_id(p))
    }

    /// Whether this is a delete for good: a delete of a kept delete's file.
    fn is_for_good(&self) -> bool {
        self.is_delete() && self.names_delete().is_some()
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

/// Which version each of a path's `versions` was made out of, by index: the
/// delete it names, or, of the writes of the contents it names, the newest not
/// made after it.
fn made_out_of(versions: &[Recorded<'_>]) -> Vec<Option<usize>> {
    versions
        .iter()
        .enumerate()
        .map(|(i, v)| {
            versions.iter().enumerate().position(|(o, other)| {
                o != i
                    && v.version.parent.as_deref() == Some(&other.version.id)
                    && (other.version.is_delete()
                        || (!other.is_after(v) && other.version.names_delete() != Some(&v.version.id)))
            })
        })
        .collect()
}

/// The version `v` and all it was made out of in turn, newest first.
fn line_of(made_out_of: &[Option<usize>], v: usize) -> Vec<usize> {
    let mut line = vec![v];
    while let Some(next) = made_out_of[line[line.len() - 1]].filter(|next| !line.contains(next)) {
        line.push(next);
    }
    line
}

/// The heads of a path where some entry names a delete, newest first, by index.
///
/// Names first: a delete is superseded by an entry that names its id and by
/// nothing else, and an entry supersedes nothing that was made out of it. Only
/// then the clock, for what a name of *contents* leaves open, which of the
/// writes of them its writer saw: every one not made after the entry; or,
/// where all were, so that the entry's clock is behind, the earliest.
fn heads_by_id(versions: &[Recorded<'_>], made_out_of: &[Option<usize>]) -> Vec<usize> {
    // One entry: itself, or the copy of it a snapshot carries. A writer can
    // write the same contents twice in one second, and those are two.
    let is_same = |a: usize, i: usize| {
        let (x, y) = (&versions[a], &versions[i]);
        a == i
            || (x.version.id == y.version.id
                && x.version.at == y.version.at
                && x.version.parent == y.version.parent
                && !std::ptr::eq(x.segment, y.segment)
                && (x.segment.snapshot || y.segment.snapshot))
    };
    let mut superseded: BTreeSet<usize> = BTreeSet::new();
    for (i, v) in versions.iter().enumerate() {
        if let Some(delete) = v.version.names_delete() {
            superseded.extend((0..versions.len()).filter(|&d| versions[d].version.id == delete));
            continue;
        }
        let (after, seen): (Vec<usize>, Vec<usize>) = (0..versions.len())
            .filter(|&w| w != i && v.names(&versions[w]))
            .filter(|&w| !line_of(made_out_of, w)[1..].iter().any(|&o| is_same(o, i)))
            .partition(|&w| versions[w].is_after(v));
        if seen.is_empty() {
            let earliest = after.iter().map(|&w| versions[w].version.at).min();
            superseded.extend(after.into_iter().filter(|&w| Some(versions[w].version.at) == earliest));
        }
        superseded.extend(seen);
    }
    // Every one named is contents that went back and forth: the whole set,
    // rather than dropping the path.
    let whole = superseded.len() == versions.len();
    // Heads with one id and one parent are one version, the newest kept: the
    // same file put back on two devices, or an entry and the copy of it a
    // snapshot carries.
    let mut seen: BTreeSet<(&str, Option<&str>)> = BTreeSet::new();
    let mut heads: Vec<usize> = (0..versions.len())
        .filter(|i| whole || !superseded.contains(i))
        .filter(|&i| seen.insert((&versions[i].version.id, versions[i].version.parent.as_deref())))
        .collect();
    settle_for_good(versions, &mut heads);
    heads
}

/// Whether `v` is a write of what the delete with the id `delete` deleted,
/// naming that delete: a put back of it.
fn puts_back(versions: &[Recorded<'_>], v: &Version, delete: &str) -> bool {
    v.names_delete() == Some(delete)
        && !v.is_delete()
        && versions.iter().any(|d| d.version.id == delete && d.version.parent == v.digest)
}

/// Move each delete for good behind the other heads, where one of them is not
/// a put back of the delete it names. It lets go of a file that was already
/// deleted, so it says nothing of another file written, or deleted, at the
/// path since. Against a put back made apart, the newer shows.
fn settle_for_good(versions: &[Recorded<'_>], heads: &mut Vec<usize>) {
    let (behind, mut ahead): (Vec<usize>, Vec<usize>) = heads.iter().copied().partition(|&h| {
        let v = &versions[h].version;
        v.is_for_good()
            && v.names_delete().is_some_and(|delete| {
                heads.iter().map(|&o| &versions[o].version).any(|o| !o.is_for_good() && !puts_back(versions, o, delete))
            })
    });
    ahead.extend(behind);
    *heads = ahead;
}

/// Move each delete that names contents, and is not a delete for good, behind
/// every write among the heads. Both are heads only where the delete did not
/// remove the write and the write was not made after seeing the delete. A
/// delete that names nothing does not say what it saw, and stays where the
/// clock puts it.
fn settle_unseen(versions: &[Recorded<'_>], heads: &mut Vec<usize>) {
    let Some(last_write) = heads.iter().rposition(|&h| !versions[h].version.is_delete()) else {
        return;
    };
    let after = heads.split_off(last_write + 1);
    let (behind, ahead): (Vec<usize>, Vec<usize>) = heads.iter().copied().partition(|&h| {
        let v = &versions[h].version;
        v.is_delete() && v.parent.is_some() && !v.is_for_good()
    });
    *heads = [ahead, behind, after].concat();
}

/// The deletes of contents that a person can still undo, newest first
/// ([`ReplayState::deleted`]).
fn still_deleted(versions: &[Recorded<'_>], made_out_of: &[Option<usize>], heads: &[usize]) -> Vec<Version> {
    let Some((&winner, losers)) = heads.split_first() else {
        return Vec::new();
    };
    if !versions.iter().any(|v| v.version.is_delete()) {
        return Vec::new();
    }
    let line = line_of(made_out_of, winner);
    let mut listed: BTreeSet<&str> = BTreeSet::new();
    let mut out = Vec::new();
    for (i, d) in versions.iter().enumerate() {
        let delete = &d.version;
        let Some(content) = delete.parent.as_deref().filter(|_| delete.is_delete() && !delete.is_for_good() && delete.renamed_to.is_none()) else {
            continue;
        };
        // Let go for good, put back, or written again after it with the same
        // contents by a writer that no longer held it.
        let used = versions.iter().any(|v| {
            (v.version.is_for_good() && v.version.names_delete() == Some(&delete.id))
                || puts_back(versions, &v.version, &delete.id)
                || (v.version.digest.as_deref() == Some(content) && v.version.parent.is_none() && v.is_after(d))
        });
        // Lost to an edit made apart from it, out of the write it deleted: the
        // file went on there.
        let lost = losers.contains(&i) && made_out_of[i].is_some_and(|deleted| line.contains(&deleted));
        if !used && !lost && listed.insert(&delete.id) {
            out.push(delete.clone());
        }
    }
    out
}

/// The heads by name alone, by index: the versions whose contents no entry
/// names. For a path where no entry names a delete ([`heads_by_id`] settles
/// one where an entry does), so every delete is one.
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
    /// path → the deletes of its contents that can still be undone, newest
    /// first: not one that lost to an edit made apart, nor one a later version
    /// put back or deleted for good. A delete that a write of other contents
    /// followed is still here. A pure function of the log, as all of this is:
    /// how long a delete is kept is the store's to say.
    pub deleted: BTreeMap<String, Vec<Version>>,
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

    /// Where the file that was at `path` is, if it was renamed and is a file
    /// there still, through however many names. `None` where a file is at
    /// `path`, and where the file was deleted, before a rename or after one.
    pub fn went_to(&self, path: &str) -> Option<&str> {
        let mut been = BTreeSet::new();
        let (mut at, _) = self.current.get_key_value(path)?;
        while self.current.get(at)?.is_delete() {
            if !been.insert(at) {
                return None;
            }
            // Deleted and renamed apart, it was renamed too.
            let heads = self.current.get(at).into_iter().chain(self.conflicts.get(at).into_iter().flatten());
            at = heads.filter_map(|v| v.renamed_to.as_ref()).next()?;
        }
        (at != path).then_some(at.as_str())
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
            let (path, digest, size, parent, at, renamed_to) = match entry {
                Entry::ObjectWrite {
                    path,
                    digest,
                    size,
                    parent,
                    at,
                    ..
                } => (path, Some(digest.clone()), *size, parent, *at, None),
                Entry::ObjectDelete { path, parent, at, renamed_to } => (path, None, 0, parent, *at, renamed_to.clone()),
                Entry::Record { payload, .. } => {
                    state.records.push(payload.clone());
                    continue;
                }
            };
            by_path.entry(path.clone()).or_default().push(Recorded {
                version: Version {
                    id: digest.clone().unwrap_or_else(|| delete_id(path, parent.as_deref(), at)),
                    digest,
                    size,
                    writer: seg.writer.clone(),
                    at,
                    parent: parent.clone(),
                    renamed_to,
                },
                segment: seg,
                place,
            });
        }
    }

    for (path, mut versions) in by_path {
        // Deterministic: newest first, the same on every device.
        versions.sort_by(|a, b| b.moment().cmp(&a.moment()));

        let made_out_of = made_out_of(&versions);
        let mut heads: Vec<usize> = if versions.iter().any(|v| v.version.names_delete().is_some()) {
            heads_by_id(&versions, &made_out_of)
        } else {
            // What remains are the heads: the versions nobody built on, and
            // what stands since the path was put back.
            let mut kept = unnamed(&versions);
            kept.extend(since_put_back(&versions));
            kept.into_iter().collect()
        };
        settle_unseen(&versions, &mut heads);
        let deleted = still_deleted(&versions, &made_out_of, &heads);
        if !deleted.is_empty() {
            state.deleted.insert(path.clone(), deleted);
        }
        let mut heads = heads.into_iter().map(|i| versions[i].version.clone());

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
            renamed_from: None,
        }
    }

    fn delete(path: &str, parent: Option<&str>, at: u64) -> Entry {
        Entry::ObjectDelete {
            path: path.into(),
            parent: parent.map(Into::into),
            at,
            renamed_to: None,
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
    /// Both are heads; the write shows, and the delete is kept beside it.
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
    /// - where they hold a write, a write shows;
    /// - where they hold only deletes, one is undone only where a write that
    ///   names no parent is stamped after the newest;
    /// - where the clocks agree and nothing was folded, the last act shows;
    /// - every order the segments arrive in gives the same result, and the
    ///   order of a snapshot's entries does not matter to the first three.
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

            let s = replayed(&log);
            for _ in 0..4 {
                log.shuffle(&mut rng);
                assert_eq!(replay(&log), s, "run {run}: another order of {log:?}");
            }
            let shown = &s.current["f"];
            let now_held: Vec<(Option<String>, u64, String)> = std::iter::once(shown)
                .chain(s.conflicts.get("f").into_iter().flatten())
                .map(|v| (v.digest.clone(), v.at, v.writer.clone()))
                .collect();
            let before = held_by_names_alone(&log);
            for v in &before {
                assert!(now_held.contains(v), "run {run}: dropped {v:?} of {log:?}");
            }
            if before.iter().any(|(digest, ..)| digest.is_some()) {
                assert!(!shown.is_delete(), "run {run}: a delete shows over a write it did not see, of {log:?}");
            } else if !shown.is_delete() {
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

    /// The id of `path`'s delete of `content` at `at`.
    fn del(content: &str, at: u64) -> String {
        delete_id("f", Some(content), at)
    }

    /// `log` replayed, the same whichever way round it is handed over.
    fn replayed(log: &[(SegmentName, Segment)]) -> ReplayState {
        let s = replay(log);
        let reversed: Vec<_> = log.iter().rev().cloned().collect();
        assert_eq!(replay(&reversed), s);
        s
    }

    fn deleted_at(s: &ReplayState) -> Vec<u64> {
        s.deleted.get("f").into_iter().flatten().map(|v| v.at).collect()
    }

    /// A put back names the delete it undoes, so it stands whatever its clock
    /// says, and the same one made on two devices is one version.
    #[test]
    fn a_put_back_stands_over_its_delete_whatever_the_clocks_say() {
        for at in [5, 20, 90] {
            let gone = del("d1", 20);
            let mut log = vec![
                seg("did:a", 1, vec![write("f", "d1", None, 10)]),
                seg("did:a", 2, vec![delete("f", Some("d1"), 20)]),
            ];
            assert_eq!(deleted_at(&replayed(&log)), [20]);
            log.push(seg("did:b", 1, vec![write("f", "d1", Some(&gone), at)]));
            log.push(seg("did:c", 1, vec![write("f", "d1", Some(&gone), at + 1)]));
            let s = replayed(&log);
            assert_eq!(s.current["f"].digest.as_deref(), Some("d1"), "put back at {at}");
            assert!(!s.has_conflicts() && s.deleted.is_empty());
        }
    }

    /// A delete is superseded only by an entry that names it: a write that
    /// names no parent wins by its clock and leaves the delete a head.
    #[test]
    fn a_delete_nothing_names_is_a_head() {
        let s = replayed(&[
            seg("did:a", 1, vec![write("f", "d1", None, 10)]),
            seg("did:a", 2, vec![delete("f", Some("d1"), 20)]),
            seg("did:b", 1, vec![write("f", "d2", None, 30)]),
        ]);
        assert_eq!(s.current["f"].digest.as_deref(), Some("d2"));
        assert!(s.conflicts["f"][0].is_delete());
        assert_eq!(deleted_at(&s), [20], "what a write of other contents followed can still be put back");
    }

    /// A delete for good uses up the delete it names, and is a version only
    /// against a put back of it: a file written, or deleted, at the path since
    /// is not touched.
    #[test]
    fn a_delete_for_good_reaches_only_the_file_it_names() {
        let gone = del("d1", 20);
        let log = [
            seg("did:a", 1, vec![write("f", "d1", None, 10)]),
            seg("did:a", 2, vec![delete("f", Some("d1"), 20)]),
            seg("did:a", 3, vec![delete("f", Some(&gone), 50)]),
        ];
        let with = |entry: Entry| {
            let mut log = log.to_vec();
            log.push(seg("did:b", 1, vec![entry]));
            log
        };
        let s = replayed(&log);
        assert!(s.current["f"].is_delete() && s.deleted.is_empty());

        // Against a put back made apart, the newer shows and the other is kept.
        for (at, stands) in [(40, false), (60, true)] {
            let s = replayed(&with(write("f", "d1", Some(&gone), at)));
            assert_eq!(!s.current["f"].is_delete(), stands);
            assert_eq!(s.conflicts["f"].len(), 1);
            assert!(s.deleted.is_empty());
        }

        // Another file written after the first delete, older than the second.
        let mut log = with(write("f", "d2", Some(&gone), 40));
        let s = replayed(&log);
        assert_eq!(s.current["f"].digest.as_deref(), Some("d2"));
        assert!(s.deleted.is_empty());
        // And that file deleted in its turn is still kept.
        log.push(seg("did:b", 2, vec![delete("f", Some("d2"), 45)]));
        let s = replayed(&log);
        assert!(s.current["f"].is_delete());
        assert_eq!(deleted_at(&s), [45]);
        // An older delete put back does not use up the newer.
        log.remove(2);
        log.push(seg("did:b", 3, vec![write("f", "d1", Some(&gone), 70)]));
        let s = replayed(&log);
        assert_eq!(s.current["f"].digest.as_deref(), Some("d1"));
        assert_eq!(deleted_at(&s), [45]);
    }

    /// A delete that lost to an edit made apart is not one a person can undo:
    /// the file went on. With either clock ahead, it lost.
    #[test]
    fn a_delete_that_lost_to_an_edit_is_not_kept() {
        for at in [30, 10] {
            let s = replayed(&[
                seg("did:a", 1, vec![write("f", "d1", None, 5)]),
                seg("did:a", 2, vec![delete("f", Some("d1"), 20)]),
                seg("did:b", 1, vec![write("f", "d2", Some("d1"), at)]),
            ]);
            assert!(!s.current["f"].is_delete(), "edited at {at}");
            assert!(deleted_at(&s).is_empty());
            assert_eq!(s.conflicts["f"].len(), 1);
        }
    }

    /// An edit, and an edit of that edit, stand over a delete of what they were
    /// made from that saw neither, with either clock ahead and in one second.
    #[test]
    fn a_write_stands_over_a_delete_that_did_not_see_it() {
        for at in [10, 20, 30] {
            let mut log = vec![
                seg("did:a", 1, vec![write("f", "d1", None, 5)]),
                seg("did:a", 2, vec![delete("f", Some("d1"), 20)]),
            ];
            for (seq, content, from) in [(1, "d2", "d1"), (2, "d3", "d2")] {
                log.push(seg("did:b", seq, vec![write("f", content, Some(from), at + seq)]));
                let s = replayed(&log);
                assert_eq!(s.current["f"].digest.as_deref(), Some(content), "edited at {at}");
                assert!(s.deleted.is_empty());
                assert!(s.conflicts["f"].iter().all(Version::is_delete), "no conflict holds bytes");
            }
            // A delete that saw the last edit holds.
            log.push(seg("did:b", 3, vec![delete("f", Some("d3"), 40)]));
            let s = replayed(&log);
            assert!(s.current["f"].is_delete());
            assert!(deleted_at(&s).contains(&40));
        }
    }

    /// Where the write was not made from what was deleted, it stands and the
    /// deleted file can still be put back: another file made at the path, or a
    /// conflict the deleted file held.
    #[test]
    fn the_file_a_delete_removed_is_listed_where_the_write_was_not_made_from_it() {
        for at in [10, 30] {
            let mut log = vec![
                seg("did:a", 1, vec![write("f", "d1", None, 5)]),
                seg("did:a", 2, vec![delete("f", Some("d1"), 20)]),
                seg("did:b", 1, vec![write("f", "d2", None, at)]),
            ];
            let s = replayed(&log);
            assert_eq!(s.current["f"].digest.as_deref(), Some("d2"), "made at {at}");
            assert_eq!(deleted_at(&s), [20]);
            log.push(seg("did:a", 3, vec![delete("f", Some("d2"), 40)]));
            let s = replayed(&log);
            assert!(s.current["f"].is_delete());
            assert_eq!(deleted_at(&s), [40, 20]);
        }

        let mut log = vec![
            seg("did:a", 1, vec![write("f", "d1", None, 5)]),
            seg("did:a", 2, vec![write("f", "shown", Some("d1"), 12)]),
            seg("did:b", 1, vec![write("f", "held", Some("d1"), 10)]),
        ];
        assert_eq!(replayed(&log).current["f"].digest.as_deref(), Some("shown"));
        log.push(seg("did:a", 3, vec![delete("f", Some("shown"), 20)]));
        let s = replayed(&log);
        assert_eq!(s.current["f"].digest.as_deref(), Some("held"));
        assert_eq!(deleted_at(&s), [20]);
        log.push(seg("did:a", 4, vec![delete("f", Some("held"), 30)]));
        let s = replayed(&log);
        assert!(s.current["f"].is_delete());
        assert_eq!(deleted_at(&s), [30, 20]);
    }

    /// Letting go of a deleted file lets go of that file, and an edit of it
    /// that neither delete saw shows.
    #[test]
    fn a_delete_for_good_and_an_edit_it_did_not_see_show_the_edit() {
        for at in [10, 30, 50] {
            let s = replayed(&[
                seg("did:a", 1, vec![write("f", "d1", None, 5)]),
                seg("did:a", 2, vec![delete("f", Some("d1"), 20)]),
                seg("did:a", 3, vec![delete("f", Some(&del("d1", 20)), 40)]),
                seg("did:b", 1, vec![write("f", "d2", Some("d1"), at)]),
            ]);
            assert_eq!(s.current["f"].digest.as_deref(), Some("d2"), "edited at {at}");
            assert!(s.deleted.is_empty());
        }
    }

    /// A put back stands over a second delete made apart from it and stamped
    /// before it. One stamped after it names the same contents, and reads as a
    /// delete of what was put back: the file is deleted, and kept.
    #[test]
    fn a_put_back_stands_over_a_second_delete_made_apart() {
        for (at, stands) in [(30, true), (22, false)] {
            let s = replayed(&[
                seg("did:a", 1, vec![write("f", "d1", None, 10)]),
                seg("did:a", 2, vec![delete("f", Some("d1"), 20)]),
                seg("did:b", 1, vec![delete("f", Some("d1"), 25)]),
                seg("did:c", 1, vec![write("f", "d1", Some(&del("d1", 20)), at)]),
            ]);
            assert_eq!(!s.current["f"].is_delete(), stands, "put back at {at}");
            assert_eq!(deleted_at(&s), if stands { vec![] } else { vec![25] });
        }
    }

    /// A put back and a delete for good of one delete, made apart: the newer
    /// shows and the other is kept beside it.
    #[test]
    fn a_put_back_and_a_delete_for_good_made_apart_show_the_newer() {
        let gone = del("d1", 20);
        for (at, stands) in [(40, false), (60, true)] {
            let s = replayed(&[
                seg("did:a", 1, vec![write("f", "d1", None, 10)]),
                seg("did:a", 2, vec![delete("f", Some("d1"), 20)]),
                seg("did:a", 3, vec![delete("f", Some(&gone), 50)]),
                seg("did:b", 1, vec![write("f", "d1", Some(&gone), at)]),
            ]);
            assert_eq!(!s.current["f"].is_delete(), stands, "put back at {at}");
            assert_eq!(s.conflicts["f"].len(), 1);
            assert!(s.deleted.is_empty());
        }
    }

    /// A delete that names nothing does not say what it saw: the newer shows.
    #[test]
    fn a_delete_that_names_nothing_is_ordered_by_the_clock() {
        for (at, stands) in [(10, false), (30, true)] {
            let s = replayed(&[
                seg("did:a", 1, vec![delete("f", None, 20)]),
                seg("did:b", 1, vec![write("f", "d1", None, at)]),
            ]);
            assert_eq!(!s.current["f"].is_delete(), stands, "written at {at}");
            assert_eq!(s.conflicts["f"].len(), 1);
        }
    }

    /// One device writes the same contents twice inside one second, then
    /// deletes the file for good in it: what it wrote between is not shown in
    /// its place, and what it writes there after is not lost.
    #[test]
    fn contents_written_twice_in_a_second_are_two_writes() {
        let of = |contents: &[&str]| {
            let mut entries: Vec<Entry> = Vec::new();
            let mut parent = None;
            for &content in contents {
                entries.push(write("f", content, parent, 10));
                parent = Some(content);
            }
            let last = contents[contents.len() - 1];
            entries.push(delete("f", parent, 10));
            entries.push(delete("f", Some(&del(last, 10)), 10));
            entries
        };
        let one_each = |entries: Vec<Entry>| -> Vec<(SegmentName, Segment)> {
            entries.into_iter().zip(1..).map(|(e, seq)| seg("did:a", seq, vec![e])).collect()
        };
        let s = replayed(&one_each(of(&["A", "B", "A"])));
        assert!(s.current["f"].is_delete(), "{:?} shows in place of the file deleted", s.current["f"]);

        let mut entries = of(&["A", "B", "A", "B"]);
        entries.push(write("f", "B", None, 10));
        let s = replayed(&one_each(entries));
        assert_eq!(s.current["f"].digest.as_deref(), Some("B"), "the last write does not show");
    }

    /// The second an act by the clock's `at` is stamped with by a device that
    /// has seen `log`, of one path (`crate::packed`'s `stamp`).
    fn after_all(log: &[(SegmentName, Segment)], at: u64) -> u64 {
        let newest = log.iter().flat_map(|(_, s)| &s.entries).map(Entry::at).max();
        newest.map_or(at, |newest| at.max(newest + 1))
    }

    /// Over histories of one path by three devices that exchange what they
    /// have made now and then, each acting on what it shows of what it has
    /// seen, with clocks up to 30 seconds apart, and each stamping as the store
    /// does, a write that no act was made after seeing shows, or is kept as a
    /// conflict or among the deleted files:
    ///
    /// - where nobody else wrote its contents at the path;
    /// - where its writer had seen every other act and some entry names a
    ///   delete, whoever wrote what.
    ///
    /// A save of the contents shown is among the acts and logs nothing, as the
    /// store logs nothing for it, so it excuses no write from either.
    ///
    /// Of contents two devices wrote with neither having seen the other's, an
    /// entry that names them supersedes both: it names contents, and not which
    /// write of them it saw.
    #[test]
    fn over_histories_made_apart_a_write_nobody_wrote_over_is_kept() {
        use rand::{rngs::StdRng, seq::SliceRandom, Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(1161);
        let writers = ["did:a", "did:b", "did:c"];
        for run in 0..20_000 {
            let clocks: Vec<i64> = writers.iter().map(|_| if run % 2 == 0 { 0 } else { rng.gen_range(-30..=30) }).collect();
            let mut now = 1000i64;
            let mut log: Vec<(SegmentName, Segment)> = Vec::new();
            // What each device has seen, by place in `log`, and what some act
            // was made after seeing.
            let mut seen: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); writers.len()];
            let mut built_on: BTreeSet<usize> = BTreeSet::new();
            // Whether the last act was made after seeing every other.
            let mut last_saw_all = false;
            for seq in 1..=rng.gen_range(3..10u64) {
                now += if rng.gen_bool(0.5) { 0 } else { rng.gen_range(1..=20) };
                let who = rng.gen_range(0..writers.len());
                if rng.gen_bool(0.4) {
                    let theirs = seen[rng.gen_range(0..writers.len())].clone();
                    seen[who].extend(theirs);
                }
                let view: Vec<_> = seen[who].iter().map(|&i| log[i].clone()).collect();
                let at = after_all(&view, (now + clocks[who]) as u64);
                let state = replay(&view);
                let shown = state.current.get("f").and_then(|v| v.digest.clone());
                let kept = state.deleted.get("f").cloned().unwrap_or_default();
                let entry = match (rng.gen_range(0..6), &shown, kept.choose(&mut rng)) {
                    (0 | 1, Some(content), _) => delete("f", Some(content), at),
                    (0 | 1, None, Some(d)) => write("f", d.parent.as_deref().unwrap(), Some(&d.id), at),
                    (2, _, Some(d)) => delete("f", Some(&d.id), at),
                    _ => {
                        let content = ["d1", "d2", "d3"][rng.gen_range(0..3)];
                        if shown.as_deref() == Some(content) {
                            continue;
                        }
                        let parent = shown.clone().or(kept.first().map(|d| d.id.clone()));
                        write("f", content, parent.as_deref(), at)
                    }
                };
                built_on.extend(&seen[who]);
                last_saw_all = seen[who].len() == log.len();
                seen[who].insert(log.len());
                log.push(seg(writers[who], seq, vec![entry]));
            }
            let s = replayed(&log);
            let deleted = s.deleted.get("f").into_iter().flatten().filter_map(|v| v.parent.as_deref());
            let held: BTreeSet<&str> = s
                .current
                .values()
                .chain(s.conflicts.values().flatten())
                .filter_map(|v| v.digest.as_deref())
                .chain(deleted)
                .collect();
            let contents = |i: usize| match &log[i].1.entries[0] {
                Entry::ObjectWrite { digest, .. } => Some(digest.as_str()),
                _ => None,
            };
            let last = log.len() - 1;
            let names_a_delete = log.iter().any(|(_, s)| match &s.entries[0] {
                Entry::ObjectWrite { parent, .. } | Entry::ObjectDelete { parent, .. } => {
                    parent.as_deref().is_some_and(is_delete_id)
                }
                Entry::Record { .. } => false,
            });
            for i in (0..log.len()).filter(|i| !built_on.contains(i)) {
                let Some(content) = contents(i) else { continue };
                let written_once = (0..log.len()).filter(|&j| contents(j) == Some(content)).count() == 1;
                if written_once || (i == last && last_saw_all && names_a_delete) {
                    assert!(held.contains(content), "run {run}: dropped {content}, act {i} of {log:?}");
                }
            }
        }
    }

    /// Over histories of one path by two devices, each act made after seeing
    /// the one before, some in one second, with clocks that agree and clocks up
    /// to 30 seconds apart: writes, deletes, put backs and deletes for good,
    /// each naming what it was made from as the store does, and a save of the
    /// contents held logging nothing, some folded into a snapshot that a device
    /// holds with or without what it folded:
    ///
    /// - every order the segments arrive in gives the same result;
    /// - nothing the names alone hold is dropped but a delete an entry names;
    /// - where the clocks agree and no two acts share a second, the last act
    ///   is not dropped;
    /// - where one device made every act and none is folded, the last act
    ///   shows, whatever shares a second;
    /// - where each act is stamped after every one before it, as the store
    ///   stamps them, the last act is not dropped, whatever the clocks say.
    #[test]
    fn over_histories_that_name_deletes_no_order_matters_and_nothing_held_is_dropped() {
        use rand::{rngs::StdRng, seq::SliceRandom, Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(1158);
        for run in 0..6000 {
            let agree = run % 2 == 0;
            let apart = if agree { 0 } else { rng.gen_range(-30i64..=30) };
            let share_a_second = rng.gen_bool(0.5);
            let one_device = rng.gen_bool(0.4);
            let stamped = rng.gen_bool(0.5);
            let mut now = 1000i64;
            let mut held: Option<&str> = None;
            let mut kept: Vec<(&str, u64)> = Vec::new();
            let mut ids: BTreeSet<String> = BTreeSet::new();
            // The last act that says what is at the path, and, for a delete, its
            // id: a delete for good of that one is the last delete there is.
            let mut last = (None, 0);
            let mut last_id = None;
            let mut log: Vec<(SegmentName, Segment)> = Vec::new();
            for seq in 1..=rng.gen_range(2..9u64) {
                let same_second = share_a_second && rng.gen_bool(0.5);
                now += if same_second { 0 } else { rng.gen_range(1..=20) };
                let (writer, clock) = match one_device {
                    true => ("did:a", 0),
                    false => *[("did:a", 0), ("did:b", apart)].choose(&mut rng).unwrap(),
                };
                let mut at = (now + clock) as u64;
                if stamped {
                    at = after_all(&log, at);
                }
                let act = rng.gen_range(0..6);
                let entry = match held {
                    Some(content) if act < 2 => {
                        // A delete does not take the id of another.
                        while !ids.insert(del(content, at)) {
                            now += 1;
                            at += 1;
                        }
                        held = None;
                        kept.push((content, at));
                        delete("f", Some(content), at)
                    }
                    None if act < 2 && !kept.is_empty() => {
                        let (content, was) = kept.remove(rng.gen_range(0..kept.len()));
                        held = Some(content);
                        write("f", content, Some(&del(content, was)), at)
                    }
                    _ if act == 2 && !kept.is_empty() => {
                        let (content, was) = kept.remove(rng.gen_range(0..kept.len()));
                        delete("f", Some(&del(content, was)), at)
                    }
                    _ => {
                        let content = ["d1", "d2", "d3"][rng.gen_range(0..3)];
                        if held == Some(content) {
                            continue;
                        }
                        let newest = kept.iter().max_by_key(|k| k.1).copied();
                        let parent = held.map(str::to_owned).or(newest.map(|(c, was)| del(c, was)));
                        if held.is_none() && newest.is_some_and(|k| k.0 == content) {
                            kept.retain(|k| Some(*k) != newest);
                        }
                        held = Some(content);
                        write("f", content, parent.as_deref(), at)
                    }
                };
                match &entry {
                    Entry::ObjectDelete { parent: Some(p), .. } if is_delete_id(p) => {
                        if last_id.as_ref() == Some(p) {
                            last = (None, at);
                        }
                    }
                    Entry::ObjectDelete { parent, .. } => {
                        last = (None, at);
                        last_id = Some(delete_id("f", parent.as_deref(), at));
                    }
                    _ => {
                        last = (held.map(str::to_owned), at);
                        last_id = None;
                    }
                }
                log.push(seg(writer, seq, vec![entry]));
            }
            let folded = rng.gen_bool(0.4);
            if folded {
                let upto = rng.gen_range(1..=log.len());
                let mut carried: Vec<(&str, u64, Entry)> =
                    log[..upto].iter().map(|(_, s)| (s.writer.as_str(), s.seq, s.entries[0].clone())).collect();
                carried.sort_by_key(|(writer, seq, e)| (e.at(), *writer, *seq));
                let entries = carried.into_iter().map(|(.., e)| e).collect();
                let mut s = Segment::new("did:a", 100);
                s.snapshot = true;
                s.parents = log[..upto].iter().map(|(n, _)| n.clone()).collect();
                s.entries = entries;
                log.drain(..rng.gen_range(0..=upto));
                log.push((SegmentName::from_hex("did:a:100"), s));
            }

            let s = replayed(&log);
            for _ in 0..4 {
                log.shuffle(&mut rng);
                assert_eq!(replay(&log), s, "run {run}: another order of {log:?}");
            }
            let is_held = |digest: &Option<String>, at: u64| {
                let mut held = s.current.values().chain(s.conflicts.values().flatten());
                held.any(|v| v.digest == *digest && v.at == at)
            };
            let entries = || log.iter().flat_map(|(_, s)| &s.entries);
            let is_named = |id: &str| {
                entries().any(|e| match e {
                    Entry::ObjectWrite { parent, .. } | Entry::ObjectDelete { parent, .. } => parent.as_deref() == Some(id),
                    Entry::Record { .. } => false,
                })
            };
            let deletes_named: BTreeSet<u64> = entries()
                .filter(|e| matches!(e, Entry::ObjectDelete { parent, at, .. } if is_named(&delete_id("f", parent.as_deref(), *at))))
                .map(Entry::at)
                .collect();
            for (digest, at, _) in held_by_names_alone(&log) {
                if digest.is_some() || !deletes_named.contains(&at) {
                    assert!(is_held(&digest, at), "run {run}: dropped {digest:?} at {at} of {log:?}");
                }
            }
            if stamped || (agree && !share_a_second) {
                assert!(is_held(&last.0, last.1), "run {run}: dropped the last act, {last:?}, of {log:?}");
            }
            if one_device && !folded {
                let shown = &s.current["f"];
                assert_eq!((shown.digest.clone(), shown.at), last, "run {run}: {log:?}");
            }
        }
    }

    /// Over generated histories of one path, each act made by one of two
    /// devices that has seen every act before it, with clocks that agree: what
    /// the last act left shows, with no conflict, and what can still be undone
    /// is exactly what was deleted and neither put back nor let go.
    #[test]
    fn histories_made_with_clocks_that_agree_replay_to_what_was_done() {
        let mut x = 88172645463325252u64;
        let mut rnd = |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % n as u64) as usize
        };
        for _ in 0..20_000 {
            let mut current: Option<&str> = None;
            let mut kept: Vec<(&str, u64)> = Vec::new();
            let mut log = Vec::new();
            for n in 1..=(3 + rnd(6) as u64) {
                let at = 1000 + 10 * n;
                let entry = match (rnd(4), current) {
                    (0, _) if !kept.is_empty() => {
                        let (content, was) = kept.remove(rnd(kept.len()));
                        delete("f", Some(&del(content, was)), at)
                    }
                    (1, None) if !kept.is_empty() => {
                        let (content, was) = kept.remove(rnd(kept.len()));
                        current = Some(content);
                        write("f", content, Some(&del(content, was)), at)
                    }
                    (2, Some(content)) => {
                        kept.push((content, at));
                        current = None;
                        delete("f", Some(content), at)
                    }
                    _ => {
                        let content = ["A", "B", "C"][rnd(3)];
                        if current == Some(content) {
                            continue;
                        }
                        let parent = match current {
                            Some(held) => Some(held.to_owned()),
                            None => kept.last().map(|&(content, was)| del(content, was)),
                        };
                        if current.is_none() && kept.last().is_some_and(|k| k.0 == content) {
                            kept.pop();
                        }
                        current = Some(content);
                        write("f", content, parent.as_deref(), at)
                    }
                };
                log.push(seg(["did:a", "did:b"][rnd(2)], n, vec![entry]));
            }
            let s = replayed(&log);
            assert_eq!(s.current["f"].digest.as_deref(), current, "{log:#?}");
            // Where no entry names a delete, contents that went back and forth
            // are all named, and all but the newest are reported as conflicts.
            let names_a_delete = log.iter().flat_map(|(_, seg)| &seg.entries).any(|entry| {
                matches!(entry, Entry::ObjectWrite { parent: Some(p), .. } | Entry::ObjectDelete { parent: Some(p), .. } if is_delete_id(p))
            });
            if names_a_delete {
                assert!(!s.conflicts.get("f").into_iter().flatten().any(|v| !v.is_delete()), "{log:#?}");
            }
            let mut want: Vec<u64> = kept.iter().map(|k| k.1).collect();
            want.reverse();
            assert_eq!(deleted_at(&s), want, "{log:#?}");
        }
    }
}
