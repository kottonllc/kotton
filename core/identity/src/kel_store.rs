// SPDX-License-Identifier: AGPL-3.0-or-later
//! Local KEL storage — RFC-0038 Phase 4 (minimal own-identity version).
//!
//! The user's own key event log: an append-only chain at
//! `users/{user_id}/identity/kel.json`. Enough to resolve *own* identity's current
//! key **locally, with no network** (honoring the machine-count invariant). The
//! always-synced identity-core packet (RFC-0034) — which also carries *other*
//! issuers' KELs so their grants can be verified — is the later upgrade.

use anyhow::{Context, Result};
use kotton_wire::kel::KelEvent;
use kotton_crypto::ed25519::VerifyingKey;
use kotton_crypto::kel_verify::{resolve_current_key, LocalArbiter};
use std::path::{Path, PathBuf};

fn kel_path(base_dir: &Path, user_id: &str) -> PathBuf {
    base_dir
        .join("users")
        .join(user_id)
        .join("identity")
        .join("kel.json")
}

/// Load the user's KEL chain (empty if there is none yet).
pub fn load_chain(base_dir: &Path, user_id: &str) -> Result<Vec<KelEvent>> {
    let path = kel_path(base_dir, user_id);
    match std::fs::read_to_string(&path) {
        Ok(json) => serde_json::from_str(&json).with_context(|| format!("parse {path:?}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(anyhow::Error::new(e).context(format!("read {path:?}"))),
    }
}

/// **The key log's one writer.** Every write of a person's own key log comes in
/// here ([`extend`], [`write_whole`]), and each takes an exclusive lock of the
/// log's own, an advisory lock on a file beside it ([`lock_path`]), from before it
/// reads the log to after its rename. So two writers that read the same head
/// cannot both land: the second reads what the first wrote. And every write
/// extends the log it finds, read under that lock:
///
/// - an event at a sequence the log already holds is a no-op where it is the event
///   held, and refuses the write where it is another;
/// - an event past the head is appended, the whole is replayed, and nothing is
///   written where it does not replay;
/// - a whole log written over one is refused unless the log held is its beginning.
///
/// A write refused leaves the file byte for byte as it was. The lock is the log's
/// and no one else's: it is taken under a person's lock in the daemon or under
/// none (a peer's request, a vault's adoption), and nothing is waited on under it
/// but the file. It is advisory (`flock(2)` through `std::fs::File::lock`, as
/// `core/secret`'s file store takes one), so it holds across two processes that
/// share a base directory, and it is never taken on the log itself, which is
/// replaced by a rename. The decision is "Every install, removal and reload of a
/// person's store happens under that person's lock", whose widened line is that
/// every writer of a person's key log runs one at a time.
///
/// # Why a write makes a temporary file and renames it
///
/// The chain is one JSON array, so appending rewrites the whole file. A plain
/// `write` to the live path truncates it first, and a crash — or a full disk —
/// between the truncate and the last byte leaves a partial array that will not
/// parse. `load_chain` then returns an error, `resolve_current_key_for` cannot
/// resolve, and the identity is gone.
///
/// Write-then-rename makes the replacement atomic on POSIX: a reader sees either
/// the old chain or the new one. The `sync_all` before the rename is what makes
/// that true across a power loss rather than only across a process crash — a
/// rename can otherwise reach the disk before the bytes it points at. Reads take
/// no lock, for that reason.
///
/// This does **not** fix the O(n) rewrite. That is
/// [`IDEA-the-key-log-has-no-answer-for-a-large-fleet`], and it is deliberately
/// separate.
///
/// Extends `user_id`'s log with `events`, by the rules above, and answers the log
/// as it stands after, beginning it where the device holds none: the events of a
/// create, an added recovery phrase, a rotation and a join's delivered log. A
/// peer's offered extension comes in by [`extend_held`], which begins no log.
pub fn extend(base_dir: &Path, user_id: &str, events: &[KelEvent]) -> Result<Vec<KelEvent>> {
    let chain = under_the_logs_lock(base_dir, user_id, Absent::Begin, |held| extended(held, events))?;
    Ok(chain.unwrap_or_default())
}

/// [`extend`], for a log this device already holds: the adoption of the events a
/// peer offers. Where the device holds no log for `user_id` nothing is written and
/// nothing is made, no log, no directory and no lock file, and the answer is
/// `None`: a peer extends a log, it never begins one. Whether the log is held is
/// read again under the log's own lock in the same call, so a log removed while
/// this waited is not begun again.
pub fn extend_held(base_dir: &Path, user_id: &str, events: &[KelEvent]) -> Result<Option<Vec<KelEvent>>> {
    under_the_logs_lock(base_dir, user_id, Absent::Decline, |held| extended(held, events))
}

/// What [`extend`] writes over `held`: `None` where every event is held already.
fn extended(held: &[KelEvent], events: &[KelEvent]) -> Result<Option<Vec<KelEvent>>> {
    let mut chain = held.to_vec();
    let mut appended = false;
    for event in events {
        match chain.iter().find(|e| e.seq == event.seq) {
            Some(at) if at == event => {}
            Some(_) => {
                anyhow::bail!(
                    "the key log holds another event at sequence {}; nothing was written",
                    event.seq
                )
            }
            None => {
                chain.push(event.clone());
                appended = true;
            }
        }
    }
    Ok(appended.then_some(chain))
}

/// Write `chain` as `user_id`'s whole log, by the rules of [`extend`]: refused
/// unless the log held is its beginning, and where it is longer, replayed and
/// written. For the moment a device holds a log it did not build event by event:
/// a recovery onto a device that fetched it (`RFC-0081`).
pub fn write_whole(base_dir: &Path, user_id: &str, chain: &[KelEvent]) -> Result<Vec<KelEvent>> {
    let written = under_the_logs_lock(base_dir, user_id, Absent::Begin, |held| {
        if held.len() > chain.len() || held != &chain[..held.len()] {
            anyhow::bail!("the key log held is not the beginning of the one offered; nothing was written");
        }
        Ok((chain.len() > held.len()).then(|| chain.to_vec()))
    })?;
    Ok(written.unwrap_or_default())
}

/// What a write does where the device holds no log for the person.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Absent {
    /// Begin one: a create, a join and a recovery, whose ceremony is the authority.
    Begin,
    /// Write nothing and make nothing: an adoption of what a peer offers.
    Decline,
}

/// Remove the key log `user_id`'s create began, where the create is taken back: the log
/// of an identity nobody was given. A log that is not there is no error.
pub fn remove_begun(base_dir: &Path, user_id: &str) -> Result<()> {
    let path = kel_path(base_dir, user_id);
    match std::fs::remove_file(&path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(anyhow::Error::new(e).context(format!("remove {path:?}")))
        }
        _ => Ok(()),
    }
}

/// Where the key log's own lock is taken: a file beside the log, never the log.
fn lock_path(base_dir: &Path, user_id: &str) -> PathBuf {
    kel_path(base_dir, user_id).with_extension("json.lock")
}

/// Read `user_id`'s log, ask `change` what to write, replay it and write it, all
/// under the log's own lock. `change` answers `None` for nothing to write. The
/// answer is the log as it stands after, or `None` where `absent` is
/// [`Absent::Decline`] and the device holds no log: then nothing was made.
fn under_the_logs_lock(
    base_dir: &Path,
    user_id: &str,
    absent: Absent,
    change: impl FnOnce(&[KelEvent]) -> Result<Option<Vec<KelEvent>>>,
) -> Result<Option<Vec<KelEvent>>> {
    let path = kel_path(base_dir, user_id);
    let lock_path = lock_path(base_dir, user_id);
    let lock = match absent {
        Absent::Begin => {
            if let Some(parent) = path.parent() {
                kotton_common::fs::create_dir_all_owner_only(parent)?;
            }
            std::fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(&lock_path)
                .with_context(|| format!("open {lock_path:?}"))?
        }
        Absent::Decline => {
            // No log, no lock file made: the lock file is made only beside a
            // log, in the directory that holds it.
            if !path.exists() {
                return Ok(None);
            }
            match std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(&lock_path) {
                Ok(lock) => lock,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(anyhow::Error::new(e).context(format!("open {lock_path:?}"))),
            }
        }
    };
    // Waited for, not refused: another writer holds it for one read, one small
    // write and one rename. Let go when `lock` drops, after the rename.
    if lock.try_lock().is_err() {
        #[cfg(any(test, feature = "test-support"))]
        holds::waits(&path);
        lock.lock().with_context(|| format!("lock {lock_path:?}"))?;
    }
    // Read again under the lock: a log removed while this waited is not begun
    // again by an adoption.
    if absent == Absent::Decline && !path.exists() {
        return Ok(None);
    }
    let held = load_chain(base_dir, user_id)?;
    #[cfg(any(test, feature = "test-support"))]
    holds::at(&path);
    let Some(chain) = change(&held)? else {
        return Ok(Some(held));
    };
    resolve_current_key(&chain, &LocalArbiter, false)
        .map_err(|e| anyhow::anyhow!("the key log would not replay ({e}); nothing was written"))?;
    write_file(&path, &chain)?;
    Ok(Some(chain))
}

/// Write `chain` as `user_id`'s whole log, under the log's lock, with no rule of
/// what it must extend: for a case that plants a log as it wants it. Compiled for
/// cases alone, so no daemon's build holds a write of a key log held to no rule;
/// every writer of a person's log comes in by [`extend`], [`extend_held`] and
/// [`write_whole`].
#[cfg(any(test, feature = "test-support"))]
pub fn save_chain(base_dir: &Path, user_id: &str, chain: &[KelEvent]) -> Result<()> {
    let path = kel_path(base_dir, user_id);
    if let Some(parent) = path.parent() {
        kotton_common::fs::create_dir_all_owner_only(parent)?;
    }
    let lock_path = lock_path(base_dir, user_id);
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock_path)
        .with_context(|| format!("open {lock_path:?}"))?;
    lock.lock().with_context(|| format!("lock {lock_path:?}"))?;
    write_file(&path, chain)
}

fn write_file(path: &Path, chain: &[KelEvent]) -> Result<()> {
    let json = serde_json::to_string_pretty(chain).context("serialise KEL")?;

    // Same directory as the target: `rename` is only atomic within a filesystem,
    // and a temp dir can be on another one.
    let tmp = path.with_extension("json.tmp");
    {
        use std::io::Write as _;
        let mut f = std::fs::File::create(&tmp).with_context(|| format!("create {tmp:?}"))?;
        f.write_all(json.as_bytes())
            .with_context(|| format!("write {tmp:?}"))?;
        f.sync_all().with_context(|| format!("sync {tmp:?}"))?;
    }
    std::fs::rename(&tmp, path).with_context(|| format!("rename {tmp:?} -> {path:?}"))?;
    Ok(())
}

/// Where a case holds a write of a key log between its read and its rename, and
/// reads that another writer waited on the log's lock. Compiled for cases alone.
#[cfg(any(test, feature = "test-support"))]
pub mod holds {
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Condvar, Mutex, OnceLock};

    #[derive(Default)]
    struct State {
        reached: bool,
        released: bool,
    }

    /// One hold: reached once by a writer, which then waits for its release.
    #[derive(Default)]
    pub struct Hold {
        state: Mutex<State>,
        changed: Condvar,
    }

    impl Hold {
        /// Wait until a writer reaches the point.
        pub fn reached(&self) {
            let mut state = self.state.lock().unwrap();
            while !state.reached {
                state = self.changed.wait(state).unwrap();
            }
        }

        /// Let the writer go on.
        pub fn release(&self) {
            self.state.lock().unwrap().released = true;
            self.changed.notify_all();
        }
    }

    #[derive(Default)]
    struct Holds {
        armed: Mutex<HashMap<PathBuf, Arc<Hold>>>,
        waits: Mutex<HashMap<PathBuf, usize>>,
        waited: Condvar,
    }

    fn holds() -> &'static Holds {
        static HOLDS: OnceLock<Holds> = OnceLock::new();
        HOLDS.get_or_init(Holds::default)
    }

    /// Hold the next write of `user_id`'s log under `base_dir` between its read
    /// and its rename.
    pub fn hold(base_dir: &Path, user_id: &str) -> Arc<Hold> {
        let hold = Arc::new(Hold::default());
        holds().armed.lock().unwrap().insert(super::kel_path(base_dir, user_id), Arc::clone(&hold));
        hold
    }

    /// How many writers in all have waited on the lock of `user_id`'s log.
    pub fn waits_on(base_dir: &Path, user_id: &str) -> usize {
        holds().waits.lock().unwrap().get(&super::kel_path(base_dir, user_id)).copied().unwrap_or(0)
    }

    /// Wait until `n` writers in all have waited on the lock of `user_id`'s log,
    /// or until `done` says the writer being watched has returned: answers
    /// whether the wait came first.
    pub fn waited_on(base_dir: &Path, user_id: &str, n: usize, done: impl Fn() -> bool) -> bool {
        let path = super::kel_path(base_dir, user_id);
        let mut waits = holds().waits.lock().unwrap();
        loop {
            if waits.get(&path).copied().unwrap_or(0) >= n {
                return true;
            }
            if done() {
                return false;
            }
            waits = holds().waited.wait_timeout(waits, std::time::Duration::from_millis(5)).unwrap().0;
        }
    }

    pub(super) fn waits(path: &Path) {
        *holds().waits.lock().unwrap().entry(path.to_path_buf()).or_default() += 1;
        holds().waited.notify_all();
    }

    pub(super) fn at(path: &Path) {
        let hold = holds().armed.lock().unwrap().remove(path);
        if let Some(hold) = hold {
            let mut state = hold.state.lock().unwrap();
            state.reached = true;
            hold.changed.notify_all();
            while !state.released {
                state = hold.changed.wait(state).unwrap();
            }
        }
    }
}

// `recover_to_device_key` lived here from 2026-08-23 to 2026-08-24 and was removed as a
// duplicate: `kuserd`'s `rotate_identity_via_mnemonic` already did the same work, predates it,
// and is the one wired to a caller. Two implementations of a rotation is exactly the shape
// that produced the reserve-index bug — the copy counted only mnemonic recoveries where the
// original counted both, so an identity that had used a guardian recovery would have built its
// next rotation against the wrong rung.
//
// What survives is the part that was genuinely missing: `kel_verify::next_recovery_index`,
// which both would have needed and which now has the guardian case under test. Where the verb
// body *should* live — a domain crate rather than the daemon — is `RFC-0080`'s question, and
// moving it belongs to that restructure rather than to this record.

/// Where `user_id` keeps a contact's key log. One file per contact, named by
/// the AID with the characters a path cannot carry replaced, under the user's
/// own identity directory — a contact's chain is the user's knowledge of that
/// contact, not the contact's data.
fn contact_kel_path(base_dir: &Path, user_id: &str, contact_aid: &str) -> PathBuf {
    let safe: String = contact_aid
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    base_dir
        .join("users")
        .join(user_id)
        .join("identity")
        .join("contacts")
        .join(format!("{safe}.kel.json"))
}

/// Keep a contact's key log as it arrived — at pairing (RFC-0022), signed over
/// the ceremony transcript — so their current key can be resolved later the
/// way the user's own is, and a rotation they announce can be replayed against
/// it (RFC-0038's contact KEL sync). The second half is built: a log that comes
/// with the contact's reach note and continues this one replaces it, with the
/// key it proves (`TASK-a-rotated-persons-contacts-keep-the-key-it-retired`).
pub fn save_contact_chain(
    base_dir: &Path,
    user_id: &str,
    contact_aid: &str,
    chain: &[KelEvent],
) -> Result<()> {
    let path = contact_kel_path(base_dir, user_id, contact_aid);
    if let Some(parent) = path.parent() {
        kotton_common::fs::create_dir_all_owner_only(parent).with_context(|| format!("create {parent:?}"))?;
    }
    let json = serde_json::to_string_pretty(chain).context("serialize contact KEL")?;
    std::fs::write(&path, json).with_context(|| format!("write {path:?}"))
}

/// A contact's stored key log (empty if none was kept).
pub fn load_contact_chain(base_dir: &Path, user_id: &str, contact_aid: &str) -> Result<Vec<KelEvent>> {
    let path = contact_kel_path(base_dir, user_id, contact_aid);
    match std::fs::read_to_string(&path) {
        Ok(json) => serde_json::from_str(&json).with_context(|| format!("parse {path:?}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(anyhow::Error::new(e).context(format!("read {path:?}"))),
    }
}

/// A contact's current key by replaying the chain kept for them. `Ok(None)` when
/// no chain was kept (a `did:key` contact carries its key in its name).
pub fn resolve_contact_key(base_dir: &Path, user_id: &str, contact_aid: &str) -> Result<Option<VerifyingKey>> {
    let chain = load_contact_chain(base_dir, user_id, contact_aid)?;
    if chain.is_empty() {
        return Ok(None);
    }
    resolve_current_key(&chain, &LocalArbiter, false)
        .map(Some)
        .map_err(|e| anyhow::anyhow!("contact KEL replay failed: {e}"))
}

/// Resolve the user's current authoritative key by replaying their stored KEL.
/// `Ok(None)` if no KEL exists yet; `Err` if the chain fails validation.
pub fn resolve_current_key_for(
    base_dir: &Path,
    user_id: &str,
    has_other_factors: bool,
) -> Result<Option<VerifyingKey>> {
    let chain = load_chain(base_dir, user_id)?;
    if chain.is_empty() {
        return Ok(None);
    }
    resolve_current_key(&chain, &LocalArbiter, has_other_factors)
        .map(Some)
        .map_err(|e| anyhow::anyhow!("KEL replay failed: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use kotton_crypto::kdf::derive_kel_recovery_key;
    use kotton_crypto::kel_verify::{build_inception, kel_recovery_pubkey};
    use kotton_crypto::kel_verify::{resolve_current_key, LocalArbiter};

    #[test]
    fn append_load_resolve_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let user = "alice";

        // No KEL yet → empty chain, no current key.
        assert!(load_chain(dir.path(), user).unwrap().is_empty());
        assert!(resolve_current_key_for(dir.path(), user, false)
            .unwrap()
            .is_none());

        // Emit + store an inception.
        let seed = [42u8; 32];
        let group = SigningKey::from_bytes(&[1u8; 32]);
        let krec0 = kel_recovery_pubkey(&derive_kel_recovery_key(&seed, 0));
        let inc = build_inception(&group, &[krec0]);
        extend(dir.path(), user, std::slice::from_ref(&inc)).unwrap();

        // Load round-trips; resolve returns the inception's group key.
        let chain = load_chain(dir.path(), user).unwrap();
        assert_eq!(chain.len(), 1);
        assert_eq!(chain[0], inc);
        assert_eq!(
            resolve_current_key_for(dir.path(), user, false)
                .unwrap()
                .unwrap()
                .as_bytes(),
            group.verifying_key().as_bytes()
        );
    }

    /// A half-written chain is never what a reader finds.
    ///
    /// The property, stated as the failure it prevents: `write` truncates before it
    /// fills, so a crash mid-append used to be able to leave a partial JSON array —
    /// unparseable, and therefore an identity with no key history. This asserts the
    /// mechanism that makes that unreachable, by checking no leftover temporary
    /// file remains and the chain still parses after repeated appends.
    ///
    /// It cannot crash the process mid-write, so it pins what it can: that the
    /// write is a rename rather than an in-place rewrite (no `.tmp` survives), and
    /// that the visible file is always a complete chain. The same event written
    /// again is the event held, and a no-op.
    #[test]
    fn an_append_leaves_a_whole_chain_and_no_debris() {
        let dir = tempfile::tempdir().unwrap();
        let user = "alice";
        let inc = kotton_crypto::kel_verify::build_user_inception(&[1u8; 32]);
        for _ in 0..3 {
            extend(dir.path(), user, std::slice::from_ref(&inc)).unwrap();
            // Always parses — never a partial array.
            let chain = load_chain(dir.path(), user).unwrap();
            assert!(!chain.is_empty());
            // And nothing is left behind for the next reader to trip over.
            let tmp = kel_path(dir.path(), user).with_extension("json.tmp");
            assert!(!tmp.exists(), "a temporary chain file survived the append");
        }
        assert_eq!(load_chain(dir.path(), user).unwrap().len(), 1);
    }

    /// A log of an inception and the signing key and seed it was made under, and two
    /// different events that each extend it at sequence 1: an added recovery set and a
    /// rotation by the phrase.
    fn a_log_and_two_extensions() -> (Vec<KelEvent>, KelEvent, KelEvent) {
        let seed = [42u8; 32];
        let group = SigningKey::from_bytes(&kotton_crypto::kdf::derive_identity_key(&seed));
        let krec0 = kel_recovery_pubkey(&derive_kel_recovery_key(&seed, 0));
        let inc = build_inception(&group, &[krec0]);
        let other = kel_recovery_pubkey(&derive_kel_recovery_key(&[7u8; 32], 0));
        let added = kotton_crypto::kel_verify::build_add_recovery(&inc, &[krec0, other], &group);
        let rotated = kotton_crypto::kel_verify::build_mnemonic_rotation(
            &inc,
            &seed,
            0,
            &SigningKey::from_bytes(&[3u8; 32]),
            0,
            &[krec0],
        );
        (vec![inc], added, rotated)
    }

    /// **The key log has one writer, and every write extends the log it finds.** With
    /// one writer held between its read and its rename, a second does not return; it
    /// waits on the log's own lock. Released, the second finds the first's event and
    /// its own, another event at the sequence the first wrote, is refused; the log
    /// replays and holds the first's. Then an event held is a no-op, and another event
    /// at a held sequence and a whole log the held one is not the beginning of are
    /// refused, and the file is byte for byte as it was.
    #[test]
    fn the_key_log_has_one_writer_and_every_write_extends_it() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().to_path_buf();
        let user = "alice";
        let (start, added, rotated) = a_log_and_two_extensions();
        extend(&base, user, &start).unwrap();

        let first = holds::hold(&base, user);
        let (b, a) = (base.clone(), added.clone());
        let writing = std::thread::spawn(move || extend(&b, user, &[a]));
        first.reached();
        let waits = holds::waits_on(&base, user);
        let (b, r) = (base.clone(), rotated.clone());
        let second = std::thread::spawn(move || extend(&b, user, &[r]));
        let waited = holds::waited_on(&base, user, waits + 1, || second.is_finished());
        assert!(waited, "a second writer returned while the first was held between its read and its rename");
        assert!(!second.is_finished(), "a second writer returned while the first was held");
        first.release();
        writing.join().unwrap().expect("the first writer's event lands");
        let refused = second.join().unwrap();
        assert!(refused.is_err(), "the second writer landed another event at the sequence the first wrote");

        let held = load_chain(&base, user).unwrap();
        assert_eq!(held, vec![start[0].clone(), added.clone()], "the log holds the first writer's event");
        resolve_current_key(&held, &LocalArbiter, false).expect("the log replays");

        let bytes = std::fs::read(kel_path(&base, user)).unwrap();
        let again = extend(&base, user, std::slice::from_ref(&added));
        assert!(again.is_ok(), "an event held is a no-op: {again:?}");
        assert_eq!(std::fs::read(kel_path(&base, user)).unwrap(), bytes, "an event held wrote the log again");
        assert!(extend(&base, user, std::slice::from_ref(&rotated)).is_err(), "another event at a held sequence was taken");
        assert!(
            write_whole(&base, user, &[start[0].clone(), rotated]).is_err(),
            "a whole log the held one is not the beginning of was taken"
        );
        assert!(write_whole(&base, user, &start).is_err(), "a whole log shorter than the one held was taken");
        assert_eq!(std::fs::read(kel_path(&base, user)).unwrap(), bytes, "a refused write changed the log");
    }

}
