// SPDX-License-Identifier: AGPL-3.0-or-later
//! Custody: a person's keys are in this process's memory while their unlock is
//! open, and in their sealed copy the rest of the time (RFC-0053 step 4).
//!
//! [`SealedCustody`] keeps a person's operational roots (the master secret, the
//! identity key, the content key, the older seed and the device key) **in memory
//! and nowhere else**. It writes a root to no store and reads one from none: a
//! root is held under its owner's unlock, or the read answers nothing and the
//! write is refused, saying which kind of entry and whose. So on a machine two
//! people share, each has only what their own credential opens.
//!
//! **The device's entries are the device's store's.** A label on the device's
//! list ([`kdf_labels::is_the_devices`]) — the machine's key and the operator key
//! — is read, written and deleted at that store alone: never in memory, and a
//! device's store that is not open is an error, never "holds none".
//!
//! **Every other label has no place on a person's device.** Custody built there
//! ([`super::custody_on_a_persons_device`]) refuses a write of one and reads none.
//! Custody built at a vault ([`super::custody_at_a_vault`]) keeps those, and those
//! alone, in the vault's own file: the mount-domain pins of the tenants it serves.
//!
//! Roots come into memory from a sealed copy by [`SealedCustody::take_from_copy`],
//! which takes the value it is handed and asks no store. A root its owner is held
//! for is replaced in memory by [`SealedCustody::replace_held`], which places
//! nothing where the owner is not held: how a rotation keeps the new identity key.
//!
//! **A sealed copy's other entry comes in beside the roots.** A copy of the
//! listed form, which a device that joined holds, seals the content key's epoch
//! beside the roots ([`kdf_labels::copy_entry_owner`]). It is taken, held, read
//! and let go as the roots are, under the owner's one deadline.
//!
//! **One root is held by name.** A person's device key is kept under a label
//! whose first segment is `device_key`, in its owner's entry beside their other
//! roots and under their one deadline, and custody answers it through calls that
//! [`SealedCustody`] does not have: they are a handle's ([`DeviceKeyCalls`]),
//! answered beside custody and not `Clone`, so whoever builds custody decides who
//! may reach the entry. The handle reads ([`DeviceKeyCalls::read_device_key_root`]),
//! takes from a sealed copy ([`DeviceKeyCalls::take_device_key_from_copy`]) and
//! removes ([`DeviceKeyCalls::remove_device_key_root`]) the entry, each taking that
//! label exactly ([`kdf_labels::device_key_owner`]); `cargo xtask key-reach-check`
//! holds their names to the crates entitled to the key. The general calls act on
//! no label that reads as that key's however it is spelled
//! ([`kdf_labels::reads_as_a_device_key`]): the read answers `Ok(None)` and
//! [`SealedCustody::held`] `None`; the write, the delete and
//! [`SealedCustody::take_from_copy`] are refused with an error that names no label
//! and no value, and change nothing.
//!
//! **And one entry of the device's is held by name too.** A sealed copy's
//! fourth entry, a person's device key, is sealed under a key made from the
//! copy's credential and a *copy secret*: 32 bytes the device keeps in its own
//! store, under a label whose first segment is `copy_secret` and whose last is an
//! identifier the copy carries, so the label names nobody. It is the one thing
//! read for a person from outside their copy, and it is read
//! through the same handle: [`DeviceKeyCalls::read_copy_secret`],
//! [`DeviceKeyCalls::keep_copy_secret`] (which never replaces one) and
//! [`DeviceKeyCalls::remove_copy_secret`], each taking that label exactly
//! ([`kdf_labels::copy_secret_id`]), at the device's store alone. It is
//! never taken into memory and has no end. The general calls act on no label
//! that reads as a copy secret's however it is spelled
//! ([`kdf_labels::reads_as_a_copy_secret`]): the read answers `Ok(None)`, and the
//! write, the delete and the take are refused, as for a device key's.
//! The secret leaves custody as a [`CopySecret`], opened once.
//!
//! **The entry leaves custody in a type that gives nothing away.** The handle's
//! read answers a [`DeviceKeyRoot`]: the text and the time custody stops
//! holding it, in fields of its own, with no `Debug`, `Display`, `Clone`,
//! comparison or serialisation. It is asked whether it holds a value
//! ([`DeviceKeyRoot::holds`], compared in time that does not depend on where
//! they differ), or it is opened once, consumed, into text that is zeroed when
//! dropped ([`DeviceKeyRoot::open_device_key_root`]); the key's one maker opens
//! it.
//!
//! **What custody holds of a person is zeroed when it lets them go.** Every
//! root's text in memory is kept zeroed on drop, so a lock, an end, a delete
//! and a replaced value leave none of it in freed memory, and so is every copy
//! custody makes of one on its way out to the handle.
//!
//! ```compile_fail
//! // custody_itself_has_no_call_for_the_entry: custody has no read of the
//! // device key's entry; the handle answered beside it has.
//! let (sealed, _calls) = kotton_secret::custody_on_a_persons_device(std::path::Path::new("x")).unwrap();
//! let label = format!("{}:{}:avery", "kotton", "device_key");
//! let _ = sealed.read_device_key_root(&label);
//! ```
//!
//! ## What this does and does not promise
//!
//! No plaintext root is at rest. It does not defend a device against code
//! already executing on it — an attacker inside the daemon's address space reads
//! the same memory the daemon does, and RFC-0053 says so plainly.
//!
//! It also does not make roots durable. Memory is lost on exit **by design**:
//! the durable copy is the vault sealed under the daily credential, so a
//! restart genuinely re-locks. That is only safe once such a vault exists, which
//! is why [`SealedCustody::take_from_copy`] is called with the roots a copy seals,
//! once it is written or opened, or with roots being sealed in the same act.
//!
//! ## Custody has an end that is not the process's
//!
//! Every identity held
//! here carries a deadline, armed when its roots are taken in and re-armed
//! by a fresh credential, and every read applies it. There is no way to hold a
//! root without one and no way to read one past it — the same discipline
//! `kotton_session::service::tokens::live_user` applies to a session token.
//!
//! **Absolute, not sliding**, for the reason RFC-0066 gives for sessions: a
//! window that a read extends is a window an attacker holding the token keeps
//! open indefinitely. The deadline moves only when a credential is presented.
//! An idle timeout on top of it would be strictly additional.
//!
//! What closes here is what this process holds. A `UserStore` binds its keys at
//! load time, so the daemon must also rebuild that store when custody closes —
//! `kuserd::agent::custody_window` does, for every identity whose end it takes —
//! and a sidecar handed a key at spawn is bounded by its process, as its token
//! is. An end is the same event whichever part of the daemon meets the deadline
//! first: an end a read meets is kept until it is taken. [`SealedCustody::ending`]
//! answers who is ending and takes nothing; the daemon takes one person's end at a
//! time ([`SealedCustody::take_end`], or [`SealedCustody::lock_identity`] on
//! request) under that person's own lock, the lock its rebuild is made under, so
//! each end is taken once and closed by whoever took it.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, RwLock};

use kotton_common::crypto::kdf_labels;
use kotton_common::time::now_secs;
use kotton_sys::secret::{SecretsError, SecretsResult, SecretsStore};
use zeroize::Zeroizing;

use super::device_store::DeviceStore;

/// How long custody stays open after a credential opens it, when the person has
/// not set `auto_lock_minutes` (the "bounded, configurable window" of RFC-0066,
/// which says it is the user's to set — this is what it is until they do).
///
/// Twelve hours: **the same number as `SESSION_TTL_SECS`, and a different
/// clock.** A session starts when a token is minted; custody starts when a
/// credential opens the vault. Keeping the defaults equal means the two ends
/// arrive together in the common case — one passphrase reopens both — instead
/// of a live session meeting a closed vault, which is the state whose failures
/// are quietest (`mailbox.rs` and `vault_doors.rs` turn a custody error into
/// "nothing here"). They stay two values because they are two lifetimes.
pub const DEFAULT_WINDOW_SECS: i64 = 12 * 60 * 60;

/// One root's text as custody holds it in memory: zeroed when it is dropped,
/// so what a lock, an end, a delete or a replaced value lets go of leaves no
/// text of the root in freed memory.
type Root = Zeroizing<String>;

/// One identity's unlocked roots, and when they stop being.
struct Held {
    /// label → hex. Never written anywhere.
    roots: HashMap<String, Root>,
    /// Unix seconds after which this identity reads as locked and its roots
    /// are dropped on the way past.
    open_until: i64,
}

impl Held {
    fn live(&self, now: i64) -> bool {
        self.open_until > now
    }
}

/// A [`SecretsStore`] that holds a person's operational roots in memory, the
/// device's entries in the device's store, and a vault's other entries in the
/// vault's file.
pub struct SealedCustody {
    /// Unlocked roots, **grouped by the identity that owns them**: user → label
    /// → hex. Never written anywhere.
    ///
    /// The grouping is RFC-0056 R4 — one identity's keys per compromise domain.
    /// A flat map was the first shape, and it made `lock_identity` impossible to
    /// express and cross-identity reads impossible to rule out by inspection:
    /// every lookup was a string comparison away from another person's data.
    /// Grouping does not create a memory boundary — that is the open question
    /// R4 leaves to a per-identity *process* — but it makes the boundary
    /// something the code states rather than something a reviewer has to
    /// reconstruct from label formats.
    ///
    /// The deadline lives in the same entry as the roots (`Held`), so an
    /// identity cannot be resident without one.
    ///
    /// Shared with the [`DeviceKeyCalls`] built beside this custody, which
    /// holds a person's device key in the same entry.
    unlocked: Arc<RwLock<HashMap<String, Held>>>,
    /// Identities whose window a read found closed and removed, not yet taken
    /// by the daemon's close ([`SealedCustody::take_end`]) or by a lock on
    /// request. A set: one identity has one pending end, however many reads met
    /// it and however often it unlocked between them.
    ///
    /// Changed only while the write lock of `unlocked` is held, and read only
    /// while one of its locks is ([`Self::ending`] reads it under the read
    /// lock), so a removal from that map and its entry here are one step to
    /// every other caller: no asking and no taking of an end falls between
    /// them, and each end enters once.
    ended: Arc<Mutex<BTreeSet<String>>>,
    /// The device's store: every label on the device's list is read, written and
    /// deleted there alone.
    devices: DeviceStore,
    /// The vault's file, for custody built at a vault: every label that is
    /// neither a person's root nor the device's. `None` on a person's device,
    /// where such a label is kept nowhere.
    others: Option<Arc<dyn SecretsStore + Send + Sync>>,
}

impl SealedCustody {
    /// Custody over the device's store and, at a vault, `others`, holding no
    /// roots yet. Answered with the handle that alone reads, takes and removes a
    /// person's device key in this custody ([`DeviceKeyCalls`]): custody itself
    /// has none of those calls, and the handle is not `Clone`, so who holds it is
    /// who the builder gives it to.
    ///
    /// This crate's own: another crate gets custody from a door that names whose it
    /// is ([`super::custody_on_a_persons_device`], [`super::custody_at_a_vault`]).
    pub(crate) fn over(
        devices: DeviceStore,
        others: Option<Arc<dyn SecretsStore + Send + Sync>>,
    ) -> (Self, DeviceKeyCalls) {
        let custody = Self {
            unlocked: Arc::new(RwLock::new(HashMap::new())),
            ended: Arc::new(Mutex::new(BTreeSet::new())),
            devices,
            others,
        };
        let sharing_the_entries = Self {
            unlocked: Arc::clone(&custody.unlocked),
            ended: Arc::clone(&custody.ended),
            devices: custody.devices.clone(),
            others: None,
        };
        (custody, DeviceKeyCalls { custody: sharing_the_entries })
    }

    /// Hold `value` as the root `label` names, in its owner's entry in memory, as
    /// a sealed copy just written or just opened seals it: under the owner's
    /// deadline where their window is open, and under the default window
    /// ([`DEFAULT_WINDOW_SECS`]) where none is, after the step that drops an owner
    /// past their deadline. Asks no store: the value is the one handed in.
    ///
    /// Call it only with the roots a sealed copy on this device seals, or is about
    /// to in the same act, or a restart is data loss rather than a re-lock. Takes a
    /// sealed copy's other entries the same way ([`kdf_labels::copy_entry_owner`]).
    /// Refuses a label that is neither, and one that reads as a person's device
    /// key's, which is kept by its own calls; neither error names the value.
    pub fn take_from_copy(&self, label: &str, value: &str) -> SecretsResult<()> {
        let owner = root_not_held_by_name(label)?;
        self.take_owned_root(owner, label, value);
        Ok(())
    }

    /// Hold `value` under `label` in `owner`'s entry in memory, under their
    /// deadline where their window is open and the default where none is, after
    /// the step that drops an owner past their deadline. Asks no store: the work
    /// of [`Self::take_from_copy`] and [`DeviceKeyCalls::take_device_key_from_copy`]
    /// once the label is decided.
    fn take_owned_root(&self, owner: &str, label: &str, value: &str) {
        // The window opens here if it is not already open. The default is
        // deliberately applied *here*, at the primitive, rather than left to the
        // caller: a caller that forgets to arm the window would reproduce the
        // defect this exists to close. A caller that knows the person's policy
        // narrows or re-arms it with [`SealedCustody::set_open_until`].
        self.evict_if_expired(owner, now_secs());
        self.unlocked
            .write()
            .unwrap()
            .entry(owner.to_string())
            .or_insert_with(|| Held {
                roots: HashMap::new(),
                open_until: now_secs() + DEFAULT_WINDOW_SECS,
            })
            .roots
            .insert(label.to_string(), Zeroizing::new(value.to_string()));
    }

    /// Drop one identity's roots, leaving every other identity untouched.
    ///
    /// The operation R4 exists for: on a machine two people share, avery locking
    /// their session must not disturb sam's, and — more importantly — must
    /// actually remove avery's keys rather than leaving them resident because
    /// someone else is still logged in.
    ///
    /// Returns whether anything was held, or whether a read had already met
    /// this identity's deadline and no one has taken that end: the end is taken
    /// here, so the caller closes it and [`Self::ending`] does not name it again.
    pub fn lock_identity(&self, user_id: &str) -> bool {
        let mut g = self.unlocked.write().unwrap();
        let held = g.remove(user_id).is_some();
        let pending = self.ended.lock().unwrap().remove(user_id);
        held || pending
    }

    /// Drop every unlocked root, re-locking this process, and every end a read
    /// met: nothing is left held, and nothing is left ending.
    ///
    /// What daemon exit means implicitly. Roots that were held are
    /// recoverable only from the vault, with the daily credential.
    pub fn lock(&self) {
        let mut g = self.unlocked.write().unwrap();
        g.clear();
        self.ended.lock().unwrap().clear();
    }

    /// Whether any root is currently held in memory, for any identity.
    pub fn is_unlocked(&self) -> bool {
        let now = now_secs();
        self.unlocked
            .read()
            .unwrap()
            .values()
            .any(|h| h.live(now) && !h.roots.is_empty())
    }

    /// Whether this identity's roots are held in memory.
    ///
    /// Scoped deliberately: "is the daemon unlocked" is not a question with a
    /// single answer once more than one person uses the machine.
    pub fn is_unlocked_for(&self, user_id: &str) -> bool {
        self.open_until(user_id).is_some()
    }

    /// A root held in memory, and when its owner's custody closes: the two read
    /// together, under one lock, so the time answered is the time of the root
    /// answered. `None` where the root is not held.
    ///
    /// An owner past its deadline is dropped on the way past by the same step
    /// every read here takes, so the end is the daemon's to take as any other
    /// read's is, and nothing is answered. An identity whose end a read has met
    /// is not held, until an unlock takes its roots in again.
    ///
    /// `None`, with memory not read, for a label that reads as a person's device
    /// key's: that entry is read by [`DeviceKeyCalls::read_device_key_root`] alone.
    pub fn held(&self, label: &str) -> Option<(String, i64)> {
        if kdf_labels::reads_as_a_device_key(label) {
            return None;
        }
        let owner = kdf_labels::root_owner(label)?;
        self.held_root(owner, label).map(|(root, until)| (root.as_str().to_owned(), until))
    }

    /// Replace the root `label` names in its owner's entry in memory, where custody
    /// holds that owner and their entry holds the label: answers `true`, and the
    /// value is replaced. Answers `false` otherwise, with memory as it was: a value
    /// it does not place in memory is placed nowhere.
    ///
    /// Made under custody's write lock, after the step that drops an owner past
    /// their deadline ([`Self::evict_if_expired`]), and an owner whose deadline
    /// passes between the two is not held: the end is met where every end is met,
    /// and this call removes nothing of its own. What a rotation places the new
    /// identity key through: the person's copy holds it
    /// already, and the next unlock restores it where this answers `false`.
    ///
    /// Refuses, changing nothing, a label that reads as a person's device key's
    /// or a copy secret's, as the general write does, and a label that is not a
    /// root; no error names the value.
    pub fn replace_held(&self, label: &str, value: &str) -> SecretsResult<bool> {
        if kdf_labels::reads_as_a_device_key(label) || kdf_labels::reads_as_a_copy_secret(label) {
            return Err(held_by_name());
        }
        let owner = kdf_labels::root_owner(label).ok_or_else(|| {
            SecretsError::Storage(format!("{label} is not an operational root; custody replaces those alone"))
        })?;
        self.evict_if_expired(owner, now_secs());
        let mut unlocked = self.unlocked.write().unwrap();
        match unlocked.get_mut(owner) {
            Some(held) if held.live(now_secs()) && held.roots.contains_key(label) => {
                held.roots.insert(label.to_string(), Zeroizing::new(value.to_string()));
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// `label`'s value in `owner`'s entry and their deadline, read together
    /// under one lock; an owner past their deadline dropped by
    /// [`Self::evict_if_expired`] and nothing answered: the one read of an entry,
    /// behind the general read, [`Self::held`] and
    /// [`DeviceKeyCalls::read_device_key_root`]. The copy it answers is zeroed when
    /// it is dropped. It cannot reach across identities even if two of them somehow
    /// named the same label, because the owner is derived from the label rather
    /// than searched for.
    fn held_root(&self, owner: &str, label: &str) -> Option<(Root, i64)> {
        let now = now_secs();
        {
            let g = self.unlocked.read().unwrap();
            match g.get(owner) {
                Some(h) if h.live(now) => {
                    return h.roots.get(label).map(|root| (root.clone(), h.open_until));
                }
                Some(_) => {}
                None => return None,
            }
        }
        self.evict_if_expired(owner, now);
        None
    }

    /// When this identity's custody closes, if it is open now.
    ///
    /// The one readout of the window. `None` is *locked* — nothing held, or
    /// held past its deadline, in which case the roots are dropped here rather
    /// than reported as open for one more read.
    pub fn open_until(&self, user_id: &str) -> Option<i64> {
        self.evict_if_expired(user_id, now_secs());
        self.unlocked
            .read()
            .unwrap()
            .get(user_id)
            .filter(|h| !h.roots.is_empty())
            .map(|h| h.open_until)
    }

    /// Set when this identity's custody closes. The credential-aware caller's
    /// verb: a fresh unlock re-arms the window with the person's policy, and
    /// `set_open_until(now)` is `lock_identity` on the next read.
    ///
    /// Returns `false`, and sets nothing, for an identity holding no roots —
    /// a window is a property of something held, never a promise to hold it.
    pub fn set_open_until(&self, user_id: &str, until: i64) -> bool {
        match self.unlocked.write().unwrap().get_mut(user_id) {
            Some(held) => {
                held.open_until = until;
                true
            }
            None => false,
        }
    }

    /// Who is ending by `now`, taking nothing: every identity held past its
    /// window, and every end a read met that no one has taken, but for an
    /// identity held and open again at `now`. Sorted, and no identity twice.
    ///
    /// Reads already refuse an expired identity, so this changes no answer; it
    /// exists so the daemon can do the work that follows a close — rebuild the
    /// `UserStore` that bound the keys at load time — and log it, on a timer
    /// rather than on whichever request happens to arrive next. It takes
    /// nothing, because the daemon takes each end under that person's own lock
    /// ([`Self::take_end`]), the lock the rebuild that follows is made under.
    pub fn ending(&self, now: i64) -> Vec<String> {
        let g = self.unlocked.read().unwrap();
        let mut ending: BTreeSet<String> = g
            .iter()
            .filter(|(_, h)| !h.live(now))
            .map(|(id, _)| id.clone())
            .collect();
        ending.extend(
            self.ended
                .lock()
                .unwrap()
                .iter()
                .filter(|id| !g.get(*id).is_some_and(|h| h.live(now)))
                .cloned(),
        );
        ending.into_iter().collect()
    }

    /// Take this identity's end, if it has one by `now`: drop it if it is held
    /// past its window, or take the end a read met first. Answers whether an end
    /// was taken, so the caller closes it and nothing names it again.
    ///
    /// An identity held and open at `now` answers `false`, and an end a read
    /// met before it is dropped, not named: the person has unlocked again, and
    /// their keys are the ones the unlock restored, so there is nothing to
    /// close. One end is taken once, whoever met it.
    pub fn take_end(&self, user_id: &str, now: i64) -> bool {
        let mut g = self.unlocked.write().unwrap();
        let pending = self.ended.lock().unwrap().remove(user_id);
        match g.get(user_id) {
            Some(h) if h.live(now) => false,
            Some(_) => {
                g.remove(user_id);
                true
            }
            None => pending,
        }
    }

    /// Drop this identity if its window has closed by `now`, and keep the end
    /// for the daemon's close.
    ///
    /// Read-check first, so the common case — a live identity — never takes
    /// the write lock; re-checked under it, since another thread may have
    /// re-armed the window between the two acquisitions. Only the removal
    /// under the write lock records the end, in the same step, so a read that
    /// finds nothing held, or something still live, records nothing, and the
    /// end is taken once whoever met it first.
    fn evict_if_expired(&self, user_id: &str, now: i64) {
        {
            let g = self.unlocked.read().unwrap();
            match g.get(user_id) {
                Some(h) if !h.live(now) => {}
                _ => return,
            }
        }
        let mut g = self.unlocked.write().unwrap();
        if g.get(user_id).is_some_and(|h| !h.live(now)) {
            tracing::info!(user_id, "custody window closed; this identity's roots are dropped");
            g.remove(user_id);
            self.ended.lock().unwrap().insert(user_id.to_string());
        }
    }
}

impl SealedCustody {
    /// Replace `label`'s value in `owner`'s entry where it is held, and refuse it
    /// by name otherwise ([`not_held_under_an_unlock`]) with nothing written: the
    /// general write of a root or of a sealed copy's entry beside them. An identity
    /// past its deadline is not held.
    fn replace_owned_root(&self, owner: &str, label: &str, value: &str) -> SecretsResult<()> {
        self.evict_if_expired(owner, now_secs());
        let mut unlocked = self.unlocked.write().unwrap();
        match unlocked.get_mut(owner).and_then(|held| held.roots.get_mut(label)) {
            Some(root) => {
                *root = Zeroizing::new(value.to_string());
                Ok(())
            }
            None => Err(not_held_under_an_unlock(label, Some(owner))),
        }
    }

    /// Remove `label` from `owner`'s entry in memory, dropping an entry it leaves
    /// with no roots: the general delete of a root once its label is decided, and
    /// [`DeviceKeyCalls::remove_device_key_root`].
    fn drop_owned_root(&self, owner: &str, label: &str) {
        let mut unlocked = self.unlocked.write().unwrap();
        if let Some(held) = unlocked.get_mut(owner) {
            held.roots.remove(label);
            // Don't leave an empty set behind, or `is_unlocked_for` and the
            // identity list would report a person as present with no keys.
            if held.roots.is_empty() {
                unlocked.remove(owner);
            }
        }
    }
}

/// The calls that act on a person's device key in custody, and the only ones:
/// [`SealedCustody`] has none of them. Answered beside
/// the custody whose entries it reaches, and not `Clone`: the builder of custody
/// keeps it, and reaches the entry from where it decides and from nowhere else.
///
/// Each call takes the label a person's device key is kept under, exactly
/// ([`kdf_labels::device_key_owner`]); any other label is an error that names no
/// label. Each meets its owner's deadline through the step every read and write
/// of custody takes, so an end it meets is recorded where every end is, and
/// keeps the key in its owner's entry in memory and nowhere else, so what a lock,
/// an end and a removal drop for a person they drop for it.
pub struct DeviceKeyCalls {
    /// A custody over the same entries, ends and device's store as the one
    /// answered beside this handle.
    custody: SealedCustody,
}

impl DeviceKeyCalls {
    /// The device's store, for a call on a copy secret's label, exactly
    /// ([`kdf_labels::copy_secret_id`]): any other label is an error that names
    /// no label.
    fn copy_secrets_store(&self, label: &str) -> SecretsResult<&DeviceStore> {
        kdf_labels::copy_secret_id(label).ok_or_else(not_a_copy_secrets_label)?;
        Ok(&self.custody.devices)
    }

    /// A sealed copy's copy secret, as the device's store keeps it under
    /// `label`, in a type that gives nothing away ([`CopySecret`]); `None` where
    /// the store holds none. Read from the device's store alone, never from
    /// memory. A store that is not open is
    /// an error, never "holds none".
    pub fn read_copy_secret(&self, label: &str) -> SecretsResult<Option<CopySecret>> {
        let store = self.copy_secrets_store(label)?;
        Ok(store.get_secret(label)?.map(|text| CopySecret { text: Zeroizing::new(text) }))
    }

    /// Keep `value` as a copy secret under `label` in the device's store, where
    /// it holds none. A copy secret is not replaced: where one is held under
    /// `label`, the call is an error that names no value, and nothing is written.
    pub fn keep_copy_secret(&self, label: &str, value: &str) -> SecretsResult<()> {
        let store = self.copy_secrets_store(label)?;
        if store.get_secret(label)?.map(Zeroizing::new).is_some() {
            return Err(SecretsError::Storage(
                "a copy secret is kept under this label already, and a copy secret is not replaced".into(),
            ));
        }
        store.set_secret(label, value)
    }

    /// The labels of every copy secret the device's store keeps, exactly as
    /// [`kdf_labels::copy_secret_id`] reads them, and none of their values: what a
    /// sweep of the secrets no copy names reads. A store that is not open is an
    /// error, never "keeps none".
    pub fn copy_secret_labels(&self) -> SecretsResult<Vec<String>> {
        let names = self.custody.devices.names()?;
        Ok(names.into_iter().filter(|name| kdf_labels::copy_secret_id(name).is_some()).collect())
    }

    /// Remove the copy secret under `label` from the device's store: its one
    /// removal, which the general delete refuses. Removing one the store does not
    /// hold is not an error.
    pub fn remove_copy_secret(&self, label: &str) -> SecretsResult<()> {
        self.copy_secrets_store(label)?.delete_secret(label)
    }

    /// A person's device key as memory holds it, as a [`DeviceKeyRoot`]: the text
    /// kept under `label` and the time custody stops holding it, the two read
    /// under one lock as [`SealedCustody::held`] reads them. `None` where memory
    /// holds none; an owner past their deadline is dropped on the way past by the
    /// step every read takes, and nothing is answered. No store is asked.
    ///
    /// Text in a type that gives nothing away, not the key's type: custody holds
    /// every root as text, and the key is made from it by its one maker.
    pub fn read_device_key_root(&self, label: &str) -> SecretsResult<Option<DeviceKeyRoot>> {
        let owner = kdf_labels::device_key_owner(label).ok_or_else(not_the_label)?;
        Ok(self.custody.held_root(owner, label).map(|(text, until)| DeviceKeyRoot { text, until }))
    }

    /// Hold `value` as a person's device key under `label`, in its owner's entry in
    /// memory, as a sealed copy just written or just opened seals it, and ask no
    /// store. Under the owner's deadline where their window
    /// is open, and under the default window ([`DEFAULT_WINDOW_SECS`]) where none
    /// is, after the step that drops an owner past their deadline, as
    /// [`SealedCustody::take_from_copy`] holds the person's other roots.
    ///
    /// Call it only with the key a sealed copy on this device seals, or is about to
    /// in the same act, or a restart loses the key rather than re-locking it.
    pub fn take_device_key_from_copy(&self, label: &str, value: &str) -> SecretsResult<()> {
        let owner = kdf_labels::device_key_owner(label).ok_or_else(not_the_label)?;
        self.custody.take_owned_root(owner, label, value);
        Ok(())
    }

    /// Remove a person's device key from its owner's entry in memory, dropping an
    /// owner it leaves with no roots: the one removal of the entry, which the
    /// general delete refuses. Removing one memory does not hold is not an error.
    pub fn remove_device_key_root(&self, label: &str) -> SecretsResult<()> {
        let owner = kdf_labels::device_key_owner(label).ok_or_else(not_the_label)?;
        self.custody.drop_owned_root(owner, label);
        Ok(())
    }
}

/// A person's device key as custody answers it ([`DeviceKeyCalls::read_device_key_root`]):
/// the text kept under its label, zeroed when it is dropped, and the time custody
/// stops holding it.
///
/// It gives nothing away: its fields are private, and it has no `Debug`,
/// `Display`, `Clone`, comparison, hash or serialisation, derived or written. It
/// is asked whether it holds a value ([`Self::holds`]), or it is opened, once
/// ([`Self::open_device_key_root`]).
pub struct DeviceKeyRoot {
    text: Root,
    until: i64,
}

// Its one field that holds text is zeroed when it is dropped, and the other is a time.
impl zeroize::ZeroizeOnDrop for DeviceKeyRoot {}

impl DeviceKeyRoot {
    /// Whether the text kept is `hex`, byte for byte, compared in time that does
    /// not depend on where the two differ. For a caller that asks only whether
    /// custody holds a value it already has, and so never holds custody's text.
    pub fn holds(&self, hex: &str) -> bool {
        use subtle::ConstantTimeEq as _;
        self.text.as_bytes().ct_eq(hex.as_bytes()).into()
    }

    /// The text kept, zeroed when it is dropped, and the time custody stops
    /// holding it: this root consumed. For the key's one
    /// maker, which makes the key's type from the text.
    pub fn open_device_key_root(self) -> (Zeroizing<String>, i64) {
        (self.text, self.until)
    }
}

/// A sealed copy's copy secret as custody answers it ([`DeviceKeyCalls::read_copy_secret`]):
/// the text the device's store keeps under its label, zeroed when it is dropped.
///
/// It gives nothing away: its field is private, and it has no `Debug`, `Display`,
/// `Clone`, comparison, hash or serialisation, derived or written. It is opened
/// once ([`Self::open_copy_secret`]), by the identity code that seals and opens
/// the fourth entry with it.
pub struct CopySecret {
    text: Root,
}

// Its one field is zeroed when it is dropped.
impl zeroize::ZeroizeOnDrop for CopySecret {}

impl CopySecret {
    /// The text kept, zeroed when it is dropped: this secret consumed.
    pub fn open_copy_secret(self) -> Zeroizing<String> {
        self.text
    }
}

/// The refusal of a write of an entry custody keeps nowhere: a person's that is
/// not held under their unlock, or one a person's device has no place for. It says
/// which kind of entry and whose, and never its value.
fn not_held_under_an_unlock(label: &str, owner: Option<&str>) -> SecretsError {
    let what = match (label.split(':').nth(1), owner) {
        (Some(kind), Some(owner)) => format!("the {kind} entry of '{owner}'"),
        _ => format!("the entry {label}"),
    };
    SecretsError::Storage(format!(
        "{what} is not held under an unlock, and this device keeps a person's keys sealed under their \
         passphrase or not at all, so it was not written"
    ))
}

/// The refusal of a general write, delete or take of a label that reads
/// as a person's device key's or a copy secret's. It names no label and no value.
fn held_by_name() -> SecretsError {
    SecretsError::Storage(
        "this entry is kept and removed through custody's own calls for it; a general write, \
         removal or take of it is refused"
            .into(),
    )
}

/// The owner of the entry `label` names, where it is a person's root or a sealed
/// copy's entry beside the roots: what custody keeps in memory alone.
fn owner_in_memory(label: &str) -> Option<&str> {
    kdf_labels::root_owner(label).or_else(|| kdf_labels::copy_entry_owner(label))
}

/// [`owner_in_memory`], for [`SealedCustody::take_from_copy`]:
/// refused for a label that reads as a person's device key's ([`held_by_name`])
/// and for one that is neither.
fn root_not_held_by_name(label: &str) -> SecretsResult<&str> {
    if kdf_labels::reads_as_a_device_key(label) || kdf_labels::reads_as_a_copy_secret(label) {
        return Err(held_by_name());
    }
    owner_in_memory(label).ok_or_else(|| {
        SecretsError::Storage(format!(
            "{label} is not an operational root or an entry a sealed copy holds; custody takes those alone"
        ))
    })
}

/// The refusal of a copy secret's call handed a label that is not exactly a
/// copy secret's. It names no label.
fn not_a_copy_secrets_label() -> SecretsError {
    SecretsError::Storage(
        "not the label a copy secret is kept under; this call takes that label alone".into(),
    )
}

/// The refusal of a named call handed a label that is not exactly a person's
/// device key's. It names no label.
fn not_the_label() -> SecretsError {
    SecretsError::Storage(
        "not the label a person's device key is kept under; this call takes that label alone".into(),
    )
}

impl SecretsStore for SealedCustody {
    /// A person's root, or a sealed copy's entry beside the roots
    /// ([`kdf_labels::copy_entry_owner`]): what memory holds, and `Ok(None)` where
    /// it holds none, with no store asked. A label on the device's list is the
    /// device's store's answer alone: what it holds, or why it is not open. Any
    /// other label is the vault's file's, and `Ok(None)` on a person's device.
    ///
    /// `Ok(None)`, with nothing asked, for a label that reads as a person's device
    /// key's or a sealed copy's copy secret's however it is spelled: those are read
    /// by [`DeviceKeyCalls::read_device_key_root`] and
    /// [`DeviceKeyCalls::read_copy_secret`] alone.
    fn get_secret(&self, key: &str) -> SecretsResult<Option<String>> {
        if kdf_labels::reads_as_a_copy_secret(key) || kdf_labels::reads_as_a_device_key(key) {
            return Ok(None);
        }
        if kdf_labels::is_the_devices(key) {
            return self.devices.get_secret(key);
        }
        if let Some(owner) = owner_in_memory(key) {
            return Ok(self.held_root(owner, key).map(|(root, _)| root.as_str().to_owned()));
        }
        self.others.as_ref().map_or(Ok(None), |others| others.get_secret(key))
    }

    /// A root, or a sealed copy's entry beside the roots, already in memory is
    /// replaced there; one that is not is refused, naming the entry and no value.
    /// A label on the device's list is written to the device's store alone. Any
    /// other label is written to the vault's file, and refused on a person's
    /// device: a write that was dropped would read as kept.
    ///
    /// Refused, with an error that names no label and no value, for a label that
    /// reads as a person's device key's or a copy secret's.
    fn set_secret(&self, key: &str, value: &str) -> SecretsResult<()> {
        if kdf_labels::reads_as_a_copy_secret(key) || kdf_labels::reads_as_a_device_key(key) {
            return Err(held_by_name());
        }
        if kdf_labels::is_the_devices(key) {
            return self.devices.set_secret(key, value);
        }
        if let Some(owner) = owner_in_memory(key) {
            return self.replace_owned_root(owner, key, value);
        }
        match &self.others {
            Some(others) => others.set_secret(key, value),
            None => Err(not_held_under_an_unlock(key, None)),
        }
    }

    /// Delete a root from memory, a label on the device's list from the device's
    /// store, and any other from the vault's file, where there is one.
    ///
    /// Refused, with the error the general write gives, for a label that reads
    /// as a person's device key's or a copy secret's however it is spelled: those
    /// are removed by [`DeviceKeyCalls::remove_device_key_root`] and
    /// [`DeviceKeyCalls::remove_copy_secret`] alone.
    fn delete_secret(&self, key: &str) -> SecretsResult<()> {
        if kdf_labels::reads_as_a_copy_secret(key) || kdf_labels::reads_as_a_device_key(key) {
            return Err(held_by_name());
        }
        if kdf_labels::is_the_devices(key) {
            return self.devices.delete_secret(key);
        }
        if let Some(owner) = owner_in_memory(key) {
            self.drop_owned_root(owner, key);
            return Ok(());
        }
        self.others.as_ref().map_or(Ok(()), |others| others.delete_secret(key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MemorySecrets;
    use std::path::Path;

    /// What the daemon's pass does with custody: ask who is ending, then take
    /// each end, one person at a time, and answer whose were taken.
    fn sweep(custody: &SealedCustody, now: i64) -> Vec<String> {
        custody
            .ending(now)
            .into_iter()
            .filter(|id| custody.take_end(id, now))
            .collect()
    }

    /// Custody as a person's device has it: over the device's store of a directory
    /// nothing is made in, which the cases that ask it nothing never open.
    fn custody() -> SealedCustody {
        custody_and_calls().0
    }

    /// [`custody`], with the handle that alone reaches a person's device key in it.
    fn custody_and_calls() -> (SealedCustody, DeviceKeyCalls) {
        SealedCustody::over(DeviceStore::at("no-such-directory/device-store".into()), None)
    }

    /// The labels of `owner`'s that custody keeps in memory alone and answers to
    /// the general read: the four roots and a sealed copy's entry beside them.
    fn in_memory_alone(owner: &str) -> [String; 5] {
        [
            kdf_labels::master_secret_keychain_key(owner),
            kdf_labels::identity_signing_key(owner),
            kdf_labels::operational_cek(owner),
            kdf_labels::seed32_keychain_key(owner),
            kdf_labels::operational_cek_epoch(owner),
        ]
    }

    /// **A person's root is in memory under their unlock, or it is nowhere.** On a
    /// person's device and at a vault alike, whose file here holds an entry under
    /// each label: a read of a root not held answers nothing, a write of one is
    /// refused by name with the value unsaid, and the vault's file is asked
    /// nothing. Taken from a copy, each is read and replaced in memory; past the
    /// lock it is refused again; a delete drops it from memory.
    #[test]
    fn a_root_is_held_under_an_unlock_or_kept_nowhere() {
        let labels = in_memory_alone("avery");
        let planted: Vec<(&str, &str)> = labels.iter().map(|label| (label.as_str(), "planted")).collect();
        let file = Counting::holding(&planted);
        let store = || DeviceStore::at("no-such-directory/device-store".into());
        let at_a_vault = SealedCustody::over(store(), Some(file.clone() as Arc<dyn SecretsStore + Send + Sync>)).0;
        for custody in [custody(), at_a_vault] {
            let refused = |label: &str| {
                let said = custody.set_secret(label, "5e5e").expect_err(label).to_string();
                assert!(said.contains("avery") && said.contains("not held under an unlock"), "{label}: {said}");
                assert!(!said.contains("5e5e"), "{label}: the value is said: {said}");
            };
            for label in &labels {
                assert_eq!(custody.get_secret(label).unwrap(), None, "{label}, not held");
                refused(label);
            }
            custody.take_from_copy(&labels[0], "0c").unwrap();
            refused(&labels[1]);
            for label in &labels {
                custody.take_from_copy(label, "0c").unwrap();
                custody.set_secret(label, "1c").unwrap();
                assert_eq!(custody.get_secret(label).unwrap().as_deref(), Some("1c"), "{label}, held");
            }
            custody.delete_secret(&labels[2]).unwrap();
            assert_eq!(custody.get_secret(&labels[2]).unwrap(), None, "deleted");
            assert!(custody.lock_identity("avery"));
            for label in &labels {
                assert_eq!(custody.get_secret(label).unwrap(), None, "{label}, past the lock");
                refused(label);
            }
        }
        assert!(file.calls.lock().unwrap().is_empty(), "the vault's file was asked: {:?}", file.calls.lock().unwrap());
    }

    /// **A label that is neither a root nor the device's is the vault's file's**,
    /// and has no place on a person's device: refused there by name, read as none,
    /// and a delete of it is nothing done.
    #[test]
    fn any_other_label_is_the_vaults_files_and_nowhere_on_a_persons_device() {
        let pin = kdf_labels::sealed_mount_domain("avery", "photos");
        let file = Counting::holding(&[]);
        let store = DeviceStore::at("no-such-directory/device-store".into());
        let (vault, _) = SealedCustody::over(store, Some(file.clone() as Arc<dyn SecretsStore + Send + Sync>));
        vault.set_secret(&pin, "7").unwrap();
        assert_eq!(vault.get_secret(&pin).unwrap().as_deref(), Some("7"));
        vault.delete_secret(&pin).unwrap();
        assert_eq!(file.asked_of(&pin), ["write", "read", "delete"]);

        let device = custody();
        let said = device.set_secret(&pin, "5e5e").expect_err("no place for it").to_string();
        assert!(said.contains(&pin) && !said.contains("5e5e"), "{said}");
        assert_eq!(device.get_secret(&pin).unwrap(), None);
        device.delete_secret(&pin).unwrap();
        for custody in [&vault, &device] {
            assert!(custody.take_from_copy(&pin, "7").is_err(), "not a root");
            assert!(!custody.is_unlocked());
        }
    }

    /// A root held is replaced where it is held: a CEK rotation does not undo the
    /// take.
    #[test]
    fn rewriting_a_taken_root_stays_in_memory() {
        let custody = custody();
        let label = kdf_labels::operational_cek("avery");
        custody.take_from_copy(&label, "cc".repeat(32).as_str()).unwrap();

        custody.set_secret(&label, "dd".repeat(32).as_str()).unwrap();

        assert_eq!(custody.get_secret(&label).unwrap(), Some("dd".repeat(32)));
    }

    // ── RFC-0056 R4: one identity's keys per compromise domain ──────────────

    /// Take a root into memory for `user`, as an unlock takes it from the copy, and
    /// return its label.
    fn take_for(custody: &SealedCustody, user: &str, byte: &str) -> String {
        let label = kdf_labels::master_secret_keychain_key(user);
        custody.take_from_copy(&label, byte.repeat(32).as_str()).unwrap();
        label
    }

    /// The invariant: unlocking one identity gives the process nothing of the
    /// other's. This is the household case RFC-0053 is written for — avery and
    /// sam on one machine — and the reason it needed stating is that a flat map
    /// satisfies it only by nobody having written the wrong lookup yet.
    #[test]
    fn one_identity_unlocked_holds_nothing_of_anothers() {
        let custody = custody();
        let avery = take_for(&custody, "avery", "aa");

        assert!(custody.is_unlocked_for("avery"));
        assert!(
            !custody.is_unlocked_for("sam"),
            "sam has not unlocked and must be absent"
        );
        assert_eq!(
            custody
                .get_secret(&kdf_labels::master_secret_keychain_key("sam"))
                .unwrap(),
            None,
            "avery's unlock must not produce anything for sam"
        );
        assert_eq!(custody.get_secret(&avery).unwrap(), Some("aa".repeat(32)));
    }

    /// Locking one identity must be exactly that — not a no-op because someone
    /// else is still logged in, and not a lock-out of the other person.
    #[test]
    fn locking_one_identity_leaves_the_other_working() {
        let custody = custody();
        let avery = take_for(&custody, "avery", "aa");
        let sam = take_for(&custody, "sam", "bb");

        assert!(custody.lock_identity("avery"));

        assert!(!custody.is_unlocked_for("avery"));
        assert_eq!(
            custody.get_secret(&avery).unwrap(),
            None,
            "avery's roots must actually be gone, not merely unreachable"
        );
        assert!(custody.is_unlocked_for("sam"));
        assert_eq!(custody.get_secret(&sam).unwrap(), Some("bb".repeat(32)));
    }

    /// Two identities' roots are distinct values under distinct labels, so a
    /// lookup cannot return one for the other even though both are `Full`.
    #[test]
    fn identities_do_not_share_a_root_slot() {
        let custody = custody();
        let avery = take_for(&custody, "avery", "aa");
        let sam = take_for(&custody, "sam", "bb");

        assert_ne!(avery, sam);
        assert_eq!(custody.get_secret(&avery).unwrap(), Some("aa".repeat(32)));
        assert_eq!(custody.get_secret(&sam).unwrap(), Some("bb".repeat(32)));
    }

    /// Locking an identity that holds nothing is not an error, and does not
    /// disturb anyone — `kotton lock` on an already-locked identity is routine.
    #[test]
    fn locking_an_absent_identity_is_harmless() {
        let custody = custody();
        let sam = take_for(&custody, "sam", "bb");

        assert!(!custody.lock_identity("avery"));
        assert_eq!(custody.get_secret(&sam).unwrap(), Some("bb".repeat(32)));
    }

    /// Deleting the last root of an identity must not leave the person present
    /// with an empty set, or `is_unlocked_for` would say they are unlocked
    /// while holding nothing.
    #[test]
    fn removing_the_last_root_removes_the_identity() {
        let custody = custody();
        let avery = take_for(&custody, "avery", "aa");

        custody.delete_secret(&avery).unwrap();

        assert!(!custody.is_unlocked_for("avery"));
        assert!(!custody.is_unlocked());
    }

    /// The named removal of a person's device key, their last root, removes them
    /// as the general delete of a last root does.
    #[test]
    fn removing_the_last_root_by_the_named_removal_removes_the_identity() {
        let (custody, calls) = custody_and_calls();
        let key = device_key("avery");
        calls.take_device_key_from_copy(&key, &"a1".repeat(32)).unwrap();
        assert!(custody.is_unlocked_for("avery"), "the premise: her key alone is held");

        calls.remove_device_key_root(&key).unwrap();

        assert!(!custody.is_unlocked_for("avery"));
        assert!(!custody.is_unlocked());
    }

    /// **The root custody answers is compared and opened, and nothing else.**
    /// `holds` is true of the text kept and false of text that differs in its
    /// first character, its last, its length or its case; the opener answers the
    /// text and the time. What the type does not implement is held by the
    /// compiler, below.
    #[test]
    fn the_root_custody_answers_is_compared_and_opened_and_nothing_else() {
        let (custody, calls) = custody_and_calls();
        let key = device_key("avery");
        let kept = format!("0{}f", "ab".repeat(31));
        calls.take_device_key_from_copy(&key, &kept).unwrap();
        let until = custody.open_until("avery");

        let root = calls.read_device_key_root(&key).unwrap().expect("held");
        assert!(root.holds(&kept));
        for other in [
            format!("1{}", &kept[1..]),
            format!("{}e", &kept[..kept.len() - 1]),
            kept[..kept.len() - 1].to_string(),
            format!("{kept}0"),
            kept.to_uppercase(),
            String::new(),
        ] {
            assert!(!root.holds(&other), "{other:?}");
        }
        let (text, time) = root.open_device_key_root();
        assert_eq!(text.as_str(), kept);
        assert_eq!(Some(time), until);
    }

    // Held by the compiler: `DeviceKeyRoot` implements none of `Debug`,
    // `Display`, `Clone`, `PartialEq` and `Serialize`. Each line below names a
    // method that is ambiguous where it does, so the cases do not build.
    #[allow(dead_code)]
    trait AmbiguousWhere<A> {
        fn check() {}
    }
    impl<T: ?Sized> AmbiguousWhere<()> for T {}
    #[allow(dead_code)]
    struct ImplementsDebug;
    impl<T: ?Sized + std::fmt::Debug> AmbiguousWhere<ImplementsDebug> for T {}
    #[allow(dead_code)]
    struct ImplementsDisplay;
    impl<T: ?Sized + std::fmt::Display> AmbiguousWhere<ImplementsDisplay> for T {}
    #[allow(dead_code)]
    struct ImplementsClone;
    impl<T: Clone> AmbiguousWhere<ImplementsClone> for T {}
    #[allow(dead_code)]
    struct ImplementsPartialEq;
    impl<T: ?Sized + PartialEq> AmbiguousWhere<ImplementsPartialEq> for T {}
    #[allow(dead_code)]
    struct ImplementsSerialize;
    impl<T: ?Sized + serde::Serialize> AmbiguousWhere<ImplementsSerialize> for T {}
    const _: fn() = <DeviceKeyRoot as AmbiguousWhere<_>>::check;

    fn assert_zeroed_on_drop<T: zeroize::ZeroizeOnDrop>() {}

    /// **What custody held is zeroed when it lets go**: the value its map keeps
    /// each root as, and the root it answers a person's device key in.
    #[test]
    fn what_custody_held_is_zeroed_when_it_lets_go() {
        assert_zeroed_on_drop::<Root>();
        assert_zeroed_on_drop::<DeviceKeyRoot>();
    }

    /// Locking drops the roots, which is what a daemon restart does implicitly.
    #[test]
    fn locking_drops_taken_roots() {
        let custody = custody();
        let label = kdf_labels::identity_signing_key("avery");
        custody.take_from_copy(&label, "ee".repeat(32).as_str()).unwrap();
        assert!(custody.is_unlocked());

        custody.lock();

        assert!(!custody.is_unlocked());
        assert_eq!(
            custody.get_secret(&label).unwrap(),
            None,
            "after locking, the root is recoverable only from the sealed vault"
        );
    }

    // ── The window (TASK-unlock-never-ends-and-nothing-reports-it) ──────────

    /// Taking a root from the copy is what opens custody, so it is what arms the
    /// deadline.
    /// A root in memory with no end was the defect; this is the invariant.
    #[test]
    fn taking_a_root_arms_a_deadline() {
        let custody = custody();
        let before = now_secs();
        take_for(&custody, "avery", "aa");

        let until = custody.open_until("avery").expect("open");
        assert!(
            until >= before + DEFAULT_WINDOW_SECS && until <= now_secs() + DEFAULT_WINDOW_SECS,
            "the default window is armed from the moment of the take"
        );
        assert_eq!(custody.open_until("sam"), None, "nothing held, nothing open");
    }

    /// The headline: past its deadline an identity reads as locked, and its roots
    /// are gone from memory.
    #[test]
    fn an_expired_identity_reads_as_locked_and_holds_nothing() {
        let custody = custody();
        let avery = take_for(&custody, "avery", "aa");
        let sam = take_for(&custody, "sam", "bb");

        assert!(custody.set_open_until("avery", now_secs() - 1));

        assert!(!custody.is_unlocked_for("avery"));
        assert_eq!(custody.open_until("avery"), None);
        assert_eq!(custody.get_secret(&avery).unwrap(), None, "the root is not readable");
        assert!(custody.is_unlocked_for("sam"), "one person's window closing is not the other's");
        assert_eq!(custody.get_secret(&sam).unwrap(), Some("bb".repeat(32)));
    }

    /// A fresh credential re-arms the window; using the roots does not. This
    /// is the absolute-not-sliding rule, and it is the difference between a
    /// bound and a bound an attacker holding the token can keep pushing out.
    #[test]
    fn reads_do_not_extend_the_window_and_a_credential_does() {
        let custody = custody();
        let avery = take_for(&custody, "avery", "aa");
        let soon = now_secs() + 30;
        assert!(custody.set_open_until("avery", soon));

        for _ in 0..3 {
            custody.get_secret(&avery).unwrap();
        }
        assert_eq!(custody.open_until("avery"), Some(soon), "reading moved nothing");

        // Taking it again — what every unlock does — keeps the existing window;
        // only an explicit re-arm changes it.
        custody.take_from_copy(&avery, "aa".repeat(32).as_str()).unwrap();
        assert_eq!(custody.open_until("avery"), Some(soon));

        let later = now_secs() + 600;
        assert!(custody.set_open_until("avery", later));
        assert_eq!(custody.open_until("avery"), Some(later));

        assert!(
            !custody.set_open_until("nobody", later),
            "a window is a property of something held"
        );
    }

    /// The sweep names what it closed and leaves the live alone, so the daemon
    /// can rebuild exactly the stores whose keys just went away.
    #[test]
    fn the_sweep_names_the_identities_it_closed() {
        let custody = custody();
        take_for(&custody, "avery", "aa");
        take_for(&custody, "sam", "bb");
        let now = now_secs();
        assert!(custody.set_open_until("avery", now - 1));

        let closed = sweep(&custody, now);

        assert_eq!(closed, vec!["avery".to_string()]);
        assert!(!custody.is_unlocked_for("avery"));
        assert!(custody.is_unlocked_for("sam"));
        assert!(sweep(&custody, now).is_empty(), "nothing left to close");
    }

    /// Take avery's root, move her deadline into the past, and return the
    /// label and the `now` the deadline is past.
    fn avery_past_her_deadline(custody: &SealedCustody) -> (String, i64) {
        let avery = take_for(custody, "avery", "aa");
        let now = now_secs();
        assert!(custody.set_open_until("avery", now - 1));
        (avery, now)
    }

    /// An end a read meets first is the sweep's to name, once — for each read
    /// that applies the deadline.
    #[test]
    fn an_end_met_by_get_secret_is_named_by_the_next_sweep_once() {
        let custody = custody();
        let (avery, now) = avery_past_her_deadline(&custody);

        assert_eq!(custody.get_secret(&avery).unwrap(), None, "the read meets the deadline");

        assert_eq!(sweep(&custody, now), vec!["avery".to_string()]);
        assert!(sweep(&custody, now).is_empty(), "named once");
    }

    #[test]
    fn an_end_met_by_set_secret_is_named_by_the_next_sweep_once() {
        let custody = custody();
        let (avery, now) = avery_past_her_deadline(&custody);

        custody.set_secret(&avery, "ab".repeat(32).as_str()).expect_err("she is not held");

        assert_eq!(sweep(&custody, now), vec!["avery".to_string()]);
        assert!(sweep(&custody, now).is_empty(), "named once");
    }

    #[test]
    fn an_end_met_by_open_until_is_named_by_the_next_sweep_once() {
        let custody = custody();
        let (_avery, now) = avery_past_her_deadline(&custody);

        assert_eq!(custody.open_until("avery"), None, "the readout meets the deadline");

        assert_eq!(sweep(&custody, now), vec!["avery".to_string()]);
        assert!(sweep(&custody, now).is_empty(), "named once");
    }

    /// The second read finds nothing held and records nothing: one end, one name.
    #[test]
    fn two_reads_past_the_deadline_are_one_end() {
        let custody = custody();
        let (avery, now) = avery_past_her_deadline(&custody);

        custody.get_secret(&avery).unwrap();
        assert_eq!(custody.open_until("avery"), None);

        assert_eq!(sweep(&custody, now), vec!["avery".to_string()]);
    }

    /// A lock on request takes an end a read met as it takes a held identity,
    /// so the caller closes it and the sweep does not name it again.
    #[test]
    fn a_lock_on_request_takes_an_end_a_read_met() {
        let custody = custody();
        let (avery, now) = avery_past_her_deadline(&custody);
        custody.get_secret(&avery).unwrap();

        assert!(custody.lock_identity("avery"), "the end is the lock's to close");
        assert!(sweep(&custody, now).is_empty(), "and is not named again");
        assert!(!custody.lock_identity("avery"), "nothing is left to take");
    }

    /// A person who unlocked again after a read met their end is open, not
    /// closed: the sweep names nobody and their root still reads. Their next
    /// end is named once, as any end is.
    #[test]
    fn an_unlock_after_an_end_a_read_met_is_open_until_its_own_end() {
        let custody = custody();
        let (avery, _) = avery_past_her_deadline(&custody);
        assert_eq!(custody.get_secret(&avery).unwrap(), None);

        // `unlock_with_pin`: the copy's root is taken into memory.
        custody.take_from_copy(&avery, "aa".repeat(32).as_str()).unwrap();

        assert!(sweep(&custody, now_secs()).is_empty(), "an open person is not closed");
        assert_eq!(custody.get_secret(&avery).unwrap(), Some("aa".repeat(32)));

        let now = now_secs();
        assert!(custody.set_open_until("avery", now - 1));
        assert_eq!(sweep(&custody, now), vec!["avery".to_string()]);
        assert!(sweep(&custody, now).is_empty(), "named once");
    }

    /// One person's end met by a read names nobody else.
    #[test]
    fn an_end_a_read_met_names_only_its_own_identity() {
        let custody = custody();
        let (avery, now) = avery_past_her_deadline(&custody);
        let sam = take_for(&custody, "sam", "bb");
        custody.get_secret(&avery).unwrap();

        assert_eq!(sweep(&custody, now), vec!["avery".to_string()]);
        assert_eq!(custody.get_secret(&sam).unwrap(), Some("bb".repeat(32)));
        assert!(!custody.lock_identity("nobody"));
    }

    // ── A held root and its end, read together ──────────────────────────────

    /// The root and the deadline it is held until, in one answer.
    #[test]
    fn held_answers_the_root_and_its_deadline_together() {
        let custody = custody();
        let label = kdf_labels::identity_signing_key("avery");
        custody.take_from_copy(&label, "d1".repeat(32).as_str()).unwrap();
        let until = now_secs() + 600;
        assert!(custody.set_open_until("avery", until));

        assert_eq!(custody.held(&label), Some(("d1".repeat(32), until)));
        assert_eq!(custody.held(&kdf_labels::identity_signing_key("sam")), None, "sam holds nothing");
        assert_eq!(
            custody.held(&kdf_labels::operational_cek("avery")),
            None,
            "a root avery does not hold is not answered"
        );
        assert_eq!(custody.held(&kdf_labels::operational_cek_epoch("avery")), None, "not a root");
    }

    /// An end a read met is pending; the person unlocks again; `held` answers
    /// the root and the deadline the new unlock gave, and the earlier end
    /// answers nothing for it.
    #[test]
    fn held_after_a_pending_end_and_a_new_unlock_answers_the_new_root_and_deadline() {
        let custody = custody();
        let label = kdf_labels::identity_signing_key("avery");
        custody.take_from_copy(&label, "d1".repeat(32).as_str()).unwrap();
        assert!(custody.set_open_until("avery", now_secs() - 1));
        assert_eq!(custody.held(&label), None, "the read meets the end, which is now pending");

        custody.take_from_copy(&label, "d2".repeat(32).as_str()).unwrap();
        let until = now_secs() + 600;
        assert!(custody.set_open_until("avery", until));

        assert_eq!(custody.held(&label), Some(("d2".repeat(32), until)));
        assert!(sweep(&custody, now_secs()).is_empty(), "an open person is not closed");
        assert_eq!(custody.held(&label), Some(("d2".repeat(32), until)));
    }

    // ── A pending end is one end, taken for one person ──────────────────────

    /// **`lock` leaves no pending end**: after a read met avery's deadline,
    /// `lock` re-locks the process, and nobody is ending after it.
    #[test]
    fn lock_leaves_no_pending_end() {
        let custody = custody();
        let (avery, now) = avery_past_her_deadline(&custody);
        assert_eq!(custody.get_secret(&avery).unwrap(), None, "the read meets the deadline");
        assert_eq!(custody.ending(now), vec!["avery".to_string()], "precondition: her end is pending");

        custody.lock();

        assert!(custody.ending(now).is_empty(), "nobody is ending after `lock`");
        assert!(sweep(&custody, now).is_empty(), "and a sweep names nobody");
    }

    /// **A second end before the sweep is named once**: a read meets avery's
    /// end, she unlocks, a read meets her next end, and one sweep names her
    /// once, and nothing is left ending after it.
    #[test]
    fn a_second_end_before_the_sweep_is_named_once() {
        let custody = custody();
        let (avery, _) = avery_past_her_deadline(&custody);
        assert_eq!(custody.get_secret(&avery).unwrap(), None, "the first end is met");

        // `unlock_with_pin`: the copy's root is taken into memory.
        custody.take_from_copy(&avery, "aa".repeat(32).as_str()).unwrap();
        let now = now_secs();
        assert!(custody.set_open_until("avery", now - 1));
        assert_eq!(custody.open_until("avery"), None, "the second end is met");

        assert_eq!(custody.ending(now), vec!["avery".to_string()], "named once");
        assert_eq!(sweep(&custody, now), vec!["avery".to_string()], "and taken once");
        assert!(custody.ending(now).is_empty(), "nothing is left ending");
        assert!(!custody.take_end("avery", now), "nothing is left to take");
    }

    /// **An end is taken for one person**: of two people past their deadlines,
    /// taking one's leaves the other's to be answered as ending; a person held
    /// and open is answered `false`, and their pending end is not named after.
    #[test]
    fn an_end_is_taken_for_one_person() {
        let custody = custody();
        let (_avery, now) = avery_past_her_deadline(&custody);
        take_for(&custody, "sam", "bb");
        assert!(custody.set_open_until("sam", now - 1));
        assert_eq!(custody.ending(now), vec!["avery".to_string(), "sam".to_string()]);

        assert!(custody.take_end("avery", now), "avery's end is taken");
        assert_eq!(custody.ending(now), vec!["sam".to_string()], "sam's is still to be answered");
        assert!(custody.take_end("sam", now), "and is taken in turn");
        assert!(custody.ending(now).is_empty());

        // Lee: a read meets her end, she unlocks again, and she is open.
        let lee = take_for(&custody, "lee", "cc");
        assert!(custody.set_open_until("lee", now - 1));
        assert_eq!(custody.get_secret(&lee).unwrap(), None, "the read meets her end");
        custody.take_from_copy(&lee, "cc".repeat(32).as_str()).unwrap();
        let now = now_secs();
        assert!(!custody.take_end("lee", now), "a person held and open has no end to take");
        assert!(custody.is_unlocked_for("lee"), "and stays open");
        assert!(custody.ending(now).is_empty(), "her earlier end is not named after");
        assert!(!custody.ended.lock().unwrap().iter().any(|id| id == "lee"), "nor kept for a later pass");
    }

    // ── A person's device key, held by name ─────────────────────────────────

    /// The label a person's device key is kept under, put together from its
    /// parts: this crate spells no such label whole.
    fn device_key(owner: &str) -> String {
        format!("{}:{}:{owner}", "kotton", "device_key")
    }

    /// Whether `root` is the text `text` with the time `until`: the text asked of
    /// the root by [`DeviceKeyRoot::holds`], and never read out of it.
    fn reads(root: Option<DeviceKeyRoot>, text: &str, until: Option<i64>) -> bool {
        root.is_some_and(|root| root.holds(text) && Some(root.until) == until)
    }

    /// The spellings of a person's device key's label that are not that label
    /// as made, with the one that is that label put together from three parts.
    /// The same spellings as `kotton-common`'s `a_device_keys_label_is_told_from_every_other`
    /// (`crypto.rs`); a change to one is made to both.
    fn spellings(owner: &str) -> Vec<String> {
        let exact = device_key(owner);
        let mut spellings = vec![
            exact.to_uppercase(),
            exact.replacen("kotton", "Kotton", 1).replacen("device", "Device", 1),
        ];
        for space in [" ", "\t", "\n"] {
            spellings.push(format!("{space}{exact}"));
            spellings.push(format!("{exact}{space}"));
            spellings.push(exact.replacen(':', &format!(":{space}"), 1));
            spellings.push(exact.replacen(':', &format!("{space}:"), 2));
            spellings.push(device_key(&format!("{space}{owner}")));
        }
        for separator in ["/", ".", "::"] {
            spellings.push(exact.replace(':', separator));
        }
        spellings.push(format!("{}:{}", "kotton", "device_key"));
        spellings.push(format!("{}:{}:", "kotton", "device_key"));
        // An owner holding whitespace or a control character anywhere, and one
        // ending in a control character.
        let (head, tail) = owner.split_at(owner.len() / 2);
        for inside in [" ", "\t", "\u{0}"] {
            spellings.push(device_key(&format!("{head}{inside}{tail}")));
        }
        spellings.push(format!("{exact}\u{7}"));
        spellings.push(["kotton", ":device", "_key:", owner].concat());
        spellings
    }

    /// An error's text names no label, no owner and no value.
    fn names_nothing(err: &SecretsError, label: &str, owner: &str, value: &str) {
        let text = err.to_string();
        for named in [label, owner, value, "device_key"] {
            assert!(!text.contains(named), "{text:?} names {named:?}");
        }
    }

    /// **The general calls answer nothing for a device key's label and refuse to
    /// change it, however it is spelled**, with an error that names no label, no
    /// owner and no value; the named calls take the label as made, and no other
    /// spelling and no other root's label. Memory holds what it held.
    #[test]
    fn a_device_keys_label_is_reached_by_the_named_calls_alone() {
        let (custody, calls) = custody_and_calls();
        let avery = device_key("avery");
        calls.take_device_key_from_copy(&avery, &"a1".repeat(32)).unwrap();
        let until = custody.open_until("avery");
        let value = "ee".repeat(32);
        let mut taken_as_made = Vec::new();
        for spelled in spellings("avery") {
            assert_eq!(custody.get_secret(&spelled).unwrap(), None, "{spelled:?}");
            assert_eq!(custody.held(&spelled), None, "{spelled:?}");
            for refused in [
                custody.set_secret(&spelled, &value),
                custody.take_from_copy(&spelled, &value),
                custody.delete_secret(&spelled),
                custody.replace_held(&spelled, &value).map(drop),
            ] {
                names_nothing(&refused.expect_err(&spelled), &spelled, "avery", &value);
            }
            if kdf_labels::device_key_owner(&spelled).is_some() {
                taken_as_made.push(spelled);
                continue;
            }
            assert!(calls.read_device_key_root(&spelled).is_err(), "{spelled:?}");
            assert!(calls.take_device_key_from_copy(&spelled, &value).is_err(), "{spelled:?}");
            assert!(calls.remove_device_key_root(&spelled).is_err(), "{spelled:?}");
        }
        assert_eq!(taken_as_made, vec![avery.clone()], "the label put together from parts, and no other spelling");
        for label in in_memory_alone("avery").into_iter().chain([kdf_labels::device_operational_key()]) {
            assert!(calls.read_device_key_root(&label).is_err(), "{label}");
            assert!(calls.take_device_key_from_copy(&label, &value).is_err(), "{label}");
            assert!(calls.remove_device_key_root(&label).is_err(), "{label}");
            assert_eq!(custody.held(&label), None, "nothing taken: {label}");
        }
        assert!(reads(calls.read_device_key_root(&avery).unwrap(), &"a1".repeat(32), until), "memory holds avery's as it did");
        calls.remove_device_key_root(&avery).unwrap();
        assert!(calls.read_device_key_root(&avery).unwrap().is_none());
        assert!(!custody.is_unlocked_for("avery"), "her only root is gone");
        calls.remove_device_key_root(&avery).expect("removing one memory does not hold is not an error");
    }

    /// **The named take holds a sealed copy's key in memory under its owner's
    /// deadline**: the default window for a person not held, and theirs as it
    /// stands, with the key replaced, for a person held. Past it the read answers
    /// nothing, and the end it meets is that person's one end; a take after it
    /// opens them again.
    #[test]
    fn a_named_take_holds_the_key_under_its_owners_deadline() {
        let (custody, calls) = custody_and_calls();
        let avery = device_key("avery");
        assert!(calls.read_device_key_root(&avery).unwrap().is_none(), "nothing held yet");
        let before = now_secs();
        calls.take_device_key_from_copy(&avery, &"a1".repeat(32)).unwrap();
        let until = custody.open_until("avery").unwrap();
        assert!(until >= before + DEFAULT_WINDOW_SECS && until <= now_secs() + DEFAULT_WINDOW_SECS);
        assert!(custody.set_open_until("avery", until - 60));
        calls.take_device_key_from_copy(&avery, &"a2".repeat(32)).unwrap();
        assert!(reads(calls.read_device_key_root(&avery).unwrap(), &"a2".repeat(32), Some(until - 60)));

        let now = now_secs();
        assert!(custody.set_open_until("avery", now - 1));
        for _ in 0..2 {
            assert!(calls.read_device_key_root(&avery).unwrap().is_none(), "past her deadline");
        }
        custody.get_secret(&kdf_labels::master_secret_keychain_key("avery")).unwrap();
        assert_eq!(custody.ending(now), vec!["avery".to_string()], "one end, named once");
        assert!(custody.take_end("avery", now), "taken once");
        assert!(!custody.take_end("avery", now), "and not again");

        calls.take_device_key_from_copy(&avery, &"a3".repeat(32)).unwrap();
        assert!(custody.is_unlocked_for("avery"));
        assert!(sweep(&custody, now_secs()).is_empty(), "nobody is ending");
    }

    /// **A device key goes with its owner**: what drops a person's roots drops
    /// their device key, which custody keeps nowhere else.
    #[test]
    fn a_device_key_goes_with_its_owner() {
        let (custody, calls) = custody_and_calls();
        let avery = device_key("avery");
        let sam = device_key("sam");
        let take = |label: &str, byte: &str| {
            calls.take_device_key_from_copy(label, &byte.repeat(32)).unwrap();
        };
        let in_memory = |label: &str| calls.read_device_key_root(label).unwrap();
        take(&avery, "a1");
        take(&sam, "b1");

        assert!(custody.lock_identity("avery"));
        assert!(in_memory(&avery).is_none(), "after her lock_identity");
        assert!(in_memory(&sam).is_some(), "sam's is still answered");

        take(&avery, "a1");
        let now = now_secs();
        assert!(custody.set_open_until("avery", now - 1));
        assert!(custody.take_end("avery", now));
        assert!(in_memory(&avery).is_none(), "after her end is taken");
        assert!(in_memory(&sam).is_some(), "sam's is still answered");

        take(&avery, "a1");
        custody.lock();
        assert!(in_memory(&avery).is_none(), "after lock");
        assert!(in_memory(&sam).is_none(), "after lock");
        assert!(custody.ending(now_secs()).is_empty(), "and nobody is ending");
    }

    /// A store over memory that records every call it is asked, with its label.
    struct Counting {
        inner: MemorySecrets,
        calls: Mutex<Vec<(&'static str, String)>>,
    }

    impl Counting {
        fn holding(entries: &[(&str, &str)]) -> Arc<Self> {
            let inner = MemorySecrets::new();
            for (k, v) in entries {
                inner.set_secret(k, v).unwrap();
            }
            Arc::new(Self { inner, calls: Mutex::new(Vec::new()) })
        }

        fn asked_of(&self, label: &str) -> Vec<&'static str> {
            self.calls.lock().unwrap().iter().filter(|(_, l)| l == label).map(|(call, _)| *call).collect()
        }
    }

    impl SecretsStore for Counting {
        fn get_secret(&self, key: &str) -> SecretsResult<Option<String>> {
            self.calls.lock().unwrap().push(("read", key.into()));
            self.inner.get_secret(key)
        }
        fn set_secret(&self, key: &str, value: &str) -> SecretsResult<()> {
            self.calls.lock().unwrap().push(("write", key.into()));
            self.inner.set_secret(key, value)
        }
        fn delete_secret(&self, key: &str) -> SecretsResult<()> {
            self.calls.lock().unwrap().push(("delete", key.into()));
            self.inner.delete_secret(key)
        }
    }

    /// **The device's entries are read at the device's store alone.** A vault's
    /// file holds both under their labels; custody answers what the device's
    /// store holds, the file is asked nothing of either, and memory holds neither.
    #[test]
    fn a_label_of_the_devices_is_read_from_the_devices_store_and_never_from_the_other() {
        let machine = kdf_labels::device_operational_key();
        let operator = kdf_labels::device_operator_key();
        let dir = tempfile::tempdir().unwrap();
        let devices = DeviceStore::for_base_dir(dir.path());
        devices.make().unwrap();
        devices.set_secret(&machine, "the device's").unwrap();
        let other = Counting::holding(&[(&machine, "the other's"), (&operator, "the other's")]);
        let (custody, _) = SealedCustody::over(devices.clone(), Some(other.clone()));
        assert_eq!(custody.get_secret(&machine).unwrap().as_deref(), Some("the device's"));
        assert_eq!(custody.get_secret(&operator).unwrap(), None, "the device's store holds none");
        custody.set_secret(&operator, "minted").unwrap();
        assert_eq!(custody.get_secret(&operator).unwrap().as_deref(), Some("minted"));
        assert_eq!(devices.get_secret(&operator).unwrap().as_deref(), Some("minted"));
        custody.delete_secret(&machine).unwrap();
        assert_eq!(devices.get_secret(&machine).unwrap(), None);
        for label in [&machine, &operator] {
            assert_eq!(other.asked_of(label), Vec::<&str>::new(), "the other store was asked of {label}");
            assert!(custody.held(label).is_none());
            assert!(custody.take_from_copy(label, "x").is_err(), "{label} was taken into memory");
        }
        assert!(!custody.is_unlocked(), "memory holds an entry of the device's");
    }

    /// **A device's store that is not open is an error, never "holds none".**
    /// Absent, closed, newer and unreadable: a read, a write and a delete
    /// through custody each answer the store's error, the other store is asked
    /// nothing, and nothing is made where the store is absent.
    #[test]
    fn a_devices_store_that_is_not_open_is_an_error_at_custody_not_an_empty_answer() {
        use crate::provider::device_store::test_files::*;
        let machine = kdf_labels::device_operational_key();
        let operator = kdf_labels::device_operator_key();
        let p = r#"{"kind":"file","id":"01010101010101010101010101010101","data":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI"}"#;
        let with_noise = |front: Vec<u8>| [front, vec![7u8; 60]].concat();
        let closed = with_noise(front(&header(
            &[TestPart { kind: "release", id: [4; 16], data: vec![] }],
            b"",
        )));
        let newer = with_noise(front(
            format!(r#"{{"format":2,"parts":[{p}],"ask":""}}"#).as_bytes(),
        ));
        for (case, bytes, says) in [
            ("absent", None, "is not there"),
            ("closed", Some(closed), "is closed"),
            ("newer", Some(newer), "format 2"),
            ("unreadable", Some(br#"{"kotton:device_operational_key":"hex"}"#.to_vec()), "does not read"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let base = dir.path().join("base");
            let devices = DeviceStore::for_base_dir(&base);
            if let Some(bytes) = &bytes {
                write(devices.path(), bytes);
            }
            let other = Counting::holding(&[(&machine, "the other's"), (&operator, "the other's")]);
            let custody = SealedCustody::over(devices.clone(), Some(other.clone())).0;
            for label in [&machine, &operator] {
                let read = custody.get_secret(label);
                assert!(matches!(&read, Err(e) if e.to_string().contains(says)), "{case}: a read of {label} answered {read:?}");
                let write = custody.set_secret(label, "x");
                assert!(matches!(&write, Err(e) if e.to_string().contains(says)), "{case}: {write:?}");
                let delete = custody.delete_secret(label);
                assert!(matches!(&delete, Err(e) if e.to_string().contains(says)), "{case}: {delete:?}");
                assert_eq!(other.asked_of(label), Vec::<&str>::new(), "{case}: the other store was asked");
            }
            match bytes {
                None => assert!(!base.exists(), "an absent store was made"),
                Some(bytes) => assert_eq!(std::fs::read(devices.path()).unwrap(), bytes, "{case}: written"),
            }
        }
    }

    /// The exact label a copy secret is kept under, for the identifier of `byte`.
    fn copy_secret(byte: u8) -> String {
        format!("{}:{}:{}", "kotton", "copy_secret", hex::encode([byte; 16]))
    }

    /// Every spelling of a copy secret's label that is not the label as made.
    fn copy_secret_spellings(byte: u8) -> Vec<String> {
        let exact = copy_secret(byte);
        let mut spellings = vec![
            exact.to_uppercase(),
            exact.replacen("kotton", "Kotton", 1),
            format!("{}:{}", "kotton", "copy_secret"),
            format!("{}:{}:avery", "kotton", "copy_secret"),
        ];
        for space in [" ", "\t", "\n"] {
            spellings.push(format!("{space}{exact}"));
            spellings.push(format!("{exact}{space}"));
            spellings.push(exact.replacen(':', &format!(":{space}"), 1));
        }
        for separator in ["/", ".", "::"] {
            spellings.push(exact.replace(':', separator));
        }
        spellings
    }

    /// Custody and its handle over the device's store in `dir`, which is made.
    fn over_the_devices_store(dir: &Path) -> (DeviceStore, SealedCustody, DeviceKeyCalls) {
        let devices = DeviceStore::for_base_dir(dir);
        devices.make().unwrap();
        let (custody, calls) = SealedCustody::over(devices.clone(), None);
        (devices, custody, calls)
    }

    /// **The copy secret is held by name.** For the label as made and for every
    /// other spelling of it: the general read answers nothing, and the general
    /// write, delete and take are refused, with an error that names no
    /// label and no value, and the store does not change. The handle's
    /// three calls take the label as made and no other spelling: the keep writes
    /// the device's store and never replaces, the read answers it from there,
    /// and the removal takes it.
    #[test]
    fn the_copy_secret_is_held_by_name() {
        let dir = tempfile::tempdir().unwrap();
        let (devices, custody, calls) = over_the_devices_store(dir.path());
        let label = copy_secret(1);
        let value = "5e".repeat(32);
        calls.keep_copy_secret(&label, &value).unwrap();
        let stored = std::fs::read(devices.path()).unwrap();

        for spelled in std::iter::once(label.clone()).chain(copy_secret_spellings(1)) {
            assert_eq!(custody.get_secret(&spelled).unwrap(), None, "{spelled:?}: the general read");
            for (call, err) in [
                ("write", custody.set_secret(&spelled, "00").unwrap_err()),
                ("delete", custody.delete_secret(&spelled).unwrap_err()),
                ("take", custody.take_from_copy(&spelled, "00").unwrap_err()),
            ] {
                names_nothing(&err, &spelled, "avery", &value);
                assert!(err.to_string().contains("refused"), "{call} of {spelled:?}: {err}");
            }
            if spelled != label {
                assert!(calls.read_copy_secret(&spelled).is_err(), "{spelled:?}: the read takes the label as made");
                assert!(calls.keep_copy_secret(&spelled, "00").is_err(), "{spelled:?}: the keep");
                assert!(calls.remove_copy_secret(&spelled).is_err(), "{spelled:?}: the removal");
            }
        }
        assert_eq!(std::fs::read(devices.path()).unwrap(), stored, "the device's store is as it was");
        assert!(!custody.is_unlocked(), "memory holds none of it");

        let read = calls.read_copy_secret(&label).unwrap().expect("held");
        assert_eq!(read.open_copy_secret().as_str(), value);
        let err = calls.keep_copy_secret(&label, &"77".repeat(32)).unwrap_err();
        names_nothing(&err, &label, "avery", &value);
        assert_eq!(calls.read_copy_secret(&label).unwrap().unwrap().open_copy_secret().as_str(), value, "not replaced");
        assert!(calls.read_copy_secret(&copy_secret(2)).unwrap().is_none(), "another's is not held");
        calls.remove_copy_secret(&label).unwrap();
        assert!(calls.read_copy_secret(&label).unwrap().is_none(), "removed");
        calls.remove_copy_secret(&label).unwrap();
        fn not_debug_clone_or_compared<T: zeroize::ZeroizeOnDrop>() {}
        not_debug_clone_or_compared::<CopySecret>();
    }

    /// **The copy secret stays in the device's store across a lock**, an end and
    /// a person's every other removal: it is never in memory, so nothing that
    /// lets a person go lets it go, and the next read answers it.
    #[test]
    fn the_copy_secret_stays_in_the_devices_store_across_a_lock() {
        let dir = tempfile::tempdir().unwrap();
        let (_devices, custody, calls) = over_the_devices_store(dir.path());
        let label = copy_secret(3);
        calls.keep_copy_secret(&label, &"5e".repeat(32)).unwrap();
        let master = kdf_labels::master_secret_keychain_key("avery");
        custody.take_from_copy(&master, &"c0".repeat(32)).unwrap();
        assert!(custody.lock_identity("avery"));
        custody.take_from_copy(&master, &"c0".repeat(32)).unwrap();
        let now = now_secs();
        assert!(custody.set_open_until("avery", now - 1));
        assert!(custody.take_end("avery", now));
        custody.lock();
        let _ = custody.delete_secret(&master);
        assert_eq!(calls.read_copy_secret(&label).unwrap().unwrap().open_copy_secret().as_str(), "5e".repeat(32));
    }

    /// **A root its owner holds is replaced in memory.** The replace answers
    /// `true`, and the held read answers the new value under her deadline. Past
    /// her deadline, and for a person not held, it answers `false` and places
    /// nothing, and her end is named and taken once. A device key's label and a
    /// label that is not a root are refused.
    #[test]
    fn a_held_root_is_replaced_in_memory_and_one_not_held_is_placed_nowhere() {
        let avery = kdf_labels::identity_signing_key("avery");
        let custody = custody();
        custody.take_from_copy(&avery, &"a1".repeat(32)).unwrap();
        let until = custody.open_until("avery").expect("avery is held");

        assert!(custody.replace_held(&avery, &"a2".repeat(32)).unwrap(), "held: replaced");
        assert_eq!(custody.held(&avery), Some(("a2".repeat(32), until)), "the new value, under her deadline");

        let now = now_secs();
        assert!(custody.set_open_until("avery", now - 1));
        assert!(!custody.replace_held(&avery, &"a3".repeat(32)).unwrap(), "past her deadline: not held");
        assert_eq!(sweep(&custody, now), vec!["avery".to_string()], "her end is named once");
        assert!(custody.ending(now).is_empty());

        assert!(!custody.replace_held(&kdf_labels::identity_signing_key("sam"), &"5b".repeat(32)).unwrap(), "sam is not held");
        assert!(custody.unlocked.read().unwrap().is_empty(), "and memory took nothing of either");

        assert!(custody.replace_held(&device_key("avery"), &"d1".repeat(32)).is_err(), "a device key's label");
        assert!(custody.replace_held("kotton:not_a_root:avery", "7").is_err(), "not a root");
        assert!(custody.replace_held(&kdf_labels::operational_cek_epoch("avery"), "7").is_err(), "a copy's entry is not a root");
    }
}
