// SPDX-License-Identifier: AGPL-3.0-or-later
//! Custody split: the platform stores, Kotton decides (RFC-0053 step 4).
//!
//! Kotton's operational roots — `master_secret`, the identity key, the CEK —
//! were written to the OS keychain as lowercase hex. That is custody done by the
//! platform, which is the right division of labour and genuinely better than
//! Kotton rolling its own key storage. What was wrong is *what* it held:
//! anything able to read the keychain got material that opens the user's data.
//!
//! An OS keychain is keyed by the OS account, so it cannot separate two Kotton
//! identities inside one login — RFC-0053's governing constraint. If avery and
//! sam share a machine account, plaintext roots in the keychain hand each of
//! them the other's data, and no amount of Kotton-side checking changes that,
//! because the material is simply *there*.
//!
//! [`SealedCustody`] closes it by keeping unlocked roots **in this process's
//! memory and nowhere else**, while everything that is not a root continues
//! straight through to the platform store. Reads prefer memory, so nothing above
//! this layer changes: the runtime asks its `SecretsStore` for a key exactly as
//! before.
//!
//! **A person with a sealed copy is read from memory alone.** Custody is built
//! with one question its host answers ([`SealedCustody::told_who_is_sealed`]):
//! has this person a sealed copy on this device? For a root whose owner has one,
//! the general read answers what memory holds, and nothing where memory holds
//! none, with the platform's store not asked, whatever it holds. For a root whose
//! owner has none, and for every label that is not a root, the read is memory,
//! then the platform. A custody built without the question
//! ([`SealedCustody::new`]) reads every root as memory, then the platform.
//! **One thing is read for such a person from outside their copy, on purpose:**
//! the copy secret their copy's fourth entry is sealed under, from the device's
//! store, through the handle's own read of it, at a seal and at an unlock. It is
//! no key, opens nothing alone, and names nobody (below).
//!
//! **On a person's device custody writes no entry of a person's to a store, and
//! reads none from one.** Custody built for one
//! ([`SealedCustody::on_a_persons_device`]) keeps what is a person's in memory,
//! held under their unlock, or not at all: a write of an entry their unlock does
//! not hold is refused, saying which kind of entry and whose, and a read of one
//! finds nothing, whether or not they have a sealed copy. That holds of every
//! label but the device's own ([`kdf_labels::is_the_devices`]), a label no rule
//! here names among them, and of the device key through the handle. Deletes and
//! clears still reach the store beneath, so an entry left there can go. What is
//! said here of a store beneath being read or written is said of custody built
//! the other ways, as a vault builds it.
//!
//! **The device's entries are the device's store's.** Custody built over the
//! device's store as well ([`SealedCustody::with_the_devices_store`]) reads,
//! writes and deletes a label on the device's list — the machine's key and the
//! operator key — at that store alone: never in memory, never at the other
//! store, and a device's store that is not open is an error, never "holds
//! none". [`SealedCustody::new`] builds custody without it.
//!
//! Roots come into memory from a sealed copy by [`SealedCustody::take_from_copy`],
//! which takes the value it is handed and reads nothing, and the platform's
//! entries go by [`SealedCustody::clear_on_platform`], which deletes and reads
//! nothing. A root its owner is held for is replaced in memory, and nowhere
//! else, by [`SealedCustody::replace_held`], which places nothing where the
//! owner is not held: how a rotation keeps the new identity key of a person
//! with a sealed copy.
//!
//! **A sealed copy's other entry comes in beside the roots.** A copy of the
//! listed form, which a device that joined holds, seals the content key's epoch
//! beside the roots ([`kdf_labels::copy_entry_owner`]). It is taken in by
//! [`SealedCustody::take_from_copy`] and cleared by
//! [`SealedCustody::clear_on_platform`] as roots are, held in the owner's entry
//! in memory under the owner's one deadline, and let go with the roots. It is
//! not a root: the general read answers it from memory, then the platform's
//! store, whether or not the owner has a sealed copy. A device that joined
//! keeps none of it there once its copy is sealed: the seal clears it.
//!
//! **But one root, which is held by name.** A person's device key is kept under
//! a label whose first segment is `device_key`, in its owner's entry beside
//! their other roots and under their one deadline, and custody answers it
//! through calls of its own that [`SealedCustody`] does not have: they are a
//! handle's ([`DeviceKeyCalls`]), which [`SealedCustody::new`] answers beside
//! custody and which is not `Clone`, so whoever builds custody decides who may
//! reach the entry. The handle reads ([`DeviceKeyCalls::read_device_key_root`]),
//! keeps ([`DeviceKeyCalls::keep_device_key_root`]), adopts
//! ([`DeviceKeyCalls::adopt_device_key_root`]), takes from a sealed copy
//! ([`DeviceKeyCalls::take_device_key_from_copy`]), clears on the platform
//! ([`DeviceKeyCalls::clear_device_key_on_platform`]) and removes
//! ([`DeviceKeyCalls::remove_device_key_root`]) the entry, each taking that
//! label exactly ([`kdf_labels::device_key_owner`]); `cargo xtask
//! key-reach-check` holds their names to the crates entitled to the key.
//!
//! **A key a sealed copy seals comes into memory as the other roots do.** The
//! take holds the value it is handed, the key the copy just written or just
//! opened seals, in its owner's entry in memory and asks no store; the clear
//! then deletes the platform's entry under the label and reads nothing. So for
//! a person with a sealed copy, a seal and an unlock whose take holds the key
//! read nothing of it from the platform's store and write nothing of it there;
//! where the take does not hold it, the key's removal
//! ([`DeviceKeyCalls::remove_device_key_root`]) asks the platform's store once
//! whether it holds the label before it deletes it. The keep writes the
//! key to the platform's store where memory does not hold it, which is where a
//! person with no sealed copy on this device keeps it; the adoption reads it
//! back from there into memory, and is not how a sealed copy's key comes in. The
//! general calls act on no label that reads as that key's however it is
//! spelled ([`kdf_labels::reads_as_a_device_key`]): the read answers `Ok(None)`
//! and [`SealedCustody::held`] `None`, asking neither memory nor the platform;
//! the write, the delete, [`SealedCustody::take_from_copy`] and
//! [`SealedCustody::clear_on_platform`] are refused with an error that names no
//! label and no value, and change nothing. The platform's store beneath is a
//! general store: the handle reads, writes and deletes the entry through it.
//!
//! **And one entry of the device's, which is held by name too.** A sealed copy's
//! fourth entry, a person's device key, is sealed under a key made from the
//! copy's credential and a *copy secret*: 32 bytes the device keeps in its own
//! store, under a label whose first segment is `copy_secret` and whose last is an
//! identifier the copy carries, so the label names nobody. It is the one thing
//! read for a person with a sealed copy from outside their copy, and it is read
//! through the same handle: [`DeviceKeyCalls::read_copy_secret`],
//! [`DeviceKeyCalls::keep_copy_secret`] (which never replaces one) and
//! [`DeviceKeyCalls::remove_copy_secret`], each taking that label exactly
//! ([`kdf_labels::copy_secret_id`]), at the device's store alone, where the
//! handle is built over one ([`DeviceKeyCalls::with_the_devices_store`]). It is
//! never taken into memory and has no end. The general calls act on no label
//! that reads as a copy secret's however it is spelled
//! ([`kdf_labels::reads_as_a_copy_secret`]): the read answers `Ok(None)`, and the
//! write, the delete, the take and the clear are refused, as for a device key's.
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
//! custody makes of one on its way out to the platform or to the handle.
//!
//! ```compile_fail
//! // custody_itself_has_no_call_for_the_entry: custody has no read of the
//! // device key's entry; the handle `new` answers beside it has.
//! use std::sync::Arc;
//! let (sealed, _calls) = kotton_secret::SealedCustody::new(Arc::new(kotton_secret::MemorySecrets::new()));
//! let label = format!("{}:{}:avery", "kotton", "device_key");
//! let _ = sealed.read_device_key_root(&label, kotton_secret::ReadsFrom::Memory);
//! ```
//!
//! ## What this does and does not promise
//!
//! It removes the *plaintext at rest*. It does not defend a device against code
//! already executing on it — an attacker inside the daemon's address space reads
//! the same memory the daemon does, and RFC-0053 says so plainly.
//!
//! It also does not make roots durable. Memory is lost on exit **by design**:
//! the durable copy is the vault sealed under the daily credential, so a
//! restart genuinely re-locks. That is only safe once such a vault exists, which
//! is why [`SealedCustody::take_from_copy`] is called with the roots a copy seals,
//! once it is written or opened, and never otherwise.
//!
//! ## Custody has an end that is not the process's
//!
//! Until 2026-09-12 daemon exit was the *only* thing that closed custody:
//! `lock_identity` had no production caller and `auto_lock_minutes` was stored
//! and enforced nowhere, so the daily credential opened the vault for as long
//! as the machine stayed up — while the session it minted expired in twelve
//! hours (`TASK-unlock-never-ends-and-nothing-reports-it`). Every identity held
//! here now carries a deadline, armed when its roots are taken in and re-armed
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

/// A [`SecretsStore`] that holds operational roots in memory and delegates
/// everything else to the platform.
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
    /// The platform's own store — keychain, DPAPI, Secret Service.
    platform: Arc<dyn SecretsStore + Send + Sync>,
    /// Whether a person has a sealed copy on this device, asked of the host that
    /// built custody ([`Self::told_who_is_sealed`]). `None` for a custody built
    /// without the question, which reads every root as memory, then the platform.
    sealed: Option<Box<HasSealedCopy>>,
    /// The device's store, where custody is built over one
    /// ([`Self::with_the_devices_store`]): every label on the device's list is
    /// read, written and deleted there alone. `None` for a custody built
    /// without it, where those labels go where every other label goes.
    devices: Option<DeviceStore>,
    /// Whether this is custody on a person's device ([`Self::on_a_persons_device`]):
    /// an entry that is not the device's is held in memory under its owner's
    /// unlock or not at all, and the store beneath is neither read nor written for it.
    memory_alone: bool,
}

/// The question custody is built with: has this person, named as a root's owner,
/// a sealed copy on this device? Answered by the host, which knows where copies
/// are kept; custody names no file of its own.
pub type HasSealedCopy = dyn Fn(&str) -> bool + Send + Sync;

impl SealedCustody {
    /// Wrap `platform`, holding no roots yet, without the question of who has a
    /// sealed copy: every root is read from memory, then the platform.
    ///
    /// Answered with the handle that alone reads, keeps, adopts and removes a
    /// person's device key in this custody ([`DeviceKeyCalls`]): custody itself
    /// has none of those calls, and the handle is not `Clone`, so who holds it is
    /// who the builder gives it to.
    pub fn new(platform: Arc<dyn SecretsStore + Send + Sync>) -> (Self, DeviceKeyCalls) {
        let custody = Self {
            unlocked: Arc::new(RwLock::new(HashMap::new())),
            ended: Arc::new(Mutex::new(BTreeSet::new())),
            platform,
            sealed: None,
            devices: None,
            memory_alone: false,
        };
        let calls = DeviceKeyCalls { custody: custody.sharing_the_entries(), devices: None };
        (custody, calls)
    }

    /// A custody over the same entries, the same ends and the same platform's
    /// store as this one, without the question of who is sealed and without the
    /// device's store: what [`DeviceKeyCalls`] reaches the entries through.
    fn sharing_the_entries(&self) -> Self {
        Self {
            unlocked: Arc::clone(&self.unlocked),
            ended: Arc::clone(&self.ended),
            platform: Arc::clone(&self.platform),
            sealed: None,
            devices: None,
            memory_alone: self.memory_alone,
        }
    }

    /// Custody on a person's device: wrap `platform`, holding no roots yet, and
    /// keep an entry of a person's in memory under their unlock or not at all.
    /// Every label but the device's own is a person's here: a write of one not
    /// held is refused by name and writes nothing, and a read of one not held
    /// answers `None` with `platform` not asked. A delete and a clear reach
    /// `platform`. Nothing needs asking of who has a sealed copy: the answer is
    /// the same for everyone.
    ///
    /// Answered with its [`DeviceKeyCalls`], under the same rule, as
    /// [`Self::new`] answers it.
    pub fn on_a_persons_device(platform: Arc<dyn SecretsStore + Send + Sync>) -> (Self, DeviceKeyCalls) {
        let (custody, _) = Self::new(platform);
        let custody = Self { memory_alone: true, ..custody };
        let calls = DeviceKeyCalls { custody: custody.sharing_the_entries(), devices: None };
        (custody, calls)
    }

    /// Whether this is custody on a person's device ([`Self::on_a_persons_device`]).
    pub fn is_on_a_persons_device(&self) -> bool {
        self.memory_alone
    }

    /// Whether the store beneath is neither read nor written for `label`: every
    /// label but the device's own, on a person's device.
    fn kept_in_memory_alone(&self, label: &str) -> bool {
        self.memory_alone && !kdf_labels::is_the_devices(label)
    }

    /// This custody, built over the device's store as well as the store it has:
    /// a label on the device's list ([`kdf_labels::is_the_devices`]) is read,
    /// written and deleted at `devices` alone. It is never taken into memory and
    /// never asked of the other store, and where the device's store is absent,
    /// closed, newer or unreadable the answer is that error, never "holds none".
    /// Every other label goes where it goes without it.
    pub fn with_the_devices_store(self, devices: DeviceStore) -> Self {
        Self { devices: Some(devices), ..self }
    }

    /// The device's store, where `label` is on the device's list and custody is
    /// built over one.
    fn devices_store_for(&self, label: &str) -> Option<&DeviceStore> {
        self.devices.as_ref().filter(|_| kdf_labels::is_the_devices(label))
    }

    /// Wrap `platform`, holding no roots yet, told who has a sealed copy on this
    /// device by `has_sealed_copy`, which is handed a root's owner. A root whose
    /// owner it answers `true` for is read from memory alone by the general read
    /// ([`SecretsStore::get_secret`]); every other root is read from memory, then
    /// the platform. The question is asked before any lock of custody is taken.
    ///
    /// Answered with its [`DeviceKeyCalls`], as [`Self::new`] answers it.
    pub fn told_who_is_sealed(
        platform: Arc<dyn SecretsStore + Send + Sync>,
        has_sealed_copy: impl Fn(&str) -> bool + Send + Sync + 'static,
    ) -> (Self, DeviceKeyCalls) {
        let (custody, calls) = Self::new(platform);
        (Self { sealed: Some(Box::new(has_sealed_copy)), ..custody }, calls)
    }

    /// Whether `owner` has a sealed copy on this device, as the host answers; `false`
    /// for a custody built without the question.
    fn has_sealed_copy(&self, owner: &str) -> bool {
        self.sealed.as_ref().is_some_and(|sealed| sealed(owner))
    }

    /// Hold `value` as the root `label` names, in its owner's entry in memory, as
    /// a sealed copy just written or just opened seals it: under the owner's
    /// deadline where their window is open, and under the default window
    /// ([`DEFAULT_WINDOW_SECS`]) where none is, after the step that drops an owner
    /// past their deadline. Reads nothing and writes nothing to the platform's
    /// store: the value is the one handed in, which is the copy's.
    ///
    /// Call it only with the roots a sealed copy on this device seals, or a
    /// restart is data loss rather than a re-lock. Takes a sealed copy's other
    /// entries the same way ([`kdf_labels::copy_entry_owner`]). Refuses a label
    /// that is neither, and one that reads as a person's device key's, which is
    /// kept by its own calls; neither error names the value.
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

    /// Delete the platform's entry under the root `label` names, and nothing else:
    /// the platform is asked for nothing, and memory is left as it was. The
    /// store's own error where it refuses the delete; a store that held nothing
    /// under the label answers as its delete does.
    ///
    /// What a seal and an unlock call once the roots a sealed copy seals are held
    /// in memory ([`Self::take_from_copy`]), so the platform's store keeps no
    /// plaintext of them; a sealed copy's other entries the same way. Refuses a
    /// label that is neither, and one that reads as a person's device key's,
    /// which is kept by its own calls, deleting nothing.
    pub fn clear_on_platform(&self, label: &str) -> SecretsResult<()> {
        root_not_held_by_name(label)?;
        self.platform.delete_secret(label)
    }

    /// Take `label`'s value from memory, or else from the platform's store, into
    /// `owner`'s entry with the default window where none is open, and remove
    /// the platform's copy: [`DeviceKeyCalls::adopt_device_key_root`]'s work. It
    /// reads the platform's store, and so is not how a key a sealed copy seals comes
    /// into memory: that is [`DeviceKeyCalls::take_device_key_from_copy`], which
    /// asks no store.
    fn adopt_owned_root(&self, owner: &str, label: &str) -> SecretsResult<bool> {
        self.evict_if_expired(owner, now_secs());
        let in_memory = self
            .unlocked
            .read()
            .unwrap()
            .get(owner)
            .and_then(|held| held.roots.get(label).cloned());
        let existing = match in_memory {
            Some(value) => Some(value),
            None if self.memory_alone => None,
            None => self.platform.get_secret(label)?.map(Zeroizing::new),
        };
        let Some(value) = existing else {
            return Ok(false);
        };
        self.unlocked
            .write()
            .unwrap()
            .entry(owner.to_string())
            .or_insert_with(|| Held {
                roots: HashMap::new(),
                open_until: now_secs() + DEFAULT_WINDOW_SECS,
            })
            .roots
            .insert(label.to_string(), value);
        // Best-effort: a platform store that never held it is not an error.
        let had_platform_copy = self.platform.get_secret(label)?.map(Zeroizing::new).is_some();
        if had_platform_copy {
            self.platform.delete_secret(label)?;
        }
        Ok(had_platform_copy)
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
    /// What daemon exit means implicitly. Roots that were adopted are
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
    /// **From memory alone.** Unlike [`SecretsStore::get_secret`] this never
    /// falls through to the platform's store, whatever that store holds under
    /// the label: a root read here is a root custody holds, with its end.
    ///
    /// An owner past its deadline is dropped on the way past by the same step
    /// every read here takes, so the end is the daemon's to take as any other
    /// read's is, and nothing is answered. An identity whose end a read has met
    /// is not held, until an unlock adopts its roots again.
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
    /// value is replaced. Answers `false` otherwise, with memory and the
    /// platform's store as they were. **It never reaches the platform's store**,
    /// whatever the answer: a value it does not place in memory is placed nowhere.
    ///
    /// Made under custody's write lock, after the step that drops an owner past
    /// their deadline ([`Self::evict_if_expired`]), and an owner whose deadline
    /// passes between the two is not held: the end is met where every end is met,
    /// and this call removes nothing of its own. What a rotation places the new
    /// identity key of a person with a sealed copy through: their copy holds it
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
    /// [`Self::evict_if_expired`] and nothing answered. [`Self::held`]'s work and
    /// the memory half of [`DeviceKeyCalls::read_device_key_root`]. The copy it
    /// answers is zeroed when it is dropped.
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
    /// `label`'s value: the general read of a root once its label is decided.
    /// Memory first; then, for an owner with no sealed copy on this device, the
    /// platform, and for an owner with one, and for every owner on a person's
    /// device, nothing, with the platform's store not asked. Only ever looks inside the owning identity's set — a lookup
    /// cannot reach across identities even if two of them somehow named the
    /// same label, because the owner is derived from the label rather than
    /// searched for.
    fn read_owned_root(&self, owner: &str, label: &str) -> SecretsResult<Option<String>> {
        // Asked before any lock of custody is taken: the host's answer may read
        // a file.
        let sealed = self.has_sealed_copy(owner);
        self.evict_if_expired(owner, now_secs());
        if let Some(held) = self
            .unlocked
            .read()
            .unwrap()
            .get(owner)
            .and_then(|held| held.roots.get(label))
        {
            return Ok(Some(held.as_str().to_owned()));
        }
        if sealed || self.memory_alone {
            return Ok(None);
        }
        self.platform.get_secret(label)
    }

    /// `label`'s value, where it names a sealed copy's entry beside the roots
    /// ([`kdf_labels::copy_entry_owner`]): memory first, then the platform's
    /// store, whether or not `owner` has a sealed copy here; memory alone on a
    /// person's device.
    fn read_copy_entry(&self, owner: &str, label: &str) -> SecretsResult<Option<String>> {
        self.evict_if_expired(owner, now_secs());
        if let Some(held) = self
            .unlocked
            .read()
            .unwrap()
            .get(owner)
            .and_then(|held| held.roots.get(label))
        {
            return Ok(Some(held.as_str().to_owned()));
        }
        if self.memory_alone {
            return Ok(None);
        }
        self.platform.get_secret(label)
    }

    /// Replace `label`'s value in `owner`'s entry where it is held, and otherwise
    /// write it to the platform, or, on a person's device, refuse it by name
    /// ([`not_held_under_an_unlock`]) with nothing written: the general write of a root once its label is
    /// decided, and [`DeviceKeyCalls::keep_device_key_root`]'s.
    fn keep_owned_root(&self, owner: &str, label: &str, value: &str) -> SecretsResult<()> {
        // An expired identity is not held: the value goes to the platform
        // as it would for a person who never unlocked. For a person with a
        // sealed copy no general read answers it, and the next unlock deletes
        // it where the key log installs the identity key the copy seals.
        self.evict_if_expired(owner, now_secs());
        {
            let mut unlocked = self.unlocked.write().unwrap();
            if let Some(held) = unlocked.get_mut(owner) {
                if held.roots.contains_key(label) {
                    held.roots.insert(label.to_string(), Zeroizing::new(value.to_string()));
                    return Ok(());
                }
            }
        }
        if self.memory_alone {
            return Err(not_held_under_an_unlock(label, Some(owner)));
        }
        self.platform.set_secret(label, value)
    }

    /// Remove `label` from `owner`'s entry in memory, dropping an entry it leaves
    /// with no roots: the memory half of the general delete of a root once its
    /// label is decided, and of [`DeviceKeyCalls::remove_device_key_root`].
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
/// [`SealedCustody`] has none of them. Answered by [`SealedCustody::new`] beside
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
    /// A custody over the same entries, ends and platform's store as the one
    /// answered beside this handle.
    custody: SealedCustody,
    /// The device's store the copy secrets are kept in, where the handle is
    /// built over one ([`Self::with_the_devices_store`]). `None`: every call for
    /// a copy secret is an error, and none is kept anywhere else.
    devices: Option<DeviceStore>,
}

impl DeviceKeyCalls {
    /// This handle, built over the device's store as well: the copy secrets of
    /// sealed copies are read, kept and removed there, and nowhere else.
    pub fn with_the_devices_store(self, devices: DeviceStore) -> Self {
        Self { devices: Some(devices), ..self }
    }

    /// The device's store, for a call on a copy secret's label, exactly
    /// ([`kdf_labels::copy_secret_id`]): any other label is an error that names
    /// no label, and so is a handle built without the device's store.
    fn copy_secrets_store(&self, label: &str) -> SecretsResult<&DeviceStore> {
        kdf_labels::copy_secret_id(label).ok_or_else(not_a_copy_secrets_label)?;
        self.devices.as_ref().ok_or_else(|| {
            SecretsError::Storage(
                "this custody holds no device's store, and a copy secret is kept in the device's store alone".into(),
            )
        })
    }

    /// A sealed copy's copy secret, as the device's store keeps it under
    /// `label`, in a type that gives nothing away ([`CopySecret`]); `None` where
    /// the store holds none. Read from the device's store alone: never from
    /// memory and never from the platform's store. A store that is not open is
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
        let store = self.devices.as_ref().ok_or_else(|| {
            SecretsError::Storage(
                "this custody holds no device's store, and a copy secret is kept in the device's store alone".into(),
            )
        })?;
        Ok(store.names()?.into_iter().filter(|name| kdf_labels::copy_secret_id(name).is_some()).collect())
    }

    /// Remove the copy secret under `label` from the device's store: its one
    /// removal, which the general delete refuses. Removing one the store does not
    /// hold is not an error.
    pub fn remove_copy_secret(&self, label: &str) -> SecretsResult<()> {
        self.copy_secrets_store(label)?.delete_secret(label)
    }

    /// A person's device key, from where `from` says, as a [`DeviceKeyRoot`]: the
    /// text kept under `label`, with the time custody stops holding it where
    /// memory holds it.
    ///
    /// - Where memory holds it, its text and its owner's deadline, the two read
    ///   under one lock as [`SealedCustody::held`] reads them. An owner past their
    ///   deadline is dropped on the way past by the step every read takes, and
    ///   nothing is answered from memory.
    /// - Where memory holds none: nothing for [`ReadsFrom::Memory`], whatever the
    ///   platform's store holds; for [`ReadsFrom::MemoryThenPlatform`], the text
    ///   the platform's store keeps, with no time, and nothing on a person's
    ///   device ([`SealedCustody::on_a_persons_device`]).
    ///
    /// A platform's store that cannot answer is an error, never "no key". Text in
    /// a type that gives nothing away, not the key's type: custody holds every
    /// root as text, and the key is made from it by its one maker.
    pub fn read_device_key_root(&self, label: &str, from: ReadsFrom) -> SecretsResult<Option<DeviceKeyRoot>> {
        let owner = kdf_labels::device_key_owner(label).ok_or_else(not_the_label)?;
        if let Some((text, until)) = self.custody.held_root(owner, label) {
            return Ok(Some(DeviceKeyRoot { text, until: Some(until) }));
        }
        match from {
            ReadsFrom::Memory => Ok(None),
            ReadsFrom::MemoryThenPlatform if self.custody.memory_alone => Ok(None),
            ReadsFrom::MemoryThenPlatform => Ok(self
                .custody
                .platform
                .get_secret(label)?
                .map(|text| DeviceKeyRoot { text: Zeroizing::new(text), until: None })),
        }
    }

    /// Keep `value` as a person's device key under `label`, as
    /// [`SecretsStore::set_secret`] keeps any other root: replaced in memory
    /// where its owner is held and memory holds it, and written to the
    /// platform's store otherwise, or refused by name on a person's device. An
    /// owner past their deadline is dropped first, and is then not held.
    pub fn keep_device_key_root(&self, label: &str, value: &str) -> SecretsResult<()> {
        let owner = kdf_labels::device_key_owner(label).ok_or_else(not_the_label)?;
        self.custody.keep_owned_root(owner, label, value)
    }

    /// Take a person's device key into memory **and remove the platform's
    /// copy**: from memory where it is held there, and otherwise from the
    /// platform's store, where the handle's own write of it put it, opening the
    /// owner's window with the default where none is open, after the step that
    /// drops an owner past their deadline. Returns whether a platform copy was
    /// removed.
    pub fn adopt_device_key_root(&self, label: &str) -> SecretsResult<bool> {
        let owner = kdf_labels::device_key_owner(label).ok_or_else(not_the_label)?;
        self.custody.adopt_owned_root(owner, label)
    }

    /// Hold `value` as a person's device key under `label`, in its owner's entry in
    /// memory, as a sealed copy just written or just opened seals it, and **ask no
    /// store**: memory is written, and neither the platform's store nor the
    /// device's is read or written. Under the owner's deadline where their window
    /// is open, and under the default window ([`DEFAULT_WINDOW_SECS`]) where none
    /// is, after the step that drops an owner past their deadline, as
    /// [`SealedCustody::take_from_copy`] holds the person's other roots.
    ///
    /// Call it only with the key a sealed copy on this device seals, or a restart
    /// loses the key rather than re-locking it.
    pub fn take_device_key_from_copy(&self, label: &str, value: &str) -> SecretsResult<()> {
        let owner = kdf_labels::device_key_owner(label).ok_or_else(not_the_label)?;
        self.custody.take_owned_root(owner, label, value);
        Ok(())
    }

    /// Delete the platform's entry under a person's device key's `label`, and
    /// nothing else: the platform is asked for nothing, and memory is left as it
    /// was, as [`SealedCustody::clear_on_platform`] deletes a person's other roots.
    /// The store's own error where it refuses the delete; a store that held
    /// nothing under the label answers as its delete does.
    ///
    /// What a seal, an unlock and a repair call once the key a sealed copy seals is
    /// held in memory ([`Self::take_device_key_from_copy`]), so the platform's store
    /// keeps no plaintext of it.
    pub fn clear_device_key_on_platform(&self, label: &str) -> SecretsResult<()> {
        kdf_labels::device_key_owner(label).ok_or_else(not_the_label)?;
        self.custody.platform.delete_secret(label)
    }

    /// Remove a person's device key from its owner's entry in memory and from
    /// the platform's store, dropping an owner it leaves with no roots: the one
    /// removal of the entry, which the general delete refuses. The platform's
    /// store is asked to delete the label only where it holds it, as the
    /// adoption asks, so removing a person whose key memory alone holds, or who
    /// has none, is not an error on a store whose delete of an absent label is
    /// one. The platform's error where it refuses the read or the delete.
    pub fn remove_device_key_root(&self, label: &str) -> SecretsResult<()> {
        let owner = kdf_labels::device_key_owner(label).ok_or_else(not_the_label)?;
        self.custody.drop_owned_root(owner, label);
        if self.custody.platform.get_secret(label)?.map(Zeroizing::new).is_some() {
            self.custody.platform.delete_secret(label)?;
        }
        Ok(())
    }
}

/// A person's device key as custody answers it ([`DeviceKeyCalls::read_device_key_root`]):
/// the text kept under its label, zeroed when it is dropped, and the time custody
/// stops holding it, where memory holds it.
///
/// It gives nothing away: its fields are private, and it has no `Debug`,
/// `Display`, `Clone`, comparison, hash or serialisation, derived or written. It
/// is asked whether it holds a value ([`Self::holds`]), or it is opened, once
/// ([`Self::open_device_key_root`]).
pub struct DeviceKeyRoot {
    text: Root,
    until: Option<i64>,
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
    /// holding it where memory holds it: this root consumed. For the key's one
    /// maker, which makes the key's type from the text.
    pub fn open_device_key_root(self) -> (Zeroizing<String>, Option<i64>) {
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

/// Where [`DeviceKeyCalls::read_device_key_root`] reads a person's device key from
/// when memory custody does not hold it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadsFrom {
    /// Memory alone: the platform's store is not asked, whatever it holds.
    Memory,
    /// Memory, then the platform's store, whose text is answered with no time.
    MemoryThenPlatform,
}

/// The refusal, on a person's device, of a write of an entry not held under an
/// unlock: which kind of entry and whose, and never its value.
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

/// The refusal of a general write, delete, take or clear of a label that reads
/// as a person's device key's. It names no label and no value.
fn held_by_name() -> SecretsError {
    SecretsError::Storage(
        "this entry is kept and removed through custody's own calls for it; a general write, \
         removal, take or clear of it is refused"
            .into(),
    )
}

/// The owner of the root or the sealed copy's other entry `label` names, for
/// [`SealedCustody::take_from_copy`] and [`SealedCustody::clear_on_platform`]:
/// refused for a label that reads as a person's device key's ([`held_by_name`])
/// and for one that is neither.
fn root_not_held_by_name(label: &str) -> SecretsResult<&str> {
    if kdf_labels::reads_as_a_device_key(label) || kdf_labels::reads_as_a_copy_secret(label) {
        return Err(held_by_name());
    }
    kdf_labels::root_owner(label).or_else(|| kdf_labels::copy_entry_owner(label)).ok_or_else(|| {
        SecretsError::Storage(format!(
            "{label} is not an operational root or an entry a sealed copy holds; custody takes and clears those alone"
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
    /// Memory first, then the platform; for a root whose owner has a sealed copy
    /// on this device, memory alone. A sealed copy's entry beside the roots
    /// ([`kdf_labels::copy_entry_owner`]) is read memory first, then the
    /// platform, for every owner.
    ///
    /// The fallthrough is for a person with no sealed copy here: a person who
    /// joined from another device under a build before joins sealed what they
    /// were handed, one whose roots a login with a recovery key wrote here under a build before that
    /// login kept no key, and an install that predates RFC-0053 step 4, whose
    /// roots are in the keychain until a daily credential exists to seal them
    /// under. A device that joins now seals what it was handed, and is a person
    /// with a sealed copy; a login with a recovery key now keeps no key. For a
    /// person with a sealed copy the read answers what memory holds and
    /// `Ok(None)` where it holds none, with the platform's store not asked,
    /// whatever it holds: their roots are opened from the copy alone.
    ///
    /// On a person's device ([`SealedCustody::on_a_persons_device`]) there is no
    /// fallthrough: every label but the device's own is answered from memory, or
    /// `Ok(None)`.
    ///
    /// `Ok(None)` for a label that reads as a person's device key's, with memory
    /// not read and the platform's store not asked: that entry is read by
    /// [`DeviceKeyCalls::read_device_key_root`] alone, and a store that holds
    /// nothing for a label is not an error.
    ///
    /// A label on the device's list, where custody is built over the device's
    /// store, is that store's answer alone: what it holds, or why it is not open.
    ///
    /// `Ok(None)` for a label that reads as a sealed copy's copy secret's however
    /// it is spelled, with no store asked: that entry is read by
    /// [`DeviceKeyCalls::read_copy_secret`] alone.
    fn get_secret(&self, key: &str) -> SecretsResult<Option<String>> {
        if kdf_labels::reads_as_a_copy_secret(key) {
            return Ok(None);
        }
        if let Some(devices) = self.devices_store_for(key) {
            return devices.get_secret(key);
        }
        if kdf_labels::reads_as_a_device_key(key) {
            return Ok(None);
        }
        match kdf_labels::root_owner(key) {
            Some(owner) => self.read_owned_root(owner, key),
            None => match kdf_labels::copy_entry_owner(key) {
                Some(owner) => self.read_copy_entry(owner, key),
                None if self.kept_in_memory_alone(key) => Ok(None),
                None => self.platform.get_secret(key),
            },
        }
    }

    /// A root, or a sealed copy's entry beside the roots, already in memory
    /// stays in memory; everything else is the platform's.
    ///
    /// Note the asymmetry: this does **not** divert every root to memory. Before
    /// a user has a daily credential the keychain is the only durable copy their
    /// data has, so writing a root there is correct — and a seal, which takes the
    /// roots it sealed into memory ([`SealedCustody::take_from_copy`]) and clears
    /// the platform's entries ([`SealedCustody::clear_on_platform`]), is the
    /// deliberate, credential-gated moment that stops being true. The write that
    /// never reaches the platform's store is [`SealedCustody::replace_held`]: it
    /// replaces a root its owner holds in memory, and places nothing anywhere
    /// where they are not held.
    ///
    /// On a person's device ([`SealedCustody::on_a_persons_device`]) no write of
    /// a label but the device's own reaches the platform: one not already in
    /// memory is refused, naming the entry and no value.
    ///
    /// Refused, with an error that names no label and no value, for a label that
    /// reads as a person's device key's, and nothing is written to memory or to
    /// the platform's store: a write that was dropped would read as kept, and
    /// that entry is written by [`DeviceKeyCalls::keep_device_key_root`] alone.
    ///
    /// A label on the device's list, where custody is built over the device's
    /// store, is written there alone. A label that reads as a copy secret's
    /// however it is spelled is refused as a device key's is, and nothing is
    /// written: that entry is kept by [`DeviceKeyCalls::keep_copy_secret`] alone.
    fn set_secret(&self, key: &str, value: &str) -> SecretsResult<()> {
        if kdf_labels::reads_as_a_copy_secret(key) {
            return Err(held_by_name());
        }
        if let Some(devices) = self.devices_store_for(key) {
            return devices.set_secret(key, value);
        }
        if kdf_labels::reads_as_a_device_key(key) {
            return Err(held_by_name());
        }
        match kdf_labels::root_owner(key).or_else(|| kdf_labels::copy_entry_owner(key)) {
            Some(owner) => self.keep_owned_root(owner, key, value),
            None if self.kept_in_memory_alone(key) => Err(not_held_under_an_unlock(key, None)),
            None => self.platform.set_secret(key, value),
        }
    }

    /// Delete from both, so a logout cannot leave a copy in either place.
    ///
    /// Refused, with the error the general write gives, for a label that reads
    /// as a person's device key's however it is spelled, and nothing is removed
    /// from memory or from the platform's store: that entry is removed by
    /// [`DeviceKeyCalls::remove_device_key_root`] alone.
    ///
    /// A label on the device's list, where custody is built over the device's
    /// store, is deleted there alone. A label that reads as a copy secret's
    /// however it is spelled is refused as a device key's is, and nothing is
    /// removed: that entry is removed by [`DeviceKeyCalls::remove_copy_secret`]
    /// alone.
    fn delete_secret(&self, key: &str) -> SecretsResult<()> {
        if kdf_labels::reads_as_a_copy_secret(key) {
            return Err(held_by_name());
        }
        if let Some(devices) = self.devices_store_for(key) {
            return devices.delete_secret(key);
        }
        if kdf_labels::reads_as_a_device_key(key) {
            return Err(held_by_name());
        }
        match kdf_labels::root_owner(key).or_else(|| kdf_labels::copy_entry_owner(key)) {
            Some(owner) => {
                self.drop_owned_root(owner, key);
                self.platform.delete_secret(key)
            }
            None => self.platform.delete_secret(key),
        }
    }
}

#[cfg(test)]
mod tests {
    /// A store beneath custody that says every label it was asked to read or write.
    #[derive(Default)]
    struct Asked {
        inner: crate::MemorySecrets,
        read: std::sync::Mutex<Vec<String>>,
        written: std::sync::Mutex<Vec<String>>,
    }

    impl SecretsStore for Asked {
        fn get_secret(&self, key: &str) -> SecretsResult<Option<String>> {
            self.read.lock().unwrap().push(key.to_string());
            self.inner.get_secret(key)
        }
        fn set_secret(&self, key: &str, value: &str) -> SecretsResult<()> {
            self.written.lock().unwrap().push(key.to_string());
            self.inner.set_secret(key, value)
        }
        fn delete_secret(&self, key: &str) -> SecretsResult<()> {
            self.inner.delete_secret(key)
        }
    }

    /// **On a person's device nothing of a person's falls through**: with every
    /// entry of avery's planted in the store beneath, a read of each finds
    /// nothing and a write of each is refused by name, with the value unsaid and
    /// the store neither read nor written; the device's own entry goes through; an
    /// entry held under an unlock is read and replaced in memory; past the lock it
    /// is refused again; and a delete reaches the store.
    #[test]
    fn on_a_persons_device_an_entry_not_held_is_refused_by_name_and_reads_as_none() {
        let store = Arc::new(Asked::default());
        let (custody, calls) = SealedCustody::on_a_persons_device(store.clone() as Arc<dyn SecretsStore + Send + Sync>);
        let device_key = format!("{}:{}:avery", "kotton", "device_key");
        let device_key = device_key.as_str();
        let theirs = [
            kdf_labels::seed32_keychain_key("avery"),
            kdf_labels::master_secret_keychain_key("avery"),
            kdf_labels::identity_signing_key("avery"),
            kdf_labels::operational_cek("avery"),
            kdf_labels::operational_cek_epoch("avery"),
            kdf_labels::sealed_mount_domain("avery", "photos"),
            "remote.avery.backup".to_string(),
        ];
        for label in theirs.iter().map(String::as_str).chain([device_key]) {
            store.inner.set_secret(label, "planted").unwrap();
        }
        let refused = |answer: SecretsResult<()>, label: &str| {
            let said = answer.expect_err(label).to_string();
            assert!(said.contains("avery") && said.contains("not held under an unlock"), "{label}: {said}");
            assert!(!said.contains("5e5e"), "{label}: the value is said: {said}");
        };
        for label in &theirs {
            assert_eq!(custody.get_secret(label).unwrap(), None, "{label} was read from the store");
            refused(custody.set_secret(label, "5e5e"), label);
        }
        assert!(calls.read_device_key_root(device_key, ReadsFrom::MemoryThenPlatform).unwrap().is_none());
        assert!(!calls.adopt_device_key_root(device_key).unwrap());
        refused(calls.keep_device_key_root(device_key, "5e5e"), device_key);
        assert!(store.read.lock().unwrap().is_empty(), "read: {:?}", store.read.lock().unwrap());
        assert!(store.written.lock().unwrap().is_empty(), "written: {:?}", store.written.lock().unwrap());

        let the_devices = kdf_labels::device_operational_key();
        custody.set_secret(&the_devices, "the machine's").unwrap();
        assert_eq!(custody.get_secret(&the_devices).unwrap().as_deref(), Some("the machine's"));
        assert_eq!(*store.written.lock().unwrap(), [the_devices]);

        let cek = kdf_labels::operational_cek("avery");
        custody.take_from_copy(&cek, "0c").unwrap();
        calls.take_device_key_from_copy(device_key, "0d").unwrap();
        custody.set_secret(&cek, "1c").unwrap();
        calls.keep_device_key_root(device_key, "1d").unwrap();
        assert_eq!(custody.get_secret(&cek).unwrap().as_deref(), Some("1c"));
        assert!(calls.read_device_key_root(device_key, ReadsFrom::Memory).unwrap().unwrap().holds("1d"));
        refused(custody.set_secret(&kdf_labels::identity_signing_key("avery"), "5e5e"), "an entry beside those held");
        assert!(custody.lock_identity("avery"));
        assert_eq!(custody.get_secret(&cek).unwrap(), None, "read past the lock");
        refused(custody.set_secret(&cek, "5e5e"), "past the lock");
        assert_eq!(store.written.lock().unwrap().len(), 1, "written: {:?}", store.written.lock().unwrap());

        custody.delete_secret(&cek).unwrap();
        assert_eq!(store.inner.get_secret(&cek).unwrap(), None, "the delete did not reach the store");
    }

    use super::*;
    use crate::MemorySecrets;

    /// What the daemon's pass does with custody: ask who is ending, then take
    /// each end, one person at a time, and answer whose were taken.
    fn sweep(custody: &SealedCustody, now: i64) -> Vec<String> {
        custody
            .ending(now)
            .into_iter()
            .filter(|id| custody.take_end(id, now))
            .collect()
    }

    fn custody() -> (Arc<dyn SecretsStore + Send + Sync>, SealedCustody) {
        let platform: Arc<dyn SecretsStore + Send + Sync> = Arc::new(MemorySecrets::new());
        let (custody, _calls) = SealedCustody::new(Arc::clone(&platform));
        (platform, custody)
    }

    /// The point of the whole file: once the copy's root is taken and the
    /// platform's entry cleared, the platform holds nothing, and the value is
    /// still readable through the store.
    #[test]
    fn taking_a_root_and_clearing_the_platform_leaves_no_plaintext() {
        let (platform, custody) = custody();
        let label = kdf_labels::master_secret_keychain_key("avery");
        custody.set_secret(&label, "aa".repeat(32).as_str()).unwrap();
        assert!(
            platform.get_secret(&label).unwrap().is_some(),
            "precondition: it starts in the platform store"
        );

        custody.take_from_copy(&label, &"aa".repeat(32)).unwrap();
        custody.clear_on_platform(&label).unwrap();

        assert_eq!(
            platform.get_secret(&label).unwrap(),
            None,
            "the platform must hold no plaintext root after the clear"
        );
        assert_eq!(
            custody.get_secret(&label).unwrap(),
            Some("aa".repeat(32)),
            "and the daemon must still be able to use it"
        );
    }

    /// Non-roots must keep flowing to the platform: the daemon needs some of
    /// them (a CEK epoch, a device fingerprint) before anyone has unlocked, so
    /// over-classifying would break cold start rather than harden it.
    #[test]
    fn non_roots_are_left_with_the_platform() {
        let (platform, custody) = custody();
        let label = kdf_labels::sealed_mount_domain("avery", "photos");
        custody.set_secret(&label, "7").unwrap();
        assert_eq!(platform.get_secret(&label).unwrap(), Some("7".into()));
        assert!(custody.take_from_copy(&label, "7").is_err(), "not a root");
        assert!(custody.clear_on_platform(&label).is_err(), "not a root");
        assert_eq!(platform.get_secret(&label).unwrap(), Some("7".into()), "and nothing was cleared");
    }

    /// An install that predates this layer keeps working: its roots are in the
    /// keychain and read straight through until a credential exists.
    #[test]
    fn a_root_still_in_the_platform_reads_through() {
        let (platform, custody) = custody();
        let label = kdf_labels::operational_cek("avery");
        platform.set_secret(&label, "bb".repeat(32).as_str()).unwrap();
        assert_eq!(custody.get_secret(&label).unwrap(), Some("bb".repeat(32)));
        assert!(!custody.is_unlocked(), "reading through is not being unlocked");
    }

    /// Once taken into memory, a root never leaks back to the platform on
    /// rewrite — a CEK rotation must not undo the take.
    #[test]
    fn rewriting_a_taken_root_stays_in_memory() {
        let (platform, custody) = custody();
        let label = kdf_labels::operational_cek("avery");
        custody.take_from_copy(&label, "cc".repeat(32).as_str()).unwrap();

        custody.set_secret(&label, "dd".repeat(32).as_str()).unwrap();

        assert_eq!(custody.get_secret(&label).unwrap(), Some("dd".repeat(32)));
        assert_eq!(
            platform.get_secret(&label).unwrap(),
            None,
            "a rotation must not write the new root back to the keychain"
        );
    }

    // ── RFC-0056 R4: one identity's keys per compromise domain ──────────────

    /// Take a root into memory for `user`, as an unlock takes it from the copy, and
    /// return its label.
    fn adopt_for(custody: &SealedCustody, user: &str, byte: &str) -> String {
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
        let (_platform, custody) = custody();
        let avery = adopt_for(&custody, "avery", "aa");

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
        let (_platform, custody) = custody();
        let avery = adopt_for(&custody, "avery", "aa");
        let sam = adopt_for(&custody, "sam", "bb");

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
        let (_platform, custody) = custody();
        let avery = adopt_for(&custody, "avery", "aa");
        let sam = adopt_for(&custody, "sam", "bb");

        assert_ne!(avery, sam);
        assert_eq!(custody.get_secret(&avery).unwrap(), Some("aa".repeat(32)));
        assert_eq!(custody.get_secret(&sam).unwrap(), Some("bb".repeat(32)));
    }

    /// Locking an identity that holds nothing is not an error, and does not
    /// disturb anyone — `kotton lock` on an already-locked identity is routine.
    #[test]
    fn locking_an_absent_identity_is_harmless() {
        let (_platform, custody) = custody();
        let sam = adopt_for(&custody, "sam", "bb");

        assert!(!custody.lock_identity("avery"));
        assert_eq!(custody.get_secret(&sam).unwrap(), Some("bb".repeat(32)));
    }

    /// Deleting the last root of an identity must not leave the person present
    /// with an empty set, or `is_unlocked_for` would say they are unlocked
    /// while holding nothing.
    #[test]
    fn removing_the_last_root_removes_the_identity() {
        let (_platform, custody) = custody();
        let avery = adopt_for(&custody, "avery", "aa");

        custody.delete_secret(&avery).unwrap();

        assert!(!custody.is_unlocked_for("avery"));
        assert!(!custody.is_unlocked());
    }

    /// The named removal of a person's device key, their last root, removes them
    /// as the general delete of a last root does.
    #[test]
    fn removing_the_last_root_by_the_named_removal_removes_the_identity() {
        let (_platform, custody, calls) = custody_and_calls();
        let key = device_key("avery");
        calls.keep_device_key_root(&key, &"a1".repeat(32)).unwrap();
        assert!(calls.adopt_device_key_root(&key).unwrap());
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
        let (_platform, custody, calls) = custody_and_calls();
        let key = device_key("avery");
        let kept = format!("0{}f", "ab".repeat(31));
        calls.keep_device_key_root(&key, &kept).unwrap();
        assert!(calls.adopt_device_key_root(&key).unwrap());
        let until = custody.open_until("avery");

        let root = calls.read_device_key_root(&key, ReadsFrom::Memory).unwrap().expect("held");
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
        assert_eq!(time, until);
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

    /// **Custody itself has no call for the entry.** The handle `new` answers
    /// reads, keeps, adopts and removes it; custody's own general calls act on
    /// none of it. That custody has no method of those names is held by the
    /// `compile_fail` example in this module's doc, which builds where it has.
    #[test]
    fn custody_itself_has_no_call_for_the_entry() {
        let (platform, custody, calls) = custody_and_calls();
        let key = device_key("avery");
        calls.keep_device_key_root(&key, &"a1".repeat(32)).unwrap();
        assert!(calls.adopt_device_key_root(&key).unwrap());
        assert!(custody.get_secret(&key).unwrap().is_none());
        assert!(custody.held(&key).is_none());
        assert!(custody.set_secret(&key, &"a2".repeat(32)).is_err());
        assert!(custody.delete_secret(&key).is_err());
        let until = custody.open_until("avery");
        assert!(reads(calls.read_device_key_root(&key, ReadsFrom::Memory).unwrap(), &"a1".repeat(32), until));
        calls.remove_device_key_root(&key).unwrap();
        assert!(calls.read_device_key_root(&key, ReadsFrom::MemoryThenPlatform).unwrap().is_none());
        assert_eq!(platform.get_secret(&key).unwrap(), None);
    }

    /// Locking drops the roots, which is what a daemon restart does implicitly.
    #[test]
    fn locking_drops_taken_roots() {
        let (_platform, custody) = custody();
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

    /// Clearing an entry the platform does not hold is not an error, and holds
    /// nothing in memory.
    #[test]
    fn clearing_an_absent_root_is_not_an_error_and_holds_nothing() {
        let (_platform, custody) = custody();
        let label = kdf_labels::master_secret_keychain_key("nobody");
        custody.clear_on_platform(&label).unwrap();
        assert!(!custody.is_unlocked_for("nobody"));
    }

    /// Logout must not leave a copy behind in either place.
    #[test]
    fn deleting_clears_both_layers() {
        let (platform, custody) = custody();
        let label = kdf_labels::master_secret_keychain_key("avery");
        custody.take_from_copy(&label, "ff".repeat(32).as_str()).unwrap();
        // Put a stray platform copy back to prove delete reaches both.
        platform.set_secret(&label, "ff".repeat(32).as_str()).unwrap();

        custody.delete_secret(&label).unwrap();

        assert_eq!(custody.get_secret(&label).unwrap(), None);
        assert_eq!(platform.get_secret(&label).unwrap(), None);
    }

    // ── The window (TASK-unlock-never-ends-and-nothing-reports-it) ──────────

    /// Taking a root from the copy is what opens custody, so it is what arms the
    /// deadline.
    /// A root in memory with no end was the defect; this is the invariant.
    #[test]
    fn taking_a_root_arms_a_deadline() {
        let (_platform, custody) = custody();
        let before = now_secs();
        adopt_for(&custody, "avery", "aa");

        let until = custody.open_until("avery").expect("open");
        assert!(
            until >= before + DEFAULT_WINDOW_SECS && until <= now_secs() + DEFAULT_WINDOW_SECS,
            "the default window is armed from the moment of the take"
        );
        assert_eq!(custody.open_until("sam"), None, "nothing held, nothing open");
    }

    /// The headline: past its deadline an identity reads as locked, its roots
    /// are gone from memory, and — the half that would be theatre without it —
    /// nothing has fallen back to the platform store.
    #[test]
    fn an_expired_identity_reads_as_locked_and_holds_nothing() {
        let (platform, custody) = custody();
        let avery = adopt_for(&custody, "avery", "aa");
        let sam = adopt_for(&custody, "sam", "bb");

        assert!(custody.set_open_until("avery", now_secs() - 1));

        assert!(!custody.is_unlocked_for("avery"));
        assert_eq!(custody.open_until("avery"), None);
        assert_eq!(custody.get_secret(&avery).unwrap(), None, "the root is not readable");
        assert_eq!(platform.get_secret(&avery).unwrap(), None, "and not in the keychain");
        assert!(custody.is_unlocked_for("sam"), "one person's window closing is not the other's");
        assert_eq!(custody.get_secret(&sam).unwrap(), Some("bb".repeat(32)));
    }

    /// A fresh credential re-arms the window; using the roots does not. This
    /// is the absolute-not-sliding rule, and it is the difference between a
    /// bound and a bound an attacker holding the token can keep pushing out.
    #[test]
    fn reads_do_not_extend_the_window_and_a_credential_does() {
        let (_platform, custody) = custody();
        let avery = adopt_for(&custody, "avery", "aa");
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
        let (_platform, custody) = custody();
        adopt_for(&custody, "avery", "aa");
        adopt_for(&custody, "sam", "bb");
        let now = now_secs();
        assert!(custody.set_open_until("avery", now - 1));

        let closed = sweep(&custody, now);

        assert_eq!(closed, vec!["avery".to_string()]);
        assert!(!custody.is_unlocked_for("avery"));
        assert!(custody.is_unlocked_for("sam"));
        assert!(sweep(&custody, now).is_empty(), "nothing left to close");
    }

    /// Adopt avery's root, move her deadline into the past, and return the
    /// label and the `now` the deadline is past.
    fn avery_past_her_deadline(custody: &SealedCustody) -> (String, i64) {
        let avery = adopt_for(custody, "avery", "aa");
        let now = now_secs();
        assert!(custody.set_open_until("avery", now - 1));
        (avery, now)
    }

    /// An end a read meets first is the sweep's to name, once — for each read
    /// that applies the deadline.
    #[test]
    fn an_end_met_by_get_secret_is_named_by_the_next_sweep_once() {
        let (_platform, custody) = custody();
        let (avery, now) = avery_past_her_deadline(&custody);

        assert_eq!(custody.get_secret(&avery).unwrap(), None, "the read meets the deadline");

        assert_eq!(sweep(&custody, now), vec!["avery".to_string()]);
        assert!(sweep(&custody, now).is_empty(), "named once");
    }

    #[test]
    fn an_end_met_by_set_secret_is_named_by_the_next_sweep_once() {
        let (_platform, custody) = custody();
        let (avery, now) = avery_past_her_deadline(&custody);

        custody.set_secret(&avery, "ab".repeat(32).as_str()).unwrap();

        assert_eq!(sweep(&custody, now), vec!["avery".to_string()]);
        assert!(sweep(&custody, now).is_empty(), "named once");
    }

    #[test]
    fn an_end_met_by_open_until_is_named_by_the_next_sweep_once() {
        let (_platform, custody) = custody();
        let (_avery, now) = avery_past_her_deadline(&custody);

        assert_eq!(custody.open_until("avery"), None, "the readout meets the deadline");

        assert_eq!(sweep(&custody, now), vec!["avery".to_string()]);
        assert!(sweep(&custody, now).is_empty(), "named once");
    }

    /// The second read finds nothing held and records nothing: one end, one name.
    #[test]
    fn two_reads_past_the_deadline_are_one_end() {
        let (_platform, custody) = custody();
        let (avery, now) = avery_past_her_deadline(&custody);

        custody.get_secret(&avery).unwrap();
        assert_eq!(custody.open_until("avery"), None);

        assert_eq!(sweep(&custody, now), vec!["avery".to_string()]);
    }

    /// A lock on request takes an end a read met as it takes a held identity,
    /// so the caller closes it and the sweep does not name it again.
    #[test]
    fn a_lock_on_request_takes_an_end_a_read_met() {
        let (_platform, custody) = custody();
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
        let (_platform, custody) = custody();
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
        let (_platform, custody) = custody();
        let (avery, now) = avery_past_her_deadline(&custody);
        let sam = adopt_for(&custody, "sam", "bb");
        custody.get_secret(&avery).unwrap();

        assert_eq!(sweep(&custody, now), vec!["avery".to_string()]);
        assert_eq!(custody.get_secret(&sam).unwrap(), Some("bb".repeat(32)));
        assert!(!custody.lock_identity("nobody"));
    }

    /// Once expired, a root written through the store lands with the platform,
    /// as it would for someone who never unlocked — and the unlock that follows
    /// takes the copy's root into memory under a fresh window and clears the
    /// platform's entry.
    #[test]
    fn an_expired_identity_is_reopened_by_the_unlock_path() {
        let (platform, custody) = custody();
        let avery = adopt_for(&custody, "avery", "aa");
        assert!(custody.set_open_until("avery", now_secs() - 1));

        custody.set_secret(&avery, "aa".repeat(32).as_str()).unwrap();
        assert!(
            platform.get_secret(&avery).unwrap().is_some(),
            "an expired identity is not held, so the write went to the platform"
        );
        // `unlock_with_pin`: the copy's root taken, the platform's entry cleared.
        custody.take_from_copy(&avery, &"aa".repeat(32)).unwrap();
        custody.clear_on_platform(&avery).unwrap();

        assert!(custody.is_unlocked_for("avery"));
        assert_eq!(platform.get_secret(&avery).unwrap(), None);
        assert!(custody.open_until("avery").unwrap() > now_secs());
    }

    // ── A held root and its end, read together ──────────────────────────────

    /// The root and the deadline it is held until, in one answer.
    #[test]
    fn held_answers_the_root_and_its_deadline_together() {
        let (_platform, custody) = custody();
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

    /// Past the deadline nothing is answered, though the platform's store holds
    /// the label — a platform that refused the delete — and the sweep then names
    /// the person.
    #[test]
    fn held_past_the_deadline_answers_nothing_and_the_sweep_names_the_person() {
        let (platform, custody) = custody();
        let label = kdf_labels::identity_signing_key("avery");
        custody.take_from_copy(&label, "d1".repeat(32).as_str()).unwrap();
        platform.set_secret(&label, "d1".repeat(32).as_str()).unwrap();
        let now = now_secs();
        assert!(custody.set_open_until("avery", now - 1));

        assert_eq!(custody.held(&label), None);
        assert_eq!(
            custody.get_secret(&label).unwrap(),
            Some("d1".repeat(32)),
            "precondition: a read through the store falls through to the platform's copy"
        );
        assert_eq!(custody.held(&label), None, "and held still answers nothing");
        assert_eq!(sweep(&custody, now), vec!["avery".to_string()]);
    }

    /// An end a read met is pending; the person unlocks again; `held` answers
    /// the root and the deadline the new unlock gave, and the earlier end
    /// answers nothing for it.
    #[test]
    fn held_after_a_pending_end_and_a_new_unlock_answers_the_new_root_and_deadline() {
        let (_platform, custody) = custody();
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
        let (_platform, custody) = custody();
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
        let (_platform, custody) = custody();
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
        let (_platform, custody) = custody();
        let (_avery, now) = avery_past_her_deadline(&custody);
        adopt_for(&custody, "sam", "bb");
        assert!(custody.set_open_until("sam", now - 1));
        assert_eq!(custody.ending(now), vec!["avery".to_string(), "sam".to_string()]);

        assert!(custody.take_end("avery", now), "avery's end is taken");
        assert_eq!(custody.ending(now), vec!["sam".to_string()], "sam's is still to be answered");
        assert!(custody.take_end("sam", now), "and is taken in turn");
        assert!(custody.ending(now).is_empty());

        // Lee: a read meets her end, she unlocks again, and she is open.
        let lee = adopt_for(&custody, "lee", "cc");
        assert!(custody.set_open_until("lee", now - 1));
        assert_eq!(custody.get_secret(&lee).unwrap(), None, "the read meets her end");
        custody.take_from_copy(&lee, "cc".repeat(32).as_str()).unwrap();
        let now = now_secs();
        assert!(!custody.take_end("lee", now), "a person held and open has no end to take");
        assert!(custody.is_unlocked_for("lee"), "and stays open");
        assert!(custody.ending(now).is_empty(), "her earlier end is not named after");
        assert!(!custody.ended.lock().unwrap().iter().any(|id| id == "lee"), "nor kept for a later pass");
    }

    /// Nothing held: `held` never asks the platform, which holds the label.
    #[test]
    fn held_never_reads_the_platform() {
        let (platform, custody) = custody();
        let label = kdf_labels::identity_signing_key("avery");
        platform.set_secret(&label, "d1".repeat(32).as_str()).unwrap();
        assert_eq!(custody.held(&label), None);
    }

    // ── A person's device key, held by name ─────────────────────────────────

    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    /// The label a person's device key is kept under, put together from its
    /// parts: this crate spells no such label whole.
    fn device_key(owner: &str) -> String {
        format!("{}:{}:{owner}", "kotton", "device_key")
    }

    /// The platform's store: a general store for every label, counting the
    /// reads and writes it is asked, recording its deletes, unable to answer a
    /// read while `fail` is set and refusing every delete while `refuse_delete`
    /// is.
    #[derive(Default)]
    struct Counted {
        inner: MemorySecrets,
        reads: AtomicUsize,
        writes: AtomicUsize,
        deleted: Mutex<Vec<String>>,
        fail: AtomicBool,
        refuse_delete: AtomicBool,
    }
    impl Counted {
        fn reads(&self) -> usize {
            self.reads.load(Ordering::SeqCst)
        }
    }
    impl SecretsStore for Counted {
        fn get_secret(&self, key: &str) -> SecretsResult<Option<String>> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            if self.fail.load(Ordering::SeqCst) {
                return Err(SecretsError::Storage("the keychain cannot answer".into()));
            }
            self.inner.get_secret(key)
        }
        fn set_secret(&self, key: &str, value: &str) -> SecretsResult<()> {
            self.writes.fetch_add(1, Ordering::SeqCst);
            self.inner.set_secret(key, value)
        }
        fn delete_secret(&self, key: &str) -> SecretsResult<()> {
            if self.refuse_delete.load(Ordering::SeqCst) {
                return Err(SecretsError::Storage("the keychain will not let go".into()));
            }
            self.deleted.lock().unwrap().push(key.to_string());
            self.inner.delete_secret(key)
        }
    }

    /// A platform whose delete of a label it does not hold is an error, as the
    /// operating system's keychain answers one; [`MemorySecrets`] answers it as
    /// nothing done.
    #[derive(Default)]
    struct AbsentIsAnError {
        inner: MemorySecrets,
    }
    impl SecretsStore for AbsentIsAnError {
        fn get_secret(&self, key: &str) -> SecretsResult<Option<String>> {
            self.inner.get_secret(key)
        }
        fn set_secret(&self, key: &str, value: &str) -> SecretsResult<()> {
            self.inner.set_secret(key, value)
        }
        fn delete_secret(&self, key: &str) -> SecretsResult<()> {
            if self.inner.get_secret(key)?.is_none() {
                return Err(SecretsError::Storage("no entry under that label".into()));
            }
            self.inner.delete_secret(key)
        }
    }

    /// **The named removal asks the platform to delete only what it holds.** On a
    /// platform whose delete of an absent label is an error, removing a person
    /// whose key memory alone holds (the adoption took the platform's copy), and
    /// removing a person with no key, each succeed; a key the platform still
    /// holds is deleted from it.
    #[test]
    fn the_named_removal_asks_the_platform_to_delete_only_what_it_holds() {
        let platform = Arc::new(AbsentIsAnError::default());
        let (custody, calls) = SealedCustody::new(platform.clone() as Arc<dyn SecretsStore + Send + Sync>);

        let avery = device_key("avery");
        calls.keep_device_key_root(&avery, &"a1".repeat(32)).unwrap();
        assert!(calls.adopt_device_key_root(&avery).unwrap());
        assert_eq!(platform.get_secret(&avery).unwrap(), None, "the premise: memory alone holds it");
        calls.remove_device_key_root(&avery).expect("a key memory alone holds is removed");
        assert!(!custody.is_unlocked_for("avery"));

        calls.remove_device_key_root(&device_key("blake")).expect("a person with no key is removed");

        let sam = device_key("sam");
        calls.keep_device_key_root(&sam, &"b2".repeat(32)).unwrap();
        assert!(platform.get_secret(&sam).unwrap().is_some(), "the premise: the platform holds it");
        calls.remove_device_key_root(&sam).unwrap();
        assert_eq!(platform.get_secret(&sam).unwrap(), None, "a key the platform held is deleted from it");
    }

    /// [`custody`], over a platform that counts its reads, with the handle that
    /// alone reaches a person's device key in it.
    fn counted() -> (Arc<Counted>, SealedCustody, DeviceKeyCalls) {
        let platform = Arc::new(Counted::default());
        let (custody, calls) = SealedCustody::new(platform.clone() as Arc<dyn SecretsStore + Send + Sync>);
        (platform, custody, calls)
    }

    /// Whether `root` is the text `text` with the time `until`: the text asked of
    /// the root by [`DeviceKeyRoot::holds`], and never read out of it.
    fn reads(root: Option<DeviceKeyRoot>, text: &str, until: Option<i64>) -> bool {
        root.is_some_and(|root| root.holds(text) && root.until == until)
    }

    /// Avery's device key kept and adopted into memory, and sam's kept by the
    /// platform alone. Returns the two labels.
    fn avery_held_and_sam_kept(platform: &Counted, calls: &DeviceKeyCalls) -> (String, String) {
        let avery = device_key("avery");
        calls.keep_device_key_root(&avery, &"a1".repeat(32)).unwrap();
        assert!(calls.adopt_device_key_root(&avery).unwrap(), "precondition: adopted from the platform");
        let sam = device_key("sam");
        platform.set_secret(&sam, &"b1".repeat(32)).unwrap();
        (avery, sam)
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

    /// **The general reads answer nothing for a device key's label**, from memory
    /// or the platform, and ask neither; the named read answers both.
    #[test]
    fn a_general_read_answers_nothing_for_a_device_keys_label() {
        let (platform, custody, calls) = counted();
        let (avery, sam) = avery_held_and_sam_kept(&platform, &calls);

        let asked = platform.reads();
        assert_eq!(custody.get_secret(&avery).unwrap(), None, "avery's, held in memory");
        assert_eq!(platform.reads(), asked, "the platform was asked nothing");
        assert_eq!(custody.held(&avery), None, "avery's, held in memory");
        assert_eq!(custody.get_secret(&sam).unwrap(), None, "sam's, kept by the platform");
        assert_eq!(custody.held(&sam), None, "sam's, kept by the platform");
        assert_eq!(platform.reads(), asked, "the platform was asked nothing");

        let until = custody.open_until("avery").unwrap();
        assert!(reads(calls.read_device_key_root(&avery, ReadsFrom::Memory).unwrap(), &"a1".repeat(32), Some(until)));
        assert!(reads(calls.read_device_key_root(&sam, ReadsFrom::MemoryThenPlatform).unwrap(), &"b1".repeat(32), None));
    }

    /// **A general write, a take and a clear of a device key's label are
    /// refused**, with an error that names no label and no value, and memory and
    /// the platform hold what they held.
    #[test]
    fn a_general_write_a_take_and_a_clear_of_a_device_keys_label_are_refused() {
        let (platform, custody, calls) = counted();
        let (avery, sam) = avery_held_and_sam_kept(&platform, &calls);
        let value = "ee".repeat(32);

        for (label, owner) in [(&avery, "avery"), (&sam, "sam")] {
            let write = custody.set_secret(label, &value);
            assert!(write.is_err(), "the general write of {owner}'s is refused");
            names_nothing(&write.unwrap_err(), label, owner, &value);
            let take = custody.take_from_copy(label, &value);
            assert!(take.is_err(), "the take of {owner}'s is refused");
            names_nothing(&take.unwrap_err(), label, owner, &value);
            let clear = custody.clear_on_platform(label);
            assert!(clear.is_err(), "the clear of {owner}'s is refused");
            names_nothing(&clear.unwrap_err(), label, owner, &value);
        }

        let until = custody.open_until("avery").unwrap();
        assert!(reads(calls.read_device_key_root(&avery, ReadsFrom::Memory).unwrap(), &"a1".repeat(32), Some(until)), "memory holds avery's as it did");
        assert_eq!(platform.inner.get_secret(&avery).unwrap(), None, "and the platform none of hers");
        assert!(calls.read_device_key_root(&sam, ReadsFrom::Memory).unwrap().is_none(), "sam's was not adopted");
        assert_eq!(platform.inner.get_secret(&sam).unwrap(), Some("b1".repeat(32)), "and the platform holds it");
        assert!(!custody.is_unlocked_for("sam"));
    }

    /// **The general delete of a device key's label is refused, and the named
    /// removal removes it from both.** For each spelling of avery's label, sam's
    /// and the label as made, the general delete is an error that names nothing,
    /// and memory and the platform's store hold what they held. The handle's
    /// removal of the label as made leaves neither holding it, and of any other
    /// spelling is an error that removes nothing.
    #[test]
    fn a_general_delete_of_a_device_keys_label_is_refused_and_the_named_removal_removes_it_from_both() {
        let (platform, custody, calls) = counted();
        let (avery, sam) = avery_held_and_sam_kept(&platform, &calls);
        // A stray platform copy, to show the removal reaches both.
        platform.set_secret(&avery, &"a1".repeat(32)).unwrap();
        let until = custody.open_until("avery");
        platform.deleted.lock().unwrap().clear();

        for label in spellings("avery").iter().chain([&avery, &sam]) {
            platform.inner.set_secret(label, &"c1".repeat(32)).ok();
            let refused = custody.delete_secret(label);
            names_nothing(&refused.expect_err("the general delete is refused"), label, "avery", &"a1".repeat(32));
            if kdf_labels::device_key_owner(label).is_none() {
                assert!(calls.remove_device_key_root(label).is_err(), "not the label as made: {label:?}");
            }
            assert_eq!(platform.inner.get_secret(label).unwrap(), Some("c1".repeat(32)), "the platform holds it: {label:?}");
        }
        assert!(platform.deleted.lock().unwrap().is_empty(), "the platform was asked to delete nothing");
        assert!(reads(calls.read_device_key_root(&avery, ReadsFrom::Memory).unwrap(), &"a1".repeat(32), until), "memory holds avery's as it did");

        calls.remove_device_key_root(&avery).unwrap();
        calls.remove_device_key_root(&sam).unwrap();
        for label in [&avery, &sam] {
            assert!(calls.read_device_key_root(label, ReadsFrom::MemoryThenPlatform).unwrap().is_none());
            assert_eq!(platform.inner.get_secret(label).unwrap(), None);
        }
        assert!(!custody.is_unlocked_for("avery"), "her only root is gone");
    }

    /// **A label spelled another way is held the same**: for each spelling, the
    /// general read answers nothing with the platform not asked, though the
    /// platform holds the spelling; the general write, the take and the clear refuse; and
    /// each named call refuses it as not the label, where it is not the label of
    /// a person's device key as made: every spelling but the one whose text is
    /// the label.
    #[test]
    fn a_label_spelled_another_way_is_held_the_same() {
        let (platform, custody, calls) = counted();
        let (avery, _) = avery_held_and_sam_kept(&platform, &calls);
        let value = "ee".repeat(32);

        let mut taken_as_made = Vec::new();
        for spelled in spellings("avery") {
            platform.set_secret(&spelled, &"c1".repeat(32)).unwrap();
            let asked = platform.reads();
            assert_eq!(custody.get_secret(&spelled).unwrap(), None, "{spelled:?}");
            assert_eq!(custody.held(&spelled), None, "{spelled:?}");
            assert_eq!(platform.reads(), asked, "the platform was not asked: {spelled:?}");
            assert!(custody.set_secret(&spelled, &value).is_err(), "{spelled:?}");
            assert!(custody.take_from_copy(&spelled, &value).is_err(), "{spelled:?}");
            assert!(custody.clear_on_platform(&spelled).is_err(), "{spelled:?}");

            if kdf_labels::device_key_owner(&spelled).is_some() {
                taken_as_made.push(spelled);
                continue;
            }
            for from in [ReadsFrom::Memory, ReadsFrom::MemoryThenPlatform] {
                assert!(calls.read_device_key_root(&spelled, from).is_err(), "{spelled:?}");
            }
            assert!(calls.keep_device_key_root(&spelled, &value).is_err(), "{spelled:?}");
            assert!(calls.adopt_device_key_root(&spelled).is_err(), "{spelled:?}");
            assert_eq!(platform.inner.get_secret(&spelled).unwrap(), Some("c1".repeat(32)), "{spelled:?}");
        }
        // Taken as made: the label put together from parts, whose text is the
        // label, and no other spelling.
        assert_eq!(taken_as_made, vec![avery.clone()]);

        let until = custody.open_until("avery").unwrap();
        assert!(reads(calls.read_device_key_root(&avery, ReadsFrom::Memory).unwrap(), &"a1".repeat(32), Some(until)), "memory holds avery's as it did");
    }

    /// **The named read answers memory with its time, and the platform only where
    /// asked.**
    #[test]
    fn the_named_read_answers_memory_with_its_time_and_the_platform_only_where_asked() {
        let (platform, custody, calls) = counted();
        let (avery, sam) = avery_held_and_sam_kept(&platform, &calls);
        let until = now_secs() + 600;
        assert!(custody.set_open_until("avery", until));

        assert!(reads(calls.read_device_key_root(&avery, ReadsFrom::Memory).unwrap(), &"a1".repeat(32), Some(until)), "memory, with the owner's deadline");

        let asked = platform.reads();
        assert!(calls.read_device_key_root(&sam, ReadsFrom::Memory).unwrap().is_none(), "memory alone, though the platform holds a copy");
        assert_eq!(platform.reads(), asked, "and the platform was asked nothing");
        assert!(reads(calls.read_device_key_root(&sam, ReadsFrom::MemoryThenPlatform).unwrap(), &"b1".repeat(32), None), "the platform's, with no time");

        // Past the deadline, with a platform copy beside it: nothing from memory.
        platform.set_secret(&avery, &"a1".repeat(32)).unwrap();
        assert!(custody.set_open_until("avery", now_secs() - 1));
        assert!(calls.read_device_key_root(&avery, ReadsFrom::Memory).unwrap().is_none());

        platform.fail.store(true, Ordering::SeqCst);
        assert!(
            calls.read_device_key_root(&sam, ReadsFrom::MemoryThenPlatform).is_err(),
            "a platform that cannot answer is an error, not no key"
        );
    }

    /// The named calls take a person's device key's label and refuse the label of
    /// each other root and the machine's own key, writing nothing.
    #[test]
    fn the_named_calls_take_a_device_keys_label_and_no_other() {
        let (platform, custody, calls) = counted();
        for label in [
            kdf_labels::seed32_keychain_key("avery"),
            kdf_labels::identity_signing_key("avery"),
            kdf_labels::master_secret_keychain_key("avery"),
            kdf_labels::operational_cek("avery"),
            kdf_labels::device_operational_key(),
        ] {
            for from in [ReadsFrom::Memory, ReadsFrom::MemoryThenPlatform] {
                assert!(calls.read_device_key_root(&label, from).is_err(), "{label}");
            }
            assert!(calls.keep_device_key_root(&label, &"ee".repeat(32)).is_err(), "{label}");
            assert!(calls.adopt_device_key_root(&label).is_err(), "{label}");
            assert_eq!(platform.inner.get_secret(&label).unwrap(), None, "nothing written: {label}");
        }
        assert!(!custody.is_unlocked());
    }

    /// The named write replaces the key in memory where its owner is held and
    /// memory holds it, and writes it to the platform's store otherwise.
    #[test]
    fn a_named_write_replaces_in_memory_where_held_and_is_the_platforms_otherwise() {
        let (platform, custody, calls) = counted();
        let avery = device_key("avery");

        calls.keep_device_key_root(&avery, &"a1".repeat(32)).unwrap();
        assert_eq!(platform.inner.get_secret(&avery).unwrap(), Some("a1".repeat(32)), "not held: the platform's");

        calls.adopt_device_key_root(&avery).unwrap();
        calls.keep_device_key_root(&avery, &"a2".repeat(32)).unwrap();
        assert_eq!(platform.inner.get_secret(&avery).unwrap(), None, "held: not written back");
        let until = custody.open_until("avery");
        assert!(reads(calls.read_device_key_root(&avery, ReadsFrom::Memory).unwrap(), &"a2".repeat(32), until), "replaced in memory");

        // Sam is held, by another root, and memory does not hold his key.
        let sam = device_key("sam");
        adopt_for(&custody, "sam", "bb");
        calls.keep_device_key_root(&sam, &"b1".repeat(32)).unwrap();
        assert_eq!(platform.inner.get_secret(&sam).unwrap(), Some("b1".repeat(32)), "the platform's");
        assert!(calls.read_device_key_root(&sam, ReadsFrom::Memory).unwrap().is_none());
    }

    /// The named adoption holds the key in memory under its owner's window,
    /// opened with the default where none is, and removes the platform's copy.
    #[test]
    fn a_named_adoption_holds_the_key_and_removes_the_platforms_copy() {
        let (platform, custody, calls) = counted();
        let avery = device_key("avery");
        assert!(!calls.adopt_device_key_root(&avery).unwrap(), "nothing to adopt");
        assert!(!custody.is_unlocked_for("avery"));

        calls.keep_device_key_root(&avery, &"a1".repeat(32)).unwrap();
        let before = now_secs();
        assert!(calls.adopt_device_key_root(&avery).unwrap(), "a platform copy removed");

        assert_eq!(platform.inner.get_secret(&avery).unwrap(), None);
        let until = custody.open_until("avery").unwrap();
        assert!(until >= before + DEFAULT_WINDOW_SECS && until <= now_secs() + DEFAULT_WINDOW_SECS);
        assert!(reads(calls.read_device_key_root(&avery, ReadsFrom::Memory).unwrap(), &"a1".repeat(32), Some(until)));
    }

    /// **The named take holds a sealed copy's key in memory and asks no store.** Taken for a
    /// person not held, the key is held under the default window; taken again for a person held,
    /// it is replaced under their deadline. The platform's store, which holds another value under
    /// the label, is read for nothing, written under nothing and keeps its value, which the clear
    /// then deletes, reading nothing and leaving memory as it was.
    #[test]
    fn a_named_take_holds_the_key_and_asks_no_store_and_the_clear_deletes_alone() {
        let (platform, custody, calls) = counted();
        let avery = device_key("avery");
        platform.inner.set_secret(&avery, &"0f".repeat(32)).unwrap();

        let before = now_secs();
        calls.take_device_key_from_copy(&avery, &"a1".repeat(32)).unwrap();
        let until = custody.open_until("avery").unwrap();
        assert!(until >= before + DEFAULT_WINDOW_SECS && until <= now_secs() + DEFAULT_WINDOW_SECS);
        assert!(custody.set_open_until("avery", until - 60));
        calls.take_device_key_from_copy(&avery, &"a2".repeat(32)).unwrap();

        assert_eq!((platform.reads(), platform.writes.load(Ordering::SeqCst)), (0, 0), "no store was asked");
        assert!(platform.deleted.lock().unwrap().is_empty(), "nor told to delete");
        assert_eq!(platform.inner.get_secret(&avery).unwrap(), Some("0f".repeat(32)), "the platform's value is its own");
        assert!(reads(calls.read_device_key_root(&avery, ReadsFrom::Memory).unwrap(), &"a2".repeat(32), Some(until - 60)));

        calls.clear_device_key_on_platform(&avery).unwrap();
        assert_eq!(platform.reads(), 0, "the clear reads nothing");
        assert_eq!(*platform.deleted.lock().unwrap(), vec![avery.clone()]);
        assert_eq!(platform.inner.get_secret(&avery).unwrap(), None);
        assert!(reads(calls.read_device_key_root(&avery, ReadsFrom::Memory).unwrap(), &"a2".repeat(32), Some(until - 60)), "memory as it was");

        for label in [kdf_labels::identity_signing_key("avery"), kdf_labels::device_operational_key()] {
            assert!(calls.take_device_key_from_copy(&label, &"ee".repeat(32)).is_err(), "{label}");
            assert!(calls.clear_device_key_on_platform(&label).is_err(), "{label}");
            assert!(custody.held(&label).is_none(), "nothing taken: {label}");
        }
        assert_eq!(platform.deleted.lock().unwrap().len(), 1, "nothing else deleted");
    }

    /// Avery's device key adopted, then her deadline past as
    /// [`avery_past_her_deadline`] leaves it. Returns the key's label and `now`.
    fn avery_and_her_key_past_her_deadline(custody: &SealedCustody, calls: &DeviceKeyCalls) -> (String, i64) {
        let key = device_key("avery");
        calls.keep_device_key_root(&key, &"a1".repeat(32)).unwrap();
        calls.adopt_device_key_root(&key).unwrap();
        let (_, now) = avery_past_her_deadline(custody);
        (key, now)
    }

    /// [`custody`], with the handle that alone reaches a person's device key in it.
    fn custody_and_calls() -> (Arc<dyn SecretsStore + Send + Sync>, SealedCustody, DeviceKeyCalls) {
        let platform: Arc<dyn SecretsStore + Send + Sync> = Arc::new(MemorySecrets::new());
        let (custody, calls) = SealedCustody::new(Arc::clone(&platform));
        (platform, custody, calls)
    }

    /// **An end a named call meets is that person's one end**, recorded where
    /// every read's is: `ending` names her once and `take_end` takes it once.
    #[test]
    fn an_end_a_named_call_meets_is_one_end() {
        // A named read.
        let (_platform, c, calls) = custody_and_calls();
        let (key, now) = avery_and_her_key_past_her_deadline(&c, &calls);
        assert!(calls.read_device_key_root(&key, ReadsFrom::Memory).unwrap().is_none(), "the read meets the end");
        assert_eq!(c.ending(now), vec!["avery".to_string()], "named once");
        assert!(c.take_end("avery", now), "taken once");
        assert!(!c.take_end("avery", now), "and not again");

        // A named write: its value is the platform's, as a general write's is.
        let (platform, c, calls) = custody_and_calls();
        let (key, now) = avery_and_her_key_past_her_deadline(&c, &calls);
        calls.keep_device_key_root(&key, &"a2".repeat(32)).unwrap();
        assert_eq!(platform.get_secret(&key).unwrap(), Some("a2".repeat(32)), "the platform's");
        assert_eq!(c.ending(now), vec!["avery".to_string()], "named once");
        assert!(c.take_end("avery", now), "taken once");
        assert!(!c.take_end("avery", now), "and not again");

        // Two named reads and a general read of another root of hers.
        let (_platform, c, calls) = custody_and_calls();
        let (key, now) = avery_and_her_key_past_her_deadline(&c, &calls);
        calls.read_device_key_root(&key, ReadsFrom::Memory).unwrap();
        calls.read_device_key_root(&key, ReadsFrom::MemoryThenPlatform).unwrap();
        c.get_secret(&kdf_labels::master_secret_keychain_key("avery")).unwrap();
        assert_eq!(c.ending(now), vec!["avery".to_string()], "one end");
        assert_eq!(sweep(&c, now), vec!["avery".to_string()]);
        assert!(sweep(&c, now).is_empty(), "taken once");

        // A named adoption after the end opens her again: nothing to name or take.
        let (_platform, c, calls) = custody_and_calls();
        let (key, _) = avery_and_her_key_past_her_deadline(&c, &calls);
        assert!(calls.read_device_key_root(&key, ReadsFrom::Memory).unwrap().is_none(), "the read meets the end");
        calls.keep_device_key_root(&key, &"a1".repeat(32)).unwrap();
        assert!(calls.adopt_device_key_root(&key).unwrap());
        let now = now_secs();
        assert!(c.ending(now).is_empty(), "nobody is ending");
        assert!(sweep(&c, now).is_empty(), "and nothing is taken");
        assert!(!c.take_end("avery", now));
    }

    /// **A device key goes with its owner**: what drops a person's roots drops
    /// their device key, which custody keeps nowhere else.
    #[test]
    fn a_device_key_goes_with_its_owner() {
        let (_platform, custody, calls) = custody_and_calls();
        let avery = device_key("avery");
        let sam = device_key("sam");
        let adopt = |label: &str, byte: &str| {
            calls.keep_device_key_root(label, &byte.repeat(32)).unwrap();
            assert!(calls.adopt_device_key_root(label).unwrap());
        };
        let in_memory = |label: &str| calls.read_device_key_root(label, ReadsFrom::Memory).unwrap();
        adopt(&avery, "a1");
        adopt(&sam, "b1");

        assert!(custody.lock_identity("avery"));
        assert!(in_memory(&avery).is_none(), "after her lock_identity");
        assert!(in_memory(&sam).is_some(), "sam's is still answered");

        adopt(&avery, "a1");
        let now = now_secs();
        assert!(custody.set_open_until("avery", now - 1));
        assert!(custody.take_end("avery", now));
        assert!(in_memory(&avery).is_none(), "after her end is taken");
        assert!(in_memory(&sam).is_some(), "sam's is still answered");

        adopt(&avery, "a1");
        custody.lock();
        assert!(in_memory(&avery).is_none(), "after lock");
        assert!(in_memory(&sam).is_none(), "after lock");
        assert!(custody.ending(now_secs()).is_empty(), "and nobody is ending");
    }

    // ── A person with a sealed copy is read from memory alone ───────────────

    /// The four labels of `owner`'s roots the general read answers: the three a
    /// sealed copy seals and the older seed's.
    fn four_roots(owner: &str) -> [String; 4] {
        [
            kdf_labels::master_secret_keychain_key(owner),
            kdf_labels::identity_signing_key(owner),
            kdf_labels::operational_cek(owner),
            kdf_labels::seed32_keychain_key(owner),
        ]
    }

    /// Custody over a counting platform, told avery has a sealed copy and sam
    /// has none, with both people's four roots in the platform's store.
    fn avery_sealed_and_sam_not() -> (Arc<Counted>, SealedCustody, DeviceKeyCalls) {
        let platform = Arc::new(Counted::default());
        let (custody, calls) = SealedCustody::told_who_is_sealed(
            platform.clone() as Arc<dyn SecretsStore + Send + Sync>,
            |owner| owner == "avery",
        );
        for owner in ["avery", "sam"] {
            for label in four_roots(owner) {
                platform.inner.set_secret(&label, &"0a".repeat(32)).unwrap();
            }
        }
        (platform, custody, calls)
    }

    /// **A person with a sealed copy is read from memory alone.** With both
    /// people's roots in the platform's store, the general read answers nothing
    /// for avery's four labels and does not ask the platform, and answers sam's
    /// from it. Taken into memory, avery's are answered from there; past her
    /// window, nothing, and her end is kept for the close. A custody built
    /// without the question answers both from the platform.
    ///
    /// **Its one exception, named and counted:** the copy secret her copy's
    /// fourth entry is sealed under, read from the device's store through the
    /// handle's own read, once, and from no other store; the platform is asked
    /// nothing for it, and the general read answers nothing for it.
    #[test]
    fn a_person_with_a_sealed_copy_is_read_from_memory_alone() {
        let (platform, custody, calls) = avery_sealed_and_sam_not();
        let dir = tempfile::tempdir().unwrap();
        let devices = DeviceStore::for_base_dir(dir.path());
        devices.make().unwrap();
        let calls = calls.with_the_devices_store(devices.clone());
        let secret = copy_secret(1);
        calls.keep_copy_secret(&secret, &"5e".repeat(32)).unwrap();
        let asked = platform.reads();
        let read = calls.read_copy_secret(&secret).unwrap().expect("the one read, from the device's store");
        assert_eq!(read.open_copy_secret().as_str(), "5e".repeat(32));
        assert_eq!(custody.get_secret(&secret).unwrap(), None, "the general read answers nothing for it");
        assert_eq!(platform.reads(), asked, "the platform was asked nothing for it");
        assert_eq!(platform.writes.load(Ordering::SeqCst), 0, "nor written");

        let asked = platform.reads();
        for label in four_roots("avery") {
            assert_eq!(custody.get_secret(&label).unwrap(), None, "{label}, with her roots on the platform");
        }
        assert_eq!(platform.reads(), asked, "the platform was asked nothing of hers");
        for label in four_roots("sam") {
            assert_eq!(custody.get_secret(&label).unwrap(), Some("0a".repeat(32)), "{label}, from the platform");
        }
        assert_eq!(platform.reads(), asked + 4, "sam's were read from the platform");

        for label in &four_roots("avery")[..3] {
            custody.take_from_copy(label, &"c0".repeat(32)).unwrap();
        }
        let asked = platform.reads();
        for label in &four_roots("avery")[..3] {
            assert_eq!(custody.get_secret(label).unwrap(), Some("c0".repeat(32)), "{label}, from memory");
        }
        assert_eq!(custody.get_secret(&four_roots("avery")[3]).unwrap(), None, "the seed, held nowhere");
        assert_eq!(platform.reads(), asked, "the platform was asked nothing of hers");

        let now = now_secs();
        assert!(custody.set_open_until("avery", now - 1));
        for label in four_roots("avery") {
            assert_eq!(custody.get_secret(&label).unwrap(), None, "{label}, past her window");
        }
        assert_eq!(platform.reads(), asked, "the platform was asked nothing of hers");
        assert_eq!(custody.ending(now), vec!["avery".to_string()], "her end is kept for the close");
        assert!(custody.take_end("avery", now));

        let (unasked, _) = SealedCustody::new(platform.clone() as Arc<dyn SecretsStore + Send + Sync>);
        for label in four_roots("avery").iter().chain(four_roots("sam").iter()) {
            assert_eq!(unasked.get_secret(label).unwrap(), Some("0a".repeat(32)), "{label}, without the question");
        }
    }

    /// **`take_from_copy` holds a root with its owner's deadline and writes
    /// nothing to the platform**; it refuses a label that is not a root and one
    /// that reads as a device key's.
    #[test]
    fn taking_from_the_copy_holds_the_root_under_the_deadline_and_writes_nothing() {
        let (platform, custody, calls) = avery_sealed_and_sam_not();
        let master = kdf_labels::master_secret_keychain_key("avery");
        let cek = kdf_labels::operational_cek("avery");
        let before = now_secs();

        custody.take_from_copy(&master, &"c0".repeat(32)).unwrap();
        let until = custody.open_until("avery").expect("open");
        assert!(until >= before + DEFAULT_WINDOW_SECS, "the default window where none was open");
        let later = now_secs() + 600;
        assert!(custody.set_open_until("avery", later));
        custody.take_from_copy(&cek, &"c1".repeat(32)).unwrap();

        assert_eq!(custody.held(&master), Some(("c0".repeat(32), later)));
        assert_eq!(custody.held(&cek), Some(("c1".repeat(32), later)), "under the owner's deadline");
        assert_eq!(platform.writes.load(Ordering::SeqCst), 0, "nothing was written to the platform");
        assert_eq!(platform.inner.get_secret(&master).unwrap(), Some("0a".repeat(32)), "the platform's entry is as it was");

        let epoch = kdf_labels::sealed_mount_domain("avery", "photos");
        assert!(custody.take_from_copy(&epoch, "7").is_err(), "not a root");
        let key = device_key("avery");
        let refused = custody.take_from_copy(&key, &"e1".repeat(32));
        names_nothing(&refused.expect_err("a device key's label"), &key, "avery", &"e1".repeat(32));
        assert!(calls.read_device_key_root(&key, ReadsFrom::Memory).unwrap().is_none(), "and nothing held under it");
        assert_eq!(platform.writes.load(Ordering::SeqCst), 0);
    }

    /// **`clear_on_platform` deletes the platform's entry and asks it for
    /// nothing**, leaves memory as it was, answers the store's error where the
    /// delete is refused, and refuses a label that is not a root and one that
    /// reads as a device key's.
    #[test]
    fn clearing_on_the_platform_deletes_and_reads_nothing() {
        let (platform, custody, _calls) = avery_sealed_and_sam_not();
        let master = kdf_labels::master_secret_keychain_key("avery");
        let cek = kdf_labels::operational_cek("avery");
        custody.take_from_copy(&master, &"c0".repeat(32)).unwrap();
        let held = custody.held(&master);
        let asked = platform.reads();

        custody.clear_on_platform(&master).unwrap();
        custody.clear_on_platform(&cek).unwrap();

        assert_eq!(platform.reads(), asked, "the platform was asked nothing");
        assert_eq!(platform.inner.get_secret(&master).unwrap(), None);
        assert_eq!(platform.inner.get_secret(&cek).unwrap(), None);
        assert_eq!(custody.held(&master), held, "memory is as it was");
        assert_eq!(custody.held(&cek), None, "and holds nothing it did not");

        platform.refuse_delete.store(true, Ordering::SeqCst);
        let identity = kdf_labels::identity_signing_key("avery");
        let refused = custody.clear_on_platform(&identity).expect_err("the store refused the delete");
        assert!(refused.to_string().contains("will not let go"), "the store's error: {refused}");
        assert_eq!(platform.inner.get_secret(&identity).unwrap(), Some("0a".repeat(32)));
        platform.refuse_delete.store(false, Ordering::SeqCst);

        let deleted = platform.deleted.lock().unwrap().len();
        let epoch = kdf_labels::sealed_mount_domain("avery", "photos");
        platform.inner.set_secret(&epoch, "7").unwrap();
        assert!(custody.clear_on_platform(&epoch).is_err(), "not a root");
        let key = device_key("avery");
        platform.inner.set_secret(&key, &"e1".repeat(32)).unwrap();
        names_nothing(&custody.clear_on_platform(&key).expect_err("a device key's label"), &key, "avery", &"e1".repeat(32));
        assert_eq!(platform.deleted.lock().unwrap().len(), deleted, "nothing was deleted");
        assert_eq!(platform.inner.get_secret(&epoch).unwrap(), Some("7".into()));
        assert_eq!(platform.inner.get_secret(&key).unwrap(), Some("e1".repeat(32)));
    }

    /// **A sealed copy's entry beside the roots is taken, held and let go as
    /// roots are, and read memory first, then the platform's store**: the epoch,
    /// taken from the copy for a person with a sealed copy, is held under its
    /// deadline with nothing written to the platform; a lock lets it go and the
    /// read then answers the platform's store; the clear deletes the platform's
    /// entry and reads nothing.
    #[test]
    fn a_copys_entries_beside_the_roots_are_held_as_roots_and_read_memory_then_platform() {
        let (platform, custody, _calls) = avery_sealed_and_sam_not();
        let entries = [kdf_labels::operational_cek_epoch("avery")];
        let writes = platform.writes.load(Ordering::SeqCst);
        for (i, label) in entries.iter().enumerate() {
            custody.take_from_copy(label, &format!("taken-{i}")).unwrap();
        }
        assert_eq!(platform.writes.load(Ordering::SeqCst), writes, "nothing written to the platform");
        let until = custody.open_until("avery").expect("held under a deadline");
        assert!(until > now_secs());
        for (i, label) in entries.iter().enumerate() {
            assert_eq!(custody.get_secret(label).unwrap(), Some(format!("taken-{i}")), "{label} from memory");
            custody.set_secret(label, &format!("written-{i}")).unwrap();
            assert_eq!(custody.get_secret(label).unwrap(), Some(format!("written-{i}")), "{label} replaced in memory");
        }
        assert_eq!(platform.writes.load(Ordering::SeqCst), writes, "a write of an entry held stays in memory");

        assert!(custody.lock_identity("avery"));
        for label in &entries {
            assert_eq!(custody.get_secret(label).unwrap(), None, "{label} let go at the lock");
        }
        // Not held: the platform's store answers.
        custody.set_secret(&entries[0], "written").unwrap();
        assert_eq!(platform.inner.get_secret(&entries[0]).unwrap(), Some("written".into()));
        assert_eq!(custody.get_secret(&entries[0]).unwrap(), Some("written".into()), "memory, then the platform");
        let asked = platform.reads();
        custody.clear_on_platform(&entries[0]).unwrap();
        assert_eq!(platform.reads(), asked, "the clear reads nothing");
        assert_eq!(platform.inner.get_secret(&entries[0]).unwrap(), None);
        assert_eq!(custody.held(&entries[0]), None, "and none of them is a root");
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

    /// **The device's entries are read at the device's store alone.** The other
    /// store holds both under their labels; custody answers what the device's
    /// store holds, the other store is asked nothing of either, memory holds
    /// neither, and every other label still goes to the other store.
    #[test]
    fn a_label_of_the_devices_is_read_from_the_devices_store_and_never_from_the_other() {
        let machine = kdf_labels::device_operational_key();
        let operator = kdf_labels::device_operator_key();
        let dir = tempfile::tempdir().unwrap();
        let devices = DeviceStore::for_base_dir(dir.path());
        devices.make().unwrap();
        devices.set_secret(&machine, "the device's").unwrap();
        let other = Counting::holding(&[(&machine, "the other's"), (&operator, "the other's")]);
        let built = [
            SealedCustody::new(other.clone()).0.with_the_devices_store(devices.clone()),
            SealedCustody::told_who_is_sealed(other.clone(), |_| true).0.with_the_devices_store(devices.clone()),
        ];
        for custody in &built {
            assert_eq!(custody.get_secret(&machine).map_err(|e| e.to_string()), Ok(Some("the device's".to_string())));
            assert_eq!(custody.get_secret(&operator).map_err(|e| e.to_string()), Ok(None), "the device's store holds none");
        }
        let custody = &built[0];
        custody.set_secret(&operator, "minted").unwrap();
        assert_eq!(custody.get_secret(&operator).map_err(|e| e.to_string()), Ok(Some("minted".to_string())));
        assert_eq!(devices.get_secret(&operator).map_err(|e| e.to_string()), Ok(Some("minted".to_string())));
        custody.delete_secret(&machine).unwrap();
        assert_eq!(devices.get_secret(&machine).map_err(|e| e.to_string()), Ok(None));
        assert_eq!(custody.get_secret(&machine).map_err(|e| e.to_string()), Ok(None));

        for label in [&machine, &operator] {
            assert_eq!(other.asked_of(label), Vec::<&str>::new(), "the other store was asked of {label}");
            assert_eq!(other.inner.get_secret(label).map_err(|e| e.to_string()), Ok(Some("the other's".to_string())));
            assert!(custody.held(label).is_none());
            assert!(custody.take_from_copy(label, "x").is_err(), "{label} was taken into memory");
        }
        assert!(!custody.is_unlocked(), "memory holds an entry of the device's");

        // Every other label goes where it goes without the device's store.
        let org = kdf_labels::org_signing_key("did:kel:org");
        custody.set_secret(&org, "org").unwrap();
        assert_eq!(custody.get_secret(&org).map_err(|e| e.to_string()), Ok(Some("org".to_string())));
        assert_eq!(other.asked_of(&org), vec!["write", "read"]);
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
            let custody = SealedCustody::new(other.clone()).0.with_the_devices_store(devices.clone());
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

    /// A custody and its handle over the device's store in `dir`, which is made,
    /// over a counting platform's store.
    fn over_the_devices_store(dir: &std::path::Path) -> (Arc<Counted>, DeviceStore, SealedCustody, DeviceKeyCalls) {
        let platform = Arc::new(Counted::default());
        let devices = DeviceStore::for_base_dir(dir);
        devices.make().unwrap();
        let (custody, calls) =
            SealedCustody::told_who_is_sealed(platform.clone() as Arc<dyn SecretsStore + Send + Sync>, |_| true);
        (platform, devices.clone(), custody.with_the_devices_store(devices.clone()), calls.with_the_devices_store(devices))
    }

    /// **The copy secret is held by name.** For the label as made and for every
    /// other spelling of it: the general read answers nothing, and the general
    /// write, delete, take and clear are refused, with an error that names no
    /// label and no value, and nothing in either store changes. The handle's
    /// three calls take the label as made and no other spelling: the keep writes
    /// the device's store and never replaces, the read answers it from there,
    /// and the removal takes it. A handle built without the device's store keeps
    /// nothing anywhere.
    #[test]
    fn the_copy_secret_is_held_by_name() {
        let dir = tempfile::tempdir().unwrap();
        let (platform, devices, custody, calls) = over_the_devices_store(dir.path());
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
                ("clear", custody.clear_on_platform(&spelled).unwrap_err()),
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
        assert_eq!(platform.reads(), 0, "the platform's store was asked nothing");
        assert_eq!(platform.writes.load(Ordering::SeqCst), 0);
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
        assert!(!platform.inner.get_secret(&label).unwrap().is_some(), "never on the platform");

        let (_, without) = SealedCustody::new(platform.clone() as Arc<dyn SecretsStore + Send + Sync>);
        assert!(without.keep_copy_secret(&label, &value).is_err(), "a handle with no device's store keeps none");
        assert!(without.read_copy_secret(&label).is_err());
        assert!(without.remove_copy_secret(&label).is_err());
        assert_eq!(platform.writes.load(Ordering::SeqCst), 0, "and the platform's store is not its stand-in");

        fn not_debug_clone_or_compared<T: zeroize::ZeroizeOnDrop>() {}
        not_debug_clone_or_compared::<CopySecret>();
    }

    /// **The copy secret stays in the device's store across a lock**, an end and
    /// a person's every other removal: it is never in memory, so nothing that
    /// lets a person go lets it go, and the next read answers it.
    #[test]
    fn the_copy_secret_stays_in_the_devices_store_across_a_lock() {
        let dir = tempfile::tempdir().unwrap();
        let (platform, _devices, custody, calls) = over_the_devices_store(dir.path());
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
        assert!(platform.inner.get_secret(&label).unwrap().is_none());
    }

    /// **A root its owner holds is replaced in memory, and the platform's store is
    /// never written.** Avery's identity key is taken from a copy: the replace
    /// answers `true`, and the held read answers the new value under her
    /// deadline. Past her deadline it answers `false`: memory holds nothing of
    /// hers, her end is named once and taken once. For sam, whose key the
    /// platform's store keeps and memory does not, it answers `false` and that
    /// copy is as it was. A device key's label and a label that is not a root are
    /// refused. Across all of it the platform's store is asked nothing.
    #[test]
    fn a_held_root_is_replaced_in_memory_and_the_platform_is_never_written() {
        let avery = kdf_labels::identity_signing_key("avery");
        let sam = kdf_labels::identity_signing_key("sam");
        let platform = Counting::holding(&[(sam.as_str(), "5a5a")]);
        let (custody, _calls) = SealedCustody::new(platform.clone() as Arc<dyn SecretsStore + Send + Sync>);
        custody.take_from_copy(&avery, &"a1".repeat(32)).unwrap();
        let until = custody.open_until("avery").expect("avery is held");

        assert!(custody.replace_held(&avery, &"a2".repeat(32)).unwrap(), "held: replaced");
        assert_eq!(custody.held(&avery), Some(("a2".repeat(32), until)), "the new value, under her deadline");

        let now = now_secs();
        assert!(custody.set_open_until("avery", now - 1));
        assert!(!custody.replace_held(&avery, &"a3".repeat(32)).unwrap(), "past her deadline: not held");
        assert!(!custody.unlocked.read().unwrap().contains_key("avery"), "memory holds nothing of hers");
        assert_eq!(custody.ending(now), vec!["avery".to_string()], "her end is named once");
        assert!(custody.take_end("avery", now), "and taken once");
        assert!(!custody.take_end("avery", now));
        assert_eq!(custody.ending(now), Vec::<String>::new());

        assert!(!custody.replace_held(&sam, &"5b".repeat(32)).unwrap(), "sam is not held");
        assert_eq!(platform.inner.get_secret(&sam).unwrap(), Some("5a5a".into()), "the platform's copy is as it was");
        assert!(!custody.unlocked.read().unwrap().contains_key("sam"), "and memory took nothing of his");

        let device_key = format!("{}:{}:avery", "kotton", "device_key");
        assert!(custody.replace_held(&device_key, &"d1".repeat(32)).is_err(), "a device key's label");
        assert!(custody.replace_held("kotton:not_a_root:avery", "7").is_err(), "not a root");
        assert!(custody.replace_held(&kdf_labels::operational_cek_epoch("avery"), "7").is_err(), "a copy's entry is not a root");

        assert_eq!(*platform.calls.lock().unwrap(), Vec::<(&str, String)>::new(), "the platform's store was asked");
    }
}
