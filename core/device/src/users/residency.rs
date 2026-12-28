// SPDX-License-Identifier: AGPL-3.0-or-later
//! Making a user resident, from the machine's side of the line.
//!
//! ## Why a trait and not a map
//!
//! A pairing ceremony provisions a user part-way through: the join delivers a KEL,
//! the AID is adopted, a `UserStore` comes into existence — and the *rest* of the
//! ceremony needs that user resident to continue. So the registration is not a step
//! that can be deferred to the end and handed back to the caller.
//!
//! `kuserd`'s `residency.rs` is explicit that the map is the daemon's: "the daemon's
//! bookkeeping of lifetimes it creates and destroys — not a fact about the machine."
//! A ceremony here that held the map would drag it out of the daemon.
//!
//! So the ceremony names what it needs instead. `device` may ask its host to make a
//! user resident and to hand one back; it still cannot enumerate them, and it does
//! not own the map. Same shape as `kotton_sync::UserResources`, and the same reason:
//! the lifetime belongs to whoever is hosting, and the operation belongs here.
//!
//! `load_users` set this precedent before either of them — "Returns the loaded users;
//! registering them is the caller's." This is that rule where the registering cannot
//! wait until the end.
//!
//! ## What is held across an install
//!
//! A person's resident store is installed only under that person's lock, which is
//! the host's: every writer of a person's store runs one at a time with that person's
//! other doors (an unlock, a close, a removal), so when a close returns the person's
//! resident store holds no key, and when a removal returns none is resident. A
//! ceremony waits on the network and cannot hold that lock for its length, and
//! `core/device` names no lock type and holds no lock of custody or of the table of
//! standings when it calls here. So a ceremony asks for each install as one whole act
//! the host answers under the person's lock: [`Residency::install`] makes a store it
//! built resident, and [`Residency::reload_and_install`] runs a step of the
//! ceremony's, reloads the person's store and makes it resident, in that order. The
//! reload is inside the act because a store binds its key when it loads: a close
//! that fell between a reload made outside the lock and its install would leave a
//! keyed store resident for a person custody holds nothing of. The decision is
//! "Every install, removal and reload of a person's store happens under that
//! person's lock".

use std::io;
use std::sync::Arc;

use kotton_store::runtime::user::UserStore;
use kotton_wire::ipc::FirstDrive;

use crate::DeviceRuntime;

/// A step a ceremony hands over to be run under the person's lock before the
/// reload ([`Residency::reload_and_install`]). Not `async`, so nothing is waited on
/// under the lock but the step's own writes, and it shows the host nothing: the
/// host runs it and reads only whether it failed.
pub type First<'a> = Box<dyn FnOnce() -> io::Result<()> + Send + 'a>;

/// What [`Residency::reload_and_install`] answers of an identity that came to this device.
pub struct Arrived {
    /// The store installed.
    pub store: Arc<UserStore>,
    /// The drive the host made for the person ([`crate::users::drive_verbs::first_of_its_own`]):
    /// `None` where it had one for them already, and from a host that makes none, as a storage's.
    pub first_drive: Option<FirstDrive>,
}

/// The host's live user map, as much of it as a ceremony needs.
///
/// Deliberately three methods. A ceremony makes a user resident and reads one back;
/// it never asks *which* users exist, and nothing here would let it — that is
/// residency's own question, and residency is the daemon's.
#[async_trait::async_trait]
pub trait Residency: Send + Sync {
    /// Make `store` the live handle for `user_id`, replacing any current one, as
    /// one act under the person's lock where the host keeps one. A host refuses,
    /// installing nothing, where it no longer holds the person.
    async fn install(&self, user_id: &str, store: Arc<UserStore>) -> io::Result<()>;

    /// Run `first`, reload `user_id`'s store through `runtime`, and make it the live
    /// handle, in that order and as one act under the person's lock where the host
    /// keeps one; answer the store installed and the drive made in it. Nothing is reloaded or installed where
    /// `first` fails, and nothing is installed where the host no longer holds the
    /// person.
    ///
    /// Replacement is the point during enrollment: a re-join swaps in a
    /// CEK-refreshed handle, and in-flight requests holding the old `Arc` finish
    /// against it.
    async fn reload_and_install(
        &self,
        runtime: &DeviceRuntime,
        user_id: &str,
        first: First<'_>,
    ) -> io::Result<Arrived>;

    /// `user_id`'s live handle, or `None` when that user is not resident.
    fn get(&self, user_id: &str) -> Option<Arc<UserStore>>;
}

/// The sessions a host keeps for people, as a recovery asks them: every recovery ends every
/// session the host holds for the name before the person's keys are held, so none opened
/// before it (by a claim, or under the passphrase it replaces) acts for the person. A host
/// that takes the person's lock for a request on a session reads that session again once
/// the lock is given, so a request that waited behind the recovery is not answered either.
#[async_trait::async_trait]
pub trait Sessions: Send + Sync {
    /// End every session the host holds for `user_id`, and what was begun on them. A
    /// request on one is then answered as on a connection that holds no session.
    async fn end_every_session_of(&self, user_id: &str);
}

/// A claim's removal, as a recovery asks its host for it. A claim is a record of a name with
/// no identity behind it, where the device holds no key log of the name and keeps nothing of
/// it. A recovery onto a claimed name proves its words against the key log it carries and
/// then asks the host, under the person's lock, to remove the claim before it writes
/// anything, so it begins from a device that holds nothing of the name. The removal is the
/// host's because the host holds the open handles on the name's directory and must let them
/// go innermost first; it is the one removal a person's removal runs.
#[async_trait::async_trait]
pub trait Claims: Send + Sync {
    /// Remove everything the device holds under `user_id`, as a removal of a person does: its
    /// sessions, what the host runs and holds open for it, its record, its directory, its
    /// entry in the device's list, and every row under the name, but the paired-node row
    /// under `keep` (the line's vault, which the recovery dials and offers the rotation to).
    /// It dials nobody.
    async fn remove_claim(&self, user_id: &str, keep: Option<&[u8; 32]>) -> std::io::Result<()>;
}

/// A host that keeps no sessions: for cases of a recovery that ask nothing of them.
#[cfg(test)]
pub(crate) struct NoSessions;

#[cfg(test)]
#[async_trait::async_trait]
impl Sessions for NoSessions {
    async fn end_every_session_of(&self, _: &str) {}
}

/// A host asked for no claim's removal: for cases of a recovery onto a name no claim holds.
#[cfg(test)]
pub(crate) struct NoClaims;

#[cfg(test)]
#[async_trait::async_trait]
impl Claims for NoClaims {
    async fn remove_claim(&self, user_id: &str, _: Option<&[u8; 32]>) -> std::io::Result<()> {
        Err(std::io::Error::other(format!("a case with no claim of '{user_id}' was asked to remove one")))
    }
}

/// A host that keeps nobody resident: it runs a ceremony's step and reloads, and
/// installs nothing. For cases of a ceremony that asks for no store back.
#[cfg(test)]
pub(crate) struct NobodyResident;

#[cfg(test)]
#[async_trait::async_trait]
impl Residency for NobodyResident {
    async fn install(&self, _: &str, _: Arc<UserStore>) -> io::Result<()> {
        Ok(())
    }

    async fn reload_and_install(&self, runtime: &DeviceRuntime, user_id: &str, first: First<'_>) -> io::Result<Arrived> {
        use crate::users::DeviceUsers as _;
        first()?;
        let store = runtime.reload_user_runtime(user_id).await.map_err(io::Error::other)?;
        Ok(Arrived { store, first_drive: None })
    }

    fn get(&self, _: &str) -> Option<Arc<UserStore>> {
        None
    }
}
