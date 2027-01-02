// SPDX-License-Identifier: AGPL-3.0-or-later
//! The daemon's implementation of [`AppHost`].
//!
//! Three providers behind one trait: the event bus, the `kuid` compositor
//! client, and the device's user registration file. `apps.rs` used to take the
//! first two as parameters and read the third off disk itself.
//!
//! **The compositor's failure model lives here, not in the domain.** Patch
//! delivery is best-effort: a node with no `kuid` running is headless,
//! not broken, and every proxy call returns `Ok(())` after a warning. The
//! handlers used to spell that as `.await.ok()` at each of the seven call
//! sites, which is a policy decision repeated seven times and repairable in six
//! of them. It is stated once now, in the return type — the trait's surface
//! verbs return nothing, so a caller cannot mistake delivery for a guarantee.

use crate::surface_proxy::SurfaceProxy;
use kotton_app::daemon::apps::{first_drive, AppHost, WaitingDrive, MAX_FILE_PATH};
use kotton_app::daemon::transfers::{drive_card, NotShown, Picked};
use kotton_device::users::added;
use kotton_device::users::drive_verbs::{self, NotNamed};
use kotton_schemas::{is_the_record_of_what_is_kept, NamedDrive};
use kotton_diag::service::EventBus;
use kotton_schemas::FIRST_DRIVE_ID;
use kotton_peer::daemon::drives::LetGo;
use kotton_store::runtime::failure_in_a_log;
use kotton_wire::runner::{RootsUnread, RunnerDriveFacts, RunnerKeeperKind, RunnerRoot};
use kotton_wire::ipc::SecretText;
use kotton_wire::{DriveCard, DriveHolds, DriveKeeper, DriveNameRefusal, GrantEnvelope};
use std::path::Path;
use std::sync::Arc;

/// The event bus, the compositor client, the device user list, and the runner
/// binary, as one host.
pub struct DaemonAppHost<'a> {
    pub events: &'a Arc<EventBus>,
    pub surface: &'a Arc<SurfaceProxy>,
    /// See [`DeviceDaemon::runner`](super::DeviceDaemon) for where it comes from.
    pub runner: &'a Path,
    /// See [`DeviceDaemon::shipped_apps`](super::DeviceDaemon) for where it comes from.
    pub shipped_apps: &'a Path,
    /// What signs a person's grants to apps, under the device key it reads and never answers,
    /// and says that key's public half.
    pub runtime: &'a kotton_device::DeviceRuntime,
    /// Whose stores are loaded in this process, and with them their keys.
    ///
    /// **This is where "the keys stay resident after the first unlock" lives.**
    /// The registry holds an `Arc<UserStore>` from the unlock that created it
    /// until logout or shutdown — `LockSession` takes a session token and
    /// touches nothing here — so the roots index can be read back across a
    /// screen lock without the person typing anything, which is what iOS calls
    /// *Protected Until First User Authentication*. The roots index is sealed
    /// before it travels.
    pub users: &'a crate::residency::UserRegistry,
    /// Their open records, where each device's word that it keeps a drive whole is.
    pub record_stores: &'a crate::residency::RecordStores,
    /// The device's record of whose drives are kept at which storage.
    pub db: &'a Arc<sqlx::SqlitePool>,
    /// What this device is called.
    pub device_db: &'a Arc<sqlx::SqlitePool>,
    /// What the person's tree may tell the sync engine: that a hand-over landed
    /// in their Inbox, so the next loop packs it into the log rather than the
    /// next scheduled pass.
    /// The signal and not the engine — see [`HandOverSignal`].
    ///
    /// [`HandOverSignal`]: kotton_sync::engine::HandOverSignal
    pub hand_overs: kotton_sync::engine::HandOverSignal,
    /// What a pass is asked of, for a drive that was added or ejected on its card.
    pub engine: &'a Arc<kotton_sync::engine::SyncEngine>,
    /// The hosts kept on this computer, one of which may keep a person's first drive.
    pub(super) home_hosts: &'a super::home_host::Keeper,
    /// The channels held open to hosts, which say which are reached now.
    pub(super) holding: &'a super::held_channel::Holding,
}

/// The host that keeps a person's first drive, out of this device's own records.
struct Kept {
    /// The host's key. None where no host is known here to keep it ([`kept_by_none`]).
    at: Option<[u8; 32]>,
    /// What this device calls the drive.
    name: String,
    by: RunnerKeeperKind,
    keeper: Option<String>,
    copies: u32,
    /// The host is on this computer.
    is_here: bool,
    /// This device is set to keep all of it.
    whole_here: bool,
}

/// The drives a grant can name for `user_id`, whose open store is `store`: the tree in `data` where
/// this device records that a storage keeps it, or that none does now ([`kept_by_none`]), and its
/// person has added it here ([`added`]), by what
/// its person called it if they did, then this device's own in the order they were made.
/// Empty where the first is not so and there are none of the device's own, no store is open, or
/// neither could be read. One that is not added is among [`AppHost::waiting_drives`].
async fn drives_of(
    runtime: &kotton_device::DeviceRuntime,
    db: &Arc<sqlx::SqlitePool>,
    user_id: &str,
    store: Option<&kotton_store::runtime::user::UserStore>,
) -> Vec<NamedDrive> {
    let mut drives = match kotton_peer::daemon::drives::firsts(db, user_id).await {
        Ok(_) if !added::is_added(runtime, user_id, FIRST_DRIVE_ID) => Vec::new(),
        Ok(kept) => {
            let none = kept_by_none(db, user_id, &kept).await;
            if kept.is_empty() && none.is_none() {
                Vec::new()
            } else {
                let first = first_drive();
                let called = kept.into_iter().find_map(|kept| kept.called).or(none.and_then(|none| none.called));
                vec![NamedDrive { name: called.unwrap_or(first.name), ..first }]
            }
        }
        Err(why) => {
            tracing::warn!("whether a storage keeps a person's shared drive could not be read, so it is not among those an app can be given: {why}");
            Vec::new()
        }
    };
    match store.map(|store| store.own_drives()) {
        Some(Ok(own)) => drives.extend(own.into_iter().map(|drive| NamedDrive { id: drive.id, name: drive.name })),
        Some(Err(why)) => tracing::warn!("this device's own drives are not among those an app can be given: {why:#}"),
        None => {}
    }
    drives
}

/// That this person has a first drive which no host is known here to keep, `kept` being each that
/// does: its host is gone and another is to keep it, or its host let go of it and no other lists it.
async fn kept_by_none(
    db: &Arc<sqlx::SqlitePool>,
    user_id: &str,
    kept: &[kotton_peer::daemon::drives::Drive],
) -> Option<LetGo> {
    use kotton_peer::daemon::drives;
    if !kept.is_empty() {
        return None;
    }
    let read = async {
        Ok::<_, std::io::Error>(match drives::replace_begun(db, user_id, FIRST_DRIVE_ID).await? {
            Some(replacing) => Some(LetGo { called: replacing.called }),
            None => drives::let_go(db, user_id, FIRST_DRIVE_ID).await?,
        })
    };
    read.await.unwrap_or_else(|why| {
        tracing::warn!(%user_id, "whether a person has a drive that no host keeps could not be read, so it is not said: {why}");
        None
    })
}

/// What a card says of `why` a drive was not made or renamed on it. The log is told of a failure and of
/// no refusal, whose words have the name in them.
fn said_on_a_card(user_id: &str, why: NotNamed) -> DriveNameRefusal {
    if why.kind == DriveNameRefusal::Failed {
        tracing::warn!(%user_id, "a drive was not made or renamed on its card: {why}");
    }
    why.kind
}

#[async_trait::async_trait]
impl AppHost for DaemonAppHost<'_> {
    fn events(&self) -> &Arc<EventBus> {
        self.events
    }

    async fn surface_open(
        &self,
        handle: kotton_wire::SurfaceHandle,
        app_id: &str,
        spec: kotton_wire::SurfaceSpec,
    ) {
        let _ = self.surface.open(handle, app_id, spec).await;
    }

    async fn surface_commit(&self, handle: kotton_wire::SurfaceHandle, patch: Vec<u8>) {
        let _ = self.surface.commit(handle, patch).await;
    }

    async fn surface_close(&self, handle: kotton_wire::SurfaceHandle) {
        let _ = self.surface.close(handle).await;
    }

    async fn surface_resize(&self, handle: kotton_wire::SurfaceHandle, width: u32, height: u32) {
        let _ = self.surface.resize(handle, width, height).await;
    }

    async fn surface_set_title(&self, handle: kotton_wire::SurfaceHandle, title: String) {
        let _ = self.surface.set_title(handle, title).await;
    }

    async fn surface_raise(&self, handle: kotton_wire::SurfaceHandle) {
        let _ = self.surface.raise(handle).await;
    }

    async fn surface_windows(&self) -> Vec<kotton_wire::HostWindow> {
        self.surface.windows()
    }

    async fn surface_restore(&self, handle: kotton_wire::SurfaceHandle) {
        let _ = self.surface.restore(handle).await;
    }

    async fn surface_pick(
        &self,
        handle: kotton_wire::SurfaceHandle,
        pick: kotton_wire::ComputerPick,
        saving: Option<kotton_wire::CopiesAsked>,
    ) -> Result<Picked, NotShown> {
        self.surface.pick(handle, pick, saving).await
    }

    async fn surface_ask_outside(&self, handle: kotton_wire::SurfaceHandle, file: &str) -> Result<u64, kotton_wire::OutsideAnswer> {
        self.surface.ask_outside(handle, file).await
    }

    async fn surface_start_outside(&self, card: u64, copy: String) -> Option<bool> {
        self.surface.start_outside(card, copy).await
    }

    async fn surface_raise_drive_card(&self, handle: kotton_wire::SurfaceHandle, card: DriveCard) -> Option<drive_card::Up> {
        self.surface.raise_drive_card(handle, card).await
    }

    async fn surface_drive_card_now(&self, id: u64, card: DriveCard) {
        self.surface.drive_card_now(id, card).await
    }

    async fn surface_withdraw_drive_card(&self, id: u64) {
        self.surface.withdraw_drive_card(id).await
    }

    async fn make_drive(&self, user_id: &str, name: &str) -> Result<(), DriveNameRefusal> {
        let store = self.users.get(user_id).ok_or(DriveNameRefusal::Failed)?;
        let made = drive_verbs::make_named(self.runtime, &store, self.db, user_id, name).await;
        made.map(drop).map_err(|why| said_on_a_card(user_id, why))
    }

    async fn keepers(&self, user_id: &str) -> Vec<DriveKeeper> {
        // A host keeps one drive for now, and it is the person's first: kept anywhere, there is
        // none to make here. One its host let go of is at another. A Mac keeps no host.
        let kept = kotton_peer::daemon::drives::firsts(self.db, user_id).await;
        let moved = kotton_peer::daemon::drives::let_go(self.db, user_id, FIRST_DRIVE_ID).await;
        let is_free = !cfg!(target_os = "macos")
            && !self.home_hosts.is_sharing(user_id)
            && kept.is_ok_and(|kept| kept.is_empty())
            && moved.is_ok_and(|moved| moved.is_none());
        is_free.then_some(DriveKeeper::ThisComputer).into_iter().chain([DriveKeeper::OnlyThisComputer]).collect()
    }

    async fn check_drive_name(&self, user_id: &str, name: &str) -> Result<String, DriveNameRefusal> {
        let store = self.users.get(user_id).ok_or(DriveNameRefusal::Failed)?;
        drive_verbs::free_for_the_first(&store, self.db, user_id, name).await.map_err(|why| said_on_a_card(user_id, why))
    }

    async fn keep_at_this_computer(&self, user_id: &str, name: &str) {
        self.home_hosts.share(user_id, name);
    }

    async fn rename_drive(&self, user_id: &str, drive: &str, name: &str) -> Result<String, DriveNameRefusal> {
        let store = self.users.get(user_id).ok_or(DriveNameRefusal::Failed)?;
        let renamed = drive_verbs::rename_by_id(self.runtime, &store, self.db, user_id, drive, name).await;
        renamed.map(|drive| drive.name).map_err(|why| said_on_a_card(user_id, why))
    }

    async fn drive_space(&self, user_id: &str, drive: &str) -> Option<u64> {
        let store = self.users.get(user_id)?;
        let measured = store.own_drive_space(drive).await;
        measured
            .inspect_err(|why| match failure_in_a_log(why, store.base_dir()) {
                Some(why) => tracing::warn!(%user_id, "the size of a drive's files was not measured: {why}"),
                None => tracing::debug!(%user_id, "the size of a drive's files was not measured: the store was written meanwhile"),
            })
            .ok()
    }

    fn runner(&self) -> &Path {
        self.runner
    }

    fn shipped_apps(&self) -> &Path {
        self.shipped_apps
    }

    fn sign_app_grant(&self, user_id: &str, envelope: GrantEnvelope) -> std::io::Result<GrantEnvelope> {
        self.runtime
            .sign_app_grant_for(user_id, envelope)
            .map_err(|e| std::io::Error::other(format!("{e:#}")))
    }

    fn device_public_key(&self, user_id: &str) -> Option<[u8; 32]> {
        self.runtime.device_public_key(user_id).map(|key| *key.as_bytes())
    }

    /// This person's roots, read out of their own store.
    ///
    /// **Here because `core/app` may not reach the object store**, and roots
    /// are the store's: `core/app`'s own `Cargo.toml` keeps `kotton-store` a
    /// dev-dependency so that domain cannot touch a user's objects in
    /// production. The daemon can, and does.
    ///
    /// **Through the loaded store, because the index is sealed.** The meaning
    /// half — every root's name and its members' AIDs — is sealed under this
    /// person's own keys, and the only thing in this process holding those keys
    /// is the `UserStore` their unlock created. The index cannot be opened from
    /// its path, because the file is sealed, and that is the point rather than
    /// a cost. A
    /// device that has booted and has never been unlocked answers `None` here
    /// and names no root, while still routing every root's bytes through
    /// `RoutingIndex`.
    ///
    /// Reading is also what *migrates*, once: the first read lays down the core
    /// root, adopts the existing tree as *This PC* — in place, with nothing
    /// re-encrypted — and records the vaults this device has already enrolled
    /// as that root's targets. `RootSet::open` is idempotent, so every read
    /// after the first is only a read.
    ///
    /// **A failure is a warning here and a cause at the far end, never an empty
    /// list.** A person whose roots could not be read still has a shell, and
    /// its *Locations* says the roots could not be read and why. Answered as
    /// `None`, the launch would turn it into an empty set, so a store not
    /// loaded, a store loaded without keys and an index that would not open
    /// would all draw as a person with no places.
    fn user_roots(
        &self,
        _base: &Path,
        user_id: &str,
        own_aid: &str,
    ) -> Result<Vec<RunnerRoot>, RootsUnread> {
        roots_of(self.users, user_id, own_aid)
    }

    async fn drives(&self, user_id: &str) -> Vec<NamedDrive> {
        let store = self.users.get(user_id);
        drives_of(self.runtime, self.db, user_id, store.as_deref()).await
    }

    fn keys_loaded(&self, user_id: &str) -> bool {
        self.users
            .get(user_id)
            .is_some_and(|store| store.sealing_keys().is_some())
    }

    /// The tree of one drive of this person's, answered by the store their unlock loaded: the
    /// same `UserStore` a `kotton fs write` writes through, so a file an app writes is sealed,
    /// blinded and packable exactly as that one is, and never rests in the clear in the sealed
    /// store's own directory.
    ///
    /// `None` where the store is not loaded: the keys that open it arrive with
    /// an unlock, and a device that has not been unlocked has nothing to answer
    /// a file from. `None` too for an id that names no drive of theirs here, and for a drive a host
    /// keeps that they have not added here: every call asks, so a handle answers for as long as its
    /// drive is added and no longer. A drive whose
    /// store did not open is there, and each verb on it says why.
    fn personal_tree(&self, user_id: &str, drive: &str) -> Option<Arc<dyn kotton_app::daemon::apps::PersonalTree>> {
        let store = self.users.get(user_id)?;
        let drive = match drive {
            FIRST_DRIVE_ID => added::is_added(self.runtime, user_id, drive).then_some(None)?,
            id => Some(store.own_drives().ok()?.into_iter().find(|own| own.id == id)?.id),
        };
        Some(Arc::new(DaemonPersonalTree {
            store,
            drive,
            user_id: user_id.to_string(),
            hand_overs: self.hand_overs.clone(),
            opens_at_most: OPENED_FOR_A_READ,
        }))
    }

    async fn drive_facts(&self, user_id: &str, drive: &str) -> Option<RunnerDriveFacts> {
        let store = self.users.get(user_id)?;
        let named = drives_of(self.runtime, self.db, user_id, Some(&store)).await.into_iter().find(|named| named.id == drive)?;
        let (kept_by, keeper, copies) = match named.id.as_str() {
            FIRST_DRIVE_ID => {
                let kept = self.the_first_drives_host(user_id, &store).await?;
                (kept.by, kept.keeper, kept.copies)
            }
            _ => {
                let name = kotton_device::config::ops::resolve_device_name(self.device_db).await;
                (RunnerKeeperKind::ThisDevice, Some(name), kotton_store::runtime::user::own_drives::OwnDrive::COPIES)
            }
        };
        let kept_back = match kotton_device::users::pins::kept_back(self.db, user_id, drive).await {
            Ok(kept) => kept,
            Err(why) => {
                tracing::warn!(%user_id, "what the last pass with a drive kept back could not be read, so it is not said: {why}");
                Default::default()
            }
        };
        let keeper = keeper.filter(|name| !name.trim().is_empty());
        Some(RunnerDriveFacts { name: named.name, kept_by, keeper, copies, kept_back })
    }

    async fn waiting_drives(&self, user_id: &str) -> Vec<WaitingDrive> {
        let id = FIRST_DRIVE_ID;
        let Some(store) = self.users.get(user_id) else { return Vec::new() };
        if added::is_added(self.runtime, user_id, id) {
            return Vec::new();
        }
        let Some(kept) = self.the_first_drives_host(user_id, &store).await else { return Vec::new() };
        let after_recovery = added::is_marked_recovered(self.db, user_id, id).await.unwrap_or_else(|why| {
            tracing::warn!(%user_id, "whether a drive was recovered from could not be read, so it is not said: {why}");
            false
        });
        let keeps_unsent = self.keeps_unsent(user_id, &store, id).await.unwrap_or(false);
        vec![WaitingDrive { id: id.into(), name: kept.name, kept_by: kept.by, keeper: kept.keeper, keeps_unsent, after_recovery }]
    }

    async fn shared_drive_card(&self, user_id: &str, drive: &str) -> Option<DriveCard> {
        let store = self.users.get(user_id).filter(|_| drive == FIRST_DRIVE_ID && added::is_added(self.runtime, user_id, drive))?;
        let kept = self.the_first_drives_host(user_id, &store).await?;
        Some(DriveCard::Shared {
            name: SecretText::new(kept.name),
            kept_by: kept.keeper,
            on_now: kept.is_here || kept.at.is_some_and(|at| self.holding.is_held(user_id, &at)),
            hold_off: !kept.is_here && matches!(kept.at, Some(at) if self.is_hold_off(user_id, &at).await),
            holds: if kept.whole_here { DriveHolds::All } else { DriveHolds::WhenNeeded },
            copies: kept.copies,
            can_eject: !kept.is_here && kept.at.is_some(),
            // Where no pass has sent anything since the store was opened, it is not known to be sent.
            unsent: self.keeps_unsent(user_id, &store, drive).await.unwrap_or(true),
        })
    }

    async fn add_drive(&self, user_id: &str, drive: &str, holds: DriveHolds) -> bool {
        self.did(user_id, "added", self.add(user_id, drive, holds).await)
    }

    async fn eject_drive(&self, user_id: &str, drive: &str) -> bool {
        self.did(user_id, "ejected", self.eject(user_id, drive).await)
    }

    async fn change_host(&self, user_id: &str, drive: &str) {
        self.home_hosts.change_host(user_id, drive);
    }
}

impl DaemonAppHost<'_> {
    /// Whether a drive was `act`, for the log, and a pass asked for where it was.
    fn did(&self, user_id: &str, act: &str, done: Result<(), String>) -> bool {
        match done {
            Ok(()) => {
                // Not waited for: which drives a pass is with may be asked of a host.
                let (engine, person) = (Arc::clone(self.engine), user_id.to_owned());
                tokio::spawn(async move { engine.enqueue(&person).await });
                true
            }
            Err(why) => {
                tracing::warn!(%user_id, "a drive was not {act} on its card: {why}");
                false
            }
        }
    }

    /// Add `drive` as `pin <drive>` does ([`kotton_device::users::pins::set`]).
    async fn add(&self, user_id: &str, drive: &str, holds: DriveHolds) -> Result<(), String> {
        use kotton_device::users::pins;
        let name = pins::drive_named(drive).ok_or("this device can keep no tree of it")?;
        let (store, records) = super::dispatch::resident_with_records(self.runtime, self.users, self.record_stores, user_id)?;
        let me = self.runtime.device_public_key(user_id).ok_or(kotton_device::users::NO_DEVICE_KEY)?;
        let value = match holds {
            DriveHolds::All => kotton_wire::ipc::PinValue::Whole,
            DriveHolds::WhenNeeded => kotton_wire::ipc::PinValue::OnDemand,
        };
        let scope = kotton_wire::ipc::PinScope::Drive { drive: name.into() };
        let set = pins::set(self.runtime, &records, &store, self.db, user_id, &me, &scope, Some(value)).await;
        set.map_err(|e| e.to_string())?.map(drop)
    }

    /// Take back that `drive` is added here, and its settings with it. Not on the computer whose host
    /// keeps it, which is where all of it is. Where something of it is not known to be sent, that
    /// is marked first, to be said until a pass has sent it. Once the answer is taken back it is
    /// ejected, whatever became of its settings, which hold nothing of a drive that is not added.
    async fn eject(&self, user_id: &str, drive: &str) -> Result<(), String> {
        let store = self.users.get(user_id).filter(|_| drive == FIRST_DRIVE_ID).ok_or("it is no drive a host keeps")?;
        let kept = self.the_first_drives_host(user_id, &store).await.ok_or("which host keeps it was not read")?;
        if kept.is_here {
            return Err("the host on this computer keeps it".into());
        }
        if kept.at.is_none() {
            return Err("no host is known here to keep it".into());
        }
        if self.keeps_unsent(user_id, &store, drive).await.unwrap_or(true) {
            kotton_device::users::pins::mark_unsent(self.db, user_id, drive, true).await.map_err(|e| e.to_string())?;
        }
        added::remove(self.runtime, self.db, user_id, drive).await.map_err(|e| e.to_string())?;
        if let Err(why) = kotton_device::users::pins::clear(self.db, user_id, drive).await {
            tracing::warn!(%user_id, "a drive was ejected, and its settings here were not removed: {why}");
        }
        Ok(())
    }

    /// Whether `user_id` has set off that this device holds a channel to the host `at`.
    async fn is_hold_off(&self, user_id: &str, at: &[u8; 32]) -> bool {
        super::held_channel::wanted(self.db, user_id).await.map(|wanted| !wanted.contains(at)).unwrap_or_else(|why| {
            tracing::warn!(%user_id, "whether a channel is held to a host could not be read, so it is not said: {why}");
            false
        })
    }

    /// Whether this device holds something of `drive` its host has not shown it holds: what the last
    /// pass kept back, what an eject marked, or a change made since a pass last sent. `None` where
    /// none of them says and no pass has sent anything since the store was opened.
    async fn keeps_unsent(&self, user_id: &str, store: &kotton_store::runtime::user::UserStore, drive: &str) -> Option<bool> {
        use kotton_device::users::pins;
        let noted = async {
            let kept = pins::kept_back(self.db, user_id, drive).await?;
            Ok::<_, std::io::Error>(!kept.is_none() || pins::is_marked_unsent(self.db, user_id, drive).await?)
        };
        match noted.await {
            Ok(false) => {}
            Ok(true) => return Some(true),
            Err(why) => {
                tracing::warn!(%user_id, "what the last pass with a drive kept back could not be read: {why}");
                return Some(true);
            }
        }
        store.get_remote(kotton_common::LOCAL_MOUNT)?.changes()?.is_any_unsent()
    }

    /// The host that keeps this person's first drive ([`Self::first_drive_is_kept`]), or `None` where
    /// none does, and where it could not be read, which the log says.
    async fn the_first_drives_host(&self, user_id: &str, store: &kotton_store::runtime::user::UserStore) -> Option<Kept> {
        self.first_drive_is_kept(user_id, store).await.unwrap_or_else(|why| {
            tracing::warn!(%user_id, "who keeps a drive could not be read here, so it is not said: {why}");
            None
        })
    }

    /// The storage that keeps this person's first drive, whose it is and what it is called, and how
    /// many places hold all of the drive: it, and each device that keeps the drive whole. The
    /// host on this computer is this computer, and what the two hold is one place. `None`
    /// where no storage does and none did ([`kept_by_none`]). All of it out of this device's own records.
    async fn first_drive_is_kept(
        &self,
        user_id: &str,
        store: &kotton_store::runtime::user::UserStore,
    ) -> Result<Option<Kept>, String> {
        let firsts = kotton_peer::daemon::drives::firsts(self.db, user_id).await.map_err(|e| e.to_string())?;
        let none = kept_by_none(self.db, user_id, &firsts).await;
        if firsts.is_empty() && none.is_none() {
            return Ok(None);
        }
        let at = kotton_peer::daemon::drives::first(self.db, user_id).await.map_err(|e| e.to_string())?;
        if at.is_none() && none.is_none() {
            return Err("two storages say they keep it, and its person has not chosen".to_string());
        }
        let (_, records) = super::dispatch::resident_with_records(self.runtime, self.users, self.record_stores, user_id)?;
        let me = self.runtime.device_public_key(user_id);
        let read = kotton_device::users::pins::Read::now(self.runtime, &records, store, self.db, user_id, me.as_ref());
        let mut whole = read.await.map_err(|e| e.to_string())?.whole_on(Some(FIRST_DRIVE_ID));
        let is_here = at.is_some() && self.home_hosts.keeps_for(user_id).await == at.as_ref().map(|at| at.vault_key);
        // What its person set, which this device claims in the drive at its next pass.
        let settings = kotton_device::users::pins::settings(self.db, user_id).await.map_err(|e| e.to_string())?;
        let whole_here = kotton_device::users::pins::keeps_whole(&settings, kotton_wire::ipc::FIRST_DRIVE_NAME);
        whole.retain(|device| !is_here || device != kotton_device::users::pins::THIS_DEVICE);
        let copies = u32::try_from(whole.len()).unwrap_or(u32::MAX).saturating_add(u32::from(at.is_some()));
        let called = firsts.into_iter().find_map(|first| first.called).or(none.and_then(|none| none.called));
        let name = called.unwrap_or(first_drive().name);
        let (by, keeper) = match &at {
            Some(at) => self.host_is_called(user_id, store, &at.node).await?,
            None => (RunnerKeeperKind::Host, None),
        };
        Ok(Some(Kept { at: at.map(|at| at.vault_key), name, by, keeper, copies, is_here, whole_here }))
    }

    /// Whose the host `node` is, and what this device calls it, where it has a name for it: this
    /// device's own name for the host it keeps, the name a host `user_id` operates is held under,
    /// or the one the host was paired by.
    pub(super) async fn host_is_called(
        &self,
        user_id: &str,
        store: &kotton_store::runtime::user::UserStore,
        node: &kotton_wire::PairedNode,
    ) -> Result<(RunnerKeeperKind, Option<String>), String> {
        let theirs = || {
            let held = super::operator::held(store).map_err(|e| format!("{e:#}"))?;
            Ok::<_, String>(held.into_iter().find_map(|kept| match kept.operates {
                kotton_peer::operator::Operates::Vault { vault, .. } if vault == node.public_key => Some(kept.name),
                _ => None,
            }))
        };
        let (by, name) = if self.home_hosts.keeps_for(user_id).await == Some(node.public_key) {
            (RunnerKeeperKind::OwnComputer, kotton_device::config::ops::resolve_device_name(self.device_db).await)
        } else if let Some(name) = theirs()? {
            (RunnerKeeperKind::OwnComputer, name)
        } else {
            (RunnerKeeperKind::Host, node.id.clone())
        };
        Ok((by, Some(name).filter(|name| !name.trim().is_empty())))
    }
}

/// This person's roots out of their loaded store, or which of three things
/// stopped the read — each logged here, where it happened.
///
/// The three arms are three different facts about this device, and the
/// surface draws each in its own words: the store is **not loaded**; it is
/// loaded **without keys** (locked — the meaning half is sealed under keys only
/// an unlock brings, and `UserStore::roots` refuses to guess); or it has keys
/// and the sealed index still **would not open**. The operator-facing error
/// goes to the log and no further.
fn roots_of(
    users: &crate::residency::UserRegistry,
    user_id: &str,
    own_aid: &str,
) -> Result<Vec<RunnerRoot>, RootsUnread> {
    let Some(store) = users.get(user_id) else {
        tracing::warn!(
            user = %user_id,
            "roots: this person's store is not loaded, so their index cannot be opened"
        );
        return Err(RootsUnread::StoreNotLoaded);
    };
    if store.sealing_keys().is_none() {
        tracing::warn!(
            user = %user_id,
            "roots: this person's store is loaded without keys — locked — so the \
             meaning half of their index cannot be opened until they unlock"
        );
        return Err(RootsUnread::Locked);
    }
    // This device's no-auth-policy binding, where its hardware can hold
    // one: it seals the routing half — the addresses a daemon reads before
    // anybody has unlocked anything — to this machine, and `None` on a
    // machine without it leaves that half in the clear with its first line
    // saying so. The routing half of the roots index seals under the device's
    // binding.
    let binding = kotton_identity::provisioning::routing_binding(store.base_dir());
    let set = store
        .roots(own_aid, binding.as_deref())
        .map_err(|e| {
            tracing::warn!(
                user = %user_id,
                error = %e,
                "roots: this person's store has keys and their index still would not open"
            );
            RootsUnread::IndexUnopenable
        })?;
    Ok(runner_roots(&set, store.base_dir(), own_aid))
}

/// The tree of one drive of a person's, over their loaded store.
///
/// Every verb is one [`PersonTree`](kotton_store::runtime::user::files::PersonTree) call and
/// nothing else: the path is resolved beneath
/// `PERSON_TREE_ROOT` — so nothing of this daemon's own, the membership set or
/// the read marks, is a path here — sealed under their key, blinded, and
/// packed by the next pass. Errors are the store's own words.
///
/// One verb does one thing more: a write into the Inbox of the tree in `data` tells the sync
/// engine a hand-over landed ([`is_a_hand_over`]). A drive of the device's own is in no pass, so
/// nothing in one tells the engine anything.
struct DaemonPersonalTree {
    store: Arc<kotton_store::runtime::user::UserStore>,
    /// Which drive of this device's own, by its id, or `None` for the tree in `data`.
    drive: Option<String>,
    /// Whose tree this is — the person the hand-over signal names.
    user_id: String,
    hand_overs: kotton_sync::engine::HandOverSignal,
    /// [`OPENED_FOR_A_READ`], or less in a test.
    opens_at_most: u64,
}

/// The largest file not yet packed that a read is answered from, since the store opens such a
/// file whole for each range of it.
///
/// It is over the most an app can write in one call, just under 48 MiB, so an app reads back
/// what it wrote. A packed file has no such bound: only the pieces a range touches are opened.
const OPENED_FOR_A_READ: u64 = 64 * 1024 * 1024;

/// The folder of the person's tree a hand-over to a device of theirs lands in:
/// *a thing sent to a device of your own lands in Personal under Inbox*. A protocol name, so the host may know it; the shell's `INBOX` in
/// `guest/apps/kotton-shell/logic/src/view.rs` is the same name, from the same
/// rule, for the sheet that writes there.
const INBOX: &str = "Inbox";

/// Whether a write at `path` is a hand-over — a file written into the person's
/// Inbox, at any depth under it.
///
/// **Read from where the write lands, never from who wrote it.** The sheet does
/// not say it is handing a file over and need not: the landing place is the
/// hand-over's whole mechanism, so a write there is one by
/// definition, whichever app made it. Every other write keeps the schedule it
/// had. `path` is the canonical form `service_files_call` in `core/app` hands
/// the tree — absolute, `/`-separated, `..` resolved.
fn is_a_hand_over(path: &str) -> bool {
    path.strip_prefix('/')
        .and_then(|rest| rest.strip_prefix(INBOX))
        .and_then(|rest| rest.strip_prefix('/'))
        .is_some_and(|name| !name.is_empty())
}

/// What a write to the record of what is kept is answered. To an app nothing is there.
const THE_RECORD_IS_KOTTONS: &str = "this is where Kotton records what is kept, and no app writes there";

/// A file of the person's being written a piece at a time.
struct StreamedWrite {
    sink: Box<dyn kotton_sys::store::ObjectSink>,
    /// Whom to signal for once it is there, where it lands in Inbox.
    hand_over: Option<(kotton_sync::engine::HandOverSignal, String)>,
}

#[async_trait::async_trait]
impl kotton_app::daemon::apps::FileSink for StreamedWrite {
    async fn push(&mut self, bytes: &[u8]) -> Result<(), String> {
        self.sink.push(bytes).await.map_err(|e| e.to_string())
    }

    async fn commit(&mut self) -> Result<bool, String> {
        match self.sink.commit_new().await {
            Ok(()) => {}
            Err(kotton_sys::store::ObjectStorageError::AlreadyExists(_)) => return Ok(false),
            Err(e) => return Err(e.to_string()),
        }
        self.landed();
        Ok(true)
    }

    async fn commit_over(&mut self, expect: &str, keep_replaced: bool) -> Result<Option<String>, String> {
        let written = match self.sink.commit_over(expect, keep_replaced).await {
            Ok(written) => written,
            Err(kotton_sys::store::ObjectStorageError::NotTheContent(_)) => return Ok(None),
            Err(e) => return Err(e.to_string()),
        };
        self.landed();
        Ok(Some(written))
    }
}

impl StreamedWrite {
    fn landed(&self) {
        if let Some((hand_overs, user_id)) = &self.hand_over {
            hand_overs.landed(user_id);
        }
    }
}

#[async_trait::async_trait]
impl kotton_app::daemon::apps::PersonalTree for DaemonPersonalTree {
    async fn read(&self, path: &str, offset: u64, length: u32) -> Result<Vec<u8>, String> {
        if is_the_record_of_what_is_kept(path) {
            return Err("not found".to_string());
        }
        if let Some(size) = self.tree()?.opened_whole(path).await.map_err(|e| format!("{e:#}"))? {
            if size > self.opens_at_most {
                return Err(format!(
                    "over the limit: a file not yet packed is opened whole for each read of it, and one of more than \
                     {} bytes is not; this one is {size}",
                    self.opens_at_most
                ));
            }
        }
        let read = self.tree()?.read_file_range(path, offset, length.into()).await;
        read.map(|(bytes, _total)| bytes).map_err(|e| format!("{e:#}"))
    }

    /// A write, and — when it lands in Inbox — the signal that a hand-over is
    /// waiting to enter the log. After the write returns, never before: the
    /// engine packs what is loose when it runs, and a signal sent ahead of the
    /// bytes could pack without them.
    async fn write(&self, path: &str, data: &[u8]) -> Result<(), String> {
        if is_the_record_of_what_is_kept(path) {
            return Err(THE_RECORD_IS_KOTTONS.to_string());
        }
        self.tree()?.write_file(path, data).await.map_err(|e| format!("{e:#}"))?;
        if self.is_a_hand_over(path) {
            self.hand_overs.landed(&self.user_id);
        }
        Ok(())
    }

    /// [`Self::write`] only where nothing is, with the same refusal and the same signal.
    async fn write_new(&self, path: &str, data: &[u8]) -> Result<bool, String> {
        if is_the_record_of_what_is_kept(path) {
            return Err(THE_RECORD_IS_KOTTONS.to_string());
        }
        let written = self.tree()?.write_new_file(path, data).await.map_err(|e| format!("{e:#}"))?;
        if written && self.is_a_hand_over(path) {
            self.hand_overs.landed(&self.user_id);
        }
        Ok(written)
    }

    /// [`Self::write_new`] a piece at a time, with the same refusal, and the same signal once the file
    /// is there.
    async fn begin_write(&self, path: &str) -> Result<Option<Box<dyn kotton_app::daemon::apps::FileSink>>, String> {
        if is_the_record_of_what_is_kept(path) {
            return Err(THE_RECORD_IS_KOTTONS.to_string());
        }
        let Some(sink) = self.tree()?.begin_new_file_write(path).await.map_err(|e| format!("{e:#}"))? else {
            return Ok(None);
        };
        let hand_over = self.is_a_hand_over(path).then(|| (self.hand_overs.clone(), self.user_id.clone()));
        Ok(Some(Box::new(StreamedWrite { sink, hand_over })))
    }

    async fn content_id(&self, path: &str) -> Result<Option<String>, String> {
        if is_the_record_of_what_is_kept(path) {
            return Ok(None);
        }
        self.tree()?.content_id(path).await.map_err(|e| format!("{e:#}"))
    }

    /// A packing pass over the drive's store on this device, which is the one that keeps files loose. A pass
    /// runs beside a write, a delete and another pass, so this waits on no mount's lock, as a delete
    /// that packs first does not.
    async fn pack(&self) -> Result<(), String> {
        self.tree()?.pack().await.map_err(|e| format!("{e:#}"))
    }

    /// [`Self::write`] that keeps what it replaces, and the same signal.
    async fn replace(&self, path: &str, data: &[u8]) -> Result<(), String> {
        if is_the_record_of_what_is_kept(path) {
            return Err(THE_RECORD_IS_KOTTONS.to_string());
        }
        self.tree()?.replace_file(path, data).await.map_err(|e| format!("{e:#}"))?;
        if self.is_a_hand_over(path) {
            self.hand_overs.landed(&self.user_id);
        }
        Ok(())
    }

    /// `not found`, in those words, when there was nothing to delete — what
    /// `files.delete-file` promises the guest. Asked first because the store
    /// deletes an absent key as quietly as a present one.
    async fn delete(&self, path: &str) -> Result<(), String> {
        use kotton_store::runtime::user::files::PathKind;
        if is_the_record_of_what_is_kept(path) {
            return Err("not found".to_string());
        }
        match self.tree()?.path_kind(path).await {
            Ok(Some(PathKind::File)) => {}
            Ok(_) => return Err("not found".to_string()),
            Err(e) => return Err(format!("{e:#}")),
        }
        self.tree()?.delete_file(path).await.map_err(|e| format!("{e:#}"))
    }

    async fn delete_dir(&self, path: &str) -> Result<(), String> {
        if is_the_record_of_what_is_kept(path) {
            return Err("not found".to_string());
        }
        self.tree()?.delete_dir(path).await.map_err(|e| format!("{e:#}"))
    }

    async fn create_dir(&self, path: &str) -> Result<(), String> {
        if is_the_record_of_what_is_kept(path) {
            return Err(THE_RECORD_IS_KOTTONS.to_string());
        }
        self.tree()?.create_dir(path).await.map_err(|e| format!("{e:#}"))
    }

    /// And the signal [`Self::write`] gives, where what is renamed is in Inbox after it.
    async fn rename(&self, path: &str, name: &str, longest: usize) -> Result<(), String> {
        if is_the_record_of_what_is_kept(path) {
            return Err("not found".to_string());
        }
        let folder = path.rfind('/').map_or("", |slash| &path[..slash]);
        let to = format!("{folder}/{name}");
        if is_the_record_of_what_is_kept(&to) {
            return Err(THE_RECORD_IS_KOTTONS.to_string());
        }
        self.tree()?.rename(path, name, longest).await.map_err(|e| format!("{e:#}"))?;
        // What is beneath it, where it is a folder that is now Inbox itself.
        if self.is_a_hand_over(&format!("{to}/.")) {
            self.hand_overs.landed(&self.user_id);
        }
        Ok(())
    }

    async fn list(
        &self,
        path: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<kotton_wire::runner::RunnerDirEntry>, String> {
        if is_the_record_of_what_is_kept(path) {
            return Ok(vec![]);
        }
        // One more than is asked for, since the record's folder may be among them.
        let page = self.tree()?.list_children_page(path, after, limit.saturating_add(1)).await;
        let mut page = page.map_err(|e| format!("{e:#}"))?;
        page.retain(|child| !is_the_record_of_what_is_kept(&format!("{path}/{}", child.name)));
        page.truncate(limit);
        Ok(page
            .into_iter()
            .map(|c| kotton_wire::runner::RunnerDirEntry {
                name: c.name,
                is_dir: c.is_dir,
                size: c.size,
                modified: c.modified,
            })
            .collect())
    }

    async fn kind(&self, path: &str) -> Result<Option<kotton_wire::runner::RunnerPathKind>, String> {
        use kotton_store::runtime::user::files::PathKind;
        use kotton_wire::runner::RunnerPathKind;
        if is_the_record_of_what_is_kept(path) {
            return Ok(None);
        }
        Ok(match self.tree()?.path_kind(path).await.map_err(|e| format!("{e:#}"))? {
            Some(PathKind::File) => Some(RunnerPathKind::File),
            Some(PathKind::Dir) => Some(RunnerPathKind::Dir),
            None => None,
        })
    }

    async fn stamp(&self, path: &str) -> Result<Option<(u64, Option<u64>)>, String> {
        if is_the_record_of_what_is_kept(path) {
            return Err("not found".to_string());
        }
        self.tree()?.file_stamp(path).await.map(Some).map_err(|e| format!("{e:#}"))
    }

    /// Without what was deleted from the record of what is kept, which to an app is not there.
    async fn deleted(&self) -> Result<Vec<kotton_wire::runner::RunnerDeletedEntry>, String> {
        let mut files = self.tree()?.deleted_files().await.map_err(|e| format!("{e:#}"))?;
        files.retain(|file| !is_the_record_of_what_is_kept(&file.path));
        Ok(files
            .into_iter()
            .map(|file| kotton_wire::runner::RunnerDeletedEntry {
                id: file.id,
                name: file.path,
                size: file.size,
                deleted: file.at,
                expires: file.expires,
            })
            .collect())
    }

    /// A file no app is shown is left as one no longer kept is, and the store is not asked.
    async fn put_back(&self, asks: &[kotton_wire::runner::RunnerPutBackAsk]) -> Result<Vec<String>, String> {
        let places = self.places_of_deleted().await?;
        let mut back = Vec::new();
        for ask in asks {
            let Some(place) = places.get(&ask.id) else {
                continue;
            };
            let to = ask.other_name.as_ref().map(|other| match place.rsplit_once('/') {
                Some((folder, _)) => format!("{folder}/{other}"),
                None => other.clone(),
            });
            if to.as_deref().is_some_and(is_the_record_of_what_is_kept) {
                return Err(THE_RECORD_IS_KOTTONS.to_string());
            }
            // The name was measured by itself, and what it makes is a path an app is to name.
            if to.as_ref().is_some_and(|to| to.len() > MAX_FILE_PATH) {
                return Err(format!("over the limit: a path may be {MAX_FILE_PATH} bytes"));
            }
            back.push((ask.id.clone(), to));
        }
        let mut left: std::collections::HashSet<String> = match back.is_empty() {
            true => Default::default(),
            false => self.tree()?.put_back(&back).await.map_err(|e| format!("{e:#}"))?.into_iter().collect(),
        };
        left.extend(asks.iter().filter(|ask| !places.contains_key(&ask.id)).map(|ask| ask.id.clone()));
        // In the order asked, each once.
        Ok(asks.iter().filter_map(|ask| left.take(&ask.id)).collect())
    }

    /// An id that an app is shown no file by is passed over, and the store is not asked for it.
    async fn delete_now(&self, ids: &[String]) -> Result<(), String> {
        let places = self.places_of_deleted().await?;
        let kept: Vec<String> = ids.iter().filter(|id| places.contains_key(*id)).cloned().collect();
        if kept.is_empty() {
            return Ok(());
        }
        self.tree()?.delete_now(&kept).await.map_err(|e| format!("{e:#}"))
    }
}

impl DaemonPersonalTree {
    fn tree(&self) -> Result<kotton_store::runtime::user::files::PersonTree<'_>, String> {
        match &self.drive {
            Some(id) => self.store.own_drive(id).map_err(|why| format!("{why:#}")),
            None => Ok(self.store.tree_in_data()),
        }
    }

    fn is_a_hand_over(&self, path: &str) -> bool {
        self.drive.is_none() && is_a_hand_over(path)
    }

    /// Where each deleted file that an app is shown was, by its id.
    async fn places_of_deleted(&self) -> Result<std::collections::HashMap<String, String>, String> {
        use kotton_app::daemon::apps::PersonalTree as _;
        Ok(self.deleted().await?.into_iter().map(|file| (file.id, file.name)).collect())
    }
}

/// This person's roots, resolved the way a launch resolves them.
///
/// `core/app` replays the AID from the local KEL before calling
/// [`AppHost::user_roots`]; the occupant host has no `AppHost` to call, so this
/// is the same two steps as one function. `Err` where there is no chain to
/// name the person by, where their store is not loaded or holds no keys, or
/// where the sealed index will not open — every one is *this device cannot
/// say*, never *there are no roots*.
///
/// [`AppHost::user_roots`]: kotton_app::daemon::apps::AppHost::user_roots
pub(crate) fn user_runner_roots(
    users: &crate::residency::UserRegistry,
    base: &Path,
    user_id: &str,
) -> Result<Vec<RunnerRoot>, RootsUnread> {
    let own_aid = kotton_identity::kel_store::load_chain(base, user_id)
        .ok()
        .and_then(|chain| chain.into_iter().next())
        .map(|inception| inception.aid.to_string())
        .ok_or_else(|| {
            tracing::warn!(
                user = %user_id,
                "roots: no KEL chain names this person, so their index cannot be opened \
                 under the right member (RFC-0038 8c)"
            );
            RootsUnread::NoIdentity
        })?;
    roots_of(users, user_id, &own_aid)
}

/// The roots a guest may be handed, out of the person's whole set.
///
/// **The core root is not among them, and that is the fix rather than a
/// filter on a surface.** The core root is the index's *home* and not a place: it holds the
/// root index, the identity material, the device set and the settings, and
/// nothing in it is a folder a person browses. A `RunnerRoot` carries
/// `tree_path`, and `roots.tree` turns any root a guest holds into a directory
/// handle on that path — so naming core to a guest *is* handing it the index,
/// and an app granted `roots` so a file browser could draw a sidebar could read
/// every root the person has, who each is shared with, and which vault each is
/// kept at. **That handle can write where the host hands a root writable** —
/// nowhere until the owner
/// rules — so this filter is also what would stand between the occupant and
/// overwriting the index, the device set and the settings: a person is a
/// member of every root they can name, and core is not one they can name.
///
/// Not naming it deletes the handle rather than guarding it (`CLAUDE.md`, the
/// second design test): there is no `RootHandle` for core for `roots.tree` to
/// refuse, so no check in the sandbox is necessary and none was added. The
/// shell already drew no row for it, which is the surface half of the same
/// finding and not the same thing as the reach being closed.
///
/// **Sealing the index does not make this unnecessary.** It makes it sharper: a
/// guest walking the core tree today would read `roots.sealed`, which it cannot
/// open — but it would also see the routing half, the device set and every
/// other thing the core root holds, and "it is only ciphertext" is not a reason to
/// hand somebody a tree that is none of their business.
fn runner_roots(
    set: &kotton_store::runtime::roots::RootSet,
    user_dir: &Path,
    own_aid: &str,
) -> Vec<RunnerRoot> {
    use kotton_store::runtime::roots::{Kept, Residency};
    use kotton_wire::runner::{RunnerKeeping, RunnerResidency, RunnerRootMember, RunnerRootTarget};

    set.all()
        .into_iter()
        .filter(|root| !root.is_core())
        .map(|root| RunnerRoot {
            members: root
                .members
                .iter()
                .map(|aid| RunnerRootMember {
                    // The host decides this, as it does for a paired
                    // device: a guest cannot recognise an AID it has no
                    // other way to know.
                    is_you: aid == own_aid,
                    aid: aid.clone(),
                })
                .collect(),
            targets: root
                .targets
                .iter()
                .map(|t| RunnerRootTarget {
                    handle: t.handle.clone(),
                    label: t.label.clone(),
                })
                .collect(),
            residency: match root.residency {
                Residency::Full => RunnerResidency::Full,
                Residency::OnDemand => RunnerResidency::OnDemand,
            },
            kept: match root.kept() {
                Kept::ThisDeviceOnly => RunnerKeeping::ThisDeviceOnly,
                Kept::Replicated => RunnerKeeping::Replicated,
                Kept::NotYetKeptAnywhereButHere => RunnerKeeping::NotYetKeptAnywhereButHere,
            },
            // **Only a tree of the root's own**, and empty otherwise — which the
            // sandbox's `roots.tree` answers with *no tree* and `runner_profile`
            // grants nothing for. *This PC*'s tree is the VFS mount, and what an
            // app may do there is its `files` grant's to say through the one
            // handle minted from it: handing the same directory over here too,
            // as a handle that writes, let an occupant the person approved only
            // to *read* its files write them. One tree, one door.
            tree_path: root
                .tree_of_its_own(user_dir)
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
            // **And the host says which root that is**, from the store's own
            // marker, so the file browser draws the granted handle and the root
            // it adopts as one row without matching a name — *This PC*, the
            // one root everyone starts with; *Personal* on a device whose first
            // run named it so; or whatever the person renamed it to.
            granted: root.adopts_the_mount(),
            // **Read-only until the owner rules** on whether the occupant may
            // write in a root's tree. The person is a member of every root here
            // and a member may write — but the occupant is software any
            // installed app can be designated, and no capability means no data
            // reach, no code path reaches user data without a grant, and a
            // grant to software is not membership (`docs/design/grants.md`): so
            // designation alone reaches no data. The write is built and
            // withheld here, in the one place both the sandbox's handle and the
            // runner's kernel profile read it from. A yes flips this line and
            // amends the design pages that say so on the same branch.
            writable: false,
            id: root.id,
            name: root.name,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{is_a_hand_over, runner_roots};

    /// **A write is a hand-over when it lands in Inbox, and only then.**
    ///
    /// The paths are the canonical ones `service_files_call` hands the tree.
    /// Inbox itself is a folder, not a write; a name that only begins with
    /// *Inbox*, or an Inbox one folder down, is not the person's Inbox.
    #[test]
    fn a_write_is_a_hand_over_when_it_lands_in_inbox_and_only_then() {
        assert!(is_a_hand_over("/Inbox/beach.jpg"));
        assert!(is_a_hand_over("/Inbox/beach 2.jpg"));
        assert!(is_a_hand_over("/Inbox/from the trip/beach.jpg"));
        for not_one in [
            "/Inbox",
            "/Inbox/",
            "/Inboxes/beach.jpg",
            "/InboxAll/beach.jpg",
            "/inbox/beach.jpg",
            "/photos/Inbox/beach.jpg",
            "/beach.jpg",
            "Inbox/beach.jpg",
        ] {
            assert!(!is_a_hand_over(not_one), "{not_one} read as a hand-over");
        }
    }
    use kotton_store::runtime::roots::{Owner, Residency, RootSet, RoutingIndex};
    use kotton_store::runtime::user::UserStore;
    use kotton_store::runtime::UserKeys;

    const AID: &str = "did:kel:z6MkPersonsOwnAid";

    /// **A guest holding `roots` is never named the core root, so there is no
    /// handle on the tree the index lives in.**
    ///
    /// The three calls a guest makes are `list-roots`, `tree` and
    /// `list-entries`, and this drives the host's side of all three: the list it
    /// is answered, the path each root in that list resolves to, and what is
    /// inside it. `roots.tree` turns a `RunnerRoot` into a handle on
    /// `tree_path` — one that can write where the host says so — and
    /// `list-entries` is
    /// `read_dir` on it, so a root that is not
    /// in the list is a directory the guest has no way to name — there is no
    /// refusal to write because there is nothing left to refuse.
    ///
    /// The last assertion is the one that makes the rest mean anything: the
    /// index really is in the core tree, so a list that named core would be a
    /// list that handed it over.
    #[test]
    fn a_guest_is_never_named_the_core_root_whose_tree_holds_the_index() {
        let temp = tempfile::tempdir().unwrap();
        let user_dir = temp.path().join("users").join("alice");
        let store = UserStore::create(
            "alice",
            "did:key:z6MkAliceDevice",
            user_dir.clone(),
            UserKeys::new(Some([7u8; 32])),
            &kotton_store::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap();
        let mut set = store.roots(AID, None).unwrap();
        set.add("Family", Owner::ThePerson, vec![AID.to_string()], Vec::new(), Residency::Full)
            .unwrap();

        // `list-roots`: the person's roots, and the core root is not one of the
        // rows a guest is answered.
        let listed = runner_roots(&set, store.base_dir(), AID);
        assert!(
            !listed.is_empty(),
            "a guest that is answered nothing at all proves nothing here"
        );
        assert!(
            listed.iter().all(|r| r.id != "core" && r.name != "Core"),
            "the core root was named to a guest: {:?}",
            listed.iter().map(|r| &r.name).collect::<Vec<_>>()
        );

        // `tree` then `list-entries`: every tree a guest can name, walked the
        // way the sandbox walks one — and the index is in none of them.
        let core_tree = user_dir.join("core");
        for root in listed.iter().filter(|r| !r.tree_path.is_empty()) {
            let tree = std::path::PathBuf::from(&root.tree_path);
            assert_ne!(tree, core_tree, "a guest was handed the core root's tree");
            for entry in std::fs::read_dir(&tree).unwrap() {
                let name = entry.unwrap().file_name();
                assert_ne!(name, std::ffi::OsStr::new(RootSet::SEALED_FILE));
                assert_ne!(name, std::ffi::OsStr::new(RoutingIndex::FILE));
            }
        }

        // And the index is in the core root's tree, which is what the two
        // assertions above are about.
        assert!(core_tree.join(RootSet::SEALED_FILE).exists());
        assert!(core_tree.join(RoutingIndex::FILE).exists());
    }

    /// **The runner is handed no path to *This PC*'s tree, so its files have one door, the
    /// `files` grant** — **and it is handed the word that this is the granted root**, so
    /// the sidebar draws it once without matching a name.
    ///
    /// The contract's `roots` tells an app a root's name, members, targets, and how it is
    /// held and kept; it has no function that opens a root's tree. `tree_path` is on the
    /// runner's wire, and `runner_profile` reads it: a tree named there is one the kernel
    /// lets the runner reach. *This PC*'s tree is the VFS mount, which the daemon answers
    /// for call by call against the grant. So the adopting root is listed with an empty
    /// `tree_path`, and `runner_profile` grants nothing for it.
    ///
    /// A root the person made is still handed its own tree, which is the
    /// control: a projection that handed nothing would pass the rest.
    #[test]
    fn this_pc_is_listed_with_no_tree_and_as_granted_so_its_files_have_one_door() {
        let temp = tempfile::tempdir().unwrap();
        let user_dir = temp.path().join("users").join("alice");
        let store = UserStore::create(
            "alice",
            "did:key:z6MkAliceDevice",
            user_dir.clone(),
            UserKeys::new(Some([7u8; 32])),
            &kotton_store::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap();
        let mut set = store.roots(AID, None).unwrap();
        let family = set
            .add("Family", kotton_store::runtime::roots::Owner::ThePerson, vec![AID.to_string()], Vec::new(), Residency::Full)
            .unwrap();

        let listed = runner_roots(&set, store.base_dir(), AID);
        let granted: Vec<&kotton_wire::runner::RunnerRoot> =
            listed.iter().filter(|r| r.granted).collect();
        assert_eq!(granted.len(), 1, "exactly one root is the granted tree: {listed:?}");
        let this_pc = granted[0];
        assert_eq!(
            this_pc.name,
            kotton_store::runtime::roots::Root::THIS_PC,
            "the granted root is the one first run named This PC"
        );
        assert!(
            this_pc.tree_path.is_empty(),
            "This PC was handed its tree, the VFS mount, beside the files grant that governs it: {}",
            this_pc.tree_path
        );
        assert!(!listed.iter().any(|r| r.name == "Core"), "the core root is never listed");
        let mount = user_dir.join(kotton_store::runtime::roots::VFS_TREE);
        for root in &listed {
            assert!(
                !std::path::Path::new(&root.tree_path).starts_with(&mount) || root.tree_path.is_empty(),
                "{} was handed a tree inside the VFS mount: {}",
                root.name,
                root.tree_path
            );
        }
        let made = listed.iter().find(|r| r.id == family).expect("Family is listed");
        assert_eq!(
            std::path::PathBuf::from(&made.tree_path),
            user_dir.join("roots").join(&family),
            "a root the person made is handed its own tree"
        );
    }

    /// **No root is handed to the occupant writable until the owner rules** on
    /// whether it may write in a root's tree.
    ///
    /// The write path is built — `roots.tree` honours `RunnerRoot::writable`
    /// and `runner_profile` grants `Write` where it is set — and withheld here,
    /// because the occupant writing a root on its designation alone crosses
    /// *a grant to software is not membership*, and that is the owner's to
    /// answer rather than a default's. A root the person made is the case that
    /// matters: it is the one a yes would make writable.
    #[test]
    fn no_root_is_handed_writable_until_the_owner_rules() {
        let temp = tempfile::tempdir().unwrap();
        let user_dir = temp.path().join("users").join("alice");
        let store = UserStore::create(
            "alice",
            "did:key:z6MkAliceDevice",
            user_dir.clone(),
            UserKeys::new(Some([7u8; 32])),
            &kotton_store::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap();
        let mut set = store.roots(AID, None).unwrap();
        let family = set
            .add("Family", kotton_store::runtime::roots::Owner::ThePerson, vec![AID.to_string()], Vec::new(), Residency::Full)
            .unwrap();

        let listed = runner_roots(&set, store.base_dir(), AID);
        assert!(listed.iter().any(|r| r.id == family && !r.tree_path.is_empty()), "the control");
        for root in &listed {
            assert!(
                !root.writable,
                "{} was handed writable before the owner ruled that designation is enough",
                root.name
            );
        }
    }

    /// **The ruled-yes shape**: if the owner rules that the occupant may write a
    /// root it is designated for, a root the person made is handed writable and
    /// *Personal* still is not (its door is the `files` grant). Ignored, and not because it is flaky: the gate it
    /// holds is the owner's ruling on whether a member writes in a root's tree,
    /// and it is un-ignored in the commit that flips `runner_roots`.
    #[test]
    #[ignore = "ruled-yes shape: waits on the owner's answer to question 1 on TASK-a-member-writes-in-a-roots-tree"]
    fn a_root_the_person_made_is_handed_writable_once_the_owner_rules_yes() {
        let temp = tempfile::tempdir().unwrap();
        let user_dir = temp.path().join("users").join("alice");
        let store = UserStore::create(
            "alice",
            "did:key:z6MkAliceDevice",
            user_dir.clone(),
            UserKeys::new(Some([7u8; 32])),
            &kotton_store::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap();
        let mut set = store.roots(AID, None).unwrap();
        let family = set
            .add("Family", kotton_store::runtime::roots::Owner::ThePerson, vec![AID.to_string()], Vec::new(), Residency::Full)
            .unwrap();
        let listed = runner_roots(&set, store.base_dir(), AID);
        for root in &listed {
            assert_eq!(root.writable, root.id == family, "{}", root.name);
        }
    }

    /// **An admitted vault is listed, and a rebuilt routing half does not make
    /// it the target of a root the person kept here.**
    ///
    /// The state: a person with a vault that is both
    /// admitted (an own-device member under the blind posture, which is what
    /// the readout lists) and synced to (a Kotton remote, which is what first
    /// run and the roots' labels read). First run makes it *Personal*'s target —
    /// the migration, since *Personal* is already kept there — and the person
    /// makes a second root and keeps it nowhere but here. Then the routing half
    /// is lost, as a cleared chip or an interrupted save loses it.
    ///
    /// After the reopen, *Personal* is still kept at the vault, the second root
    /// is still kept nowhere, and the readout still lists the vault and says
    /// what it holds. Make `RootSet::read_halves` take its rebuilt targets from
    /// the enrolled set again and the second assertion is the one that fails.
    #[tokio::test]
    async fn a_rebuilt_routing_half_keeps_a_root_kept_here_off_an_admitted_vault() {
        use kotton_peer::membership::Membership as _;
        use kotton_schemas::membership::{Ceremony, Member, Posture, Role};
        use kotton_store::runtime::roots::Kept;

        // An own device's member is named by its key's derivation (kottonllc/kotton#597, 27A).
        let vault_key = ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]).verifying_key().to_bytes();
        let vault = kotton_crypto::DidKeyMethod::from_public_key_bytes(&vault_key).unwrap().to_string();
        let temp = tempfile::tempdir().unwrap();
        let user_dir = temp.path().join("users").join("alice");
        let store = UserStore::create(
            "alice",
            "did:key:z6MkAliceDevice",
            user_dir.clone(),
            UserKeys::new(Some([7u8; 32])),
            &kotton_store::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap();

        // Admitted: what `finalize_enrolled_node` writes.
        store
            .write_member(&Member {
                did: vault.clone(),
                public_key: vault_key,
                role: Role::OwnDevice,
                admitted_by: Ceremony::DeviceEnroll,
                added_at: "2026-09-23T00:00:00Z".to_string(),
                posture: Some(Posture::BlindStorage),
                label: Some("vault".to_string()),
                reach: None,
            })
            .await
            .unwrap();
        // Synced to: what `sync_mount` registers the first time it pushes.
        let shelf = store.local_store_with(
            temp.path().join("shelf"),
            kotton_fs::OsFilesystem,
            kotton_wire::remote::KeyFormat::Blinded,
        );
        store
            .add_remote(
                "vault".to_string(),
                shelf,
                kotton_wire::remote::RemoteConfig {
                    backend: kotton_wire::remote::RemoteBackend::Kotton {
                        peer_did: vault.clone(),
                        label: "vault".to_string(),
                    },
                    cache_dir: None,
                    key_format: kotton_wire::remote::KeyFormat::Blinded,
                },
            )
            .unwrap();

        let mut set = store.roots(AID, None).unwrap();
        let personal = set.personal().expect("first run lays down This PC").id;
        let kept_here = set
            .add("Drafts", Owner::ThePerson, vec![AID.to_string()], Vec::new(), Residency::Full)
            .unwrap();

        std::fs::remove_file(RoutingIndex::path(&user_dir)).unwrap();
        let reopened = store.roots(AID, None).unwrap();

        assert_eq!(
            reopened.get(&personal).unwrap().targets.iter().map(|t| t.handle.as_str()).collect::<Vec<_>>(),
            vec![vault.as_str()],
            "Personal was kept at the vault and came back kept nowhere"
        );
        assert!(
            reopened.get(&kept_here).unwrap().targets.is_empty(),
            "a root kept on this device only was made the vault's by the rebuild"
        );
        assert_eq!(reopened.get(&kept_here).unwrap().kept(), Kept::ThisDeviceOnly);

        // And the readout still lists the vault, and says it holds Personal
        // and not Drafts.
        let admitted = crate::agent::occupant_host::admitted_vaults(&store).await.unwrap();
        let rows = crate::agent::network_readout::vault_rows(
            &admitted,
            &[],
            &runner_roots(&reopened, store.base_dir(), AID),
            &|_| false,
            &[],
            &[],
        );
        assert_eq!(rows.len(), 1, "the admitted vault is listed: {rows:?}");
        assert_eq!(rows[0].label.as_deref(), Some("vault"));
        assert_eq!(rows[0].holds, kotton_store::runtime::roots::Root::THIS_PC);
    }

    // ── A roots failure says which failure it is ─────────────────────────────
    //
    // A roots failure is never drawn as no roots: the three failures this host
    // can see, each its own cause, each one sentence with one full stop. The
    // other two — a launch for nobody, and a person no chain names — are
    // `core/app`'s and are pinned there.

    fn one_sentence(why: kotton_wire::runner::RootsUnread) {
        let words = why.words();
        assert_eq!(words.matches('.').count(), 1, "{why:?}: {words}");
        assert!(words.ends_with('.'), "{why:?}: {words}");
    }

    /// A person whose store this daemon has not loaded.
    #[test]
    fn a_store_that_is_not_loaded_answers_store_not_loaded_and_not_no_roots() {
        let users = crate::residency::UserRegistry::new();
        let answer = super::roots_of(&users, "alice", AID);
        assert_eq!(answer, Err(kotton_wire::runner::RootsUnread::StoreNotLoaded));
        assert_eq!(
            kotton_wire::runner::RootsUnread::StoreNotLoaded.words(),
            "Your account isn't loaded on this device, so Kotton can't list your locations."
        );
        one_sentence(kotton_wire::runner::RootsUnread::StoreNotLoaded);
    }

    /// **The owner's case**: a store loaded without keys — the daemon started
    /// before this identity was unlocked. The index is sealed under keys this
    /// store does not hold, and the answer is *locked*, not *none*.
    #[test]
    fn a_store_with_no_keys_answers_locked_and_not_no_roots() {
        let temp = tempfile::tempdir().unwrap();
        let user_dir = temp.path().join("users").join("alice");
        let keyless = UserStore::create(
            "alice",
            "did:key:z6MkAliceDevice",
            user_dir,
            UserKeys::keyless(),
            &kotton_store::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap();
        assert!(keyless.sealing_keys().is_none(), "the fixture holds no CEK");
        let users = crate::residency::UserRegistry::new();
        users.install_for_a_case("alice".to_string(), std::sync::Arc::new(keyless));

        let answer = super::roots_of(&users, "alice", AID);
        assert_eq!(answer, Err(kotton_wire::runner::RootsUnread::Locked));
        assert_eq!(
            kotton_wire::runner::RootsUnread::Locked.words(),
            "Your files are locked on this device, so Kotton can't list your locations until you unlock."
        );
        one_sentence(kotton_wire::runner::RootsUnread::Locked);
    }

    /// A store with keys whose meaning half will not open: the sealed file is
    /// there and is not an envelope this person's key opens.
    #[test]
    fn a_meaning_half_that_does_not_open_answers_index_unopenable_and_not_no_roots() {
        let temp = tempfile::tempdir().unwrap();
        let user_dir = temp.path().join("users").join("alice");
        let store = UserStore::create(
            "alice",
            "did:key:z6MkAliceDevice",
            user_dir.clone(),
            UserKeys::new(Some([7u8; 32])),
            &kotton_store::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap();
        // First run lays the index down under this person's key…
        store.roots(AID, None).unwrap();
        // …and something overwrites the sealed half with bytes that are not it.
        std::fs::write(RootSet::sealed_path(&user_dir), b"not an envelope").unwrap();
        let users = crate::residency::UserRegistry::new();
        users.install_for_a_case("alice".to_string(), std::sync::Arc::new(store));

        let answer = super::roots_of(&users, "alice", AID);
        assert_eq!(answer, Err(kotton_wire::runner::RootsUnread::IndexUnopenable));
        assert_eq!(
            kotton_wire::runner::RootsUnread::IndexUnopenable.words(),
            "Kotton couldn't open your list of locations on this device."
        );
        one_sentence(kotton_wire::runner::RootsUnread::IndexUnopenable);
    }

    /// And the control: a loaded, keyed store with an index that opens answers
    /// its roots — an empty `Ok` would be a person with none, and this one has
    /// *This PC*. `keys_loaded` is the same fact asked the other way.
    #[test]
    fn a_keyed_store_answers_its_roots_and_says_its_keys_are_loaded() {
        let temp = tempfile::tempdir().unwrap();
        let user_dir = temp.path().join("users").join("alice");
        let store = UserStore::create(
            "alice",
            "did:key:z6MkAliceDevice",
            user_dir,
            UserKeys::new(Some([7u8; 32])),
            &kotton_store::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap();
        let users = crate::residency::UserRegistry::new();
        users.install_for_a_case("alice".to_string(), std::sync::Arc::new(store));

        let roots = super::roots_of(&users, "alice", AID).expect("the index opens");
        assert_eq!(roots.len(), 1, "This PC, and the core root is not listed: {roots:?}");
        assert_eq!(roots[0].name, kotton_store::runtime::roots::Root::THIS_PC);
        assert!(roots[0].granted);
        assert!(
            users
                .get("alice")
                .is_some_and(|s| s.sealing_keys().is_some()),
            "the keyed store is what `keys_loaded` answers true for"
        );
    }

    /// **The daemon makes a guest's folder in the person's sealed store**:
    /// `create-dir` reaches
    /// `UserStore::create_dir` through the same tree `write` does, the folder is
    /// listed empty and answers as a directory, and a second ask is refused in
    /// the WIT's own words.
    #[tokio::test]
    async fn a_guests_folder_is_made_in_the_persons_store() {
        use kotton_app::daemon::apps::PersonalTree as _;
        use kotton_wire::runner::RunnerPathKind;
        let temp = tempfile::tempdir().unwrap();
        let store = UserStore::create(
            "alice",
            "did:key:z6MkAliceDevice",
            temp.path().join("users").join("alice"),
            UserKeys::new(Some([7u8; 32])),
            &kotton_store::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap();
        let (_engine_dir, _engine, tree) = a_tree_with_its_engine(store).await;
        tree.create_dir("/notes/trip").await.expect("made");
        let listed = tree.list("/notes", None, 9).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert!(listed[0].is_dir && listed[0].name == "trip", "{listed:?}");
        assert!(tree.list("/notes/trip", None, 9).await.unwrap().is_empty());
        assert_eq!(tree.kind("/notes/trip").await.unwrap(), Some(RunnerPathKind::Dir));
        assert_eq!(tree.create_dir("/notes/trip").await, Err("already exists".to_string()));
    }

    /// **A file and a folder larger than one call are read whole from the person's store**, a
    /// range and a page at a time. The file is over the 4 MiB one read may ask for.
    #[tokio::test]
    async fn a_file_is_read_in_ranges_and_a_folder_in_pages() {
        use kotton_app::daemon::apps::PersonalTree as _;
        const READ: u32 = 4 * 1024 * 1024;
        let temp = tempfile::tempdir().unwrap();
        let store = UserStore::create(
            "alice",
            "did:key:z6MkAliceDevice",
            temp.path().join("users").join("alice"),
            UserKeys::new(Some([7u8; 32])),
            &kotton_store::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap();
        let (_engine_dir, _engine, tree) = a_tree_with_its_engine(store).await;

        let film: Vec<u8> = (0..READ + 5).map(|i| (i % 251) as u8).collect();
        tree.write("/film", &film).await.expect("write");
        let first = tree.read("/film", 0, READ).await.unwrap();
        let rest = tree.read("/film", READ.into(), READ).await.unwrap();
        assert_eq!((first.len(), rest.len()), (READ as usize, 5));
        assert!([first, rest].concat() == film, "the ranges are not the file");
        for past in [film.len() as u64, film.len() as u64 + 1, u64::MAX] {
            assert_eq!(tree.read("/film", past, READ).await, Ok(vec![]));
        }

        // `a-b` is before `a/`, and after `a` as a name.
        for name in ["é", "b", "a/inside", "a-b", "B"] {
            tree.write(&format!("/folder/{name}"), b"x").await.expect("write");
        }
        let mut listed: Vec<String> = Vec::new();
        loop {
            let page = tree.list("/folder", listed.last().map(String::as_str), 2).await.unwrap();
            listed.extend(page.iter().map(|c| c.name.clone()));
            if page.len() < 2 {
                break;
            }
        }
        assert_eq!(listed, ["B", "a", "a-b", "b", "é"]);
    }

    /// **The record `keep` writes is not one of the files an app is shown**: it is not listed
    /// at the root, where a page is as long as it was asked to be, and at its own path nothing is
    /// there to read, to change or to add to. The person's own read still answers it.
    #[tokio::test]
    async fn the_record_of_what_is_kept_is_not_an_apps_to_see() {
        use kotton_app::daemon::apps::PersonalTree as _;
        use kotton_wire::runner::RunnerPutBackAsk;
        let temp = tempfile::tempdir().unwrap();
        let store = UserStore::create(
            "alice",
            "did:key:z6MkAliceDevice",
            temp.path().join("users").join("alice"),
            UserKeys::new(Some([7u8; 32])),
            &kotton_store::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap();
        let (_engine_dir, _engine, tree) = a_tree_with_its_engine(store).await;
        let record = format!("{}/z6MkAliceDevice.json", kotton_schemas::KEPT_DIR);
        tree.store.write_file(&record, b"{}").await.expect("keep writes it");
        for name in ["/.a", "/.kept-notes", "/z", "/folder/.kept"] {
            tree.write(name, b"x").await.expect("write");
        }

        let names = |page: Vec<kotton_wire::runner::RunnerDirEntry>| page.into_iter().map(|c| c.name).collect::<Vec<_>>();
        assert_eq!(names(tree.list("/", None, 9).await.unwrap()), [".a", ".kept-notes", "folder", "z"]);
        assert_eq!(names(tree.list("/", None, 2).await.unwrap()), [".a", ".kept-notes"], "a page came up short");
        assert_eq!(names(tree.list("/folder", None, 9).await.unwrap()), [".kept"], "a file of theirs by that name");

        for path in [kotton_schemas::KEPT_DIR, &record] {
            assert_eq!(tree.kind(path).await, Ok(None));
            assert!(tree.list(path, None, 9).await.unwrap().is_empty());
            assert_eq!(tree.read(path, 0, 9).await, Err("not found".to_string()));
            assert_eq!(tree.delete(path).await, Err("not found".to_string()));
            assert_eq!(tree.delete_dir(path).await, Err("not found".to_string()));
            assert_eq!(tree.rename(path, "mine", 4096).await, Err("not found".to_string()));
            tree.replace(path, b"x").await.expect_err("an app wrote there");
            tree.write(path, b"x").await.expect_err("an app wrote there");
            tree.create_dir(path).await.expect_err("an app made a folder there");
        }
        for path in ["/z", "/folder"] {
            tree.rename(path, ".kept", 4096).await.expect_err("an app put something there");
        }
        assert_eq!(tree.store.read_file(&record).await.unwrap(), b"{}");

        // Deleted, by the person or by Kotton, it is no more an app's to see, and nothing an app
        // puts back becomes it.
        tree.store.delete_file(&record).await.unwrap();
        let [hidden] = &tree.store.deleted_files().await.unwrap()[..] else { panic!("it was not kept") };
        assert_eq!(tree.deleted().await.unwrap(), []);
        let hidden = hidden.id.clone();
        let ask = |id: &str, name: Option<&str>| [RunnerPutBackAsk { id: id.into(), other_name: name.map(Into::into) }];
        assert_eq!(tree.put_back(&ask(&hidden, None)).await, Ok(vec![hidden.clone()]));
        assert_eq!(tree.put_back(&ask(&hidden, Some("a"))).await, Ok(vec![hidden.clone()]));
        assert_eq!(tree.delete_now(&[hidden]).await, Ok(()));
        assert_eq!(tree.store.deleted_files().await.unwrap().len(), 1);
        tree.delete("/z").await.unwrap();
        let z = tree.deleted().await.unwrap().remove(0).id;
        tree.put_back(&ask(&z, Some(".kept"))).await.expect_err("an app put a file there");
        assert_eq!(tree.put_back(&ask(&z, Some("z 2"))).await, Ok(vec![]), "another name is theirs");
    }

    /// **What an app deletes or replaces is kept, listed where it was, and put back or let go
    /// of by its id**, over the person's own store. A file is never put back over another: it is
    /// left, and what was asked for with it goes back.
    #[tokio::test]
    async fn what_an_app_deletes_is_kept_put_back_and_let_go() {
        use kotton_app::daemon::apps::PersonalTree as _;
        use kotton_wire::runner::RunnerPutBackAsk;
        let temp = tempfile::tempdir().unwrap();
        let store = UserStore::create(
            "alice",
            "did:key:z6MkAliceDevice",
            temp.path().join("users").join("alice"),
            UserKeys::new(Some([7u8; 32])),
            &kotton_store::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap();
        let (_engine_dir, engine, tree) = a_tree_with_its_engine(store).await;
        let not_found = || Err("not found".to_string());
        let at_their_places = |ids: &[String]| -> Vec<_> {
            ids.iter().map(|id| RunnerPutBackAsk { id: id.clone(), other_name: None }).collect()
        };
        let named = |id: &str, name: &str| [RunnerPutBackAsk { id: id.into(), other_name: Some(name.into()) }];
        let names = || async { tree.deleted().await.unwrap().into_iter().map(|f| f.name).collect::<Vec<_>>() };
        let the_one = |name: &'static str| {
            let tree = &tree;
            async move { tree.deleted().await.unwrap().into_iter().find(|f| f.name == name).expect(name) }
        };

        for (path, bytes) in [("/trip/a.md", &b"first"[..]), ("/trip/day/b.md", b"b"), ("/trip-2.md", b"beside")] {
            tree.write(path, bytes).await.unwrap();
        }
        for not_a_folder in ["/", "/none", "/trip/a.md"] {
            assert_eq!(tree.delete_dir(not_a_folder).await, not_found(), "{not_a_folder}");
        }
        tree.delete_dir("/trip").await.unwrap();
        assert_eq!(tree.kind("/trip").await, Ok(None));
        assert_eq!(names().await, ["trip/a.md", "trip/day/b.md"]);
        let a = the_one("trip/a.md").await;
        assert_eq!(a.size, 5);
        assert!(a.expires >= a.deleted + 30 * 24 * 60 * 60, "{a:?}");
        let a = a.id;

        tree.write("/trip/a.md", b"written since").await.unwrap();
        assert_eq!(tree.put_back(&named(&a, "a.md")).await, Ok(vec![a.clone()]));
        let long = "a".repeat(super::MAX_FILE_PATH);
        let b = the_one("trip/day/b.md").await.id;
        let mut one_too_long = at_their_places(std::slice::from_ref(&b));
        one_too_long.extend(named(&a, &long));
        assert!(tree.put_back(&one_too_long).await.unwrap_err().starts_with("over the limit: "));
        assert_eq!(names().await, ["trip/a.md", "trip/day/b.md"], "a refused call put something back");
        assert_eq!(tree.put_back(&[]).await, Ok(vec![]));
        tree.delete_now(&[]).await.unwrap();
        assert_eq!(names().await.len(), 2);

        // Of an id not known, a place that is taken and one that is free, the last goes back.
        let asked = at_their_places(&["del-none".to_string(), a.clone(), b.clone(), "del-none".to_string()]);
        assert_eq!(tree.put_back(&asked).await, Ok(vec!["del-none".to_string(), a.clone()]));
        assert_eq!(tree.read("/trip/a.md", 0, 99).await.unwrap(), b"written since");
        assert_eq!(tree.read("/trip/day/b.md", 0, 99).await.unwrap(), b"b");
        assert_eq!(names().await, ["trip/a.md"]);

        assert_eq!(tree.put_back(&named(&a, "a 2.md")).await, Ok(vec![]));
        assert_eq!(tree.read("/trip/a 2.md", 0, 99).await.unwrap(), b"first");
        assert_eq!(tree.read("/trip/a.md", 0, 99).await.unwrap(), b"written since");
        assert_eq!(tree.put_back(&named(&a, "a 3.md")).await, Ok(vec![a]), "it is no longer kept");
        assert!(names().await.is_empty());

        // A write keeps nothing, and a replace keeps what it replaced.
        tree.write("/trip-2.md", b"written over").await.unwrap();
        assert!(names().await.is_empty());
        tree.replace("/trip-2.md", b"replaced").await.unwrap();
        assert_eq!(tree.read("/trip-2.md", 0, 99).await.unwrap(), b"replaced");
        let replaced = the_one("trip-2.md").await;
        assert_eq!(replaced.size, "written over".len() as u64);
        assert!(!engine.hand_over_waiting("alice"));
        tree.replace("/Inbox/a.md", b"handed over").await.unwrap();
        assert!(engine.hand_over_waiting("alice"), "a replace into Inbox is a hand-over");

        // Of two that were at one place, the first asked for goes back.
        tree.write("/trip-2.md", b"again").await.unwrap();
        tree.delete("/trip-2.md").await.unwrap();
        tree.delete_dir("/trip").await.unwrap();
        let kept = tree.deleted().await.unwrap();
        let ids = |wanted: &str| kept.iter().filter(|f| f.name.starts_with(wanted)).map(|f| f.id.clone()).collect::<Vec<_>>();
        assert_eq!(ids("trip-2.md").len(), 2);
        assert_eq!(tree.put_back(&at_their_places(&ids("trip"))).await, Ok(vec![replaced.id.clone()]));
        assert_eq!(names().await, ["trip-2.md"]);
        assert_eq!(tree.read("/trip-2.md", 0, 99).await.unwrap(), b"again");
        assert_eq!(tree.read("/trip/day/b.md", 0, 99).await.unwrap(), b"b");

        // An id not kept is passed over, and the rest go. Asking twice is no error.
        for _ in 0..2 {
            tree.delete_now(&["del-none".to_string(), replaced.id.clone()]).await.unwrap();
            assert!(names().await.is_empty());
        }
        for id in [replaced.id, String::new()] {
            assert_eq!(tree.put_back(&at_their_places(std::slice::from_ref(&id))).await, Ok(vec![id]));
        }
    }

    /// **A listing the store refuses for what it would cost is answered as that**, in words that
    /// begin as the contract says a refusal past a bound does, and is answered once packed.
    #[tokio::test]
    async fn a_listing_over_what_the_store_may_open_says_that_it_is_over_the_limit() {
        use kotton_app::daemon::apps::PersonalTree as _;
        let temp = tempfile::tempdir().unwrap();
        let store = UserStore::create(
            "alice",
            "did:key:z6MkAliceDevice",
            temp.path().join("users").join("alice"),
            UserKeys::new(Some([7u8; 32])),
            &kotton_store::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap();
        let (_engine_dir, _engine, tree) = a_tree_with_its_engine(store).await;
        for n in 0..=kotton_store::provider::packed::LOOSE_IN_A_PAGE.count {
            tree.store.write_file(&format!("/many/{n}"), b"").await.expect("write");
        }
        let why = tree.list("/many", None, 1).await.unwrap_err();
        assert!(why.starts_with("over the limit: ") && why.len() <= 256, "{why}");

        let mount = tree.store.get_remote("local").unwrap();
        kotton_store::runtime::pack_mount(&*mount, "local").await.unwrap().expect("it packs");
        assert_eq!(tree.list("/many", None, 1).await.unwrap()[0].name, "0");
    }

    /// **A file written a piece at a time is held to what one written whole is**: refused where
    /// Kotton keeps its record, and a hand-over where it lands in Inbox, once it is there and not
    /// before. A pass packs what was written whole, and a transfer packs at half of what a listing
    /// opens.
    #[tokio::test]
    async fn a_streamed_write_holds_what_a_whole_one_does() {
        use kotton_app::daemon::apps::{PersonalTree as _, BYTES_BETWEEN_PACKS, FILES_BETWEEN_PACKS};
        use kotton_wire::runner::RunnerPutBackAsk;
        let within = kotton_store::provider::packed::LOOSE_IN_A_PAGE;
        assert_eq!((FILES_BETWEEN_PACKS * 2, BYTES_BETWEEN_PACKS * 2), (within.count, within.bytes));
        let temp = tempfile::tempdir().unwrap();
        let store = UserStore::create(
            "alice",
            "did:key:z6MkAliceDevice",
            temp.path().join("users").join("alice"),
            UserKeys::new(Some([7u8; 32])),
            &kotton_store::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap();
        let (_engine_dir, engine, tree) = a_tree_with_its_engine(store).await;
        for path in ["/.kept/phone", "/notes/../.kept/phone"] {
            assert_eq!(tree.begin_write(path).await.err().as_deref(), Some(super::THE_RECORD_IS_KOTTONS));
        }

        for (path, hands_over) in [("/film", false), ("/Inbox/film", true)] {
            drop(tree.begin_write(path).await.unwrap().expect("it streams"));
            let mut sink = tree.begin_write(path).await.unwrap().expect("it streams");
            sink.push(b"twelve ").await.unwrap();
            sink.push(b"bytes").await.unwrap();
            assert_eq!(tree.kind(path).await, Ok(None), "it is there before it is whole");
            assert!(!engine.hand_over_waiting("alice"));
            assert_eq!(sink.commit().await, Ok(true));
            assert_eq!(tree.read(path, 0, 99).await.unwrap(), b"twelve bytes");
            assert_eq!(engine.hand_over_waiting("alice"), hands_over);

            // What is there is not written over, whichever way it is asked for.
            assert_eq!(tree.write_new(path, b"another").await, Ok(false));
            let mut sink = tree.begin_write(path).await.unwrap().expect("it streams");
            sink.push(b"another").await.unwrap();
            assert_eq!(sink.commit().await, Ok(false));
            assert_eq!(tree.read(path, 0, 99).await.unwrap(), b"twelve bytes");
        }
        // Over the content expected it is written, and what it replaced is kept where that is asked.
        let first = tree.content_id("/film").await.unwrap().expect("a file is there");
        let over = |bytes: &'static [u8], expect: String, keep: bool| {
            let tree = &tree;
            async move {
                let mut sink = tree.begin_write("/film").await.unwrap().expect("it streams");
                sink.push(bytes).await.unwrap();
                sink.commit_over(&expect, keep).await.unwrap()
            }
        };
        let second = over(b"saved once", first.clone(), true).await.expect("it is what was expected");
        assert_eq!(tree.content_id("/film").await, Ok(Some(second.clone())));
        let third = over(b"saved twice", second, false).await.expect("it is what was expected");
        assert_eq!(over(b"saved late", first, true).await, None);
        assert_eq!(tree.read("/film", 0, 99).await.unwrap(), b"saved twice");
        let kept = tree.deleted().await.unwrap();
        assert_eq!(kept.len(), 1, "{kept:?}");
        tree.delete("/film").await.unwrap();
        assert_eq!(over(b"saved after a delete", third, true).await, None);
        assert_eq!(tree.content_id("/film").await, Ok(None));
        assert_eq!(tree.put_back(&[RunnerPutBackAsk { id: kept[0].id.clone(), other_name: None }]).await, Ok(vec![]));
        assert_eq!(tree.read("/film", 0, 99).await.unwrap(), b"twelve bytes");
        assert_eq!(tree.content_id("/.kept/phone").await, Ok(None));

        assert_eq!(tree.write_new("/.kept/phone", b"").await, Err(super::THE_RECORD_IS_KOTTONS.to_string()));
        assert_eq!(tree.write_new("/new", b"bytes").await, Ok(true));
        assert_eq!(tree.read("/new", 0, 99).await.unwrap(), b"bytes");

        tree.write("/whole", b"loose").await.unwrap();
        assert_eq!(tree.store.opened_whole("/whole").await.unwrap(), Some(5));
        tree.pack().await.unwrap();
        assert_eq!(tree.store.opened_whole("/whole").await.unwrap(), None, "it is packed");
        assert_eq!(tree.read("/whole", 0, 99).await.unwrap(), b"loose");
    }

    /// **A file not yet packed is read up to the size the store may open for one read, and past
    /// it is refused by name.** Packed, it is read, because only what the range touches is opened.
    #[tokio::test]
    async fn a_file_too_large_to_open_whole_is_read_once_it_is_packed() {
        use kotton_app::daemon::apps::PersonalTree as _;
        let temp = tempfile::tempdir().unwrap();
        let store = UserStore::create(
            "alice",
            "did:key:z6MkAliceDevice",
            temp.path().join("users").join("alice"),
            UserKeys::new(Some([7u8; 32])),
            &kotton_store::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap();
        let (_engine_dir, _engine, mut tree) = a_tree_with_its_engine(store).await;
        tree.write("/film", b"twelve bytes").await.expect("write");
        tree.opens_at_most = 12;
        assert_eq!(tree.read("/film", 7, 5).await.unwrap(), b"bytes");
        tree.opens_at_most = 11;
        let why = tree.read("/film", 7, 5).await.unwrap_err();
        assert!(why.starts_with("over the limit: ") && why.contains("11 bytes"), "{why}");

        let mount = tree.store.get_remote("local").unwrap();
        kotton_store::runtime::pack_mount(&*mount, "local").await.unwrap().expect("it packs");
        assert_eq!(tree.read("/film", 7, 5).await.unwrap(), b"bytes");
    }

    /// `one` over another drive of the same person's.
    fn over(one: &super::DaemonPersonalTree, drive: &str) -> super::DaemonPersonalTree {
        super::DaemonPersonalTree {
            store: std::sync::Arc::clone(&one.store),
            drive: Some(drive.to_owned()),
            user_id: one.user_id.clone(),
            hand_overs: one.hand_overs.clone(),
            opens_at_most: one.opens_at_most,
        }
    }

    /// A person's tree in `data` and the tree of a drive of their device's own, over one store, and
    /// the engine a hand-over is told to.
    async fn two_drives() -> (
        [tempfile::TempDir; 2],
        std::sync::Arc<kotton_sync::engine::SyncEngine>,
        super::DaemonPersonalTree,
        super::DaemonPersonalTree,
    ) {
        let temp = tempfile::tempdir().unwrap();
        let shelves = kotton_store::LocalShelves(kotton_fs::OsFilesystem);
        let keys = UserKeys::new(Some([7u8; 32]));
        let store = UserStore::create("alice", "did:key:z6MkAliceDevice", temp.path().join("alice"), keys, &shelves).unwrap();
        let desk = store.make_own_drive("Desk", &shelves).unwrap().id;
        let (engine_dir, engine, data) = a_tree_with_its_engine(store).await;
        let own = over(&data, &desk);
        ([temp, engine_dir], engine, data, own)
    }

    /// **What is deleted in one drive is listed through that drive alone**, and so is every file in it.
    #[tokio::test]
    async fn what_is_deleted_in_one_drive_is_listed_through_that_drive_alone() {
        use kotton_app::daemon::apps::PersonalTree as _;
        let (_dirs, _engine, data, own) = two_drives().await;
        own.write("/a.md", b"in the own drive").await.unwrap();
        assert_eq!((data.kind("/a.md").await, data.list("/", None, 9).await.unwrap().len()), (Ok(None), 0));
        own.delete("/a.md").await.unwrap();
        let names = |files: Vec<kotton_wire::runner::RunnerDeletedEntry>| files.into_iter().map(|file| file.name).collect::<Vec<_>>();
        assert_eq!(names(own.deleted().await.unwrap()), ["a.md"]);
        assert_eq!(names(data.deleted().await.unwrap()), Vec::<String>::new());
    }

    /// **An id from one drive puts nothing back and lets nothing go through another**: it is answered as
    /// one no longer kept, and the file stays where it was.
    #[tokio::test]
    async fn put_back_with_another_drives_id_leaves_it() {
        use kotton_app::daemon::apps::PersonalTree as _;
        let (_dirs, _engine, data, own) = two_drives().await;
        own.write("/a.md", b"kept").await.unwrap();
        own.delete("/a.md").await.unwrap();
        let id = own.deleted().await.unwrap().remove(0).id;
        let ask = [kotton_wire::runner::RunnerPutBackAsk { id: id.clone(), other_name: None }];
        assert_eq!(data.put_back(&ask).await.unwrap(), std::slice::from_ref(&id));
        data.delete_now(std::slice::from_ref(&id)).await.unwrap();
        assert_eq!((data.kind("/a.md").await, own.kind("/a.md").await), (Ok(None), Ok(None)));
        assert_eq!(own.put_back(&ask).await.unwrap(), Vec::<String>::new());
        assert_eq!(own.read("/a.md", 0, 9).await.unwrap(), b"kept");
    }

    /// **A write into the Inbox of a drive of the device's own tells the engine nothing**, by each verb
    /// that writes. The same writes in `data` tell it.
    #[tokio::test]
    async fn a_write_to_inbox_in_an_own_drive_signals_nothing() {
        use kotton_app::daemon::apps::PersonalTree as _;
        let (_dirs, engine, data, own) = two_drives().await;
        own.write("/Inbox/a", b"a").await.unwrap();
        assert!(own.write_new("/Inbox/b", b"b").await.unwrap());
        own.replace("/Inbox/a", b"c").await.unwrap();
        let mut sink = own.begin_write("/Inbox/d").await.unwrap().expect("nothing is there");
        sink.push(b"d").await.unwrap();
        assert!(sink.commit().await.unwrap());
        own.pack().await.unwrap();
        assert!(!engine.hand_over_waiting("alice"), "a write in the device's own drive told the engine");
        data.write("/Inbox/a", b"a").await.unwrap();
        assert!(engine.hand_over_waiting("alice"));
    }

    /// A daemon's host for a person made on it, with what it lends one: the records a drive's facts are
    /// read from.
    struct Facts {
        dir: tempfile::TempDir,
        runtime: std::sync::Arc<kotton_device::DeviceRuntime>,
        store: std::sync::Arc<UserStore>,
        users: crate::residency::UserRegistry,
        record_stores: crate::residency::RecordStores,
        db: std::sync::Arc<sqlx::SqlitePool>,
        device_db: std::sync::Arc<sqlx::SqlitePool>,
        surface: std::sync::Arc<crate::surface_proxy::SurfaceProxy>,
        engine: std::sync::Arc<kotton_sync::engine::SyncEngine>,
        home_hosts: super::super::home_host::Keeper,
        holding: super::super::held_channel::Holding,
    }

    /// The key of the storage in these cases.
    const STORAGE: u8 = 9;

    impl Facts {
        async fn of_alice() -> Self {
            use kotton_device::users::DeviceUsers as _;
            use std::sync::Arc;
            let dir = tempfile::tempdir().unwrap();
            let secrets: Arc<dyn kotton_sys::secret::SecretsStore + Send + Sync> = Arc::new(kotton_secret::MemorySecrets::new());
            let config = kotton_device::config::RuntimeConfig::default();
            let runtime = Arc::new(kotton_device::DeviceRuntime::new_with_secrets(dir.path().to_owned(), config, secrets).await.unwrap());
            let (_, store) = runtime.create_user("alice", "canyon-orbit-velvet-fish-hospital").await.unwrap();
            let db = Arc::new(kotton_record::open_sqlite(&dir.path().join("agent.db")).await.unwrap());
            kotton_device::db::MIGRATOR.run(db.as_ref()).await.unwrap();
            let device_db = Arc::new(kotton_device::db::open_device_db(dir.path(), &db).await.unwrap());
            let users = crate::residency::UserRegistry::new();
            users.install_for_a_case("alice".into(), Arc::clone(&store));
            let record_stores = crate::residency::RecordStores::new();
            let dbs = Arc::new(std::sync::RwLock::new(std::collections::HashMap::new()));
            let resources =
                crate::residency::DaemonUserResources::new(users.clone(), record_stores.clone(), dbs, Arc::clone(&runtime), None);
            let engine = kotton_sync::engine::SyncEngine::new(Arc::clone(&db), Arc::clone(&runtime), resources);
            let surface = Arc::new(crate::surface_proxy::SurfaceProxy::new());
            let home_hosts = super::super::home_host::Keeper::new(
                dir.path().join("no-host"),
                dir.path().to_owned(),
                Arc::clone(&device_db),
                Default::default(),
                Arc::clone(&surface),
            );
            Self { dir, runtime, store, users, record_stores, db, device_db, surface, engine, home_hosts, holding: Default::default() }
        }

        fn host(&self) -> super::DaemonAppHost<'_> {
            super::DaemonAppHost {
                events: self.runtime.event_bus(),
                surface: &self.surface,
                runner: self.dir.path(),
                shipped_apps: self.dir.path(),
                runtime: &self.runtime,
                users: &self.users,
                record_stores: &self.record_stores,
                db: &self.db,
                device_db: &self.device_db,
                hand_overs: self.engine.hand_over_signal(),
                engine: &self.engine,
                home_hosts: &self.home_hosts,
                holding: &self.holding,
            }
        }

        async fn of(&self, drive: &str) -> Option<super::RunnerDriveFacts> {
            use super::AppHost as _;
            self.host().drive_facts("alice", drive).await
        }

        /// Alice's drives as an app of hers can be given them: the id and the name of each.
        async fn told(&self) -> Vec<(String, String)> {
            use super::AppHost as _;
            self.host().drives("alice").await.into_iter().map(|drive| (drive.id, drive.name)).collect()
        }

        /// The drive this device makes for alice as her identity comes to it: its id and its name.
        async fn first_of_her_own(&self) -> (String, String) {
            use kotton_device::users::drive_verbs;
            let made = drive_verbs::first_of_its_own(&self.runtime, &self.store, &self.db, "alice").await;
            assert_eq!(made, Some(kotton_wire::ipc::FirstDrive::Made { name: drive_verbs::STARTING_NAME.into() }));
            let drive = self.store.own_drives().unwrap().remove(0);
            (drive.id, drive.name)
        }

        /// Alice's first drive is at a storage she calls `label`, and is added here.
        async fn a_storage_keeps_the_first(&self, label: &str) {
            self.a_storage_lists_the_first(label).await;
            super::added::add(&self.runtime, &self.db, "alice", kotton_schemas::FIRST_DRIVE_ID).await.unwrap();
        }

        /// Alice's first drive is at a storage she calls `label`, and nothing is said of it here.
        async fn a_storage_lists_the_first(&self, label: &str) {
            use kotton_peer::daemon::{db, drives};
            let key = ed25519_dalek::SigningKey::from_bytes(&[STORAGE; 32]).verifying_key().to_bytes();
            let named = kotton_crypto::ed25519::VerifyingKey::from_bytes(&key).unwrap();
            db::insert_paired_node(&self.db, label, "alice", &named, "[]", 0, None).await.unwrap();
            drives::record(&self.db, "alice", &key).await.unwrap();
            let listed = drives::Listed {
                tree: kotton_wire::ipc::MadeDrive([1; 16]).tree(),
                name: "personal".into(),
                id: kotton_schemas::FIRST_DRIVE_ID.into(),
                called: None,
            };
            drives::reconcile(&self.db, "alice", &key, &[listed]).await.unwrap();
        }
    }

    /// The first drive, as the ids of the drives added.
    fn added() -> std::collections::BTreeSet<String> {
        [kotton_schemas::FIRST_DRIVE_ID.to_owned()].into()
    }

    /// **A drive a storage keeps that is not added on this device is given to no app there**: it is
    /// not among the drives an app can be given, it has no facts, and a handle on it answers
    /// nothing. The device's own drives answer beside it. A drive of another id added says nothing
    /// of it, nor another person's answer, and once it is added it answers.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_handle_on_a_drive_not_added_answers_nothing() {
        use super::AppHost as _;
        let alice = Facts::of_alice().await;
        let own = alice.first_of_her_own().await;
        let first = kotton_schemas::FIRST_DRIVE_ID;
        alice.a_storage_lists_the_first("attic").await;
        for (person, drive) in [("alice", "another"), ("bob", first)] {
            super::added::add(&alice.runtime, &alice.db, person, drive).await.unwrap();
            assert_eq!(alice.told().await, std::slice::from_ref(&own));
            assert!(alice.of(first).await.is_none());
            assert!(alice.host().personal_tree("alice", first).is_none(), "a drive not added answered an app");
            assert!(alice.host().personal_tree("alice", &own.0).is_some());
        }
        super::added::add(&alice.runtime, &alice.db, "alice", first).await.unwrap();
        assert_eq!(alice.told().await, [the_first(), own]);
        assert!(alice.host().personal_tree("alice", first).is_some());
        super::added::forget(&alice.runtime, "alice");
        assert!(alice.host().personal_tree("alice", first).is_none(), "the handle outlasted its drive");
    }

    /// The tree in `data`, as one of a person's drives.
    fn the_first() -> (String, String) {
        (kotton_schemas::FIRST_DRIVE_ID.to_owned(), "personal".to_owned())
    }

    /// **The tree in `data` is a drive an app can be given, and has facts, only once a storage keeps
    /// it.** It comes first then, before this device's own in the order they were made and by the
    /// names they have now. With no store open the device's own are not said.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_tree_in_data_is_no_drive_until_a_storage_keeps_it() {
        let alice = Facts::of_alice().await;
        let own = alice.first_of_her_own().await;
        let shed = alice.store.make_own_drive("Shed", &kotton_store::LocalShelves(kotton_fs::OsFilesystem)).unwrap();
        alice.store.rename_own_drive(&shed.id, "Study").unwrap();
        let study = (shed.id, "Study".to_owned());
        assert_eq!(alice.told().await, [own.clone(), study.clone()]);
        assert!(alice.of(kotton_schemas::FIRST_DRIVE_ID).await.is_none());

        alice.a_storage_keeps_the_first("attic").await;
        assert_eq!(alice.told().await, [the_first(), own, study]);
        assert_eq!(alice.of(kotton_schemas::FIRST_DRIVE_ID).await.expect("it is a drive").name, "personal");
        let no_store: Vec<_> = super::drives_of(&alice.runtime, &alice.db, "alice", None).await.into_iter().map(|drive| (drive.id, drive.name)).collect();
        assert_eq!(no_store, [the_first()]);
        assert!(super::drives_of(&alice.runtime, &alice.db, "bob", None).await.is_empty(), "a storage of alice's is read for bob");
    }

    /// **With no storage and no drive of the device's own a person has no drives**, and nothing is
    /// told in their place.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn with_no_storage_and_no_own_drive_a_person_has_no_drives() {
        let alice = Facts::of_alice().await;
        assert_eq!(alice.told().await, []);
        assert!(alice.of(kotton_schemas::FIRST_DRIVE_ID).await.is_none());
    }

    /// **`kotton drive list` and `kotton drive show` say the drives an app is told of.** On a fresh
    /// identity that is the drive its device made, and `personal` is in neither; once a storage keeps
    /// the shared tree, `personal` is in both.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_terminal_lists_the_drives_an_app_is_told_of() {
        use kotton_device::users::drive_verbs;
        use kotton_wire::ipc::UserResponse;
        let alice = Facts::of_alice().await;
        let own = alice.first_of_her_own().await;
        let records = alice.record_stores.get_or_open(alice.runtime.base_dir(), "alice", alice.runtime.secrets()).unwrap();
        let said = |answer: UserResponse| match answer {
            UserResponse::Drives { drives, .. } => Ok(drives.into_iter().map(|drive| (drive.id.expect("it has an id").to_string(), drive.name)).collect::<Vec<_>>()),
            UserResponse::Error { message } => Err(message),
            _ => panic!("neither drives nor a refusal"),
        };
        for kept in [false, true] {
            if kept {
                alice.a_storage_keeps_the_first("attic").await;
            }
            let listed = drive_verbs::list(&alice.runtime, &alice.store, &records, &alice.db, "alice").await.unwrap();
            let told = alice.told().await;
            assert_eq!(said(listed).unwrap(), told, "a storage keeps the shared tree: {kept}");
            assert_eq!(told, if kept { vec![the_first(), own.clone()] } else { vec![own.clone()] });
            for (id, name) in [the_first(), own.clone()] {
                let shown = drive_verbs::show(&alice.runtime, &alice.store, &records, &alice.db, "alice", &name).await.unwrap();
                assert_eq!(said(shown).is_ok_and(|shown| shown == [(id.clone(), name.clone())]), told.contains(&(id, name)), "a storage keeps the shared tree: {kept}");
            }
        }
    }

    /// **The facts say each of the three keepers**: this device by its name, a storage the person runs by
    /// the name they gave it, and any other by the label they know it by. A drive of the device's own
    /// is kept by this device wherever the first one is, and an id that is no drive's has none.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_facts_say_each_of_the_three_keepers() {
        use kotton_wire::runner::RunnerKeeperKind::{Host, OwnComputer, ThisDevice};
        let alice = Facts::of_alice().await;
        let here = kotton_device::config::ops::resolve_device_name(&alice.device_db).await;
        let desk = alice.store.make_own_drive("Desk", &kotton_store::LocalShelves(kotton_fs::OsFilesystem)).unwrap().id;
        let said = |facts: Option<super::RunnerDriveFacts>| facts.map(|facts| (facts.name, facts.kept_by, facts.keeper, facts.copies));
        let first = kotton_schemas::FIRST_DRIVE_ID;
        let own = Some(("Desk".to_owned(), ThisDevice, Some(here), 1));
        assert_eq!(said(alice.of(&desk).await), own);
        assert_eq!(said(alice.of("no-drive").await), None);

        alice.a_storage_keeps_the_first("attic").await;
        assert_eq!(said(alice.of(first).await), Some(("personal".to_owned(), Host, Some("attic".to_owned()), 1)));

        let vault = ed25519_dalek::SigningKey::from_bytes(&[STORAGE; 32]).verifying_key().to_bytes();
        let credential = kotton_peer::operator::OperatorCredential {
            name: "shed".into(),
            key: ed25519_dalek::SigningKey::from_bytes(&[1; 32]),
            operates: kotton_peer::operator::Operates::Vault { vault, addr: Some(([127, 0, 0, 1], 7).into()) },
        };
        crate::agent::operator::keep_credentials(&alice.store, &[credential]).unwrap();
        assert_eq!(said(alice.of(first).await), Some(("personal".to_owned(), OwnComputer, Some("shed".to_owned()), 1)));
        assert_eq!(said(alice.of(&desk).await), own);
    }

    /// **The facts of a drive say what this device's last pass with it kept back**, by the drive's id:
    /// of the one it kept packs of, and not of another.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_facts_say_what_the_last_pass_kept_back() {
        use kotton_wire::ipc::KeptBack;
        let alice = Facts::of_alice().await;
        let (own, _) = alice.first_of_her_own().await;
        alice.a_storage_keeps_the_first("attic").await;
        let first = kotton_schemas::FIRST_DRIVE_ID;
        assert_eq!(alice.of(first).await.unwrap().kept_back, KeptBack::default());
        let kept = KeptBack { not_at_host: 1, not_shown: 2 };
        kotton_device::users::pins::note_kept_back(&alice.db, "alice", first, kept).await.unwrap();
        assert_eq!(alice.of(first).await.unwrap().kept_back, kept);
        assert_eq!(alice.of(&own).await.unwrap().kept_back, KeptBack::default());
    }

    /// **A drive that this computer's host keeps is kept by this computer, and is one copy**, though
    /// this device keeps all of it too: the two are one computer. It goes by the name its person
    /// typed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_drive_this_computers_host_keeps_is_one_copy_kept_by_this_computer() {
        use kotton_peer::daemon::drives;
        let alice = Facts::of_alice().await;
        alice.a_storage_keeps_the_first("attic").await;
        let key = ed25519_dalek::SigningKey::from_bytes(&[STORAGE; 32]).verifying_key().to_bytes();
        let listed = drives::Listed {
            tree: kotton_wire::ipc::MadeDrive([1; 16]).tree(),
            name: "personal".into(),
            id: kotton_schemas::FIRST_DRIVE_ID.into(),
            called: Some("Family".into()),
        };
        drives::reconcile(&alice.db, "alice", &key, &[listed]).await.unwrap();
        let here = kotton_crypto::DidKeyMethod::from_public_key(&alice.runtime.device_public_key("alice").unwrap()).to_string();
        let records = alice.record_stores.get_or_open(alice.runtime.base_dir(), "alice", alice.runtime.secrets()).unwrap();
        kotton_device::users::pins::claim(&alice.runtime.schema_registry, &records, &[], &added(), &here).await.unwrap();
        let said = || async {
            let facts = alice.of(kotton_schemas::FIRST_DRIVE_ID).await.expect("it is a drive");
            (facts.name, facts.kept_by, facts.keeper, facts.copies)
        };
        use kotton_wire::runner::RunnerKeeperKind::{Host, OwnComputer};
        let elsewhere = said().await;
        assert_eq!((elsewhere.0.as_str(), elsewhere.1, elsewhere.2.as_deref()), ("Family", Host, Some("attic")));

        alice.home_hosts.keeps_a_host_for_a_case("alice", &key).await;
        let name = kotton_device::config::ops::resolve_device_name(&alice.device_db).await;
        assert_eq!(said().await, ("Family".into(), OwnComputer, Some(name), 1));
    }

    /// **This computer can keep a drive only while no host keeps the person's first**, and never on a
    /// Mac. Only this computer always can.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn on_a_mac_this_computer_is_not_listed() {
        use super::AppHost as _;
        use kotton_wire::DriveKeeper::{OnlyThisComputer, ThisComputer};
        let alice = Facts::of_alice().await;
        let either = if cfg!(target_os = "macos") { vec![OnlyThisComputer] } else { vec![ThisComputer, OnlyThisComputer] };
        assert_eq!(alice.host().keepers("alice").await, either);
        alice.a_storage_keeps_the_first("attic").await;
        assert_eq!(alice.host().keepers("alice").await, [OnlyThisComputer]);
    }

    /// **The copies are the keeper and each device that keeps the drive whole**, once each.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn copies_counts_the_keeper_and_each_whole_device() {
        use kotton_peer::membership::Membership as _;
        let alice = Facts::of_alice().await;
        alice.a_storage_keeps_the_first("attic").await;
        let copies = || async { alice.of(kotton_schemas::FIRST_DRIVE_ID).await.expect("it is said").copies };
        assert_eq!(copies().await, 1);

        let did = |key: &kotton_crypto::ed25519::VerifyingKey| kotton_crypto::DidKeyMethod::from_public_key(key).to_string();
        let laptop = kotton_crypto::ed25519::verifying_key(&ed25519_dalek::SigningKey::from_bytes(&[2; 32]));
        let here = alice.runtime.device_public_key("alice").expect("her device key reads here");
        let records = alice.record_stores.get_or_open(alice.runtime.base_dir(), "alice", alice.runtime.secrets()).unwrap();
        for (at, key) in [&here, &laptop].into_iter().enumerate() {
            let member = kotton_schemas::membership::Member {
                did: did(key),
                public_key: *key.as_bytes(),
                role: kotton_schemas::membership::Role::OwnDevice,
                admitted_by: kotton_schemas::membership::Ceremony::DeviceEnroll,
                added_at: "2026-11-21T00:00:00Z".to_string(),
                posture: Some(kotton_schemas::membership::Posture::Full),
                label: Some(format!("device {at}")),
                reach: None,
            };
            alice.store.write_member(&member).await.unwrap();
            for _twice in 0..2 {
                kotton_device::users::pins::claim(&alice.runtime.schema_registry, &records, &[], &added(), &did(key)).await.unwrap();
            }
            assert_eq!(copies().await, 2 + at as u32);
        }
    }

    /// **An app's read or listing of a mount that cannot bound what it costs is refused**, and the
    /// device's own store beside it answers. What such a mount is asked for, which is nothing, is
    /// held where a paired device's store is.
    #[tokio::test]
    async fn a_mount_that_cannot_bound_a_read_or_a_page_answers_neither() {
        use kotton_app::daemon::apps::PersonalTree as _;
        use kotton_store::runtime::{StorageMountEntry, StorageMountsFile};

        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("users").join("alice");
        let shelves = kotton_store::LocalShelves(kotton_fs::OsFilesystem);
        let store =
            UserStore::create("alice", "did:key:z6MkAliceDevice", base.clone(), UserKeys::new(Some([7u8; 32])), &shelves).unwrap();
        let config = kotton_wire::remote::RemoteConfig {
            backend: kotton_wire::remote::RemoteBackend::Kotton { peer_did: "did:key:z6MkPhone".into(), label: "phone".into() },
            cache_dir: None,
            key_format: Default::default(),
        };
        store.add_remote("phone".into(), std::sync::Arc::new(kotton_store::MemoryObjectStorage::new()), config).unwrap();
        StorageMountsFile { mounts: vec![StorageMountEntry { path: "/phone".into(), remote: "phone".into() }] }.save(&base).unwrap();
        store.invalidate_mount_router();
        let (_engine_dir, _engine, tree) = a_tree_with_its_engine(store).await;

        tree.write("/phone/film", b"kept").await.unwrap();
        let read = tree.read("/phone/film", 0, 1).await.unwrap_err();
        let listed = tree.list("/phone", None, 1).await.unwrap_err();
        for why in [read, listed] {
            assert!(why.contains("cannot bound what a read or a page"), "{why}");
        }

        // Nor does it take a file only where nothing is, or only over one content, whole or
        // streamed, at a free name or not.
        for path in ["/phone/new", "/phone/film"] {
            let whole = tree.write_new(path, b"new").await.unwrap_err();
            let streamed = tree.begin_write(path).await.err().expect("it is refused");
            let named = tree.content_id(path).await.unwrap_err();
            for why in [whole, streamed, named] {
                assert!(why.contains("is not on this device's own store"), "{why}");
            }
        }
        assert_eq!(tree.kind("/phone/new").await, Ok(None));

        tree.write("/here", b"kept").await.unwrap();
        assert_eq!(tree.read("/here", 0, 4).await.unwrap(), b"kept", "this device's own store answers");
    }

    /// A person's tree as the daemon builds one, over `store`, and the real sync
    /// engine its hand-over signal reaches — built on the daemon's own host
    /// (`DaemonUserResources`) with `store` resident in it, as an unlock leaves
    /// it.
    async fn a_tree_with_its_engine(
        store: UserStore,
    ) -> (
        tempfile::TempDir,
        std::sync::Arc<kotton_sync::engine::SyncEngine>,
        super::DaemonPersonalTree,
    ) {
        use std::sync::Arc;
        let dir = tempfile::tempdir().unwrap();
        let secrets: Arc<dyn kotton_sys::secret::SecretsStore + Send + Sync> =
            Arc::new(kotton_secret::MemorySecrets::new());
        let runtime = Arc::new(
            kotton_device::DeviceRuntime::new_with_secrets(
                dir.path().join("device"),
                kotton_device::config::RuntimeConfig::default(),
                secrets,
            )
            .await
            .expect("DeviceRuntime"),
        );
        let store = Arc::new(store);
        let users = crate::residency::UserRegistry::new();
        users.install_for_a_case(store.user_id().to_string(), Arc::clone(&store));
        let resources = crate::residency::DaemonUserResources::new(
            users,
            crate::residency::RecordStores::new(),
            Arc::new(std::sync::RwLock::new(std::collections::HashMap::new())),
            Arc::clone(&runtime),
            None,
        );
        let db = Arc::new(
            kotton_record::open_sqlite(&dir.path().join("agent.db"))
                .await
                .expect("db"),
        );
        let engine = kotton_sync::engine::SyncEngine::new(
            db,
            Arc::clone(&runtime),
            resources,
        );
        let tree = super::DaemonPersonalTree {
            user_id: store.user_id().to_string(),
            store,
            drive: None,
            hand_overs: engine.hand_over_signal(),
            opens_at_most: super::OPENED_FOR_A_READ,
        };
        (dir, engine, tree)
    }

    /// **Only a write into Inbox tells the engine a hand-over landed.**
    ///
    /// Asked of the engine directly, with its loop not running, so nothing
    /// takes the mark before it is read: a write elsewhere, and a folder made in
    /// Inbox, leave the engine with nothing waiting; a file written into Inbox
    /// leaves it a hand-over waiting for exactly this person.
    #[tokio::test]
    async fn only_a_write_into_inbox_tells_the_engine_a_hand_over_landed() {
        use kotton_app::daemon::apps::PersonalTree as _;
        let temp = tempfile::tempdir().unwrap();
        let store = UserStore::create(
            "alice",
            "did:key:z6MkAliceDevice",
            temp.path().join("users").join("alice"),
            UserKeys::new(Some([7u8; 32])),
            &kotton_store::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap();
        let (_engine_dir, engine, tree) = a_tree_with_its_engine(store).await;

        tree.write("/notes/trip.md", b"not a hand-over").await.expect("write");
        tree.create_dir("/Inbox/from the trip").await.expect("folder");
        assert!(
            !engine.hand_over_waiting("alice"),
            "a write outside Inbox, or a folder made in it, must keep the schedule it had"
        );

        tree.write("/Inbox/beach.jpg", b"a photo of the beach").await.expect("write");
        assert!(engine.hand_over_waiting("alice"), "a write into Inbox is a hand-over");
        assert!(!engine.hand_over_waiting("bob"), "and it is this person's, nobody else's");
    }

    /// **A file written into Inbox through the person's tree is in their log
    /// within seconds, on a daemon whose sync engine runs**, not at the next
    /// packing pass.
    ///
    /// The write is the one a hand-over makes: `files.write` reaches this tree,
    /// and `UserStore::file_logged` says when the log holds it. Remove the signal
    /// from `DaemonPersonalTree::write` and the hand-over waits for a tick five
    /// minutes off, and this fails at its deadline.
    ///
    /// Thirty seconds rather than five because the pack is what fills it, and a
    /// pack is slow in an unoptimised build — about 4.8 s here for two small
    /// files. That is the pass's own cost, the one a later pass
    /// would pay; what this holds is that the pass starts at once.
    #[tokio::test]
    async fn a_file_written_into_inbox_is_in_the_log_within_seconds() {
        use kotton_app::daemon::apps::PersonalTree as _;
        use std::time::{Duration, Instant};
        let temp = tempfile::tempdir().unwrap();
        let store = UserStore::create(
            "alice",
            "did:key:z6MkAliceDevice",
            temp.path().join("users").join("alice"),
            UserKeys::new(Some([7u8; 32])).with_log("did:key:z6MkAliceDevice", &[3u8; 32]),
            &kotton_store::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap();
        let (_engine_dir, engine, tree) = a_tree_with_its_engine(store).await;
        std::sync::Arc::clone(&engine).spawn_background();
        // Let the loop park on its wait, so what moves it is the signal.
        tokio::time::sleep(Duration::from_millis(300)).await;

        tree.write("/Inbox/beach.jpg", b"a photo of the beach").await.expect("write");
        let deadline = Instant::now() + Duration::from_secs(30);
        while tree.store.file_logged("/Inbox/beach.jpg").await.expect("logged").is_none() {
            assert!(
                Instant::now() < deadline,
                "a hand-over was not in the log within thirty seconds of its write"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// **A file deleted for good is off this device's shelf within seconds**,
    /// told by the store and not by the door that deletes, on an engine whose
    /// loop is parked until its tick.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_file_deleted_for_good_is_off_the_shelf_within_seconds() {
        use std::time::{Duration, Instant};
        let temp = tempfile::tempdir().unwrap();
        let store = UserStore::create(
            "alice",
            "did:key:z6MkAliceDevice",
            temp.path().join("users").join("alice"),
            UserKeys::new(Some([7u8; 32])).with_log("did:key:z6MkAliceDevice", &[3u8; 32]),
            &kotton_store::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap();
        let (_engine_dir, engine, tree) = a_tree_with_its_engine(store).await;
        let users = crate::residency::UserRegistry::new();
        users.install_for_a_case("alice".to_string(), std::sync::Arc::clone(&tree.store));
        users.on_removal_owed(engine.removal_signal());
        std::sync::Arc::clone(&engine).spawn_background();
        tokio::time::sleep(Duration::from_millis(300)).await;

        let packs = || async {
            let shelf = tree.store.get_remote("local").unwrap();
            let listed = shelf.list_sealed(std::path::Path::new(kotton_store::packed::PACK_PREFIX)).await.unwrap();
            listed.iter().filter(|m| kotton_store::packed::is_content_pack(&m.key)).count()
        };
        tree.store.write_file("/notes/a.md", b"a note").await.unwrap();
        tree.store.delete_file("/notes/a.md").await.unwrap();
        assert!(packs().await > 0, "a deleted file was not kept");
        let ids: Vec<String> = tree.store.deleted_files().await.unwrap().into_iter().map(|f| f.id).collect();
        tree.store.delete_now(&ids).await.unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        while packs().await > 0 {
            assert!(Instant::now() < deadline, "a file deleted for good was on the shelf thirty seconds later");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}
