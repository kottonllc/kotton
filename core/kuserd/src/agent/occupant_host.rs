// SPDX-License-Identifier: AGPL-3.0-or-later
//! The daemon's implementation of [`OccupantHost`] — the pre-auth verbs.
//!
//! This is the only place in the tree where a *guest* can cause an identity to
//! be minted, and it is reachable exactly when the caller hands it to
//! `apps::app_launch`/`app_input_event`, which they do only for the app the
//! user designated `shell`.
//!
//! ## The interface and the implementation did not agree
//!
//! `interface auth` declares `create-identity(passphrase) -> (did, mnemonic)`
//! and `unlock(passphrase) -> token`. The identity subsystem has neither shape:
//! [`create_user`] takes a **user id** and no passphrase, and there is no
//! `unlock(passphrase)` verb at all. The credential is established *after* the
//! identity exists, by `set_user_pin`, which seals the operational roots into
//! the at-rest vault; `unlock_with_pin` is what opens them on a cold start.
//!
//! So the WIT was not a stub of the real model — it was a different model,
//! written at the interface without a backing implementation, which is why all
//! three verbs had been erroring since they were declared. This module composes
//! the real verbs into the declared ones rather than changing either:
//!
//! | WIT verb                 | What actually happens                                    |
//! |--------------------------|----------------------------------------------------------|
//! | `create-identity(pass)`  | `create_user(id)` → `prepare_policy(Passphrase)` → `set_user_pin(pass)` → `record` |
//! | `unlock(pass)`           | `unlock_with_pin(the one registered user, pass)`         |
//! | `unlock-with-pin(id,pin)`| `unlock_with_pin(id, pin)`                               |
//!
//! `set_user_pin`'s parameter is named `pin` but is documented as the
//! credential — `bind_device` passes a passphrase to it — so the collapse of
//! "PIN" and "passphrase" is one this layer inherits rather than one it
//! introduces. The PIN is the passphrase today; separating them is the
//! identity subsystem's to do, or nobody's.
//!
//! [`create_user`]: kotton_device::users::commands::create_user
//! [`OccupantHost`]: kotton_app::daemon::apps::OccupantHost

use std::path::Path;
use std::sync::Arc;

use sqlx::SqlitePool;

use kotton_app::daemon::apps::OccupantHost;
use kotton_wire::ipc::{unasked, UserResponse};
use kotton_wire::runner::{
    RunnerAdmittedBrowser, RunnerAuthError, RunnerIdentity, RunnerPairedDevice, RunnerRelay,
    RunnerThisDevice, RunnerVault,
};

use crate::agent::device_operator;
use crate::agent::handlers;
use crate::agent::sessions::SessionMap;
use crate::device_users;
use crate::residency::UserRegistry;
use kotton_device::DeviceRuntime;
use kotton_peer::membership::Membership;
use kotton_session::lock_policy;

pub struct DaemonOccupantHost<'a> {
    pub runtime: &'a DeviceRuntime,
    pub users: &'a UserRegistry,
    pub sessions: &'a SessionMap,
    pub base: &'a Path,
    /// The per-user database handles, so a created identity can be handed its apps.
    /// Carried rather than reopened, for the same reason `db` is.
    pub user_dbs: &'a crate::db::user_db::UserDbMap,
    /// The live per-account event-log tasks, because an unlock at this door
    /// starts the account's log again (`custody_window::rekey_resident_store`).
    pub event_log_tasks: &'a crate::event_log::EventLogTasks,
    /// Each person's lock, the daemon's, because an unlock at this door is made
    /// under the person's (`custody_window::open_person`).
    pub gates: &'a super::custody_window::PersonGates,
    /// The long-lived ceremony registry.
    ///
    /// Not built from this host's borrows: a ceremony outlives the call that
    /// starts it, and this struct is a bundle of borrows dropped at the end of
    /// one. See `agent::ceremony`.
    pub ceremonies: &'a super::ceremony::Ceremonies,
    /// The machine database, where the paired-node roster lives.
    ///
    /// Carried rather than reopened: a second pool over the same file is a
    /// second writer, and the roster is the one thing a revoke must not race.
    pub db: &'a Arc<SqlitePool>,
    /// The per-user record stores, because an unlock at this door rebuilds the
    /// person's residence (`custody_window::open_person`).
    pub record_stores: &'a crate::residency::RecordStores,
    /// **Who this host let in, if anyone** — the one thing a caller must learn
    /// from an exchange rather than from the world afterwards.
    ///
    /// The ceremony's trigger is a registry that answered nobody before an
    /// input event and somebody after; the daemon can read that from its own
    /// record of who exists. An unlock changes no such record: the person was
    /// registered and loaded before they typed, and loaded is not unlocked.
    /// The only new fact is that *this* call opened a session for
    /// *that* user, and it exists for the length of this call.
    ///
    /// So it is written here, where the session is opened, and read by the
    /// caller that built this host once the exchange it lent it to has
    /// returned — `DeviceDaemon::compositor_input`. It is **not** the session
    /// map: a process-scoped sidecar token names its user too
    /// (`mint_gateway_bootstrap_token`), so *somebody holds a token for this
    /// user* is not *this person just came in at this screen*.
    ///
    /// Private, and scoped to one host: this struct is a bundle of borrows
    /// built per call (`occupant_host`), so nothing here outlives the exchange
    /// that produced it and no second caller can read another's answer.
    unlocked: std::sync::Mutex<Option<String>>,
    /// The **read-only** projection of this machine's own configuration, and
    /// deliberately not the pool behind it (`interface network`).
    ///
    /// `interface devices` says why `set-device-name` is absent: the key is in
    /// `system/device.db`, which is kdeviced's file, and handing this
    /// guest-facing host that pool is the twenty-line fix and the wrong one.
    /// Read is not write, so the readout arrives as a thing with two questions
    /// and no setters — see [`crate::agent::network_readout::MachineReadout`].
    machine: super::network_readout::MachineReadout,
}

impl DaemonOccupantHost<'_> {
    /// The single identity on this device, if there is exactly one.
    ///
    /// `unlock(passphrase)` names no user, so one has to be resolved. With one
    /// identity that is unambiguous and is the case first run produces. With
    /// several it is not, and guessing would unlock *an* identity rather than
    /// the one the person meant — so it refuses, and the surface must use
    /// `unlock-with-pin`, which names its user.
    fn the_only_user(&self) -> Result<String, RunnerAuthError> {
        let mut ids: Vec<String> = device_users::load(self.base)
            .unwrap_or_default()
            .keys()
            .cloned()
            .collect();
        match ids.len() {
            0 => Err(RunnerAuthError::NoIdentity),
            1 => Ok(ids.remove(0)),
            // Typed rather than a `Daemon` message. A surface that wants to
            // offer a picker was matching on the prose this used to carry,
            // which is what a spelled-out error enum exists to make
            // unnecessary. The count is not on the variant because no caller
            // has a use for it: the answer is "ask which one" whether it is
            // two or five.
            _ => Err(RunnerAuthError::SeveralIdentities),
        }
    }

    /// Verify a credential and open a session, restoring the operational roots
    /// from the vault if this is a cold start.
    ///
    /// The same two steps the `UnlockWithPin` request arm performs, for the
    /// same reason: `try_unlock_with_pin` decides whether the credential opens
    /// a session (it reads the hash), and the vault is what a successful unlock
    /// then uses to restore the roots.
    async fn open_session(
        &self,
        user_id: &str,
        credential: &str,
    ) -> Result<String, RunnerAuthError> {
        // The person's lock and files are found by their name: a name
        // `validate_user_id` refuses is refused before either is reached, as at
        // every door that takes a person's lock.
        if let Err(e) = device_users::validate_user_id(user_id) {
            return Err(RunnerAuthError::Daemon { message: e.to_string() });
        }
        let token =
            match lock_policy::try_unlock_with_pin(self.base, user_id, credential, self.sessions) {
                Ok(lock_policy::PinAttempt::Unlocked(token)) => token,
                Ok(lock_policy::PinAttempt::Wrong { .. }) => {
                    return Err(RunnerAuthError::WrongPassphrase)
                }
                Ok(lock_policy::PinAttempt::RateLimited { retry_after_secs }) => {
                    return Err(RunnerAuthError::Daemon {
                        message: format!(
                            "too many attempts — try again in {retry_after_secs} seconds"
                        ),
                    })
                }
                Err(e) => {
                    return Err(RunnerAuthError::Daemon {
                        message: format!("{e}"),
                    })
                }
            };

        // The one function both doors call (`custody_window::open_person`),
        // under the person's lock: the roots back from the vault when the store
        // does not hold them, then the resident store rebuilt with the key the
        // unlock restored. A store that could not say whether it holds them, or
        // a sealed copy that does not open under the passphrase the record
        // accepted, refuses the unlock, and the session just opened is closed
        // again: nothing past here can read a key the store cannot. Without the
        // rebuild the relaunch that follows lands on a desk over a store that
        // refuses every read — no roots, and a Networking notice saying the
        // node holds no key. The same function arms the window the person's
        // policy sets and has the person stand, so an unlock here reaches them
        // as an unlock at the other door does.
        let residence = super::custody_window::Residence {
            runtime: self.runtime,
            users: self.users,
            user_dbs: self.user_dbs,
            record_stores: self.record_stores,
            event_log_tasks: self.event_log_tasks,
            gates: self.gates,
            stands: &self.ceremonies.stands,
        };
        match super::custody_window::open_person(residence, self.base, user_id, credential, false).await {
            Ok((held, _)) => drop(held),
            Err(e) => {
                self.sessions.write().unwrap().remove(&token);
                return Err(RunnerAuthError::Daemon { message: e.to_string() });
            }
        }
        // The credential opened a session for this user, which is the whole of
        // what [`Self::unlocked_as`] reports. Recorded here rather than in each
        // verb because both doors — `unlock`, which resolves the one registered
        // user, and `unlock-with-pin`, which is handed one — are the same act:
        // the person at this screen typed their credential and it was right.
        if let Ok(mut unlocked) = self.unlocked.lock() {
            *unlocked = Some(user_id.to_string());
        }
        // **This person's own operator key, made known to this machine.**
        // Minted into their sealed store if they have none, and proved to
        // `kdeviced`, which keeps it as theirs and grants it nothing — so that an
        // operator can make them one by naming them, never a key. Off the unlock's
        // path: a machine with no `kdeviced` running (a desktop nobody supervises)
        // costs a line in the log, never the unlock.
        //
        // **Only a daemon that was told its supervisor does this unasked.** One
        // `kdeviced` spawned (a principal) or one handed a `kdeviced` socket knows
        // there is a machine to speak to; a daemon told neither — a desktop nobody
        // supervises, a test harness — would be reaching for the machine's default
        // socket on its own, and on a machine whose `kdeviced` runs with nobody
        // enrolled its key would become the first operator. Such a daemon speaks
        // to `kdeviced` only when the person opens *This device* and asks.
        let supervised = self.runtime.config().principal.is_some() || self.runtime.config().kdeviced.is_some();
        let known = device_users::load(self.base)
            .ok()
            .and_then(|u| u.get(user_id).map(|r| r.did.clone()))
            .filter(|_| supervised);
        if let (Some(store), Some(did), Ok(at)) = (self.users.get(user_id), known, self.kdeviced()) {
            tokio::spawn(async move {
                if let Err(e) = device_operator::keep(&at, &store, &did).await {
                    tracing::debug!(error = %e, "this person's own operator key is not yet known to kdeviced");
                }
            });
        }
        Ok(token)
    }

    /// Whom this host let in during the call it was built for, if anyone.
    ///
    /// `None` is the answer for every exchange that did not open a session,
    /// including one whose credential was wrong — `open_session` writes only on
    /// the path that returns a token.
    pub fn unlocked_as(&self) -> Option<String> {
        self.unlocked.lock().ok().and_then(|u| u.clone())
    }
}

#[async_trait::async_trait]
impl OccupantHost for DaemonOccupantHost<'_> {
    async fn list_devices(&self) -> Result<Vec<RunnerPairedDevice>, String> {
        let user_id = self.the_only_user().map_err(|e| format!("{e:?}"))?;
        // The same call the `NodeList` IPC arm makes, so the surface and the CLI
        // cannot disagree about what is paired.
        let nodes = match kotton_peer::daemon::nodes::node_list(self.db, user_id.clone(), None)
            .await
            .map_err(|e| format!("reading the device roster: {e}"))?
        {
            UserResponse::NodeList { nodes, .. } => nodes,
            other => return Err(roster_unasked("unexpected reply reading devices", &other)),
        };

        // This device's own DID, so the surface can mark the row the person is
        // holding. Resolved here because the guest has no other way to
        // recognise it, and offering to revoke your own device without saying
        // so is the kind of surprise Article IV exists to prevent.
        //
        // The DID of the person's device key here: it is what the ceremony
        // recorded on the other device, so it is the string a row in `nodes`
        // can equal. Where no key of theirs reads, no row is this device's.
        let this_did = self.runtime.device_did_of(&user_id);

        // The name comes from the membership record, which is the only store
        // holding one a person chose. Not from `paired_nodes.id`, which four
        // write paths fill with a UUID, a DID or a label depending on which one
        // ran — so the surface would show a person their laptop's UUID under the
        // heading "Your devices". A row with no
        // label reports `None` and the surface says so, rather than the roster
        // dressing an internal identifier up as a name.
        let user_rt = self
            .users
            .get(&user_id)
            .ok_or_else(|| format!("user runtime '{user_id}' is not loaded"))?;

        let mut devices = Vec::with_capacity(nodes.len());
        for n in nodes {
            let did = n.device_did.to_string();
            // Best-effort: a member record that cannot be read costs the row its
            // name, never the row. A roster that hides a device because its
            // label is unreadable is the failure mode Article IV is about.
            let member = user_rt.read_member(&did).await.ok().flatten();
            // Whether it opens the person's files is the member record's
            // posture and nothing else: a vault and the gateway are
            // paired, so they are rows here, and none of them holds a root a
            // person reads. The share sheet lists only the rows this is true
            // of: *a device of your own*. A record that cannot
            // be read, or names no posture, answers `false` — the side that
            // offers nothing.
            let opens_your_files = member.as_ref().is_some_and(|m| {
                m.role == kotton_schemas::membership::Role::OwnDevice
                    && m.posture == Some(kotton_schemas::membership::Posture::Full)
            });
            devices.push(RunnerPairedDevice {
                is_this_device: this_did.as_deref() == Some(did.as_str()),
                name: member.and_then(|m| m.label),
                did,
                paired_at: n.paired_at,
                opens_your_files,
            });
        }
        Ok(devices)
    }

    /// The relay this device is paired with (`interface network`).
    ///
    /// Read from [`kotton_peer::reachability::Reachability`] rather than from
    /// `device_config`, and that is the better source rather than a way around
    /// the pool: `nat()` is the config the dial side actually uses, so a
    /// runtime `relay set` is already in it, and `relay_readout()` is what the
    /// reservation listener knows — a live control socket on the relay, which
    /// is the only thing that can honestly answer *did it answer*.
    async fn paired_relay(&self) -> Result<Option<RunnerRelay>, String> {
        let relay_url = self.runtime.reachability().nat().relay_url;
        if relay_url.trim().is_empty() {
            return Ok(None);
        }
        let user_id = self.user()?;
        let nodes = self.paired_nodes(&user_id).await?;
        let handles = self.enrolled_handles(&user_id).await?;
        Ok(super::network_readout::relay_row(
            &relay_url,
            self.runtime.reachability().relay_readout(),
            &nodes,
            &handles,
        ))
    }

    /// Every vault this person has enrolled.
    ///
    /// The vault **set** is [`admitted_vaults`] — the membership set's blind
    /// own devices, which is what admission writes and revocation removes —
    /// and not a root's targets: a root's `target` carries
    /// a handle and a label and nothing else, a vault targeted by three roots
    /// would appear three times, and a vault enrolled and targeted by nothing
    /// would not appear at all. The roots are read anyway — they are what says
    /// *what it holds*.
    ///
    /// Not the person's `RemoteBackend::Kotton` remotes, which nothing in
    /// admission writes: a vault admitted a second ago would not be there.
    async fn enrolled_vaults(&self) -> Result<Vec<RunnerVault>, String> {
        let user_id = self.user()?;
        let store = self
            .users
            .get(&user_id)
            .ok_or_else(|| format!("user runtime '{user_id}' is not loaded"))?;
        let enrolled = admitted_vaults(&store).await?;
        let nodes = self.paired_nodes(&user_id).await?;
        // A roots index that will not open costs the rows their *holds*, never
        // the rows: a vault the person enrolled is a fact about their network
        // whether or not this device can name what is kept there today.
        let roots =
            super::app_host::user_runner_roots(self.users, self.base, &user_id).unwrap_or_default();
        // The vaults and relays this person operates. A credential that will
        // not open costs the rows their *yours*, never the rows.
        let held = super::operator::held(&store)
            .inspect_err(|e| tracing::warn!(error = %e, "the operator credentials kept here do not open"))
            .unwrap_or_default();
        let mut operated = Vec::new();
        let mut relays = Vec::new();
        for c in held {
            match c.operates {
                kotton_peer::operator::Operates::Vault { vault, .. } => {
                    // Where it stands is what this desktop told it, first relay first.
                    let told = super::operator::stands_of(&store, &vault);
                    let told_at = told.as_ref().map(|t| t.told_at);
                    let stood = told.and_then(|t| t.relays.into_iter().next());
                    operated.push(super::network_readout::Operated {
                        vault,
                        name: c.name,
                        relay_key: stood.as_ref().and_then(|r| kotton_peer::relay_keys::relay_id(Some(&r.key))),
                        relay: stood.map(|r| r.hint),
                        told_at,
                    })
                }
                kotton_peer::operator::Operates::Relay { key, .. } => {
                    relays.push(super::network_readout::OperatedRelay { name: c.name, key })
                }
            }
        }
        Ok(super::network_readout::vault_rows(
            &enrolled,
            &nodes,
            &roots,
            &|did| self.machine.is_connected(did),
            &operated,
            &relays,
        ))
    }

    /// Every relay this person runs, as its card reads it: read
    /// from their sealed credentials and this desktop's dated *stands-at*
    /// record, and this device's own relay by the key it recorded. Nothing is
    /// dialled.
    async fn operated_relays(&self) -> Result<Vec<kotton_wire::runner::RunnerOperatedRelay>, String> {
        let user_id = self.user()?;
        let store = self
            .users
            .get(&user_id)
            .ok_or_else(|| format!("user runtime '{user_id}' is not loaded"))?;
        let held = super::operator::held(&store).map_err(|e| format!("your operator keys here do not open: {e:#}"))?;
        let stands = super::operator::stands(&store).unwrap_or_default();
        let mut relays = Vec::new();
        let mut vaults = Vec::new();
        for c in held {
            match c.operates {
                kotton_peer::operator::Operates::Relay { url, key, .. } => relays.push((c.name, key, url)),
                kotton_peer::operator::Operates::Vault { vault, .. } => vaults.push(super::network_readout::Operated {
                    vault,
                    name: c.name,
                    relay: None,
                    relay_key: None,
                    told_at: None,
                }),
            }
        }
        let told = |v: &[u8; 32]| -> Vec<[u8; 32]> {
            let want = hex::encode(v);
            stands
                .iter()
                .filter(|s| s.vault == want)
                .flat_map(|s| s.relays.iter().filter_map(|r| kotton_peer::relay_keys::relay_id(Some(&r.key))))
                .collect()
        };
        let device = self.machine.device_name().await;
        let own = kotton_peer::relay_keys::relay_id(self.runtime.reachability().nat().relay_key.as_deref());
        Ok(super::network_readout::operated_relay_rows(
            &relays,
            &vaults,
            &told,
            own.map(|k| (device.as_str(), k)),
        ))
    }

    /// This device's own name and local reachability.
    async fn this_device(&self) -> Result<RunnerThisDevice, String> {
        Ok(RunnerThisDevice {
            name: self.machine.device_name().await,
            local_reach: super::network_readout::local_reach(
                self.runtime.reachability().peer_listen_addr(),
            ),
        })
    }

    /// The browsers admitted for this person — the read `BrowserDeviceList`
    /// makes, from the same person's own database, projected to a name and two
    /// dates.
    ///
    /// Whose is the host's answer, not the guest's: the verb names nobody, and
    /// the person is resolved the way `list_devices` resolves them.
    async fn list_browsers(&self) -> Result<Vec<RunnerAdmittedBrowser>, String> {
        let user_id = self.user()?;
        let db = self.user_db(&user_id).await?;
        let browsers = kotton_device::config::ops::list_browser_devices(&db, &user_id)
            .await
            .map_err(|e| format!("reading the admitted browsers: {e}"))?;
        Ok(browsers
            .into_iter()
            .map(|b| RunnerAdmittedBrowser {
                name: b.name,
                admitted_at: b.created_at,
                last_visit: b.last_used_at,
            })
            .collect())
    }

    /// Mint the first identity on this device, called `display_name`.
    ///
    /// **The id is minted and the name is stored beside it.** A guest may not
    /// name users. That holds, and is not what this does:
    /// the guest still chooses no id — `device_users::mint_user_id` draws one at
    /// random, from neither the name nor the DID — and what the person typed is
    /// a display name, which is theirs to say the way a phone's is. A device
    /// enrolled with the literal `owner` as its id keeps it; nothing draws it.
    async fn create_identity(
        &self,
        passphrase: &str,
        display_name: &str,
    ) -> Result<String, RunnerAuthError> {
        if !device_users::load(self.base).unwrap_or_default().is_empty() {
            return Err(RunnerAuthError::Daemon {
                message: "this device already has an identity; create another with \
                          `kotton id create`, which lets you name it"
                    .to_string(),
            });
        }
        // Assessed before anything is made, so a name that does not fit is a
        // refusal with nothing created — the same order the credential gets.
        // The registry's write normalises again; this is the early refusal,
        // not the rule's only home.
        let display_name = device_users::normalize_display_name(display_name)
            .map_err(|e| RunnerAuthError::Daemon {
                message: e.to_string(),
            })?;

        // Mint the identity. Reused rather than reimplemented so residency,
        // device registration, the session and the audit event all happen the
        // one way they already happen.
        //
        // **The credential goes with it, and nothing here checks it.** This
        // function used to assess the passphrase and then seal the vault after,
        // which read as thoroughness and was in fact the bug: both steps were
        // this wrapper's, so the two CLI paths that call `create_user` directly
        // did neither. `create_user` assesses before it creates and seals before
        // it returns, so there is nothing left for this layer to add — and no
        // door that reaches a created identity without passing through it.
        let created = handlers::user::create_user(
            self.runtime,
            self.users,
            self.gates,
            self.user_dbs,
            self.event_log_tasks,
            self.base,
            handlers::user::NewIdentity {
                user_id: device_users::mint_user_id(),
                passphrase: passphrase.to_string(),
                display_name,
            },
            self.sessions,
            &self.ceremonies.stands,
        )
        .await
        .map_err(|e| RunnerAuthError::Daemon {
            message: e.to_string(),
        })?;

        user_created(created)
    }

    async fn suggest_credential(&self) -> String {
        kotton_crypto::daily_credential::generate()
    }

    /// Read the identity out of `device/users.json` — the same file
    /// [`Self::the_only_user`] resolves against, and the reason this verb needed
    /// no authority the host did not already hold.
    ///
    /// `registered_at` is stored as an ISO 8601 string and crosses the wire as
    /// unix seconds, because a surface should not be parsing timestamps to
    /// render a date. An unparseable one yields `0`, which the surface renders
    /// as no date at all — the same best-effort rule the device roster uses for
    /// a name: a field that will not load costs its field, never the reading.
    async fn read_identity(&self) -> Result<RunnerIdentity, RunnerAuthError> {
        let user_id = self.the_only_user()?;
        let users = device_users::load(self.base).map_err(|e| RunnerAuthError::Daemon {
            message: format!("cannot read the device's identity registry: {e}"),
        })?;
        let record = users.get(&user_id).ok_or(RunnerAuthError::NoIdentity)?;
        Ok(RunnerIdentity {
            user_id: user_id.clone(),
            display_name: record.display_name.clone(),
            did: record.did.clone(),
            registered_at: chrono::DateTime::parse_from_rfc3339(&record.registered_at)
                .map(|t| t.timestamp())
                .unwrap_or(0),
        })
    }

    /// Change what the person is called: the name record in their own store,
    /// which every device of theirs follows, and then this device's copy in the
    /// registry `read_identity` reads.
    ///
    /// **Refused unless they are unlocked.** This host is the locked shell's as
    /// much as the desktop's, so the verb is reachable from the lock screen; a
    /// live session for the one identity is what says the person it names is
    /// the one asking. That is the check, and what makes it necessary is that
    /// `world occupant` is one world before and after unlock — the honest
    /// place for it is here, at the one write, rather than a second world.
    async fn set_display_name(&self, name: &str) -> Result<(), RunnerAuthError> {
        let user_id = self.the_only_user()?;
        if !kotton_session::service::tokens::has_live_session_for(self.sessions, &user_id) {
            return Err(RunnerAuthError::Daemon {
                message: "unlock first: a name is changed by the person it names".to_string(),
            });
        }
        // **The record first, the copy second**: a person's name travels with
        // their identity. The name is kept
        // in the person's own store, sealed, and their other devices follow it
        // when it arrives by sync; this device's registry entry is a copy of it.
        // Both writes normalise, so a name that does not fit is refused at the
        // first with nothing written, and a record that cannot be written leaves
        // the copy as it was rather than ahead of the source.
        let store = self.users.get(&user_id).ok_or_else(|| RunnerAuthError::Daemon {
            message: "unlock first: a name is changed by the person it names".to_string(),
        })?;
        let kept = crate::own_name::write(&store, name)
            .await
            .map_err(|e| RunnerAuthError::Daemon {
                message: e.to_string(),
            })?;
        device_users::set_display_name(self.base, &user_id, kept.as_deref().unwrap_or(""))
            .map(|_| ())
            .map_err(|e| RunnerAuthError::Daemon {
                message: e.to_string(),
            })
    }

    async fn unlock(&self, passphrase: &str) -> Result<String, RunnerAuthError> {
        let user_id = self.the_only_user()?;
        self.open_session(&user_id, passphrase).await
    }

    async fn unlock_with_pin(&self, user_id: &str, pin: &str) -> Result<String, RunnerAuthError> {
        self.open_session(user_id, pin).await
    }
}

// ── Messages ──────────────────────────────────────────────────────────────────
//
// Every one of these calls the same `kotton_msg::daemon::messages` function the
// IPC arm calls, through the same `msg_host`. That is the point: the shell, the
// phone and the CLI must not be able to disagree about what a send does, and
// the way to guarantee it is one implementation with three callers rather than
// three that were written to match.

impl DaemonOccupantHost<'_> {
    /// Where this machine's `kdeviced` listens.
    fn kdeviced(&self) -> Result<kotton_sys::ipc::IpcEndpoint, String> {
        device_operator::endpoint(self.runtime.config().kdeviced.as_ref())
    }

    /// This person's own database, where their admitted browsers are — the
    /// one `BrowserDeviceList` reads.
    async fn user_db(&self, user_id: &str) -> Result<Arc<SqlitePool>, String> {
        super::dispatch::user_db_named(self.runtime, self.user_dbs, self.base, user_id)
            .await
            .map_err(|e| format!("opening {user_id}'s database: {e}"))
    }

    /// Whose messages these are.
    ///
    /// The occupant surface names no user — it is the one person at this
    /// machine — so it resolves the same way `unlock` does, and refuses for the
    /// same reason where there are several.
    fn user(&self) -> Result<String, String> {
        self.the_only_user().map_err(|e| format!("{e:?}"))
    }

    /// This person's paired-node roster, the same read `list_devices` makes.
    async fn paired_nodes(
        &self,
        user_id: &str,
    ) -> Result<Vec<kotton_wire::peer::PairedNode>, String> {
        match kotton_peer::daemon::nodes::node_list(self.db, user_id.to_string(), None)
            .await
            .map_err(|e| format!("reading the device roster: {e}"))?
        {
            UserResponse::NodeList { nodes, .. } => Ok(nodes),
            other => Err(roster_unasked("unexpected reply reading the roster", &other)),
        }
    }

    /// The DIDs of the vaults this person has enrolled.
    ///
    /// A vault is a paired node too, so the relay's device count has to know
    /// which rows are vaults — a person's *devices* is what that row says.
    ///
    /// An error, not an empty set, when the vaults cannot be read: an empty set
    /// here counts every vault as a device, which is the miscount this exists
    /// to prevent. A store that is not loaded has no vaults this device can
    /// name, and answers empty as it always did.
    async fn enrolled_handles(
        &self,
        user_id: &str,
    ) -> Result<std::collections::HashSet<String>, String> {
        let Some(store) = self.users.get(user_id) else {
            return Ok(std::collections::HashSet::new());
        };
        Ok(admitted_vaults(&store)
            .await?
            .into_iter()
            .map(|t| t.handle)
            .collect())
    }
}

/// The vaults this person has admitted, as the network readout lists them.
///
/// **The readout's source, and nothing else's.** A vault admitted by
/// `kotton drive enrol <invite> --blind` or by an invite pasted at Settings' door
/// runs `handle_device_admit`, whose completion records it as an own-device
/// member under the blind posture, and revoking it removes that member. So the
/// list is [`Membership::list_vaults`] — a view over the membership set, which
/// is the source every list of principals is projected from — and
/// nothing here keeps a copy of it.
///
/// Not `config.toml`'s `RemoteBackend::Kotton` entries. Admission writes none —
/// a remote is the peer storage opened to a node, registered the first time
/// something syncs to it — so read from there, a vault admitted a second ago
/// would be in no list, and the relay's row would count it as a device.
///
/// **It never decides where anything is kept.** The roots take no target from
/// this set: an admitted vault holds nothing until a root names it (the joining
/// record's ruling), so neither a first run nor a rebuilt routing half may
/// read it as a target. That is why this lives beside the readout rather than
/// beside the roots.
///
/// An error when the membership set cannot be read, because *could not look*
/// is not *no vaults*.
///
/// [`Membership::list_vaults`]: kotton_peer::membership::Membership::list_vaults
pub(crate) async fn admitted_vaults(
    store: &kotton_store::runtime::user::UserStore,
) -> Result<Vec<kotton_store::runtime::roots::Target>, String> {
    store
        .list_vaults()
        .await
        .map(|vaults| {
            vaults
                .into_iter()
                .map(|(did, label)| kotton_store::runtime::roots::Target::new(did, label))
                .collect()
        })
        .map_err(|e| format!("{e:#}"))
}

// The readers below each say an answer of this device's own daemon that they
// did not ask for by its name and no field (an answer not asked for is said by
// its name and no field), and its `Error` as written, each in its own words.
// They stand apart from the calls that make the answer so a test can hold the
// words each one says.

/// What a reader of the paired-node roster says of an answer other than
/// `NodeList`: `node_list` answers nothing else, so this is named.
fn roster_unasked(said: &str, other: &UserResponse) -> String {
    format!("{said}: {}", unasked(other))
}

/// A created user's DID.
fn user_created(created: UserResponse) -> Result<String, RunnerAuthError> {
    match created {
        UserResponse::UserCreated { did, .. } => Ok(did),
        UserResponse::WeakCredential { message } => Err(RunnerAuthError::WeakCredential { message }),
        UserResponse::Error { message } => Err(RunnerAuthError::Daemon { message }),
        other => Err(RunnerAuthError::Daemon {
            message: format!("unexpected response from user creation: {}", unasked(&other)),
        }),
    }
}

// Recording the lock policy and `set_user_pin`, the two halves of recording a
// credential, are `create_user`'s, which is what makes them reachable from every
// door rather than from this one.

/// Build an occupant host for one dispatch arm.
///
/// Callers hand the result only where the app being driven is the designated
/// shell; everywhere else they pass `None`.
#[allow(clippy::too_many_arguments)]
pub fn occupant_host<'a>(
    runtime: &'a DeviceRuntime,
    users: &'a UserRegistry,
    sessions: &'a SessionMap,
    base: &'a Path,
    db: &'a Arc<SqlitePool>,
    record_stores: &'a crate::residency::RecordStores,
    ceremonies: &'a super::ceremony::Ceremonies,
    user_dbs: &'a crate::db::user_db::UserDbMap,
    event_log_tasks: &'a crate::event_log::EventLogTasks,
    gates: &'a super::custody_window::PersonGates,
    // kdeviced's configuration pool and the live connected-peer set — **taken
    // here and never stored**, because what the host holds is the projection
    // built from them and not the two of them. One place knows the shape.
    device_db: &Arc<SqlitePool>,
    connected_peers: &Arc<std::sync::RwLock<std::collections::HashSet<String>>>,
) -> DaemonOccupantHost<'a> {
    DaemonOccupantHost {
        runtime,
        users,
        sessions,
        base,
        user_dbs,
        event_log_tasks,
        gates,
        db,
        record_stores,
        ceremonies,
        // Nobody yet: one host, one exchange, one answer.
        unlocked: std::sync::Mutex::new(None),
        machine: super::network_readout::MachineReadout::new(
            Arc::clone(device_db),
            Arc::clone(connected_peers),
        ),
    }
}

#[cfg(test)]
mod an_answer_not_asked_for {
    use super::*;

    /// Every reader here that builds its own words, in one table: an answer it
    /// did not ask for is said by its name and no field, in that reader's
    /// words; and where it reads the daemon's `Error`, the message is said as
    /// written.
    #[test]
    fn every_reader_names_an_answer_not_asked_for_and_says_an_error_as_written() {
        type Reader = fn(UserResponse) -> Result<(), String>;
        let readers: Vec<(Reader, &str, bool)> = vec![
            (|r| Err(roster_unasked("unexpected reply reading devices", &r)), "unexpected reply reading devices: ", false),
            (|r| Err(roster_unasked("unexpected reply reading the roster", &r)), "unexpected reply reading the roster: ", false),
            (
                |r| match user_created(r) {
                    Ok(_) => Ok(()),
                    Err(RunnerAuthError::Daemon { message }) => Err(message),
                    Err(_) => Err("another refusal".into()),
                },
                "unexpected response from user creation: ",
                true,
            ),
        ];
        for (read, words, reads_error) in readers {
            let said = read(UserResponse::VaultKeepsAlready { user_id: "FIELD-91c4".into() })
                .expect_err("an answer not asked for was taken");
            assert_eq!(said, format!("{words}`VaultKeepsAlready`"));
            if reads_error {
                let said = read(UserResponse::Error { message: "the disk is full".into() })
                    .expect_err("the daemon's error was taken");
                assert_eq!(said, "the disk is full", "the daemon's error was not said as written");
            }
        }
    }
}
