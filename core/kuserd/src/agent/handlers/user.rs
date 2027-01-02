// SPDX-License-Identifier: AGPL-3.0-or-later
//! User lifecycle IPC handlers: CreateUser, LogoutUser, LoginWithRecoveryKey, ListUsers.
use crate::agent::custody_window::Asking;
use crate::device_users;
use kotton_device::users::DeviceUsers as _;
use kotton_device::DeviceRuntime;
use kotton_diag::service::{Event, EventCategory, EventLevel, EventScope};
use kotton_session::service::tokens as sessions;
use kotton_wire::ipc::SealedVerb;
use serde_json::json;
use std::io;

use super::UserResponse;

/// What a door hands over to make an identity: the three facts that differ
/// between the doors, so that adding one is a field and not a ninth argument.
pub(crate) struct NewIdentity {
    /// The id: the directory under `users/`, the registry key. The CLI's door
    /// takes it from the person; the window's mints it
    /// (`device_users::mint_user_id`) and never shows it.
    pub user_id: String,
    /// The credential the identity is sealed under.
    pub passphrase: kotton_wire::ipc::SecretText,
    /// What the desktop calls the person; `None` from a door that asks for no
    /// name (the CLI's, which names the id instead). The registry's write
    /// normalises it (`device_users::register`); the window's door also
    /// normalises before creation, so a name that does not fit refuses with
    /// nothing made. Kept as a sealed record in the person's store
    /// (`crate::own_name`), and copied beside the id where the launch, the lock
    /// screen and `read-identity` read it. A person's name travels with their
    /// identity.
    pub display_name: Option<String>,
}

/// `CreateUser`, and the window's create: one held section. The person's lock,
/// of the name asked for, is taken before the call into `core/device` (which
/// makes the roots and the device key, holds them in memory, seals them in the
/// person's copy, and writes the key log's first event) and held until the store is installed, the
/// person stands, their record is written and their event log runs: a create and
/// a removal, an unlock or a close of one name run one at a time. Where the
/// device's list does not hold the name when it returns, the lock's entry goes
/// with it ([`crate::agent::custody_window::PersonHeld::arrived`]).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn create_user(
    runtime: &DeviceRuntime,
    users: &crate::residency::UserRegistry,
    gates: &crate::agent::custody_window::PersonGates,
    user_dbs: &crate::db::user_db::UserDbMap,
    event_log_tasks: &crate::event_log::EventLogTasks,
    db: &std::sync::Arc<sqlx::SqlitePool>,
    base: &std::path::Path,
    new: NewIdentity,
    sessions: &sessions::SessionMap,
    stands: &crate::agent::standing::Stands,
) -> io::Result<UserResponse> {
    let NewIdentity {
        user_id,
        passphrase,
        display_name,
    } = new;
    if let Err(e) = device_users::validate_user_id(&user_id) {
        return Ok(UserResponse::Error {
            message: e.to_string(),
        });
    }
    let held = match gates.hold(&user_id, &Asking::NoSession).await {
        Ok(held) => held,
        Err(refused) => return Ok(refused.answer(&user_id)),
    };
    let created = runtime.create_user(&user_id, passphrase.expose()).await;
    let answered =
        created_answer(runtime, users, gates, &held, user_dbs, event_log_tasks, db, base, &user_id, display_name, created, sessions, stands)
            .await;
    held.arrived(base);
    answered
}

/// The folders a new identity's own drive starts with. They are the person's from then on, to
/// rename or delete, and nothing else knows these names.
const FIRST_FOLDERS: [&str; 2] = ["Documents", "Photos"];

/// Make [`FIRST_FOLDERS`], empty, at the root of `store`'s one drive of this device's own, the one
/// just made. Called where an identity is created and nowhere else, so a device that joins or
/// recovers makes none, and one the person deleted stays deleted. A folder that cannot be made is
/// reported and does not unwind the identity: the person can make it themselves.
async fn make_first_folders(store: &kotton_store::runtime::user::UserStore, user_id: &str) {
    let own = store.own_drives().unwrap_or_default();
    for (drive, folder) in own.iter().flat_map(|drive| FIRST_FOLDERS.map(|folder| (drive, folder))) {
        let made = match store.own_drive(&drive.id) {
            Ok(tree) => tree.create_dir(folder).await,
            Err(e) => Err(e),
        };
        if let Err(e) = made {
            tracing::error!(%user_id, %folder, error = %e, "created the identity but not this folder of it");
        }
    }
}

/// [`create_user`]'s answer, its section held.
#[allow(clippy::too_many_arguments)]
async fn created_answer(
    runtime: &DeviceRuntime,
    users: &crate::residency::UserRegistry,
    #[cfg_attr(not(test), allow(unused_variables))] gates: &crate::agent::custody_window::PersonGates,
    held: &crate::agent::custody_window::PersonHeld,
    user_dbs: &crate::db::user_db::UserDbMap,
    event_log_tasks: &crate::event_log::EventLogTasks,
    db: &std::sync::Arc<sqlx::SqlitePool>,
    base: &std::path::Path,
    user_id: &str,
    display_name: Option<String>,
    created: anyhow::Result<(kotton_identity::provisioning::UserCreationResult, std::sync::Arc<kotton_store::runtime::user::UserStore>)>,
    sessions: &sessions::SessionMap,
    stands: &crate::agent::standing::Stands,
) -> io::Result<UserResponse> {
    let user_id = user_id.to_owned();
    match created {
        // Creation hands back the runtime; making it resident is this handler's
        // call, because the registry is the daemon's.
        Ok((result, user_rt)) => {
            // The name is the person's, so it is kept first where their things
            // are kept — a sealed record in their own store, which their other
            // devices receive by sync — and the registry below holds this
            // device's copy of it.
            // A record that cannot be written is reported and does not unwind the
            // identity, for the reason the apps below give — and then this device
            // copies no name either, because a copy with no record behind it would
            // be the source, which the copy never is. The person is greeted by the
            // no-name fallbacks and Settings offers to set it, which writes both.
            let copied = match display_name.as_deref() {
                Some(name) => match crate::own_name::write(&user_rt, name).await {
                    Ok(kept) => kept,
                    Err(e) => {
                        tracing::error!(
                            %user_id, error = %e,
                            "created the identity but could not keep its name with it; set \
                             it again in Settings"
                        );
                        None
                    }
                },
                None => None,
            };
            let first_drive = kotton_device::users::drive_verbs::first_of_its_own(runtime, &user_rt, db, &user_id).await;
            make_first_folders(&user_rt, &user_id).await;
            users.insert(held, user_rt);
            #[cfg(test)]
            gates.at(crate::agent::custody_window::holds::CREATE_INSTALLED, &user_id).await;
            // The store installed, the person stands under the device key the create made,
            // for the window their create opened.
            stands.arrives(&user_id).await;
            let _ = device_users::register(base, &user_id, &result.did, copied.as_deref());
            let token = uuid::Uuid::new_v4().to_string();
            sessions::insert(sessions, token.clone(), user_id.clone());
            // **The identity's database opens here, and its event log starts.** A failure is
            // reported and does not unwind the identity: the person has a real identity
            // either way, and the next start opens the database again.
            match crate::db::user_db::user_agent_db(
                user_dbs,
                base,
                runtime.secrets(),
                &user_id,
                &runtime.schema_registry,
            )
            .await
            {
                Ok(_) => {
                    // This is the first point this identity's `agent.db` opens with a
                    // key, the same reason `rekey_resident_store` starts the log here, so
                    // an identity made in a running daemon keeps an event log.
                    super::super::spawn_user_event_log(
                        runtime,
                        user_dbs,
                        base,
                        event_log_tasks,
                        &user_id,
                    )
                    .await;
                }
                Err(e) => {
                    tracing::error!(
                        %user_id, error = %e,
                        "created the identity but could not open its database; it keeps no \
                         event log until the next daemon start"
                    );
                }
            }

            let _ = runtime.event_bus().publish(
                Event::with_payload(
                    EventCategory::Auth,
                    EventLevel::Info,
                    format!("User created: {user_id}"),
                    json!({ "user_id": user_id }),
                )
                .in_scope(EventScope::User(user_id.clone())),
            );
            Ok(UserResponse::UserCreated {
                did: result.did,
                device_fingerprint: result.device_fingerprint,
                session_token: kotton_wire::ipc::SecretText::new(token),
                first_drive,
            })
        }
        Err(e) => {
            let _ = runtime.event_bus().publish(
                Event::with_payload(
                    EventCategory::System,
                    EventLevel::Error,
                    format!("CreateUser failed for {user_id}: {e}"),
                    json!({ "user_id": user_id, "error": e.to_string() }),
                )
                .in_scope(EventScope::User(user_id.clone())),
            );
            // A refused credential is recovered by type, not by reading the
            // message. `create_user` assesses before it creates anything, so
            // this arm means nothing was made and the person can simply type a
            // different one — which is a different answer from "the daemon
            // broke", and the guest branches on the difference.
            if let Some(weak) = e.downcast_ref::<kotton_crypto::daily_credential::Weakness>() {
                return Ok(UserResponse::WeakCredential {
                    message: weak.to_string(),
                });
            }
            Ok(UserResponse::Error {
                message: e.to_string(),
            })
        }
    }
}

/// What the daemon holds of people that a removal of one lets go of.
pub(crate) struct Holders<'a> {
    pub(crate) runtime: &'a DeviceRuntime,
    pub(crate) users: &'a crate::residency::UserRegistry,
    pub(crate) record_stores: &'a crate::residency::RecordStores,
    pub(crate) user_dbs: &'a crate::db::user_db::UserDbMap,
    pub(crate) event_log_tasks: &'a crate::event_log::EventLogTasks,
    pub(crate) sessions: &'a sessions::SessionMap,
    pub(crate) db: &'a std::sync::Arc<sqlx::SqlitePool>,
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) gates: &'a crate::agent::custody_window::PersonGates,
    pub(crate) home_hosts: &'a crate::agent::home_host::Keeper,
}

/// **The removal of a person from this device**, under their lock (`held`), which the caller
/// keeps: the one sequence a removal of a person (`LogoutUser`) and a recovery's removal of a
/// claim of a name run, so neither drifts from the other. It dials nobody.
///
/// Ordering matters on Windows, where an open file blocks the directory delete the removal
/// ends with. Every holder of a handle to users/{id}/ has to let go, innermost first:
///
///   1. the event-log task, which owns a *clone* of the user's pool and lives in neither the
///      runtime nor the pool cache — the holder that no eviction path could reach;
///   2. the runtime, so background services stop enumerating them;
///   3. the pool cache, which closes the pool itself.
///
/// The host they keep on this computer goes with them: its state is in that directory too, so its
/// process ends, and is forgotten, before the directory is deleted.
///
/// Then the removal does its disk work against a directory nobody holds.
///
/// A removal is a close first: their end is taken from custody — held roots and an end a read
/// met alike — so no pass names a person who is gone, and no close or unlock that was waiting
/// installs a store for them, and they leave their standing at once, before anything of
/// theirs is stopped, removed or deleted. Then their record, their routes, their directory,
/// their lock policy and their keys go (`DeviceRuntime::logout_user`), their entry in the device's list, every
/// session of theirs, and every row this device keeps under the name but the paired-node row
/// under `keep` (`kotton_peer::daemon::db::remove_every_row_of`).
pub(crate) async fn remove_person(
    holders: &Holders<'_>,
    held: &crate::agent::custody_window::PersonHeld,
    keep: Option<&[u8; 32]>,
) -> io::Result<UserResponse> {
    let Holders { runtime, users, record_stores, user_dbs, event_log_tasks, db, home_hosts, .. } = holders;
    let user_id = held.user_id().to_owned();
    runtime.custody().lock_identity(&user_id);
    runtime.person_leaves(&user_id);
    #[cfg(test)]
    holders.gates.at(crate::agent::custody_window::holds::REMOVAL_STOPPING, &user_id).await;
    crate::event_log::stop_user_log(event_log_tasks, &user_id).await;
    record_stores.remove(&user_id);
    users.remove(held);
    crate::db::user_db::evict(user_dbs, &user_id).await;
    home_hosts.let_go(&user_id).await;
    #[cfg(test)]
    holders.gates.at(crate::agent::custody_window::holds::REMOVAL_LET_GO, &user_id).await;
    let mut result = logout_user(holders, user_id.clone()).await;
    if matches!(result, Ok(UserResponse::UserLoggedOut)) {
        kotton_device::users::added::forget(runtime, &user_id);
        if let Err(e) = kotton_peer::daemon::db::remove_every_row_of(db, &user_id, keep).await {
            result = Ok(UserResponse::Error {
                message: format!("'{user_id}' was removed and the rows this device keeps under the name were not: {e}"),
            });
        }
    }
    // The directory is gone (or the attempt failed); either way the name is free to be
    // opened again, so the marker comes off.
    crate::db::user_db::release(user_dbs, &user_id);
    runtime.person_removed(&user_id);
    result
}

async fn logout_user(holders: &Holders<'_>, user_id: String) -> io::Result<UserResponse> {
    let Holders { runtime, sessions, .. } = holders;
    match runtime.logout_user(&user_id).await {
        Ok(_) => {
            #[cfg(test)]
            holders.gates.at(crate::agent::custody_window::holds::REMOVAL_LISTED_STILL, &user_id).await;
            let _ = device_users::unregister(runtime.base_dir(), &user_id);
            // Revoke all session tokens belonging to this user so that
            // a stale token cannot be replayed after logout.
            sessions::remove_user(sessions, &user_id);
            Ok(UserResponse::UserLoggedOut)
        }
        Err(e) => Ok(UserResponse::Error {
            message: e.to_string(),
        }),
    }
}

/// Give this identity a recovery phrase, and hand it back once.
///
/// The daemon keeps no copy. The phrase is derived, committed to the KEL as a
/// **growth** of the recovery set, used to seal recovery copies of the random
/// roots, and returned — after which it exists only wherever the person put it.
///
/// The call into `core/device` reads the person's identity key and appends to
/// their key log, so it runs under the person's lock, from before it is made
/// until it returns: an addition and a rotation, an unlock, a close, a
/// recovery, a credential set, a hardware binding or a removal of the same
/// person run one at a time, and the key log names one identity key when each
/// returns. The lock is let go before the copy is handed to the person's
/// nodes, so no node's answer delays anything of the person's.
pub(crate) async fn add_recovery_phrase(
    runtime: &DeviceRuntime,
    gates: &crate::agent::custody_window::PersonGates,
    asking: &Asking,
    db: &std::sync::Arc<sqlx::SqlitePool>,
    user_id: String,
) -> io::Result<UserResponse> {
    let held = match gates.hold_here(runtime.base_dir(), &user_id, asking).await {
        Ok(held) => held,
        Err(refused) => return Ok(refused.answer(&user_id)),
    };
    let added = kotton_device::users::commands::add_recovery_phrase(runtime.base_dir(), runtime.secrets(), &user_id).await;
    let copy = added.is_ok().then(|| words_changed(runtime, &user_id)).flatten();
    drop(held);
    match added {
        Ok(recovery_key) => {
            let copies_delivered_to = match copy {
                Some(copy) => deliver_recovery_copy(runtime, db, &user_id, copy).await,
                None => Vec::new(),
            };
            Ok(UserResponse::RecoveryPhraseAdded {
                recovery_key: kotton_wire::ipc::SecretText::new(recovery_key),
                copies_delivered_to,
            })
        }
        Err(e) => Ok(UserResponse::Error {
            message: e.to_string(),
        }),
    }
}

/// The recovery copy as this device keeps it, and the log it goes with.
struct CopyToHand {
    bundle: String,
    kel: Vec<kotton_wire::kel::KelEvent>,
}

/// After the person's words changed here, under the lock they changed under: this node's own
/// index is taught the log as it now stands, and the copy to hand on is read with that log, so
/// the two are of one moment. `None` where there is no copy to hand on, or no log to go with
/// it ([`chain_with_the_copy`]).
fn words_changed(runtime: &DeviceRuntime, user_id: &str) -> Option<CopyToHand> {
    let kel = match chain_with_the_copy(runtime.base_dir(), user_id) {
        Ok(kel) => kel,
        Err(why) => {
            tracing::warn!("{why}");
            return None;
        }
    };
    if let Some(admission) = runtime.admission_for(user_id) {
        admission.learn_chain(&kel);
    }
    let identity = kotton_identity::identity_signing_key_for(user_id, runtime.secrets());
    let bundle = kotton_identity::provisioning::own_copies_to_hand(runtime.base_dir(), user_id, identity.as_ref()).ok().flatten()?;
    Some(CopyToHand { bundle, kel })
}

/// Hand `copy` to every node a drive of the person's is reached
/// through (`kotton_peer::daemon::drives`) — a vault, which holds nothing it can
/// open — so a vault enrolled before the phrase existed can serve a recovery, and then to every
/// other computer of the person's ([`own_computers`]) that answers with their log
/// ([`answers_with_their_log`]), whether it keeps a copy yet or none. Each keeps by its own log. Best effort,
/// node by node: one that is asleep is logged and skipped, and a computer takes the copy from a
/// host at its next pass. The caller is told which nodes a drive is reached through have it, since
/// those are where a new machine is told to ask. The copy goes
/// with the person's log or to no node ([`chain_with_the_copy`]); the phrase is
/// handed back to the person either way.
async fn deliver_recovery_copy(
    runtime: &DeviceRuntime,
    db: &std::sync::Arc<sqlx::SqlitePool>,
    user_id: &str,
    copy: CopyToHand,
) -> Vec<kotton_wire::peer::PairedNode> {
    // The events that authorize the copy travel with it: the same for every node.
    let CopyToHand { bundle, kel: chain } = copy;
    let mut nodes = match kotton_peer::daemon::drives::nodes(db, user_id).await {
        Ok(n) => n,
        Err(e) => {
            tracing::warn!(error = %e, "recovery copy: could not list blind nodes");
            return Vec::new();
        }
    };
    let drives = nodes.len();
    match kotton_peer::daemon::db::list_paired_nodes(db, user_id).await {
        Ok(paired) => {
            let computers = own_computers(paired, &nodes);
            nodes.extend(computers);
        }
        Err(e) => tracing::warn!(error = %e, "recovery copy: could not list the paired nodes"),
    }
    let mut delivered = Vec::new();
    for (at, node) in nodes.into_iter().enumerate() {
        let label = node.id.clone();
        // Kept because `connect` takes the node by value, and the whole row is the
        // answer.
        let card = node.clone();
        let outcome = async {
            let client = runtime.dialer().connect(node, user_id).await?;
            if at >= drives {
                let kept = client.send_sealed(SealedVerb::RecoveryFetch { user_id: user_id.to_string() }).await?;
                if !answers_with_their_log(&kept, &chain) {
                    return Ok(false);
                }
            }
            let answer = client
                .send(&kotton_wire::UserRequest::RecoveryStore {
                    user_id: user_id.to_string(),
                    bundle: bundle.clone(),
                    kel: chain.clone(),
                })
                .await?;
            kotton_device::users::recover::copy_taken(answer).map_err(|why| anyhow::anyhow!(why))?;
            anyhow::Ok(at < drives)
        }
        .await;
        match outcome {
            Ok(true) => delivered.push(card),
            Ok(false) => {}
            Err(e) => {
                tracing::warn!(node = %label, error = %e, "recovery copy not delivered; the node gets it when it is next reachable and the phrase is set again")
            }
        }
    }
    delivered
}

/// Of `paired`, the person's rows, one for each computer of theirs: a key whose narrowest row says
/// `full` or names no kind, as the peer door reads it, and that is no drive's in `drives`. A host
/// and a gateway are none.
fn own_computers(paired: Vec<kotton_wire::peer::PairedNode>, drives: &[kotton_wire::peer::PairedNode]) -> Vec<kotton_wire::peer::PairedNode> {
    use kotton_schemas::membership::Posture;
    let mut own: Vec<kotton_wire::peer::PairedNode> = Vec::new();
    for node in &paired {
        let rows = paired.iter().filter(|row| row.public_key == node.public_key).map(|row| row.posture.as_deref());
        let says = kotton_peer::daemon::db::narrowest(rows).flatten();
        let a_computer = says.is_none_or(|says| Posture::parse(says) == Some(Posture::Full));
        if a_computer && !drives.iter().chain(&own).any(|n| n.public_key == node.public_key) {
            own.push(node.clone());
        }
    }
    own
}

/// Whether a node asked what it keeps of the person's recovery answered with a log that begins as
/// `chain` does, theirs: a computer of theirs does, and what refuses is handed no copy.
fn answers_with_their_log(answer: &UserResponse, chain: &[kotton_wire::kel::KelEvent]) -> bool {
    matches!(answer, UserResponse::RecoveryMaterial { kel, .. } if kel.first().is_some_and(|first| chain.first() == Some(first)))
}

/// The person's log, as it goes with the recovery copy to each blind node, or
/// why the copy goes to none. A log that cannot be read is never sent as an
/// empty one, and neither is none: the phrase was just committed to the log, so
/// a log that holds nothing here is not the person's, and a node handed the
/// copy without the events that authorize it holds a copy it cannot vouch for.
fn chain_with_the_copy(base: &std::path::Path, user_id: &str) -> Result<Vec<kotton_wire::kel::KelEvent>, String> {
    match kotton_identity::kel_store::load_chain(base, user_id) {
        Ok(chain) if !chain.is_empty() => Ok(chain),
        Ok(_) => Err(
            "the recovery copy was sent to no node: this device holds no log for this person, and the copy goes with it"
                .to_string(),
        ),
        Err(e) => Err(format!(
            "the recovery copy was sent to no node: this device cannot read this person's log, and the copy goes with it: {e:#}"
        )),
    }
}

/// `LoginWithRecoveryKey`: one held section. The person's lock is taken before
/// the call into `core/device`, which keeps no key and refuses where the person's
/// roots are not open here, and held until the store is installed and the record
/// written, so a login and a close, an unlock or a removal of the same person run
/// one at a time. Where
/// the request names nobody, `core/device` is first asked whose log on this
/// device commits the phrase, by a call that reads and writes nothing else
/// (`commands::whose_log_commits`); the lock of that name is taken and the login
/// made with the name, which checks the phrase against that name's log again
/// under it. A login for a name not yet on the device is given the lock of the
/// name it brings on, and its entry goes with it where the list does not hold
/// the name when it returns.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn login_with_recovery_key(
    runtime: &DeviceRuntime,
    users: &crate::residency::UserRegistry,
    gates: &crate::agent::custody_window::PersonGates,
    db: &std::sync::Arc<sqlx::SqlitePool>,
    recovery_key: String,
    device_name: Option<String>,
    user_id: Option<String>,
    sessions: &sessions::SessionMap,
) -> io::Result<UserResponse> {
    // A name given here can become a user on this device — a cold device's
    // locked claim — so it is held to the rule `CreateUser` holds, before
    // anything is read or written under it. A user id this device registers is one the peer path
    // can parse back (`device_users::UserId`, kotton #262).
    if let Some(name) = user_id.as_deref() {
        if let Err(e) = device_users::validate_user_id(name) {
            return Ok(UserResponse::Error {
                message: e.to_string(),
            });
        }
    }
    let name = match user_id {
        Some(name) => Ok(name),
        None => kotton_device::users::commands::whose_log_commits(runtime.base_dir(), &recovery_key),
    };
    let held = match &name {
        Ok(name) => match gates.hold(name, &Asking::NoSession).await {
            Ok(held) => Some(held),
            Err(refused) => return Ok(refused.answer(name)),
        },
        Err(_) => None,
    };
    let logged_in = match &name {
        Ok(name) => {
            runtime
                .login_with_recovery_key(&recovery_key, Some(name), device_name, users.get(name))
                .await
        }
        Err(e) => Err(anyhow::anyhow!("{e}")),
    };
    let answered = match logged_in {
        Ok((uid, device_fingerprint, user_rt)) => {
            // The login was made with the name the lock is of, so it answers
            // that name.
            let held = held.as_ref().expect("a login that succeeded was made under its person's lock");
            // Login hands back the runtime, so the DID comes from the handle we
            // were given rather than from a second lookup of the user we just
            // logged in.
            let did = user_rt.did().to_string();
            // Said in the log alone: a login that opened no keys makes none, and the recovery that
            // brings them does.
            let _ = kotton_device::users::drive_verbs::first_of_its_own(runtime, &user_rt, db, &uid).await;
            users.insert(held, user_rt);
            // An identity arriving by recovery has no display name on this
            // device yet; the shell draws its fallbacks until one is set.
            let _ = device_users::register(runtime.base_dir(), &uid, &did, None);
            let token = uuid::Uuid::new_v4().to_string();
            sessions::insert(sessions, token.clone(), uid.clone());
            let _ = runtime.event_bus().publish(
                Event::with_payload(
                    EventCategory::Auth,
                    EventLevel::Info,
                    format!("Recovery login succeeded: {uid}"),
                    json!({ "user_id": uid, "method": "recovery_key" }),
                )
                .in_scope(EventScope::User(uid.clone())),
            );
            Ok(UserResponse::LoginSuccessful {
                user_id: uid,
                device_fingerprint,
                session_token: kotton_wire::ipc::SecretText::new(token),
            })
        }
        Err(e) => {
            let _ = runtime.event_bus().publish(Event::with_payload(
                EventCategory::Auth,
                EventLevel::Warn,
                // Device-scoped deliberately: a login that failed established
                // no principal, so there is no one to attribute it to. It
                // belongs in the device's log, which is also the only place a
                // pattern of failures against *several* users is visible.
                format!("Recovery login failed: {e}"),
                json!({ "error": e.to_string() }),
            ));
            Ok(UserResponse::Error {
                message: e.to_string(),
            })
        }
    };
    if let Some(held) = held {
        held.arrived(runtime.base_dir());
    }
    answered
}

/// `Recover`: the verb that makes a cold `login`'s claim good, from the words
/// and the line of the vault that keeps the person's things. The body is
/// `kotton_device::users::recover`, given as three calls — the fetch, the local
/// section, the admissions — with the vault added, the proof, the rotation, the
/// drive recorded after the proof and the node taken back on a refusal, in this
/// one request for every door; this is the daemon's part — the person's lock,
/// the registry it hands over, the arm and the stand, the event it publishes,
/// the response it shapes.
///
/// Under the person's lock from the local section to the device's record of the
/// person, and dialling no node under it: the fetch, which dials for the key log
/// and the recovery copy where the device holds no such log or copy and writes nothing the lock orders, runs before
/// the lock is taken; the local section, which rotates, seals the roots, adopts
/// them, installs the store it reloads with them and records the drive, the arm,
/// the stand and the record of the person run under it, so no close or unlock of
/// the person falls between that install and the window it arms, and nothing
/// naming them is written once it is let go; and the admissions, which dial each
/// node as dials for the person and write nothing here, run after it is let go.
/// The lock is the door's, not `core/device`'s, and it is taken once.
///
/// A refusal is its sentence, which the terminal's door answers, and its kind, which the
/// window's door shows.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn recover(
    runtime: &DeviceRuntime,
    users: &crate::residency::UserRegistry,
    gates: &crate::agent::custody_window::PersonGates,
    db: &std::sync::Arc<sqlx::SqlitePool>,
    stands: &crate::agent::standing::Stands,
    sessions: &sessions::SessionMap,
    holders: &Holders<'_>,
    named: Option<String>,
    recovery_key: &kotton_wire::ipc::SecretText,
    passphrase: &kotton_wire::ipc::SecretText,
    vault_line: String,
) -> Result<UserResponse, NotRecovered> {
    use kotton_device::users::recover;
    // The fetch: what was asked read, the line's vault pointed at, and the key log
    // and copy fetched where the device holds no such log or copy. Nothing the person's lock orders is
    // written, so no lock is held while it dials.
    let (recovery_key, passphrase) = (recovery_key.expose(), passphrase.expose());
    let fetched = recover::fetch(runtime, db, named.as_deref(), recovery_key, passphrase, &vault_line).await;
    let fetched = match fetched {
        Ok(fetched) => fetched,
        Err(e) => return Err(recovery_failed(runtime, named.as_deref(), &e)),
    };
    // Whose lock this is: the person named, or the one the fetch found the words to be of.
    let user_id = fetched.user_id().to_owned();
    // A recovery of a person this device holds is given their lock as every
    // door that acts on a person here is; a recovery onto a device that holds
    // nothing of them is given the lock of the name it brings on, whose entry
    // goes with it where the list does not hold the name when it returns. A
    // list that could not be read is neither: the recovery is refused, and the
    // node its fetch added for the line is taken back.
    use crate::agent::custody_window::{listed, Listed, Refused};
    let taken = match listed(runtime.base_dir(), &user_id) {
        Listed::No => gates.hold(&user_id, &Asking::NoSession).await,
        Listed::Yes => gates.hold_here(runtime.base_dir(), &user_id, &Asking::NoSession).await,
        Listed::Unread => Err(Refused::ListUnread),
    };
    let held = match taken {
        Ok(held) => held,
        Err(refused) => {
            // The refusal says what the request changed (the node its fetch added
            // is taken back, a row it re-addressed stays at the line's address)
            // and why the lock was not given.
            let changed = recover::withdraw(runtime, db, fetched).await;
            let said = format!("{changed}: {}", refused.why(&user_id));
            return Err(NotRecovered { why: kotton_wire::RecoverStop::Failed, said });
        }
    };
    #[cfg(test)]
    gates.at(crate::agent::custody_window::holds::RECOVER_LOCKED, &user_id).await;
    // The local section's install is made under the lock this door holds, lent to
    // the host it hands over, which installs for this person and no other.
    // The recovery ends every session held for the name here, under this lock and before
    // the person's keys are held; a request on one waiting for this lock is refused when it
    // is given (`custody_window::Asking`).
    let installed = recover::install(
        runtime,
        &crate::residency::LentLock::new(users, &held, db),
        &SessionsHere(sessions),
        &ClaimsHere { holders, held: &held },
        db,
        fetched,
    )
    .await;
    #[cfg(test)]
    gates.at(crate::agent::custody_window::holds::RECOVER_INSTALLED, &user_id).await;
    match installed {
        Ok(installed) => {
            // The roots were sealed under the new passphrase and taken into
            // custody; arm the window from the policy just written, as
            // `SetLockPolicy` does, rather than the default the take applied.
            // Where nothing is held the arm answers `None` and the recovery
            // answers as it does where it holds something.
            let _ = crate::agent::custody_window::arm(&held, runtime, runtime.base_dir());
            // Then, under the same lock, the person stands under the device key the recovery
            // made: where they stood under another, that standing is replaced, and one is left.
            stands.arrives(&user_id).await;
            // The device's record of the person beside the identity recovered, under
            // the same lock, so nothing naming them is written here once it is let go. A name this
            // device already calls them by stays: a sync may be long in bringing it back.
            let had = device_users::load(runtime.base_dir()).ok().and_then(|mut all| all.remove(&user_id));
            let name = had.filter(|had| had.did == installed.did()).and_then(|had| had.display_name);
            let _ = device_users::register(runtime.base_dir(), &user_id, installed.did(), name.as_deref());
            held.arrived(runtime.base_dir());
            // The admissions, with the lock let go: each dial reads the person's
            // device key as custody holds it then, and where their unlock has ended
            // by a dial, that node is counted as not admitting. They write nothing
            // on the device.
            let done = recover::admit(runtime, installed).await;
            let _ = runtime.event_bus().publish(
                Event::with_payload(
                    EventCategory::Auth,
                    EventLevel::Warn,
                    format!("Identity recovered onto this device: {user_id}"),
                    json!({
                        "user_id": user_id,
                        "method": "recover",
                        "nodes_admitted": done.nodes_admitted,
                    }),
                )
                .in_scope(EventScope::User(user_id.clone())),
            );
            if done.nodes_admitted == 0 {
                tracing::warn!(
                    user_id = %user_id,
                    "recovered locally, but no paired node admitted this device yet"
                );
            }
            if let Some(why) = done.drive_not_recorded.as_deref() {
                tracing::warn!(user_id = %user_id, "recovered, but {why}");
            }
            Ok(UserResponse::Recovered {
                did: done.did,
                new_key_hex: done.new_key_hex,
                sealed_copy_removed: done.sealed_copy_removed,
                words_retired: done.words_retired,
                alone: done.alone,
                drive_not_recorded: done.drive_not_recorded,
                not_taken: done.not_taken,
                first_drive: done.first_drive,
                user_id: Some(user_id),
            })
        }
        Err(e) => {
            held.arrived(runtime.base_dir());
            Err(recovery_failed(runtime, Some(&user_id), &e))
        }
    }
}

/// Why [`recover`] refused: the kind, and the sentence for a terminal or the log.
#[derive(Debug)]
pub(crate) struct NotRecovered {
    pub(crate) why: kotton_wire::RecoverStop,
    pub(crate) said: String,
}

/// What a refused recovery answers, with the event it publishes.
fn recovery_failed(runtime: &DeviceRuntime, user_id: Option<&str>, e: &anyhow::Error) -> NotRecovered {
    let _ = runtime.event_bus().publish(Event::with_payload(
        EventCategory::Auth,
        EventLevel::Warn,
        format!("Recovery failed: {e}"),
        json!({ "user_id": user_id, "error": e.to_string() }),
    ));
    NotRecovered { why: kotton_device::users::recover::stopped_by(e), said: e.to_string() }
}

/// `RotateIdentity`. The call into `core/device` runs under the person's lock,
/// from before it is made until it returns: a rotation and an unlock, a close,
/// a recovery, a credential set, a hardware binding, an added recovery phrase,
/// a removal or another rotation of the same person run one at a time, so the sealed copy, the key
/// log and what custody holds name one identity key when each returns. It arms
/// nothing. The recovery copy the rotation wrote is read under that lock and handed
/// to the person's nodes once it is let go.
pub(crate) async fn rotate_identity(
    runtime: &DeviceRuntime,
    gates: &crate::agent::custody_window::PersonGates,
    asking: &Asking,
    db: &std::sync::Arc<sqlx::SqlitePool>,
    user_id: String,
    recovery_key: String,
    credential: Option<String>,
) -> io::Result<UserResponse> {
    let held = match gates.hold_here(runtime.base_dir(), &user_id, asking).await {
        Ok(held) => held,
        Err(refused) => return Ok(refused.answer(&user_id)),
    };
    let rotated = runtime
        .rotate_identity_via_mnemonic(&user_id, &recovery_key, credential.as_deref())
        .await;
    let copy = rotated.is_ok().then(|| words_changed(runtime, &user_id)).flatten();
    drop(held);
    match rotated {
        Ok(kotton_device::users::commands::RotatedIdentity { new_key_hex, words_retired }) => {
            let _ = runtime.event_bus().publish(
                Event::with_payload(
                    EventCategory::Auth,
                    EventLevel::Warn,
                    format!("Identity key rotated (mnemonic recovery): {user_id}"),
                    json!({ "user_id": user_id, "method": "mnemonic_rotation" }),
                )
                .in_scope(EventScope::User(user_id.clone())),
            );
            // The reach note is signed with the key just retired, so the keeper
            // re-signs it now and hands it — with the key log that proves the new
            // key — to every contact, rather than on its next hourly pass, so a
            // rotated person's contacts learn the new key.
            runtime.reach_changed().notify_one();
            // And the doors this person answers are derived from their key, so
            // they are rebuilt under the new one: a contact who has learned it
            // dials there. One who has not yet sends to the old door and waits
            // in their own outbox until the note reaches them.
            runtime.contacts_changed().notify_one();
            // The copies go to each node that keeps one, as after a recovery, with the log it
            // then keeps them by. Best effort, node by node, with the lock let go.
            if let Some(copy) = copy {
                deliver_recovery_copy(runtime, db, &user_id, copy).await;
            }
            Ok(UserResponse::IdentityRotated { new_key_hex, words_retired })
        }
        Err(e) => Ok(UserResponse::Error {
            message: e.to_string(),
        }),
    }
}

/// Takes only the registry: listing who is resident never needed the machine,
/// because the registry does not live on it.
pub(crate) async fn list_users(users: &crate::residency::UserRegistry) -> io::Result<UserResponse> {
    Ok(UserResponse::UserList { users: users.ids() })
}

/// The daemon's sessions, as a recovery asks them ([`kotton_device::users::residency::Sessions`]).
struct SessionsHere<'a>(&'a sessions::SessionMap);

/// The daemon's removal of a claim, as a recovery asks it
/// ([`kotton_device::users::residency::Claims`]): [`remove_person`], under the lock the
/// recovery's door holds, lent here, and only for the person whose lock it is.
struct ClaimsHere<'a> {
    holders: &'a Holders<'a>,
    held: &'a crate::agent::custody_window::PersonHeld,
}

#[async_trait::async_trait]
impl kotton_device::users::residency::Claims for ClaimsHere<'_> {
    async fn remove_claim(&self, user_id: &str, keep: Option<&[u8; 32]>) -> io::Result<()> {
        if user_id != self.held.user_id() {
            return Err(io::Error::other(format!(
                "nothing was removed: a recovery of '{}' removes no one else",
                self.held.user_id()
            )));
        }
        match remove_person(self.holders, self.held, keep).await? {
            UserResponse::UserLoggedOut => Ok(()),
            UserResponse::Error { message } => Err(io::Error::other(message)),
            other => Err(io::Error::other(format!("the removal answered {}", kotton_wire::ipc::unasked(&other)))),
        }
    }
}

#[async_trait::async_trait]
impl kotton_device::users::residency::Sessions for SessionsHere<'_> {
    async fn end_every_session_of(&self, user_id: &str) {
        sessions::remove_user(self.0, user_id);
    }
}

#[cfg(test)]
mod a_blind_nodes_answer_to_the_recovery_copy {
    use super::*;
    use kotton_wire::note::{quoted_cut, MAX_SAID_CHARS};

    /// **A blind node's refusal of the recovery copy is said as data and to the
    /// bound, and an answer not asked for by its name and no field** (how
    /// another node's text is printed; how an answer not asked for is said):
    /// what the log line prints of the answer.
    #[test]
    fn a_blind_nodes_refusal_of_the_recovery_copy_is_printed_as_data_and_to_the_bound() {
        assert_eq!(kotton_device::users::recover::copy_taken(UserResponse::Ok), Ok(()));
        let long = "b".repeat(MAX_SAID_CHARS + 2);
        for text in ["no `room`\nhere", long.as_str()] {
            let said = kotton_device::users::recover::copy_taken(UserResponse::Error { message: text.to_string() }).expect_err("a refusal was taken");
            assert_eq!(said, format!("the node answered: {}", quoted_cut(text)));
            assert!(!said.contains('\n') && !said.contains(text), "{said}");
        }
        let said = kotton_device::users::recover::copy_taken(UserResponse::Error { message: "no `room`\nhere".into() }).unwrap_err();
        assert_eq!(said, "the node answered: `no \\u{60}room\\u{60}\\nhere`");
        let said = kotton_device::users::recover::copy_taken(UserResponse::VaultFull { held: 17, quota: 9 }).unwrap_err();
        assert_eq!(said, "the node answered `VaultFull`");
    }

    /// **Words made here are handed to every computer that answers with the person's log**: one
    /// that keeps no copy yet and is behind, and one that keeps one. One that refuses, one that
    /// holds no log of theirs and one that answers with another's are sent none.
    #[test]
    fn words_made_here_are_handed_to_every_computer_that_answers_with_the_log() {
        use kotton_crypto::kel_verify::{build_add_recovery, build_fresh_inception};
        let identity = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let first = build_fresh_inception(&identity);
        let log = vec![first.clone(), build_add_recovery(&first, &[[9; 32]], &identity)];
        let another = build_fresh_inception(&ed25519_dalek::SigningKey::from_bytes(&[8; 32]));
        let answers = |kel: &[_], bundle: Option<&str>| UserResponse::RecoveryMaterial {
            kel: kel.to_vec(),
            bundle: bundle.map(str::to_owned),
            user_id: Some("alice".into()),
        };
        for (case, answer, handed) in [
            ("no copy, and behind", answers(&log[..1], None), true),
            ("a copy", answers(&log, Some("{}")), true),
            ("no log", answers(&[], None), false),
            ("another's log", answers(&[another], Some("{}")), false),
            ("a refusal", UserResponse::Error { message: "no".into() }, false),
        ] {
            assert_eq!(answers_with_their_log(&answer, &log), handed, "{case}");
        }
    }

    /// **Words made here are handed on to the person's own computers alone**: a row that says
    /// `full` or names no kind. A gateway, a host and a kind not known are handed none, nor is a key
    /// that any row of the person's calls one of those, nor a drive's, which was handed it already.
    #[test]
    fn words_made_here_go_to_no_gateway_or_host_by_way_of_the_computers() {
        let row = |id: &str, key: u8, posture: Option<&str>| kotton_wire::peer::PairedNode {
            id: id.into(),
            device_did: kotton_crypto::DidKeyMethod::from_public_key_bytes(&[key; 32]).unwrap_or_else(|_| {
                kotton_wire::did::Did::new("key", "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK")
            }),
            public_key: [key; 32],
            paired_at: 0,
            addresses: vec![],
            relay_url: None,
            posture: posture.map(str::to_owned),
        };
        let paired = vec![
            row("laptop", 1, Some("full")),
            row("older", 2, None),
            row("older again", 2, None),
            row("gateway", 3, Some("gateway")),
            row("host", 4, Some("blind-storage")),
            row("new kind", 5, Some("a-kind-of-tomorrow")),
            row("gateway, unstated", 3, None),
            row("the drive's", 6, None),
        ];
        let own = own_computers(paired, &[row("the drive's", 6, Some("blind-storage"))]);
        assert_eq!(own.iter().map(|n| n.id.as_str()).collect::<Vec<_>>(), ["laptop", "older"]);
    }

    /// **A recovery copy is not sent without the log that goes with it.** With
    /// alice's log the chain to send is her log; with none, and with a log that
    /// cannot be read, there is no chain to send, each said in one sentence,
    /// and the copy is sent to no node.
    #[test]
    fn a_recovery_copy_is_not_sent_without_the_log_that_goes_with_it() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path();
        assert_eq!(
            chain_with_the_copy(base, "alice"),
            Err("the recovery copy was sent to no node: this device holds no log for this person, and the copy goes with it"
                .to_string())
        );

        let identity = ed25519_dalek::SigningKey::from_bytes(&kotton_crypto::kdf::derive_identity_key(&[4u8; 32]));
        let inception = kotton_crypto::kel_verify::build_fresh_inception(&identity);
        kotton_identity::kel_store::extend(base, "alice", std::slice::from_ref(&inception)).unwrap();
        assert_eq!(chain_with_the_copy(base, "alice"), Ok(vec![inception]));

        std::fs::write(base.join("users").join("alice").join("identity").join("kel.json"), b"not a log").unwrap();
        let unread = chain_with_the_copy(base, "alice").expect_err("a log that does not read was sent");
        assert!(
            unread.starts_with(
                "the recovery copy was sent to no node: this device cannot read this person's log, and the copy goes with it: parse"
            ),
            "{unread}"
        );
    }
}

