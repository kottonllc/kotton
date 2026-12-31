// SPDX-License-Identifier: AGPL-3.0-or-later
//! How a person comes to stand on this device's doors: one function, [`stands`].
//!
//! A person stands under their own device key, read through `core/device`
//! (`DeviceRuntime::person_registers`), and is served by a handler built for them alone
//! ([`handler_for`]). Their standing is registered first, seeded from their own rows and chain
//! ([`seed`]), and only then given its handler, so no door answers under their key before the
//! set it admits from holds what their rows say. Where they stand already under the key read,
//! their standing keeps its identity, its connections and its reservations, takes the time
//! read, and is seeded again; it is given no new handler, since a new handler is a new identity
//! and a connection admitted under the old one would be served nothing.
//!
//! It is called at start for each resident, at an unlock (`custody_window::open_person`), at a
//! create, at a join's end and at a recovery's end, each under the person's lock but the start's,
//! which is made before any door is served: an unlock's, a create's and a recovery's inside the
//! section their door holds, a join's end taking it for itself ([`Stands::stands_under_lock`]). Leaving is the close's, the removal's and the
//! shutdown's (`DeviceRuntime::person_leaves`).

use super::{file_host, peer_reach, serve_peer_request, AgentContext, PeerContext};
use crate::device_users::UserId;
use kotton_peer::door::PeerDoor;
use kotton_peer::PeerHandler;
use kotton_wire::ipc::{PeerRequest, UserResponse};
use std::collections::HashMap;
use std::sync::{Arc, OnceLock, Weak};

/// A handle on [`stands`] for a holder built before the daemon's context is (the ceremony
/// registry's occupant hosts, a close's residence): it reaches the context the daemon binds
/// once it is built, and holds it weakly, so nothing it is handed to keeps the daemon alive.
/// Clones share one binding. Unbound, it stands nobody.
#[derive(Clone, Default)]
pub struct Stands(Arc<OnceLock<Weak<AgentContext>>>);

impl Stands {
    /// Bind the daemon's context, once; a second bind is ignored.
    pub(super) fn bind(&self, ctx: &Arc<AgentContext>) {
        let _ = self.0.set(Arc::downgrade(ctx));
    }

    /// [`stands`] under the person's lock, taken here, for a stand made where no door's
    /// section holds it: the stand at a join's end. Given only where the device holds the
    /// person, so a stand and a removal of one person run one at a time, and a stand that
    /// waited behind the removal stands nobody. `false`, standing nobody, where no lock is
    /// given.
    pub(crate) async fn stands_under_lock(&self, user_id: &str) -> bool {
        let Some(ctx) = self.0.get().and_then(Weak::upgrade) else {
            tracing::warn!(user_id, "a person was to stand before the daemon's context was bound; they stand on nothing");
            return false;
        };
        let Ok(held) = ctx.gates.hold_here(&ctx.base, user_id, &super::custody_window::Asking::NoSession).await else {
            return false;
        };
        let stood = stands(&ctx, user_id).await;
        drop(held);
        stood
    }

    /// [`Self::stands`] at the end of a create or a recovery, which make this device one of the
    /// person's with nobody admitting it: it is named in their set first. At a join the device
    /// that admits it names it, and an unlock or a start names nothing.
    pub(crate) async fn arrives(&self, user_id: &str) -> bool {
        if let Some(ctx) = self.0.get().and_then(Weak::upgrade) {
            if let Some(store) = ctx.users.get(user_id) {
                kotton_device::users::own_entry::write_where_missing(&ctx.runtime, &store, &ctx.device_db, user_id).await;
            }
        }
        self.stands(user_id).await
    }

    /// [`stands`], through the context bound.
    pub(crate) async fn stands(&self, user_id: &str) -> bool {
        match self.0.get().and_then(Weak::upgrade) {
            Some(ctx) => stands(&ctx, user_id).await,
            None => {
                tracing::warn!(user_id, "a person was to stand before the daemon's context was bound; they stand on nothing");
                false
            }
        }
    }
}

/// Have `user_id` stand: read their key and register their standing under it, and, where
/// they did not stand, build their handler, seed their set and admission from their rows and
/// chain alone, and only then serve it. Where they stood already under the key read, their
/// standing is seeded again and keeps its handler. `false`, leaving them standing on nothing,
/// where no key is read for them, the read or the registration fails, or no handler can be
/// built for them: such a standing is withdrawn (`DeviceRuntime::person_leaves`).
pub(super) async fn stands(ctx: &Arc<AgentContext>, user_id: &str) -> bool {
    let runtime = &ctx.runtime;
    match runtime.person_registers(user_id) {
        Ok(true) => {}
        Ok(false) => return false,
        Err(e) => {
            tracing::warn!(user_id, error = %e, "a person's standing could not be registered; they stand on nothing");
            return false;
        }
    }
    #[cfg(test)]
    ctx.gates.at(super::custody_window::holds::STAND_SEEDING, user_id).await;
    seed(ctx, user_id).await;
    if runtime.person_is_served(user_id) {
        ctx.holding.begin(runtime, &ctx.db, &ctx.sync_engine, user_id);
        return true;
    }
    match handler_for(ctx, user_id) {
        Some(handler) => {
            let served = runtime.person_served(user_id, handler);
            ctx.holding.begin(runtime, &ctx.db, &ctx.sync_engine, user_id);
            served
        }
        None => {
            // Registered and served nothing would hold their doors and reservations for no
            // one: the standing is withdrawn, and they stand on nothing.
            tracing::warn!(user_id, "no handler could be built for a person's standing; it is withdrawn");
            runtime.person_leaves(user_id);
            false
        }
    }
}

/// Fill `user_id`'s standing's set from their rows, and its admission from their chain, and
/// from no other person's. Nothing where they do not stand.
async fn seed(ctx: &AgentContext, user_id: &str) {
    let Some(set) = ctx.runtime.set_for(user_id) else { return };
    match ctx.users.get(user_id) {
        Some(store) => {
            let resolved: Vec<(String, Arc<dyn kotton_peer::membership::MemberStore>)> =
                vec![(user_id.to_string(), store as Arc<dyn kotton_peer::membership::MemberStore>)];
            kotton_peer::daemon::nodes::reproject_allowlist(&resolved, &ctx.db, &set).await;
        }
        None => tracing::warn!(user_id, "a person stands with no resident store; their set is seeded at their next stand"),
    }
    if let Some(admission) = ctx.runtime.admission_for(user_id) {
        kotton_device::users::admission::reproject(&ctx.base, &[user_id.to_string()], &admission);
    }
}

/// Build the peer door for `user_id`'s standing: a [`PeerDoor`] of [`PeerRequest`] over a
/// [`PeerContext`] that reads that person's set, admission, chain and standing, and refuses a
/// request that names anyone else ([`serve_peer_request`]). `None` where they do not stand.
///
/// What a peer's request is served with on its own standing: one handle per thing a peer verb
/// does, and not the machine. No record store, no sync host, no sync engine, no
/// `DeviceRuntime` among `PeerContext`'s field types, as the decision that a peer is served
/// with handles and not the machine settles; two handles hold the keychain, and what keeps them
/// to their labels is their methods (`PeerContext`'s doc). The guest lookup holds neither it
/// nor the base directory, as the decision that a guest lookup opens nothing settles.
pub(super) fn handler_for(ctx: &Arc<AgentContext>, user_id: &str) -> Option<PeerHandler> {
    let peer = peer_context_for(ctx, user_id)?;
    // A gateway's frames are dispatched as the browser behind it, under the session its
    // admission minted: the person's own verbs, with the whole agent's reach. Held for that
    // path alone, which only a key the named person pairs as their gateway enters.
    let gateway = Arc::clone(ctx);
    Some(PeerDoor::<PeerRequest, UserResponse>::serving(
        move |from, request| {
            let peer = Arc::clone(&peer);
            let gateway = Arc::clone(&gateway);
            async move { serve_peer_request(&peer, &gateway, &from, request).await }
        },
        |e| UserResponse::Error { message: format!("invalid peer request: {e}") },
    ))
}

/// The [`PeerContext`] [`handler_for`] serves `user_id`'s standing with: their set, admission,
/// chain and standing, and no other person's. `None` where they do not stand.
pub(super) fn peer_context_for(ctx: &Arc<AgentContext>, user_id: &str) -> Option<Arc<PeerContext>> {
    let runtime = &ctx.runtime;
    let person = UserId::parse(user_id).ok()?;
    let set = runtime.set_for(user_id)?;
    let introducer = runtime.introducer_for(user_id)?;
    let chains = kotton_device::users::admission::Chains::of(runtime, Some(user_id));
    Some(Arc::new(PeerContext {
        person,
        standing: peer_reach::Standing::new(Arc::clone(&ctx.db), set, chains.clone()),
        // A read-only view of the open map: a guest lookup reads a database the daemon
        // already opened, holds nothing one opens from, and cannot write the map.
        guests: peer_reach::GuestSessions::new(
            crate::db::user_db::OpenAgentDbs::of(&ctx.user_dbs),
            Arc::clone(&ctx.revoked_sessions),
        ),
        stores: file_host::PeerStoreHost::new(
            Arc::clone(runtime.event_bus()),
            runtime.base_dir().to_path_buf(),
            runtime.secrets_arc(),
            ctx.users.clone(),
        ),
        relay: peer_reach::NodeRelay::new(Arc::clone(runtime.reachability())),
        introducer,
        recovery: peer_reach::Recovery::new(ctx.base.clone(), chains),
        db: Arc::clone(&ctx.db),
        sync_wake: ctx.sync_engine.waker(),
        // Reassembly buffers for chunked sealed writes, shared for the handler's lifetime.
        sealed_reassembly: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
    }))
}
