// SPDX-License-Identifier: AGPL-3.0-or-later
//! What a vault answers on the authenticated peer transport.
//!
//! Twenty-four verbs, and nothing else exists here to be reached. Eighteen are a
//! tenant's: sealed read, write and list; the recovery packet, kept and
//! returned; where this vault reserves; how much it keeps; the doors held
//! for a person, what arrived at them, and what the vault carries for them;
//! the person's other devices, admitted and withdrawn under their
//! identity's signature (`TenantDevice`, `crate::devices`); and the person's
//! drives here, made, listed, named and retired (`TenantDriveMake`,
//! `TenantDrives`, `TenantDriveName`, `TenantDriveRetire`, `crate::drives`),
//! and the lease one device at a time holds on one, or on making one
//! (`TenantDriveHold`, `TenantDriveLetGo`); and being told, late, that another
//! of the person's devices changed something here (`BeTold`, `crate::telling`).
//! Six are the
//! landlord's — an invite and its digits, the tenants, one pool's quota,
//! dropping one pool, and where the vault stands — and are reached by one
//! connection only, the one whose key is the vault's operator credential
//! (`crate::operator`). The full daemon admits a blind node to a wider set and
//! relies on the node's having no key to make the rest fail. This file is the
//! shape in which that reliance is unnecessary — the plaintext verbs are not
//! refused, they are absent.
//!
//! **Absent at the decoder, not refused by an arm.** The acceptor
//! (`crate::Vault::peer_handler`) decodes a peer's bytes as
//! [`VaultPeerRequest`], which holds the twenty-four and nothing else, so
//! `ReadFile`, `RecordInsert` and every other verb of a device's door is an
//! unknown variant there and never reaches [`handle`]. Until kotton #239 it
//! decoded the device's whole `UserRequest` and [`handle`] refused by arm what
//! was "not a vault's verb"; that arm was evidence a device's verbs were
//! reachable here, and it is gone because they are not. The vault's peer wire
//! is its own type, not a device's `PeerRequest`: the two share six verbs, and
//! one type for both would put each acceptor's other verbs on the other's
//! wire. What is left to decide here is *who* says each verb, which standing
//! to a pool decides: the same key is a tenant to one pool and a stranger to
//! the next.
//!
//! **Two sets, by type** (kotton #254). A decoded request is split
//! ([`VaultPeerRequest::split`]) into a tenant's verb ([`TenantVerb`]) or the
//! landlord's ([`LandlordVerb`](kotton_wire::ipc::LandlordVerb)). The split is an exhaustive match with no
//! catch-all. Standing chooses a set. The landlord's body,
//! `crate::control::landlord`, takes `LandlordVerb`, and the tenant's match in
//! [`handle`] takes `TenantVerb`. Neither holds an arm refusing the other's
//! verbs, because neither can be handed them. The wire is still one flat
//! enum, and the reason is in `kotton_wire::ipc::vault_peer_request`.
//!
//! **Who reaches which verb is one table, [`reaches`], and it is the whole of
//! the decision.** A standing is what `peer_standing` says the connection is to
//! the pool it names; the table says what each standing may say:
//!
//! | standing | the eighteen a tenant says | the landlord's six |
//! |---|---|---|
//! | `Paired` — a tenant's device, to its own pool | yes | no |
//! | `Claim` — a phrase-only device | `RecoveryFetch` of its own identity only | no |
//! | `Operator` — the vault's operator credential | **no** | yes |
//! | `Stranger` | no | no |
//!
//! The operator's row is the one the design turns on: it reads no pack,
//! fetches no recovery copy, writes nothing and holds no door, because a
//! credential that sets numbers and mints invites has no use for any of them
//! (Article VII). And the invite it mints admits blind, as at the door.

use crate::control::ControlContext;
use crate::host::VaultHost;
use crate::meter::{Meter, Room};
use crate::residency::Pools;
use kotton_device::users::admission::{paired_as_another, peer_standing, user_for_aid, PeerStanding, NOT_PAIRED_WITH};
use kotton_peer::door::Peer;
use kotton_device::users::files::{sealed_transfer, InFlight, SealedReassembly};
use kotton_device::users::residency::Residency as _;
use kotton_device::users::DeviceUsers as _;
use kotton_device::DeviceRuntime;
use kotton_store::StorageKey;
use kotton_sys::store::SyncableStore;
use kotton_wire::ipc::{NotPairedAsKind, TenantVerb, UserResponse, VaultPeerRequest, VaultVerb, CLAIM_REFUSAL};
use sqlx::SqlitePool;
use std::sync::Arc;

/// What the peer handler holds for the listener's lifetime.
pub struct PeerContext {
    pub runtime: Arc<DeviceRuntime>,
    pub pools: Pools,
    pub db: Arc<SqlitePool>,
    pub meter: Arc<Meter>,
    /// Chunks of a large sealed object arrive as separate requests and
    /// accumulate here until complete.
    pub reassembly: SealedReassembly,
    /// The bytes those transfers may hold: `KVAULTD_INFLIGHT_BYTES`, and each
    /// person's and each device's share of it.
    pub in_flight: Arc<InFlight>,
    /// Held for reading by every request that touches a pool, and for writing
    /// by the landlord's drop of a tenant while it takes their standing away
    /// (`tenancy::drop_tenant`, step 1), so no write lands in a pool after its
    /// tenant is dropped, and a request that waited finds them gone.
    /// Serialises; decides nothing.
    pub tenancy: tokio::sync::RwLock<()>,
    /// One landlord's drop at a time, held for the whole of it — the shelf
    /// walk included, which `tenancy` is not.
    pub drops: tokio::sync::Mutex<()>,
    /// One lock per made drive a tenant keeps here: held for reading by every
    /// sealed write into the drive's tree, for the whole of the request, and
    /// for writing by its retire (`crate::drives::retire`), so a write either
    /// lands before the retire begins or finds the tree gone and is refused.
    pub trees: crate::drives::Trees,
    /// The requests waiting to be told that something here changed.
    pub waiting: crate::telling::Waiting,
}

impl PeerContext {
    /// What is asked before anything new is kept for a person here.
    pub fn room(&self) -> Room {
        Room {
            db: Arc::clone(&self.db),
            pools: self.pools.clone(),
            meter: Arc::clone(&self.meter),
            reassembly: Arc::clone(&self.reassembly),
        }
    }
}

/// Whether a connection of `standing` may say `request`: the table in the
/// module note, and the only place the vault decides it. It chooses a set,
/// the tenant's or the landlord's ([`VaultVerb`]), and for a claim one verb of
/// the tenant's. Whose material a claim is served is the claim's to say, by the
/// vault's own records (`handle_claim`), and never the request's.
///
/// The landlord's six are the operator's alone: its acts over pools; reading
/// the six digits that a ceremony started by one of its invites is waiting on
/// (`InviteDigits`), which only the vault's own terminal prints at the host,
/// so nothing else shows them to the desktop that minted the invite; and
/// telling the vault where to stand (`StandAt`). `StandAt` is on this row and
/// no other because the operator is the one party that introduces the vault
/// to its relays and minted the keys that ride with them. No tenant can reach
/// it, so no tenant can move the vault or set the key another tenant is
/// handed.
pub fn reaches(standing: &PeerStanding, request: &VaultVerb) -> bool {
    match standing {
        PeerStanding::Paired => matches!(request, VaultVerb::Tenant(_)),
        PeerStanding::Claim { .. } => matches!(request, VaultVerb::Tenant(TenantVerb::RecoveryFetch { .. })),
        PeerStanding::Operator => matches!(request, VaultVerb::Landlord(_)),
        PeerStanding::Stranger => false,
    }
}

/// Answer `request` from `from`, the peer the connection admitted: a key, or a
/// recovery claim's standing, which names no key (#511) and is answered from
/// that standing alone ([`handle_claim`]).
pub async fn handle(control: &ControlContext, from: &Peer, request: VaultPeerRequest) -> UserResponse {
    let ctx: &PeerContext = &control.peer;
    // Answered where the connection lets it wait, which is before this
    // (`crate::Vault::peer_handler`); reached here, it is a request not known.
    if matches!(request, VaultPeerRequest::BeTold) {
        return crate::telling::not_known();
    }
    let peer_did = match from {
        Peer::Key(did) => did.as_str(),
        Peer::Claim { .. } => return handle_claim(ctx, from, request).await,
    };

    // Which pool the request names — `None` for one addressed to the vault as
    // a whole, the operator's `Tenants` and `StandAt`. Every verb that decodes
    // here is a vault's (`VaultPeerRequest`), so there is nothing else to name.
    let pool: Option<String> = match &request {
        VaultPeerRequest::ReadSealed { user_id, .. }
        | VaultPeerRequest::ListSealed { user_id, .. }
        | VaultPeerRequest::WriteSealed { user_id, .. }
        | VaultPeerRequest::RecoveryFetch { user_id }
        | VaultPeerRequest::RecoveryStore { user_id, .. }
        | VaultPeerRequest::NodeRelay { user_id }
        | VaultPeerRequest::VaultCapacity { user_id }
        | VaultPeerRequest::HoldDoors { user_id, .. }
        | VaultPeerRequest::TakeDeliveries { user_id, .. }
        | VaultPeerRequest::CarryFrame { user_id, .. }
        | VaultPeerRequest::TenantDevice { user_id, .. }
        | VaultPeerRequest::TenantDriveMake { user_id, .. }
        | VaultPeerRequest::TenantDrives { user_id }
        | VaultPeerRequest::TenantDriveName { user_id, .. }
        | VaultPeerRequest::TenantDriveRetire { user_id, .. }
        | VaultPeerRequest::TenantDriveHold { user_id, .. }
        | VaultPeerRequest::TenantDriveLetGo { user_id, .. }
        | VaultPeerRequest::DeviceInvite { user_id, .. }
        | VaultPeerRequest::InviteDigits { user_id }
        | VaultPeerRequest::SetQuota { user_id, .. }
        | VaultPeerRequest::DropTenant { user_id } => Some(user_id.clone()),
        VaultPeerRequest::Tenants | VaultPeerRequest::StandAt { .. } | VaultPeerRequest::BeTold => None,
    };
    // The verb's name, for a refusal and for the operator's record, and the
    // verb in its set.
    let verb = request.variant_name();
    let request = request.split();

    // Standing is decided under this, so a drop in progress is waited out and
    // then its tenant's devices are strangers (`PeerContext::tenancy`).
    let steady = ctx.tenancy.read().await;

    let peer_pubkey: Option<[u8; 32]> = key_of(peer_did);

    // Who is asking, to this pool. A vault grants no guest session, so a
    // stranger is refused here and there is no second door.
    let standing = match peer_standing(
        &ctx.runtime,
        &ctx.db,
        &ctx.runtime.node_set(),
        from,
        pool.as_deref(),
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            return UserResponse::Error {
                message: format!("authorization check failed: {e}"),
            }
        }
    };
    if !reaches(&standing, &request) {
        let held = held_by(&ctx.db, &standing, peer_pubkey, pool.as_deref()).await;
        return refusal(&standing, peer_did, pool.as_deref(), held.as_deref(), verb);
    }
    if let PeerStanding::Claim { aid } = &standing {
        let own = pool.as_deref().and_then(|p| ctx.runtime.user_aid(p));
        if own.as_deref() != Some(aid) {
            return refusal(&standing, peer_did, pool.as_deref(), None, verb);
        }
    }

    // The landlord's verbs take their own locks — a drop takes `tenancy` for
    // writing — so standing's read is let go before they run.
    //
    // **Each is kept under the key that said it** (`operator_acts`,
    // `TASK-a-device-has-operators-not-an-operator`). A vault admits a set of
    // operator keys, so "the operator did it" names nobody; the key the
    // connection authenticated as at the handshake does. It is known here —
    // `Operator` standing is decided from it — and the act is kept *before* it
    // runs: a record that cannot be written refuses the act, so nothing an
    // operator does goes unkept. Its outcome is marked after.
    //
    // The set decides the body. Standing chose the set above (`reaches`), so a
    // landlord's verb arrives here under `Operator` standing alone, and a
    // tenant's under a tenant's device or a claim alone.
    let request: TenantVerb = match request {
        VaultVerb::Tenant(tenant) => tenant,
        VaultVerb::Landlord(landlord) => {
            drop(steady);
            let Some(key) = peer_pubkey else {
                return refusal(&standing, peer_did, pool.as_deref(), None, verb);
            };
            let pool = pool.unwrap_or_default();
            let id = match kotton_peer::daemon::db::record_operator_act(&ctx.db, &key, verb, &pool).await {
                Ok(id) => id,
                Err(e) => {
                    tracing::error!(error = %e, verb, "an operator's act could not be kept, so it did not run");
                    return UserResponse::Error {
                        message: format!("{verb} was not run: it could not be kept under the key that said it: {e}"),
                    };
                }
            };
            let answer = crate::control::landlord(control, &key, landlord).await;
            if !matches!(answer, UserResponse::Error { .. }) {
                if let Err(e) = kotton_peer::daemon::db::operator_act_done(&ctx.db, id).await {
                    // The act is kept, under its key; only its outcome is not.
                    tracing::error!(error = %e, verb, "an operator's act ran but its outcome was not kept");
                }
            }
            return answer;
        }
    };

    let host = VaultHost {
        runtime: &ctx.runtime,
        pools: &ctx.pools,
    };
    // Whose waiting requests this one answers, if it is done: a sealed write's
    // last chunk, or a drive made, named or retired (`crate::telling`).
    let mut changes = match &request {
        TenantVerb::WriteSealed { user_id, blob, offset, total_size, .. }
            if offset.checked_add(blob.len() as u64) == Some(*total_size) =>
        {
            Some(user_id.clone())
        }
        TenantVerb::TenantDriveMake { user_id, .. }
        | TenantVerb::TenantDriveName { user_id, .. }
        | TenantVerb::TenantDriveRetire { user_id, .. } => Some(user_id.clone()),
        _ => None,
    };
    let result: std::io::Result<UserResponse> = match request {
        TenantVerb::ReadSealed {
            user_id,
            mount,
            path,
            offset,
            length,
        } => kotton_device::users::files::read_sealed(&host, user_id, mount, path, offset, length).await,
        TenantVerb::ListSealed {
            user_id,
            mount,
            prefix,
        } => kotton_device::users::files::list_sealed(&host, user_id, mount, prefix).await,
        TenantVerb::WriteSealed {
            user_id,
            mount,
            path,
            blob,
            domain_id,
            offset,
            total_size,
            content_hash,
        } => {
            // A write into a made drive holds the drive here for the whole of
            // the request, and a drive being retired, or retired, takes none:
            // it is refused by name rather than landing in a tree on its way
            // out (`crate::drives::retire`); nor does one another device
            // holds a lease on, to move it (`DriveHeld`, `crate::drives`).
            let _tree = match crate::drives::write_into(ctx, &user_id, &mount, peer_did).await {
                Ok(held) => held,
                Err(refusal) => return *refusal,
            };
            // Nothing else is checked against the person's room from a first
            // chunk's check until its transfer is open, nor from a last chunk's
            // landing until it is counted, so each check finds every object
            // either in progress or held.
            let completes = offset.checked_add(blob.len() as u64) == Some(total_size);
            let _keeping = if offset == 0 || completes { Some(ctx.meter.keeping(&user_id).await) } else { None };
            // The meter's one decision, made before any byte is buffered: does
            // the whole object fit, in the person's room and above the disk's
            // floor? Checked on the first chunk, so a large
            // object is refused once rather than after occupying a buffer. A
            // first chunk starts its object over, so what the same device had
            // sent of it is let go first.
            if offset == 0 {
                let again = sealed_transfer(&user_id, &mount, &path, &content_hash, peer_did);
                ctx.reassembly.lock().await.remove(&again);
                if let Err(why) = ctx.room().takes(&user_id, 0, total_size).await {
                    return why.into();
                }
            }
            // An object is counted when it lands, by what its shelf then holds
            // of it over what it held before (`Meter::landing`). It can land
            // only at the chunk that completes it: an `Ok` to an earlier one
            // says it was buffered, and an `Ok` to this one that the shelf
            // holds the object. Any other answer to this one, a refusal's or
            // the shelf's own error, reads alike here, so the shelf is asked
            // again (`Meter::answered_an_error`).
            let landing = if completes {
                match (ctx.pools.get(&user_id).and_then(|store| store.get_remote(&mount)), StorageKey::parse(&path)) {
                    (Some(shelf), Ok(key)) => {
                        let landing = ctx.meter.landing(&user_id, &mount, shelf.as_ref(), &key).await;
                        Some((landing, shelf, key))
                    }
                    // No shelf, or no key of one: the write is refused below.
                    _ => None,
                }
            } else {
                None
            };
            // The bytes the shelf holds already, written again, change nothing, and tell nobody.
            if let Some((landing, shelf, key)) = &landing {
                let holds = async || Some(blake3::hash(&shelf.get_sealed(key.as_path()).await.ok()?).to_hex().to_string());
                if landing.was() == total_size && holds().await.as_ref() == Some(&content_hash) {
                    changes = None;
                }
            }
            let resp = kotton_device::users::files::write_sealed(
                &host,
                user_id,
                mount,
                path,
                blob,
                domain_id,
                offset,
                total_size,
                content_hash,
                Some((&ctx.reassembly, peer_did, Some(&ctx.in_flight))),
            )
            .await;
            if let Some((landing, shelf, key)) = landing {
                match &resp {
                    Ok(UserResponse::Ok) => ctx.meter.landed(landing, total_size),
                    _ => ctx.meter.answered_an_error(landing, shelf.as_ref(), &key, total_size).await,
                }
            }
            resp
        }
        TenantVerb::RecoveryFetch { user_id } => Ok(recovery_material(ctx.runtime.base_dir(), &user_id)),
        TenantVerb::RecoveryStore { user_id, bundle, kel } => {
            // The events that authorize the copy, before the copy. A vault that
            // cannot extend its chain is a vault that will refuse to serve what
            // it just accepted, so the failure belongs here.
            if let Err(e) = kotton_device::users::admission::adopt_chain_extension(
                &ctx.runtime,
                &user_id,
                &kel,
            ) {
                return UserResponse::Error {
                    message: format!(
                        "the key events offered with the recovery copy do not replay: {e}"
                    ),
                };
            }
            match kotton_identity::provisioning::keep_delivered_recovery_copies(
                ctx.runtime.base_dir(),
                &user_id,
                &bundle,
            ) {
                Ok(()) => {
                    tracing::debug!(peer_did = %peer_did, user_id = %user_id, "kept a delivered recovery copy");
                    Ok(UserResponse::Ok)
                }
                Err(e) => Ok(UserResponse::Error {
                    message: format!("could not keep the recovery copy: {e}"),
                }),
            }
        }
        TenantVerb::NodeRelay { .. } => Ok(where_a_tenant_reserves(&ctx.runtime)),
        TenantVerb::VaultCapacity { user_id } => Ok(capacity(ctx, &user_id).await),
        // The doors held for a person (`DEC-0056`): a device of theirs hands
        // them over and takes what arrived. Paired standing was checked above.
        TenantVerb::HoldDoors { user_id, doors } => {
            Ok(crate::doors::hold(&ctx.runtime, &ctx.room(), &user_id, doors).await)
        }
        TenantVerb::TakeDeliveries { user_id, ack } => {
            Ok(crate::doors::take(&ctx.db, &user_id, ack).await)
        }
        // What the person's outbox holds, carried while no device of theirs
        // is awake (`carry`). Paired standing was checked above.
        TenantVerb::CarryFrame { user_id, messages, drop } => {
            Ok(crate::carry::carry(&ctx.room(), &user_id, messages, drop).await)
        }
        // Another device of the person's, admitted or withdrawn under their
        // identity's signature (`devices`). Paired standing was checked above;
        // the signature is what decides.
        TenantVerb::TenantDevice { user_id, change, signature } => {
            Ok(crate::devices::change(ctx, &user_id, change, &signature).await)
        }
        // The person's drives here (`crate::drives`): made, listed and retired
        // by a device of theirs. Paired standing was checked above; a made
        // drive is named by its id, so the tenancy's own tree is beyond reach.
        TenantVerb::TenantDriveMake { user_id, drive, sealed_name } => {
            crate::drives::make(ctx, &user_id, peer_did, drive, sealed_name).await
        }
        TenantVerb::TenantDrives { user_id } => crate::drives::list(ctx, &user_id).await,
        TenantVerb::TenantDriveName { user_id, drive, sealed_name } => {
            crate::drives::name(ctx, &user_id, peer_did, drive, sealed_name).await
        }
        TenantVerb::TenantDriveRetire { user_id, drive, lease } => {
            crate::drives::retire(ctx, &user_id, peer_did, drive, lease).await
        }
        // The lease one device at a time holds on a drive here, or on making
        // one (kotton #143), held by the key the connection authenticated as.
        TenantVerb::TenantDriveHold { user_id, holding, lease } => {
            crate::drives::hold(ctx, &user_id, peer_did, holding, lease).await
        }
        TenantVerb::TenantDriveLetGo { user_id, holding, lease } => {
            Ok(crate::drives::let_go(ctx, &user_id, holding, lease))
        }
        TenantVerb::BeTold => Ok(crate::telling::not_known()),
    };
    if let (Some(person), Ok(UserResponse::Ok | UserResponse::DriveHold { .. })) = (&changes, &result) {
        ctx.waiting.changed(person, peer_pubkey);
    }
    result.unwrap_or_else(|e| UserResponse::Error {
        message: e.to_string(),
    })
}

/// The key a `did:key` names, if it names one.
pub(crate) fn key_of(did: &str) -> Option<[u8; 32]> {
    let did = kotton_wire::did::Did::parse(did).ok()?;
    kotton_crypto::did::DidKeyMethod::to_public_key(&did).ok().map(|key| *key.as_bytes())
}

/// What a refused caller reads: the sentence for its standing.
/// The pool a stranger's key is paired to here, when it is paired to one —
/// read only for a `Stranger` refused a request that names a pool.
///
/// **Only a key already paired at this vault learns a name, and the name is
/// its own pool's.** A key paired nowhere gets `None`, and so today's sentence,
/// which names nothing it did not send. Nor does the sentence say whether the
/// pool the request named exists: it reads the same either way. So the one
/// thing disclosed is what the operator already told that device's person by
/// inviting it — the name its pairing is under — and it is what they need to
/// see when their device asks under another
/// (`TASK-a-vault-invite-names-a-tenant-the-device-does-not-sync-as`).
async fn held_by(
    db: &Arc<SqlitePool>,
    standing: &PeerStanding,
    peer_pubkey: Option<[u8; 32]>,
    pool: Option<&str>,
) -> Option<String> {
    let (PeerStanding::Stranger, Some(key), Some(_)) = (standing, peer_pubkey, pool) else {
        return None;
    };
    // Every pool the key is paired to, not the first by name: a vault keeps a
    // key to one tenant (`crate::devices`), so this is one pool or none, and a
    // key two pools pair is not a state this sentence names — it reads as
    // none, today's sentence, rather than picking one of them.
    match kotton_peer::daemon::db::paired_users_for_pubkey(db, &key).await {
        Ok(mut pools) if pools.len() == 1 => pools.pop(),
        Ok(_) => None,
        Err(e) => {
            tracing::warn!(error = %e, "could not read which pool a refused key is paired to");
            None
        }
    }
}

/// The identity `user_id`'s public chain and phrase-sealed copy, verbatim, as
/// this vault keeps them under `base`, and the name it keeps them under; the
/// vault opens neither.
///
/// A log this vault cannot read is never answered as an empty one: the answer
/// is [`UNREAD_LOG`] and no material, and why it did not read is said in this
/// vault's own log, not to the peer. A vault that holds no log for the person
/// answers an empty chain, which the device fetching reads as a node holding
/// no key history for them.
fn recovery_material(base: &std::path::Path, user_id: &str) -> UserResponse {
    let kel = match kotton_identity::kel_store::load_chain(base, user_id) {
        Ok(kel) => kel,
        Err(e) => {
            tracing::warn!(error = %format!("{e:#}"), "recovery fetch: the person's log does not read; no material answered");
            return UserResponse::Error { message: UNREAD_LOG.to_string() };
        }
    };
    let bundle = kotton_identity::provisioning::read_recovery_bundle_raw(base, user_id).unwrap_or_default();
    UserResponse::RecoveryMaterial { kel, bundle, user_id: Some(user_id.to_owned()) }
}

/// What a recovery fetch reads when this vault cannot read the person's log.
const UNREAD_LOG: &str = "this vault cannot read its copy of the person's log, so it answers no recovery material";

/// A request from a peer admitted on a recovery claim, which names no key: its
/// standing is the connection's (`peer_standing`), what it reaches is
/// [`reaches`]' row for a claim, and what it is served is the tenant the claim
/// names. The name in the request is not read. Every refusal reads the claim's
/// one sentence, and no line here names the identity or a key.
async fn handle_claim(ctx: &PeerContext, from: &Peer, request: VaultPeerRequest) -> UserResponse {
    let request = request.split();
    // Standing is decided under this, as for every peer (`PeerContext::tenancy`).
    let _steady = ctx.tenancy.read().await;
    // The tenant whose identity the claim is for, by this vault's own record.
    let claimed = match from {
        Peer::Claim { aid } => user_for_aid(ctx.runtime.base_dir(), aid),
        Peer::Key(_) => None,
    };
    let standing = match peer_standing(&ctx.runtime, &ctx.db, &ctx.runtime.node_set(), from, claimed.as_deref()).await {
        Ok(s) => s,
        Err(e) => {
            return UserResponse::Error {
                message: format!("authorization check failed: {e}"),
            }
        }
    };
    match (&standing, claimed) {
        (PeerStanding::Claim { .. }, Some(user_id)) if reaches(&standing, &request) => {
            recovery_material(ctx.runtime.base_dir(), &user_id)
        }
        _ => UserResponse::Error { message: CLAIM_REFUSAL.to_string() },
    }
}

/// The answer a refused caller reads. `held` is the pool a stranger's key
/// is paired to at this vault ([`held_by`]), `None` for a key paired nowhere,
/// to more than one pool, or whose pools could not be read. A stranger whose
/// request names a pool reads [`UserResponse::NotPairedAs`], its kind
/// `AsAnother` exactly where `held` is a pool; every other refusal is an
/// `Error` with the sentence for its standing.
pub(crate) fn refusal(
    standing: &PeerStanding,
    peer_did: &str,
    pool: Option<&str>,
    held: Option<&str>,
    verb: &str,
) -> UserResponse {
    let message = match standing {
        PeerStanding::Paired => format!(
            "{verb} is the landlord's, said under the vault's operator credential; a tenant's device does \
             not say it"
        ),
        PeerStanding::Claim { .. } => CLAIM_REFUSAL.to_string(),
        PeerStanding::Operator => format!(
            "the operator credential says the landlord's six verbs and nothing else; {verb} is a \
             tenant's"
        ),
        // A stranger whose request names a pool is told so in an answer of
        // its own, which says which of two refusals it is: held under one
        // other pool (`held_by` gave one), or no more said. The name stays in
        // the sentence; no field carries it.
        PeerStanding::Stranger => match (pool, held) {
            (Some(user_id), Some(held)) => {
                return UserResponse::NotPairedAs {
                    kind: NotPairedAsKind::AsAnother,
                    message: format!("peer {peer_did} {NOT_PAIRED_WITH} '{user_id}': {}", paired_as_another(held, user_id)),
                }
            }
            (Some(user_id), None) => {
                return UserResponse::NotPairedAs {
                    kind: NotPairedAsKind::Unsaid,
                    message: format!("peer {peer_did} {NOT_PAIRED_WITH} '{user_id}'"),
                }
            }
            (None, _) => format!("peer {peer_did} is not this vault's operator"),
        },
    };
    UserResponse::Error { message }
}

/// The shelves a pool rests on: one per drive the tenant keeps here — the
/// tenancy's own tree, `local`, and each made beside it (`crate::drives`) —
/// each the sealed-only stack straight over its shelf on a vault, so a
/// listing is the shelf's. What the meter measures, so every drive is charged.
pub fn pool_shelves(store: &kotton_store::runtime::user::UserStore) -> Vec<Arc<dyn SyncableStore>> {
    store
        .shelf_mounts()
        .into_iter()
        .filter_map(|(mount, _)| store.get_remote(&mount))
        .collect()
}

/// What a pool holds over every drive it keeps, walked now.
pub async fn measure_pool(store: &kotton_store::runtime::user::UserStore) -> u64 {
    let shelves = pool_shelves(store);
    let shelves: Vec<&dyn SyncableStore> = shelves.iter().map(|s| s.as_ref()).collect();
    Meter::measure_all(&shelves).await
}

/// The meter's readout for a person: their files, measured now if never
/// measured, and the messages held and carried for them; and their own quota
/// (the default when the landlord set it none).
pub async fn capacity(ctx: &PeerContext, user_id: &str) -> UserResponse {
    let messages = match ctx.room().messages(user_id).await {
        Ok(bytes) => bytes,
        Err(e) => return UserResponse::Error { message: format!("could not count what is held: {e}") },
    };
    let files = match ctx.meter.held(user_id) {
        Some(h) => h,
        None => {
            let measured = match ctx.pools.get(user_id) {
                Some(store) => measure_pool(&store).await,
                None => 0,
            };
            ctx.meter.set(user_id, measured);
            measured
        }
    };
    UserResponse::VaultCapacityResult {
        held: files.saturating_add(messages),
        quota: ctx.meter.quota(user_id),
    }
}

/// A tenant's answer to `NodeRelay`: the first relay of the reach set, by its
/// key and address. A tenant opens its vault's door there and stands
/// elsewhere: handed the key that opens, and never a key that stands.
/// `opens_held` is the vault's own terminal's to be told, and is `false` here
/// whatever the vault holds.
pub(crate) fn where_a_tenant_reserves(runtime: &DeviceRuntime) -> UserResponse {
    let (relay_url, relay_key, admission) = crate::reach::for_tenant(runtime);
    UserResponse::NodeRelayResult {
        relay_url,
        relay_key,
        admission,
        opens_held: false,
    }
}

#[cfg(test)]
pub(crate) use tests::{a_vault_with_two_of_alices_devices, chunk};

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    use kotton_store::fetch::Bytes;
    use kotton_sys::store::{ObjectMetadata, ObjectStorage, ObjectStorageError, ObjectStorageResult, SealedObjectAccess};
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    /// One of each verb a tenant's device says to its pool — the eighteen.
    fn tenant_verbs() -> Vec<VaultPeerRequest> {
        let u = || "alice".to_string();
        vec![
            VaultPeerRequest::ReadSealed {
                user_id: u(),
                mount: "local".into(),
                path: "p".into(),
                offset: 0,
                length: 0,
            },
            VaultPeerRequest::WriteSealed {
                user_id: u(),
                mount: "local".into(),
                path: "p".into(),
                blob: vec![1],
                domain_id: "d".into(),
                offset: 0,
                total_size: 1,
                content_hash: "h".into(),
            },
            VaultPeerRequest::ListSealed {
                user_id: u(),
                mount: "local".into(),
                prefix: String::new(),
            },
            VaultPeerRequest::RecoveryFetch { user_id: u() },
            VaultPeerRequest::RecoveryStore {
                user_id: u(),
                bundle: String::new(),
                kel: vec![],
            },
            VaultPeerRequest::NodeRelay { user_id: u() },
            VaultPeerRequest::VaultCapacity { user_id: u() },
            VaultPeerRequest::HoldDoors {
                user_id: u(),
                doors: vec![],
            },
            VaultPeerRequest::TakeDeliveries {
                user_id: u(),
                ack: vec![],
            },
            VaultPeerRequest::CarryFrame {
                user_id: u(),
                messages: vec![],
                drop: vec![],
            },
            VaultPeerRequest::TenantDevice {
                user_id: u(),
                change: kotton_wire::ipc::TenantDeviceChange {
                    act: kotton_wire::ipc::TenantDeviceAct::Admit,
                    device_did: "did:key:z".into(),
                    public_key: [0; 32],
                    said_at_ms: 0,
                },
                signature: vec![],
            },
            VaultPeerRequest::TenantDriveMake {
                user_id: u(),
                drive: kotton_wire::ipc::MadeDrive([1; 16]),
                sealed_name: vec![],
            },
            VaultPeerRequest::TenantDrives { user_id: u() },
            VaultPeerRequest::TenantDriveName {
                user_id: u(),
                drive: kotton_wire::ipc::MadeDrive([1; 16]),
                sealed_name: vec![],
            },
            VaultPeerRequest::TenantDriveRetire {
                user_id: u(),
                drive: kotton_wire::ipc::MadeDrive([1; 16]),
                lease: None,
            },
            VaultPeerRequest::TenantDriveHold {
                user_id: u(),
                holding: kotton_wire::ipc::Holding::Making,
                lease: None,
            },
            VaultPeerRequest::TenantDriveLetGo {
                user_id: u(),
                holding: kotton_wire::ipc::Holding::Making,
                lease: kotton_wire::ipc::DriveLease([0; 16]),
            },
            VaultPeerRequest::BeTold,
        ]
    }

    /// The landlord's six.
    fn landlord_verbs() -> Vec<VaultPeerRequest> {
        vec![
            VaultPeerRequest::DeviceInvite {
                user_id: "sam".into(),
                ttl_seconds: 60,
                as_name: None,
            },
            VaultPeerRequest::InviteDigits {
                user_id: "sam".into(),
            },
            VaultPeerRequest::Tenants,
            VaultPeerRequest::SetQuota {
                user_id: "sam".into(),
                quota: 1 << 30,
            },
            VaultPeerRequest::DropTenant {
                user_id: "sam".into(),
            },
            VaultPeerRequest::StandAt { relays: vec![] },
        ]
    }

    /// The vault's peer wire's recorded surface, which `wire-check` holds to
    /// the enum.
    const RECORDED: &str = include_str!("../../wire/vault-peer-request-surface.txt");

    /// The standing table, row by row (the module note's): the operator
    /// reaches the landlord's six and not one verb a tenant's standing
    /// reaches — no sealed read, no write, no recovery packet; a tenant's
    /// device reaches its eighteen and none of the six; a claim reaches the
    /// recovery fetch alone; a stranger reaches nothing. Each verb's set is
    /// the enum's own split (`VaultPeerRequest::split`), not this test's
    /// lists, and the verbs exercised are counted against the enum's recorded
    /// surface, so a verb added to the wire and left out here is caught.
    #[test]
    fn each_standing_reaches_exactly_its_row_of_the_table() {
        let claim = PeerStanding::Claim { aid: "did:kel:x".into() };
        let mut exercised: Vec<&str> = Vec::new();
        let sides = [(true, landlord_verbs()), (false, tenant_verbs())];
        for (listed_as_landlords, verbs) in sides {
            for verb in verbs {
                let name = verb.variant_name();
                exercised.push(name);
                let verb = verb.split();
                let landlords = matches!(verb, VaultVerb::Landlord(_));
                assert_eq!(landlords, listed_as_landlords, "{name} splits to the side this test lists it on");
                assert_eq!(reaches(&PeerStanding::Operator, &verb), landlords, "the operator says {name} iff it is the landlord's");
                assert_eq!(reaches(&PeerStanding::Paired, &verb), !landlords, "a tenant's device says {name} iff it is a tenant's");
                assert_eq!(
                    reaches(&claim, &verb),
                    name == "RecoveryFetch",
                    "a claim says the recovery fetch and nothing else: {name}"
                );
                assert!(!reaches(&PeerStanding::Stranger, &verb), "a stranger does not say {name}");
            }
        }
        // Every verb of the vault's peer wire, counted from its recording.
        let mut recorded: Vec<&str> = RECORDED
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with(' ') && !l.starts_with('#'))
            .map(str::trim)
            .collect();
        recorded.sort_unstable();
        exercised.sort_unstable();
        assert_eq!(exercised, recorded, "every verb on the vault's peer wire is exercised here, once");
    }

    /// A verb that is neither — a plaintext read, a record insert — is not
    /// refused by a standing here: it is not on the vault's peer wire, and the
    /// acceptor's decoder answers it before any standing is read.
    #[test]
    fn a_plaintext_verb_is_not_a_request_on_the_vaults_peer_wire() {
        for bytes in [
            r#"{"ReadFile":{"user_id":"alice","path":"notes.txt","offset":0,"length":0}}"#,
            r#"{"RecordInsert":{"user_id":"alice","schema_nsid":"did:key:z6MkiDN8JjmwvSCGfrmH9YdvBuJxVGyyEWBvECCp3cfDgCMB/notes","record":{},"root":null,"app_id":null}}"#,
        ] {
            let err = serde_json::from_str::<VaultPeerRequest>(bytes).expect_err("decoded on the vault's peer wire");
            assert!(err.to_string().contains("unknown variant"), "{err}");
        }
    }

    /// A vault's peer database with `sam`'s device paired, by its key.
    async fn a_vault_with_sams_device(sams: [u8; 32]) -> Arc<SqlitePool> {
        let db = Arc::new(SqlitePool::connect("sqlite::memory:").await.expect("db"));
        kotton_device::db::MIGRATOR.run(db.as_ref()).await.expect("migrations");
        kotton_peer::daemon::db::insert_paired_node(&db, "sams-laptop", "sam", &kotton_crypto::ed25519::VerifyingKey::from_bytes(&sams).unwrap(), "[]", 0, Some("full"))
            .await
            .expect("sam's device paired");
        db
    }

    /// A vault that keeps one pool, `alice`'s, and two of her devices paired
    /// there, each by the key it connects as.
    pub(crate) async fn a_vault_with_two_of_alices_devices(base: &std::path::Path) -> (crate::Vault, Peer, Peer) {
        a_vault_on(base, crate::shelf::local()).await
    }

    /// [`a_vault_with_two_of_alices_devices`], its pools resting on `shelves`.
    async fn a_vault_on(base: &std::path::Path, shelves: Arc<dyn kotton_sys::store::Shelves>) -> (crate::Vault, Peer, Peer) {
        crate::instance::tests::created(base).await;
        // Named and never bound: these cases ask the peer handler itself.
        let (_, door) = crate::control::tests::a_door();
        let vault = crate::Vault::new_with_shelves(
            base.to_owned(),
            door,
            Arc::new(kotton_secret::MemorySecrets::new()),
            shelves,
        )
        .await
        .expect("a vault");
        let mut devices = keep_a_pool(&vault, base, "alice", &[("laptop", 7), ("phone", 8)]).await;
        let second = devices.pop().unwrap();
        (vault, devices.pop().unwrap(), second)
    }

    /// Make `vault` keep a pool for `user_id`, with `devices` paired there, each
    /// by the key of its seed.
    async fn keep_a_pool(vault: &crate::Vault, base: &std::path::Path, user_id: &str, devices: &[(&str, u8)]) -> Vec<Peer> {
        let ctx = &vault.control.peer;
        let pool = kotton_store::runtime::user::UserStore::create(
            user_id,
            &format!("did:key:z{user_id}"),
            base.join("users").join(user_id),
            kotton_store::runtime::UserKeys::keyless(),
            ctx.runtime.shelves(),
        )
        .expect("a pool");
        ctx.pools.insert(user_id.into(), Arc::new(pool));
        let mut peers = Vec::new();
        for (name, seed) in devices {
            let key = kotton_crypto::ed25519::verifying_key(&ed25519_dalek::SigningKey::from_bytes(&[*seed; 32]));
            kotton_peer::daemon::db::insert_paired_node(&ctx.db, name, user_id, &key, "[]", 0, Some("full"))
                .await
                .expect("a device paired");
            peers.push(Peer::Key(kotton_crypto::DidKeyMethod::from_public_key(&key).to_string()));
        }
        peers
    }

    /// The chunk of `body` at `offset`, four bytes of it, as a device sends it.
    pub(crate) fn chunk(path: &str, body: &[u8], offset: usize) -> VaultPeerRequest {
        VaultPeerRequest::WriteSealed {
            user_id: "alice".into(),
            mount: "local".into(),
            path: path.into(),
            blob: body[offset..offset + 4].to_vec(),
            domain_id: "domain".into(),
            offset: offset as u64,
            total_size: body.len() as u64,
            content_hash: blake3::hash(body).to_hex().to_string(),
        }
    }

    /// **Two of a person's devices send one object at once, and each transfer
    /// completes.** Their chunks arrive in turn, in an order fixed here: the
    /// second device begins after the first has, and each goes on from where
    /// it was. Every chunk is taken, and the pool holds the object whole.
    #[tokio::test]
    async fn two_devices_sending_one_object_at_once_each_complete_their_transfer() {
        let base = crate::instance::tests::a_state_dir();
        let (vault, first, second) = a_vault_with_two_of_alices_devices(base.path()).await;
        let body = *b"one sealed pack.";
        let mut answers = Vec::new();
        for offset in (0..body.len()).step_by(4) {
            for (who, from) in [("first", &first), ("second", &second)] {
                answers.push((who, offset, handle(&vault.control, from, chunk("_pack/i-1", &body, offset)).await));
            }
        }
        assert!(answers.iter().all(|(_, _, a)| matches!(a, UserResponse::Ok)), "a chunk was refused: {answers:#?}");
        let pool = vault.control.peer.pools.get("alice").unwrap();
        assert_eq!(pool.read_sealed("local", "_pack/i-1").await.expect("the object"), body);
        assert!(vault.control.peer.reassembly.lock().await.is_empty(), "a completed transfer was kept");
    }

    /// **What one device sends does not disturb another's transfer of the same
    /// object.** With the first device's transfer half in, the second begins
    /// one, sends a chunk out of its order and is refused for it, and begins
    /// again and stops; the first's goes on and completes.
    #[tokio::test]
    async fn a_second_devices_chunks_do_not_disturb_the_firsts_transfer() {
        let base = crate::instance::tests::a_state_dir();
        let (vault, first, second) = a_vault_with_two_of_alices_devices(base.path()).await;
        let body = *b"one sealed pack.";
        let send = |from: &Peer, offset: usize| {
            let (vault, from) = (&vault, from.clone());
            async move { handle(&vault.control, &from, chunk("_pack/i-1", &body, offset)).await }
        };
        for offset in [0, 4] {
            assert!(matches!(send(&first, offset).await, UserResponse::Ok), "the first's chunk at {offset}");
        }
        assert!(matches!(send(&second, 0).await, UserResponse::Ok), "the second begins");
        match send(&second, 12).await {
            UserResponse::Error { message } => assert_eq!(message, "out-of-order or inconsistent chunk"),
            other => panic!("a chunk out of its sender's order was taken: {other:?}"),
        }
        assert!(matches!(send(&second, 0).await, UserResponse::Ok), "the second begins again");
        for offset in [8, 12] {
            let answer = send(&first, offset).await;
            assert!(matches!(answer, UserResponse::Ok), "the first's chunk at {offset}: {answer:?}");
        }
        let pool = vault.control.peer.pools.get("alice").unwrap();
        assert_eq!(pool.read_sealed("local", "_pack/i-1").await.expect("the object"), body);
    }

    /// **A device has at most sixteen transfers in progress at a vault.** The
    /// seventeenth is refused at its first chunk; an object that arrives whole
    /// in one chunk is still taken, another device still begins one, and one
    /// of the sixteen goes on to its end, which makes room for another.
    #[tokio::test]
    async fn a_device_past_its_sixteen_transfers_is_refused_a_new_one_and_keeps_the_rest() {
        let base = crate::instance::tests::a_state_dir();
        let (vault, first, second) = a_vault_with_two_of_alices_devices(base.path()).await;
        let body = *b"in two.."; // two chunks
        let send = |from: &Peer, n: usize, offset: usize| {
            let (vault, from) = (&vault, from.clone());
            async move { handle(&vault.control, &from, chunk(&format!("_pack/i-{n}"), &body, offset)).await }
        };
        for n in 0..16 {
            let answer = send(&first, n, 0).await;
            assert!(matches!(answer, UserResponse::Ok), "transfer {n}: {answer:?}");
        }
        match send(&first, 16, 0).await {
            UserResponse::Error { message } => assert_eq!(message, "too many transfers in progress from this device"),
            other => panic!("a seventeenth transfer was begun: {other:?}"),
        }
        let whole = handle(&vault.control, &first, chunk("_superblock/1", b"once", 0)).await;
        assert!(matches!(whole, UserResponse::Ok), "an object in one chunk: {whole:?}");
        assert!(matches!(send(&second, 16, 0).await, UserResponse::Ok), "another device's transfer");
        assert!(matches!(send(&first, 0, 0).await, UserResponse::Ok), "one of the sixteen, begun again");
        assert!(matches!(send(&first, 0, 4).await, UserResponse::Ok), "one of the sixteen, to its end");
        assert!(matches!(send(&first, 16, 0).await, UserResponse::Ok), "a transfer in the room it left");
    }

    /// Send `body` whole to `path`, a chunk at a time, and expect each taken.
    async fn send_whole(vault: &crate::Vault, from: &Peer, path: &str, body: &[u8]) {
        for offset in (0..body.len()).step_by(4) {
            let answer = handle(&vault.control, from, chunk(path, body, offset)).await;
            assert!(matches!(answer, UserResponse::Ok), "the chunk of {path} at {offset}: {answer:?}");
        }
    }

    /// The number alice is shown, and what her pool holds, walked now.
    async fn shown_and_held(vault: &crate::Vault) -> (u64, u64) {
        let ctx = &vault.control.peer;
        let shown = match capacity(ctx, "alice").await {
            UserResponse::VaultCapacityResult { held, .. } => held,
            other => panic!("alice is shown no number: {other:?}"),
        };
        (shown, measure_pool(&ctx.pools.get("alice").unwrap()).await)
    }

    /// **An object written again is counted once.** A pack sent again, by
    /// another device too, adds nothing; an object replaced by a longer one,
    /// or a shorter, counts at the length now held. After each, the number
    /// shown is what the pool holds.
    #[tokio::test]
    async fn an_object_written_again_is_counted_once() {
        let base = crate::instance::tests::a_state_dir();
        let (vault, first, second) = a_vault_with_two_of_alices_devices(base.path()).await;
        assert_eq!(shown_and_held(&vault).await, (0, 0), "an empty pool");
        for (what, from, path, body, holds) in [
            ("a pack", &first, "_pack/i-1", &b"one sealed pack."[..], 16),
            ("the pack again", &first, "_pack/i-1", b"one sealed pack.", 16),
            ("the pack from another device", &second, "_pack/i-1", b"one sealed pack.", 16),
            ("a superblock", &first, "_superblock/1", b"at first", 24),
            ("the superblock again", &first, "_superblock/1", b"at first", 24),
            ("a longer superblock", &first, "_superblock/1", b"and longer..", 28),
            ("a shorter superblock", &second, "_superblock/1", b"last", 20),
        ] {
            send_whole(&vault, from, path, body).await;
            assert_eq!(shown_and_held(&vault).await, (holds, holds), "(shown, held) after {what}");
        }
    }

    /// **A transfer dropped partway is not counted**, whether its sender
    /// stops or sends a chunk out of order and is refused for it.
    #[tokio::test]
    async fn a_transfer_dropped_partway_is_not_counted() {
        let base = crate::instance::tests::a_state_dir();
        let (vault, first, second) = a_vault_with_two_of_alices_devices(base.path()).await;
        send_whole(&vault, &first, "_pack/i-1", b"held").await;
        let body = *b"one sealed pack.";
        for offset in [0, 4] {
            let answer = handle(&vault.control, &first, chunk("_pack/i-2", &body, offset)).await;
            assert!(matches!(answer, UserResponse::Ok), "the chunk at {offset}: {answer:?}");
        }
        assert_eq!(shown_and_held(&vault).await, (4, 4), "(shown, held) after a sender stopped");
        let answer = handle(&vault.control, &second, chunk("_pack/i-2", &body, 0)).await;
        assert!(matches!(answer, UserResponse::Ok), "{answer:?}");
        let refused = handle(&vault.control, &second, chunk("_pack/i-2", &body, 12)).await;
        assert!(matches!(refused, UserResponse::Error { .. }), "{refused:?}");
        assert_eq!(shown_and_held(&vault).await, (4, 4), "(shown, held) after a chunk out of order");
    }

    /// **A transfer whose bytes are not the ones it declared is not counted**:
    /// it is refused at its last chunk, and none of it was kept.
    #[tokio::test]
    async fn a_transfer_that_fails_its_declared_hash_is_not_counted() {
        let base = crate::instance::tests::a_state_dir();
        let (vault, first, _) = a_vault_with_two_of_alices_devices(base.path()).await;
        send_whole(&vault, &first, "_pack/i-1", b"held").await;
        let mut answers = Vec::new();
        for offset in [0, 4] {
            let mut sent = chunk("_pack/i-2", b"in two..", offset);
            if let VaultPeerRequest::WriteSealed { content_hash, .. } = &mut sent {
                *content_hash = blake3::hash(b"other bytes").to_hex().to_string();
            }
            answers.push(handle(&vault.control, &first, sent).await);
        }
        match &answers[..] {
            [UserResponse::Ok, UserResponse::Error { message }] => assert!(message.contains("hash mismatch"), "{message}"),
            other => panic!("the transfer was not refused at its last chunk: {other:?}"),
        }
        assert_eq!(shown_and_held(&vault).await, (4, 4), "(shown, held)");
    }

    /// A shelf in memory that keeps every write it is handed. It can be made
    /// to lose a write's answer, as a bucket can, and be made out: then a
    /// write, a look at one key and a listing all answer an error.
    #[derive(Clone, Default)]
    struct AnswersAnError {
        inner: Arc<kotton_store::MemoryObjectStorage>,
        loses_answers: Arc<AtomicBool>,
        out: Arc<AtomicBool>,
        /// How many times it was listed from its root, which is one measure.
        measures: Arc<AtomicUsize>,
    }

    impl AnswersAnError {
        fn answers(&self) -> ObjectStorageResult<()> {
            if self.out.load(Ordering::SeqCst) {
                return Err(ObjectStorageError::IoError("the shelf is out".into()));
            }
            Ok(())
        }
    }

    impl kotton_sys::store::Shelves for AnswersAnError {
        fn open(&self, _: &str, _: &str, _: &Path) -> Arc<dyn SyncableStore> {
            Arc::new(self.clone())
        }
        fn backing(&self, user_id: &str, mount: &str, path: &Path) -> kotton_sys::store::Backing {
            kotton_sys::store::Backing::new(format!("memory: {user_id} {mount} {}", path.display()))
        }
    }

    #[async_trait::async_trait]
    impl ObjectStorage for AnswersAnError {
        async fn get(&self, key: &Path) -> ObjectStorageResult<Bytes> {
            self.inner.get(key).await
        }
        async fn put(&self, key: &Path, data: &[u8]) -> ObjectStorageResult<()> {
            self.inner.put(key, data).await?;
            if self.loses_answers.load(Ordering::SeqCst) {
                return Err(ObjectStorageError::IoError("the answer was lost".into()));
            }
            self.answers()
        }
        async fn delete(&self, key: &Path) -> ObjectStorageResult<()> {
            self.inner.delete(key).await
        }
        async fn list(&self, prefix: &Path) -> ObjectStorageResult<Vec<ObjectMetadata>> {
            self.answers()?;
            if prefix.as_os_str().is_empty() {
                self.measures.fetch_add(1, Ordering::SeqCst);
            }
            self.inner.list(prefix).await
        }
        async fn metadata(&self, key: &Path) -> ObjectStorageResult<ObjectMetadata> {
            self.answers()?;
            self.inner.metadata(key).await
        }
        fn backend_name(&self) -> &str {
            "answers an error"
        }
    }

    #[async_trait::async_trait]
    impl SealedObjectAccess for AnswersAnError {
        async fn get_sealed(&self, key: &Path) -> ObjectStorageResult<Bytes> {
            self.get(key).await
        }
        async fn put_sealed(&self, key: &Path, blob: &[u8]) -> ObjectStorageResult<()> {
            self.put(key, blob).await
        }
    }

    /// Send `body` to `path` in one chunk.
    async fn send_at_once(vault: &crate::Vault, from: &Peer, path: &str, body: &[u8]) -> UserResponse {
        let request = VaultPeerRequest::WriteSealed {
            user_id: "alice".into(),
            mount: "local".into(),
            path: path.into(),
            blob: body.to_vec(),
            domain_id: "domain".into(),
            offset: 0,
            total_size: body.len() as u64,
            content_hash: blake3::hash(body).to_hex().to_string(),
        };
        handle(&vault.control, from, request).await
    }

    /// **An object the shelf holds is counted, though its write answered an
    /// error**: the number shown is what the pool holds after the error and
    /// after the object is sent again, and a write past the quota is refused.
    /// An object already held and replaced by a shorter one in such a write
    /// counts at the length now held.
    #[tokio::test]
    async fn an_object_that_landed_but_answered_an_error_is_counted() {
        let base = crate::instance::tests::a_state_dir();
        let shelf = AnswersAnError::default();
        let (vault, first, _) = a_vault_on(base.path(), Arc::new(shelf.clone())).await;
        vault.control.peer.meter.set_default_quota(Some(40));
        assert_eq!(shown_and_held(&vault).await, (0, 0), "an empty pool");

        shelf.loses_answers.store(true, Ordering::SeqCst);
        let answer = send_at_once(&vault, &first, "_pack/i-1", &[1; 16]).await;
        assert!(matches!(answer, UserResponse::Error { .. }), "the lost answer was said as landed: {answer:?}");
        assert_eq!(shown_and_held(&vault).await, (16, 16), "(shown, held) after the error");

        shelf.loses_answers.store(false, Ordering::SeqCst);
        let answer = send_at_once(&vault, &first, "_pack/i-1", &[1; 16]).await;
        assert!(matches!(answer, UserResponse::Ok), "the object sent again: {answer:?}");
        assert_eq!(shown_and_held(&vault).await, (16, 16), "(shown, held) after it is sent again");
        match send_at_once(&vault, &first, "_pack/i-2", &[2; 28]).await {
            UserResponse::VaultFull { held: 16, quota: 40 } => {}
            other => panic!("a write past the quota: {other:?}"),
        }

        assert!(matches!(send_at_once(&vault, &first, "_superblock/1", &[3; 20]).await, UserResponse::Ok));
        shelf.loses_answers.store(true, Ordering::SeqCst);
        let answer = send_at_once(&vault, &first, "_superblock/1", &[3; 4]).await;
        assert!(matches!(answer, UserResponse::Error { .. }), "{answer:?}");
        assert_eq!(shown_and_held(&vault).await, (20, 20), "(shown, held) after a shorter object's error");
    }

    /// **A write that errors while the shelf is out is counted as landed**:
    /// the shelf kept it and cannot say so, so once the shelf is back the
    /// number shown is not below what the pool holds, and a write past the
    /// quota is refused. So too when another transfer is begun, and admitted,
    /// while the shelf is out.
    #[tokio::test]
    async fn a_write_that_errors_while_the_shelf_is_out_is_counted_as_landed() {
        for (quota, begun) in [(40, false), (48, true)] {
            let base = crate::instance::tests::a_state_dir();
            let shelf = AnswersAnError::default();
            let (vault, first, second) = a_vault_on(base.path(), Arc::new(shelf.clone())).await;
            vault.control.peer.meter.set_default_quota(Some(quota));
            assert!(matches!(send_at_once(&vault, &first, "_pack/i-1", &[1; 36]).await, UserResponse::Ok));
            assert_eq!(shown_and_held(&vault).await, (36, 36), "(shown, held) before the shelf is out");

            shelf.out.store(true, Ordering::SeqCst);
            let answer = send_at_once(&vault, &first, "_superblock/1", &[2; 4]).await;
            assert!(matches!(answer, UserResponse::Error { .. }), "a write to a shelf that is out: {answer:?}");
            if begun {
                let answer = handle(&vault.control, &second, chunk("_superblock/2", &[3; 8], 0)).await;
                assert!(matches!(answer, UserResponse::Ok), "a transfer that fits is begun: {answer:?}");
            }
            shelf.out.store(false, Ordering::SeqCst);

            let (shown, held) = shown_and_held(&vault).await;
            assert_eq!(held, 40, "the shelf kept the write");
            assert!(shown >= held, "shown {shown}, below the {held} held, at quota {quota}");
            match send_at_once(&vault, &first, "_pack/i-2", &[4; 36]).await {
                UserResponse::VaultFull { held: 40, .. } => {}
                other => panic!("a write past the quota of {quota}: {other:?}"),
            }
        }
    }

    /// **An error never lowers the count unless the shelf says the object is
    /// smaller**: a shelf that does not answer the second look, and one that
    /// answers that it holds nothing there, leave a longer object's count.
    #[tokio::test]
    async fn an_error_the_shelf_says_nothing_after_leaves_a_longer_objects_count() {
        let shelf = AnswersAnError::default();
        let meter = Meter::new(None);
        let key = StorageKey::parse("_superblock/1").unwrap();
        shelf.put(key.as_path(), &[1; 20]).await.unwrap();
        meter.set("alice", 20);

        let landing = meter.landing("alice", "local", &shelf, &key).await;
        shelf.out.store(true, Ordering::SeqCst);
        meter.answered_an_error(landing, &shelf, &key, 4).await;
        assert_eq!(meter.held("alice"), Some(20), "after a second look that failed");

        shelf.out.store(false, Ordering::SeqCst);
        let landing = meter.landing("alice", "local", &shelf, &key).await;
        shelf.delete(key.as_path()).await.unwrap();
        meter.answered_an_error(landing, &shelf, &key, 4).await;
        assert_eq!(meter.held("alice"), Some(20), "after a second look that found nothing");
    }

    /// **The longest sentence a vault sends a drive verb today is printed whole
    /// on the device** (kottonllc/kotton#597, 74A): the refusal of a key paired
    /// here to another pool, with a DID of 56 characters and names of 64, the
    /// most a device takes for an account's name, fits `MAX_SAID_CHARS`.
    #[test]
    fn the_refusal_of_a_key_paired_to_another_pool_is_printed_whole() {
        let key = kotton_crypto::ed25519::verifying_key(&ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]));
        let did = kotton_crypto::DidKeyMethod::from_public_key(&key).to_string();
        assert_eq!(did.chars().count(), 56, "{did}");
        let (asked, held) = ("a".repeat(64), "h".repeat(64));
        let message = match refusal(&PeerStanding::Stranger, &did, Some(&asked), Some(&held), "TenantDrives") {
            UserResponse::NotPairedAs { kind: NotPairedAsKind::AsAnother, message } => message,
            other => panic!("a stranger is refused: {other:?}"),
        };
        let printed = kotton_wire::note::quoted_cut(&message);
        assert_eq!(printed, kotton_wire::note::quoted(&message), "the sentence was cut");
        // It prints in 358 characters today, of the 512 the bound allows (74A).
        assert!(printed.chars().count() - 2 <= kotton_wire::note::MAX_SAID_CHARS, "{printed}");
    }

    /// The refusal a key reads when its request names a pool it is not paired
    /// to (`TASK-a-vault-invite-names-a-tenant-the-device-does-not-sync-as`).
    /// A key paired here, to another pool, reads its own pool's name and the
    /// one it asked as; a key paired nowhere reads today's sentence, which
    /// names no pool it did not send — and the same whether the pool it named
    /// exists or not.
    #[tokio::test]
    async fn a_refused_key_learns_its_own_pool_and_a_key_paired_nowhere_learns_none() {
        let sams = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]).verifying_key().to_bytes();
        let db = a_vault_with_sams_device(sams).await;
        let said = |held: Option<String>, want: NotPairedAsKind| match refusal(&PeerStanding::Stranger, "did:key:zPeer", Some("alice"), held.as_deref(), "VaultCapacity") {
            UserResponse::NotPairedAs { kind, message } if kind == want => message,
            other => panic!("a stranger is refused as {want:?}: {other:?}"),
        };

        // Sam's device, asking as alice: both names, its own pool first.
        let held = held_by(&db, &PeerStanding::Stranger, Some(sams), Some("alice")).await;
        assert_eq!(held.as_deref(), Some("sam"));
        let message = said(held, NotPairedAsKind::AsAnother);
        assert!(
            message.contains("this device is paired here as tenant `sam`, and asked as `alice`"),
            "{message}"
        );

        // A key paired nowhere: today's sentence, and no pool it did not name.
        let nowhere = held_by(&db, &PeerStanding::Stranger, Some([9u8; 32]), Some("alice")).await;
        assert_eq!(nowhere, None);
        let message = said(nowhere, NotPairedAsKind::Unsaid);
        assert_eq!(message, "peer did:key:zPeer is not paired with user 'alice'");
        assert!(!message.contains("sam"), "a key paired nowhere learned a pool: {message}");

        // Only a stranger's refusal is looked up; and one naming no pool —
        // the operator's `Tenants` — is not.
        assert_eq!(held_by(&db, &PeerStanding::Paired, Some(sams), Some("alice")).await, None);
        assert_eq!(held_by(&db, &PeerStanding::Stranger, Some(sams), None).await, None);
        assert_eq!(held_by(&db, &PeerStanding::Stranger, None, Some("alice")).await, None);

        // A key two pools pair — a state `crate::devices` does not make on a
        // vault — names neither, rather than the first by name.
        kotton_peer::daemon::db::insert_paired_node(&db, "sams-laptop", "pat", &kotton_crypto::ed25519::VerifyingKey::from_bytes(&sams).unwrap(), "[]", 0, Some("full"))
            .await
            .expect("a second pool's row for sam's key");
        assert_eq!(held_by(&db, &PeerStanding::Stranger, Some(sams), Some("alice")).await, None);
    }

    /// **The kind is `AsAnother` exactly where `held_by` gives a pool, and the
    /// answer is the same whether the pool the request names exists or not**
    /// (how a device reads a vault's refusal to keep for it).
    /// Every other refusal stays an `Error`: a stranger whose request names no
    /// pool, a tenant's device asking a landlord's verb, an operator asking a
    /// tenant's, and a claim.
    #[tokio::test]
    async fn a_strangers_refusal_is_an_answer_of_its_own_whose_kind_is_held_by() {
        let sams = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]).verifying_key().to_bytes();
        let pats = ed25519_dalek::SigningKey::from_bytes(&[8u8; 32]).verifying_key().to_bytes();
        let db = a_vault_with_sams_device(sams).await;
        // `pat` is a pool here, by its own device; `alice` is no pool at all.
        kotton_peer::daemon::db::insert_paired_node(&db, "pats-laptop", "pat", &kotton_crypto::ed25519::VerifyingKey::from_bytes(&pats).unwrap(), "[]", 0, Some("full"))
            .await
            .expect("pat's device paired");
        let answer = |held: Option<String>, pool: &str| refusal(&PeerStanding::Stranger, "did:key:zPeer", Some(pool), held.as_deref(), "VaultCapacity");
        let as_alice = |answer: UserResponse, pool: &str| match answer {
            UserResponse::NotPairedAs { kind, message } => (kind, message.replace(&format!("'{pool}'"), "'alice'").replace(&format!("`{pool}`"), "`alice`")),
            other => panic!("a stranger naming a pool is refused in its own answer: {other:?}"),
        };

        for (key, want) in [(sams, NotPairedAsKind::AsAnother), ([9u8; 32], NotPairedAsKind::Unsaid)] {
            let mut each = Vec::new();
            for pool in ["pat", "alice"] {
                let held = held_by(&db, &PeerStanding::Stranger, Some(key), Some(pool)).await;
                let (kind, message) = as_alice(answer(held.clone(), pool), pool);
                assert_eq!(kind == NotPairedAsKind::AsAnother, held.is_some(), "{pool}: {kind:?} beside {held:?}");
                assert_eq!(kind, want, "{pool}");
                each.push((kind, message));
            }
            assert_eq!(each[0], each[1], "the answer said whether the pool named exists");
        }

        // A key two pools pair: `held_by` gives none, and so no more is said.
        kotton_peer::daemon::db::insert_paired_node(&db, "sams-laptop", "lee", &kotton_crypto::ed25519::VerifyingKey::from_bytes(&sams).unwrap(), "[]", 0, Some("full"))
            .await
            .expect("a second pool's row for sam's key");
        let held = held_by(&db, &PeerStanding::Stranger, Some(sams), Some("alice")).await;
        assert!(matches!(answer(held, "alice"), UserResponse::NotPairedAs { kind: NotPairedAsKind::Unsaid, .. }));

        // Every other refusal keeps its `Error`.
        for (standing, pool) in [
            (PeerStanding::Stranger, None),
            (PeerStanding::Paired, Some("alice")),
            (PeerStanding::Operator, Some("alice")),
            (PeerStanding::Claim { aid: "did:kel:x".into() }, Some("alice")),
        ] {
            let refused = refusal(&standing, "did:key:zPeer", pool, None, "VaultCapacity");
            assert!(matches!(refused, UserResponse::Error { .. }), "{standing:?}: {refused:?}");
        }
    }

    /// A claimant has no name (#511). A claim made from `key(2)`, whose key's sign bit is
    /// set so that a name derived from its Montgomery form would not be its own, stands as
    /// the claim the connection carries, though its own key is paired here to the very pool
    /// it names: no key is asked about, so no key paired here can give it a device's standing.
    /// Nothing is written to the admission's shared table, and the standing reaches the
    /// recovery fetch and nothing else.
    #[tokio::test]
    async fn a_claimant_stands_as_its_claim_and_reaches_the_fetch_alone() {
        use kotton_device::users::admission::{peer_standing_in, Chains};
        let claimant = ed25519_dalek::SigningKey::from_bytes(&[2; 32]).verifying_key().to_bytes();
        assert_ne!(claimant[31] & 0x80, 0, "the claimant's key has its sign bit set");
        let db = a_vault_with_sams_device(claimant).await;
        let base = tempfile::tempdir().expect("a base directory");
        let admission = kotton_net::transport::Admission::default();
        let chains = Chains::new(base.path().to_path_buf(), admission.clone());
        let paired = Arc::new(std::sync::RwLock::new(std::collections::HashSet::from([kotton_crypto::ed25519::VerifyingKey::from_bytes(&claimant).unwrap()])));
        let from = Peer::Claim { aid: "did:kel:sams".into() };

        let standing = peer_standing_in(&chains, &db, &paired, &from, Some("sam")).await.expect("a standing");
        assert_eq!(standing, PeerStanding::Claim { aid: "did:kel:sams".into() });
        let to_the_node = peer_standing_in(&chains, &db, &paired, &from, None).await.expect("a standing");
        assert_eq!(to_the_node, PeerStanding::Stranger, "a claim stands to a pool, not to the node");
        assert!(admission.admitted.read().unwrap().is_empty(), "nothing is written for a claim");

        for verb in tenant_verbs().into_iter().chain(landlord_verbs()) {
            let name = verb.variant_name();
            assert_eq!(
                reaches(&standing, &verb.split()),
                name == "RecoveryFetch",
                "a claimant says the recovery fetch and nothing else: {name}"
            );
        }
    }

    /// **A whole window for each of 256 people is held, and one more door is
    /// refused whole**: the window held before it stands.
    #[tokio::test]
    async fn more_doors_than_a_host_holds_for_one_person_are_refused_whole() {
        use crate::doors::{hold, DOORS_PER_PERSON};
        use kotton_peer::rendezvous::WINDOW_DOORS;
        use kotton_wire::ipc::HeldDoor;
        assert_eq!(DOORS_PER_PERSON, 256 * (24 * 7 + 2));
        let base = crate::instance::tests::a_state_dir();
        let (vault, ..) = a_vault_with_two_of_alices_devices(base.path()).await;
        let ctx = &vault.control.peer;
        let first = kotton_crypto::epoch_at(kotton_peer::rendezvous::unix_now()) - 1;
        let mut doors: Vec<HeldDoor> = (0..DOORS_PER_PERSON)
            .map(|n| {
                let mut seed = [1u8; 32];
                seed[..8].copy_from_slice(&(n as u64).to_le_bytes());
                HeldDoor { epoch: first + (n % WINDOW_DOORS) as u64, seed: B64.encode(seed), admit: B64.encode([2; 32]) }
            })
            .collect();
        let answer = hold(&ctx.runtime, &ctx.room(), "alice", doors.clone()).await;
        let UserResponse::DoorsHeld { held, .. } = answer else { panic!("a full window: {answer:?}") };
        assert_eq!(held as usize, DOORS_PER_PERSON);

        doors.push(HeldDoor { epoch: first, seed: B64.encode([9; 32]), admit: B64.encode([2; 32]) });
        match hold(&ctx.runtime, &ctx.room(), "alice", doors).await {
            UserResponse::Error { message } => assert_eq!(message, "a host holds at most 43520 doors for one person"),
            other => panic!("a door past the bound: {other:?}"),
        }
        assert_eq!(vault.doors_held("alice").await as usize, DOORS_PER_PERSON, "the window held before it stands");
        assert_eq!(ctx.runtime.reachability().dm_doors().read().unwrap().len(), DOORS_PER_PERSON);
    }

    /// **What is begun together does not pass the room, whatever it is.** Into a
    /// room that fits one object and no more, two devices begin a transfer each
    /// and a message arrives, all at once: one is taken. While a transfer is in
    /// progress a message that fits only without it is refused; begun again the
    /// transfer is counted once, and once it has landed, no more than once.
    #[tokio::test]
    async fn a_transfer_counts_toward_the_room_from_its_first_chunk() {
        use kotton_wire::ipc::{ContactResponse, HeldDoor, SealedDm};
        let base = crate::instance::tests::a_state_dir();
        let (vault, first, second) = a_vault_with_two_of_alices_devices(base.path()).await;
        let ctx = &vault.control.peer;
        let epoch = kotton_crypto::epoch_at(kotton_peer::rendezvous::unix_now());
        let doors = vec![HeldDoor { epoch, seed: B64.encode([5; 32]), admit: B64.encode([6; 32]) }];
        assert!(matches!(handle(&vault.control, &first, VaultPeerRequest::HoldDoors { user_id: "alice".into(), doors }).await, UserResponse::DoorsHeld { held: 1, .. }));
        // As long as an object of whole chunks.
        let sealed = |id: &str, pad: usize| SealedDm { ephemeral_pub: id.into(), nonce: "n".into(), body: "b".repeat(pad) };
        let bytes = |pad| serde_json::to_string(&sealed("m0", pad)).unwrap().len();
        let pad = (1..=4).find(|pad| bytes(*pad) % 4 == 0).unwrap();
        let (message, len) = (|id: &str| sealed(id, pad), bytes(pad));
        let body = vec![1u8; len];
        let begin = |from: &Peer, path: &'static str| {
            let (vault, from, body) = (&vault, from.clone(), &body);
            async move { handle(&vault.control, &from, chunk(path, body, 0)).await }
        };
        let room = ctx.room();
        let deliver = |id: &'static str| crate::doors::keep_at(&room, "alice", "did:key:door", message(id), 1);

        ctx.meter.set_default_quota(Some(2 * len as u64 - 1));
        let (a, b, m) = tokio::join!(begin(&first, "_pack/i-1"), begin(&second, "_pack/i-2"), deliver("m1"));
        let taken = [matches!(a, UserResponse::Ok), matches!(b, UserResponse::Ok), matches!(m, ContactResponse::Delivered { .. })];
        assert_eq!(taken.iter().filter(|t| **t).count(), 1, "{a:?} {b:?} {m:?}");

        ctx.reassembly.lock().await.clear();
        let already = room.messages("alice").await.unwrap();
        ctx.meter.set_default_quota(Some(already + 2 * len as u64 - 1));
        for _ in 0..2 {
            assert!(matches!(begin(&first, "_pack/i-5").await, UserResponse::Ok), "begun, and begun again");
        }
        assert!(matches!(deliver("m3").await, ContactResponse::Refused { .. }), "a message beside a transfer in progress");
        // What is being checked against the room is kept before a transfer is
        // begun or lands.
        for (path, offset) in [("_pack/i-6", 0), ("_pack/i-5", len - 4)] {
            let _keeping = ctx.meter.keeping("alice").await;
            let sent = handle(&vault.control, &first, chunk(path, &body, offset));
            assert!(tokio::time::timeout(std::time::Duration::from_millis(100), sent).await.is_err(), "{path} at {offset} did not wait");
        }
        for offset in (4..len).step_by(4) {
            assert!(matches!(handle(&vault.control, &first, chunk("_pack/i-5", &body, offset)).await, UserResponse::Ok), "the chunk at {offset}");
        }
        ctx.meter.set_default_quota(Some(already + 2 * len as u64));
        assert!(matches!(deliver("m4").await, ContactResponse::Delivered { stored: true, .. }), "the object is counted once");
        assert!(matches!(deliver("m5").await, ContactResponse::Refused { .. }), "the room is full");
    }

    /// **Many deliveries to a full room measure the person's files once a
    /// minute**, and are refused; one that fits after a pickup is taken at once,
    /// on no new measure. Bytes that left the shelf by another way are found
    /// within the minute, and a write that lands has the next refusal measure.
    #[tokio::test]
    async fn many_deliveries_to_a_full_room_measure_it_once_a_minute() {
        use kotton_wire::ipc::{ContactResponse, HeldDoor, SealedDm};
        let base = crate::instance::tests::a_state_dir();
        let shelf = AnswersAnError::default();
        let (vault, from, _) = a_vault_on(base.path(), Arc::new(shelf.clone())).await;
        let ctx = &vault.control.peer;
        ctx.meter.set_floor(0);
        let epoch = kotton_crypto::epoch_at(kotton_peer::rendezvous::unix_now());
        let doors = vec![HeldDoor { epoch, seed: B64.encode([5; 32]), admit: B64.encode([6; 32]) }];
        assert!(matches!(handle(&vault.control, &from, VaultPeerRequest::HoldDoors { user_id: "alice".into(), doors }).await, UserResponse::DoorsHeld { held: 1, .. }));
        for path in ["_pack/i-1", "_superblock/1"] {
            assert!(matches!(send_at_once(&vault, &from, path, &[1; 200]).await, UserResponse::Ok));
        }
        let sealed = |n: usize| SealedDm { ephemeral_pub: format!("m{n:03}"), nonce: "n".into(), body: "b".into() };
        let len = serde_json::to_string(&sealed(0)).unwrap().len() as u64;
        assert!(len < 200, "a file is longer than a message");
        let room = ctx.room();
        let taken = |n: usize| {
            let (room, message) = (&room, sealed(n));
            async move { matches!(crate::doors::keep_at(room, "alice", "did:key:door", message, 1).await, ContactResponse::Delivered { stored: true, .. }) }
        };
        let measured = || shelf.measures.load(Ordering::SeqCst);
        let later = |by: std::time::Duration| async move {
            tokio::time::pause();
            tokio::time::advance(by).await;
            tokio::time::resume();
        };

        ctx.meter.set_default_quota(Some(400 + len));
        let before = measured();
        assert!(taken(0).await, "what brings alice to her number");
        assert_eq!(measured(), before, "a delivery that fits measured the shelf");
        for n in 1..50 {
            assert!(!taken(n).await, "a delivery past the room");
        }
        assert_eq!(measured(), before + 1, "measures for many refusals");
        later(crate::meter::RECENT).await;
        for n in 1..50 {
            assert!(!taken(n).await, "a delivery past the room");
        }
        assert_eq!(measured(), before + 2, "measures for many refusals, a minute later");

        let pickup = |ack: Vec<String>| handle(&vault.control, &from, VaultPeerRequest::TakeDeliveries { user_id: "alice".into(), ack });
        pickup(vec!["m000".into()]).await;
        assert!(taken(1).await, "a delivery that fits after a pickup");
        assert!(!taken(2).await);
        assert_eq!(measured(), before + 2, "a pickup measured the shelf");

        shelf.inner.delete(Path::new("_pack/i-1")).await.unwrap();
        assert!(!taken(2).await, "answered from the measure of this minute");
        later(crate::meter::RECENT).await;
        assert!(taken(2).await, "room found once the minute is over");
        assert_eq!(measured(), before + 3);

        // A write that errors while the shelf is out is counted beside what it
        // replaced, so the count stands above what is held.
        ctx.meter.set_default_quota(Some(200 + 3 * len));
        shelf.out.store(true, Ordering::SeqCst);
        assert!(matches!(send_at_once(&vault, &from, "_superblock/1", &[2; 4]).await, UserResponse::Error { .. }));
        shelf.out.store(false, Ordering::SeqCst);
        assert!(taken(3).await, "refused on a measure from before the write");
        assert_eq!(measured(), before + 4, "a write that landed since the measure");
    }

    /// **A host holds each device and each person to a share of the bytes in
    /// progress**: with one object of the largest size begun, a device is
    /// refused another and so is the person's second device, each in a sentence
    /// that is not their room's; another person's device is not.
    #[tokio::test]
    async fn a_host_holds_each_device_and_each_person_to_a_share_of_what_is_in_progress() {
        let base = crate::instance::tests::a_state_dir();
        let (vault, first, second) = a_vault_with_two_of_alices_devices(base.path()).await;
        let bobs = keep_a_pool(&vault, base.path(), "bob", &[("tablet", 9)]).await.remove(0);
        vault.control.peer.meter.set_floor(0);
        let begin_for = |who: &str, from: &Peer, path: &str, declared: u64| {
            let mut request = chunk(path, &[1; 8], 0);
            if let VaultPeerRequest::WriteSealed { user_id, total_size, .. } = &mut request {
                *user_id = who.into();
                *total_size = declared;
            }
            let (vault, from) = (&vault, from.clone());
            async move { handle(&vault.control, &from, request).await }
        };
        let begin = |from: &Peer, path: &str, declared: u64| begin_for("alice", from, path, declared);
        assert!(matches!(begin(&first, "_pack/i-1", 256 * 1024 * 1024).await, UserResponse::Ok));
        match begin(&first, "_pack/i-2", 8).await {
            UserResponse::Error { message } => assert!(message.starts_with("this device has as many bytes in progress"), "{message}"),
            other => panic!("a transfer past the device's share: {other:?}"),
        }
        match begin(&second, "_pack/i-2", 8).await {
            UserResponse::Error { message } => assert!(message.starts_with("this person's devices have as many bytes in progress"), "{message}"),
            other => panic!("a transfer past the person's share: {other:?}"),
        }
        assert!(matches!(begin_for("bob", &bobs, "_pack/i-2", 256 * 1024 * 1024).await, UserResponse::Ok), "another person's device");
        assert!(matches!(send_at_once(&vault, &first, "_pack/i-3", b"whole").await, UserResponse::Ok), "an object whole in one chunk");
    }

    /// **Below the floor nothing new is taken, from anyone, and what is held is
    /// still answered.** Alice has no number of her own. With less free than
    /// the floor, a write and a carry are refused with the sentence that says so
    /// and a delivery in the words a full vault uses, and nothing kept changes; a read, a pickup, a carry
    /// that only drops, and recovery are answered as before.
    #[tokio::test]
    async fn below_the_floor_nothing_new_is_taken_and_what_is_held_is_still_answered() {
        use kotton_wire::ipc::{CarriedMessage, ContactResponse, HeldDoor, SealedDm};
        let base = crate::instance::tests::a_state_dir();
        let (vault, from, _) = a_vault_with_two_of_alices_devices(base.path()).await;
        let ctx = &vault.control.peer;
        ctx.meter.set_floor(0);
        let ask = |request| handle(&vault.control, &from, request);
        let sealed = |id: &str| SealedDm { ephemeral_pub: id.into(), nonce: "n".into(), body: "b".into() };
        let epoch = kotton_crypto::epoch_at(kotton_peer::rendezvous::unix_now());
        let door = || HeldDoor { epoch, seed: B64.encode([5; 32]), admit: B64.encode([6; 32]) };
        let carry = |ids: &[&str], drop: &[&str]| VaultPeerRequest::CarryFrame {
            user_id: "alice".into(),
            messages: ids.iter().map(|id| CarriedMessage { sealed: sealed(id), doors: vec![door()] }).collect(),
            drop: drop.iter().map(|id| id.to_string()).collect(),
        };
        let low = |answer: &UserResponse| matches!(answer, UserResponse::Error { message } if message.starts_with(kotton_wire::ipc::TAKES_NOTHING_NEW));

        assert!(matches!(send_at_once(&vault, &from, "_pack/i-1", b"one sealed pack.").await, UserResponse::Ok));
        assert!(matches!(ask(VaultPeerRequest::HoldDoors { user_id: "alice".into(), doors: vec![door()] }).await, UserResponse::DoorsHeld { held: 1, .. }));
        let kept = crate::doors::keep_at(&ctx.room(), "alice", "did:key:door", sealed("held"), 1).await;
        assert!(matches!(kept, ContactResponse::Delivered { stored: true, .. }), "{kept:?}");
        assert!(matches!(ask(carry(&["c1"], &[])).await, UserResponse::FrameCarried { carried: 1, .. }));
        let UserResponse::VaultCapacityResult { held: before, .. } = capacity(ctx, "alice").await else { panic!() };
        let recovery = |answer| match answer {
            UserResponse::RecoveryMaterial { .. } => (),
            other => panic!("recovery was not answered: {other:?}"),
        };

        ctx.meter.set_floor(u64::MAX);
        let written = send_at_once(&vault, &from, "_pack/i-2", b"new").await;
        assert!(low(&written), "a write: {written:?}");
        match crate::doors::keep_at(&ctx.room(), "alice", "did:key:door", sealed("new"), 2).await {
            ContactResponse::Refused { reason } => assert_eq!(reason, "this vault is holding as much as it will for them"),
            other => panic!("a delivery was kept: {other:?}"),
        }
        let carried = ask(carry(&["c2"], &["c1"])).await;
        assert!(low(&carried), "a carry: {carried:?}");
        let UserResponse::VaultCapacityResult { held: after, .. } = capacity(ctx, "alice").await else { panic!() };
        assert_eq!(after, before, "a refusal changed what is kept");

        let read = ask(VaultPeerRequest::ReadSealed { user_id: "alice".into(), mount: "local".into(), path: "_pack/i-1".into(), offset: 0, length: 0 }).await;
        assert!(matches!(read, UserResponse::SealedObject { .. }), "a read: {read:?}");
        recovery(ask(VaultPeerRequest::RecoveryFetch { user_id: "alice".into() }).await);
        match ask(VaultPeerRequest::TakeDeliveries { user_id: "alice".into(), ack: vec![] }).await {
            UserResponse::Deliveries { items } => assert_eq!(items.len(), 1),
            other => panic!("a pickup: {other:?}"),
        }
        assert!(matches!(ask(carry(&[], &["c1"])).await, UserResponse::FrameCarried { carried: 0, .. }), "a carry that only drops");
    }
}

#[cfg(test)]
mod one_writer_of_a_tenants_key_log {
    use kotton_crypto::kel_verify::{build_add_recovery, build_inception, kel_recovery_pubkey};
    use kotton_identity::kel_store::{self, holds};
    use std::sync::Arc;

    /// **Two adoptions of one tenant's log from the same head leave one extension.** The
    /// vault keeps alice's log at her inception. Two peers offer an event past it, each a
    /// different one, through the adoption a recovery copy is kept with; the first is held
    /// inside the key log's write and the second waits on the log's lock. After both, one
    /// of the two extensions is in the log, the other was refused, and the log replays.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn two_adoptions_of_one_tenants_log_from_the_same_head_leave_one_extension() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().to_path_buf();
        let runtime = Arc::new(
            kotton_device::DeviceRuntime::new_with_secrets(
                base.clone(),
                kotton_device::config::RuntimeConfig::default(),
                Arc::new(kotton_secret::MemorySecrets::new()),
            )
            .await
            .unwrap(),
        );
        let seed = [42u8; 32];
        let group = ed25519_dalek::SigningKey::from_bytes(&kotton_crypto::kdf::derive_identity_key(&seed));
        let krec0 = kel_recovery_pubkey(&kotton_crypto::kdf::derive_kel_recovery_key(&seed, 0));
        let inception = build_inception(&group, &[krec0]);
        let other = |s: u8| kel_recovery_pubkey(&kotton_crypto::kdf::derive_kel_recovery_key(&[s; 32], 0));
        let first = build_add_recovery(&inception, &[krec0, other(7)], &group);
        let second = build_add_recovery(&inception, &[krec0, other(8)], &group);
        kel_store::extend(&base, "alice", std::slice::from_ref(&inception)).unwrap();

        let held = holds::hold(&base, "alice");
        let adopt = |event: kotton_wire::kel::KelEvent| {
            let runtime = Arc::clone(&runtime);
            std::thread::spawn(move || kotton_device::users::admission::adopt_chain_extension(&runtime, "alice", &[event]))
        };
        let adopting = adopt(first.clone());
        held.reached();
        let waits = holds::waits_on(&base, "alice");
        let waiting = adopt(second.clone());
        assert!(
            holds::waited_on(&base, "alice", waits + 1, || waiting.is_finished()),
            "the second adoption returned while the first was held inside the key log's write"
        );
        held.release();
        let answers = [adopting.join().unwrap(), waiting.join().unwrap()];
        assert_eq!(answers.iter().filter(|a| a.is_ok()).count(), 1, "one adoption is answered: {answers:?}");

        let log = kel_store::load_chain(&base, "alice").unwrap();
        assert_eq!(log.len(), 2, "the log holds one extension: {log:?}");
        assert!(log[1] == first || log[1] == second, "the extension is one of those offered");
        kotton_crypto::kel_verify::resolve_current_key(&log, &kotton_crypto::kel_verify::LocalArbiter, false)
            .expect("the log replays");
    }

    /// **A vault's adoption begins no log.** The vault holds no log for bob, a tenant
    /// it keeps nothing of. The events offered with a recovery copy, a chain that
    /// replays against itself from its inception, are refused through the adoption the
    /// copy is kept with, and nothing is made for bob: no log, no lock file and no
    /// directory.
    #[tokio::test]
    async fn a_vaults_adoption_begins_no_log() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().to_path_buf();
        let runtime = kotton_device::DeviceRuntime::new_with_secrets(
            base.clone(),
            kotton_device::config::RuntimeConfig::default(),
            Arc::new(kotton_secret::MemorySecrets::new()),
        )
        .await
        .unwrap();
        let seed = [42u8; 32];
        let group = ed25519_dalek::SigningKey::from_bytes(&kotton_crypto::kdf::derive_identity_key(&seed));
        let krec0 = kel_recovery_pubkey(&kotton_crypto::kdf::derive_kel_recovery_key(&seed, 0));
        let inception = build_inception(&group, &[krec0]);
        let other = kel_recovery_pubkey(&kotton_crypto::kdf::derive_kel_recovery_key(&[7u8; 32], 0));
        let offered = [inception.clone(), build_add_recovery(&inception, &[krec0, other], &group)];

        let adopted = kotton_device::users::admission::adopt_chain_extension(&runtime, "bob", &offered);
        assert!(adopted.is_err(), "a vault's adoption began bob's log: {adopted:?}");
        assert!(kel_store::load_chain(&base, "bob").unwrap().is_empty(), "a log was written for bob");
        assert!(!base.join("users").join("bob").exists(), "the adoption made something for bob");
    }
}

#[cfg(test)]
mod a_recovery_fetch_answers_the_log_it_reads {
    use super::{recovery_material, UNREAD_LOG};
    use kotton_identity::kel_store;
    use kotton_wire::ipc::UserResponse;

    /// **A log the vault cannot read is never answered as an empty one.** The
    /// vault holding alice's log answers it; holding none, it answers an empty
    /// chain, which the fetching device reads as no key history here; and with
    /// a log that does not read, it answers in one sentence and hands no
    /// material.
    #[test]
    fn a_log_the_vault_cannot_read_is_never_answered_as_an_empty_one() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path();
        let answer = recovery_material(base, "alice");
        assert!(
            matches!(&answer, UserResponse::RecoveryMaterial { kel, bundle: None, .. } if kel.is_empty()),
            "a vault holding no log answered {answer:?}"
        );

        let identity = ed25519_dalek::SigningKey::from_bytes(&kotton_crypto::kdf::derive_identity_key(&[4u8; 32]));
        let inception = kotton_crypto::kel_verify::build_fresh_inception(&identity);
        kel_store::extend(base, "alice", std::slice::from_ref(&inception)).unwrap();
        match recovery_material(base, "alice") {
            UserResponse::RecoveryMaterial { kel, user_id, .. } => {
                assert_eq!((kel, user_id.as_deref()), (vec![inception], Some("alice")))
            }
            other => panic!("the log held was not answered: {other:?}"),
        }

        std::fs::write(base.join("users").join("alice").join("identity").join("kel.json"), b"not a log").unwrap();
        match recovery_material(base, "alice") {
            UserResponse::Error { message } => assert_eq!(message, UNREAD_LOG),
            other => panic!("a log that does not read was answered: {other:?}"),
        }
        assert_eq!(
            UNREAD_LOG,
            "this vault cannot read its copy of the person's log, so it answers no recovery material"
        );
    }
}
