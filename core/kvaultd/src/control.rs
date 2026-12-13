// SPDX-License-Identifier: AGPL-3.0-or-later
//! The keeper's door: the local control socket (RFC-0084 V8).
//!
//! A person enrols a vault by handing it a pairing code, and the vault joins
//! the ceremony the person's own device is running — blind, so the only thing
//! it keeps from the ceremony is the chain and the sealed recovery copy. Who
//! may hand a code to this socket is the landlord's policy: a shell on the host,
//! a provisioning service, a form behind a payment. After the code, everything
//! is the ordinary ceremony over the network.
//!
//! Beyond joining, the door answers the readouts a landlord needs and nothing
//! of a person's: which nodes a pool is paired with, how much it holds, and
//! which tenants it keeps for — and takes the landlord's two acts over a
//! tenant: the pool's quota, and dropping exactly one (`tenancy`).
//! The door decodes `VaultRequest`, not the device's `UserRequest`: anything
//! else on this socket is unconstructible, which is RFC-0082's rule and the
//! reason a vault can say "absent" rather than "refused".
//!
//! **The door is also where the operator credential is decided** — enrolled by
//! its public half and revoked (`crate::operator`) — and the four landlord
//! verbs it answers here are four of the six the operator's key reaches on
//! the peer transport ([`landlord`]): one body, two doors, so the desktop and
//! the terminal cannot come to mean different things by the same verb.

use crate::peer::{capacity, PeerContext};
use kotton_device::users::pairing::JoinPolicy;
use kotton_ipc::{ChannelAcceptor, HandlerOutput, OsConnection, PeerUsers};
use kotton_peer::daemon::nodes::PendingConfirms;
use kotton_session::service::tokens::SessionMap;
use kotton_sys::ipc::IpcEndpoint;
use kotton_wire::ipc::{LandlordVerb, UserResponse, VaultRequest};
use sqlx::SqlitePool;
use std::io;
use std::sync::Arc;

/// How long an invite waits to be admitted when the landlord names no window:
/// a day, at the terminal (`kvaultd invite` without `--ttl`) and from the
/// desktop's shell (`vault invite`). It is also the longest the operator's key
/// may ask for over the wire ([`invite_window`]). The terminal takes any
/// `--ttl` — whoever is at it holds the host — and had no upper bound of its own
/// to share, so the wire's is this default.
pub const INVITE_TTL_SECS: u64 = 24 * 60 * 60;

/// The window an invite the operator's key asks for waits, or why it is
/// refused: longer than a day, or so long that its expiry does not fit in a
/// timestamp.
pub fn invite_window(ttl_seconds: u64, now_secs: u64) -> Result<u64, String> {
    if ttl_seconds > INVITE_TTL_SECS {
        return Err(format!(
            "an invite from the desktop waits at most a day ({INVITE_TTL_SECS}s), and {ttl_seconds}s \
             is longer — the terminal's `kvaultd invite --ttl` names a longer one"
        ));
    }
    now_secs
        .checked_add(ttl_seconds)
        .map(|_| ttl_seconds)
        .ok_or_else(|| format!("an invite of {ttl_seconds}s expires past any timestamp"))
}

/// Why a vault with no relay mints no invite, in the one sentence both doors
/// answer with ([`mint_invite`]). A vault stands where its owner's desktop told
/// it (`crate::reach`), so the sentence names that act and no file.
pub const NO_RELAY: &str = "this vault stands at no relay, so an invite has nowhere to meet — its operator's \
     desktop tells it where to stand: `enrol <the vault's line>` once the desktop operates a relay (`enrol <the relay's line>`)";

pub struct ControlContext {
    pub peer: Arc<PeerContext>,
    pub device_db: Arc<SqlitePool>,
    pub sessions: SessionMap,
    pub pending_confirms: PendingConfirms,
    /// The six digits of each ceremony an operator's invite is waiting in.
    pub shown: Shown,
}

/// The six digits each ceremony an invite minted under an operator's key is
/// waiting in has derived, by the ceremony's token, with the key that minted
/// the invite and the pool it names: what `kvaultd invite` prints on its `sas=`
/// line, kept for that operator's desktop to read (`InviteDigits`), since
/// nobody stands at this vault to read them. A vault admits several operator
/// keys, and each reads the digits of its own invites and no other's. Held
/// only while the ceremony waits; nothing about it outlives it.
#[derive(Clone, Default)]
pub struct Shown(Arc<std::sync::Mutex<std::collections::HashMap<String, Waiting>>>);

/// One ceremony's digits, with whose invite it is and for which pool.
struct Waiting {
    minted_by: [u8; 32],
    pool: String,
    sas: u32,
}

impl Shown {
    fn show(&self, token: &str, minted_by: &[u8; 32], pool: &str, sas: u32) {
        self.held().insert(token.to_string(), Waiting { minted_by: *minted_by, pool: pool.to_string(), sas });
    }

    fn forget(&self, token: &str) {
        self.held().remove(token);
    }

    /// The digits shown for `pool` under invites the operator key `asking`
    /// minted, one per such ceremony waiting.
    pub fn for_pool(&self, asking: &[u8; 32], pool: &str) -> Vec<u32> {
        let mut digits: Vec<u32> = self
            .held()
            .values()
            .filter(|w| &w.minted_by == asking && w.pool == pool)
            .map(|w| w.sas)
            .collect();
        digits.sort_unstable();
        digits
    }

    fn held(&self) -> std::sync::MutexGuard<'_, std::collections::HashMap<String, Waiting>> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// **The door admits root and the vault's own OS user, at accept.** The vault runs as
/// a user of its own (`kotton-vault.service`), and its verbs are typed at the host's
/// shell as root or as that user; on Unix a connection whose peer the kernel names
/// as any other uid, or does not name, is closed as it is accepted, before a frame is
/// read and with no reply (`kotton_ipc::ChannelAcceptor`). Within those two, who may
/// hand a code to the door is the landlord's policy. On Windows the pipe's caller is
/// not checked here.
pub const ADMITS: PeerUsers = PeerUsers::OwnUserOrRoot;

/// Open the vault's door at `endpoint` as one of its clients, for a
/// [`kotton_ipc::IpcClient`] to be built over (`IpcClient::from_connection`).
///
/// **Its clients hold the server likewise** (kottonllc/kotton#514, #527). On Unix a
/// client that is not root goes no further unless the door is served by its own OS
/// user, the vault's (`PeerUsers::OwnUser`). A root client, for whom `OwnUser` names
/// root, goes no further unless the door is served by root, or by the uid that owns
/// the door's directory once that directory and every ancestor up to `/` hold one
/// predicate (`OsConnection::connect_holding_root_or_door_owner`). Either writes
/// nothing to a door it refuses. On Windows the pipe's server is not identified here.
pub async fn connect_to_door(endpoint: &IpcEndpoint) -> io::Result<OsConnection> {
    #[cfg(unix)]
    if kotton_ipc::own_uid() == 0 {
        return OsConnection::connect_holding_root_or_door_owner(endpoint).await;
    }
    OsConnection::connect_holding(endpoint, PeerUsers::OwnUser).await
}

/// Serve the control socket until the listener fails.
pub async fn serve(endpoint: IpcEndpoint, ctx: Arc<ControlContext>) -> io::Result<()> {
    // The door's own request type (RFC-0082 rule 2): a verb the vault has not
    // got is not refused here, it fails to decode. Who connected was held to
    // `ADMITS` at accept; nothing after reads it.
    let server = ChannelAcceptor::<VaultRequest, UserResponse>::listen(endpoint, ADMITS).await?;
    server
        .accept_with_session_streaming::<_, _, String>(move |request, _caller, _conn_session| {
            let ctx = Arc::clone(&ctx);
            async move { dispatch(&ctx, request).await }
        })
        .await
}

async fn dispatch(ctx: &ControlContext, request: VaultRequest) -> io::Result<HandlerOutput<UserResponse>> {
    let peer = &ctx.peer;
    match request {
        VaultRequest::DeviceJoin {
            user_id,
            code,
            as_name,
        } => {
            let users: Arc<dyn kotton_device::users::residency::Residency> =
                Arc::new(peer.pools.clone());
            kotton_device::users::pairing::handle_device_join(
                Arc::clone(&peer.runtime),
                users,
                Arc::clone(&peer.db),
                Arc::clone(&ctx.device_db),
                Arc::clone(&ctx.sessions),
                Arc::clone(&ctx.pending_confirms),
                user_id,
                code.expose().to_owned(),
                as_name,
                JoinPolicy::BlindOnly,
                // A vault joins as itself: it announces and proves its own key, whichever
                // tenant the join is for, and keeps no person's key.
                kotton_peer::relay_keys::StandsAs::Node,
                // Nothing a vault's join keeps is sealed under a passphrase.
                None,
            )
            .await
            .map(HandlerOutput::Stream)
        }
        // The join hands the joining client a session token; binding it is the
        // client's next frame. A vault has no verb that needs a session, so the
        // answer is only whether the token is live — nothing is unlocked by it.
        VaultRequest::Authenticate { token, .. } => Ok(HandlerOutput::Single(
            match kotton_session::service::tokens::live_user(&ctx.sessions, token.expose()) {
                Some(user_id) => UserResponse::ActiveSession { user_id },
                None => UserResponse::NoActiveSession,
            },
        )),
        // Which node this is, for the device that will pair it: its stable DID
        // and its signing key. Public by construction.
        VaultRequest::GetNodeIdentity => Ok(HandlerOutput::Single(UserResponse::NodeIdentity {
            device_did: peer.runtime.machine_did(),
            signing_pubkey_hex: hex::encode(peer.runtime.machine_key_bytes()),
        })),
        // Admission with nothing listening (RFC-0084 V8): the vault reserves at
        // its relay under the invite's handle and the person's device dials the
        // relay (`DEC-0068`). Blind only, as at the join.
        VaultRequest::DeviceInvite {
            user_id,
            ttl_seconds,
            as_name,
        } => mint_invite(ctx, user_id, ttl_seconds, as_name).await.map(HandlerOutput::Stream),
        VaultRequest::PairConfirmCode { token, matches, .. } => Ok(HandlerOutput::Single(
            kotton_peer::daemon::nodes::confirm_code(&ctx.pending_confirms, token.expose().to_owned(), matches).await?,
        )),
        VaultRequest::NodeList { user_id } => Ok(HandlerOutput::Single(
            // A vault holds no person's set: the rows only.
            kotton_peer::daemon::nodes::node_list(&peer.db, user_id, None).await?,
        )),
        VaultRequest::VaultCapacity { user_id } => {
            Ok(HandlerOutput::Single(capacity(peer, &user_id).await))
        }
        // The landlord's number for one tenant, the tenants, and dropping one:
        // the same bodies the operator's key reaches over the wire
        // (`landlord`). No check here: who reaches this socket is the
        // landlord's policy (RFC-0084), and the landlord owns the disk.
        VaultRequest::SetQuota { user_id, quota } => {
            Ok(HandlerOutput::Single(set_quota(peer, &user_id, quota).await))
        }
        VaultRequest::Tenants => Ok(HandlerOutput::Single(tenants(peer).await)),
        VaultRequest::DropTenant { user_id } => {
            Ok(HandlerOutput::Single(drop_tenant(ctx, &user_id).await))
        }
        // Who holds the operator credential. Only this socket decodes these:
        // they have no `VaultPeerRequest` twin, so no key on the peer transport —
        // the operator's own included — can enrol one or revoke one.
        VaultRequest::OperatorAdmit { key } => Ok(HandlerOutput::Single(
            match crate::operator::admit(peer, &key).await {
                Ok(()) => UserResponse::Ok,
                Err(e) => UserResponse::Error {
                    message: e.to_string(),
                },
            },
        )),
        VaultRequest::OperatorRevoke { key } => Ok(HandlerOutput::Single(
            match crate::operator::revoke(peer, &key).await {
                Ok(()) => UserResponse::Ok,
                Err(e) => UserResponse::Error {
                    message: e.to_string(),
                },
            },
        )),
        VaultRequest::OperatorRevokeAllBut { keep } => Ok(HandlerOutput::Single(
            match crate::operator::revoke_all_but(peer, &keep).await {
                Ok(_) => UserResponse::Ok,
                Err(e) => UserResponse::Error {
                    message: e.to_string(),
                },
            },
        )),
        VaultRequest::NodeRelay { .. } => Ok(HandlerOutput::Single(UserResponse::NodeRelayResult {
            relay_url: Some(peer.runtime.reachability().nat().relay_url).filter(|u| !u.is_empty()),
            relay_key: peer.runtime.reachability().nat().relay_key,
            // The terminal is told where the vault stands, and no admission key:
            // only whether a key that opens is held to hand its tenants, so
            // `kvaultd drop` can say what is left to rotate.
            admission: None,
            opens_held: crate::reach::opens(&peer.runtime).is_some(),
        })),
    }
}

/// The landlord's number for one tenant, answered with the pool's readout.
async fn set_quota(peer: &PeerContext, user_id: &str, quota: u64) -> UserResponse {
    // Not beside a drop of the same name: the row it writes is one the drop
    // sweeps (`PeerContext::tenancy`).
    let _steady = peer.tenancy.read().await;
    match peer.meter.set_pool_quota(&peer.db, user_id, quota).await {
        Ok(()) => capacity(peer, user_id).await,
        Err(e) => UserResponse::Error {
            message: e.to_string(),
        },
    }
}

/// Who this vault keeps for.
async fn tenants(peer: &PeerContext) -> UserResponse {
    match crate::tenancy::list(peer).await {
        Ok(tenants) => UserResponse::VaultTenants { tenants },
        Err(e) => UserResponse::Error {
            message: e.to_string(),
        },
    }
}

/// Ending one tenant (`tenancy::drop_tenant`).
async fn drop_tenant(ctx: &ControlContext, user_id: &str) -> UserResponse {
    match crate::tenancy::drop_tenant(&ctx.peer, &ctx.sessions, user_id).await {
        Ok(tenant) => UserResponse::TenantDropped { tenant },
        Err(e) => UserResponse::Error {
            message: e.to_string(),
        },
    }
}

/// The landlord's six as the operator's key says them on the peer
/// transport — called by `peer::handle` only after `peer::reaches` has found
/// the connection's standing to be `Operator`, and for nothing else. It takes
/// the landlord's set by type ([`LandlordVerb`], kotton #254), so a tenant's
/// verb cannot be handed to it and there is no arm here refusing one.
///
/// The four over pools are the door's own bodies — the invite's is
/// [`mint_invite`], so an invite the door refuses is refused here in the same
/// words. The invite answers in one frame where the door streams: the invite
/// itself (`PairAdvertising`), with the ceremony left running here and its six
/// digits confirmed on sight — what `kvaultd invite` does at the terminal,
/// because the person's device is where the digits are compared. What the
/// terminal prints on its `sas=` line for the landlord to read out is kept
/// instead ([`Shown`]) and answered to `InviteDigits`, which the desktop asks
/// once the person's device asks for the digits: the ceremony's frames come
/// after this answer, and the peer transport carries one frame per request.
/// The ceremony admits blind (`JoinPolicy::BlindOnly`), as at the door: the
/// operator credential cannot admit a device as anything else.
///
/// `key` is the operator key the connection authenticated as: the invite's
/// digits are kept under it, and `InviteDigits` answers with those alone.
pub async fn landlord(ctx: &ControlContext, key: &[u8; 32], request: LandlordVerb) -> UserResponse {
    let peer = &ctx.peer;
    match request {
        LandlordVerb::SetQuota { user_id, quota } => set_quota(peer, &user_id, quota).await,
        LandlordVerb::Tenants => tenants(peer).await,
        LandlordVerb::DropTenant { user_id } => drop_tenant(ctx, &user_id).await,
        LandlordVerb::StandAt { relays } => {
            match crate::reach::stand_at(&peer.runtime, &peer.db, &ctx.device_db, relays).await {
                Ok(()) => UserResponse::Ok,
                Err(message) => UserResponse::Error { message },
            }
        }
        // A vault's join keeps no person's key, so a passphrase to seal one under
        // is refused rather than set aside.
        LandlordVerb::DeviceInvite { passphrase: Some(_), .. } => UserResponse::Error {
            message: "a vault's join keeps no key of a person's, so it takes no passphrase".to_string(),
        },
        LandlordVerb::DeviceInvite {
            user_id,
            ttl_seconds,
            as_name,
            passphrase: None,
        } => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            match invite_window(ttl_seconds, now) {
                Ok(ttl_seconds) => invite_confirmed_on_sight(ctx, key, user_id, ttl_seconds, as_name).await,
                Err(message) => UserResponse::Error { message },
            }
        }
        LandlordVerb::InviteDigits { user_id } => UserResponse::InviteDigits {
            digits: ctx.shown.for_pool(key, &user_id),
        },
    }
}

/// Does this vault already hold someone's identity under `user_id` — a
/// person admitted, whose chain and pool it keeps. Read from the registry,
/// the list `provision_joined_user` reads when a ceremony completes: the name
/// it would refuse to a second identity is exactly the name refused here.
/// A name the landlord has only set a number for (an invite not yet taken)
/// holds nobody, and is minted again on request: nothing here tracks a live
/// invite by name, so a second invite for an unjoined name is minted while
/// the first still stands, and if two identities take the two, the second is
/// refused late, at `provision_joined_user`
/// (`TASK-a-device-is-told-it-admitted-a-vault-that-refused-to-keep-it`).
fn keeps_someone_as(peer: &PeerContext, user_id: &str) -> io::Result<bool> {
    let registry = kotton_device::registry::load_users(&peer.runtime.base_dir().join("system"))
        .map_err(|e| io::Error::other(format!("the vault's list of whom it keeps for does not read: {e:#}")))?;
    Ok(registry.users.iter().any(|u| u.user_id == user_id))
}

/// Mint an invite for `user_id`: the one body both doors run — the terminal's
/// `kvaultd invite` through [`dispatch`], the operator's key through
/// [`landlord`] — so neither can mean something the other does not.
///
/// **An invite admits a new person under a name nobody holds here.** One
/// naming a pool this vault already keeps is refused before anything is
/// minted (`TASK-networking-is-the-drawn-one`, 2026-09-23). Before this, such
/// an invite was minted, and whoever took it ran the whole ceremony — six
/// digits, the transfer, `PairingComplete` on their own device — and was
/// refused only at the vault's save, a different identity under a kept name,
/// with nothing said to the landlord who minted it. The tenant's own devices
/// need no invite: the device that admitted each introduces it to the vault
/// under the identity's signature (`crate::devices`).
/// The refusal is typed, `UserResponse::VaultKeepsAlready`, not a message:
/// `vault invite --me` on the operator's desktop reads it as its done state, a
/// vault that keeps the person's things already (#108). Only this registry
/// says whom the vault keeps for; a guess from its people list disagrees with
/// it once a tenant has withdrawn every device.
///
/// **Every answer is a stream, and a refusal is one that ends after it.** The
/// terminal reads an invite as a stream, until the door closes it
/// (`kotton_ipc::HandlerOutput::into_stream`). A refusal answered as one
/// frame left the door open for a next request the terminal never sends, so
/// `kvaultd invite` waited forever on any refusal it did not name (#112). The
/// type is a stream so no answer here can be otherwise.
///
/// **An invite needs a relay to meet at, and a vault that has none says so.**
/// This is the only place a vault checks: `handle_device_invite` takes the URL
/// checked here rather than reading its own, and refuses nothing about it
/// (`TASK-handle-device-invite-refuses-a-missing-relay-after-both-its-callers-already-did`).
/// Before this check the terminal read only that the ceremony closed
/// (`TASK-kvaultd-invite-at-a-vault-with-no-relay-says-only-that-the-ceremony-closed`).
/// The vault's own answer names the act that tells it where to stand — its
/// operator's desktop, never a file
/// (`TASK-the-desktop-tells-the-vault-which-relays-to-stand-at`).
pub async fn mint_invite(
    ctx: &ControlContext,
    user_id: String,
    ttl_seconds: u64,
    as_name: Option<String>,
) -> io::Result<tokio::sync::mpsc::Receiver<UserResponse>> {
    let peer = &ctx.peer;
    if keeps_someone_as(peer, &user_id)? {
        return Ok(HandlerOutput::Single(UserResponse::VaultKeepsAlready { user_id }).into_stream());
    }
    let relay_url = peer.runtime.reachability().nat().relay_url;
    if relay_url.is_empty() {
        return Ok(HandlerOutput::Single(UserResponse::Error {
            message: NO_RELAY.to_string(),
        })
        .into_stream());
    }
    let users: Arc<dyn kotton_device::users::residency::Residency> = Arc::new(peer.pools.clone());
    kotton_device::users::pairing::handle_device_invite(
        Arc::clone(&peer.runtime),
        relay_url,
        users,
        Arc::clone(&peer.db),
        Arc::clone(&ctx.device_db),
        Arc::clone(&ctx.sessions),
        Arc::clone(&ctx.pending_confirms),
        user_id,
        ttl_seconds,
        as_name,
        JoinPolicy::BlindOnly,
        // A vault stands as itself: it announces its own key, and the invite's reservation
        // presents the key held under the vault's own name, whichever tenant the invite is for.
        kotton_peer::relay_keys::StandsAs::Node,
        // Nothing a vault's join keeps is sealed under a passphrase.
        None,
    )
    .await
}

async fn invite_confirmed_on_sight(
    ctx: &ControlContext,
    key: &[u8; 32],
    user_id: String,
    ttl_seconds: u64,
    as_name: Option<String>,
) -> UserResponse {
    let pool = user_id.clone();
    match mint_invite(ctx, user_id, ttl_seconds, as_name).await {
        // A refusal is the first frame of a stream that then ends, and the
        // ceremony read after it ends at once.
        Ok(mut rx) => {
            let first = rx.recv().await;
            tokio::spawn(confirmed_on_sight(rx, Arc::clone(&ctx.pending_confirms), ctx.shown.clone(), *key, pool));
            first.unwrap_or_else(|| UserResponse::Error {
                message: "the vault ended the invite before minting it".to_string(),
            })
        }
        Err(e) => UserResponse::Error {
            message: e.to_string(),
        },
    }
}

/// The rest of an operator's invite, after its first frame: its six digits
/// kept for the desktop of the operator key that minted it (`minted_by`) to
/// read while the ceremony waits, and
/// confirmed on sight; forgotten when it ends, however it ends.
///
/// **The ceremony ends when the door's stream ends, never at a frame named
/// here** (#140). The one frame this reads is `PairShowCode`; it decides
/// nothing about which frame is last, so it keeps no list of results and no
/// arm for the frames it passes by. Which frame is last is the door's to say
/// by ending the stream (#112, #122), as `kvaultd invite`'s `admitted` and
/// `kvaultd join`'s `joined` read it. The invite ceremony's stream does end
/// after its result: `kotton_device::users::pairing::handle_device_invite`'s
/// spawned task owns its only sender and the one clone inside its
/// `StreamingConfirmer` (which `run_enroll_join_relayed` borrows as a
/// `&dyn SasConfirmer`), and the result is that task's last send. A refusal
/// at the door ends its stream after its one frame (`mint_invite`).
async fn confirmed_on_sight(
    mut rx: tokio::sync::mpsc::Receiver<UserResponse>,
    pending: PendingConfirms,
    shown: Shown,
    minted_by: [u8; 32],
    pool: String,
) {
    let mut showing: Vec<String> = Vec::new();
    while let Some(frame) = rx.recv().await {
        if let UserResponse::PairShowCode { token, sas, .. } = frame {
            let token = token.expose().to_owned();
            shown.show(&token, &minted_by, &pool, sas);
            showing.push(token.clone());
            let _ = kotton_peer::daemon::nodes::confirm_code(&pending, token, true).await;
        }
    }
    for token in showing {
        shown.forget(&token);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// **The vault's door admits its own uid and root, and no other**: another
    /// uid and a caller the kernel did not name are refused at accept.
    #[cfg(unix)]
    #[test]
    fn the_door_admits_its_own_uid_and_root_and_no_other() {
        use kotton_ipc::{Caller, OsUserId};
        let me = kotton_ipc::own_uid();
        let at = |uid| Caller { user: OsUserId::Uid(uid), pid: Some(1), gid: None };
        let other = (1..=2).map(|d| me.wrapping_add(d)).find(|u| *u != 0).unwrap();
        assert_eq!(ADMITS, PeerUsers::OwnUserOrRoot);
        assert!(ADMITS.require(&at(me)).is_ok());
        assert!(ADMITS.require(&at(0)).is_ok(), "root is refused");
        let refused = ADMITS.require(&at(other)).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
        assert!(ADMITS.require(&kotton_ipc::Caller::anonymous()).is_err(), "an unnamed caller was admitted");
    }

    /// **An operator's invite keeps its six digits for the operator's desktop
    /// while its ceremony waits, and forgets them when it ends.** Nobody
    /// stands at a vault to read a `sas=` line, so the digits the person
    /// admitting the invite is asked for are read at the desktop
    /// (`InviteDigits`): kept under the key that minted the invite and the
    /// invite's pool, and gone with the ceremony, whether it completed or
    /// failed.
    #[tokio::test]
    async fn an_operators_invite_keeps_its_digits_while_its_ceremony_waits() {
        const A: [u8; 32] = [0xA; 32];
        let shown = Shown::default();
        let pending: PendingConfirms = Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new()));
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let ceremony = tokio::spawn(confirmed_on_sight(rx, pending, shown.clone(), A, "sam".into()));
        assert!(shown.for_pool(&A, "sam").is_empty(), "nothing is shown before a device dials");
        tx.send(UserResponse::PairShowCode { token: kotton_wire::ipc::SecretText::new("t"), sas: 47_291, peer_label: None }).await.unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while shown.for_pool(&A, "sam").is_empty() {
            assert!(std::time::Instant::now() < deadline, "the digits were never kept");
            tokio::task::yield_now().await;
        }
        assert_eq!(shown.for_pool(&A, "sam"), vec![47_291]);
        assert!(shown.for_pool(&A, "alice").is_empty(), "kept under the invite's pool alone");
        tx.send(UserResponse::PairFailed { reason: "the digits did not match".into() }).await.unwrap();
        // The ceremony's task sends its result and ends, and its sender with it.
        drop(tx);
        ceremony.await.expect("the watch ends with the ceremony");
        assert!(shown.for_pool(&A, "sam").is_empty(), "the digits outlived their ceremony");
    }

    /// The digits of a ceremony the watch is fed, kept under `A` for `sam`
    /// once its one `PairShowCode` is read.
    async fn shown_once_read(shown: &Shown, tx: &tokio::sync::mpsc::Sender<UserResponse>) {
        tx.send(UserResponse::PairShowCode { token: kotton_wire::ipc::SecretText::new("t"), sas: 47_291, peer_label: None }).await.unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while shown.for_pool(&[0xA; 32], "sam").is_empty() {
            assert!(std::time::Instant::now() < deadline, "the digits were never kept");
            tokio::task::yield_now().await;
        }
    }

    /// **An operator's invite forgets its digits when its ceremony's stream
    /// ends on a frame the watch does not name** (#140). The watch reads
    /// `PairShowCode` and nothing else; the last frame here is `VaultFull`,
    /// standing for one a later release adds (as #122's and #141's tests use
    /// it), after the confirmation's `PairAwaitingPeer` and `PairTransferring`.
    /// No result is sent: the stream's end is the ceremony's end.
    #[tokio::test]
    async fn an_operators_invite_forgets_its_digits_when_its_stream_ends_on_a_frame_it_does_not_name() {
        const A: [u8; 32] = [0xA; 32];
        let shown = Shown::default();
        let pending: PendingConfirms = Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new()));
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        let ceremony = tokio::spawn(confirmed_on_sight(rx, pending, shown.clone(), A, "sam".into()));
        shown_once_read(&shown, &tx).await;
        for frame in [
            UserResponse::PairAwaitingPeer,
            UserResponse::PairTransferring,
            UserResponse::VaultFull { held: 1, quota: 1 },
        ] {
            tx.send(frame).await.unwrap();
        }
        drop(tx);
        tokio::time::timeout(std::time::Duration::from_secs(5), ceremony)
            .await
            .expect("the watch did not end with its stream")
            .expect("the watch ends with the ceremony");
        assert!(shown.for_pool(&A, "sam").is_empty(), "the digits outlived their ceremony's stream");
    }

    /// **The watch ends where the door ends the stream, not at a frame it
    /// names** (#140). A result followed by nothing, the stream still open, is
    /// not yet the end: the door has not said it. The digits are forgotten
    /// when the stream ends.
    #[tokio::test]
    async fn an_operators_invite_ends_where_its_stream_ends_and_not_at_a_result() {
        const A: [u8; 32] = [0xA; 32];
        let shown = Shown::default();
        let pending: PendingConfirms = Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new()));
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        let mut ceremony = tokio::spawn(confirmed_on_sight(rx, pending, shown.clone(), A, "sam".into()));
        shown_once_read(&shown, &tx).await;
        tx.send(UserResponse::PairFailed { reason: "the digits did not match".into() }).await.unwrap();
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(300), &mut ceremony).await.is_err(),
            "the watch ended at a frame it named, before the door ended the stream"
        );
        assert_eq!(shown.for_pool(&A, "sam"), vec![47_291], "the stream has not ended");
        drop(tx);
        tokio::time::timeout(std::time::Duration::from_secs(5), ceremony)
            .await
            .expect("the watch did not end with its stream")
            .expect("the watch ends with the ceremony");
        assert!(shown.for_pool(&A, "sam").is_empty(), "the digits outlived their ceremony's stream");
    }

    /// **One operator key reads none of another's digits.** A vault admits a
    /// set of operator keys; the digits of an invite minted under A are kept
    /// under A, and `InviteDigits` said under B for the same pool answers
    /// none of them, through the landlord's own body — while A, asking the
    /// same, is answered them.
    #[tokio::test]
    async fn one_operator_key_reads_none_of_anothers_invite_digits() {
        const A: [u8; 32] = [0xA; 32];
        const B: [u8; 32] = [0xB; 32];
        let base = crate::instance::tests::a_state_dir();
        let (_door_dir, door) = a_door();
        let secrets: Arc<dyn kotton_sys::secret::SecretsStore + Send + Sync> = Arc::new(kotton_secret::MemorySecrets::new());
        crate::instance::tests::created(base.path()).await;
        let vault = crate::Vault::new_with_base_and_secrets(base.path().to_owned(), door, secrets)
            .await
            .expect("a vault");
        let ctx = &vault.control;
        ctx.shown.show("a-ceremony", &A, "sam", 47_291);
        let digits = |key: [u8; 32]| async move {
            match landlord(ctx, &key, LandlordVerb::InviteDigits { user_id: "sam".into() }).await {
                UserResponse::InviteDigits { digits } => digits,
                other => panic!("InviteDigits answered {other:?}"),
            }
        };
        assert_eq!(digits(A).await, vec![47_291], "the key that minted the invite reads its digits");
        assert!(digits(B).await.is_empty(), "another operator key read the digits of A's invite");
    }

    /// A door this test owns. On Unix, a socket in a directory under `/tmp`
    /// that the test makes and that goes when the guard drops: joined onto
    /// `TMPDIR`, whose length no test sets, the door failed `SUN_LEN` under a
    /// 104-byte one — the serving task died with the error and the test timed
    /// out on "the door is listening" — and every run left its socket behind
    /// (`TASK-three-unit-tests-join-their-socket-onto-tmpdir-by-hand`).
    pub(crate) fn a_door() -> (Option<tempfile::TempDir>, IpcEndpoint) {
        #[cfg(windows)]
        let id = format!("kvaultd-control-{}-{}", std::process::id(), rand_suffix());
        #[cfg(windows)]
        return (None, IpcEndpoint::NamedPipe(id));
        #[cfg(unix)]
        {
            // `0o700` at `mkdir`: the bind uses a socket directory only if it is
            // this user's alone (`kotton_ipc::OsListener::bind`).
            use std::os::unix::fs::PermissionsExt as _;
            let dir = tempfile::Builder::new()
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir_in("/tmp")
                .expect("a directory under /tmp for the door");
            let door = IpcEndpoint::UnixSocket(dir.path().join("control.sock"));
            (Some(dir), door)
        }
    }

    #[cfg(windows)]
    fn rand_suffix() -> u64 {
        use std::time::{SystemTime, UNIX_EPOCH};
        SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64)
    }

    /// **An invite carrying a passphrase is refused by the vault, before anything is
    /// minted**: a vault's join keeps no person's key, so there is nothing to seal
    /// under it, and it is not set aside. The same invite without one reaches the
    /// ceremony.
    #[tokio::test]
    async fn an_invite_carrying_a_passphrase_is_refused_before_anything_is_minted() {
        let base = crate::instance::tests::a_state_dir();
        let (_door_dir, door) = a_door();
        let secrets: Arc<dyn kotton_sys::secret::SecretsStore + Send + Sync> = Arc::new(kotton_secret::MemorySecrets::new());
        crate::instance::tests::created(base.path()).await;
        let vault = crate::Vault::new_with_base_and_secrets(base.path().to_owned(), door, secrets)
            .await
            .expect("a vault");
        let ctx = &vault.control;
        let invite = |passphrase: Option<&str>| LandlordVerb::DeviceInvite {
            user_id: "bob".to_string(),
            ttl_seconds: 60,
            as_name: None,
            passphrase: passphrase.map(kotton_wire::ipc::SecretText::new),
        };
        match landlord(ctx, &[1u8; 32], invite(Some("canyon-orbit-velvet-fish-hospital"))).await {
            UserResponse::Error { message } => assert!(message.contains("takes no passphrase"), "{message}"),
            other => panic!("the vault took an invite carrying a passphrase: {other:?}"),
        }
        let without = landlord(ctx, &[1u8; 32], invite(None)).await;
        assert!(
            !matches!(&without, UserResponse::Error { message } if message.contains("passphrase")),
            "the invite without one was refused for a passphrase: {without:?}"
        );
    }

    /// **An invite naming a pool this vault already keeps is refused at both
    /// doors, before anything is minted** (`TASK-networking-is-the-drawn-one`,
    /// 2026-09-23). The operator's key over the wire and the terminal's
    /// `kvaultd invite` at the door run one body, so both answer the refusal,
    /// in one frame, with no invite in it; at the door that frame ends the
    /// stream (#112). A name nobody holds is not refused
    /// by name: it reaches the ceremony, which a vault with no relay then
    /// refuses for that — so what refuses `alice` is that she is kept, and not
    /// every invite.
    #[tokio::test]
    async fn an_invite_naming_a_kept_pool_is_refused_at_both_doors_before_anything_is_minted() {
        use kotton_device::users::DeviceUsers as _;
        let base = crate::instance::tests::a_state_dir();
        let (_door_dir, door) = a_door();
        let secrets: Arc<dyn kotton_sys::secret::SecretsStore + Send + Sync> = Arc::new(kotton_secret::MemorySecrets::new());
        crate::instance::tests::created(base.path()).await;
        let vault = crate::Vault::new_with_base_and_secrets(base.path().to_owned(), door, secrets)
        .await
        .expect("a vault");
        vault
            .runtime()
            .provision_joined_user("alice", "did:kel:alice")
            .expect("alice is kept here");
        let ctx = &vault.control;
        let invite = |user_id: &str| LandlordVerb::DeviceInvite {
            user_id: user_id.to_string(),
            ttl_seconds: 60,
            as_name: None,
            passphrase: None,
        };

        match landlord(ctx, &[1u8; 32], invite("alice")).await {
            UserResponse::VaultKeepsAlready { user_id } => assert_eq!(user_id, "alice"),
            other => panic!("the operator's key minted an invite naming a kept pool: {other:?}"),
        }
        // At the terminal's door the refusal is the one frame of a stream
        // that then ends (#112): `kvaultd invite` reads until the door closes.
        async fn ended(rx: &mut tokio::sync::mpsc::Receiver<UserResponse>) -> bool {
            matches!(tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv()).await, Ok(None))
        }
        let at_the_door = |user_id: &str| {
            dispatch(
                ctx,
                VaultRequest::DeviceInvite {
                    user_id: user_id.to_string(),
                    ttl_seconds: 60,
                    as_name: None,
                },
            )
        };
        let mut rx = match at_the_door("alice").await {
            Ok(HandlerOutput::Stream(rx)) => rx,
            Ok(HandlerOutput::Single(other)) => panic!("the door answered a stream with one frame: {other:?}"),
            Err(e) => panic!("the door failed rather than refusing: {e}"),
        };
        match rx.recv().await {
            Some(UserResponse::VaultKeepsAlready { user_id }) => assert_eq!(user_id, "alice"),
            other => panic!("the terminal's door minted an invite naming a kept pool: {other:?}"),
        }
        assert!(ended(&mut rx).await, "the door's stream went on after its refusal");
        if ctx.peer.runtime.reachability().nat().relay_url.is_empty() {
            // The other refusal, a vault that stands at no relay, ends its stream too.
            let Ok(HandlerOutput::Stream(mut rx)) = at_the_door("bob").await else {
                panic!("the door answered a stream with one frame");
            };
            assert!(
                matches!(rx.recv().await, Some(UserResponse::Error { ref message }) if message == NO_RELAY),
                "a vault with no relay minted an invite"
            );
            assert!(ended(&mut rx).await, "the door's stream went on after its refusal");
        }

        match landlord(ctx, &[1u8; 32], invite("bob")).await {
            UserResponse::Error { message } => {
                // With no relay, the operator's key is told why in the door's words.
                if ctx.peer.runtime.reachability().nat().relay_url.is_empty() {
                    assert_eq!(message, NO_RELAY);
                }
            }
            // A vault told where to stand mints it: also not refused by name.
            UserResponse::PairAdvertising { .. } => {}
            other => panic!("an invite for a new name answered {other:?}"),
        }
    }

    /// **A handler's `Err` reaches the terminal as a frame carrying its text**
    /// (`TASK-an-ipc-door-answers-a-handlers-error-by-closing-with-nothing-said`).
    /// A join handed a code that is not one fails in `handle_device_join` with
    /// an `Err`, which the door used to answer by closing the stream with
    /// nothing on it — `kvaultd join` then printed only that the vault closed
    /// the ceremony. Over the socket, through the acceptor, as the terminal
    /// reads it: the refusal's own words, then the end of the stream.
    #[tokio::test]
    async fn a_join_the_ceremony_refuses_reaches_the_terminal_in_the_refusals_words() {
        use kotton_ipc::IpcClient;
        let base = crate::instance::tests::a_state_dir();
        let (_door_dir, endpoint) = a_door();
        let secrets: Arc<dyn kotton_sys::secret::SecretsStore + Send + Sync> = Arc::new(kotton_secret::MemorySecrets::new());
        crate::instance::tests::created(base.path()).await;
        let vault = crate::Vault::new_with_base_and_secrets(base.path().to_owned(), endpoint.clone(), secrets)
        .await
        .expect("a vault");
        let door = tokio::spawn(serve(endpoint.clone(), Arc::clone(&vault.control)));

        let mut client = None;
        for _ in 0..100 {
            if let Ok(c) = connect_to_door(&endpoint).await {
                client = Some(IpcClient::<VaultRequest, UserResponse>::from_connection(c));
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let client = client.expect("the door is listening");
        let mut rx = client
            .send_streaming(&VaultRequest::DeviceJoin {
                user_id: "alice".into(),
                code: kotton_wire::ipc::SecretText::new("not-a-code"),
                as_name: None,
            })
            .await
            .expect("the request is sent");

        let within = std::time::Duration::from_secs(10);
        let first = tokio::time::timeout(within, rx.recv())
            .await
            .expect("the door answers");
        match first {
            Some(UserResponse::Error { message }) => {
                assert!(message.contains("invalid connection code"), "{message}")
            }
            Some(other) => panic!("the door answered {other:?}"),
            None => panic!("the door closed the stream with nothing said"),
        }
        let after = tokio::time::timeout(within, rx.recv())
            .await
            .expect("the stream ends");
        assert!(after.is_none(), "a frame followed the refusal: {after:?}");
        door.abort();
    }

    /// A vault of the test's own, told to stand at one relay with its two
    /// admission keys (`keys`) or with none.
    async fn a_vault_standing_at_a_relay(base: &std::path::Path, door: IpcEndpoint, keys: bool) -> crate::Vault {
        let secrets: Arc<dyn kotton_sys::secret::SecretsStore + Send + Sync> = Arc::new(kotton_secret::MemorySecrets::new());
        crate::instance::tests::created(base).await;
        let vault = crate::Vault::new_with_base_and_secrets(base.to_owned(), door, secrets)
        .await
        .expect("a vault");
        let key = |b: u8| kotton_wire::ipc::SecretText::new(kotton_net::rendezvous::AdmissionKey::from_bytes([b; 32]).to_text());
        let stand = kotton_wire::rendezvous::Stand {
            key: hex::encode([5u8; 32]),
            hint: "http://203.0.113.9:7700".into(),
            mine: keys.then(|| key(10)),
            opens: keys.then(|| key(11)),
        };
        let runtime = vault.runtime();
        crate::reach::apply(runtime, &[stand], Some(runtime.reachability().nat())).await;
        vault
    }

    async fn the_doors_node_relay(ctx: &ControlContext) -> UserResponse {
        match dispatch(ctx, VaultRequest::NodeRelay { user_id: String::new() }).await {
            Ok(HandlerOutput::Single(answer)) => answer,
            Ok(HandlerOutput::Stream(_)) => panic!("the door answered `NodeRelay` with a stream"),
            Err(e) => panic!("the door failed `NodeRelay`: {e}"),
        }
    }

    /// **The door says `opens_held` from what the vault holds**: `true`
    /// where its operator's desktop kept and told it a key that opens for the
    /// relay it stands at, `false` where it was told none — so `kvaultd drop`
    /// names the rotation only where one is left. Asked at the door, as the
    /// terminal asks it; no key is in the answer either way.
    #[tokio::test]
    async fn the_door_says_a_key_that_opens_is_held_only_where_one_is() {
        for keys in [true, false] {
            let base = crate::instance::tests::a_state_dir();
            let (_door_dir, door) = a_door();
            let vault = a_vault_standing_at_a_relay(base.path(), door, keys).await;
            match the_doors_node_relay(&vault.control).await {
                UserResponse::NodeRelayResult { relay_url, admission, opens_held, .. } => {
                    assert_eq!(relay_url.as_deref(), Some("http://203.0.113.9:7700"));
                    assert_eq!(opens_held, keys, "the door said opens_held {opens_held} where keys were told: {keys}");
                    assert!(admission.is_none(), "the door handed its terminal a key");
                }
                other => panic!("the door answered `NodeRelay` with {other:?}"),
            }
        }
    }

    /// **Only the door says `true`**: a tenant asking the same vault where it
    /// reserves is handed the key that opens, and no other, and told
    /// `opens_held` `false`.
    #[tokio::test]
    async fn a_tenant_is_told_no_key_that_opens_is_held_where_the_door_says_one_is() {
        let base = crate::instance::tests::a_state_dir();
        let (_door_dir, door) = a_door();
        let vault = a_vault_standing_at_a_relay(base.path(), door, true).await;
        assert!(
            matches!(the_doors_node_relay(&vault.control).await, UserResponse::NodeRelayResult { opens_held: true, .. }),
            "the door does not say the key it holds"
        );
        match crate::peer::where_a_tenant_reserves(vault.runtime()) {
            UserResponse::NodeRelayResult { admission, opens_held, .. } => {
                assert!(!opens_held, "a tenant was told opens_held");
                let admission = admission.expect("the tenant was not handed the key that opens");
                let opens = kotton_net::rendezvous::AdmissionKey::from_bytes([11; 32]).to_text();
                assert_eq!(admission.present.expose(), opens, "the tenant was handed a key that is not the key that opens");
                assert!(admission.offer.is_none(), "the tenant was handed a key to offer on");
            }
            other => panic!("a tenant's `NodeRelay` answered {other:?}"),
        }
    }

    /// **An invite over the wire waits at most a day**, and a window whose
    /// expiry would overflow is refused rather than wrapped
    /// (`TASK-the-landlords-verbs-reach-the-desktop-over-the-wire`).
    #[test]
    fn an_invite_over_the_wire_waits_at_most_a_day() {
        let now = 1_790_000_000;
        assert_eq!(invite_window(120, now), Ok(120));
        assert_eq!(invite_window(INVITE_TTL_SECS, now), Ok(INVITE_TTL_SECS));
        assert!(invite_window(INVITE_TTL_SECS + 1, now).is_err());
        assert!(invite_window(u64::MAX, now).is_err());
        // Within the bound but past any timestamp: refused, never wrapped.
        assert!(invite_window(60, u64::MAX - 1).is_err());
    }

    /// A relay at a loopback address whose channel completes under `sk`, which refuses every
    /// stand with not admitted, inside its channel, and records each stand at a door for
    /// strangers by which of `keys` made its tag (none where it carried no tag, or one under no
    /// key it was told).
    async fn a_relay_reading_whose_key(
        sk: ed25519_dalek::SigningKey,
        keys: Vec<kotton_net::rendezvous::AdmissionKey>,
    ) -> (String, Arc<std::sync::Mutex<Vec<Option<kotton_net::rendezvous::AdmissionKey>>>>) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let stands = Arc::new(std::sync::Mutex::new(Vec::new()));
        let read = Arc::clone(&stands);
        let key = kotton_crypto::x25519::ed25519_priv_to_x25519(&sk);
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let (key, keys, read) = (key.clone(), keys.clone(), Arc::clone(&read));
                tokio::spawn(async move {
                    let Ok(ws) = tokio_tungstenite::accept_async(tcp).await else { return };
                    let mut s = kotton_net::transport::relayed::WsByteStream::new(ws);
                    let mut head = [0u8; 3];
                    if s.read_exact(&mut head).await.is_err() {
                        return;
                    }
                    let mut first = vec![0u8; usize::from(u16::from_be_bytes([head[1], head[2]]))];
                    if s.read_exact(&mut first).await.is_err() {
                        return;
                    }
                    let Ok((mut rc, second)) = kotton_handshake::relay::RelayChannel::answer(&key, head[0], &first) else { return };
                    if s.write_all(&second).await.is_err() || s.flush().await.is_err() {
                        return;
                    }
                    let mut len = [0u8; 2];
                    if s.read_exact(&mut len).await.is_err() {
                        return;
                    }
                    let mut frame = vec![0u8; usize::from(u16::from_be_bytes(len))];
                    if s.read_exact(&mut frame).await.is_err() {
                        return;
                    }
                    let hash = *rc.hash();
                    let Ok(ask) = rc.channel().open(&frame) else { return };
                    if let Ok(stand) = kotton_wire::relay::Stand::decode(&ask) {
                        if stand.for_strangers.admits_strangers() {
                            let under = stand.tag.and_then(|tag| keys.iter().find(|k| k.stand_tag(&hash, &stand.label) == tag).cloned());
                            read.lock().unwrap().push(under);
                        }
                    }
                    if let Ok(sealed) = rc.channel().seal(&kotton_wire::relay::Answer::NotAdmitted.encode()) {
                        let _ = s.write_all(&sealed).await;
                        let _ = s.flush().await;
                    }
                });
            }
        });
        (url, stands)
    }

    /// **A vault's invite presents the vault's relay key.** A vault told to stand at a relay holds
    /// *mine* there under its own name; a key is held there under the name of the tenant an invite
    /// is then minted for. The invite's reservation presents the key held under the vault's own
    /// name, and not the tenant's.
    #[tokio::test]
    async fn a_vaults_invite_presents_the_vaults_relay_key() {
        let key = |b: u8| kotton_net::rendezvous::AdmissionKey::from_bytes([b; 32]);
        let relay_sk = ed25519_dalek::SigningKey::from_bytes(&[73; 32]);
        let relay = relay_sk.verifying_key().to_bytes();
        let (url, stands) = a_relay_reading_whose_key(relay_sk, vec![key(10), key(20)]).await;
        let base = crate::instance::tests::a_state_dir();
        let (_door_dir, door) = a_door();
        let secrets: Arc<dyn kotton_sys::secret::SecretsStore + Send + Sync> = Arc::new(kotton_secret::MemorySecrets::new());
        crate::instance::tests::created(base.path()).await;
        let vault = crate::Vault::new_with_base_and_secrets(base.path().to_owned(), door, secrets).await.expect("a vault");
        let text = |k: kotton_net::rendezvous::AdmissionKey| kotton_wire::ipc::SecretText::new(k.to_text());
        let stand = kotton_wire::rendezvous::Stand { key: hex::encode(relay), hint: url, mine: Some(text(key(10))), opens: Some(text(key(11))) };
        let runtime = vault.runtime();
        crate::reach::apply(runtime, &[stand], Some(runtime.reachability().nat())).await;
        runtime.reachability().relay_keys().hold_as_operator("sam", &relay, None, key(20), None);

        let minted = mint_invite(&vault.control, "sam".into(), 60, None).await;
        assert!(minted.is_err(), "a relay that refuses this vault minted the invite");
        let presented = stands.lock().unwrap().clone();
        assert_eq!(presented.first(), Some(&Some(key(10))), "the invite did not present the vault's key: {:?}", presented.iter().map(|k| k.as_ref().map(|k| k == &key(20))).collect::<Vec<_>>());
    }

    /// **A vault stands under its own key from its start and admits each tenant's devices under
    /// it.** Its listener's one standing is the node's, under the vault's key, admitting from
    /// the set the vault keeps for every tenant; no person stands here. A device of each of two
    /// tenants, once admitted, is answered under the vault's key, and a key no tenant pairs is
    /// asked and closed on.
    #[tokio::test]
    async fn a_vault_stands_under_its_own_key_and_admits_each_tenants_devices_under_it() {
        use kotton_net::transport::{CircuitOffer, DialEnded};
        let base = crate::instance::tests::a_state_dir();
        let (_door_dir, door) = a_door();
        let secrets: Arc<dyn kotton_sys::secret::SecretsStore + Send + Sync> = Arc::new(kotton_secret::MemorySecrets::new());
        crate::instance::tests::created(base.path()).await;
        let vault = Arc::new(crate::Vault::new_with_base_and_secrets(base.path().to_owned(), door, secrets).await.expect("a vault"));
        vault.start_peer_listener_background(0).await.expect("the listener binds");
        let runtime = &vault.peer.runtime;
        let own = runtime.machine_key_bytes();
        assert!(runtime.reachability().people().is_empty(), "a person stands at a vault");
        assert!(runtime.node_is_served(), "the vault's standing has no handler");
        let set = runtime.reachability().set_of(&own).expect("a standing under the vault's own key");
        assert!(Arc::ptr_eq(&set, &runtime.node_set()), "the vault's standing admits from another set");

        let (pats, sams, strangers) = (ed25519_dalek::SigningKey::from_bytes(&[71; 32]), ed25519_dalek::SigningKey::from_bytes(&[72; 32]), ed25519_dalek::SigningKey::from_bytes(&[73; 32]));
        for device in [&pats, &sams] {
            runtime.node_set().write().unwrap().insert(kotton_crypto::ed25519::VerifyingKey::from_bytes(&device.verifying_key().to_bytes()).unwrap());
        }
        let addr = std::net::SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), runtime.peer_listen_addr().expect("bound").port());
        let dial = |device: &ed25519_dalek::SigningKey| {
            let device = device.clone();
            async move {
                kotton_net::transport::quic::connection::dial(addr, &device, &own, &CircuitOffer::default(), None, std::time::Duration::from_secs(5))
                    .await
                    .map(drop)
            }
        };
        for (whose, device) in [("pat's", &pats), ("sam's", &sams)] {
            assert!(dial(device).await.is_ok(), "{whose} device was not admitted under the vault's key");
        }
        assert!(
            matches!(dial(&strangers).await, Err(DialEnded::Answered(kotton_sys::net::TransportError::NotAdmitted))),
            "a key no tenant pairs was admitted"
        );
    }
}
