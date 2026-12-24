// SPDX-License-Identifier: AGPL-3.0-or-later
//! The local IPC door's dispatch, split out of `agent/mod.rs`.
//!
//! **The gate.** Every request passes one gate before its verb runs. On the
//! one-frame path [`handle_request`] reads [`request_entry`] (the scope
//! allow-list, the list rule, the trust floor and the CEK guard); on the
//! streaming path `super::streamed` reads [`stream_entry`] (the list rule
//! and the trust floor). [`stream_entry`] has two other readers: the
//! connection closure in `agent/mod.rs`, for a verb answered in one frame,
//! before it reaches `BrowserFrame` or [`handle_request`]; and
//! `browser_channel`, for the contact ceremonies a browser starts over its
//! sealed channel. [`request_entry`] and [`stream_entry`] both end in
//! [`session_entry`], which reads the session once, refuses a request whose
//! session is missing or does not own the user it names
//! (`UserRequest::requires_session` and `UserRequest::target_user_id`), and
//! answers an [`Entry`]: refused, a [`SessionUser`] to hand the verb, or
//! session-less. The verb is answered by the private `answer_request`, so
//! nothing reaches it around the gate.
//!
//! **Whose database.** A verb's per-user database comes from one of the
//! `user_db_*` functions, each a different claim about whose it is:
//! [`user_db_for_session`] for a session verb, from the gate's [`SessionUser`]
//! alone; [`user_db_named`] (and [`user_db_for_user`], for the browser channel)
//! for a user the daemon itself names, with no fallback; and
//! [`user_db_for_principal`] (and [`user_db_for_compositor`]) for a caller with
//! no user to name, which takes the one loaded principal, refuses when two are
//! loaded, and is called by name.
//!
//! It also provides [`handle_subscribe`] and [`handle_vfs_watch`].
use super::app_host::app_host;
use super::custody_window;
use super::file_host::file_host;
use super::handlers;
use super::message_host::msg_host;
use super::occupant_host::occupant_host;
use super::read_mark_host::read_marks;
use super::{ConnSessionData, UserRequest, UserResponse};
use hex;
use kotton_app::daemon::db::app_registry_db;
use kotton_device::users::DeviceUsers as _;
use kotton_device::DeviceRuntime;
use kotton_ipc::Caller;
use kotton_peer::membership::Membership as _;
use kotton_session::lock_policy;
use kotton_session::service::tokens as sessions;
use sqlx::SqlitePool;
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};

/// Handle a `SubscribeEvents` request by subscribing to the live event bus
/// and forwarding `session_user`'s matching events as
/// `DeviceResponse::EventStream` frames.
///
/// **The stream is the session user's log, live.** The bus is the device's:
/// it carries every identity's events and the device's own. The stream takes
/// from it by the same rule the log does, [`Event::belongs_to`] with
/// `EventScope::User(session_user)`, so it carries exactly what `QueryEvents`
/// would return from that user's database. Another identity's events are not
/// streamed, and neither are device-scoped (unattributed) events: they never
/// land in a user's log, so they do not reach a user's stream either. Before
/// this (#393), the stream filtered only by level and category, and a session
/// on a device holding two identities read the other one's live events.
///
/// Requires an active authenticated session, applied by [`stream_entry`]
/// before this is reached — `SubscribeEvents` is `requires_session`, so an
/// unauthenticated connection is answered `NoActiveSession` there and never
/// arrives here. `session_user` is the user the gate read and handed on, the
/// same session user `QueryEvents` is scoped by; there is no user-less stream.
///
/// [`Event::belongs_to`]: kotton_diag::service::Event::belongs_to
pub(super) async fn handle_subscribe(
    runtime: &Arc<DeviceRuntime>,
    session_user: String,
    category: Option<String>,
    level: Option<String>,
) -> tokio::sync::mpsc::Receiver<UserResponse> {
    use kotton_diag::service::{EventCategory, EventLevel, EventScope};
    use kotton_wire::ipc::EventEntry;
    use std::time::UNIX_EPOCH;
    use tokio::sync::mpsc;

    // Parse optional filters.
    let min_level: Option<EventLevel> = level
        .as_deref()
        .and_then(|s| serde_json::from_str(&format!("\"{s}\"")).ok());
    let filter_cat: Option<EventCategory> = category
        .as_deref()
        .and_then(|s| serde_json::from_str(&format!("\"{s}\"")).ok());

    let owner = EventScope::User(session_user);
    let mut sub = runtime.event_bus().subscribe();
    let (tx, rx) = mpsc::channel::<UserResponse>(256);

    tokio::spawn(async move {
        let mut counter: u64 = 0;
        loop {
            match sub.recv().await {
                Ok(event) => {
                    // Only the session user's own events: the log's rule.
                    if !event.belongs_to(&owner) {
                        continue;
                    }
                    // Apply level filter.
                    if let Some(min) = min_level {
                        if event.level < min {
                            continue;
                        }
                    }
                    // Apply category filter.
                    if let Some(cat) = filter_cat {
                        if event.category != cat {
                            continue;
                        }
                    }

                    // Convert Event â†’ EventEntry.
                    let ts = event
                        .timestamp
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs() as i64;
                    let level_str = serde_json::to_value(&event.level)
                        .ok()
                        .and_then(|v| v.as_str().map(String::from))
                        .unwrap_or_default();
                    let cat_str = serde_json::to_value(&event.category)
                        .ok()
                        .and_then(|v| v.as_str().map(String::from))
                        .unwrap_or_default();

                    counter += 1;
                    let entry = EventEntry {
                        id: format!("live-{counter}"),
                        timestamp: ts,
                        iso_timestamp: None,
                        level: level_str,
                        category: cat_str,
                        message: event.message.clone(),
                        payload: event.payload.as_ref().map(|v| v.to_string()),
                    };

                    if tx
                        .send(UserResponse::EventStream { event: entry })
                        .await
                        .is_err()
                    {
                        break; // client disconnected
                    }
                }
                Err(_) => {
                    // Bus closed (daemon shutting down).
                    let _ = tx.send(UserResponse::EventStreamEnd).await;
                    break;
                }
            }
        }
    });

    rx
}

/// Handle a [`UserRequest::VfsWatch`] streaming subscription.
///
/// Requires an authenticated session owning `user_id`, applied by
/// [`stream_entry`] before this is reached.  Opens with
/// [`UserResponse::VfsWatchReady`], then streams [`UserResponse::VfsChanged`]
/// frames from the daemon's VFS broadcast channel, filtered to `user_id`'s own
/// tree and then by the caller's optional path prefixes.  Ends with
/// [`UserResponse::VfsWatchEnd`] when the channel closes (daemon shutdown).
///
/// **The first frame is a readiness signal, and it is load-bearing.** Two things
/// have to be true before a change reaches a subscriber: this subscription must
/// be attached to the broadcast channel, and `spawn_fs_watcher`'s thread must
/// have registered its watch over `<base>/users/`. Neither is true when
/// `send_streaming` returns — that call writes the request and returns — so a
/// client that subscribes and immediately writes a file can have the write land
/// before there is anything to catch it. No error is reported and no frame
/// arrives, which is indistinguishable from a quiet filesystem.
/// `VfsWatchReady` is sent once both are true, so a caller waits on the watcher
/// rather than on a clock. If the watcher reports it never registered, the
/// opening frame is [`UserResponse::VfsWatchFailed`] carrying the reason —
/// *not* `VfsWatchEnd`, which means the daemon itself is shutting down and
/// tells a client to stop.
///
/// **The first filter is the load-bearing one.** `spawn_fs_watcher` is one
/// watcher over `<base>/users/`, broadcasting absolute paths to one channel for
/// every resident user, so without it a session for one person is handed which
/// of another person's files changed, and when — not the contents, which are
/// sealed, but a record of someone else's activity, which is what Article VII
/// refuses. `user_id` is compared against the session *and* filters the
/// paths; `a_watcher_is_not_shown_another_users_paths` holds the second.
///
/// A prefix over the path is the narrowing available today, and it is a string
/// comparison standing in for an identity: a VFS change frame does not say
/// whose it is, and a frame that named its user would make this a lookup
/// rather than a guess about a layout.
pub(super) async fn handle_vfs_watch(
    base: &Path,
    user_id: String,
    paths: Vec<String>,
    mut broadcast_rx: tokio::sync::broadcast::Receiver<kotton_sync::engine::VfsChangeFrame>,
    mut fs_watch: tokio::sync::watch::Receiver<kotton_sync::engine::FsWatchState>,
) -> tokio::sync::mpsc::Receiver<UserResponse> {
    use kotton_sync::engine::wait_until_watching;
    use tokio::sync::broadcast::error::RecvError;
    use tokio::sync::mpsc;

    let (tx, rx) = mpsc::channel::<UserResponse>(64);
    let user_root = base.join("users").join(&user_id);

    tokio::spawn(async move {
        // The subscription already exists — `broadcast_rx` was taken before this
        // handler was called, so every change from that instant is buffered for
        // it. What is left to wait on is the watcher thread's registration.
        if let Err(reason) = wait_until_watching(&mut fs_watch).await {
            // Nothing will ever arrive. Saying so is the whole point of the
            // frame; a subscriber that waited for `VfsWatchReady` would
            // otherwise wait as long as it used to wait for a change.
            //
            // `VfsWatchFailed`, never `VfsWatchEnd`: the daemon is not going
            // away, only this watch, and the two call for opposite responses
            // from a client. Sending `End` here told `ksyncd` to exit on the
            // exact condition — inotify exhaustion — that its fallback poll
            // exists to survive.
            let _ = tx
                .send(UserResponse::VfsWatchFailed {
                    reason: reason.to_string(),
                })
                .await;
            return;
        }
        if tx.send(UserResponse::VfsWatchReady).await.is_err() {
            return; // client disconnected before the stream began
        }

        loop {
            match broadcast_rx.recv().await {
                Ok((path, kind, ts)) => {
                    let mine = Path::new(&path).starts_with(&user_root);
                    let matches = mine
                        && (paths.is_empty() || paths.iter().any(|p| path.starts_with(p.as_str())));
                    if matches
                        && tx
                            .send(UserResponse::VfsChanged {
                                path,
                                kind,
                                timestamp_secs: ts,
                            })
                            .await
                            .is_err()
                    {
                        break; // client disconnected
                    }
                }
                Err(RecvError::Lagged(_)) => {
                    // Some frames dropped by a slow consumer; continue.
                    continue;
                }
                Err(RecvError::Closed) => {
                    let _ = tx.send(UserResponse::VfsWatchEnd).await;
                    break;
                }
            }
        }
    });

    rx
}

/// The per-user agent database of a user named by the daemon itself: no
/// fallback.
///
/// An empty name is refused rather than read as "no user named": an empty
/// `user_id` was once the wire's spelling of the principal fallback, and a
/// fallback here is how one person's request came to be answered from another
/// person's database (#428). A caller with no user to name says so by calling
/// [`user_db_for_principal`], by name.
pub(super) async fn user_db_named(
    runtime: &DeviceRuntime,
    user_dbs: &crate::db::user_db::UserDbMap,
    base: &Path,
    user_id: &str,
) -> io::Result<Arc<SqlitePool>> {
    if user_id.is_empty() {
        return Err(io::Error::other("no user named for a per-user database"));
    }
    crate::db::user_db::user_agent_db(
        user_dbs,
        base,
        runtime.secrets(),
        user_id,
        &runtime.schema_registry,
    )
    .await
}

/// The database of the user the gate handed a verb that requires a session.
///
/// Every session verb's per-user database is resolved here, from the gate's
/// [`SessionUser`] and nothing else: not a second read of the session, not the
/// request's own `user_id` (which the guard has already held to this user
/// wherever a verb names one), and never [`user_db_for_principal`]'s fallback.
/// It cannot be called without a user, because it takes no `Option`.
pub(super) async fn user_db_for_session(
    runtime: &DeviceRuntime,
    user_dbs: &crate::db::user_db::UserDbMap,
    base: &Path,
    user: &SessionUser,
) -> io::Result<Arc<SqlitePool>> {
    user_db_named(runtime, user_dbs, base, user.as_str()).await
}

/// The database of the daemon's **one loaded principal**, for a caller that has
/// no session user and no user to name; refused when there is not exactly one.
///
/// Under supervision exactly one user is loaded, the process's principal, and
/// this is theirs. With none loaded, or two, it refuses rather than guess
/// ([`UserRegistry::the_one_loaded`](crate::residency::UserRegistry::the_one_loaded),
/// the rule every caller that is not given a user shares): on an unsupervised
/// boot holding two identities, "any loaded user" was whichever one the map
/// yielded first, and a system install or a compositor event landed in that
/// person's database (#432). Nothing that requires a session reaches this:
/// its callers are the session-less system install (`AppInstall` with an
/// empty `user_id`) and the compositor channel ([`user_db_for_compositor`]),
/// and each is named at its call site.
pub(super) async fn user_db_for_principal(
    runtime: &DeviceRuntime,
    users: &crate::residency::UserRegistry,
    user_dbs: &crate::db::user_db::UserDbMap,
    base: &Path,
) -> io::Result<Arc<SqlitePool>> {
    let uid = users.the_one_loaded().ok_or_else(|| match users.count() {
        0 => io::Error::other("no user is loaded on this daemon, so there is no principal to act for"),
        n => io::Error::other(format!(
            "{n} users are loaded on this daemon and this caller names none of them, \
             so it acts for nobody rather than guess whose principal it is"
        )),
    })?;
    user_db_named(runtime, user_dbs, base, &uid).await
}

/// The per-user database for `user_id`, for a caller outside the dispatch table
/// (the browser channel) that already knows which user it is acting for.
pub(super) async fn user_db_for_user(
    ctx: &super::AgentContext,
    user_id: &str,
) -> io::Result<Arc<SqlitePool>> {
    user_db_named(&ctx.runtime, &ctx.user_dbs, ctx.base.as_path(), user_id).await
}

/// [`user_db_for_principal`] for a caller that has no session at all.
///
/// The compositor channel is authorised by possession of a handed descriptor,
/// not by a token naming a user, so there is no session user to hand on. It
/// takes the one loaded principal: the same user the old session-derived path
/// resolved to on any one-user node. With two loaded it refuses, because a
/// compositor cannot know whose screen it is; its records and infer hosts
/// follow the same rule and hand nobody.
///
/// A separate name rather than a bare fallback at the call site, because the
/// two carry different claims: a session verb is answered as the user the gate
/// handed it, and this is saying *this channel cannot name one*.
pub(super) async fn user_db_for_compositor(
    runtime: &DeviceRuntime,
    users: &crate::residency::UserRegistry,
    user_dbs: &crate::db::user_db::UserDbMap,
    base: &Path,
) -> io::Result<Arc<SqlitePool>> {
    user_db_for_principal(runtime, users, user_dbs, base).await
}

/// `WebShellSet`'s refusal while the gateway serves `serving`, another person.
fn web_shell_serves_another(serving: &str) -> UserResponse {
    UserResponse::Error {
        message: format!(
            "the web shell's gateway is running for {serving}; one gateway serves one person \
             at a time, so it was not started or changed for you"
        ),
    }
}

/// The trust-origin floor: `origin(conn) >= required_trust(op)`, over three
/// origins: `Remote`, `Paired` and `Local`.
///
/// `None` for a connection that has not authenticated: there is no origin to
/// compare, and the session guard below is what refuses it. `Authenticate` and
/// `CallerInfo` are exempt because a client must always be able to authenticate
/// and to introspect its own connection.
/// How many messages this person has not read.
///
/// The join is here rather than in the domain because the two halves come from
/// two places: the inbox is a record query through the message host, and the
/// marks are objects in the user's own store. Neither half knows about the
/// other, which is the arrangement that keeps read state out of the message
/// envelope entirely.
async fn unread_count(
    runtime: &DeviceRuntime,
    users: &crate::residency::UserRegistry,
    record_stores: &crate::residency::RecordStores,
    user_id: String,
) -> io::Result<UserResponse> {
    let marks = match read_marks(users, &user_id) {
        Ok(m) => m,
        Err(message) => return Ok(UserResponse::Error { message }),
    };
    let inbox = match kotton_msg::daemon::messages::message_poll_inbox(
        &msg_host(runtime, users, record_stores),
        user_id,
    )
    .await?
    {
        UserResponse::MessageHistory { messages } => messages,
        // An inbox that could not be read is not an inbox of zero. The caller
        // is drawing a badge and must be able to tell "nothing waiting" from
        // "this could not be answered".
        other => return Ok(other),
    };
    match kotton_msg::read_marks::unread_count(&marks, &inbox).await {
        Ok(count) => Ok(UserResponse::MessageUnread { count }),
        Err(e) => Ok(UserResponse::Error {
            message: e.to_string(),
        }),
    }
}

/// Record how far this person has read one conversation.
async fn mark_read(
    users: &crate::residency::UserRegistry,
    user_id: String,
    peer_did: String,
    filed_at: u64,
    message_id: String,
) -> io::Result<UserResponse> {
    let marks = match read_marks(users, &user_id) {
        Ok(m) => m,
        Err(message) => return Ok(UserResponse::Error { message }),
    };
    use kotton_msg::read_marks::ReadMarks as _;
    match marks.mark_read(&peer_did, filed_at, &message_id).await {
        Ok(moved) => Ok(UserResponse::MessageRead { moved }),
        Err(e) => Ok(UserResponse::Error {
            message: e.to_string(),
        }),
    }
}

fn origin_refusal(
    origin: Option<kotton_wire::ConnTrustOrigin>,
    request: &UserRequest,
) -> Option<UserResponse> {
    let origin = origin?;
    let variant = request.variant_name();
    if variant == "Authenticate" || variant == "CallerInfo" {
        return None;
    }
    (origin < request.required_trust()).then_some(UserResponse::NotAllowed)
}

/// The verbs a gateway acting as itself is answered (`khttpd`): to authenticate and
/// say who it is, and to carry a browser's sealed channel both ways. Every frame on it is
/// sealed under a key the gateway never had, so carrying more of them is not authority.
pub(super) const GATEWAY_VERBS: &[&str] = &[
    "Authenticate",
    "CallerInfo",
    "GetActiveSession",
    "BrowserFrame",
    "BrowserOutbound",
];

/// The verbs a carrier acting as itself is answered (`kquicd`): to authenticate and say who
/// it is, and to carry a link's bytes to the peer listener's door.
pub(super) const CARRIER_VERBS: &[&str] = &["Authenticate", "CallerInfo", "GatewayOpen", "GatewayBytes"];

/// The verbs only a carrier is answered: every other principal is refused them.
const CARRIED_VERBS: &[&str] = &["GatewayOpen", "GatewayBytes"];

/// Whether [`list_refusal`] passes the verb named `variant` for `principal`.
pub(super) fn answered_by_list(principal: Option<&kotton_wire::ipc::Principal>, variant: &str) -> bool {
    use kotton_wire::ipc::Principal;
    match principal {
        Some(Principal::Gateway) => GATEWAY_VERBS.contains(&variant),
        Some(Principal::Carrier) => CARRIER_VERBS.contains(&variant),
        _ => !CARRIED_VERBS.contains(&variant),
    }
}

/// A gateway and a carrier acting as themselves are each answered the verbs of their own list
/// and no other, and the link verbs are a carrier's alone.
///
/// Binding a principal without this would leave authority sitting there for any handler that
/// forgot to consult it, a convention and not a guarantee; with it there is none to forget.
fn list_refusal(
    principal: Option<&kotton_wire::ipc::Principal>,
    request: &UserRequest,
) -> Option<UserResponse> {
    let variant = request.variant_name();
    if answered_by_list(principal, variant) {
        return None;
    }
    if principal.is_some_and(|p| p.is_held_to_its_list()) {
        tracing::warn!(variant, "a gateway's or a carrier's token asked a verb outside its list");
    }
    Some(UserResponse::NotAllowed)
}

/// The session guard: an authenticated session, and — for a request that names
/// a user — one that owns that user.
fn session_refusal(session_user: Option<&str>, request: &UserRequest) -> Option<UserResponse> {
    if !request.requires_session() {
        return None;
    }
    match session_user {
        None => Some(UserResponse::NoActiveSession),
        Some(uid) => match request.target_user_id() {
            Some(target) if target != uid => Some(UserResponse::NoActiveSession),
            _ => None,
        },
    }
}

/// Both guards, for the streaming path — the one caller that is not
/// [`handle_request`].
///
/// The verbs whose clients read a stream are answered in `super::streamed`,
/// before `handle_request` runs, so they never met its floor.
/// Each carried instead a hand-written approximation, and they were not the
/// same rule: most compared the session's user to the request's, which is a
/// session check with no origin in it, and a `Remote`-origin session satisfies
/// it, so a `Local`-tier verb would be reachable from a `Remote` origin with
/// nothing on the path reading the tier.
///
/// The fix is not a tenth check. It is that both paths read the same three
/// functions, in the same order, so there is no second rule left to drift from
/// the first.
///
/// The list rule is here for the same reason: a gateway's or a carrier's token
/// is `Remote`-origin and a live session, so the floor and the session guard
/// both pass it, and `SubscribeEvents` is `Remote`-tier — a sidecar acting as
/// itself could sit on the node's event bus, which is a description of what the
/// person is doing. The gate gives the rule one home on this path, and the link
/// verbs, streamed here, are a carrier's alone.
pub(super) fn stream_entry(
    sessions: &sessions::SessionMap,
    conn_session: &Mutex<Option<ConnSessionData>>,
    request: &UserRequest,
) -> Entry {
    let (origin, token, principal) = {
        let g = conn_session.lock().unwrap();
        match g.as_ref() {
            Some(s) => (
                Some(s.origin),
                Some(s.token.clone()),
                Some(s.principal.clone()),
            ),
            None => (None, None, None),
        }
    };
    if let Some(refusal) = list_refusal(principal.as_ref(), request) {
        return Entry::Refused(Box::new(refusal));
    }
    if let Some(refusal) = origin_refusal(origin, request) {
        return Entry::Refused(Box::new(refusal));
    }
    session_entry(sessions, token.as_deref(), request)
}

/// The session guard, and the one read of the session, for both paths:
/// [`stream_entry`] and [`request_entry`] each end here.
///
/// The read is kept: a verb that requires a session is handed the user the
/// guard just passed, so no verb reads it a second time and none has a window of
/// its own in which the session has gone. (A stream's driver reads it again, by
/// `streamed::while_live`, only to end the stream.)
fn session_entry(sessions: &sessions::SessionMap, token: Option<&str>, request: &UserRequest) -> Entry {
    let session_user = token.and_then(|tok| sessions::live_user(sessions, tok));
    if let Some(refusal) = session_refusal(session_user.as_deref(), request) {
        return Entry::Refused(Box::new(refusal));
    }
    match session_user {
        Some(user) if request.requires_session() => Entry::Session(SessionUser {
            user,
            // `session_user` is `Some` only for a token that resolved.
            token: token.unwrap_or_default().to_owned(),
        }),
        _ => Entry::Sessionless,
    }
}

/// What the gate answers a request, on either path: the refusal, or what it
/// hands on.
pub(super) enum Entry {
    /// The gate refuses the request; this is its one answer.
    Refused(Box<UserResponse>),
    /// The verb requires a session, and this is its live user: the one the
    /// guard passed, read once.
    Session(SessionUser),
    /// The verb does not require a session; the gate has nothing to hand on.
    Sessionless,
}

/// The live session user the gate read and passed, handed on to the verb.
///
/// Only [`session_entry`] makes one, so a verb holding one holds the user the
/// session guard checked: never a second read, never a name taken from the
/// request, and never "whichever user is loaded". It is what
/// [`user_db_for_session`] takes, and that takes nothing else.
///
/// It also keeps the token the user was read from, so that what the session
/// opened can ask whether that session is still the one it was
/// ([`SessionUser::is_still_live`]): a stream lives only as long as the
/// session that opened it (#397). The token is never handed out and never
/// printed; `Debug` shows the user alone.
#[derive(Clone)]
pub(crate) struct SessionUser {
    user: String,
    token: String,
}

impl std::fmt::Debug for SessionUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("SessionUser").field(&self.user).finish()
    }
}

impl SessionUser {
    pub(super) fn as_str(&self) -> &str {
        &self.user
    }

    pub(super) fn into_string(self) -> String {
        self.user
    }

    /// Whether the session the gate read is still live and still this user's:
    /// the same [`sessions::live_user`] the gate read, so a token revoked
    /// (removed from the map) and a token past its expiry are both `false`,
    /// and there is no second notion of "live" to disagree with the first.
    pub(crate) fn is_still_live(&self, sessions: &sessions::SessionMap) -> bool {
        sessions::live_user(sessions, &self.token).as_deref() == Some(self.user.as_str())
    }
}

/// The gate's user, for a verb that requires a session.
///
/// The gate hands every such verb its user ([`Entry::Session`]) or refuses it,
/// so `None` here is a verb asking for a user the gate did not hand it: an error
/// for the door to frame, never a fallback to another user.
fn handed(session_user: &Option<SessionUser>) -> io::Result<&SessionUser> {
    session_user
        .as_ref()
        .ok_or_else(|| io::Error::other("the gate handed no session user to a verb that requires one"))
}

/// The trust origin `Authenticate` bound to this connection, for a verb whose answer turns on
/// it: a record verb naming a schema kept from apps answers only `Local`
/// (`records::refuse_kept_off_terminal`). The floor ([`origin_refusal`]) reads the same field.
/// A connection with no session has no origin and is taken as the least, `Remote`, so a verb
/// that reached here without one is never answered as the terminal.
fn conn_origin(conn_session: &Mutex<Option<ConnSessionData>>) -> kotton_wire::ConnTrustOrigin {
    conn_session
        .lock()
        .unwrap()
        .as_ref()
        .map(|s| s.origin)
        .unwrap_or(kotton_wire::ConnTrustOrigin::Remote)
}

/// The door's one-frame answer to `request`. The eleven verbs whose clients
/// read a stream never arrive here: `super::streamed` answers them first.
///
/// The gate ([`request_entry`]) reads the session once, and what it passes it
/// hands to the verb: a verb that requires a session is answered as the user
/// the guard checked, never from a second read and never from whichever user
/// happens to be loaded (#428).
pub(super) async fn handle_request(
    ctx: &super::AgentContext,
    request: UserRequest,
    caller: Caller,
    conn_session: Arc<Mutex<Option<ConnSessionData>>>,
) -> io::Result<UserResponse> {
    let session_user = match request_entry(ctx, &request, &conn_session) {
        Entry::Refused(refusal) => return Ok(*refusal),
        Entry::Session(user) => Some(user),
        Entry::Sessionless => None,
    };
    match session_user {
        Some(session) if kind_of(&request).ends_with_its_session() => {
            let watched = session.clone();
            tokio::select! {
                biased;
                answered = answer_request(ctx, request, caller, conn_session, Some(session)) => answered,
                () = session_ended(&ctx.sessions, &watched) => Ok(UserResponse::NoActiveSession),
            }
        }
        // The work runs to its end; only the answer follows the session.
        Some(session) if kind_of(&request).answer_follows_its_session() => {
            let watched = session.clone();
            let answered = answer_request(ctx, request, caller, conn_session, Some(session)).await;
            if watched.is_still_live(&ctx.sessions) {
                answered
            } else {
                Ok(UserResponse::NoActiveSession)
            }
        }
        session_user => answer_request(ctx, request, caller, conn_session, session_user).await,
    }
}

/// Returns once the session the gate passed has ended: read by the gate's own
/// read ([`SessionUser::is_still_live`]) every [`super::streamed::LIVENESS_TICK`], as a
/// stream's session is read while no frame passes (`streamed::while_live`).
///
/// Work begun on a session ends with it. [`handle_request`] races a verb passed on a
/// session against this where [`kind_of`] says it ends with its session, and where the
/// session ends first the verb is dropped at the point it has reached and answered
/// `NoActiveSession`: the session has ended, and the work may have landed. A verb that
/// ends this way writes nothing, or writes once and is safe to say again ([`Kind`]).
async fn session_ended(sessions: &sessions::SessionMap, session: &SessionUser) {
    let mut tick = tokio::time::interval(super::streamed::LIVENESS_TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        if !session.is_still_live(sessions) {
            return;
        }
    }
}

/// What a verb does when the session it was passed on ends while it runs, the
/// answer [`kind_of`] gives for each verb.
///
/// A verb ends with its session only where a cut cannot leave it half done: where it
/// writes nothing, or writes once, in a store call that is one step all the way down
/// (one statement, or one write with no wait in it), with nothing after it, and said
/// again writes the same. A dropped wait does not take back what was already sent, and
/// one call is not one step: a call that writes beside and then renames, writes a
/// row and then a set, or an object and then an index, is more than one. Every other
/// verb runs to its end. A read among them that writes on its way (a fetch on open, a
/// move of settings) answers as its session stands when it returns.
///
/// What is not counted here: a verb that opens a person's database for the first time
/// runs its migrations as it opens it, each in a transaction of its own, and one that was
/// cut is run at the next opening.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    /// The gate hands it no session ([`UserRequest::requires_session`]), so there is
    /// none for it to end with.
    NoSession,
    /// It writes nothing, and ends with its session.
    WritesNothing,
    /// It writes once, in one step, and is safe to say again, with why; it ends with
    /// its session, and its write has landed or it has not.
    WritesOnce(&'static str),
    /// It runs to its end though its session ends, with why.
    RunsToItsEnd(&'static str),
    /// A read that writes on its way, with why: it runs to its end as
    /// [`Kind::RunsToItsEnd`] does, and its answer follows its session. On its return the
    /// session is read again, and where it has ended the answer is `NoActiveSession`.
    /// Only a read is this kind, never a verb that ends its own session.
    ReadRunsToItsEnd(&'static str),
    /// It takes the person's lock: once the lock is given it reads its session again
    /// (`custody_window::Asking`), and one of them, a person's removal, ends the
    /// session itself on its way. It runs to its end.
    TakesTheLock,
}

impl Kind {
    /// Whether the verb ends with its session ([`handle_request`] races it).
    pub(super) fn ends_with_its_session(self) -> bool {
        matches!(self, Kind::WritesNothing | Kind::WritesOnce(_))
    }

    /// Whether the verb runs to its end and its answer follows its session
    /// ([`Kind::ReadRunsToItsEnd`]).
    pub(super) fn answer_follows_its_session(self) -> bool {
        matches!(self, Kind::ReadRunsToItsEnd(_))
    }
}

/// Every verb, classified: one arm each and no other, so a verb added to the wire
/// does not build until it is said here which it is.
macro_rules! kinds {
    ($($verb:ident => $kind:expr,)*) => {
        /// What `request` does when its session ends while it runs ([`Kind`]). This is
        /// the one place a verb is kept from ending with its session.
        pub(super) fn kind_of(request: &UserRequest) -> Kind {
            use Kind::*;
            match request {
                $(UserRequest::$verb { .. } => $kind,)*
            }
        }

        /// Each verb's name with its [`Kind`], as [`kind_of`] answers it.
        #[cfg(test)]
        pub(super) const KINDS: &[(&str, Kind)] = {
            use Kind::*;
            &[$((stringify!($verb), $kind),)*]
        };
    };
}

kinds! {
    CreateUser => NoSession,
    AddRecoveryPhrase => TakesTheLock,
    LogoutUser => TakesTheLock,
    LoginWithRecoveryKey => NoSession,
    RotateIdentity => TakesTheLock,
    Recover => NoSession,
    ListUsers => NoSession,
    Authenticate => NoSession,
    CallerInfo => NoSession,
    GetActiveSession => NoSession,
    LockSession => NoSession,
    ReadFile => ReadRunsToItsEnd("fetches on open: a content pack this device does not keep is fetched, kept on the shelf, then read"),
    WriteFile => RunsToItsEnd("a whole write puts its object beside its name, then renames it over it; a streamed one writes its packs, then commits them"),
    ListFiles => WritesNothing,
    DeleteFile => RunsToItsEnd("writes the pack's tombstones, then removes the loose object: two writes, which said again finish"),
    ListConflicts => WritesNothing,
    ResolveConflict => RunsToItsEnd("reads the kept side, writes it, then commits the manifest"),
    PurgeFile => RunsToItsEnd("deletes the file, then purges it from each snapshot"),
    BrowserFrame => WritesNothing,
    GatewayEnroll => WritesNothing,
    DeviceAdmit => WritesNothing,
    DeviceInvite => NoSession,
    SetQuota => WritesNothing,
    Tenants => WritesNothing,
    DropTenant => WritesNothing,
    StandAt => WritesNothing,
    InviteDigits => WritesNothing,
    OperatorMint => RunsToItsEnd("mints a new key each time it is said"),
    OperatorMints => WritesNothing,
    OperatorHeld => WritesNothing,
    OperatorForget => RunsToItsEnd("drops the credential from each place it is kept"),
    OperatorEnrol => RunsToItsEnd("keeps the credential, then tells its instance and keeps what it answered"),
    OperatorEnrolLines => RunsToItsEnd("keeps each credential, then tells each instance and keeps what it answered"),
    AsOperator => RunsToItsEnd("asks the instance to change, then keeps what changed here"),
    ReadSealed => ReadRunsToItsEnd("on the device's own mount, fetches on open: a pack it does not keep is fetched, kept on the shelf, then read"),
    RecoveryFetch => WritesNothing,
    RecoveryStore => WritesNothing,
    BrowserOutbound => WritesNothing,
    GatewayOpen => WritesNothing,
    GatewayBytes => WritesNothing,
    HoldDoors => WritesNothing,
    TakeDeliveries => WritesNothing,
    CarryFrame => WritesNothing,
    TenantDevice => WritesNothing,
    TenantDriveMake => WritesNothing,
    TenantDrives => WritesNothing,
    TenantDriveName => WritesNothing,
    TenantDriveRetire => WritesNothing,
    TenantDriveHold => WritesNothing,
    TenantDriveLetGo => WritesNothing,
    DriveCreate => RunsToItsEnd("holds the drive's mount across its writes and lets it go at the end"),
    DriveList => ReadRunsToItsEnd("asks each vault the drives it holds and keeps what it answered, and may move this device's pin settings first"),
    DriveShow => ReadRunsToItsEnd("asks each vault the drives it holds and keeps what it answered, and may move this device's pin settings first"),
    DriveMove => RunsToItsEnd("holds the drive's mount across its writes and lets it go at the end"),
    PinSet => RunsToItsEnd("migrates the pins, writes this one, then claims what it keeps"),
    PinList => ReadRunsToItsEnd("may move this device's pin settings from the drive: writes each row here, then withdraws its record"),
    Status => ReadRunsToItsEnd("may move this device's pin settings from the drive: writes each row here, then withdraws its record"),
    ListSealed => WritesNothing,
    WriteSealed => RunsToItsEnd("writes the sealed object beside its name, then renames it over it"),
    RemoteAdd => RunsToItsEnd("keeps the remote's credentials, makes its directory, then adds the remote"),
    RemoteRemove => RunsToItsEnd("forgets the remote's credentials, then removes the remote"),
    RemoteList => WritesNothing,
    RemoteCacheClear => WritesNothing,
    RemoteCredentialsSet => WritesOnce("one keychain entry, set in place; said again it sets the same"),
    StorageReload => RunsToItsEnd("rebuilds the person's mounts and puts them in place of the old"),
    SyncMount => RunsToItsEnd("may open the drive's remote, then pushes and pulls object by object"),
    PairNodeEphemeral => RunsToItsEnd("writes a new session row each time it is said"),
    DeviceAdd => WritesNothing,
    DeviceJoin => NoSession,
    PairConfirmCode => NoSession,
    DeviceName => NoSession,
    NodeList => WritesNothing,
    NodeRelay => WritesNothing,
    Introduce => WritesNothing,
    VaultCapacity => WritesNothing,
    NodeRevoke => RunsToItsEnd("withdraws the device's drives, then revokes the device"),
    PeerAdd => RunsToItsEnd("writes the peer's row, then its key into the set"),
    GetNodeIdentity => NoSession,
    SyncConfigure => WritesOnce("one upsert after a read; said again it writes the same row"),
    SyncRuleList => WritesNothing,
    SyncRuleRemove => WritesOnce("one delete; said again it deletes nothing more"),
    SyncDrives => RunsToItsEnd("enters a sync job, then starts it"),
    SyncAwait => WritesNothing,
    MountPath => WritesOnce("one upsert; said again it writes the same row"),
    MountList => WritesNothing,
    MountEvict => WritesOnce("one delete; said again it deletes nothing more"),
    SessionList => WritesNothing,
    SessionEnd => RunsToItsEnd("revokes the session's row, then takes it out of the live set"),
    RendezvousSet => RunsToItsEnd("writes the relay it names, then reconfigures the network to it"),
    RelayStand => RunsToItsEnd("writes the relay and keeps the invite's keys, then reconfigures the network"),
    RendezvousStatus => WritesNothing,
    ConfigStatus => WritesNothing,
    ModelAdd => RunsToItsEnd("creates its schema's table, then inserts the model's record under a new id"),
    ModelWeights => RunsToItsEnd("writes the weights chunk by chunk, then commits the object"),
    ModelList => WritesNothing,
    ModelRemove => RunsToItsEnd("removes the model's record, then its weights"),
    ModelUse => RunsToItsEnd("inserts a record of the model in use under a new id"),
    InferenceSet => WritesOnce("one setting, insert or replace; said again it writes the same"),
    LocalDoor => RunsToItsEnd("chooses the door on the running node, then keeps the answer as a setting"),
    QuicGatewaySet => RunsToItsEnd("writes each setting it names as a key of its own"),
    QuicGatewayStatus => WritesNothing,
    WebShellSet => RunsToItsEnd("writes each setting it names as a key of its own, then starts the shell's server"),
    WebShellStatus => WritesNothing,
    WebShellPair => WritesNothing,
    BrowserDeviceList => WritesNothing,
    BrowserDeviceRevoke => RunsToItsEnd("revokes the browser, then ends its sessions and its channels"),
    RecordInsert => RunsToItsEnd("writes the record, then the app's quota counters"),
    RecordQuery => WritesNothing,
    RecordSearch => WritesNothing,
    RecordDelete => RunsToItsEnd("removes the record, then the app's quota counters"),
    RecordOpen => WritesNothing,
    Import => RunsToItsEnd("declares the calendar's schema, then writes its events"),
    SchemaList => WritesNothing,
    SchemaRegister => RunsToItsEnd("registers the schema, then keeps it"),
    SchemaGet => WritesNothing,
    SchemaGrantList => WritesNothing,
    SchemaGrantSet => WritesOnce("one upsert; said again it writes the same row"),
    SchemaGrantRevoke => WritesOnce("one delete; said again it deletes nothing more"),
    SchemaQuotaSet => WritesOnce("one upsert; said again it writes the same row"),
    RegisterHandler => WritesOnce("one upsert after a count; said again it touches only the row's time and keeps the default"),
    UnregisterHandler => RunsToItsEnd("removes the handler, then names another the default"),
    GetHandlerFor => WritesNothing,
    ListHandlers => WritesNothing,
    SetDefaultHandler => RunsToItsEnd("clears the default, then names the new one"),
    AppInstall => RunsToItsEnd("writes the app's files, its row, its handlers and its grants"),
    AppGrants => WritesNothing,
    AppInstallPreview => WritesNothing,
    AppUninstall => RunsToItsEnd("stops the app, then removes its row, its files, its handlers and its grants"),
    AppVerify => WritesNothing,
    ExtensionInstall => RunsToItsEnd("writes the extension's files, its row and its grant"),
    ExtensionList => WritesNothing,
    ExtensionRemove => RunsToItsEnd("removes the extension's grants, its row and its files"),
    AppList => WritesNothing,
    AppRegisterBundle => WritesOnce("one insert or replace; said again it writes the same row"),
    AppGetBundlePath => WritesNothing,
    AppLaunch => RunsToItsEnd("starts an instance and enters it among the live ones, and the app writes through its host"),
    AppMessage => RunsToItsEnd("takes the instance out of the live ones and puts it back, and the app writes through its host"),
    AppGetRole => WritesNothing,
    AppSetRole => WritesOnce("one insert or replace after a read; said again it writes the same row"),
    TrustAdd => WritesOnce("one insert or ignore; said again it finds its row there and leaves it"),
    TrustRemove => WritesOnce("one delete; said again it deletes nothing more"),
    TrustList => WritesNothing,
    GrantRevoke => WritesOnce("one insert or ignore; said again it finds its row there and leaves it"),
    GrantImport => WritesOnce("one insert or replace after its reads; said again it writes the same row"),
    OrgNew => RunsToItsEnd("keeps the org's key, then its row"),
    OrgShow => WritesNothing,
    OrgList => WritesNothing,
    OrgGrantIssue => RunsToItsEnd("mints a grant with a new id each time it is said"),
    OrgGrantList => WritesNothing,
    OrgMemberRemove => RunsToItsEnd("revokes each of the member's grants, then forgets them"),
    OrgRootCreate => RunsToItsEnd("records the root, then the org's delegation on it"),
    OrgRootInvite => RunsToItsEnd("records the member, then their grant"),
    OrgFrostNew => RunsToItsEnd("keeps the key share, the org's signing row, then the org's row"),
    OrgFrostJoin => RunsToItsEnd("keeps the key share, then the org's row"),
    OrgFrostSignBegin => RunsToItsEnd("begins a signing with a new id each time it is said"),
    OrgFrostSignContribute => WritesNothing,
    OrgFrostSignFinalize => RunsToItsEnd("records the member's grant, then marks the signing done"),
    QueryEvents => WritesNothing,
    VerifyEventLog => WritesNothing,
    SubscribeEvents => WritesNothing,
    VfsWatch => WritesNothing,
    DaemonSidecars => WritesNothing,
    IpcSessions => WritesNothing,
    VfsReport => WritesOnce("replaces the set of connected peers in memory with no wait in it; said again it writes the same"),
    SyncStatus => WritesNothing,
    NetworkStatus => WritesNothing,
    ReachStatus => WritesNothing,
    DaemonStatus => WritesNothing,
    SetLockPolicy => TakesTheLock,
    GetLockPolicy => WritesNothing,
    UnlockWithPin => NoSession,
    GetUnlockMethods => NoSession,
    GetUnlockState => NoSession,
    LockCustody => TakesTheLock,
    BindDeviceHardware => TakesTheLock,
    ContactAdd => RunsToItsEnd("writes the contact as a member through the drive's layers"),
    ContactPairStart => WritesNothing,
    ContactPairJoin => WritesNothing,
    ContactList => WritesNothing,
    ConfirmMnemonic => WritesOnce("one file rewritten with no wait in it; said again it writes the same"),
    GetRecoveryStatus => WritesNothing,
    GetKeyHealth => WritesNothing,
    MessageSend => RunsToItsEnd("files the message, then hands it on"),
    MessageChannelSend => RunsToItsEnd("files the message, then hands it to each member"),
    MessageChannelCreate => RunsToItsEnd("inserts the channel's key grant as a record under a new id"),
    MessageChannelGrantKey => RunsToItsEnd("rotates the channel's members, then writes the member's grant"),
    MessageChannelRemoveMember => RunsToItsEnd("rotates the channel's key and hands it to each member left"),
    MessageChannelLeave => RunsToItsEnd("files the leave, hands it on, then drops the message and the grants"),
    MessageChannelHistory => WritesNothing,
    MessagePollInbox => WritesNothing,
    MessageDeliveries => WritesNothing,
    MessageUnreadCount => WritesNothing,
    MessageMarkRead => RunsToItsEnd("moves the read mark in the person's tree, through the drive's layers"),
    MessageDecryptDm => WritesNothing,
    MessageDecryptChannel => WritesNothing,
    WindowOpened => RunsToItsEnd("writes the window into the registry, then announces it to those watching"),
    WindowClosed => RunsToItsEnd("takes the window out of the registry, then announces it to those watching"),
    WindowList => WritesNothing,
    SyncAvailable => WritesNothing,
    RecordSyncAvailable => WritesNothing,
}

/// The gate [`handle_request`] reads: the trust floor and scope, the CEK guard,
/// and the session guard, which reads the session once ([`session_entry`]).
fn request_entry(
    ctx: &super::AgentContext,
    request: &UserRequest,
    conn_session: &Mutex<Option<ConnSessionData>>,
) -> Entry {
    let super::AgentContext {
        sessions,
        ipc_sessions,
        ..
    } = ctx;
    // â”€â”€ Scope guard â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
    // If the connection authenticated with a non-empty scope allow-list,
    // reject any request whose variant is not in that list.
    // `Authenticate` and `CallerInfo` are always permitted (a client must be
    // able to authenticate; gateways may need CallerInfo to introspect).
    {
        // Trust-origin floor + least-privilege scope (no denylist, and no
        // forgeable `explicitly_scoped` carve-out).
        let (origin, scope, principal) = {
            let g = conn_session.lock().unwrap();
            match g.as_ref() {
                Some(s) => (Some(s.origin), s.scope.clone(), Some(s.principal.clone())),
                None => (None, None, None),
            }
        };

        // A gateway's and a carrier's own tokens are answered the verbs of
        // their own lists and no other, and the link verbs are a carrier's
        // alone ([`list_refusal`]). With the rule here there is no ambient
        // authority left for a handler to forget about.
        if let Some(refusal) = list_refusal(principal.as_ref(), request) {
            return Entry::Refused(Box::new(refusal));
        }

        if let Some(origin) = origin {
            let variant = request.variant_name();
            // A client must always be able to authenticate / introspect itself.
            if variant != "Authenticate" && variant != "CallerInfo" {
                // The floor: `origin(conn) >= required_trust(op)`. Origin is bound at
                // Authenticate from the credential, so a Remote (gateway) connection
                // can never reach a Local-tier op even if it names the op in its own
                // scope. This runs on origin, not scope-presence, so a
                // gateway with no declared scope is floored too (the old denylist was
                // gated on scope presence and silently skipped for scope-less gateways).
                //
                // It is an ordering comparison rather than an equality, which is
                // what lets `Paired` sit between the two without touching this
                // line: a browser clears the contact-pairing verbs and is
                // still floored out of everything `Local`.
                // Trust-origin floor: a Remote conn reaching for a
                // Local-tier op. Distinct from a scope miss — no scope re-opens it.
                // Read through `origin_refusal` so the streaming path, which
                // cannot reach this function, applies the identical rule.
                if let Some(refusal) = origin_refusal(Some(origin), request) {
                    return Entry::Refused(Box::new(refusal));
                }
                // Least-privilege scope allow-list, on top (unchanged semantics).
                if let Some(ref allowed) = scope {
                    if !allowed.is_empty() && !allowed.iter().any(|a| a == variant) {
                        return Entry::Refused(Box::new(UserResponse::NotInScope));
                    }
                }
            }
        }
    }

    // â”€â”€ NoCek guard â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
    // Blind relay nodes (paired via PairingPayload::BlindRelay) have no CEK.
    // Reject requests that require decryption before the auth guard so the
    // error is clear and does not disclose auth state.
    {
        let cek_available = conn_session
            .lock()
            .unwrap()
            .as_ref()
            .map(|s| s.cek_available)
            .unwrap_or(true); // if not yet authenticated, let auth guard handle it
        if !cek_available {
            let requires_cek = matches!(
                request,
                UserRequest::ReadFile { .. }
                    | UserRequest::WriteFile { .. }
                    | UserRequest::RecordInsert { .. }
                    | UserRequest::RecordQuery { .. }
                    | UserRequest::RecordSearch { .. }
                    | UserRequest::RecordOpen { .. }
                    | UserRequest::RecordDelete { .. }
                    // A model is a sealed object and a sealed record. A
                    // blind relay holds neither key and must refuse rather
                    // than half-perform: a keyless node never runs a model
                    // and has no business holding one.
                    | UserRequest::ModelAdd { .. }
                    | UserRequest::ModelWeights { .. }
                    | UserRequest::ModelList { .. }
                    | UserRequest::ModelRemove { .. }
                    | UserRequest::ModelUse { .. }
                    // Import writes sealed records, so it needs the key that
                    // seals them. A blind relay must refuse it rather than
                    // half-perform it.
                    | UserRequest::Import { .. }
            );
            if requires_cek {
                return Entry::Refused(Box::new(UserResponse::Error {
                    message: "NoCek: this node has no content encryption key \u{2014} \
                              it was paired as a blind relay and cannot decrypt user data"
                        .to_string(),
                }));
            }
        }
    }
    // ── Session guard (positive, default-deny — audit C2) ────────────────────
    // Every request requires an authenticated session on this connection except
    // the explicit pre-auth set (see `UserRequest::requires_session`). Previously
    // this gate fired only for requests whose `target_user_id()` was `Some`, so
    // the entire control plane (SchemaGrantSet, AppSetRole, RendezvousSet, …) —
    // which carries no `user_id` — dispatched with no session at all, even while
    // locked. For a request that *does* name a user, the session must own it.
    //
    // Read once, and what passes is handed on: the user the guard checked is the
    // user the verb is answered as. Two things need it, the guard and any handler
    // whose subject is the caller (every per-user database, and the window verbs,
    // where a client naming its own owner could claim `WindowOwner::System`).
    // Reading it a second time for the handler was #428: a session ending between
    // the reads passed the guard and then reached the handler with no user.
    // Same rule, one implementation, shared with the streaming path.
    let token = conn_session.lock().unwrap().as_ref().map(|s| s.token.clone());
    let entry = session_entry(sessions, token.as_deref(), request);
    if matches!(entry, Entry::Refused(_)) {
        return entry;
    }

    // -- Request-count increment for authenticated sessions -------------------
    if let Some(ref tok) = token {
        if let Some(record) = ipc_sessions.read().unwrap().get(tok) {
            record
                .request_count
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
    entry
}

/// The refusal a door that takes a person's lock gives a name
/// `validate_user_id` refuses, before it takes the lock or reads a file: a
/// person's lock and files are found by their name, so one person has one name
/// and one lock wherever the daemon runs. `None` for a name it accepts. The
/// doors that bring a person onto the device (`DeviceInvite`, `DeviceJoin`)
/// give the same refusal, so no person comes to be here under such a name.
pub(super) fn not_a_user_id(user_id: &str) -> Option<UserResponse> {
    crate::device_users::validate_user_id(user_id)
        .err()
        .map(|e| UserResponse::Error { message: e.to_string() })
}

use custody_window::registered_exactly;

/// The verb's answer, once [`request_entry`] has passed it.
///
/// `session_user` is what the gate handed on: `Some` for every verb that
/// requires a session, `None` for one that does not. Private, so the only way
/// here is through the gate.
async fn answer_request(
    ctx: &super::AgentContext,
    request: UserRequest,
    caller: Caller,
    conn_session: Arc<Mutex<Option<ConnSessionData>>>,
    session_user: Option<SessionUser>,
) -> io::Result<UserResponse> {
    // Destructured rather than referenced field-by-field through the body: this
    // function is 1,700 lines and every one of them already names these
    // bindings. The struct replaces a 22-argument signature (see
    // `AgentContext`); it is not meant to change how the body reads.
    let super::AgentContext {
        runtime,
        infer_proxy,
        endpoint: _,
        users,
        sync_resources,
        record_stores,
        db,
        device_db,
        user_dbs,
        event_log_tasks,
        gates,
        base,
        started_at,
        sessions,
        gateway_tokens,
        principal_sessions,
        stands,
        sync_engine,
        live_instances,
        revoked_sessions,
        sidecar_states,
        ipc_sessions,
        connected_peers,
        surface_proxy,
        window_registry,
        file_reassembly,
        runner: _,
        pending_confirms,
        browser_desks: _,
        browser_channels: _,
        carrier_links: _,
        ceremonies,
        web_shell_setting,
    } = ctx;
    let started_at = *started_at;
    let base = base.as_path();
    let live_instances = Arc::clone(live_instances);
    // Every session verb's per-user database: the gate's user's own, and only
    // that (#428). A verb that does not require a session has no user handed
    // on, and asking for one is `handed`'s error, never another user's data.
    let handed_user = &session_user;
    let session_db = move || async move {
        user_db_for_session(runtime, user_dbs, base, handed(handed_user)?).await
    };
    // Whose asking a person's lock is taken under: the gate's session, read again
    // once the lock is given (`custody_window::Asking`), or none.
    let asking = custody_window::Asking::of(session_user.as_ref(), sessions);
    // What a removal of a person lets go of (`handlers::user::remove_person`).
    let holders = handlers::user::Holders { runtime, users, record_stores, user_dbs, event_log_tasks, sessions, db, gates, ceremonies };
    // Where a case holds a request on a session once the gate has passed it, before its verb.
    #[cfg(test)]
    if let Some(user) = session_user.as_ref() {
        gates.at(custody_window::holds::ANSWERING, user.as_str()).await;
    }

    let request_name = request.variant_name();
    match request {
        // User lifecycle
        UserRequest::CreateUser {
            user_id,
            passphrase,
        } => {
            // The CLI's door names the id and carries no display name: the
            // shell draws its fallbacks for such an identity until Settings
            // sets one.
            handlers::user::create_user(
                runtime,
                users,
                gates,
                user_dbs,
                event_log_tasks,
                base,
                handlers::user::NewIdentity {
                    user_id,
                    passphrase: passphrase.expose().to_owned(),
                    display_name: None,
                },
                sessions,
                stands,
            )
            .await
        }
        UserRequest::AddRecoveryPhrase { user_id } => {
            if let Some(refused) = not_a_user_id(&user_id) {
                return Ok(refused);
            }
            handlers::user::add_recovery_phrase(runtime, gates, &asking, db, user_id).await
        }
        UserRequest::LogoutUser { user_id } => {
            // A person the device's list names exactly is removed whatever the
            // rule says of the name: the door that takes a person off the
            // device takes off whoever is on it. Any other name the rule
            // refuses is refused here, before the lock, and the list is the
            // only file read for it.
            if let Some(refused) = not_a_user_id(&user_id) {
                if !registered_exactly(base, &user_id) {
                    return Ok(refused);
                }
            }
            // The removal, under the person's lock (`handlers::user::remove_person`, the one a
            // recovery's removal of a claim runs). Their lock goes with them, and so, last,
            // does the lock a read of their key and its change of the table share.
            let held = match gates.hold_here(base, &user_id, &asking).await {
                Ok(held) => held,
                Err(refused) => return Ok(refused.answer(&user_id)),
            };
            let result = handlers::user::remove_person(&holders, &held, None).await;
            held.remove();
            // Their peers stopped being admitted when they left: each person's
            // set is their own standing's, and went with it.
            result
        }
        UserRequest::LoginWithRecoveryKey {
            recovery_key,
            device_name,
            user_id,
        } => {
            handlers::user::login_with_recovery_key(
                runtime,
                users,
                gates,
                recovery_key.expose().to_owned(),
                device_name,
                user_id,
                sessions,
            )
            .await
        }
        UserRequest::RotateIdentity {
            user_id,
            recovery_key,
            credential,
        } => {
            if let Some(refused) = not_a_user_id(&user_id) {
                return Ok(refused);
            }
            handlers::user::rotate_identity(
                runtime,
                gates,
                &asking,
                db,
                user_id,
                recovery_key.expose().to_owned(),
                credential.map(|c| c.expose().to_owned()),
            )
            .await
        }
        UserRequest::Recover {
            user_id,
            recovery_key,
            passphrase,
            vault_line,
        } => {
            if let Some(refused) = not_a_user_id(&user_id) {
                return Ok(refused);
            }
            let resp =
                handlers::user::recover(
                    runtime,
                    users,
                    gates,
                    db,
                    stands,
                    sessions,
                    &holders,
                    user_id.clone(),
                    recovery_key.expose().to_owned(),
                    passphrase.expose().to_owned(),
                    vault_line,
                )
                    .await?;
            // A recovery needs no session. Where this connection holds one of the
            // person recovered (opened on a locked claim, with no CEK), the recovery
            // is what put the keys back, so the connection stops being told it has
            // none — the same refresh an unlock does. A session of anyone else's on
            // the connection is left as it is.
            if matches!(resp, UserResponse::Recovered { .. }) {
                if let Some(s) = conn_session
                    .lock()
                    .unwrap()
                    .as_mut()
                    .filter(|s| sessions::live_user(sessions, &s.token).as_deref() == Some(user_id.as_str()))
                {
                    s.cek_available =
                        kotton_peer::daemon::nodes::user_has_cek(&user_id, runtime.secrets());
                }
            }
            Ok(resp)
        }
        UserRequest::ListUsers => handlers::user::list_users(users).await,

        // Session auth
        UserRequest::Authenticate { token, scope } => {
            let token = token.expose().to_owned();
            let uid_opt = sessions::live_user(sessions, &token);
            match uid_opt {
                Some(user_id) => {
                    // A process-scoped bootstrap token authenticates only from
                    // the process it was first presented by. The kernel supplied
                    // `caller.pid` at accept (SO_PEERCRED), so a second process
                    // on this machine that read the token out of the environment
                    // is refused here — the one decision on this socket that
                    // rests on kernel evidence rather than the caller's word
                    // for who it is.
                    // Human sessions and platforms with no peer pid are
                    // unaffected; see `claim_process_pid`.
                    if let sessions::PidClaim::Mismatch { bound, seen } =
                        sessions::claim_process_pid(sessions, &token, caller.pid)
                    {
                        tracing::warn!(
                            bound_pid = bound,
                            caller_pid = seen,
                            "refusing a process-scoped token presented from a different process"
                        );
                        return Ok(UserResponse::NoActiveSession);
                    }
                    // A node can decrypt if it holds a CEK: the bootstrap seed32 OR a
                    // delivered operational CEK (a Full-enrolled device). Blind relays
                    // have neither. (Keying this on seed32 alone wrongly
                    // blocked a Full-joined device from its own data.)
                    let cek_available =
                        kotton_peer::daemon::nodes::user_has_cek(&user_id, runtime.secrets());
                    // Record (or refresh) the per-connection session entry so
                    // `IpcSessions` introspection can report it.
                    {
                        let authenticated_at = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs() as i64)
                            .unwrap_or(0);
                        ipc_sessions.write().unwrap().insert(
                            token.clone(),
                            super::IpcSessionRecord {
                                user_id: user_id.clone(),
                                scope: scope.clone(),
                                authenticated_at,
                                request_count: Arc::new(std::sync::atomic::AtomicU64::new(0)),
                            },
                        );
                    }
                    // The principal comes from the credential, not the
                    // request — a caller-assertable principal would let anything
                    // holding a token name any principal it liked.
                    //
                    // A carrier's token is listed under `Principal::Carrier` when
                    // it is minted, and a browser's session under its browser; a
                    // gateway's own token names no one, and is held to its list.
                    let is_gateway = gateway_tokens.read().unwrap().contains(&token);
                    let principal = principal_sessions
                        .read()
                        .unwrap()
                        .get(&token)
                        .cloned()
                        .unwrap_or(if is_gateway {
                            // A gateway acting as itself: its list, and nothing
                            // else.
                            kotton_wire::ipc::Principal::Gateway
                        } else {
                            kotton_wire::ipc::Principal::LocalOperator
                        });
                    // Origin derives from the principal — a gateway and a
                    // carrier, each acting as itself, are Remote, a browser the
                    // sealed-channel ceremony admitted is Paired, and only a
                    // direct local client is Local. A session's floor is a
                    // property of who its credential says is calling, not of
                    // which map its token is in.
                    let origin = principal.trust_origin();
                    *conn_session.lock().unwrap() = Some(ConnSessionData {
                        token,
                        scope,
                        cek_available,
                        origin,
                        principal,
                        browser_key: None,
                    });
                    Ok(UserResponse::ActiveSession { user_id })
                }
                None => Ok(UserResponse::NoActiveSession),
            }
        }
        UserRequest::CallerInfo => {
            let (has_session, session_user_id) = {
                let token = conn_session
                    .lock()
                    .unwrap()
                    .as_ref()
                    .map(|s| s.token.clone());
                match token {
                    Some(token) => {
                        let uid = sessions::live_user(sessions, &token);
                        (uid.is_some(), uid)
                    }
                    None => (false, None),
                }
            };
            Ok(UserResponse::CallerInfoResponse {
                os_user: caller.user.to_string(),
                has_active_session: has_session,
                session_user_id,
                transport: "ipc".to_owned(),
            })
        }
        UserRequest::GetActiveSession => {
            let token = conn_session
                .lock()
                .unwrap()
                .as_ref()
                .map(|s| s.token.clone());
            match token.and_then(|t| sessions::live_user(sessions, &t)) {
                Some(user_id) => Ok(UserResponse::ActiveSession { user_id }),
                None => Ok(UserResponse::NoActiveSession),
            }
        }
        UserRequest::LockSession => {
            let sess_opt = conn_session.lock().unwrap().take();
            if let Some(sess) = sess_opt {
                sessions.write().unwrap().remove(&sess.token);
                ipc_sessions.write().unwrap().remove(&sess.token);
            }
            Ok(UserResponse::SessionLocked)
        }

        UserRequest::ReadFile {
            user_id,
            path,
            offset,
            length,
        } => {
            kotton_device::users::files::read_file(
                &file_host(runtime, &**sync_resources),
                user_id,
                path,
                offset,
                length,
            )
            .await
        }
        UserRequest::WriteFile {
            user_id,
            path,
            data,
            offset,
            total_size,
            content_hash,
        } => {
            kotton_device::users::files::write_file(
                &file_host(runtime, &**sync_resources),
                user_id,
                path,
                data,
                offset,
                total_size,
                content_hash,
                Some((file_reassembly, None)),
            )
            .await
        }
        UserRequest::ListFiles { user_id, prefix } => {
            kotton_device::users::files::list_files(
                &file_host(runtime, &**sync_resources),
                user_id,
                prefix,
            )
            .await
        }
        UserRequest::DeleteFile { user_id, path } => {
            kotton_device::users::files::delete_file(
                &file_host(runtime, &**sync_resources),
                user_id,
                path,
            )
            .await
        }
        UserRequest::ListConflicts { user_id } => {
            kotton_device::users::files::list_conflicts(
                &file_host(runtime, &**sync_resources),
                user_id,
            )
            .await
        }
        UserRequest::ResolveConflict {
            user_id,
            path,
            keep,
        } => {
            kotton_device::users::files::resolve_conflict(
                &file_host(runtime, &**sync_resources),
                user_id,
                path,
                keep,
            )
            .await
        }
        UserRequest::PurgeFile { user_id, path } => {
            kotton_device::users::files::purge_file(
                &file_host(runtime, &**sync_resources),
                user_id,
                path,
            )
            .await
        }

        // Sealed replication — exhaustiveness arms. The wire contract
        // and trust tier are settled; the handlers land with the sync rewrite, so
        // until then they fail closed rather than falling back to the VFS verbs
        // (which would defeat the point by moving plaintext).
        UserRequest::ReadSealed {
            user_id,
            mount,
            path,
            offset,
            length,
        } => {
            kotton_device::users::files::read_sealed(
                &file_host(runtime, &**sync_resources),
                user_id,
                mount,
                path,
                offset,
                length,
            )
            .await
        }
        UserRequest::ListSealed {
            user_id,
            mount,
            prefix,
        } => {
            kotton_device::users::files::list_sealed(
                &file_host(runtime, &**sync_resources),
                user_id,
                mount,
                prefix,
            )
            .await
        }
        UserRequest::WriteSealed {
            user_id,
            mount,
            path,
            blob,
            domain_id,
            offset,
            total_size,
            content_hash,
        } => {
            // Local path: no shared reassembly (no local chunked-write caller);
            // a complete single chunk only.
            kotton_device::users::files::write_sealed(
                &file_host(runtime, &**sync_resources),
                user_id,
                mount,
                path,
                blob,
                domain_id,
                offset,
                total_size,
                content_hash,
                None,
            )
            .await
        }

        // Remote storage management
        UserRequest::RemoteAdd {
            user_id,
            name,
            backend,
            credentials,
        } => {
            kotton_device::users::files::remote_add(
                db,
                &file_host(runtime, &**sync_resources),
                user_id,
                name,
                backend,
                credentials.map(|c| c.expose().clone()),
            )
            .await
        }
        UserRequest::RemoteRemove { user_id, name } => {
            kotton_device::users::files::remote_remove(
                &file_host(runtime, &**sync_resources),
                user_id,
                name,
            )
            .await
        }
        UserRequest::RemoteList { user_id } => {
            kotton_device::users::files::remote_list(
                &file_host(runtime, &**sync_resources),
                user_id,
            )
            .await
        }
        UserRequest::RemoteCacheClear { user_id, name } => {
            kotton_device::users::files::remote_cache_clear(
                &file_host(runtime, &**sync_resources),
                user_id,
                name,
            )
            .await
        }
        UserRequest::RemoteCredentialsSet {
            user_id,
            name,
            credentials,
        } => {
            kotton_device::users::files::remote_credentials_set(
                &file_host(runtime, &**sync_resources),
                user_id,
                name,
                credentials.expose().clone(),
            )
            .await
        }

        // Sync
        UserRequest::SyncMount {
            user_id,
            mount,
            remote,
            direction,
        } => {
            kotton_device::users::files::sync_mount(
                db,
                &file_host(runtime, &**sync_resources),
                user_id,
                mount,
                remote,
                direction,
            )
            .await
        }

        // -- Peer pairing / network -----------------------------------------------
        UserRequest::PairNodeEphemeral {
            user_id,
            label,
            paths,
            permissions,
            ttl_seconds,
            guest_ephemeral_pubkey,
        } => {
            let user_db = session_db().await?;
            let Some(user_rt) = users.get(&user_id) else {
                return Ok(UserResponse::Error {
                    message: format!("user runtime '{user_id}' is not loaded"),
                });
            };
            kotton_peer::daemon::nodes::pair_node_ephemeral(
                &user_db,
                &crate::agent::sealed_read::DaemonSealedRead { store: &user_rt },
                user_id,
                label,
                paths,
                permissions,
                ttl_seconds,
                guest_ephemeral_pubkey,
                runtime.secrets(),
            )
            .await
        }
        UserRequest::NodeList { user_id } => {
            // The person's set is read for the listing at the machine only: a
            // member with no row is noted to them on their own device, and to no
            // remote asker (`node_list`).
            let resident = users.get(&user_id);
            let members = resident
                .as_ref()
                .filter(|_| conn_origin(&conn_session) == kotton_wire::ConnTrustOrigin::Local)
                .map(|rt| rt.as_ref() as &dyn kotton_peer::membership::MemberStore);
            kotton_peer::daemon::nodes::node_list(db, user_id, members).await
        }
        UserRequest::NodeRelay { .. } => Ok(UserResponse::NodeRelayResult {
            relay_url: Some(runtime.reachability().nat().relay_url).filter(|u| !u.is_empty()),
            relay_key: runtime.reachability().nat().relay_key,
            // Asked on this machine, by a process that presents at no relay.
            admission: None,
            opens_held: false,
        }),
        // A device keeps for itself and meters nothing; the verb is a vault's,
        // asked of the node that is paid by the byte.
        UserRequest::VaultCapacity { .. } => Ok(UserResponse::Error {
            message: "VaultCapacity is a vault's verb; this node is a device".to_string(),
        }),
        // The landlord's verbs at a vault. A device keeps for nobody, so it
        // has no tenants, no quotas and nobody to drop; its person says these
        // to a vault through `AsOperator`, below.
        UserRequest::SetQuota { .. }
        | UserRequest::Tenants
        | UserRequest::DropTenant { .. }
        | UserRequest::StandAt { .. }
        | UserRequest::InviteDigits { .. } => {
            Ok(UserResponse::Error {
                message: format!(
                    "{} is a vault's verb, said to it under its operator credential; this node is a device",
                    request_name
                ),
            })
        }
        // The operator credential, kept and spoken under (`agent::operator`).
        UserRequest::OperatorMint {
            user_id,
            service,
            name,
            rule,
        } => Ok(super::operator::mint(users, &user_id, service, name.as_deref(), rule)),
        UserRequest::OperatorMints { user_id } => Ok(super::operator::mints(users, &user_id)),
        UserRequest::OperatorHeld { user_id, service } => Ok(super::operator::held_of(users, &user_id, service)),
        UserRequest::OperatorForget { user_id, service, name } => {
            Ok(super::operator::forget(runtime, users, &user_id, service, &name).await)
        }
        UserRequest::OperatorEnrol { user_id, credential } => {
            Ok(super::operator::enrol(runtime, users, record_stores, &user_id, credential.expose()).await)
        }
        UserRequest::OperatorEnrolLines { user_id, lines } => {
            Ok(super::operator::enrol_lines(runtime, users, record_stores, &user_id, &lines).await)
        }
        UserRequest::AsOperator { user_id, name, verb } => {
            Ok(super::operator::speak(runtime, users, record_stores, &user_id, &name, verb).await)
        }
        UserRequest::DeviceName { new_name } => {
            handlers::device_config::device_name(device_db, new_name).await
        }
        UserRequest::NodeRevoke { user_id, node_id } => {
            let Some(user_rt) = users.get(&user_id) else {
                return Ok(UserResponse::Error {
                    message: format!("user runtime '{user_id}' is not loaded"),
                });
            };
            // Withdrawn from the person's drives first, then here
            // (`drive_devices::revoke`), on the runtime's own allowlist. A member
            // of the set with no row is in reach of a local asker only.
            let asked = if conn_origin(&conn_session) == kotton_wire::ConnTrustOrigin::Local {
                kotton_peer::daemon::nodes::Asked::Locally
            } else {
                kotton_peer::daemon::nodes::Asked::Remotely
            };
            kotton_device::users::drive_devices::revoke(runtime, user_rt.as_ref(), db, user_id, node_id, asked).await
        }
        UserRequest::PeerAdd {
            user_id,
            label,
            peer_did,
            peer_pubkey_hex,
            peer_addr,
        } => {
            // The person's set, where they stand; the row seeds it when they next do.
            kotton_peer::daemon::nodes::peer_add(
                db,
                &runtime.set_for(&user_id).unwrap_or_default(),
                user_id,
                label,
                peer_did,
                peer_pubkey_hex,
                peer_addr,
            )
            .await
        }
        UserRequest::GetNodeIdentity => {
            // This device, for the person the session names: their device key
            // here, the key a device of theirs pairs. One key, two spellings:
            // the DID is derived from the same public key the
            // `signing_pubkey_hex` beside it carries, so `peer identity` here
            // and `peer list` on the device that paired this one agree. A node
            // that holds people names itself by no key of its own. The verb asks
            // for no session at the gate, so the connection's own is read here.
            let token = conn_session.lock().unwrap().as_ref().map(|s| s.token.clone());
            let Some(person) = token.and_then(|token| sessions::live_user(sessions, &token)) else {
                return Ok(UserResponse::Error {
                    message: "this device is named to a peer by the device key of the person signed in, \
                              and no one is signed in on this connection"
                        .to_string(),
                });
            };
            match runtime.device_public_key(&person) {
                Some(key) => Ok(UserResponse::NodeIdentity {
                    device_did: kotton_crypto::DidKeyMethod::from_public_key(&key).to_string(),
                    signing_pubkey_hex: hex::encode(key.as_bytes()),
                }),
                None => Ok(UserResponse::Error { message: kotton_device::users::NO_DEVICE_KEY.to_string() }),
            }
        }
        // A device's sync rules, each for one of its person's drives
        // (`drive_rules`): the drive record is the machine database's, the
        // rule the person's own.
        UserRequest::SyncConfigure {
            user_id,
            drive,
            direction,
            watch,
        } => {
            let user_db = session_db().await?;
            kotton_peer::daemon::drive_rules::configure(db, &user_db, user_id, drive, direction, watch).await
        }
        UserRequest::SyncRuleList { user_id } => {
            let user_db = session_db().await?;
            kotton_peer::daemon::drive_rules::list(db, &user_db, user_id).await
        }
        UserRequest::SyncRuleRemove { user_id, drive } => {
            let user_db = session_db().await?;
            kotton_peer::daemon::drive_rules::remove(db, &user_db, user_id, drive).await
        }
        // The drive's verbs: this device asks the person's vaults,
        // under its own key, and keeps the drive record
        // (`kotton_device::users::drive_verbs`).
        UserRequest::DriveCreate { user_id, name, on } => {
            let (store, records) = match resident_with_records(runtime, users, record_stores, &user_id) {
                Ok(both) => both,
                Err(message) => return Ok(UserResponse::Error { message }),
            };
            kotton_device::users::drive_verbs::create(runtime, &store, &records, db, &user_id, &name, on.as_deref()).await
        }
        UserRequest::DriveList { user_id } => {
            let (store, records) = match resident_with_records(runtime, users, record_stores, &user_id) {
                Ok(both) => both,
                Err(message) => return Ok(UserResponse::Error { message }),
            };
            kotton_device::users::drive_verbs::list(runtime, &store, &records, db, &user_id).await
        }
        UserRequest::DriveShow { user_id, name } => {
            let (store, records) = match resident_with_records(runtime, users, record_stores, &user_id) {
                Ok(both) => both,
                Err(message) => return Ok(UserResponse::Error { message }),
            };
            kotton_device::users::drive_verbs::show(runtime, &store, &records, db, &user_id, &name).await
        }
        UserRequest::DriveMove { user_id, name, to, from } => {
            let (store, records) = match resident_with_records(runtime, users, record_stores, &user_id) {
                Ok(both) => both,
                Err(message) => return Ok(UserResponse::Error { message }),
            };
            kotton_device::users::drive_verbs::move_to(runtime, &store, &records, db, &user_id, &name, &to, from.as_deref()).await
        }
        // What this device keeps (kotton #55, #171): its pin settings are its
        // own, in this device's database, and what it publishes is a
        // whole-keeper claim per drive it keeps whole (`kotton_device::users::pins`).
        // A setting that keeps something whole starts a pass now — `pin <drive>
        // whole` is "collect all my things" — which fetches what this device
        // lacks and carries its claim to the drive.
        UserRequest::PinSet { user_id, scope, value } => {
            let (store, records) = match resident_with_records(runtime, users, record_stores, &user_id) {
                Ok(both) => both,
                Err(message) => return Ok(UserResponse::Error { message }),
            };
            let Some(me) = runtime.device_public_key(&user_id) else {
                return Ok(UserResponse::Error { message: kotton_device::users::NO_DEVICE_KEY.to_string() });
            };
            match kotton_device::users::pins::set(&runtime.schema_registry, &records, &store, db, &user_id, &me, &scope, value).await? {
                Ok(pins) => {
                    if value == Some(kotton_wire::ipc::PinValue::Whole) {
                        let (job_id, _) = sync_engine.enqueue(&user_id).await;
                        tracing::info!(user_id, scope = %scope.said(), job_id, "pin: collecting what this device keeps whole");
                    }
                    Ok(UserResponse::Pins { pins })
                }
                Err(message) => Ok(UserResponse::Error { message: format!("pin {}: {message}", scope.said()) }),
            }
        }
        UserRequest::PinList { user_id } => {
            let (store, records) = match resident_with_records(runtime, users, record_stores, &user_id) {
                Ok(both) => both,
                Err(message) => return Ok(UserResponse::Error { message }),
            };
            // A read: answered where no device key of theirs reads here, with this device named
            // by nothing; only what writes or signs under the key is refused.
            let me = runtime.device_public_key(&user_id);
            let read = kotton_device::users::pins::Read::now(&runtime.schema_registry, &records, &store, db, &user_id, me.as_ref()).await?;
            Ok(UserResponse::Pins { pins: read.readout(db, &user_id).await? })
        }
        UserRequest::Status { user_id } => {
            let (store, records) = match resident_with_records(runtime, users, record_stores, &user_id) {
                Ok(both) => both,
                Err(message) => return Ok(UserResponse::Error { message }),
            };
            // A read: answered where no device key of theirs reads here, with this device named
            // by nothing; only what writes or signs under the key is refused.
            let me = runtime.device_public_key(&user_id);
            let read = kotton_device::users::pins::Read::now(&runtime.schema_registry, &records, &store, db, &user_id, me.as_ref()).await?;
            let mut status = read.status(db, &user_id, sync_engine.last_sync_at(&user_id)).await?;
            // How many outbox entries this device could not read, counted as
            // the outbox is listed now; not said when it cannot be listed, and
            // `status` answers either way.
            status.outbox_skipped =
                kotton_msg::daemon::outbox::skipped(&msg_host(runtime, users, record_stores), &user_id).await;
            Ok(UserResponse::Status { status })
        }
        UserRequest::SyncDrives { user_id } => {
            let (job_id, targets) = sync_engine.enqueue(&user_id).await;
            Ok(UserResponse::SyncStarted { job_id, targets })
        }
        UserRequest::SyncAwait {
            user_id: _,
            job_id,
            timeout_secs,
        } => {
            use kotton_sync::engine::AwaitResult;
            use std::time::Duration;
            match sync_engine
                .await_job(&job_id, Duration::from_secs(timeout_secs))
                .await
            {
                AwaitResult::Complete(outcome) => {
                    Ok(UserResponse::SyncOutcomeMsg { job_id, outcome })
                }
                AwaitResult::Failed(message) => Ok(UserResponse::SyncJobFailed { job_id, message }),
                AwaitResult::Timeout => Ok(UserResponse::SyncJobTimeout { job_id }),
                AwaitResult::NotFound => Err(io::Error::other(format!(
                    "sync job '{job_id}' not found (expired or never created)"
                ))),
            }
        }
        UserRequest::MountPath {
            user_id,
            node_id,
            remote_path,
            local_path,
            cache_budget_bytes,
            pins,
        } => {
            let user_db = session_db().await?;
            kotton_peer::daemon::nodes::mount_path(
                &user_db,
                user_id,
                node_id,
                remote_path,
                local_path,
                cache_budget_bytes,
                pins,
            )
            .await
        }
        UserRequest::MountList { user_id } => {
            let user_db = session_db().await?;
            kotton_peer::daemon::nodes::mount_list(&user_db, user_id).await
        }
        UserRequest::MountEvict {
            user_id,
            node_id,
            local_path,
        } => {
            let user_db = session_db().await?;
            kotton_peer::daemon::nodes::mount_evict(&user_db, user_id, node_id, local_path).await
        }
        UserRequest::SessionList { user_id } => {
            let user_db = session_db().await?;
            kotton_peer::daemon::nodes::session_list(&user_db, user_id).await
        }
        UserRequest::SessionEnd {
            user_id,
            session_id,
        } => {
            let user_db = session_db().await?;
            kotton_peer::daemon::nodes::session_end(&user_db, user_id, session_id, revoked_sessions)
                .await
        }

        // -- NAT / coord ------------------------------------------------------
        UserRequest::RendezvousSet { url } => {
            handlers::device_config::coord_set(runtime, device_db, url).await
        }
        UserRequest::RelayStand { user_id, code } => {
            handlers::device_config::relay_stand(runtime, device_db, users, &user_id, code.expose()).await
        }
        UserRequest::RendezvousStatus => handlers::device_config::coord_status(device_db).await,
        UserRequest::InferenceSet { enabled } => {
            handlers::device_config::inference_set(device_db, enabled).await
        }
        UserRequest::ConfigStatus => handlers::device_config::config_status(device_db).await,
        UserRequest::LocalDoor { answer } => {
            handlers::device_config::local_door(runtime, device_db, answer).await
        }

        // -- Models: a model is content, a record in the person's store ------
        // The record store and the user's files are resolved here and handed
        // down, so the handler never names the residency map — the same shape `RecordInsert` and `Import` above take.
        UserRequest::ModelAdd { user_id, manifest } => {
            let store =
                match record_stores.get_or_open(runtime.base_dir(), &user_id, runtime.secrets()) {
                    Ok(s) => s,
                    Err(e) => {
                        return Ok(UserResponse::Error {
                            message: e.to_string(),
                        })
                    }
                };
            kotton_device::users::models::model_add(
                &file_host(runtime, &**sync_resources),
                &runtime.schema_registry,
                &store,
                user_id,
                manifest,
                chrono::Utc::now().to_rfc3339(),
            )
            .await
        }
        // The weights' own chunked door: the daemon derives the key from the
        // hash, outside the person's tree, and streams the chunks into it.
        // `WriteFile`'s reassembly map, keyed apart, so the reaping and the
        // ordering rules are the same ones.
        UserRequest::ModelWeights {
            user_id,
            data,
            offset,
            total_size,
            content_hash,
        } => {
            kotton_device::users::models::model_weights(
                &file_host(runtime, &**sync_resources),
                user_id,
                data,
                offset,
                total_size,
                content_hash,
                file_reassembly,
            )
            .await
        }
        UserRequest::ModelList { user_id } => {
            let store =
                match record_stores.get_or_open(runtime.base_dir(), &user_id, runtime.secrets()) {
                    Ok(s) => s,
                    Err(e) => {
                        return Ok(UserResponse::Error {
                            message: e.to_string(),
                        })
                    }
                };
            kotton_device::users::models::model_list(&runtime.schema_registry, &store).await
        }
        UserRequest::ModelRemove { user_id, model } => {
            let store =
                match record_stores.get_or_open(runtime.base_dir(), &user_id, runtime.secrets()) {
                    Ok(s) => s,
                    Err(e) => {
                        return Ok(UserResponse::Error {
                            message: e.to_string(),
                        })
                    }
                };
            kotton_device::users::models::model_remove(
                &file_host(runtime, &**sync_resources),
                &runtime.schema_registry,
                &store,
                user_id,
                model,
            )
            .await
        }
        UserRequest::ModelUse {
            user_id,
            model,
            rebuild_index,
        } => {
            let store =
                match record_stores.get_or_open(runtime.base_dir(), &user_id, runtime.secrets()) {
                    Ok(s) => s,
                    Err(e) => {
                        return Ok(UserResponse::Error {
                            message: e.to_string(),
                        })
                    }
                };
            kotton_device::users::models::model_use(
                &runtime.schema_registry,
                &store,
                model,
                rebuild_index,
            )
            .await
        }

        // -- QUIC gateway -----------------------------------------------------
        UserRequest::QuicGatewaySet {
            enabled,
            port,
            bind,
            allow,
        } => handlers::device_config::quic_gateway_set(device_db, enabled, port, bind, allow).await,
        UserRequest::QuicGatewayStatus => {
            handlers::device_config::quic_gateway_status(device_db).await
        }

        // -- HTTP gateway -----------------------------------------------------
        UserRequest::WebShellSet {
            enabled,
            port,
            bind,
            static_dir,
            allow,
        } => {
            // A session verb: the gateway it starts acts for the gate's user,
            // never for whichever user is loaded (#432). The gateway's
            // settings are its holder's: while somebody holds it, every
            // `WebShellSet` from anyone else is refused, naming the holder,
            // before anything is written, whether or not it switches the
            // gateway on. The check, the write and the claim are made under
            // one lock (`WebShellSetting`), so there is no window between
            // them. With nobody holding it, the setter becomes the holder
            // only by switching the gateway on.
            let user = handed(&session_user)?.as_str();
            let _setting = web_shell_setting.lock().await;
            if let Some(holder) = super::khttpd_acts_for(sidecar_states).filter(|h| h != user) {
                return Ok(web_shell_serves_another(&holder));
            }
            let switched_on = enabled == Some(true);
            let resp = handlers::device_config::web_shell_set(
                device_db, enabled, port, bind, static_dir, allow,
            )
            .await?;
            // The setting takes effect now, not at the next boot.
            if switched_on && matches!(resp, UserResponse::Ok) {
                // Under the same lock as the check above, so the gateway is
                // either unclaimed or this user's here; anything else is a
                // supervisor this lock does not cover, and is refused all the same.
                if let super::Gateway::ServesAnother(holder) = super::ensure_khttpd(ctx, Some(user)).await {
                    return Ok(web_shell_serves_another(&holder));
                }
            }
            Ok(resp)
        }
        UserRequest::WebShellStatus => handlers::device_config::web_shell_status(device_db).await,
        // Handled in the outer connection closure like DeviceAdd (they stream).
        UserRequest::DeviceAdmit { .. } => Ok(UserResponse::Error {
            message: "DeviceAdmit must be sent on a dedicated streaming connection".to_string(),
        }),
        UserRequest::DeviceInvite { .. } => Ok(UserResponse::Error {
            message: "DeviceInvite must be sent on a dedicated streaming connection".to_string(),
        }),
        // Handled in the outer connection closure like DeviceAdd (it streams).
        UserRequest::GatewayEnroll { .. } => Ok(UserResponse::Error {
            message: "GatewayEnroll must be sent on a dedicated streaming connection".to_string(),
        }),

        // -- Record operations ------------------------------------------------
        UserRequest::RecordInsert {
            user_id,
            schema_nsid,
            record,
            root,
            app_id,
        } => {
            let user_db = session_db().await?;
            // The record store is `record`'s type, resolved from the machine here
            // so the handler never names it.
            let store =
                match record_stores.get_or_open(runtime.base_dir(), &user_id, runtime.secrets()) {
                    Ok(s) => s,
                    Err(e) => {
                        return Ok(UserResponse::Error {
                            message: e.to_string(),
                        })
                    }
                };
            // Which roots this person is in: read here, where
            // the store that holds the set is reachable, and checked by the
            // verb before it touches a row.
            let access = super::record_access::record_access(users, base, &user_id);
            kotton_record::daemon::records::record_insert(
                &runtime.schema_registry,
                &store,
                &user_db,
                &access,
                root,
                schema_nsid,
                record,
                app_id,
                conn_origin(&conn_session),
            )
            .await
        }

        // -- Import: a person brings their history with them -----------------
        UserRequest::Import {
            user_id,
            format,
            source_name,
            content,
        } => {
            let user_db = session_db().await?;
            let store =
                match record_stores.get_or_open(runtime.base_dir(), &user_id, runtime.secrets()) {
                    Ok(s) => s,
                    Err(e) => {
                        return Ok(UserResponse::Error {
                            message: e.to_string(),
                        })
                    }
                };
            match format {
                kotton_wire::ipc::ImportFormat::Ics => {
                    kotton_record::daemon::import::import_ics(
                        &runtime.schema_registry,
                        &store,
                        &user_db,
                        user_id,
                        source_name,
                        content,
                    )
                    .await
                }
            }
        }

        UserRequest::RecordQuery {
            user_id,
            schema_nsid,
            field_eq,
            limit,
            offset,
            root,
            app_id,
        } => {
            let user_db = session_db().await?;
            // The record store is `record`'s type, resolved from the machine here
            // so the handler never names it.
            let store =
                match record_stores.get_or_open(runtime.base_dir(), &user_id, runtime.secrets()) {
                    Ok(s) => s,
                    Err(e) => {
                        return Ok(UserResponse::Error {
                            message: e.to_string(),
                        })
                    }
                };
            let access = super::record_access::record_access(users, base, &user_id);
            kotton_record::daemon::records::record_query(
                &runtime.schema_registry,
                &store,
                &user_db,
                &access,
                root,
                schema_nsid,
                field_eq,
                limit,
                offset,
                app_id,
                conn_origin(&conn_session),
            )
            .await
        }

        UserRequest::RecordDelete {
            user_id,
            schema_nsid,
            record_id,
            root,
            app_id,
        } => {
            let user_db = session_db().await?;
            // The record store is `record`'s type, resolved from the machine here
            // so the handler never names it.
            let store =
                match record_stores.get_or_open(runtime.base_dir(), &user_id, runtime.secrets()) {
                    Ok(s) => s,
                    Err(e) => {
                        return Ok(UserResponse::Error {
                            message: e.to_string(),
                        })
                    }
                };
            let access = super::record_access::record_access(users, base, &user_id);
            kotton_record::daemon::records::record_delete(
                &runtime.schema_registry,
                &store,
                &user_db,
                &access,
                root,
                schema_nsid,
                record_id,
                app_id,
                conn_origin(&conn_session),
            )
            .await
        }

        UserRequest::RecordSearch {
            user_id,
            nsid,
            text,
            limit,
            app_id,
        } => {
            let store =
                match record_stores.get_or_open(runtime.base_dir(), &user_id, runtime.secrets()) {
                    Ok(s) => s,
                    Err(e) => {
                        return Ok(UserResponse::Error {
                            message: e.to_string(),
                        })
                    }
                };
            let access = super::record_access::record_access(users, base, &user_id);
            kotton_record::daemon::records::record_search(
                &runtime.schema_registry,
                &store,
                &access,
                nsid,
                text,
                limit,
                app_id,
            )
            .await
        }

        UserRequest::SchemaList { user_id } => {
            kotton_record::daemon::records::schema_list(&runtime.schema_registry, user_id).await
        }

        UserRequest::SchemaRegister {
            user_id,
            definition_json,
            app_id,
        } => {
            let user_db = session_db().await?;
            // The record store is `record`'s type, resolved from the machine here
            // so the handler never names it.
            let store =
                match record_stores.get_or_open(runtime.base_dir(), &user_id, runtime.secrets()) {
                    Ok(s) => s,
                    Err(e) => {
                        return Ok(UserResponse::Error {
                            message: e.to_string(),
                        })
                    }
                };
            kotton_record::daemon::records::schema_register(
                &runtime.schema_registry,
                &store,
                &user_db,
                user_id,
                definition_json,
                app_id,
            )
            .await
        }

        UserRequest::SchemaGet { user_id, nsid } => {
            kotton_record::daemon::records::schema_get(&runtime.schema_registry, user_id, nsid)
                .await
        }

        UserRequest::RecordOpen { user_id, url } => {
            let store =
                match record_stores.get_or_open(runtime.base_dir(), &user_id, runtime.secrets()) {
                    Ok(s) => s,
                    Err(e) => {
                        return Ok(UserResponse::Error {
                            message: e.to_string(),
                        })
                    }
                };
            let access = super::record_access::record_access(users, base, &user_id);
            kotton_record::daemon::records::record_open(
                &runtime.schema_registry,
                &store,
                &access,
                url,
                conn_origin(&conn_session),
            )
            .await
        }

        // -- Schema grant management ------------------------------------------
        UserRequest::SchemaGrantList { app_id } => {
            let user_db =
                session_db().await?;
            kotton_grant::daemon::schema_grants::schema_grant_list(&user_db, app_id).await
        }
        UserRequest::SchemaGrantSet {
            app_id,
            nsid,
            can_read,
            can_write,
            can_register,
        } => {
            let user_db =
                session_db().await?;
            kotton_grant::daemon::schema_grants::schema_grant_set(
                &user_db,
                app_id,
                nsid,
                can_read,
                can_write,
                can_register,
            )
            .await
        }
        UserRequest::SchemaGrantRevoke { app_id, nsid } => {
            let user_db =
                session_db().await?;
            kotton_grant::daemon::schema_grants::schema_grant_revoke(&user_db, app_id, nsid).await
        }
        UserRequest::SchemaQuotaSet {
            app_id,
            nsid,
            record_quota,
            byte_quota,
        } => {
            let user_db =
                session_db().await?;
            kotton_grant::daemon::schema_grants::schema_quota_set(
                &user_db,
                app_id,
                nsid,
                record_quota,
                byte_quota,
            )
            .await
        }

        // -- Handler registry -------------------------------------------------
        UserRequest::RegisterHandler { app_id, nsid } => {
            let user_db =
                session_db().await?;
            kotton_app::daemon::handlers_registry::handler_register(&user_db, app_id, nsid).await
        }
        UserRequest::UnregisterHandler { app_id, nsid } => {
            let user_db =
                session_db().await?;
            kotton_app::daemon::handlers_registry::handler_unregister(&user_db, app_id, nsid).await
        }
        UserRequest::GetHandlerFor { nsid } => {
            let user_db =
                session_db().await?;
            kotton_app::daemon::handlers_registry::handler_get_for(&user_db, nsid).await
        }
        UserRequest::ListHandlers => {
            let user_db =
                session_db().await?;
            kotton_app::daemon::handlers_registry::handler_list(&user_db).await
        }
        UserRequest::SetDefaultHandler { app_id, nsid } => {
            let user_db =
                session_db().await?;
            kotton_app::daemon::handlers_registry::handler_set_default(&user_db, app_id, nsid).await
        }

        // -- App lifecycle ----------------------------------------------------
        UserRequest::AppGrants { app_id } => {
            let user_db =
                session_db().await?;
            kotton_app::daemon::apps::app_grants(&user_db, base, app_id).await
        }
        UserRequest::AppInstallPreview {
            manifest_toml,
            wasm_bytes,
            ..
        } => kotton_app::daemon::apps::app_install_preview(&manifest_toml, &wasm_bytes),
        UserRequest::AppInstall {
            user_id,
            manifest_toml,
            wasm_bytes,
            approved,
            bindings,
        } => {
            // An empty `user_id` is the system/bundled install, the one form of
            // this verb that requires no session (`requires_session`), so it has
            // no user handed on and takes the one loaded principal, by name, and
            // is refused with two loaded (#432). A named install requires the
            // session, and is the gate's user's.
            let user_db = if user_id.is_empty() {
                user_db_for_principal(runtime, users, user_dbs, base).await?
            } else {
                session_db().await?
            };
            // Resolve bindings against the daemon's own reading of the manifest.
            // The client named shapes and paths; the grants are built here, so a
            // capability the app never declared has no way in — there is no
            // shape to name. `app_install` still refuses anything outside what
            // the manifest requested, which now covers the `approved` list only.
            //
            // The bindings travel with the approval `from_bindings` builds, and
            // `app_install` keeps them beside it: the record of which paths the
            // person chose. An approval made without binding records none.
            let approved = if bindings.is_empty() {
                kotton_schemas::ApprovedCapabilities::approved_by_user(approved)
            } else {
                let manifest = kotton_schemas::AppManifest::from_toml(&manifest_toml)
                    .map_err(|e| std::io::Error::other(format!("manifest parse error: {e}")))?;
                let non_vfs: Vec<_> = approved
                    .into_iter()
                    .filter(|g| !matches!(g.target, kotton_schemas::CapabilityTarget::Vfs { .. }))
                    .collect();
                kotton_schemas::ApprovedCapabilities::from_bindings(
                    &manifest.vfs_shapes(),
                    &bindings,
                    non_vfs,
                )
                .map_err(std::io::Error::other)?
            };
            kotton_app::daemon::apps::app_install(
                &user_db,
                base,
                &user_id,
                manifest_toml,
                wasm_bytes,
                Some(runtime.event_bus()),
                runtime.secrets(),
                approved,
            )
            .await
        }
        UserRequest::AppUninstall { app_id } => {
            // If a long-lived runner is active, send on-terminate before uninstalling.
            if let Some(mut instance) = live_instances.lock().await.remove(&app_id) {
                kotton_app::daemon::apps::terminate_long_lived_instance(&mut instance).await;
            }
            let user_db =
                session_db().await?;
            kotton_app::daemon::apps::app_uninstall(&user_db, base, app_id).await
        }
        UserRequest::AppVerify { app_id } => {
            let user_db =
                session_db().await?;
            kotton_app::daemon::apps::app_verify(&user_db, base, &app_id).await
        }

        // Confined extensions. Separate verbs from the
        // app ones on purpose: different consent story, different world.
        // `user_id` is held to the session's user by `target_user_id`.
        UserRequest::ExtensionInstall {
            user_id,
            manifest_toml,
            wasm_bytes,
        } => {
            let user_db = session_db().await?;
            handlers::extensions::extension_install(
                &user_db,
                base,
                &user_id,
                manifest_toml,
                wasm_bytes,
                runtime.secrets(),
            )
            .await
        }
        UserRequest::ExtensionList { user_id: _ } => {
            let user_db = session_db().await?;
            handlers::extensions::extension_list(&user_db).await
        }
        UserRequest::ExtensionRemove {
            user_id: _,
            extension_id,
        } => {
            let user_db = session_db().await?;
            handlers::extensions::extension_remove(&user_db, base, &extension_id).await
        }
        UserRequest::AppList => {
            let live_ids: std::collections::HashSet<String> =
                live_instances.lock().await.keys().cloned().collect();
            let user_db =
                session_db().await?;
            kotton_app::daemon::apps::app_list(&user_db, &live_ids).await
        }
        UserRequest::AppRegisterBundle {
            app_id,
            name,
            version,
            capabilities_json,
            bundle_path,
            dev,
        } => {
            let user_db =
                session_db().await?;
            kotton_app::daemon::apps::app_register_bundle(
                &user_db,
                app_id,
                name,
                version,
                capabilities_json,
                bundle_path,
                dev,
            )
            .await
        }
        UserRequest::AppGetBundlePath { app_id } => {
            let user_db =
                session_db().await?;
            kotton_app::daemon::apps::app_get_bundle_path(&user_db, app_id).await
        }
        UserRequest::AppGetRole { role } => {
            let user_db =
                session_db().await?;
            kotton_app::daemon::apps::app_get_role(&user_db, role).await
        }
        UserRequest::AppSetRole { role, app_id } => {
            let user_db =
                session_db().await?;
            kotton_app::daemon::apps::app_set_role(&user_db, role, app_id).await
        }
        UserRequest::AppLaunch {
            app_id,
            launch_args,
        } => {
            let user_id = Some(handed(&session_user)?.as_str().to_owned());
            let user_db = session_db().await?;
            // The occupant host is built unconditionally and handed to every
            // one of these arms. It is not the gate: `apps.rs` reads the
            // user's own `app_roles` designation to decide whether *this* app
            // is instantiated into `world occupant`, and an app that is not
            // has no `auth` import to call. Deciding it twice, here and there,
            // is how the two answers would come to differ.
            let occupant = occupant_host(
                runtime,
                users,
                sessions,
                base,
                db,
                record_stores,
                ceremonies,
                user_dbs,
                event_log_tasks,
                gates,
                device_db,
                connected_peers,
                surface_proxy,
                ctx.browser_admissions(),
            );
            let infer =
                super::infer_host::infer_host(runtime, record_stores, user_id.clone(), infer_proxy);
            // The person's kept records (`schema.kept`), for the same person infer
            // answers for: any app may hold `schema.read`, so this is not occupant-gated.
            let records = super::record_access::records_host(runtime, users, base, record_stores, user_id.clone());
            kotton_app::daemon::apps::app_launch(
                &app_host(
                    runtime.event_bus(),
                    surface_proxy,
                    &ctx.runner,
                    base,
                    runtime.secrets(),
                    users,
                    sync_engine.hand_over_signal(),
                ),
                &user_db,
                base,
                Arc::clone(&live_instances),
                app_id,
                launch_args,
                user_id,
                Some(&occupant),
                Some(&infer),
                Some(&records),
            )
            .await
        }
        UserRequest::AppMessage { app_id, msg } => {
            let user_id = Some(handed(&session_user)?.as_str().to_owned());
            let user_db = session_db().await?;
            // The occupant host is built unconditionally and handed to every
            // one of these arms. It is not the gate: `apps.rs` reads the
            // user's own `app_roles` designation to decide whether *this* app
            // is instantiated into `world occupant`, and an app that is not
            // has no `auth` import to call. Deciding it twice, here and there,
            // is how the two answers would come to differ.
            let occupant = occupant_host(
                runtime,
                users,
                sessions,
                base,
                db,
                record_stores,
                ceremonies,
                user_dbs,
                event_log_tasks,
                gates,
                device_db,
                connected_peers,
                surface_proxy,
                ctx.browser_admissions(),
            );
            let infer =
                super::infer_host::infer_host(runtime, record_stores, user_id.clone(), infer_proxy);
            // The person's kept records (`schema.kept`), for the same person infer
            // answers for: any app may hold `schema.read`, so this is not occupant-gated.
            let records = super::record_access::records_host(runtime, users, base, record_stores, user_id.clone());
            kotton_app::daemon::apps::app_message(
                &app_host(
                    runtime.event_bus(),
                    surface_proxy,
                    &ctx.runner,
                    base,
                    runtime.secrets(),
                    users,
                    sync_engine.hand_over_signal(),
                ),
                &user_db,
                base,
                Arc::clone(&live_instances),
                app_id,
                msg,
                user_id,
                Some(&occupant),
                Some(&infer),
                Some(&records),
            )
            .await
        }
        UserRequest::QueryEvents {
            category,
            level,
            since,
            limit,
        } => {
            let user_db =
                session_db().await?;
            let events = crate::db::event_log_db::query_events(
                &user_db,
                category.as_deref(),
                level.as_deref(),
                since,
                limit.unwrap_or(200),
            )
            .await?;
            Ok(UserResponse::EventList { events })
        }

        // -- Event log integrity ----------------------------------------------
        UserRequest::VerifyEventLog { user_id } => {
            use kotton_common::crypto::kdf_labels;
            use kotton_crypto::derive_db_key;

            let master = crate::db::user_db::resolve_master(runtime.secrets(), &user_id)?;
            let hmac_key_opt: Option<[u8; 32]> =
                master.map(|m| derive_db_key(&m, kdf_labels::HMAC_EVENTS));

            match hmac_key_opt {
                None => Ok(UserResponse::Error {
                    message: "no active session key â€” unlock your session first".to_string(),
                }),
                Some(hmac_key) => {
                    let user_db =
                        session_db().await?;
                    match crate::db::event_log_db::verify_event_log(&user_db, &hmac_key).await {
                        Ok((ok, first_broken_at)) => Ok(UserResponse::EventLogIntegrity {
                            ok,
                            first_broken_at,
                        }),
                        Err(e) => Ok(UserResponse::Error {
                            message: e.to_string(),
                        }),
                    }
                }
            }
        }

        // -- Device PIN / lock ------------------------------------------------
        UserRequest::SetLockPolicy {
            user_id,
            mode,
            auto_lock_minutes,
            pin,
        } => {
            if let Some(refused) = not_a_user_id(&user_id) {
                return Ok(refused);
            }
            // Any credential-bearing mode seals the vault, not just `Pin`. When
            // `Passphrase` was added this read `matches!(mode, Pin)`, which
            // would have set a passphrase that authenticated correctly while
            // silently leaving the at-rest vault sealed under the *old*
            // credential — two mechanisms for one credential, split, arriving
            // as a bug.
            let seals_vault = matches!(
                mode,
                kotton_wire::ipc::LockMode::Pin | kotton_wire::ipc::LockMode::Passphrase
            );
            // The bar follows what limits guessing on *this* user's vault: their
            // hardware binding, where its key carries an auth policy the chip
            // counts against; nothing, otherwise — the enclave does not count
            // attempts.
            let limiting = kotton_identity::provisioning::attempt_limiting_for_user(
                runtime.as_ref(),
                &user_id,
            );
            // Judged and hashed first, written last. The record names the
            // credential that opens the sealed copy, so it changes only once
            // that copy is written: a weak or missing credential is refused
            // before anything is sealed, and a seal that fails leaves the
            // record as it was — the passphrase on record, or none, is the one
            // the device had before, never one it holds nothing under. The
            // same order `kotton_device::users::recover` keeps.
            let prepared = match lock_policy::prepare_policy(
                mode,
                auto_lock_minutes,
                pin.as_ref().map(|p| p.expose()),
                limiting,
            ) {
                Ok(prepared) => prepared,
                Err(e) => {
                    return Ok(UserResponse::Error {
                        message: e.to_string(),
                    })
                }
            };
            // From the seal to the arm, under the person's lock: the seal adopts
            // the roots it seals, and no close or unlock of this person falls
            // between the seal, the record and the window it arms.
            let held = match gates.hold_here(base, &user_id, &asking).await {
                Ok(held) => held,
                Err(refused) => return Ok(refused.answer(&user_id)),
            };
            // Keep the at-rest vault in sync with the credential: sealing the
            // three operational roots under the same secret lets a later
            // `UnlockWithPin` restore them after keychain loss.
            // Changing the credential re-seals, which is what makes it
            // changeable rather than merely re-hashed.
            let mut sealed = false;
            if seals_vault {
                if let Some(credential) = pin.as_ref().map(|p| p.expose()) {
                    sealed = true;
                    if let Err(e) = runtime.set_user_pin(&user_id, credential).await {
                        tracing::warn!(user_id = %user_id, "passphrase not set: vault seal failed: {e:#}");
                        return Ok(UserResponse::Error {
                            message: format!(
                                "the passphrase was not changed: this device could not seal \
                                 the keys it holds for '{user_id}' under the new one ({e:#}). \
                                 The passphrase on record is the one it had before, or none if \
                                 it had none; set the new one again once the cause is fixed."
                            ),
                        });
                    }
                }
            }
            if let Err(e) = prepared.record(base, &user_id) {
                return Ok(UserResponse::Error {
                    message: format!(
                        "the keys this device holds for '{user_id}' are sealed under the new \
                         passphrase, which could not be recorded ({e}); the record still names \
                         the passphrase it had. Until it is set again, an unlock that has to \
                         restore the keys from that copy is refused under either one: the old \
                         passphrase does not open the copy, and the new one is not on record. \
                         Set the new passphrase again while this session holds the keys; once \
                         they leave memory, the recovery phrase restores them: \
                         `kotton id recover {user_id}`."
                    ),
                });
            }
            // Where a credential was given and sealed under, the policy it came
            // with may have changed the window's length: arm it now, from the
            // policy just written, rather than leaving the default that
            // adoption applied. A policy given no credential only narrows the
            // window: to the new policy's where that is earlier, never later.
            // Where nothing is held either answers `None`, and the change of
            // policy answers as it does where something is.
            let _ = if sealed {
                custody_window::arm(&held, runtime.as_ref(), base)
            } else {
                custody_window::narrow(&held, runtime.as_ref(), base)
            };
            Ok(UserResponse::LockPolicySet)
        }
        UserRequest::GetLockPolicy { user_id } => match lock_policy::load(base, &user_id) {
            Ok(p) => Ok(UserResponse::LockPolicy {
                mode: p.mode,
                auto_lock_minutes: p.auto_lock_minutes,
            }),
            Err(e) => Ok(UserResponse::Error {
                message: e.to_string(),
            }),
        },
        UserRequest::GetUnlockMethods { user_id } => {
            // `pin_hash` and not the vault: it is `try_unlock_with_pin` that
            // decides whether a PIN opens a session, and that reads the hash.
            // The vault is what a successful unlock then uses to restore the
            // operational roots — a user whose copy does not open under the
            // passphrase on record is refused by `UnlockWithPin`, which says
            // so, rather than told "no passphrase here", which they would know
            // to be false.
            //
            // An unknown user falls to `LockPolicy::default()` — `pin: false`,
            // same as a real user without one. Nothing here distinguishes them.
            let pin = lock_policy::load(base, &user_id)
                .map(|p| p.pin_hash.is_some())
                .unwrap_or(false);
            Ok(UserResponse::UnlockMethods {
                pin,
                recovery_key: true,
            })
        }
        UserRequest::GetUnlockState { user_id } => {
            if let Some(refused) = not_a_user_id(&user_id) {
                return Ok(refused);
            }
            // The session half is *this connection's*: a token names one user,
            // so "a live session for `user_id`" is "this connection's live
            // session is theirs". Read through `live_session` so an expired
            // token is dropped here exactly as it would be on any other verb.
            let token = conn_session
                .lock()
                .unwrap()
                .as_ref()
                .map(|s| s.token.clone());
            let session = token
                .and_then(|t| sessions::live_session(sessions, &t))
                .filter(|s| s.user_id == user_id);
            // The custody half is the user's, whoever asks. Three states, in
            // the order that makes the third honest: held in memory with an
            // end; nothing held anywhere; or held by the platform keychain with
            // no end, which is readable and is not what "open" promises. The
            // window is read under the person's lock and answered after the
            // close it reports: an end this read meets is closed, its stores
            // rebuilt cold, before the answer is given. The platform's store is
            // read after the lock is let go, so a store slow to answer delays
            // this answer and no close of the person.
            let (open_until, standing) = match custody_window::answered_after_close(ctx.residence(), &user_id).await {
                Ok(answered) => answered,
                Err(refused) => return Ok(refused.answer(&user_id)),
            };
            let custody = match open_until {
                Some(until) => kotton_wire::ipc::CustodyState::Open { until },
                None => {
                    #[cfg(test)]
                    gates.at(custody_window::holds::PLATFORM_READ, &user_id).await;
                    let in_platform = runtime
                        .secrets()
                        .get_secret(&kotton_common::crypto::kdf_labels::master_secret_keychain_key(&user_id))
                        .ok()
                        .flatten()
                        .is_some();
                    if in_platform {
                        kotton_wire::ipc::CustodyState::InPlatformStore
                    } else if session.is_some() && kotton_identity::provisioning::nothing_kept(runtime.as_ref(), &user_id) {
                        // A statement about what this device keeps of one person, so answered
                        // as the copy half is: only where this connection's live session is
                        // theirs. To any other it reads as locked.
                        kotton_wire::ipc::CustodyState::NothingKept
                    } else {
                        kotton_wire::ipc::CustodyState::Locked
                    }
                }
            };
            // While the keys are held, whether the copy they were opened from is
            // the one the key log installs: read from the identity key held in
            // memory against the key log, and nothing from the platform's store.
            // Where it is not, an unlock deletes none of their roots' entries
            // there, and the person is told what brings the copy up to date. A
            // statement about one person's keys, so answered as the session half
            // is: only where this connection's live session is theirs.
            let copy = match custody {
                kotton_wire::ipc::CustodyState::Open { .. } if session.is_some() => {
                    kotton_identity::provisioning::held_key_log_installs(runtime.as_ref(), &user_id).map(|installs| {
                        match installs {
                            Ok(true) => kotton_wire::ipc::CopyState::Current,
                            Ok(false) => kotton_wire::ipc::CopyState::BehindKeyLog,
                            Err(_) => kotton_wire::ipc::CopyState::KeyLogUnreadable,
                        }
                    })
                }
                _ => None,
            };
            Ok(UserResponse::UnlockState {
                session_live: session.is_some(),
                session_until: session.and_then(|s| s.expires_at),
                custody,
                standing: Some(standing),
                copy,
            })
        }
        UserRequest::LockCustody { user_id } => {
            if let Some(refused) = not_a_user_id(&user_id) {
                return Ok(refused);
            }
            // For a name the device does not hold no lock is made and nothing
            // closed, and the answer is a locked person's, as for one here.
            match custody_window::lock_on_request(ctx.residence(), &user_id, &asking).await {
                Ok(_) | Err(custody_window::Refused::NotHere) => Ok(UserResponse::CustodyLocked),
                Err(refused) => Ok(refused.answer(&user_id)),
            }
        }
        UserRequest::ContactAdd {
            user_id,
            contact_did,
        } => {
            let Some(user_rt) = users.get(&user_id) else {
                return Ok(UserResponse::Error {
                    message: format!("user runtime '{user_id}' is not loaded"),
                });
            };
            match runtime.add_contact(&user_rt, &contact_did).await {
                Ok(()) => Ok(UserResponse::ContactAdded { did: contact_did }),
                Err(e) => Ok(UserResponse::Error {
                    message: e.to_string(),
                }),
            }
        }
        UserRequest::ContactList { user_id } => {
            let Some(user_rt) = users.get(&user_id) else {
                return Ok(UserResponse::Error {
                    message: format!("user runtime '{user_id}' is not loaded"),
                });
            };
            match user_rt.list_contacts().await {
                Ok(contacts) => Ok(UserResponse::ContactListing { contacts }),
                Err(e) => Ok(UserResponse::Error {
                    message: e.to_string(),
                }),
            }
        }
        UserRequest::BindDeviceHardware {
            user_id,
            credential,
        } => {
            if let Some(refused) = not_a_user_id(&user_id) {
                return Ok(refused);
            }
            // The binding seals the person's roots under the bound key and
            // adopts them: under the person's lock, as every seal is.
            let _held = match gates.hold_here(base, &user_id, &asking).await {
                Ok(held) => held,
                Err(refused) => return Ok(refused.answer(&user_id)),
            };
            match runtime.bind_device(&user_id, credential.expose()).await {
                Ok(()) => Ok(UserResponse::DeviceBound {
                    backend: "TPM".to_string(),
                }),
                Err(e) => Ok(UserResponse::Error {
                    message: e.to_string(),
                }),
            }
        }
        UserRequest::UnlockWithPin { user_id, pin, repair } => {
            if let Some(refused) = not_a_user_id(&user_id) {
                return Ok(refused);
            }
            // Clear any stale session on this connection first, but carry its
            // trust-origin across the unlock — the transport is the same
            // connection. Default Local if there was no prior session (PIN unlock is
            // a local-presence ceremony).
            let stale = conn_session.lock().unwrap().take();
            let prior_origin = stale
                .as_ref()
                .map(|s| s.origin)
                .unwrap_or(kotton_wire::ConnTrustOrigin::Local);
            // Carry the principal across the unlock for the same reason as origin:
            // it is the same connection and the same party.
            let prior_principal = stale
                .as_ref()
                .map(|s| s.principal.clone())
                .unwrap_or(kotton_wire::ipc::Principal::LocalOperator);
            if let Some(stale_sess) = stale {
                sessions.write().unwrap().remove(&stale_sess.token);
            }
            match lock_policy::try_unlock_with_pin(base, &user_id, pin.expose(), sessions) {
                Ok(lock_policy::PinAttempt::Unlocked(token)) => {
                    // The credential is counted and the session made; the rest
                    // is the one function both doors call
                    // (`custody_window::open_person`), under the person's lock:
                    // the roots restored where the store does not hold them, or,
                    // with `repair`, repaired from the vault — a root the store
                    // could not read written from it, one that read compared
                    // with it, and a mismatch refused — and then the resident
                    // store rebuilt with the key. A store that could not say
                    // whether it holds the roots, or a sealed copy that does not
                    // open under the passphrase the record accepted, refuses the
                    // unlock, and the session just opened is closed again. The
                    // repair runs after `try_unlock_with_pin` has counted and
                    // accepted the credential, so it answers to every guard an
                    // unlock does and is not an uncounted way to try a
                    // passphrase. The same function then arms the window the
                    // person's policy sets, in the section it holds, and has
                    // the person stand: a person who has just unlocked meets
                    // neither a vault nor a standing that ends before the
                    // session they were just given does.
                    let (held, repaired) =
                        match custody_window::open_person(ctx.residence(), base, &user_id, pin.expose(), repair).await {
                            Ok(opened) => opened,
                            Err(e) => {
                                sessions.write().unwrap().remove(&token);
                                return Ok(UserResponse::Error { message: e.to_string() });
                            }
                        };
                    drop(held);
                    *conn_session.lock().unwrap() = Some(ConnSessionData {
                        token: token.clone(),
                        scope: None,
                        cek_available: kotton_peer::daemon::nodes::user_has_cek(
                            &user_id,
                            runtime.secrets(),
                        ),
                        origin: prior_origin,
                        principal: prior_principal,
                        browser_key: None,
                    });
                    // Where the person's copy seals a device key and this device did not
                    // open it, the unlock says so, at every unlock until a recovery or a
                    // join gives the device a new one.
                    let device_key_not_opened =
                        kotton_identity::provisioning::device_key_not_opened_here(runtime.as_ref(), &user_id)
                            .map(str::to_owned);
                    Ok(UserResponse::UnlockOk {
                        session_token: kotton_wire::ipc::SecretText::new(token),
                        repaired,
                        device_key_not_opened,
                    })
                }
                Ok(lock_policy::PinAttempt::Wrong { attempts_remaining }) => {
                    Ok(UserResponse::UnlockFailed { attempts_remaining })
                }
                Ok(lock_policy::PinAttempt::RateLimited { retry_after_secs }) => {
                    tracing::warn!(
                        user_id = %user_id,
                        retry_after_secs,
                        "PIN unlock refused: attempt budget spent"
                    );
                    Ok(UserResponse::UnlockRateLimited { retry_after_secs })
                }
                Err(e) => Ok(UserResponse::Error {
                    message: e.to_string(),
                }),
            }
        }

        // -- Daemon health ------------------------------------------------
        UserRequest::DaemonStatus => {
            let uptime_secs = started_at.elapsed().as_secs();
            let user_count = users.count() as u32;
            let app_count =
                match session_db().await {
                    Ok(user_db) => app_registry_db::count_apps(&user_db).await.unwrap_or(0),
                    Err(_) => 0,
                };
            // Event counts come from the caller's own log (events split); a
            // daemon with no resolvable user reports zeros rather than erroring
            // a status probe.
            let (event_count, error_count, last_event_ts) =
                match session_db().await {
                    Ok(user_db) => (
                        crate::db::event_log_db::count_events(&user_db)
                            .await
                            .unwrap_or(0),
                        crate::db::event_log_db::count_recent_errors(&user_db)
                            .await
                            .unwrap_or(0),
                        crate::db::event_log_db::last_event_timestamp(&user_db)
                            .await
                            .unwrap_or(None),
                    ),
                    Err(_) => (0, 0, None),
                };
            let last_event_secs_ago = last_event_ts
                .map(|ts| {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs() as i64;
                    (now - ts).max(0) as u64
                })
                .unwrap_or(0);
            Ok(UserResponse::DaemonStatusInfo {
                version: kotton_version::VERSION.to_owned(),
                uptime_secs,
                user_count,
                app_count,
                event_count,
                error_count,
                last_event_secs_ago,
            })
        }

        // -- Recovery status -------------------------------------------------
        UserRequest::ConfirmMnemonic { user_id } => {
            match runtime.confirm_mnemonic(&user_id).await {
                Ok(()) => Ok(UserResponse::MnemonicConfirmed),
                Err(e) => Ok(UserResponse::Error {
                    message: e.to_string(),
                }),
            }
        }
        UserRequest::GetRecoveryStatus { user_id } => match runtime.get_recovery_status(&user_id) {
            Ok(status) => Ok(UserResponse::RecoveryStatus {
                mnemonic_confirmed: status.mnemonic_confirmed,
                pin_set: status.pin_set,
                escrow_set: status.escrow_set,
                guardian_count: status.guardian_count,
            }),
            Err(e) => Ok(UserResponse::Error {
                message: e.to_string(),
            }),
        },

        // -- Key health -------------------------------------------------------
        UserRequest::GetKeyHealth { user_id } => match runtime.get_key_health(&user_id) {
            Ok(h) => {
                use kotton_wire::ipc::{KeyHealth, RecoveryLayerStatus};
                Ok(UserResponse::KeyHealthInfo(KeyHealth {
                    root_algorithm: h.root_algorithm,
                    key_version: h.key_version,
                    last_rotated_at: h.last_rotated_at,
                    rotation_policy_days: h.rotation_policy_days,
                    rotation_due: h.rotation_due,
                    recovery_layers: h
                        .recovery_layers
                        .into_iter()
                        .map(|l| RecoveryLayerStatus {
                            layer: l.layer,
                            active: l.active,
                            last_tested_at: l.last_tested_at,
                        })
                        .collect(),
                }))
            }
            Err(e) => Ok(UserResponse::Error {
                message: e.to_string(),
            }),
        },

        // -- Window registry --------------------------------------------------
        UserRequest::WindowOpened {
            app_id,
            instance_id,
            title,
        } => match uuid::Uuid::parse_str(&instance_id) {
            Ok(id) => {
                // The owner comes from the session, never from the request. A
                // client that could name its own owner could claim
                // WindowOwner::System and draw something the shell renders as a
                // login prompt.
                let uid = handed(&session_user)?.as_str().to_owned();
                kotton_surface::window_opened(
                    &**window_registry,
                    kotton_surface::WindowOwner::User(uid),
                    app_id,
                    id,
                    title,
                );
                Ok(UserResponse::WindowAck)
            }
            Err(e) => Ok(UserResponse::Error {
                message: format!("invalid instance_id: {e}"),
            }),
        },
        UserRequest::WindowClosed { instance_id } => match uuid::Uuid::parse_str(&instance_id) {
            Ok(id) => {
                let uid = handed(&session_user)?.as_str().to_owned();
                kotton_surface::window_closed(
                    &**window_registry,
                    &kotton_surface::WindowOwner::User(uid),
                    id,
                );
                Ok(UserResponse::WindowAck)
            }
            Err(e) => Ok(UserResponse::Error {
                message: format!("invalid instance_id: {e}"),
            }),
        },
        UserRequest::WindowList => {
            use kotton_wire::ipc::WindowStateDto;
            let uid = handed(&session_user)?.as_str().to_owned();
            let windows = kotton_surface::window_list(
                &**window_registry,
                &kotton_surface::WindowOwner::User(uid),
            )
            .into_iter()
            .map(|w| WindowStateDto {
                app_id: w.app_id,
                instance_id: w.instance_id.to_string(),
                title: w.title,
                badge: w.badge,
                progress: w.progress,
                attention: w.attention,
            })
            .collect();
            Ok(UserResponse::WindowList { windows })
        }

        // -- Trust registry + grant management (Step 8 / identity_model) ------
        UserRequest::TrustAdd { org_did, .. } => {
            let user_db =
                session_db().await?;
            kotton_grant::daemon::grants::trust_add(&user_db, org_did).await
        }
        UserRequest::TrustRemove { org_did, .. } => {
            let user_db =
                session_db().await?;
            kotton_grant::daemon::grants::trust_remove(&user_db, org_did).await
        }
        UserRequest::TrustList { .. } => {
            let user_db =
                session_db().await?;
            kotton_grant::daemon::grants::trust_list(&user_db).await
        }
        UserRequest::GrantRevoke { envelope_id, .. } => {
            let user_db =
                session_db().await?;
            kotton_grant::daemon::grants::grant_revoke(&user_db, envelope_id).await
        }
        UserRequest::GrantImport { envelope_json, .. } => {
            let user_db =
                session_db().await?;
            kotton_grant::daemon::grants::grant_import(&user_db, db, envelope_json).await
        }

        // -- Org identity â€” single-key (Step 9 / identity_model) -------------
        UserRequest::OrgNew { user_id, name } => {
            let user_db = session_db().await?;
            kotton_org::daemon::orgs::org_new(&user_db, &user_id, name, runtime.secrets()).await
        }
        UserRequest::OrgShow { org_did, .. } => {
            let user_db =
                session_db().await?;
            kotton_org::daemon::orgs::org_show(&user_db, org_did).await
        }
        UserRequest::OrgList { user_id } => {
            let user_db = session_db().await?;
            kotton_org::daemon::orgs::org_list(&user_db, &user_id, runtime.secrets()).await
        }
        UserRequest::OrgGrantIssue {
            user_id,
            org_did,
            member_did,
            caps,
            ttl_secs,
            node_did,
        } => {
            let user_db = session_db().await?;
            kotton_org::daemon::orgs::org_grant_issue(
                &user_db,
                &user_id,
                org_did,
                member_did,
                caps,
                ttl_secs,
                node_did,
                runtime.secrets(),
            )
            .await
        }
        UserRequest::OrgGrantList { org_did, .. } => {
            let user_db =
                session_db().await?;
            kotton_org::daemon::orgs::org_grant_list(&user_db, org_did).await
        }
        UserRequest::OrgMemberRemove {
            org_did,
            member_did,
            ..
        } => {
            let user_db =
                session_db().await?;
            // Two authorities, in the order the combined version used: `org`
            // says which envelopes the member holds, `grant` revokes them, then
            // `org` forgets the tracking rows. A failed revoke leaves those rows
            // intact, so the operation stays retryable.
            let ids =
                kotton_org::daemon::orgs::org_member_envelope_ids(&user_db, &org_did, &member_did)
                    .await?;
            for id in &ids {
                kotton_grant::daemon::db::grant_db::revoke_envelope(db, id).await?;
            }
            kotton_org::daemon::orgs::org_member_forget(
                &user_db,
                org_did,
                member_did,
                ids.len() as u32,
            )
            .await
        }

        // -- A root an org owns: an organisation's records are imported into a root
        UserRequest::OrgRootCreate { user_id, org_did, name } => {
            let user_db = session_db().await?;
            let (own_aid, mut set) = match super::org_roots::open_roots(users, base, &user_id) {
                Ok(opened) => opened,
                Err(message) => return Ok(UserResponse::Error { message }),
            };
            super::org_roots::org_root_create(
                &mut set,
                &own_aid,
                &user_db,
                runtime.secrets(),
                &user_id,
                org_did,
                name,
            )
            .await
        }
        UserRequest::OrgRootInvite { user_id, root, member } => {
            let user_db = session_db().await?;
            let (own_aid, mut set) = match super::org_roots::open_roots(users, base, &user_id) {
                Ok(opened) => opened,
                Err(message) => return Ok(UserResponse::Error { message }),
            };
            super::org_roots::org_root_invite(
                &mut set,
                &own_aid,
                &user_db,
                db,
                runtime.secrets(),
                &user_id,
                root,
                member,
            )
            .await
        }

        // -- Org identity â€” FROST multi-sig (Step 10 / identity_model) --------
        UserRequest::OrgFrostNew {
            user_id,
            name,
            threshold,
            total,
        } => {
            let user_db = session_db().await?;
            kotton_org::daemon::frost_orgs::org_frost_new(
                &user_db,
                &user_id,
                name,
                threshold,
                total,
                runtime.secrets(),
            )
            .await
        }
        UserRequest::OrgFrostJoin {
            user_id,
            name,
            org_did,
            share_hex,
            participant_idx,
        } => {
            let user_db = session_db().await?;
            kotton_org::daemon::frost_orgs::org_frost_join(
                &user_db,
                &user_id,
                name,
                org_did,
                share_hex.expose().to_owned(),
                participant_idx,
                runtime.secrets(),
            )
            .await
        }
        UserRequest::OrgFrostSignBegin {
            user_id,
            org_did,
            member_did,
            caps,
            ttl_secs,
            node_did,
        } => {
            let user_db = session_db().await?;
            kotton_org::daemon::frost_orgs::org_frost_sign_begin(
                &user_db,
                &user_id,
                org_did,
                member_did,
                caps,
                ttl_secs,
                node_did,
                runtime.secrets(),
            )
            .await
        }
        UserRequest::OrgFrostSignContribute {
            user_id,
            session_id,
            org_did,
            message_hex,
            coordinator_id_hex,
            coordinator_commitment_hex,
        } => {
            let user_db = session_db().await?;
            kotton_org::daemon::frost_orgs::org_frost_sign_contribute(
                &user_db,
                &user_id,
                session_id,
                org_did,
                message_hex,
                coordinator_id_hex,
                coordinator_commitment_hex,
            )
            .await
        }
        UserRequest::OrgFrostSignFinalize {
            user_id,
            session_id,
            cosigner_id_hex,
            cosigner_commitment_hex,
            cosigner_share_hex,
        } => {
            let user_db = session_db().await?;
            kotton_org::daemon::frost_orgs::org_frost_sign_finalize(
                &user_db,
                &user_id,
                session_id,
                cosigner_id_hex,
                cosigner_commitment_hex,
                cosigner_share_hex.expose().to_owned(),
            )
            .await
        }

        // -- Peer messaging ---------------------------------------------------
        //
        // The messaging domain asks for six capabilities, and no one object here
        // holds all of them: four are the machine's, and residency is the
        // daemon's own. `DaemonMessageHost` joins them so the domain names
        // neither.
        UserRequest::MessageChannelCreate {
            user_id,
            channel_did,
        } => {
            kotton_msg::daemon::messages::message_channel_create(
                &msg_host(runtime, users, record_stores),
                user_id,
                channel_did,
            )
            .await
        }

        UserRequest::MessageChannelGrantKey {
            user_id,
            channel_did,
            member_did,
            backfill,
        } => {
            kotton_msg::daemon::messages::message_channel_grant_key(
                &msg_host(runtime, users, record_stores),
                user_id,
                channel_did,
                member_did,
                backfill,
            )
            .await
        }

        UserRequest::MessageChannelRemoveMember {
            user_id,
            channel_did,
            member_did,
        } => {
            kotton_msg::daemon::messages::message_channel_remove_member(
                &msg_host(runtime, users, record_stores),
                user_id,
                channel_did,
                member_did,
            )
            .await
        }

        UserRequest::MessageChannelLeave { user_id, channel_did } => {
            kotton_msg::daemon::messages::message_channel_leave(
                &msg_host(runtime, users, record_stores),
                user_id,
                channel_did,
            )
            .await
        }

        UserRequest::MessageSend {
            user_id,
            recipient_did,
            body,
            thread_id,
        } => {
            let resp = kotton_msg::daemon::messages::message_send(
                &msg_host(runtime, users, record_stores),
                user_id,
                recipient_did,
                body,
                thread_id,
            )
            .await;
            if matches!(resp, Ok(UserResponse::MessageSent { .. })) {
                sync_engine.wake_background();
            }
            resp
        }

        UserRequest::MessageChannelSend {
            user_id,
            channel_did,
            body,
        } => {
            let resp = kotton_msg::daemon::messages::message_channel_send(
                &msg_host(runtime, users, record_stores),
                user_id,
                channel_did,
                body,
            )
            .await;
            if matches!(resp, Ok(UserResponse::MessageSent { .. })) {
                sync_engine.wake_background();
            }
            resp
        }

        UserRequest::MessageChannelHistory {
            user_id,
            channel_did,
            before_id,
            limit,
        } => {
            kotton_msg::daemon::messages::message_channel_history(
                &msg_host(runtime, users, record_stores),
                user_id,
                channel_did,
                before_id,
                limit,
            )
            .await
        }

        UserRequest::MessagePollInbox { user_id } => {
            kotton_msg::daemon::messages::message_poll_inbox(
                &msg_host(runtime, users, record_stores),
                user_id,
            )
            .await
        }
        UserRequest::MessageDeliveries { user_id, peer_did } => {
            kotton_msg::daemon::messages::message_deliveries(
                &msg_host(runtime, users, record_stores),
                user_id,
                peer_did,
            )
            .await
        }
        UserRequest::MessageUnreadCount { user_id } => {
            unread_count(runtime, users, record_stores, user_id).await
        }
        UserRequest::MessageMarkRead {
            user_id,
            peer_did,
            filed_at,
            message_id,
        } => mark_read(users, user_id, peer_did, filed_at, message_id).await,
        UserRequest::MessageDecryptDm {
            user_id,
            body,
            nonce,
            ephemeral_pub,
        } => {
            kotton_msg::daemon::messages::message_decrypt_dm(
                &msg_host(runtime, users, record_stores),
                user_id,
                body,
                nonce,
                ephemeral_pub,
            )
            .await
        }
        UserRequest::MessageDecryptChannel {
            user_id,
            channel_did,
            body,
            nonce,
        } => {
            kotton_msg::daemon::messages::message_decrypt_channel(
                &msg_host(runtime, users, record_stores),
                user_id,
                channel_did,
                body,
                nonce,
            )
            .await
        }

        // SubscribeEvents is handled in the outer closure before reaching here;
        // this arm exists only to satisfy exhaustiveness.
        UserRequest::SubscribeEvents { .. } => Ok(UserResponse::Error {
            message: "SubscribeEvents must be sent on a dedicated streaming connection".to_string(),
        }),

        // VfsWatch is also handled in the outer closure.
        UserRequest::VfsWatch { .. } => Ok(UserResponse::Error {
            message: "VfsWatch must be sent on a dedicated streaming connection".to_string(),
        }),

        // The streamed ceremony verbs are handled in the outer closure like
        // SubscribeEvents/VfsWatch; these arms exist only for exhaustiveness.
        UserRequest::DeviceAdd { .. } => Ok(UserResponse::Error {
            message: "DeviceAdd must be sent on a dedicated streaming connection".to_string(),
        }),
        UserRequest::DeviceJoin { .. } => Ok(UserResponse::Error {
            message: "DeviceJoin must be sent on a dedicated streaming connection".to_string(),
        }),
        UserRequest::ContactPairStart { .. } => Ok(UserResponse::Error {
            message: "ContactPairStart must be sent on a dedicated streaming connection"
                .to_string(),
        }),
        UserRequest::ContactPairJoin { .. } => Ok(UserResponse::Error {
            message: "ContactPairJoin must be sent on a dedicated streaming connection".to_string(),
        }),
        // Peer-only: served in `handle_peer_request` to a device the
        // handshake admitted. There is no IPC caller it makes sense for.
        UserRequest::RecoveryFetch { .. } => Ok(UserResponse::Error {
            message: "RecoveryFetch is served only over a peer connection".to_string(),
        }),
        UserRequest::RecoveryStore { .. } => Ok(UserResponse::Error {
            message: "RecoveryStore is served only over a peer connection".to_string(),
        }),
        // The browser channel's outbound direction: it answers with
        // a stream, so it is served in the acceptor closure like the ceremony
        // verbs, and never here.
        UserRequest::BrowserOutbound { .. } => Ok(UserResponse::Error {
            message: "BrowserOutbound must be sent on a dedicated streaming connection".to_string(),
        }),
        // A carrier's link verbs are answered in the acceptor closure: the one
        // read as a stream, the other where it can wait on its bytes being read.
        UserRequest::GatewayOpen | UserRequest::GatewayBytes { .. } => Ok(UserResponse::GatewayEnded),
        // A relay's introduction is asked by one of the person's devices over a
        // peer connection, never here.
        UserRequest::Introduce { .. } => Ok(UserResponse::Error {
            message: "Introduce is served only over a peer connection, to one of the person's devices"
                .to_string(),
        }),
        // A vault's verbs: a device speaks them *to* its vault
        // over the peer transport, and nothing speaks them to a device.
        UserRequest::HoldDoors { .. } => Ok(UserResponse::Error {
            message: "HoldDoors is a vault's verb, served only over a peer connection".to_string(),
        }),
        UserRequest::TakeDeliveries { .. } => Ok(UserResponse::Error {
            message: "TakeDeliveries is a vault's verb, served only over a peer connection"
                .to_string(),
        }),
        UserRequest::CarryFrame { .. } => Ok(UserResponse::Error {
            message: "CarryFrame is a vault's verb, served only over a peer connection"
                .to_string(),
        }),
        UserRequest::TenantDevice { .. } => Ok(UserResponse::Error {
            message: "TenantDevice is a vault's verb, served only over a peer connection"
                .to_string(),
        }),
        UserRequest::TenantDriveMake { .. }
        | UserRequest::TenantDrives { .. }
        | UserRequest::TenantDriveName { .. }
        | UserRequest::TenantDriveRetire { .. }
        | UserRequest::TenantDriveHold { .. }
        | UserRequest::TenantDriveLetGo { .. } => Ok(UserResponse::Error {
            message: format!("{request_name} is a vault's verb, served only over a peer connection"),
        }),
        // The browsers a person admitted, and the revoke that un-admits one
        // (Article IV). Both `Local`; the revoke ends the browser's
        // live channel as well as its row — `browser_channel::revoke` says how.
        UserRequest::BrowserDeviceList { user_id } => {
            let db = session_db().await?;
            let browsers = kotton_device::config::ops::list_browser_devices(&db, &user_id).await?;
            Ok(UserResponse::BrowserDevices { browsers })
        }
        UserRequest::BrowserDeviceRevoke { user_id, name } => {
            let db = session_db().await?;
            match super::browser_channel::revoke(&ctx.browser_admissions(), &db, &user_id, &name)
                .await?
            {
                Some(channels_closed) => Ok(UserResponse::BrowserDeviceRevoked { channels_closed }),
                None => Ok(UserResponse::Error {
                    message: format!("no browser named '{name}' is admitted for {user_id}"),
                }),
            }
        }
        // Handled in the outer connection closure: WebShellPair streams
        // like DeviceAdd, and BrowserFrame keeps per-connection channel state. These
        // arms exist only for exhaustiveness.
        UserRequest::WebShellPair { .. } => Ok(UserResponse::Error {
            message: "WebShellPair must be sent on a dedicated streaming connection".to_string(),
        }),
        UserRequest::BrowserFrame { .. } => Ok(UserResponse::Error {
            message: "BrowserFrame is handled on the gateway relay connection".to_string(),
        }),
        // The verdict a person gives when they have compared six digits. It is a
        // single response — it fires the parked ceremony's oneshot and says so —
        // so it belongs here, where every caller reaches it: the acceptor
        // closure intercepted it, which meant a browser confirming inside its
        // sealed channel (`dispatch_inner`, which routes single-response verbs
        // through this function) was told the verb "is handled by the
        // streaming-ceremony path" and the ceremony it was in timed out.
        //
        // One implementation, called by both paths — the same move the trust
        // floor makes (`origin_refusal`), and for the same reason: an interception is a second home, and the
        // path that does not pass through it gets the stub.
        UserRequest::PairConfirmCode { token, matches, .. } => {
            kotton_peer::daemon::nodes::confirm_code(pending_confirms, token.expose().to_owned(), matches).await
        }

        // -- Runtime inspection -----------------------------------------------
        UserRequest::DaemonSidecars => {
            handlers::device_config::daemon_sidecars(sidecar_states).await
        }
        UserRequest::IpcSessions => handlers::device_config::ipc_sessions(ipc_sessions).await,

        // -- Network status ---------------------------------------------------
        UserRequest::VfsReport {
            connected_peers: peers,
        } => handlers::device_config::vfs_report(connected_peers, peers).await,
        UserRequest::SyncStatus { user_id } => {
            handlers::device_config::sync_status(
                user_id,
                sidecar_states,
                connected_peers,
                sync_engine,
            )
            .await
        }
        UserRequest::NetworkStatus { user_id } => {
            let relay = runtime.reachability().relay_readout();
            handlers::device_config::network_status(
                db,
                device_db,
                user_id,
                sidecar_states,
                connected_peers,
                relay,
            )
            .await
        }
        UserRequest::ReachStatus { .. } => Ok(handlers::device_config::reach_status(
            runtime.reachability().relay_readout(),
        )),

        // -- Storage mounts hot-reload ----------------------------------------
        UserRequest::StorageReload { user_id } => {
            let Some(user_rt) = users.get(&user_id) else {
                return Ok(UserResponse::Error {
                    message: format!("user runtime '{user_id}' is not loaded"),
                });
            };
            match runtime.rebuild_storage_mounts(&user_rt).await {
                Ok(()) => Ok(UserResponse::Ok),
                Err(e) => Ok(UserResponse::Error {
                    message: e.to_string(),
                }),
            }
        }

        // -- Peer-only sync notifications -------------------------------------
        // These are only dispatched via handle_peer_request; local IPC callers
        // cannot send them.
        UserRequest::SyncAvailable { .. }
        | UserRequest::RecordSyncAvailable { .. } => Ok(UserResponse::Error {
            message: "sync notifications are only accepted over peer connections".to_string(),
        }),
        // -- Display server / kuid --------------------------------------------
        // The kuserd → kuid direction had four arms here, returning "surface
        // requests are kuserd→kuid internal protocol". They are gone: those
        // variants are `KuidRequest` now, on kuid's own socket, so the direction
        // rule is the type and there is nothing left to reject.
    }
}

// (load_nat_config moved to kotton_device::config::db)

/// `user_id`'s resident store and record store, or the sentence saying
/// which is missing — for the verbs over the person's drives and pins, which
/// read and write both.
fn resident_with_records(
    runtime: &kotton_device::DeviceRuntime,
    users: &crate::residency::UserRegistry,
    record_stores: &crate::residency::RecordStores,
    user_id: &str,
) -> Result<(std::sync::Arc<kotton_store::runtime::user::UserStore>, std::sync::Arc<kotton_record::SqliteRecordStore>), String> {
    let Some(store) = users.get(user_id) else {
        return Err(format!("user runtime '{user_id}' is not loaded"));
    };
    match record_stores.get_or_open(runtime.base_dir(), user_id, runtime.secrets()) {
        Ok(records) => Ok((store, records)),
        Err(e) => Err(format!("{user_id}'s records do not open: {e}")),
    }
}

#[cfg(test)]
mod vfs_watch_opening_frame_tests {
    use super::handle_vfs_watch;
    use kotton_sync::engine::FsWatchState;
    use kotton_wire::UserResponse;
    use std::sync::Arc;

    /// The refusal this test was written for.
    ///
    /// A watcher that never registered used to open the stream with
    /// `VfsWatchEnd` — the same frame the daemon sends when it is shutting down.
    /// `ksyncd` reads `VfsWatchEnd` as "stop", so inotify instance exhaustion —
    /// the condition a watcher test meets under a loaded suite, and the one the
    /// sidecar's fallback poll exists to survive —
    /// terminated the sidecar, and a restart re-subscribed into the same
    /// immediate end. The two facts now have two frames.
    #[tokio::test]
    async fn a_watcher_that_never_registered_opens_with_failed_not_end() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (_change_tx, change_rx) = tokio::sync::broadcast::channel(16);
        let (_state_tx, state_rx) = tokio::sync::watch::channel(FsWatchState::Failed(Arc::from(
            "too many open files (os error 24)",
        )));

        let mut rx = handle_vfs_watch(dir.path(), "alice".to_string(), vec![], change_rx, state_rx).await;

        let first = tokio::time::timeout(std::time::Duration::from_secs(30), rx.recv())
            .await
            .expect("a failed watch answers rather than leaving the subscriber waiting")
            .expect("the handler sends a frame before closing");

        match first {
            UserResponse::VfsWatchFailed { reason } => assert!(
                reason.contains("os error 24"),
                "the frame carries the watcher's own reason, got {reason:?}"
            ),
            UserResponse::VfsWatchEnd => panic!(
                "VfsWatchEnd means the daemon is going away and tells a client to \
                 exit; a watch that could not be established is not that"
            ),
            other => panic!("expected VfsWatchFailed, got {other:?}"),
        }
    }

    /// And a watcher that did register still opens with readiness, so the
    /// failure path above is a branch rather than the only behaviour.
    #[tokio::test]
    async fn a_registered_watcher_opens_with_ready() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (_change_tx, change_rx) = tokio::sync::broadcast::channel(16);
        let (_state_tx, state_rx) = tokio::sync::watch::channel(FsWatchState::Watching);

        let mut rx = handle_vfs_watch(dir.path(), "alice".to_string(), vec![], change_rx, state_rx).await;

        let first = tokio::time::timeout(std::time::Duration::from_secs(30), rx.recv())
            .await
            .expect("a registered watch answers promptly")
            .expect("the handler sends its opening frame");

        assert!(
            matches!(first, UserResponse::VfsWatchReady),
            "a registered watch opens with VfsWatchReady, got {first:?}"
        );
    }
}

#[cfg(test)]
mod kinds_tests {
    use super::{Kind, KINDS};
    use std::collections::BTreeSet;

    fn named(which: impl Fn(Kind) -> bool) -> BTreeSet<&'static str> {
        KINDS.iter().filter(|(_, kind)| which(*kind)).map(|(verb, _)| *verb).collect()
    }

    /// The verbs that do not end with their session are these and no others: a verb
    /// moved into or out of them is a change to this case.
    #[test]
    fn the_verbs_that_run_to_their_end_are_these() {
        assert_eq!(KINDS.len(), named(|_| true).len(), "each verb is classified once");
        assert_eq!(
            named(|kind| matches!(kind, Kind::RunsToItsEnd(_))),
            BTreeSet::from([
                "WriteFile", "DeleteFile", "ResolveConflict", "PurgeFile", "OperatorMint",
                "OperatorForget", "OperatorEnrol", "OperatorEnrolLines", "AsOperator",
                "DriveCreate", "DriveMove", "PinSet", "WriteSealed", "RemoteAdd", "RemoteRemove",
                "StorageReload", "SyncMount", "PairNodeEphemeral", "NodeRevoke", "PeerAdd",
                "SyncDrives", "SessionEnd", "RendezvousSet", "RelayStand", "ModelAdd",
                "ModelWeights", "ModelRemove", "ModelUse", "LocalDoor", "QuicGatewaySet",
                "WebShellSet", "BrowserDeviceRevoke", "RecordInsert", "RecordDelete", "Import",
                "SchemaRegister", "UnregisterHandler", "SetDefaultHandler", "AppInstall",
                "AppUninstall", "ExtensionInstall", "ExtensionRemove", "AppLaunch",
                "AppMessage", "OrgNew", "OrgGrantIssue", "OrgMemberRemove", "OrgRootCreate",
                "OrgRootInvite", "OrgFrostNew", "OrgFrostJoin", "OrgFrostSignBegin",
                "OrgFrostSignFinalize", "ContactAdd", "MessageSend", "MessageChannelSend",
                "MessageChannelCreate", "MessageChannelGrantKey", "MessageChannelRemoveMember",
                "MessageChannelLeave", "MessageMarkRead", "WindowOpened", "WindowClosed"
            ]),
        );
        assert_eq!(
            named(|kind| matches!(kind, Kind::ReadRunsToItsEnd(_))),
            BTreeSet::from(["ReadFile", "ReadSealed", "Status", "PinList", "DriveList", "DriveShow"]),
            "the reads whose answer follows their session; none ends a session itself",
        );
        assert_eq!(
            named(|kind| kind == Kind::TakesTheLock),
            BTreeSet::from([
                "LogoutUser", "AddRecoveryPhrase", "RotateIdentity", "SetLockPolicy",
                "LockCustody", "BindDeviceHardware"
            ]),
        );
        assert_eq!(
            named(|kind| kind == Kind::NoSession),
            BTreeSet::from([
                "CreateUser", "LoginWithRecoveryKey", "Recover", "Authenticate",
                "UnlockWithPin", "DeviceJoin", "DeviceInvite", "PairConfirmCode", "DeviceName",
                "CallerInfo", "ListUsers", "GetActiveSession", "GetNodeIdentity",
                "GetUnlockMethods", "GetUnlockState", "LockSession"
            ]),
        );
        for (verb, kind) in KINDS {
            let kept = matches!(
                kind,
                Kind::RunsToItsEnd(_) | Kind::ReadRunsToItsEnd(_) | Kind::TakesTheLock | Kind::NoSession
            );
            assert_eq!(kind.ends_with_its_session(), !kept, "{verb}");
            assert_eq!(kind.answer_follows_its_session(), matches!(kind, Kind::ReadRunsToItsEnd(_)), "{verb}");
        }
    }
}


#[cfg(test)]
#[path = "session_read_tests.rs"]
mod session_read_tests;

#[cfg(test)]
#[path = "kept_schema_tests.rs"]
mod kept_schema_tests;

#[cfg(test)]
#[path = "node_notes_tests.rs"]
mod node_notes_tests;

#[cfg(test)]
#[path = "write_wake_tests.rs"]
mod write_wake_tests;

#[cfg(test)]
#[path = "principal_choice_tests.rs"]
mod principal_choice_tests;

#[cfg(test)]
#[path = "person_name_tests.rs"]
mod person_name_tests;
