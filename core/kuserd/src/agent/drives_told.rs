// SPDX-License-Identifier: AGPL-3.0-or-later
//! Telling a person's running apps that a drive they hold changed.
//!
//! What a drive is, is read here before a verb that may change it and again after, out of this
//! device's own records, and the apps are told of what differs. So no verb says what it changed,
//! and one that changed nothing tells nobody. A verb whose work goes on after its answer is read
//! again when that work ends: a pass the person asked for, and a ceremony that admits a device or a
//! storage. So is a pass a host's word of a change began ([`super::held_channel`]), which is where a
//! drive made on another of the person's devices is learned of. Any other pass nobody asked for tells
//! no app; an app learns what it changed the next time it asks.
//!
//! Nothing here reaches a storage or a peer: it is a word between this daemon and the apps it runs.

use super::{AgentContext, UserRequest, UserResponse};
use kotton_app::daemon::apps::{drives_now, tell_drives_changed, Drives};
use kotton_device::users::pairing::CeremonyEnded;
use kotton_sync::engine::AwaitResult;

/// How long a pass is waited for at a time, and then again until it has ended.
const PASS_LOOK: std::time::Duration = std::time::Duration::from_secs(60);

/// The drives of those whose drives a verb may change, as they were before it.
pub(super) struct Before(Vec<(String, Drives)>);

/// Whether `request` may make a drive or change what one is.
fn may_change_drives(request: &UserRequest) -> bool {
    matches!(
        request,
        UserRequest::DriveCreate { .. }
            | UserRequest::DriveRename { .. }
            // Each keeps what the storages answered of the person's drives.
            | UserRequest::DriveList { .. }
            | UserRequest::DriveShow { .. }
            | UserRequest::DriveMove { .. }
            | UserRequest::PinSet { .. }
            // The storage that keeps a drive is the person's own by the credential they hold.
            | UserRequest::OperatorEnrol { .. }
            | UserRequest::OperatorEnrolLines { .. }
            | UserRequest::OperatorForget { .. }
            | UserRequest::NodeRevoke { .. }
            // The storage is recorded as the one that keeps the person's things.
            | UserRequest::Recover { .. }
            // A key added again under another label calls the storage it is by that.
            | UserRequest::PeerAdd { .. }
            // A pass writes what this device keeps whole, and reads what the storages and the other
            // devices say.
            | UserRequest::SyncDrives { .. }
            | UserRequest::SyncMount { .. }
            // A drive kept here says this device's name.
            | UserRequest::DeviceName { new_name: Some(_) }
    )
}

/// What is to be compared once `request` is answered: the drives of `session`'s person, or, where
/// the verb is about the device, of each person whose store is open. `None` for any other verb.
pub(super) async fn before(ctx: &AgentContext, request: &UserRequest, session: Option<&str>) -> Option<Before> {
    if !may_change_drives(request) {
        return None;
    }
    let people = match session {
        Some(person) => vec![person.to_owned()],
        None => ctx.users.ids(),
    };
    let mut all = Vec::new();
    for person in people {
        let drives = drives_now(&ctx.app_host(), &person).await;
        all.push((person, drives));
    }
    Some(Before(all))
}

/// The pass that `answered` says was begun and is not waited for.
pub(super) fn pass_begun_by(answered: &std::io::Result<UserResponse>) -> Option<String> {
    match answered {
        Ok(UserResponse::SyncStarted { job_id, .. }) => Some(job_id.clone()),
        _ => None,
    }
}

/// What a ceremony that `person` asks for holds until it has ended, when what it changed of their
/// drives is told, their sync helper is started if it now has a node to reach, and a channel is held
/// to a storage it added: it is answered as a stream, and may go on after the stream is left.
pub(super) async fn at_the_end_of_a_ceremony(ctx: &AgentContext, person: &str) -> CeremonyEnded {
    let before = Before::of(ctx, person).await;
    let (held, ended) = tokio::sync::oneshot::channel();
    let (ctx, person) = (ctx.clone(), person.to_owned());
    tokio::spawn(async move {
        // Nothing is sent: it ends by being let go of.
        let _ = ended.await;
        super::ensure_ksyncd(&ctx, &person).await;
        ctx.holding.look();
        before.tell(ctx, None);
    });
    held
}

impl Before {
    /// `person`'s drives as they are now.
    pub(super) async fn of(ctx: &AgentContext, person: &str) -> Self {
        Self(vec![(person.to_owned(), drives_now(&ctx.app_host(), person).await)])
    }

    /// Tell the apps, once `pass` has ended where there is one, on a task of its own: an app may be
    /// long about its answer, and the verb's answer does not wait for it.
    pub(super) fn tell(self, ctx: AgentContext, pass: Option<String>) {
        tokio::spawn(async move {
            if let Some(pass) = pass {
                while matches!(ctx.sync_engine.await_job(&pass, PASS_LOOK).await, AwaitResult::Timeout) {}
            }
            for (person, before) in self.0 {
                let occupant = super::occupant_host::occupant_host(
                    &ctx.runtime,
                    &ctx.users,
                    &ctx.sessions,
                    &ctx.base,
                    &ctx.db,
                    &ctx.user_dbs,
                    &ctx.device_db,
                    &ctx.connected_peers,
                );
                tell_drives_changed(&ctx.app_host(), &ctx.live_instances, &person, &before, Some(&occupant)).await;
            }
        });
    }
}
