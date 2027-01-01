// SPDX-License-Identifier: AGPL-3.0-or-later
//! When a device asks its home network where one of its person's hosts is, and where it may
//! (`kotton_device`'s `find_host` is the ask itself).
//!
//! **Where**: on the network this device last reached that host on, at a private address on its own
//! link, and on no other. That network's mark is kept beside the host's address
//! ([`kotton_peer::daemon::db::keep_home_mark`]), for each host by its key, written by a dial that
//! reached it there ([`Finds::reached`]). A host reached at no such address has no mark, and is
//! never asked for. Nor is the host kept on this computer, whose address its keeper knows.
//!
//! **When**: as a dial of the channel held to the host finds nothing answering
//! ([`super::held_channel`]), once in a person's unlock, and once more where the device has been
//! seen on another network since ([`Finds::seek`]). No clock asks again. A person who is locked
//! holds no channel, and neither does one who set the channel off, so neither asks.

use super::held_channel::Storage;
use super::AgentContext;
use kotton_peer::daemon::db::{home_mark, keep_home_mark, move_paired_node};
use kotton_peer::home_network::{is_at_home, HomeNetworkHere};
use kotton_peer::local_door::RouterKey;
use sqlx::SqlitePool;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

/// How long an ask with no answer is up.
const UP_FOR: Duration = Duration::from_secs(30);

/// The asks of one person, in one unlock of theirs.
pub(super) struct Finds {
    pub(super) ctx: Weak<AgentContext>,
    pub(super) db: Arc<SqlitePool>,
    pub(super) person: String,
    /// The hosts asked for since this device was last seen on a network that is not theirs.
    pub(super) asked: Mutex<HashSet<Storage>>,
}

/// The mark to keep for a host reached at `at`, where this device is `here`: its router's, where
/// that is a private address on its own link.
fn mark_of(here: HomeNetworkHere, at: SocketAddr) -> Option<RouterKey> {
    here.on.filter(|on| is_at_home(*on, at.ip())).and(here.router)
}

impl Finds {
    /// The daemon's context, for a host that is not the one kept on this computer.
    async fn for_a_host_elsewhere(&self, host: &Storage) -> Option<Arc<AgentContext>> {
        let ctx = self.ctx.upgrade()?;
        (ctx.home_hosts.keeps_for(&self.person).await.as_ref() != Some(host)).then_some(ctx)
    }

    /// `host` was reached at `at`: keep the mark of the network that is, where it has one.
    pub(super) async fn reached(&self, host: &Storage, at: SocketAddr) {
        let Some(ctx) = self.for_a_host_elsewhere(host).await else { return };
        let Some(mark) = mark_of(ctx.home_hosts.network(None).await, at) else { return };
        if let Err(e) = keep_home_mark(&self.db, &self.person, host, mark).await {
            tracing::warn!(error = %e, "the network a host was reached on could not be kept; it is not asked for there");
        }
    }

    /// `host` does not answer where this device holds it to be: ask for it, where that is to be
    /// done now, and keep the address it answers with in place of the one held.
    pub(super) async fn seek(&self, host: &Storage) -> Option<SocketAddr> {
        let ctx = self.for_a_host_elsewhere(host).await?;
        let mark = home_mark(&self.db, &self.person, host).await.ok().flatten()?;
        let here = ctx.home_hosts.network(Some(mark)).await;
        if here.router? != mark {
            self.asked.lock().unwrap().remove(host);
            return None;
        }
        let on = here.on?;
        if !self.asked.lock().unwrap().insert(*host) {
            return None;
        }
        let (runtime, ended) = (Arc::clone(&ctx.runtime), ctx.holding.an_ask_ends(UP_FOR));
        // The daemon's end is not held up by an ask.
        drop(ctx);
        let found = runtime.ask_for_a_host(&self.person, host, on, ended).await.unwrap_or_else(|e| {
            tracing::debug!(error = %e, "a host was not asked for");
            self.asked.lock().unwrap().remove(host);
            None
        })?;
        if let Err(e) = move_paired_node(&self.db, &self.person, host, found).await {
            tracing::warn!(error = %e, "where a host is now could not be kept");
        }
        Some(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// **A host reached at an address that is not private, or not on the device's link, keeps no
    /// mark**, so it is never asked for; nor does one on a network that cannot be told.
    #[test]
    fn a_host_reached_at_an_address_that_is_not_private_keeps_no_mark() {
        let home = RouterKey::of_gateway_mac([1; 6]);
        let here = HomeNetworkHere { router: Some(home), on: Some("172.16.4.31/8".parse().unwrap()) };
        assert_eq!(mark_of(here, "172.16.9.7:7710".parse().unwrap()), Some(home));
        for at in ["172.200.0.1:7710", "203.0.113.9:7710", "192.168.4.7:7710", "[fe80::1]:7710"] {
            assert_eq!(mark_of(here, at.parse().unwrap()), None, "{at}");
        }
        assert_eq!(mark_of(HomeNetworkHere { on: None, ..here }, "172.16.9.7:7710".parse().unwrap()), None);
        assert_eq!(mark_of(HomeNetworkHere { router: None, ..here }, "172.16.9.7:7710".parse().unwrap()), None);
    }
}
