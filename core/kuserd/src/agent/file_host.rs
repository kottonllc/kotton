// SPDX-License-Identifier: AGPL-3.0-or-later
//! The daemon's implementation of [`FileHost`].
//!
//! The handlers used to hold `&DeviceRuntime` and call `.secrets()`, which gave
//! them the whole of custody — every identity signing key, every operational
//! CEK — to pin a mount's key domain. So the trait names what they do instead,
//! and a handler cannot ask for a secret this type did not decide to expose.
//! That is a narrower reach, not a relocated one — the distinction between a
//! `UserHandle` trait that hands a domain the user and the `MemberStore`
//! inversion, which hands it only what it asks.
//!
//! A mount's pinned key domain is no secret, and is kept with the person's files
//! ([`crate::agent::mount_pins`]), not in custody.
//!
//! Stays in `kuserd` when `files.rs` becomes `core/fs`: the trait travels with
//! the domain, the implementation stays with whoever can satisfy it.
use crate::agent::mount_pins;
use kotton_device::users::files::{FileHost, StoreHost};
use kotton_device::users::DeviceUsers as _;
use kotton_device::DeviceRuntime;
use kotton_diag::service::EventBus;
use kotton_store::runtime::user::UserStore;
use kotton_sys::secret::{prefix_key, SecretsStore};
use kotton_sys::store::SyncableStore;
use std::io;
use std::sync::Arc;

/// The machine, presented as the four things the file handlers need: the
/// local door's host, over the sync host, so its mount verbs replicate — and
/// replication reaches the record stores. A peer's file and sealed verbs are
/// served with [`PeerStoreHost`] instead, which has neither the machine nor a
/// sync host behind it (kotton #222, #242).
pub struct DaemonFileHost<'a> {
    pub runtime: &'a DeviceRuntime,
    /// The host's live per-user resources — which users are resident, and which
    /// record stores are open. The daemon's own bookkeeping, and the reason
    /// `user_store` can be answered here and not in the domain.
    ///
    /// One seam rather than the two locator types it used to name, for the same
    /// reason the sync engine stopped naming them: this file is the daemon's side
    /// of the boundary, and `sync_mount_with_records` is on the domain's.
    pub resources: &'a dyn kotton_sync::SyncHost,
}

/// The name an earlier build kept a remote's credentials under. Nothing is written or read
/// under it; removing the remote deletes what is there.
fn credentials_key(user_id: &str, name: &str) -> String {
    prefix_key(&format!("remote.{user_id}.{name}"))
}

impl StoreHost for DaemonFileHost<'_> {
    fn events(&self) -> &Arc<EventBus> {
        self.runtime.event_bus()
    }

    fn mount_domain(&self, user_id: &str, mount: &str) -> io::Result<Option<String>> {
        mount_pins::pinned(self.runtime.base_dir(), user_id, mount)
    }

    fn pin_mount_domain(&self, user_id: &str, mount: &str, domain: &str) -> io::Result<()> {
        mount_pins::pin(self.runtime.base_dir(), user_id, mount, domain)
    }

    fn cek_domain_id(&self, user_id: &str, store: Option<&UserStore>) -> Option<String> {
        self.runtime.user_cek_domain_id(user_id, store)
    }

    fn user_store(&self, user_id: &str) -> Option<Arc<UserStore>> {
        self.resources.user_store(user_id)
    }
}

#[async_trait::async_trait]
impl FileHost for DaemonFileHost<'_> {
    /// Absence is not an error: removing what does not exist is the same outcome
    /// either way.
    fn forget_remote_credentials(&self, user_id: &str, name: &str) {
        let _ = self
            .runtime
            .secrets()
            .delete_secret(&credentials_key(user_id, name));
    }

    async fn sync_mount(
        &self,
        user_id: &str,
        mount: &str,
        remote: &str,
        direction: Option<kotton_wire::ipc::SyncDirection>,
    ) -> anyhow::Result<kotton_wire::remote::SyncResult> {
        kotton_sync::engine::sync_mount_with_records(
            self.runtime,
            self.resources,
            user_id,
            mount,
            remote,
            direction,
        )
        .await
    }

    async fn open_peer_storage(
        &self,
        node: kotton_wire::peer::PairedNode,
        user_id: &str,
        store: Option<&UserStore>,
    ) -> anyhow::Result<Arc<dyn SyncableStore>> {
        self.runtime.open_peer_storage(node, user_id, store).await
    }
}

/// Build a host for one dispatch arm.
pub fn file_host<'a>(
    runtime: &'a DeviceRuntime,
    resources: &'a dyn kotton_sync::SyncHost,
) -> DaemonFileHost<'a> {
    DaemonFileHost { runtime, resources }
}

/// The host a peer's file and sealed verbs are served with: the event bus, a
/// mount's key domain and the node's, and the person's resident store — a
/// [`StoreHost`] and nothing more (kotton #222, #242).
///
/// Not the machine: it holds the event bus, custody, the base directory, and the
/// residency registry, each private. Its methods read and write a mount's
/// pinned key domain in the person's directory and read
/// `operational_cek` (the CEK whose domain this node advertises when the
/// person's store is not resident). When no CEK is stored,
/// `resolve_operational_cek` falls back to **the person's root seed**,
/// `seed32`, and derives the CEK from it: so a peer's file or sealed request
/// can make this host read a root secret, not only a label of its own. That it
/// reads no other is those methods' discipline, not its type's (kotton #256). The resident store fetches a pack it does not
/// keep through the `PackSource` the registry lent it
/// (`residency::UserRegistry::lend_packs`), whose one verb is fetching a
/// sealed pack by key. No sync host is behind this, by type.
pub struct PeerStoreHost {
    events: Arc<EventBus>,
    base: std::path::PathBuf,
    secrets: Arc<dyn SecretsStore + Send + Sync>,
    users: crate::residency::UserRegistry,
}

impl PeerStoreHost {
    pub fn new(
        events: Arc<EventBus>,
        base: std::path::PathBuf,
        secrets: Arc<dyn SecretsStore + Send + Sync>,
        users: crate::residency::UserRegistry,
    ) -> Self {
        Self { events, base, secrets, users }
    }
}

impl StoreHost for PeerStoreHost {
    fn events(&self) -> &Arc<EventBus> {
        &self.events
    }

    fn mount_domain(&self, user_id: &str, mount: &str) -> io::Result<Option<String>> {
        mount_pins::pinned(&self.base, user_id, mount)
    }

    fn pin_mount_domain(&self, user_id: &str, mount: &str, domain: &str) -> io::Result<()> {
        mount_pins::pin(&self.base, user_id, mount, domain)
    }

    fn cek_domain_id(&self, user_id: &str, store: Option<&UserStore>) -> Option<String> {
        kotton_device::users::cek_domain_id(self.secrets.as_ref(), user_id, store)
    }

    fn user_store(&self, user_id: &str) -> Option<Arc<UserStore>> {
        self.users.get(user_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kotton_device::users::files::write_sealed;
    use kotton_wire::ipc::UserResponse;

    const PASSPHRASE: &str = "canyon-orbit-velvet-fish-hospital";

    /// Alice's store as a start loads it with her locked, and the host a peer is served by.
    async fn served_after_a_start(base: &std::path::Path, store: &Arc<kotton_secret::MemorySecrets>) -> (DeviceRuntime, PeerStoreHost) {
        let runtime = DeviceRuntime::new_with_secrets(base.to_path_buf(), Default::default(), Arc::clone(store) as _).await.unwrap();
        let users = crate::residency::UserRegistry::new();
        for (user_id, theirs) in runtime.load_users().await.unwrap() {
            users.install_for_a_case(user_id, theirs);
        }
        let host = PeerStoreHost::new(Arc::clone(runtime.event_bus()), base.to_path_buf(), runtime.secrets_arc(), users);
        (runtime, host)
    }

    async fn write(host: &PeerStoreHost, domain: &str) -> UserResponse {
        let blob = format!("sealed under {domain}").into_bytes();
        let hash = blake3::hash(&blob).to_hex().to_string();
        let total = blob.len() as u64;
        write_sealed(host, "alice".into(), "local".into(), format!("a/{domain}"), blob, domain.into(), 0, total, hash, None).await.unwrap()
    }

    /// **A mount's pin survives a restart and a lock, and is in no store of secrets**: a mount
    /// written sealed while its person is locked is pinned to the first object's domain, and
    /// refuses another's after a restart, and after an unlock and a lock.
    #[tokio::test]
    async fn a_pin_survives_a_restart_and_a_lock() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(kotton_secret::MemorySecrets::new());
        {
            let config = Default::default();
            let runtime = DeviceRuntime::new_with_secrets(dir.path().to_path_buf(), config, Arc::clone(&store) as _).await.unwrap();
            runtime.create_user("alice", PASSPHRASE).await.unwrap();
        }
        {
            let (_runtime, host) = served_after_a_start(dir.path(), &store).await;
            let first = write(&host, "aaaa").await;
            assert!(matches!(first, UserResponse::Ok), "the first write pins the mount: {first:?}");
        }
        let (runtime, host) = served_after_a_start(dir.path(), &store).await;
        let refused = |answer: UserResponse, when: &str| match answer {
            UserResponse::SealedDomainMismatch { expected, got } => {
                assert_eq!((expected.as_str(), got.as_str()), ("aaaa", "bbbb"), "{when}");
            }
            other => panic!("{when}: the mount does not answer to its pin: {other:?}"),
        };
        refused(write(&host, "bbbb").await, "after a restart");
        kotton_identity::provisioning::unlock_with_pin(&runtime, "alice", PASSPHRASE).await.unwrap();
        assert!(runtime.custody().lock_identity("alice"));
        assert_eq!(host.mount_domain("alice", "local").unwrap().as_deref(), Some("aaaa"));
        refused(write(&host, "bbbb").await, "after a lock");

        let label = kotton_common::crypto::kdf_labels::sealed_mount_domain("alice", "local");
        assert_eq!(store.get_secret(&label).unwrap(), None, "the pin is in the store of secrets");
    }
}
