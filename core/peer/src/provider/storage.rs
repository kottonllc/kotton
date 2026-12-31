// SPDX-License-Identifier: AGPL-3.0-or-later
//! `KottonPeerObjectStorage` — ObjectStorage backed by a paired peer.
//!
//! Each method translates the `ObjectStorage` call into a `DeviceRequest`,
//! sends it to the peer via the `PeerChannel`, and translates the
//! `DeviceResponse` back into the `ObjectStorage` result type.
//!
//! The wire format is identical to the local IPC channel: JSON-encoded
//! `DeviceRequest` / `DeviceResponse` wrapped in the 4-byte-BE-length framing.
//! The peer daemon routes these through the same `UserRuntime` code path used
//! for local requests, so no new server-side logic is needed.

use crate::channel::PeerChannel;
use async_trait::async_trait;
use bytes::Bytes;
use kotton_sys::store::{
    ObjectMetadata, ObjectStorage, ObjectStorageError, ObjectStorageResult, SealedObjectAccess,
};
use kotton_wire::{
    ipc::{SealedVerb, UserRequest, UserResponse, VaultPeerRequest},
    peer::PairedNode,
};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

// ---------------------------------------------------------------------------
// KottonPeerObjectStorage
// ---------------------------------------------------------------------------

/// `ObjectStorage` implementation backed by a paired peer daemon.
///
/// Operations are forwarded over the [`PeerChannel`] as `DeviceRequest`
/// messages; responses are deserialized from `DeviceResponse`.
///
/// The two ends prove their Ed25519 keys in the handshake before any request
/// is processed; the `PeerChannel` carries requests only after it.
///
/// # Mount identification
///
/// **VFS paths are resolved by the peer**, against its own `storage-mounts.toml`.
/// This side names a path and never a store, so a peer that has
/// routed `/photos` elsewhere is honoured without this end knowing.
///
/// The **sealed** view is different and keeps `remote_mount`: replication
/// addresses a specific store by design, which is why it is exempt.
/// scenarios).
///
/// A clone shares the connection: what is sent on one waits behind the other
/// where the link sends one request at a time (a relayed link).
#[derive(Clone)]
pub struct KottonPeerObjectStorage {
    channel: Arc<dyn PeerChannel>,
    /// Peer node record — kept for logging; nothing reads it yet.
    #[allow(dead_code)]
    node: PairedNode,
    user_id: String,
    /// The peer's directly-dialable address as observed on *this* connection,
    /// set only when the connection was established over the direct path
    /// (where `remote_address()` is the peer itself, not a relay).
    /// `None` for relayed connections and by default. The daemon persists this back into `paired_nodes` so the next
    /// dial tries the live address first (see `PairedNode::addresses`).
    observed_direct_addr: Option<SocketAddr>,
    /// The relay the peer said it reserves at, asked on this connect;
    /// `None` when it did not answer. The daemon persists it.
    learned_relay: Option<String>,
    /// Hex key-domain id — a one-way fingerprint of the CEK — identifying which
    /// domain this node's sealed objects belong to.
    ///
    /// Carried on every sealed transfer so the receiver can refuse a blob it
    /// cannot open rather than storing one nobody can attribute to a key. It is
    /// a property of the *key domain* the transfer happens in, known by the
    /// runtime, not of any storage backend — which is why it lives here on the
    /// wire client and not in [`SealedObjectAccess`], whose implementors (a local
    /// directory, an in-memory map) have no notion of a CEK at all.
    ///
    /// `None` until declared: sealed replication then fails closed rather than
    /// guessing a domain.
    domain_id: Option<String>,
    /// Store on the peer that the **sealed** verbs address.
    remote_mount: String,
}

impl KottonPeerObjectStorage {
    /// Create a new instance backed by `channel`.
    ///
    /// `node` is the metadata record for the peer (for logging); `user_id` is
    /// the user account on the remote peer; `remote_mount` names the store the
    /// **sealed** verbs address there (usually [`kotton_common::LOCAL_MOUNT`]).
    /// VFS paths carry no store — the peer routes those itself.
    pub fn new(
        channel: Arc<dyn PeerChannel>,
        node: PairedNode,
        user_id: String,
        remote_mount: impl Into<String>,
    ) -> Self {
        Self {
            channel,
            node,
            user_id,
            remote_mount: remote_mount.into(),
            observed_direct_addr: None,
            learned_relay: None,
            domain_id: None,
        }
    }

    /// Declare the key domain this node's sealed objects belong to.
    ///
    /// Required before any sealed transfer; without it `get_sealed`/`put_sealed`
    /// refuse rather than move blobs whose key domain is unstated.
    #[must_use]
    pub fn with_domain_id(mut self, domain_id: String) -> Self {
        self.domain_id = Some(domain_id);
        self
    }

    /// Address another store on the peer with the **sealed** verbs — a drive a
    /// vault keeps beside the tenancy's own tree, by the tree it is kept under
    /// (`kotton_wire::ipc::MadeDrive::tree`). The VFS verbs are unchanged:
    /// they name no store.
    #[must_use]
    pub fn with_remote_mount(mut self, remote_mount: impl Into<String>) -> Self {
        self.remote_mount = remote_mount.into();
        self
    }

    /// Record the peer's directly-dialable address observed on this connection.
    ///
    /// The dialer passes `Some(addr)` only for the direct path, where the
    /// connection's remote address is the peer itself; `None` for a relayed
    /// path (whose remote address is infrastructure, not the peer).
    #[must_use]
    pub fn with_observed_direct_addr(mut self, addr: Option<SocketAddr>) -> Self {
        self.observed_direct_addr = addr;
        self
    }

    /// The peer's directly-dialable address observed when this connection was
    /// established, if it came up over the direct path. `None`
    /// otherwise. The daemon uses this to refresh `paired_nodes.addresses`.
    pub fn observed_direct_addr(&self) -> Option<SocketAddr> {
        self.observed_direct_addr
    }

    /// Record what the peer answered to `NodeRelay` on this connect.
    pub fn with_learned_relay(mut self, relay_url: Option<String>) -> Self {
        self.learned_relay = relay_url;
        self
    }

    /// The relay the peer said it reserves at on this connect, if it answered.
    pub fn learned_relay(&self) -> Option<&str> {
        self.learned_relay.as_deref()
    }

    /// Send a door verb to the peer and deserialize its answer.
    ///
    /// **Not for a verb a vault answers.** The six a device says alike to a
    /// device and a vault go through [`Self::send_sealed`], and a vault's own
    /// verbs through [`Self::send_to_vault`]. What is left here is the device
    /// peer's own verbs (the plaintext file verbs below)
    /// and one sealed caller this change could not move: `RecoveryStore` in
    /// kuserd's recovery-copy delivery. Retiring this, so no peer client can
    /// send an arbitrary `UserRequest`, takes a device-side `send_to_device`
    /// for `PeerRequest` and that caller moved to [`Self::send_sealed`]
    /// (kotton #254, left open there).
    pub async fn send(&self, req: &UserRequest) -> anyhow::Result<UserResponse> {
        self.exchange(req).await
    }

    /// Send one of the six verbs a device says alike to a device and to a
    /// vault: the sealed read, write and list, the recovery copy fetched and
    /// kept, and where the peer reserves. The verb is a [`SealedVerb`], so
    /// nothing outside the six can be sent here, and its bytes are the
    /// spelling both peer wires record (`SealedVerb::to_wire`).
    pub async fn send_sealed(&self, verb: SealedVerb) -> anyhow::Result<UserResponse> {
        let bytes = verb.to_wire()?;
        self.exchange_bytes(bytes).await
    }

    /// Send one of a vault's own verbs — a tenant's or the landlord's — to a
    /// peer that is a vault, and deserialize its answer.
    ///
    /// The vault's peer acceptor decodes `VaultPeerRequest` and nothing else,
    /// so a verb only a vault answers is built as that type here rather than as
    /// the device's `UserRequest`. The sealed verbs the [`SealedObjectAccess`]
    /// impl sends, and the `NodeRelay` asked on connect, go through
    /// [`Self::send_sealed`]: they are said alike to a device and a vault.
    pub async fn send_to_vault(&self, req: &VaultPeerRequest) -> anyhow::Result<UserResponse> {
        self.exchange(req).await
    }

    /// One request and its answer. Private, so what may be sent is what the
    /// typed doors above name.
    async fn exchange(&self, req: &impl serde::Serialize) -> anyhow::Result<UserResponse> {
        self.exchange_bytes(serde_json::to_vec(req)?).await
    }

    async fn exchange_bytes(&self, bytes: Vec<u8>) -> anyhow::Result<UserResponse> {
        let resp_bytes = self.channel.request(&bytes).await?;
        // The parser's error quotes what it read of the answer, so it is
        // printed as the peer's text (kottonllc/kotton#597, 77A).
        serde_json::from_slice::<UserResponse>(&resp_bytes).map_err(|e| {
            anyhow::anyhow!("the peer's answer did not read: {}", kotton_wire::note::quoted_cut(&e.to_string()))
        })
    }

    /// A peer's `Error`, or a vault's `NotPairedAs`, as a person reads it: the
    /// peer's text printed as data, to a bounded length, after the device's own
    /// words ([`kotton_wire::note::quoted_cut`]; how another node's text is
    /// printed). The answerer may be a paired peer of any kind.
    fn answered(message: &str) -> ObjectStorageError {
        ObjectStorageError::BackendError(format!("the peer answered: {}", kotton_wire::note::quoted_cut(message)))
    }

    /// An answer this reader did not ask for, said by its name and no field of
    /// it ([`kotton_wire::ipc::unasked`]; how an answer not asked for is said).
    fn unexpected(other: &UserResponse) -> ObjectStorageError {
        ObjectStorageError::BackendError(format!("unexpected peer response: {}", kotton_wire::ipc::unasked(other)))
    }

    /// Convert a runtime error into an `ObjectStorageError`.
    fn io_err(msg: impl std::fmt::Display) -> ObjectStorageError {
        ObjectStorageError::BackendError(msg.to_string())
    }

    fn path_str(p: &Path) -> String {
        p.to_string_lossy().into_owned()
    }

    /// The declared key domain, or an error. Sealed replication fails closed when
    /// the domain is unstated — moving blobs nobody recorded a domain for is how a
    /// mount ends up holding objects no key can open.
    fn require_domain_id(&self) -> ObjectStorageResult<&str> {
        self.domain_id.as_deref().ok_or_else(|| {
            ObjectStorageError::BackendError(
                "sealed replication requires a declared key domain (see with_domain_id)"
                    .to_string(),
            )
        })
    }
}

// ---------------------------------------------------------------------------
// A holding device, as a vault names it
// ---------------------------------------------------------------------------

/// The key a holding device's DID names, read where a vault's `DriveHeld` is
/// received: the DID is read as a `did:key` under the Ed25519 rule
/// ([`kotton_crypto::DidKeyMethod::to_public_key`]), which gives a key only for
/// that key's own `did:key`. `None` for any other string, however it is
/// spelled; nothing is found or compared under it.
pub fn holding_key(device_did: &str) -> Option<kotton_crypto::ed25519::VerifyingKey> {
    kotton_wire::did::Did::parse(device_did)
        .ok()
        .and_then(|did| kotton_crypto::DidKeyMethod::to_public_key(&did).ok())
}

/// The holding device a sentence names when this device has no name of its own
/// for it: a device the storage names, by the string the vault said, since the
/// vault's word is all this device has for it. A string that does not read as a
/// `did:key` ([`holding_key`]) is said to be none. Either is printed as data, to
/// a bounded length, by [`kotton_wire::note::quoted_cut`].
pub fn another_holder(device_did: &str) -> String {
    let said = kotton_wire::note::quoted_cut(device_did);
    match holding_key(device_did) {
        Some(_) => format!("a device the storage names {said}"),
        None => format!("a device the storage names {said} (not a did:key)"),
    }
}

/// The sentence a sealed write refused with `DriveHeld` says: the vault holds the
/// drive for a device it names ([`another_holder`]), that the holder is moving it
/// is the vault's word, and the write is kept here.
fn held_write(path: &str, device_did: &str, for_secs: u32) -> String {
    format!(
        "peer refused sealed write at {path}: the vault holds this drive for {for_secs}s more for {}, \
         which it says is moving this drive; what was written is kept on this device and sent again at the next pass",
        another_holder(device_did)
    )
}

// ---------------------------------------------------------------------------
// ObjectStorage impl
// ---------------------------------------------------------------------------

#[async_trait]
impl ObjectStorage for KottonPeerObjectStorage {
    async fn get(&self, key: &Path) -> ObjectStorageResult<Bytes> {
        // Fetch in sub-cap ranges and reassemble, so an object larger than the
        // frame cap can be read.
        const RANGE_LEN: u32 = 4 * 1024 * 1024;
        let path = Self::path_str(key);
        let mut out: Vec<u8> = Vec::new();
        loop {
            let req = UserRequest::ReadFile {
                user_id: self.user_id.clone(),
                path: path.clone(),
                offset: out.len() as u64,
                length: RANGE_LEN,
            };
            match self.send(&req).await.map_err(Self::io_err)? {
                UserResponse::FileData { data, total_size } => {
                    let advanced = !data.is_empty();
                    out.extend_from_slice(&data);
                    if out.len() as u64 >= total_size {
                        return Ok(Bytes::from(out));
                    }
                    if !advanced {
                        return Err(ObjectStorageError::BackendError(format!(
                            "peer stalled at {} of {total_size} bytes for {path}",
                            out.len()
                        )));
                    }
                }
                // An error is the peer failing, whatever its words: absence is
                // never read from an error's text (kotton #412).
                UserResponse::Error { message } | UserResponse::NotPairedAs { message, .. } => return Err(Self::answered(&message)),
                other => return Err(Self::unexpected(&other)),
            }
        }
    }

    async fn put(&self, key: &Path, data: &[u8]) -> ObjectStorageResult<()> {
        // Send in sub-cap chunks the peer reassembles.
        const CHUNK: usize = 4 * 1024 * 1024;
        let path = Self::path_str(key);
        let total_size = data.len() as u64;
        let content_hash = blake3::hash(data).to_hex().to_string();
        let mut offset = 0usize;
        loop {
            let end = (offset + CHUNK).min(data.len());
            let req = UserRequest::WriteFile {
                user_id: self.user_id.clone(),
                path: path.clone(),
                data: data[offset..end].to_vec(),
                offset: offset as u64,
                total_size,
                content_hash: content_hash.clone(),
            };
            match self.send(&req).await.map_err(Self::io_err)? {
                UserResponse::Ok => {}
                // Another device of the person's holds the drive at the vault,
                // to move it (kotton #143): the write is refused there and kept
                // here, and the next pass sends it where the drive is then.
                UserResponse::DriveHeld { device_did, for_secs } => {
                    return Err(ObjectStorageError::BackendError(held_write(&path, &device_did, for_secs)));
                }
                UserResponse::Error { message } | UserResponse::NotPairedAs { message, .. } => return Err(Self::answered(&message)),
                other => return Err(Self::unexpected(&other)),
            }
            offset = end;
            if offset >= data.len() {
                return Ok(());
            }
        }
    }

    async fn delete(&self, key: &Path) -> ObjectStorageResult<()> {
        let req = UserRequest::DeleteFile {
            user_id: self.user_id.clone(),
            path: Self::path_str(key),
        };
        match self.send(&req).await.map_err(Self::io_err)? {
            UserResponse::Ok => Ok(()),
            // As `get`: an error is a failure, never absence (kotton #412).
            UserResponse::Error { message } | UserResponse::NotPairedAs { message, .. } => Err(Self::answered(&message)),
            other => Err(Self::unexpected(&other)),
        }
    }

    async fn list(&self, prefix: &Path) -> ObjectStorageResult<Vec<ObjectMetadata>> {
        let req = UserRequest::ListFiles {
            user_id: self.user_id.clone(),
            prefix: Self::path_str(prefix),
        };
        match self.send(&req).await.map_err(Self::io_err)? {
            UserResponse::FileList { files } => Ok(files
                .into_iter()
                .map(|f| ObjectMetadata {
                    key: f,
                    is_dir: false,
                    size: 0, // size unknown from list; use metadata() for exact size
                    modified: None,
                })
                .collect()),
            UserResponse::Error { message } | UserResponse::NotPairedAs { message, .. } => Err(Self::answered(&message)),
            other => Err(Self::unexpected(&other)),
        }
    }

    async fn metadata(&self, key: &Path) -> ObjectStorageResult<ObjectMetadata> {
        // The wire has no call for a file's size alone, and the answer to a read of none of
        // its bytes carries it.
        let path = Self::path_str(key);
        let req = UserRequest::ReadFile { user_id: self.user_id.clone(), path: path.clone(), offset: 0, length: 0 };
        match self.send(&req).await.map_err(Self::io_err)? {
            UserResponse::FileData { total_size, .. } => {
                Ok(ObjectMetadata { key: path, is_dir: false, size: total_size, modified: None })
            }
            // As `get`: an error is a failure, never absence (kotton #412).
            UserResponse::Error { message } | UserResponse::NotPairedAs { message, .. } => Err(Self::answered(&message)),
            other => Err(Self::unexpected(&other)),
        }
    }

    fn backend_name(&self) -> &str {
        "peer"
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// The most one `ReadSealed` asks for. A pack is a fixed 16 MiB, larger than the peer channel's
/// 10 MiB response cap; base64 on the wire keeps a 4 MiB range comfortably under it.
const SEALED_RANGE_MAX: u32 = 4 * 1024 * 1024;

/// Sealed access over the peer link uses the dedicated replication verbs, not the
/// VFS ones.
///
/// This is why sealed replication needs wire operations of its own: `ObjectStorage::get`
/// here sends `ReadFile`, which the peer answers by running its *own* storage
/// stack — decrypting on read and re-sealing on write. Routing sealed transfers
/// through those verbs would hand the envelope to a peer that seals it a second
/// time, and would have moved plaintext across the link in the other direction.
/// `ReadSealed`/`WriteSealed` bind to the peer's sealed view instead, so neither
/// end materialises plaintext and a keyless peer receives bytes it cannot open.
#[async_trait]
impl SealedObjectAccess for KottonPeerObjectStorage {
    async fn get_sealed(&self, key: &Path) -> ObjectStorageResult<Bytes> {
        // Fetch the sealed object as a sequence of sub-cap ranges. The response
        // carries `total_size`, so the reader knows when it has the whole object.
        let mut out: Vec<u8> = Vec::new();
        loop {
            let (blob, total_size) = self.get_sealed_range(key, out.len() as u64, SEALED_RANGE_MAX.into()).await?;
            out.extend_from_slice(&blob);
            if out.len() as u64 >= total_size {
                return Ok(Bytes::from(out));
            }
            // A peer that returns an empty range before the end is
            // under-reporting; refuse rather than spin forever.
            if blob.is_empty() {
                return Err(ObjectStorageError::BackendError(format!(
                    "peer stalled at {} of {total_size} bytes for {}",
                    out.len(),
                    Self::path_str(key)
                )));
            }
        }
    }

    /// One `ReadSealed`, for at most [`SEALED_RANGE_MAX`] bytes however many are asked for.
    async fn get_sealed_range(&self, key: &Path, offset: u64, length: u64) -> ObjectStorageResult<(Bytes, u64)> {
        let domain = self.require_domain_id()?;
        let path = Self::path_str(key);
        let req = SealedVerb::ReadSealed {
            user_id: self.user_id.clone(),
            mount: self.remote_mount.clone(),
            path: path.clone(),
            offset,
            length: u32::try_from(length).unwrap_or(u32::MAX).min(SEALED_RANGE_MAX),
        };
        match self.send_sealed(req).await.map_err(Self::io_err)? {
            UserResponse::SealedObject { blob, domain_id, total_size } => {
                // Pulling a blob from a key domain we cannot open would store
                // something unreadable; refuse at the boundary instead.
                if domain_id != domain {
                    return Err(ObjectStorageError::BackendError(format!(
                        "peer object at {path} belongs to key domain {}, this node \
                         holds {domain}",
                        kotton_wire::note::quoted_cut(&domain_id)
                    )));
                }
                Ok((Bytes::from(blob), total_size))
            }
            // The serving store found no such object, and said so in the
            // one answer that means it. Absence is that answer alone: an
            // `Error` is the peer failing, whatever its words — a vault
            // whose tenant's pool is not resident answers
            // `user '…' not found` — and reading its text as absence let
            // compaction delete what only a held generation names
            // (kotton #412).
            UserResponse::SealedNotFound => Err(ObjectStorageError::NotFound(path)),
            UserResponse::Error { message } | UserResponse::NotPairedAs { message, .. } => Err(Self::answered(&message)),
            other => Err(Self::unexpected(&other)),
        }
    }

    /// One round trip returns every leaf under `prefix`: the serving side walks
    /// its directory tree before answering (`UserRuntime::list_sealed`), because
    /// `SealedListEntry` carries no `is_dir` for this side to recurse on. That
    /// contract is what makes `is_dir: false` below correct rather than a guess.
    async fn list_sealed(&self, prefix: &Path) -> ObjectStorageResult<Vec<ObjectMetadata>> {
        let req = SealedVerb::ListSealed {
            user_id: self.user_id.clone(),
            mount: self.remote_mount.clone(),
            prefix: Self::path_str(prefix),
        };
        match self.send_sealed(req).await.map_err(Self::io_err)? {
            UserResponse::SealedList { entries } => Ok(entries
                .into_iter()
                .map(|e| ObjectMetadata {
                    key: e.key,
                    is_dir: false,
                    size: e.size,
                    modified: e.modified,
                })
                .collect()),
            UserResponse::Error { message } | UserResponse::NotPairedAs { message, .. } => Err(Self::answered(&message)),
            other => Err(Self::unexpected(&other)),
        }
    }

    async fn put_sealed(&self, key: &Path, blob: &[u8]) -> ObjectStorageResult<()> {
        let domain = self.require_domain_id()?.to_string();
        let path = Self::path_str(key);

        // Send the sealed object as a run of sub-cap chunks: a pack is
        // 16 MiB, over the peer frame cap, so one `WriteSealed` per object is
        // impossible. `content_hash` is the whole object's BLAKE3 — it keys the
        // receiver's reassembly buffer and gates the commit against corruption.
        const CHUNK: usize = 4 * 1024 * 1024;
        let total_size = blob.len() as u64;
        let content_hash = blake3::hash(blob).to_hex().to_string();

        let mut offset: usize = 0;
        loop {
            let end = (offset + CHUNK).min(blob.len());
            let req = SealedVerb::WriteSealed {
                user_id: self.user_id.clone(),
                mount: self.remote_mount.clone(),
                path: path.clone(),
                blob: blob[offset..end].to_vec(),
                domain_id: domain.clone(),
                offset: offset as u64,
                total_size,
                content_hash: content_hash.clone(),
            };
            match self.send_sealed(req).await.map_err(Self::io_err)? {
                UserResponse::Ok => {}
                UserResponse::SealedDomainMismatch { expected, got } => {
                    return Err(ObjectStorageError::BackendError(format!(
                        "peer refused sealed write at {path}: it holds key domain {}, we \
                         sent {}",
                        kotton_wire::note::quoted_cut(&expected),
                        kotton_wire::note::quoted_cut(&got)
                    )));
                }
                // Another device of the person's holds the drive at the vault,
                // to move it (kotton #143): the write is refused there and kept
                // here, and the next pass sends it where the drive is then.
                UserResponse::DriveHeld { device_did, for_secs } => {
                    return Err(ObjectStorageError::BackendError(held_write(&path, &device_did, for_secs)));
                }
                // The vault's typed refusal of a write past the pool's quota: its two numbers are
                // what the person is told, and are numbers, so nothing of them is quoted.
                UserResponse::VaultFull { held, quota } => {
                    return Err(ObjectStorageError::BackendError(format!(
                        "peer refused sealed write at {path}: the vault answered `VaultFull` (held: {held}, quota: {quota})"
                    )));
                }
                UserResponse::Error { message } | UserResponse::NotPairedAs { message, .. } => return Err(Self::answered(&message)),
                other => return Err(Self::unexpected(&other)),
            }
            offset = end;
            // A zero-length object still sends one chunk (offset 0); otherwise
            // stop once the last byte has gone.
            if offset >= blob.len() {
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::channel::mock::MockPeerChannel;
    use kotton_wire::did::Did;
    use kotton_wire::peer::PairedNode;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    fn make_node() -> PairedNode {
        PairedNode {
            id: "test-peer".to_string(),
            device_did: Did::new("key", "z6MkTest"),
            public_key: [0u8; 32],
            paired_at: 0,
            addresses: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9000)],
            relay_url: None,
            posture: None,
        }
    }

    fn mock_response(resp: &UserResponse) -> Vec<u8> {
        serde_json::to_vec(resp).unwrap()
    }

    fn make_storage(channel: Arc<dyn PeerChannel>) -> KottonPeerObjectStorage {
        KottonPeerObjectStorage::new(channel, make_node(), "alice".to_string(), "local")
    }

    // -- get ------------------------------------------------------------------

    #[tokio::test]
    async fn get_returns_file_data() {
        let resp = mock_response(&UserResponse::FileData {
            data: b"hello world".to_vec(),
            total_size: b"hello world".len() as u64,
        });
        let ch = Arc::new(MockPeerChannel::new(vec![resp]));
        let storage = make_storage(ch);

        let data = storage.get(Path::new("/notes/a.md")).await.unwrap();
        assert_eq!(data.as_ref(), b"hello world");
    }

    /// An error is the peer failing, whatever its words: `ReadFile` has no
    /// typed absence, so a peer's `file not found` is an error and is not read
    /// as one (kotton #412).
    #[tokio::test]
    async fn get_error_is_a_failure_whatever_its_words() {
        let resp = mock_response(&UserResponse::Error {
            message: "file not found".to_string(),
        });
        let ch = Arc::new(MockPeerChannel::new(vec![resp]));
        let storage = make_storage(ch);

        let err = storage.get(Path::new("/missing.txt")).await.unwrap_err();
        assert!(
            matches!(&err, ObjectStorageError::BackendError(m) if m == "the peer answered: `file not found`"),
            "expected the peer's error, got {err:?}"
        );
    }

    // -- get_sealed -----------------------------------------------------------

    /// **A vault's error is a failure, whatever its words say** (kotton #412).
    /// A vault answers `user '{id}' not found` from `read_sealed` when the
    /// tenant's pool is not resident: the vault failing, not a drive holding
    /// nothing. It reaches the caller as an error, never as `NotFound`.
    #[tokio::test]
    async fn a_vault_error_saying_not_found_is_not_absence() {
        let resp = mock_response(&UserResponse::Error {
            message: "user 'x' not found".to_string(),
        });
        let ch = Arc::new(MockPeerChannel::new(vec![resp]));
        let storage = make_storage(ch).with_domain_id("d".to_string());

        let err = storage.get_sealed(Path::new("_pack/0a")).await.unwrap_err();
        assert!(
            matches!(&err, ObjectStorageError::BackendError(m) if m == "the peer answered: `user 'x' not found`"),
            "a vault's failure was read as something else: {err:?}"
        );
    }

    /// `SealedNotFound` is the one answer that means the serving store holds no
    /// such object, and it is `NotFound` here, naming the key asked for.
    #[tokio::test]
    async fn sealed_not_found_is_absence() {
        let ch = Arc::new(MockPeerChannel::new(vec![mock_response(&UserResponse::SealedNotFound)]));
        let storage = make_storage(ch).with_domain_id("d".to_string());

        let err = storage.get_sealed(Path::new("_pack/0a")).await.unwrap_err();
        assert!(matches!(&err, ObjectStorageError::NotFound(k) if k == "_pack/0a"), "{err:?}");
    }

    /// **A range is one `ReadSealed` with its offset and its length**, answered with the bytes and
    /// the size the peer says.
    #[tokio::test]
    async fn a_sealed_range_is_one_request_with_its_offset_and_length() {
        let answer = UserResponse::SealedObject { blob: vec![7, 8], domain_id: "d".to_string(), total_size: 99 };
        let ch = Arc::new(MockPeerChannel::new(vec![mock_response(&answer)]));
        let storage = make_storage(ch.clone()).with_domain_id("d".to_string());

        let (blob, total) = storage.get_sealed_range(Path::new("_pack/c-0a"), 40, 2).await.unwrap();
        assert_eq!((blob.as_ref(), total), (&[7u8, 8][..], 99));
        let sent = ch.take_received();
        assert_eq!(sent.len(), 1);
        let req: UserRequest = serde_json::from_slice(&sent[0]).unwrap();
        assert!(
            matches!(&req, UserRequest::ReadSealed { path, offset: 40, length: 2, .. } if path == "_pack/c-0a"),
            "{req:?}"
        );
    }

    // -- put ------------------------------------------------------------------

    #[tokio::test]
    async fn put_sends_write_file_request() {
        let resp = mock_response(&UserResponse::Ok);
        let ch = Arc::new(MockPeerChannel::new(vec![resp]));
        let storage = make_storage(ch.clone());

        storage
            .put(Path::new("/notes/a.md"), b"content")
            .await
            .unwrap();

        let sent = ch.take_received();
        let req: UserRequest = serde_json::from_slice(&sent[0]).unwrap();
        assert!(matches!(req, UserRequest::WriteFile { path, .. } if path == "/notes/a.md"));
    }

    // -- a write refused as held ---------------------------------------------

    /// A holding device's DID as a vault might say it: its key's own `did:key`,
    /// and strings that are not one (no DID, another spelling of the same bytes,
    /// a `did:key` over bytes the rule refuses, one holding a backtick and a
    /// line break, and one past the bound), each with the words a sentence names
    /// its holder by.
    fn holders() -> Vec<(String, String)> {
        let key = kotton_crypto::ed25519::verifying_key(&ed25519_dalek::SigningKey::from_bytes(&[2; 32]));
        let did = kotton_crypto::DidKeyMethod::from_public_key(&key).to_string();
        let spelled = kotton_crypto::DidKeyMethod::spelled_otherwise(key.as_bytes()).to_string();
        let refused = kotton_crypto::DidKeyMethod::spelled_over(&[0; 32]).to_string();
        vec![
            (did.clone(), format!("a device the storage names `{did}`")),
            ("not a did".to_string(), "a device the storage names `not a did` (not a did:key)".to_string()),
            (spelled.clone(), format!("a device the storage names `{spelled}` (not a did:key)")),
            (refused.clone(), format!("a device the storage names `{refused}` (not a did:key)")),
            (
                "did:key:z`x\nmore".to_string(),
                "a device the storage names `did:key:z\\u{60}x\\nmore` (not a did:key)".to_string(),
            ),
            (
                format!("did:key:z{}", "x".repeat(kotton_wire::note::MAX_SAID_CHARS)),
                format!(
                    "a device the storage names `did:key:z{}` (cut: 9 more characters) (not a did:key)",
                    "x".repeat(kotton_wire::note::MAX_SAID_CHARS - 9)
                ),
            ),
        ]
    }

    fn held_by(device_did: &str) -> Vec<u8> {
        mock_response(&UserResponse::DriveHeld { device_did: device_did.to_string(), for_secs: 7 })
    }

    /// **A write refused as held names its holder as read on receipt**
    /// (kottonllc/kotton#597, 43A): the vault's DID is read as a `did:key`, one
    /// that does not read is said to be none, and either is printed as data.
    #[tokio::test]
    async fn a_write_refused_as_held_reads_the_holders_did() {
        for (said, named) in holders() {
            let ch = Arc::new(MockPeerChannel::new(vec![held_by(&said)]));
            let err = make_storage(ch).put(Path::new("/notes/a.md"), b"content").await.unwrap_err();
            let want = format!(
                "peer refused sealed write at /notes/a.md: the vault holds this drive for 7s more for {named}, \
                 which it says is moving this drive; what was written is kept on this device and sent again at the next pass"
            );
            assert!(matches!(&err, ObjectStorageError::BackendError(m) if *m == want), "{said:?}: {err:?}");
        }
    }

    /// **A sealed write refused as held names its holder the same way.**
    #[tokio::test]
    async fn a_sealed_write_refused_as_held_reads_the_holders_did() {
        for (said, named) in holders() {
            let ch = Arc::new(MockPeerChannel::new(vec![held_by(&said)]));
            let storage = make_storage(ch).with_domain_id("d".to_string());
            let err = storage.put_sealed(Path::new("_pack/0a"), b"blob").await.unwrap_err();
            let want = format!(
                "peer refused sealed write at _pack/0a: the vault holds this drive for 7s more for {named}, \
                 which it says is moving this drive; what was written is kept on this device and sent again at the next pass"
            );
            assert!(matches!(&err, ObjectStorageError::BackendError(m) if *m == want), "{said:?}: {err:?}");
        }
    }

    // -- an answer's text, printed as data -----------------------------------

    /// What each read in this file says, asked once of a peer that answers
    /// `answer`.
    async fn each_read(answer: &[u8]) -> Vec<(&'static str, String)> {
        let storage = || make_storage(Arc::new(MockPeerChannel::new(vec![answer.to_vec()]))).with_domain_id("d".to_string());
        fn said(e: ObjectStorageError) -> String {
            match e {
                ObjectStorageError::BackendError(m) => m,
                other => panic!("{other:?}"),
            }
        }
        vec![
            ("get", said(storage().get(Path::new("/a")).await.unwrap_err())),
            ("put", said(storage().put(Path::new("/a"), b"x").await.unwrap_err())),
            ("delete", said(storage().delete(Path::new("/a")).await.unwrap_err())),
            ("list", said(storage().list(Path::new("/")).await.unwrap_err())),
            ("get_sealed", said(storage().get_sealed(Path::new("_pack/0a")).await.unwrap_err())),
            ("get_sealed_range", said(storage().get_sealed_range(Path::new("_pack/0a"), 1, 2).await.unwrap_err())),
            ("list_sealed", said(storage().list_sealed(Path::new("_pack")).await.unwrap_err())),
            ("put_sealed", said(storage().put_sealed(Path::new("_pack/0a"), b"x").await.unwrap_err())),
        ]
    }

    /// **A peer's `Error` is printed as data at every read, after the device's
    /// own words** (kottonllc/kotton#597, 43A, 74A): a backtick and a line break
    /// in it are printed by their escapes.
    #[tokio::test]
    async fn a_peers_error_is_printed_as_data_at_every_read() {
        let answer = mock_response(&UserResponse::Error { message: "no `drive`\nhere".to_string() });
        for (read, said) in each_read(&answer).await {
            assert_eq!(said, "the peer answered: `no \\u{60}drive\\u{60}\\nhere`", "{read}");
        }
    }

    /// **A peer's `Error` past the bound is cut at every read, and says so**
    /// (74A).
    #[tokio::test]
    async fn a_peers_error_past_the_bound_is_cut_at_every_read() {
        let long = "x".repeat(kotton_wire::note::MAX_SAID_CHARS + 88);
        let answer = mock_response(&UserResponse::Error { message: long });
        let want = format!("the peer answered: `{}` (cut: 88 more characters)", "x".repeat(kotton_wire::note::MAX_SAID_CHARS));
        for (read, said) in each_read(&answer).await {
            assert_eq!(said, want, "{read}");
        }
    }

    /// **A vault's refusal to keep for this device is printed as an `Error`'s
    /// text is, at every read** (how a device reads a vault's refusal to keep
    /// for it): its sentence as data, to the bound, after
    /// the device's own words, whichever its kind.
    #[tokio::test]
    async fn a_vaults_refusal_is_printed_as_data_and_to_the_bound_at_every_read() {
        use kotton_wire::ipc::NotPairedAsKind;
        let long = "x".repeat(kotton_wire::note::MAX_SAID_CHARS + 88);
        let cut = format!("the peer answered: `{}` (cut: 88 more characters)", "x".repeat(kotton_wire::note::MAX_SAID_CHARS));
        for kind in [NotPairedAsKind::AsAnother, NotPairedAsKind::Unsaid] {
            let answer = mock_response(&UserResponse::NotPairedAs { kind, message: "no `drive`\nhere".to_string() });
            for (read, said) in each_read(&answer).await {
                assert_eq!(said, "the peer answered: `no \\u{60}drive\\u{60}\\nhere`", "{kind:?} {read}");
            }
            let answer = mock_response(&UserResponse::NotPairedAs { kind, message: long.clone() });
            for (read, said) in each_read(&answer).await {
                assert_eq!(said, cut, "{kind:?} {read}");
            }
        }
    }

    /// **A sealed write the vault refuses as past the pool's quota says the two
    /// numbers**: what the pool holds and what it may hold, and nothing else of
    /// the answer.
    #[tokio::test]
    async fn a_sealed_write_past_the_quota_is_said_with_held_and_quota() {
        let full = mock_response(&UserResponse::VaultFull { held: 17, quota: 9 });
        let said = each_read(&full).await.into_iter().find(|(read, _)| *read == "put_sealed").expect("a sealed write").1;
        assert_eq!(said, "peer refused sealed write at _pack/0a: the vault answered `VaultFull` (held: 17, quota: 9)");
    }

    /// **An answer a read did not ask for is said by its name, and no field of
    /// it** (kottonllc/kotton#597, 76B).
    #[tokio::test]
    async fn an_answer_not_asked_for_is_said_by_its_name_alone() {
        let capacity = mock_response(&UserResponse::VaultCapacityResult { held: 17, quota: Some(9) });
        for (read, said) in each_read(&capacity).await {
            assert_eq!(said, "unexpected peer response: `VaultCapacityResult`", "{read}");
        }
        let secret = mock_response(&UserResponse::PairAdvertising {
            code: kotton_wire::ipc::SecretText::new("kotton-invite:vault:the-words"),
            expires_at: 1,
        });
        for (read, said) in each_read(&secret).await {
            assert_eq!(said, "unexpected peer response: `PairAdvertising`", "{read}");
        }
    }

    /// **The key domains a peer names are printed as data, to the bound**
    /// (kottonllc/kotton#597, 77A).
    #[tokio::test]
    async fn the_key_domains_a_peer_names_are_printed_as_data() {
        let long = "d".repeat(kotton_wire::note::MAX_SAID_CHARS + 3);
        let cut = format!("`{}` (cut: 3 more characters)", "d".repeat(kotton_wire::note::MAX_SAID_CHARS));
        let mismatch = mock_response(&UserResponse::SealedDomainMismatch { expected: "a`\nb".to_string(), got: long.clone() });
        let ch = Arc::new(MockPeerChannel::new(vec![mismatch]));
        let err = make_storage(ch).with_domain_id("d".to_string()).put_sealed(Path::new("_pack/0a"), b"x").await.unwrap_err();
        let want = format!("peer refused sealed write at _pack/0a: it holds key domain `a\\u{{60}}\\nb`, we sent {cut}");
        assert!(matches!(&err, ObjectStorageError::BackendError(m) if *m == want), "{err:?}");

        let object = mock_response(&UserResponse::SealedObject { blob: vec![1], domain_id: "e`\nvil".to_string(), total_size: 1 });
        let ch = Arc::new(MockPeerChannel::new(vec![object]));
        let err = make_storage(ch).with_domain_id("d".to_string()).get_sealed(Path::new("_pack/0a")).await.unwrap_err();
        let want = "peer object at _pack/0a belongs to key domain `e\\u{60}\\nvil`, this node holds d";
        assert!(matches!(&err, ObjectStorageError::BackendError(m) if m == want), "{err:?}");
    }

    /// **An answer that does not read is said in the parser's words, printed as
    /// the peer's text** (kottonllc/kotton#597, 77A): what the parser quotes of
    /// it is escaped and bounded.
    #[tokio::test]
    async fn an_answer_that_does_not_read_is_printed_as_data() {
        let answer = br#"{"no`\nsuch":1}"#;
        for (read, said) in each_read(answer).await {
            let parsed = serde_json::from_slice::<UserResponse>(answer).unwrap_err().to_string();
            assert!(parsed.contains("no`\nsuch"), "the parser quotes the answer: {parsed}");
            assert_eq!(said, format!("the peer's answer did not read: {}", kotton_wire::note::quoted_cut(&parsed)), "{read}");
            assert!(said.contains("no\\u{60}\\nsuch") && !said.contains('\n'), "{read}: {said}");
        }
    }

    // -- delete ---------------------------------------------------------------

    #[tokio::test]
    async fn delete_sends_delete_file_request() {
        let resp = mock_response(&UserResponse::Ok);
        let ch = Arc::new(MockPeerChannel::new(vec![resp]));
        let storage = make_storage(ch.clone());

        storage.delete(Path::new("/notes/a.md")).await.unwrap();

        let sent = ch.take_received();
        let req: UserRequest = serde_json::from_slice(&sent[0]).unwrap();
        assert!(matches!(req, UserRequest::DeleteFile { path, .. } if path == "/notes/a.md"));
    }

    // -- list -----------------------------------------------------------------

    #[tokio::test]
    async fn list_returns_metadata_entries() {
        let resp = mock_response(&UserResponse::FileList {
            files: vec!["/notes/a.md".to_string(), "/notes/b.md".to_string()],
        });
        let ch = Arc::new(MockPeerChannel::new(vec![resp]));
        let storage = make_storage(ch);

        let entries = storage.list(Path::new("/notes")).await.unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].key, "/notes/a.md");
    }

    // -- what a call costs ----------------------------------------------------

    /// **A paired device's store refuses a bounded read or page and asks the device nothing**,
    /// because it cannot say what either costs. A file's size is asked for with none of its bytes.
    #[tokio::test]
    async fn a_bounded_read_or_page_is_refused_and_a_size_fetches_no_bytes() {
        let sized = mock_response(&UserResponse::FileData { data: vec![], total_size: 1 << 40 });
        let ch = Arc::new(MockPeerChannel::new(vec![sized]));
        let storage = make_storage(ch.clone());

        let refused = storage.opened_whole(Path::new("/film")).await.unwrap_err().to_string();
        assert!(refused.contains("cannot bound"), "{refused}");
        let refused = storage.list_page(Path::new("/"), None, 1).await.unwrap_err().to_string();
        assert!(refused.contains("cannot bound"), "{refused}");
        assert!(ch.take_received().is_empty(), "the device was asked");

        assert_eq!(storage.metadata(Path::new("/film")).await.unwrap().size, 1 << 40);
        let sent = ch.take_received();
        assert_eq!(sent.len(), 1);
        let req: UserRequest = serde_json::from_slice(&sent[0]).unwrap();
        assert!(matches!(req, UserRequest::ReadFile { offset: 0, length: 0, .. }), "{req:?}");
    }

    // -- a peer mounted in the person's tree ----------------------------------

    /// **A peer mount is handed the person's path, not the rooted key**, so it
    /// never roots a path twice.
    ///
    /// A peer is a door onto the person's tree of its own: its `WriteFile`
    /// handler roots the path it is given under `PERSON_TREE_ROOT`, exactly as
    /// this node's does. So the store routing `/shared` to it must send
    /// `/shared/x` — sending the key `files/shared/x` put the file at
    /// `/files/shared/x` in the peer's tree, a path nobody named. The read, the
    /// listing and the delete go the same way, and the listing answers in the
    /// person's paths.
    #[tokio::test]
    async fn a_peer_mount_is_sent_the_persons_path_not_the_rooted_key() {
        use kotton_crypto::derive_cek;
        use kotton_store::runtime::{user::UserStore, StorageMountEntry, StorageMountsFile, UserKeys};

        let temp = tempfile::TempDir::new().unwrap();
        let store = UserStore::create(
            "alice",
            "did:key:zAlice",
            temp.path().to_path_buf(),
            UserKeys::new(Some(derive_cek(&[7u8; 32]))),
            &kotton_store::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap();

        let ch = Arc::new(MockPeerChannel::new(vec![
            mock_response(&UserResponse::Ok),
            mock_response(&UserResponse::FileData {
                data: b"through the peer".to_vec(),
                total_size: 16,
            }),
            // What the far side's `list_files` answers: the person's paths,
            // its own root already taken off.
            mock_response(&UserResponse::FileList {
                files: vec!["shared/x".to_string()],
            }),
            mock_response(&UserResponse::Ok),
        ]));
        store
            .add_remote(
                "phone".to_string(),
                Arc::new(make_storage(ch.clone())),
                kotton_wire::remote::RemoteConfig {
                    backend: kotton_wire::remote::RemoteBackend::Kotton {
                        peer_did: "did:key:z6MkTest".to_string(),
                        label: "phone".to_string(),
                    },
                    cache_dir: None,
                    key_format: kotton_wire::remote::KeyFormat::default(),
                },
            )
            .unwrap();
        StorageMountsFile {
            mounts: vec![StorageMountEntry {
                path: "/shared".to_string(),
                remote: "phone".to_string(),
            }],
        }
        .save(temp.path())
        .unwrap();
        store.invalidate_mount_router();

        let sent = |ch: &MockPeerChannel| -> UserRequest {
            let got = ch.take_received();
            assert_eq!(got.len(), 1, "one request per call");
            serde_json::from_slice(&got[0]).unwrap()
        };

        store.write_file("/shared/x", b"through the peer").await.unwrap();
        let req = sent(&ch);
        assert!(
            matches!(&req, UserRequest::WriteFile { path, .. } if path == "/shared/x"),
            "the WriteFile a peer mount sends names the person's path: {req:?}"
        );

        assert_eq!(store.read_file("/shared/x").await.unwrap(), b"through the peer");
        let req = sent(&ch);
        assert!(matches!(&req, UserRequest::ReadFile { path, .. } if path == "/shared/x"), "{req:?}");

        assert_eq!(store.list_files("/shared").await.unwrap(), vec!["shared/x".to_string()]);
        let req = sent(&ch);
        assert!(matches!(&req, UserRequest::ListFiles { prefix, .. } if prefix == "/shared"), "{req:?}");

        store.delete_file("/shared/x").await.unwrap();
        let req = sent(&ch);
        assert!(matches!(&req, UserRequest::DeleteFile { path, .. } if path == "/shared/x"), "{req:?}");
    }

    // -- backend_name ---------------------------------------------------------

    #[test]
    fn backend_name_is_peer() {
        let ch = Arc::new(MockPeerChannel::new(vec![]));
        let storage = make_storage(ch);
        assert_eq!(storage.backend_name(), "peer");
    }
}
