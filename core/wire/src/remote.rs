// SPDX-License-Identifier: AGPL-3.0-or-later
//! Remote storage backend types
//!
//! `RemoteBackend` and `RemoteConfig` live here — in `wire` — rather than
//! in `05_runtime` because they appear in both the IPC protocol types (used by
//! `06_daemon` and `07_sdk`) and in the runtime's per-user configuration.
//!
//! Placing them in the runtime would force `wire` to depend on `05_runtime`,
//! inverting the layer order. Placing them here lets every layer import from below.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Storage backend variant for a remote mount.
///
/// Serialized with a `"type"` tag so config.toml entries look like:
/// ```toml
/// [remotes.work-s3]
/// type = "s3"
/// bucket = "my-bucket"
/// region = "us-east-1"
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RemoteBackend {
    Local {
        path: PathBuf,
    },
    S3 {
        bucket: String,
        region: String,
        endpoint: Option<String>,
    },
    Ipfs {
        gateway: String,
    },
    /// A drive of the person's, reached through its node — connected on demand
    /// at the address held for the node, else through its relay's circuit, and on
    /// one local network by the introduction inside it.
    ///
    /// In a `remote add` request, `peer_did` names the node one of the person's
    /// drives is reached through: its label or its DID as stored, each whole, as
    /// the one resolver over the rows the drive record names takes it
    /// (`kotton_peer::daemon::nodes::node_named`, kottonllc/kotton#597, 37A). The
    /// remote is kept under that node's DID as stored, which is what a kept
    /// configuration carries. Connections are established at `remote add` time
    /// and not persisted across daemon restarts (the daemon re-connects on the
    /// next `remote add` invocation).
    Kotton {
        /// The drive's node: in a request, its label or its DID as stored; as
        /// kept, its DID as stored.
        peer_did: String,
        /// Human-readable label for display purposes.
        label: String,
    },
}

/// Remote storage configuration persisted to `config.toml`.
///
/// Contains no secrets, and none is kept for one: a drive is reached under this
/// device's own key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteConfig {
    pub backend: RemoteBackend,
    /// Override for the local cache directory for this remote.
    /// Defaults to `<user_dir>/cache/<remote_name>` if `None`.
    pub cache_dir: Option<PathBuf>,
    /// Which key scheme this mount's objects are stored under (RFC-0044).
    #[serde(default)]
    pub key_format: KeyFormat,
}

/// The key scheme a mount's objects are stored under (RFC-0044).
///
/// Per **mount** rather than per user: mounts migrate independently, and a mount
/// added after the migration is born blinded while an older sibling may still be
/// mid-pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyFormat {
    /// Objects are stored under their plaintext paths — the pre-RFC-0044 scheme.
    ///
    /// The default, so a config written before this field existed deserialises
    /// to the scheme its objects are actually in. Defaulting to `Blinded` would
    /// make every existing store unreadable on upgrade.
    #[default]
    Plain,
    /// Objects are stored under blinded keys and every one has been rewritten.
    Blinded,
}

/// Result of a [`sync_mount`] call.
#[derive(Debug, Clone)]
pub struct SyncResult {
    /// Number of objects pushed (local → remote).
    pub pushed: u32,
    /// Number of objects pulled (remote → local).
    pub pulled: u32,
    /// Number of objects skipped (already in sync or excluded by direction).
    pub skipped: u32,
    /// Per-transfer record: `(direction, object_key, bytes_transferred)`.
    pub transfers: Vec<(crate::ipc::SyncDirection, String, u64)>,
    /// Whether an object pulled was one the local side did not hold. Not said over IPC.
    pub brought_new: bool,
    /// The names the remote listed as the pass read it, as one number: another number is another
    /// listing. Not said over IPC.
    pub read: u64,
    /// The same of what the pass left there: what it read, and what it pushed.
    pub left: u64,
}
