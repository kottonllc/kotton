// SPDX-License-Identifier: AGPL-3.0-or-later
//! IPC contract between `kdeviced` (the device daemon) and its clients.
//!
//! `DeviceRequest` / `DeviceResponse` are the wire types for the **`kdeviced` socket**:
//! the pipe `\\.\pipe\kdeviced` on Windows, and on Unix `kdeviced.sock` in the
//! runtime directory `kotton_common::paths::kdeviced_door` names
//! (`$XDG_RUNTIME_DIR/kotton/` on Linux when that is set, else `$TMPDIR/kotton/`, else
//! `<base dir>/run/`, or a short `/tmp/kotton-<key>/` when that path is too long for a
//! socket). `KDEVICED_IPC_NAME` replaces the name `kdeviced` in either.
//!
//! kdeviced runs as the same OS user as its clients, and spawns each `kuserd` with no
//! change of user. On Unix the socket's directory is that user's alone (the bind
//! refuses one that is not), kdeviced closes a connection from any other uid as it is
//! accepted, before a frame is read and with no reply (`kotton_ipc::PeerUsers::OwnUser`),
//! and a client reads the peer credentials of the socket it reached and writes
//! nothing unless kdeviced is its own uid (`kotton_ipc::IpcClient::connect_to_own_user`).
//! kuserd's door and its clients hold to the same rule.
//!
//! This socket is distinct from the per-user `kuserd-{did_short}` socket:
//!
//! - `kdeviced` handles **device-level** operations: starting/stopping user
//!   daemon instances, reporting device status, and `kctl` challenge-response auth.
//! - Per-user `kuserd` handles **user-level** operations (apps, data, grants).
//!
//! ## Authentication protocol
//!
//! All requests except `Ping`, `Challenge`, and `Authenticate` require the
//! caller to first prove DID ownership.  The flow is:
//!
//! 1. Caller sends `Challenge`.  kdeviced returns `ChallengeIssued { nonce }`: a
//!    challenge of exactly [`LOGIN_CHALLENGE_LEN`] bytes from the OS random source,
//!    fresh for this connection, base64url-encoded. It is **spent by the next
//!    `Authenticate` on the connection, whatever that is answered**: a refusal,
//!    `OperatorKeyKept` and admission alike leave the connection holding no
//!    challenge, so another `Authenticate` is refused ("no Challenge issued on this
//!    connection") until the caller sends `Challenge` again. A second `Challenge`
//!    replaces the first.
//! 2. Caller builds the login message with [`login_message`] — the ASCII tag
//!    [`LOGIN_TAG`], one `0x00` byte, then the challenge — signs it with their
//!    Ed25519 private key, and base64url-encodes the 64-byte signature. A challenge
//!    of any other length is refused before anything is signed. The tag names what
//!    the signature is for, so it is never a signature over bytes of any other
//!    meaning; kdeviced verifies over the tagged message only, strictly, and refuses
//!    a signature over the bare challenge.
//! 3. Caller sends `Authenticate { did, nonce, signature }`.
//!    kdeviced: extracts the public key from the `did:key:` DID, verifies
//!    the signature, checks the DID against the sudoers set.
//! 4. On success, `Authenticated { did }` is returned and subsequent requests
//!    on **this connection** are unlocked — while the key stays in the set:
//!    standing is read again on every request, so a key removed from the set
//!    is refused its next act on a connection it already holds.
//! 5. If the set is empty (first setup), the first successfully verified proof
//!    auto-enrolls the DID as the first operator.
//!
//! ## Operators are a set (`TASK-a-device-has-operators-not-an-operator`)
//!
//! A device has operators, each holding a credential of their own: a
//! `did:key` whose row names the one person, an account on this device, it
//! answers for. A key is never two people's. Any operator may add one — from
//! the people with an account here — and remove one, except that the last is
//! never removed, so handing the device on is add-then-step-down. Every act
//! an operator takes is kept under the key that authenticated it. The verbs
//! keep their `Sudoers` names until the rename the idea's fifth question
//! leaves for later.

use serde::{Deserialize, Serialize};

/// The domain a kdeviced login signature is made under: the first bytes of every
/// [`login_message`].
pub const LOGIN_TAG: &str = "kotton-kdeviced-auth-v1";

/// The length of a kdeviced login challenge, in bytes.
pub const LOGIN_CHALLENGE_LEN: usize = 32;

/// A challenge that is not [`LOGIN_CHALLENGE_LEN`] bytes: nothing is signed over it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WrongChallengeLength(pub usize);

impl std::fmt::Display for WrongChallengeLength {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "a kdeviced challenge is {LOGIN_CHALLENGE_LEN} bytes; this one is {}", self.0)
    }
}

impl std::error::Error for WrongChallengeLength {}

/// **The bytes a client signs to log in to kdeviced, and the bytes kdeviced
/// verifies**: [`LOGIN_TAG`], one `0x00` byte, then `challenge`, which must be
/// exactly [`LOGIN_CHALLENGE_LEN`] bytes. Every signer and the verifier build the
/// message here, so there is one message and it says what it is for.
pub fn login_message(challenge: &[u8]) -> Result<Vec<u8>, WrongChallengeLength> {
    if challenge.len() != LOGIN_CHALLENGE_LEN {
        return Err(WrongChallengeLength(challenge.len()));
    }
    let mut out = Vec::with_capacity(LOGIN_TAG.len() + 1 + challenge.len());
    out.extend_from_slice(LOGIN_TAG.as_bytes());
    out.push(0);
    out.extend_from_slice(challenge);
    Ok(out)
}

/// Requests sent to the `kdeviced` device daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DeviceRequest {
    /// No-op connectivity check. Returns [`SysResponse::Pong`].
    /// Allowed without authentication.
    Ping,

    /// Request a random challenge nonce — the first step of authentication.
    /// Allowed without authentication.
    Challenge,

    /// Complete authentication by proving DID ownership.
    ///
    /// `nonce` must be the base64url string returned by the latest `Challenge`
    /// call on this connection, not yet spent: each `Authenticate` spends the
    /// connection's challenge, whatever it is answered.
    ///
    /// `signature` must be a base64url-encoded Ed25519 signature over
    /// [`login_message`] of the decoded nonce, produced by the private key of `did`.
    Authenticate {
        /// `did:key:…` of the caller.
        did: String,
        /// The nonce string from `ChallengeIssued`, as-is (base64url).
        nonce: String,
        /// base64url-encoded 64-byte Ed25519 signature over [`login_message`] of the
        /// decoded nonce.
        signature: String,
        /// **The person whose own key this is**, when the caller is that
        /// person's daemon speaking with the key it keeps in their sealed store
        /// (`TASK-this-devices-operators-box-speaks-to-kdeviced-under-the-persons-own-key`).
        ///
        /// It admits nothing. A key that is already an operator's authenticates
        /// as it always did; the first key on an empty device is enrolled and
        /// bound to `person` at once; and a key that is neither is **kept** as
        /// `person`'s — [`DeviceResponse::OperatorKeyKept`], no standing — so
        /// that an operator can later make that person an operator
        /// ([`DeviceRequest::OperatorAdd`]) without ever naming a key they do
        /// not hold. `None` (the default, and what `kctl` sends) is the old
        /// behaviour exactly.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        person: Option<String>,
    },

    /// Return this machine's **device operational key** — the Ed25519 seed that
    /// signs presence and is the key the device's handshake proves, and whose
    /// public half `paired_nodes.public_key` records.
    ///
    /// Authorized for **supervised children only**, never for operators: an
    /// operator has no use for it, and the fewer principals that can name a
    /// durable machine identity, the better. `kdeviced` remains the only process
    /// that reads the keychain; a child receives exactly this one secret and
    /// holds no other.
    ///
    /// RFC-0063 stage 4 item 1, under Article II as amended — device principals
    /// split into operators (sudoers DID set) and supervised children (per-spawn
    /// ephemeral key, verbs named at spawn). Reasoning in
    /// `DEC-0019`.
    GetDeviceOperationalKey,

    /// Return a live snapshot of `kdeviced` state.
    /// Requires authentication.
    DaemonStatus,

    /// Start a per-user `kuserd` instance for `user_did`.
    ///
    /// If an instance is already running for this DID the daemon returns
    /// `UserAlreadyRunning` without spawning a second process.
    /// Requires authentication.
    StartUser { user_did: String },

    /// Gracefully stop the `kuserd` instance for `user_did`.
    ///
    /// If no instance is running, returns `UserNotRunning`.
    /// Requires authentication.
    StopUser { user_did: String },

    /// List all currently active per-user `kuserd` processes.
    /// Requires authentication.
    ListSessions,

    /// List this device's operators: each key and whose it is.
    /// Requires authentication.
    SudoersList,

    /// Make `person` — an account on this device — an operator, holding the
    /// key `did`. Caller must be an operator. Refused when `person` has no
    /// account here, or when `did` is already another person's key: a key is
    /// never shared. Naming a key already this person's changes nothing; naming
    /// the first-run key, which answers for nobody yet, binds it to `person`.
    SudoersAdd { did: String, person: String },

    /// Make `person` — an account on this device — an operator, **holding the
    /// key their own daemon proved and kept for them** (`Authenticate` with
    /// `person`). The caller names a person and never a key: the key is shown
    /// to be theirs by the only party that holds it
    /// (`TASK-this-devices-operators-box-speaks-to-kdeviced-under-the-persons-own-key`).
    /// Refused when `person` has no account here or no key of their own has
    /// been kept for them yet. Caller must be an operator; kept as an act
    /// under the caller's key.
    OperatorAdd { person: String },

    /// Step an operator down: `did` names one key, or a person, which removes
    /// every key of theirs. Refused when it would leave the device with no
    /// operator — the last is never removed, by anyone.
    SudoersRemove { did: String },

    /// Return device identity and name.
    /// Requires authentication.
    DeviceShow,

    /// Set a human-readable name for this device.
    /// Requires authentication.
    DeviceRename { name: String },

    /// Stop the `kuserd` instance for `user_did`, wipe local session key
    /// material and VFS cache, then remove the user from the session registry.
    /// The user's DID and remote data are not affected.
    /// Requires authentication.
    UserRemove { user_did: String },

    /// Gracefully shut down the `kdeviced` process so a supervisor (or the
    /// user) can restart it fresh.  Responds `Ok` before exiting.
    /// Requires authentication.
    DaemonRestart,

    /// Return a snapshot of all currently-authenticated kctl IPC sessions.
    ///
    /// Each entry corresponds to a kctl operator connection that has completed
    /// DID challenge-response authentication.  Short-lived connections may have
    /// already closed by the time the response is read.
    /// Requires authentication.
    IpcSessions,
}

/// Summary of a single active per-user daemon instance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserSessionInfo {
    /// The user's DID.
    pub user_did: String,
    /// The IPC socket name this instance is listening on (`kuserd-{last8}`).
    pub socket_name: String,
    /// OS process ID of the `kuserd` child process.
    pub pid: u32,
}

/// Live snapshot of system daemon state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SysDaemonStatus {
    /// Daemon uptime in whole seconds.
    pub uptime_secs: u64,
    /// Number of active per-user daemon instances.
    pub active_user_count: usize,
    /// The version the system daemon reports: `kotton_version::VERSION`, the form
    /// kotton-protocol's `VERSIONING.md` describes (a tag's version, or one derived from the
    /// nearest tag, with the commit after `+`).
    pub version: String,
}

/// Device identity and metadata, returned by `DeviceShow`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceInfo {
    /// Device DID.  `None` until the device DID key is generated (post-bootstrap).
    pub did: Option<String>,
    /// Human-readable device name set by `kctl device rename`.
    pub name: Option<String>,
}

/// One of a device's operators: a key, and the person it answers for
/// (`TASK-a-device-has-operators-not-an-operator`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceOperator {
    /// The credential: the `did:key` that authenticates.
    pub did: String,
    /// The account on this device the key answers for. `None` only for the
    /// key that enrolled itself on first run, until an operator binds it.
    pub person: Option<String>,
    /// Unix seconds when the key was enrolled.
    pub added_at: i64,
    /// The key that enrolled it, or `bootstrap` for the first.
    pub added_by: String,
}

/// A single authenticated kctl operator session, returned by `IpcSessions`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceIpcSessionInfo {
    /// DID of the authenticated operator.
    pub did: String,
    /// Unix timestamp (seconds) when authentication completed.
    pub authenticated_at: i64,
    /// Number of requests dispatched on this session.
    pub request_count: u64,
}

/// Responses from the `kdeviced` device daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DeviceResponse {
    /// Response to [`SysRequest::Ping`].
    Pong,

    /// A random challenge for the caller to sign inside [`login_message`]. Valid
    /// only for this connection, and only until a subsequent `Challenge` replaces
    /// it or the next `Authenticate` spends it — whatever that `Authenticate` is
    /// answered, refused or admitted, the connection holds no challenge after it.
    ChallengeIssued {
        /// base64url-encoded random 32-byte nonce.
        nonce: String,
    },

    /// The device operational key, as a 32-byte Ed25519 seed.
    ///
    /// Carried over the authenticated IPC channel and never written to an
    /// environment block, a command line, or disk.
    DeviceOperationalKey {
        /// Raw 32-byte Ed25519 seed: `<redacted>` in a `{:?}`.
        signing_key_bytes: crate::ipc::SecretBytes,
    },

    /// Authentication succeeded.  All subsequent requests on this connection
    /// are now authorized as `did`.
    Authenticated { did: String },

    /// Authentication failed.
    AuthFailed { reason: String },

    /// The key proved itself and is not an operator's; it is kept as
    /// `person`'s own, standing for nothing until an operator makes `person`
    /// an operator ([`DeviceRequest::OperatorAdd`]). The connection is not
    /// authenticated.
    OperatorKeyKept { person: String },

    /// The request requires successful `Authenticate` first.
    Unauthenticated,

    /// Live snapshot of system daemon state.
    DaemonStatus(SysDaemonStatus),

    /// The `kuserd` instance for `user_did` was started.
    UserStarted {
        user_did: String,
        /// IPC socket name the instance is listening on.
        socket_name: String,
        /// OS PID of the child process.
        pid: u32,
    },

    /// There is already an active instance for this user DID.
    UserAlreadyRunning { socket_name: String, pid: u32 },

    /// The `kuserd` instance was stopped.
    UserStopped { user_did: String },

    /// No `kuserd` instance is currently running for the given DID.
    UserNotRunning,

    /// List of currently active per-user daemon sessions.
    SessionList { sessions: Vec<UserSessionInfo> },

    /// This device's operators, oldest first.
    SudoersList {
        operators: Vec<DeviceOperator>,
        /// A note for each `operators` row, and each kept key, whose DID names
        /// no Ed25519 key, by the DID as stored ([`crate::note`]). Left off the
        /// wire when there is none.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        notes: Vec<crate::note::RowNote>,
    },

    /// A sudoers mutation completed successfully.
    SudoersModified,

    /// Device identity and name, returned by `DeviceShow`.
    DeviceInfo(DeviceInfo),

    /// The user daemon was stopped and local state was wiped.
    UserRemovedAndWiped { user_did: String },

    /// List of authenticated kctl operator sessions.
    IpcSessionsResult { sessions: Vec<DeviceIpcSessionInfo> },

    /// Generic success acknowledgement.
    Ok,

    /// An error occurred; `message` is a human-readable description.
    Error { message: String },
}

// `DeviceResponse::name`: the variant's name and nothing of its fields, what a
// reader of kdeviced says of an answer it did not ask for (an answer not asked
// for is said by its name and no field; `crate::ipc::unasked`).
variant_names!(DeviceResponse {
    Pong, ChallengeIssued, DeviceOperationalKey, Authenticated, AuthFailed, OperatorKeyKept,
    Unauthenticated, DaemonStatus, UserStarted, UserAlreadyRunning, UserStopped, UserNotRunning,
    SessionList, SudoersList, SudoersModified, DeviceInfo, UserRemovedAndWiped, IpcSessionsResult,
    Ok, Error,
});

/// A handler's error, as the frame kdeviced's door answers it with
/// (`kotton_ipc::ChannelAcceptor` requires this of every `Resp` it serves).
impl From<std::io::Error> for DeviceResponse {
    fn from(e: std::io::Error) -> Self {
        DeviceResponse::Error {
            message: e.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{login_message, DeviceResponse, WrongChallengeLength, LOGIN_CHALLENGE_LEN};
    use crate::ipc::SecretBytes;

    /// **The login message is the tag, one zero byte and the challenge**, and it
    /// has a fixed shape on the wire.
    #[test]
    fn the_login_message_is_the_tag_a_zero_byte_and_the_challenge() {
        let challenge = [0x5au8; LOGIN_CHALLENGE_LEN];
        let mut expected = b"kotton-kdeviced-auth-v1\0".to_vec();
        expected.extend_from_slice(&challenge);
        assert_eq!(login_message(&challenge).unwrap(), expected);
    }

    /// **A challenge of any length but 32 bytes is refused**, short, long or empty.
    #[test]
    fn a_challenge_of_another_length_is_refused() {
        for len in [0, 16, 31, 33, 64] {
            assert_eq!(login_message(&vec![7u8; len]), Err(WrongChallengeLength(len)), "{len}");
        }
    }

    /// **The device's operational seed never prints**: `DeviceResponse`
    /// derives `Debug`, so the seed it hands `kuserd` is `SecretBytes` —
    /// `<redacted>` in a `{:?}`, the JSON array of bytes it was on the wire.
    #[test]
    fn the_operational_seed_is_redacted_in_debug_and_plain_on_the_wire() {
        let seed: Vec<u8> = (0xa0..0xc0).collect();
        let answer = DeviceResponse::DeviceOperationalKey { signing_key_bytes: SecretBytes::new(seed.clone()) };
        let printed = format!("{answer:?}");
        assert!(!printed.contains("160") && printed.contains("<redacted>"), "{printed}");
        let wire = serde_json::to_value(&answer).unwrap();
        assert_eq!(wire["DeviceOperationalKey"]["signing_key_bytes"], serde_json::json!(seed));
    }
}
