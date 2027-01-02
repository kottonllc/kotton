// SPDX-License-Identifier: AGPL-3.0-or-later
//! Peer network schema types.
//!
//! These types are persisted to the daemon's SQLite database and sent over IPC.
//! They have no runtime logic — they are pure data carriers.

use crate::did::Did;
use crate::grant::GrantEnvelope;
use crate::kel::KelEvent;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;

// ---------------------------------------------------------------------------
// PairedNode
// ---------------------------------------------------------------------------

/// A device that has been paired with this device via the pairing ceremony.
///
/// `id` is a stable human-chosen label (e.g. "my-vps", "phone"). It is used
/// as a foreign key in `MountConfig`, and names a drive's node to a person.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts-types", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts-types", ts(export))]
pub struct PairedNode {
    /// Stable human label chosen at pairing time.
    pub id: String,
    /// `did:key` of the paired device.
    pub device_did: Did,
    /// Raw 32-byte Ed25519 public key — redundant with `device_did` but avoids
    /// a DID parse on every allowlist lookup a handshake makes.
    #[cfg_attr(feature = "ts-types", ts(skip))]
    pub public_key: [u8; 32],
    /// Unix timestamp (seconds) when the pairing was completed.
    #[cfg_attr(feature = "ts-types", ts(type = "number"))]
    pub paired_at: i64,
    /// Last known addresses for the peer; updated on each successful connect.
    #[cfg_attr(feature = "ts-types", ts(type = "string[]"))]
    pub addresses: Vec<SocketAddr>,
    /// The relay this peer holds reservations at — where a dial that cannot go
    /// direct finds it (RFC-0083 R5). Learned from the peer itself on every
    /// successful connect (`NodeRelay`), or from the ceremony's handout for a
    /// gateway. `None` for a peer never asked: the dialer then tries its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    /// The posture this device recorded for the peer (RFC-0036) — the paired
    /// row's column, **as the row spells it** (`Posture::as_str`), read with
    /// the row. `None` for a row written before postures were recorded, or by a
    /// path that knew none: the issuer's row on a device it enrolled is one,
    /// and is the person's own *full* device.
    ///
    /// Text and not a parsed `Posture`, so a posture this build does not
    /// recognise — a newer variant read after a downgrade, a corrupted row —
    /// stays distinct from *none recorded* rather than collapsing into it.
    ///
    /// What the peer *is*, where what it *says* is weighed, is read from the
    /// person's rows for its key, the narrowest of them, and not from this
    /// field of a node a caller handed in: a relay key offered on as one of the
    /// person's own devices is learned only from a key those rows say is *full*
    /// (`kotton_peer::relay_keys::offers_from`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "ts-types", ts(skip))]
    pub posture: Option<String>,
}

// ---------------------------------------------------------------------------
// SyncRule
// ---------------------------------------------------------------------------

/// This device's rule for one of its person's drives: which way it syncs it,
/// and whether the background pass does.
///
/// A rule names a drive — a tenancy on a vault — and never a device: devices
/// replicate to drives and read from them, and no device is another's target.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncRule {
    /// The node the drive is reached through, as this device names it now;
    /// empty when the drive the rule was kept for is no longer recorded here.
    pub drive: String,
    /// The vault's key, hex: what the rule is kept under, with the tenancy.
    pub vault_key: String,
    /// The tenancy on that vault.
    pub tenancy: String,
    /// This device's direction for the drive; `None` is both ways.
    pub direction: Option<crate::ipc::SyncDirection>,
    /// If `true`, the background pass syncs this drive as well.
    pub watch: bool,
    /// Unix timestamp when this rule was created or last modified.
    pub configured_at: i64,
}

// ---------------------------------------------------------------------------
// MountConfig
// ---------------------------------------------------------------------------

/// Configuration for a virtual path mount backed by a paired node's storage.
///
/// A mount adds a `local_path → (node, remote_path)` entry to `UserStorageRouter`.
/// It is NOT an OS-level mount; it is internal to the Kotton VFS.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MountConfig {
    /// References `PairedNode::id`.
    pub node_id: String,
    /// The path on the remote node to expose.
    pub remote_path: String,
    /// The local path at which the remote tree appears.
    pub local_path: String,
    /// Maximum bytes the local cache may use for this mount. `None` = unlimited.
    pub cache_budget_bytes: Option<u64>,
    /// Subpaths that are always kept local (pre-fetched, never evicted).
    pub pins: Vec<String>,
    /// Unix timestamp when this mount was created.
    pub mounted_at: i64,
}

// ---------------------------------------------------------------------------
// EphemeralSession
// ---------------------------------------------------------------------------

/// An ephemeral session ticket issued to a guest device.
///
/// A guest device presents this token to gain time-limited, scoped access
/// to a subset of the user's storage without going through the full pairing
/// ceremony. The ticket expires at `grant.expires_at` and can be revoked early.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts-types", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts-types", ts(export))]
pub struct EphemeralSession {
    /// UUID v4.
    pub id: String,
    /// `did:key` of the guest device.
    pub guest_did: Did,
    /// Raw 32-byte Ed25519 public key of the guest device.
    #[cfg_attr(feature = "ts-types", ts(skip))]
    pub guest_public_key: [u8; 32],
    /// The capability grant governing this session's access.
    /// Contains scoped `CapabilityGrant`s, expiry, and issuer signature.
    pub grant: GrantEnvelope,
    /// Unix timestamp when the session was issued.
    #[cfg_attr(feature = "ts-types", ts(type = "number"))]
    pub issued_at: i64,
    /// Set to `true` when the session has been explicitly revoked before expiry.
    pub revoked: bool,
    /// Per-path DEKs re-wrapped to the guest's session key (AES-256-KW).
    ///
    /// Populated when `PairNodeEphemeral.guest_ephemeral_pubkey` is provided.
    /// Empty when the caller did not supply a guest ephemeral key.
    ///
    /// Key: VFS path. Value: 40-byte AES-256-KW-wrapped DEK.
    #[serde(default)]
    pub wrapped_deks: HashMap<String, Vec<u8>>,
}

/// Operations a guest session may perform.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "ts-types", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts-types", ts(export))]
pub enum SessionPermissions {
    /// Read-only access.
    Read,
    /// Read and write access.
    ReadWrite,
}

// ---------------------------------------------------------------------------
// RFC-0040 committed-handshake wire messages
// ---------------------------------------------------------------------------

/// The five messages of the RFC-0040 committed ephemeral-ECDH pairing handshake,
/// in wire order. Pure data carriers — the key schedule and all crypto live in
/// `kotton_crypto::pair_handshake` (tier 03); the ceremony state machine
/// that reads/writes these lives in `core/05_runtime/src/user/pairing.rs` (tier 05).
///
/// ```text
/// Joiner J                                  Issuer I
/// 1. → PairHello  { v, sid }
///                                           2. ← PairCommit { commit }
/// 3. → PairReveal { eph_pub_J, nonce_J }
///                                           4. ← PairReveal { eph_pub_I, nonce_I }
/// 5. verify commit; both derive the session + SAS; humans compare
///                                           (I → J: PairInfo, first k_enc frame)
/// 7/8. ⇄ PairConfirm { mac }  (each side only after its local human confirms)
///                                           9. ← RFC-0033 payload, AEAD under k_enc
/// ```
///
/// **The commit round and the field set are security-load-bearing (RFC-0040 §4).**
/// Removing a message or a field re-opens the SAS grinding attack — that is a
/// design regression, not a simplification.
///
/// The six structs — `PairHello`, `PairCommit`, `PairReveal`, `PairInfo`,
/// `PairConfirm`, `PairAttestation` — are defined in `kotton_pair::wire` and
/// re-exported here unchanged, so the browser joiner (RFC-0078) speaks the same
/// bytes as the QUIC ceremony from a crate that builds for `wasm32`.
pub use kotton_pair::wire::{
    PairAttestation, PairCommit, PairConfirm, PairHello, PairInfo, PairReveal,
};

// ---------------------------------------------------------------------------
// PairingPayload
// ---------------------------------------------------------------------------

/// What a gateway is handed by the ceremony: whom it serves and where the node
/// is reachable. The node's own key it learns from the handshake it just ran.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayHandout {
    /// The user the gateway serves, and so the person each `BrowserFrame` it
    /// carries for them over the peer path names (`UserRequest::BrowserFrame`).
    pub user_id: String,
    /// The relay the node holds reservations at, which the gateway dials.
    pub relay_url: String,
    /// The node's name, for a person telling two gateways apart.
    pub node_label: String,
}

/// One of the person's drives, handed by the device admitting another to the
/// device it admits (`PairingPayload::DataKeys::drives`): the vault's key
/// and the person's tenancy on it — what names a drive — and the node it is
/// reached through, with that node's addresses and the relay it reserves at.
///
/// It says nothing the joined device could not be told by its person, and it
/// travels inside the ceremony's encrypted, SAS-confirmed channel from the
/// device holding the identity. It is recorded only on the person's own
/// device, and never sent on from there.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriveHandout {
    /// The vault's key: the key the drive is dialled under.
    pub vault_key: [u8; 32],
    /// The person's tenancy on that vault.
    pub tenancy: String,
    /// The node the drive is reached through, as the admitting device records it.
    pub node: PairedNode,
}

/// Payload sealed inside the RFC-0004 ECDH envelope during the pairing ceremony.
///
/// The issuer seals one of these variants into the ChaCha20-Poly1305 envelope
/// (`kotton_peer::pairing`). The joiner unseals it and branches:
///
/// - [`PairingPayload::DataKeys`]: keeps the data keys, the log, the drives and
///   the sealed recovery copies.
/// - [`PairingPayload::Gateway`]: keeps what it needs to reach its node.
/// - [`PairingPayload::BlindRelay`]: boots with `session_cek = None`.
///
/// No variant carries the identity's key or any part of it: a join hands the
/// data keys, the log, the drives and the sealed recovery copies, or less.
// `Debug` is hand-written below to redact key material — a derived `Debug` would
// leak a `DataKeys` root into any `{payload:?}` log or error string.
#[derive(Clone, Serialize, Deserialize)]
pub enum PairingPayload {
    /// A device that holds the person's data: the operational [`DataKeys`], the
    /// identity's log and the person's drives. Confidential via the outer ECDH
    /// pairing seal; no part of the identity's key is sent.
    DataKeys {
        /// The **data capability** (RFC-0036's `data` axis): both operational key
        /// domains together. Confidential via the outer ECDH pairing seal, so it
        /// is not separately sealed.
        data_keys: DataKeys,
        /// The issuer's **key event log** (RFC-0038): the identity's autonomic
        /// history. The joiner stores it and adopts the `did:kel` AID as its user
        /// identity — a joined device cannot reconstruct the AID itself (it never
        /// holds the mnemonic), so the KEL is delivered here. The joiner binds a
        /// log it is handed to the join by checking that it resolves to the key
        /// that signed the issuer's attestation. Every identity has an
        /// inception, so the log is never empty: an issuer with none to hand
        /// fails the join, and a joiner handed none refuses it and keeps nothing.
        kel: Vec<KelEvent>,
        /// The person's **drives**, as the admitting device records them: where
        /// a joined device syncs, since a device syncs with its person's drives
        /// and never with another device. Handed over with the payload so the
        /// joiner's first `sync` has drives to reach; the admitting device tells
        /// each of them about the joiner at the same ceremony's end, so the join
        /// carries both directions. Empty from an issuer with no drive.
        #[serde(default)]
        drives: Vec<DriveHandout>,
        /// The person's sealed recovery copies, as [`Self::BlindRelay`]'s are handed, since every
        /// computer of a person's holds them. The joiner keeps those the log beside them shows
        /// the identity signed. `None` where the issuer holds none, and from an older build; an
        /// older joiner passes over the member.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        recovery_bundle: Option<String>,
    },
    /// A gateway (RFC-0078): receives no key material and no chain — only what it
    /// needs to reach the node it will relay for. Everything else a gateway is,
    /// it is by the posture the node records for it.
    Gateway(GatewayHandout),
    /// Blind relay: receives no key material; stores and forwards ciphertext only.
    ///
    /// A `kuserd` that receives this variant boots with no CEK.  Any request
    /// requiring decryption returns `UserResponse::Error { message }` where
    /// message starts with `"NoCek:"`.  Sync blob storage and listing work
    /// normally because they operate on raw ciphertext bytes.
    BlindRelay {
        /// The issuer's **key event log** (RFC-0038), delivered to a blind storage node
        /// for one reason: so it can later admit a device that proves control of
        /// the user's root (RFC-0081). Without a chain to verify against, a node
        /// whose only device has been lost can never admit its replacement — the
        /// identity-continuity invariant failing at exactly the case it covers.
        ///
        /// This is **not** key material and does not soften the blind posture. A
        /// KEL is public by KERI construction (a key event log exists to be
        /// witnessed); it carries key *state*, never a CEK or a data root. A
        /// `BlindRelay` still decrypts nothing.
        ///
        /// Nor is it a new join key: `paired_nodes` already stores `user_id` and
        /// `device_did` in plaintext on every node, and blind enrolment already
        /// carried `root_did` — a durable identifier for the same user. The node
        /// is blind to the user's *data*, not to which user it hosts.
        ///
        /// Every identity has an inception, so the chain is never empty: an
        /// issuer with none to hand fails the join, and a joiner handed none
        /// refuses it and keeps nothing. The field still decodes when absent,
        /// so such a join reaches that refusal rather than a decode error.
        #[serde(default)]
        kel: Vec<KelEvent>,
        /// The issuer's recovery copy — its data roots sealed under the recovery
        /// phrase (`RFC-0066`), as the JSON the issuer wrote. Delivered so that a
        /// device holding only the phrase can get them back from this node
        /// (`RFC-0081`, the cold fetch).
        ///
        /// Not key material *to this node*: it opens under the phrase and under
        /// nothing else, and the phrase is never here. Article X is satisfied the
        /// way the phrase itself satisfies it — ciphertext no grant can open is
        /// what a vault keeps. `None` when the issuer had not set up a phrase yet.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        recovery_bundle: Option<String>,
    },
}

// `PairingPayload::name`: the variant's name and nothing of its fields, what a
// joiner says of a payload it did not ask for (an answer not asked for is said
// by its name and no field; `crate::ipc::unasked`).
variant_names!(PairingPayload { DataKeys, Gateway, BlindRelay });

/// The two operational key-domain roots a `data`-posture node receives at
/// enrollment (RFC-0036).
///
/// They are one struct rather than three optional fields because RFC-0036's
/// `data` capability is a **single bit**: a node either holds the operational
/// data domain or it does not. Delivering the CEK without `master_secret`
/// produces a device that reads objects but derives a *different*
/// `K_log = HKDF(master_secret)` and so cannot open the fleet's history log —
/// a half-provisioned state that is not a posture anyone chose. Making the pair
/// unsplittable in the type keeps that state unrepresentable on the wire.
///
/// Both roots are one-way derivations of the mnemonic. `seed32` itself is
/// **never** delivered to any node (RFC-0036 I1) — it stays the cold recovery
/// root, so no node can reconstruct it from what it holds here.
// `Debug` is hand-written to redact both roots; a derived one would print them.
#[derive(Clone, Copy, Serialize, Deserialize)]
pub struct DataKeys {
    /// Operational Content Encryption Key (RFC-0033 Hybrid CEK) — the **object**
    /// key domain. Roots per-file keys, the path-blinding key (RFC-0044) and the
    /// pack key (RFC-0045).
    pub cek: [u8; 32],
    /// CEK rotation epoch this copy is for (RFC-0033).
    pub cek_epoch: u32,
    /// The **db** key domain root. Roots the history-log segment key
    /// (`K_log`, RFC-0046/0047) and the per-user record-database key, which is
    /// why a device without it cannot participate in record sync or encrypt its
    /// own records at rest.
    ///
    /// Deliberately *not* derived from the CEK: the two domains are kept apart
    /// so a compromise of one does not yield the other (RFC-0036, RFC-0041 B4).
    /// Re-rooting the db domain under the CEK was considered and rejected in
    /// RFC-0036 ("Rationale and alternatives").
    pub master_secret: [u8; 32],
}

/// A `Debug` placeholder for secret material — prints `<redacted>` with no quotes
/// so key bytes never reach a log or error string.
struct Redacted;
impl std::fmt::Debug for Redacted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

impl std::fmt::Debug for DataKeys {
    /// Redacts both domain roots. The epoch is not secret and is the field worth
    /// seeing in a log, so it prints.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DataKeys")
            .field("cek", &Redacted)
            .field("cek_epoch", &self.cek_epoch)
            .field("master_secret", &Redacted)
            .finish()
    }
}

impl std::fmt::Debug for PairingPayload {
    /// Redacts key material (`cek`, `master_secret`) — a derived `Debug` would
    /// leak the data roots into any `{:?}` log or error. The KEL and the drives
    /// are summarised, not dumped.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DataKeys { data_keys, kel, drives, recovery_bundle } => f
                .debug_struct("DataKeys")
                .field("data_keys", data_keys)
                .field("kel_events", &kel.len())
                .field("drives", &drives.len())
                .field("recovery_bundle", &if recovery_bundle.is_some() { "sealed" } else { "none" })
                .finish(),
            Self::Gateway(handout) => f.debug_tuple("Gateway").field(handout).finish(),
            Self::BlindRelay {
                kel,
                recovery_bundle,
            } => write!(
                f,
                "BlindRelay {{ kel: {} events, recovery_bundle: {} }}",
                kel.len(),
                if recovery_bundle.is_some() { "sealed" } else { "none" }
            ),
        }
    }
}

// ---------------------------------------------------------------------------
// GuestAccessToken
// ---------------------------------------------------------------------------

/// Access level for an ephemeral guest session.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "ts-types", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts-types", ts(export))]
pub enum GuestAccess {
    /// Read-only access to the granted paths.
    Read,
    /// Read and write access to the granted paths.
    ReadWrite,
}

/// A signed, scoped, expiring capability token for ephemeral guest access.
///
/// Issued by `kuserd` via `PairNodeEphemeral`.  The guest device does not
/// receive the user's `seed32`, CEK, or identity key — only the DEKs for
/// the specific granted paths, wrapped to a session key derived from ECDH
/// with the guest's ephemeral public key.
///
/// # Session key derivation
///
/// ```text
/// shared = ECDH(issuer_identity_privkey, guest_ephemeral_pubkey)
/// session_key = HKDF-SHA256(shared, info="kotton:guest-session:v1")
/// wrapped_deks[path] = AES-256-KW(session_key, dek_for_path)
/// ```
///
/// The `issuer_signature` covers all fields except itself (via a canonical
/// JSON serialization), signed with the issuer's Ed25519 identity key.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts-types", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts-types", ts(export))]
pub struct GuestAccessToken {
    /// VFS paths this token grants access to.  No wildcard parent traversal.
    pub paths: Vec<String>,
    /// Access level granted to the guest.
    pub access: GuestAccess,
    /// Unix timestamp (seconds) after which this token is rejected.
    pub expires_at: i64,
    /// Per-path DEKs wrapped (AES-256-KW) with the derived guest session key.
    ///
    /// Key: VFS path.  Value: AES-256-KW-wrapped DEK bytes.
    pub wrapped_deks: HashMap<String, Vec<u8>>,
    /// Guest device ephemeral X25519 public key (32 bytes).
    ///
    /// Used by the issuer to derive the session key that wraps the DEKs.
    /// The guest uses their corresponding ephemeral private key + the
    /// issuer's `did:key` public key to derive the same session key.
    #[cfg_attr(feature = "ts-types", ts(skip))]
    pub guest_ephemeral_pubkey: [u8; 32],
    /// Ed25519 signature (64 bytes) over the canonical JSON of all fields
    /// above, signed by the issuing user's identity key.
    ///
    /// Verification: reconstruct the signable bytes (all fields except this
    /// one, sorted by key), then `Ed25519::verify(issuer_pubkey, bytes, sig)`.
    #[cfg_attr(feature = "ts-types", ts(skip))]
    pub issuer_signature: Vec<u8>,
    /// `did:key` of the issuing user.
    pub issuer_did: String,
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

// TypeScript binding export — run with:
//   $env:TS_RS_EXPORT_DIR = "..\..\packages\types\src"
//   cargo test -p kotton-wire --features ts-types -- ts_export::export_ts_bindings --nocapture
#[cfg(all(test, feature = "ts-types"))]
mod ts_export {
    use super::{EphemeralSession, PairedNode, SessionPermissions};
    use ts_rs::TS as _;

    #[test]
    fn export_ts_bindings() {
        PairedNode::export_all().expect("export PairedNode");
        SessionPermissions::export_all().expect("export SessionPermissions");
        EphemeralSession::export_all().expect("export EphemeralSession");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn make_did() -> Did {
        Did::new("key", "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK")
    }

    /// The encoding of a join's payload, as committed. It holds the encoding
    /// only: its log is empty, and a joiner refuses a join handed an empty log.
    const A_JOIN: &str = include_str!("../vectors/join-payload-v1.json");

    fn a_drive() -> DriveHandout {
        let vault_key = [5u8; 32];
        DriveHandout {
            vault_key,
            tenancy: "alice".to_string(),
            node: PairedNode {
                id: "vault".to_string(),
                device_did: make_did(),
                public_key: vault_key,
                paired_at: 0,
                addresses: vec!["127.0.0.1:7000".parse().unwrap()],
                relay_url: Some("https://relay.example".to_string()),
                posture: Some("blind-storage".to_string()),
            },
        }
    }

    /// The committed vector's payload. Its empty log fixes the encoding and is
    /// not a join a joiner accepts.
    fn a_join() -> PairingPayload {
        PairingPayload::DataKeys {
            data_keys: DataKeys { cek: [7u8; 32], cek_epoch: 3, master_secret: [8u8; 32] },
            kel: vec![],
            drives: vec![a_drive()],
            recovery_bundle: None,
        }
    }

    fn keys(value: &serde_json::Value) -> Vec<&str> {
        let mut keys: Vec<&str> = value.as_object().expect("an object").keys().map(String::as_str).collect();
        keys.sort_unstable();
        keys
    }

    /// **A join from an issuer with no recovery copy hands the data keys, the log and the drives,
    /// and nothing else.**
    /// The committed encoding of a join's payload decodes as what the issuer
    /// makes, is written back byte for byte, and names those three and no other
    /// field; the data keys name the two roots and the epoch. A payload under
    /// any other name is not read. The vector is an encoding vector, not a join
    /// a joiner accepts: its log is empty, and a joiner refuses an empty log.
    #[test]
    fn a_join_hands_the_data_keys_the_log_and_the_drives_and_nothing_else() {
        let committed: serde_json::Value = serde_json::from_str(A_JOIN).expect("the committed payload is JSON");
        assert_eq!(serde_json::to_value(a_join()).unwrap(), committed, "the issuer's payload is not the committed one");
        assert_eq!(serde_json::to_string_pretty(&a_join()).unwrap(), A_JOIN.trim_end(), "the committed bytes are not written back");

        assert_eq!(keys(&committed), ["DataKeys"], "the payload is named by what it hands");
        let handed = &committed["DataKeys"];
        assert_eq!(keys(handed), ["data_keys", "drives", "kel"], "a join hands a field besides the data keys, the log and the drives");
        assert_eq!(keys(&handed["data_keys"]), ["cek", "cek_epoch", "master_secret"]);

        let read: PairingPayload = serde_json::from_str(A_JOIN).expect("the committed payload decodes");
        let PairingPayload::DataKeys { data_keys, kel, drives, recovery_bundle: None } = read else { panic!("not the data keys") };
        assert_eq!((data_keys.cek, data_keys.cek_epoch, data_keys.master_secret), ([7u8; 32], 3, [8u8; 32]));
        assert!(kel.is_empty());
        assert_eq!((drives.len(), drives[0].tenancy.as_str(), drives[0].node.id.as_str()), (1, "alice", "vault"));

        // The payload is read by three names and no other: one under any other name is
        // refused, and the refusal names the three.
        for other in ["FullAccess", "AnyOtherName", "datakeys"] {
            let renamed = serde_json::json!({ other: handed.clone() });
            let refused = serde_json::from_value::<PairingPayload>(renamed).expect_err(other).to_string();
            assert!(refused.contains("expected one of `DataKeys`, `Gateway`, `BlindRelay`"), "{other}: {refused}");
        }
    }

    /// **A join hands the sealed recovery copies beside them where the issuer holds any**: the
    /// payload is the committed one and one member more, text as sealed, and it is read back. One
    /// with none is the committed one.
    #[test]
    fn a_join_hands_the_sealed_copies_as_one_member_more() {
        let mut with = a_join();
        let PairingPayload::DataKeys { recovery_bundle, .. } = &mut with else { panic!("not the data keys") };
        *recovery_bundle = Some("sealed-5e5e".to_string());
        let mut expected: serde_json::Value = serde_json::from_str(A_JOIN).unwrap();
        expected["DataKeys"]["recovery_bundle"] = "sealed-5e5e".into();
        assert_eq!(serde_json::to_value(&with).unwrap(), expected);
        let PairingPayload::DataKeys { recovery_bundle, .. } = serde_json::from_value(expected).unwrap() else { panic!("not the data keys") };
        assert_eq!(recovery_bundle.as_deref(), Some("sealed-5e5e"));
        let printed = format!("{with:?}");
        assert!(printed.contains(r#"recovery_bundle: "sealed""#) && !printed.contains("5e5e"), "{printed}");
    }

    /// **The drives ride the payload, and a payload that names none reads as
    /// none.**
    #[test]
    fn a_join_carries_the_drives_and_one_that_names_none_carries_none() {
        let mut json = serde_json::to_value(a_join()).unwrap();
        let back: PairingPayload = serde_json::from_value(json.clone()).unwrap();
        let PairingPayload::DataKeys { drives, .. } = back else { panic!("not the data keys") };
        assert_eq!(drives.len(), 1);
        assert_eq!((drives[0].vault_key, drives[0].tenancy.as_str(), drives[0].node.id.as_str()), ([5u8; 32], "alice", "vault"));
        assert_eq!(drives[0].node.relay_url.as_deref(), Some("https://relay.example"), "the relay route rides along");

        json["DataKeys"].as_object_mut().unwrap().remove("drives");
        let none: PairingPayload = serde_json::from_value(json).expect("a payload that names no drives decodes");
        let PairingPayload::DataKeys { drives, .. } = none else { panic!("not the data keys") };
        assert!(drives.is_empty());
    }

    #[test]
    fn debug_redacts_key_material() {
        // Both data-domain roots are secret; the epoch and the counts may show.
        let d = format!("{:?}", a_join());
        assert!(!d.contains("7, 7"), "CEK bytes leaked: {d}");
        assert!(!d.contains("8, 8"), "master_secret bytes leaked — it is the db-domain root: {d}");
        assert!(d.contains("<redacted>"), "secrets must be redacted: {d}");
        assert!(d.contains("cek_epoch: 3"), "public metadata should show: {d}");
    }

    fn sample_node() -> PairedNode {
        PairedNode {
            id: "my-server".to_string(),
            device_did: make_did(),
            public_key: [1u8; 32],
            paired_at: 1_700_000_000,
            addresses: vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                9000,
            )],
            relay_url: None,
            posture: None,
        }
    }

    #[test]
    fn paired_node_round_trip() {
        let node = sample_node();
        let json = serde_json::to_string(&node).expect("serialize");
        let back: PairedNode = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back.id, node.id);
        assert_eq!(back.public_key, node.public_key);
        assert_eq!(back.paired_at, node.paired_at);
        assert_eq!(back.addresses, node.addresses);
    }

    #[test]
    fn sync_rule_round_trip() {
        let rule = SyncRule {
            drive: "vault".to_string(),
            vault_key: "ab".repeat(32),
            tenancy: "alice".to_string(),
            direction: Some(crate::ipc::SyncDirection::Push),
            watch: true,
            configured_at: 1_700_000_001,
        };
        let json = serde_json::to_string(&rule).expect("serialize");
        let back: SyncRule = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back.drive, rule.drive);
        assert_eq!(back.vault_key, rule.vault_key);
        assert_eq!(back.tenancy, rule.tenancy);
        assert!(matches!(back.direction, Some(crate::ipc::SyncDirection::Push)));
        assert_eq!(back.watch, rule.watch);
        assert_eq!(back.configured_at, rule.configured_at);
    }

    #[test]
    fn mount_config_round_trip() {
        let cfg = MountConfig {
            node_id: "my-server".to_string(),
            remote_path: "/docs".to_string(),
            local_path: "/mnt/docs".to_string(),
            cache_budget_bytes: Some(1024 * 1024 * 512),
            pins: vec!["/readme.md".to_string()],
            mounted_at: 1_700_000_002,
        };
        let json = serde_json::to_string(&cfg).expect("serialize");
        let back: MountConfig = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back.node_id, cfg.node_id);
        assert_eq!(back.cache_budget_bytes, cfg.cache_budget_bytes);
        assert_eq!(back.pins, cfg.pins);
    }

    #[test]
    fn ephemeral_session_round_trip() {
        use kotton_schemas::{CapabilityGrant, CapabilityKind, GrantDrive};
        let grant = GrantEnvelope {
            id: "550e8400-e29b-41d4-a716-446655440000".to_string(),
            issuer_did: make_did(),
            subject_did: make_did(),
            node_did: None,
            grants: vec![CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::first(), "/shared")],
            issued_at: 1_700_000_000,
            expires_at: Some(1_700_003_600),
            // A paired-node session grant, not an app grant.
            app_id: None,
            issuer_signature: String::new(),
            log_event: None,
        };
        let session = EphemeralSession {
            id: "550e8400-e29b-41d4-a716-446655440000".to_string(),
            guest_did: make_did(),
            guest_public_key: [2u8; 32],
            grant,
            issued_at: 1_700_000_000,
            revoked: false,
            wrapped_deks: HashMap::new(),
        };
        let json = serde_json::to_string(&session).expect("serialize");
        let back: EphemeralSession = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back.id, session.id);
        assert_eq!(back.grant.expires_at, session.grant.expires_at);
        assert!(!back.revoked);
    }

    #[test]
    fn pairing_wire_messages_round_trip() {
        // Each RFC-0040 handshake frame must survive serde intact — the ceremony
        // reads them straight off the wire.
        let hello = PairHello { v: 1, sid: [9u8; 16] };
        let back: PairHello = serde_json::from_str(&serde_json::to_string(&hello).unwrap()).unwrap();
        assert_eq!(back, hello);

        let commit = PairCommit { commit: [3u8; 32] };
        let back: PairCommit =
            serde_json::from_str(&serde_json::to_string(&commit).unwrap()).unwrap();
        assert_eq!(back, commit);

        let reveal = PairReveal { eph_pub: [1u8; 32], nonce: [2u8; 32] };
        let back: PairReveal =
            serde_json::from_str(&serde_json::to_string(&reveal).unwrap()).unwrap();
        assert_eq!(back, reveal);

        let info = PairInfo { label: "austin's PC".to_string() };
        let back: PairInfo = serde_json::from_str(&serde_json::to_string(&info).unwrap()).unwrap();
        assert_eq!(back, info);

        let confirm = PairConfirm { mac: [7u8; 32] };
        let back: PairConfirm =
            serde_json::from_str(&serde_json::to_string(&confirm).unwrap()).unwrap();
        assert_eq!(back, confirm);
    }

    #[test]
    fn session_permissions_variants() {
        let read = serde_json::to_string(&SessionPermissions::Read).unwrap();
        let rw = serde_json::to_string(&SessionPermissions::ReadWrite).unwrap();
        assert_ne!(read, rw);
        let p: SessionPermissions = serde_json::from_str(&read).unwrap();
        assert_eq!(p, SessionPermissions::Read);
    }
}
