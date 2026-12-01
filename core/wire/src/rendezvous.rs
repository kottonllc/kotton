// SPDX-License-Identifier: AGPL-3.0-or-later
//! Wire types for `kotton-relay` that are not asks in its channel: the operator's two requests
//! and their answers, the error body of the operator's route, a device's view of its relay, and
//! what a node hands a paired asker for the relay it stands at.
//!
//! A relay keeps no address for a label and answers none: there is no type here to publish an
//! address or to look one up. Every ask a relay reads (to stand, to come, an open) is
//! `crate::relay`'s, made inside the relay's channel.
//!
//! ## Layer note
//!
//! This module is part of `wire` and therefore must not depend on
//! `05_runtime` or higher.

use serde::{Deserialize, Serialize};

/// Error body returned from the relay's operator route for every 4xx / 5xx answer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RendezvousErrorResponse {
    pub error: String,
}

/// Summary of this device's current relay configuration and recent activity.
///
/// Returned by the `RendezvousStatus` IPC response and surfaced via
/// `kotton node rendezvous status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RendezvousStatusInfo {
    /// Relay server URL configured for this device, if any: the one of its addresses this
    /// device dials.
    pub url: Option<String>,
    /// Each address of that relay's list, as its code wrote it, in the text a line prints
    /// (`kotton_wire::address::Address::text`): an address of a kind this build does not know
    /// as its kind and its length (kotton-protocol, "An address says its kind, and a key may have
    /// more than one"). Empty where there is no relay.
    #[serde(default)]
    pub addresses: Vec<String>,
    /// Whether this device holds that relay's key, from its line or an invite's code. A relay
    /// named by its address alone is held to no key: each channel takes the key it delivers and
    /// nothing keeps it. Read as not held from an answer that does not say.
    #[serde(default)]
    pub key_held: bool,
    /// ISO 8601 timestamp of the last successful push, if any.
    pub last_push: Option<String>,
    /// ISO 8601 timestamp of the last successful lookup, if any.
    pub last_lookup: Option<String>,
    /// Whether the relay server was reachable on the most recent attempt.
    pub server_reachable: Option<bool>,
}

// ---------------------------------------------------------------------------
// The relay's one rule, and its operator's two requests
// ---------------------------------------------------------------------------
//
// `TASK-a-relays-admission-rule-is-set-by-its-operator-over-the-wire`. A relay
// holds one rule, and the rule is who may use it. It is checked at the upgrade —
// before a reservation is held, a circuit opened or an address answered — and it
// is checked by *proof*, never by who you are: a device presents a MAC under an
// admission key beside its handle's signature, and the relay learns only that the
// caller is one of the set that holds the key. The handle still rotates and still
// names nobody (RFC-0083 R4); the relay never holds an allowlist of keys.
//
// These types are pinned by `cargo xtask wire-check` (the relay operator channel,
// `core/wire/relay-operator-surface.txt`).

/// Who a relay admits. One of three, and a relay holds exactly one.
///
/// **The rule tells one who stands from one who opens.** To stand is to hold a
/// reservation at the relay; to open is to open a door someone who stands there
/// holds. A narrowed rule reads a tag under one of three keys: *mine*, which the
/// operator's own devices hold and which lets them stand and open; *invited*,
/// which the people the operator invites hold and which lets them stand and open
/// under [`AdmissionRule::PeopleIInvite`]; and the key that opens, which a reach
/// note hands a contact and a vault hands a tenant, and which lets its holder
/// open and nothing else, under [`AdmissionRule::PeopleIInvite`]. Each key says
/// one of those who hold it and never which.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdmissionRule {
    /// Only the operator's own devices use the relay: a stand and an open each
    /// read *mine*, and nothing else.
    OnlyMyDevices,
    /// The operator's own devices and the people they invite stand: a stand
    /// reads *mine* or *invited*, and an open reads those or the key that opens.
    PeopleIInvite,
    /// Every request with a valid handle signature. No tag is read, so the relay
    /// cannot tell one who stands from a stranger.
    Anyone,
}

/// What the relay's operator may say to it: read the rule, or set it.
///
/// Sent as the JSON body of `POST /operator`, under an `Authorization:
/// KottonOperator key=<hex> ts=<unix> sig=<base64url>` header whose signature is
/// over [`operator_signing_input`] of these exact body bytes. There is no third
/// request: who the operators are is set at the relay's own terminal
/// (`kotton-relay operator enrol|revoke`) and never over the wire, so no key on
/// the wire can enrol a key or keep itself from being revoked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RelayOperatorRequest {
    /// The rule and each key's epoch. Never the keys themselves.
    ReadRule,
    /// Set the rule, and rotate any of its three keys by naming a new one (32
    /// bytes, base64url without padding): *mine*, *invited*, and `opens`, the
    /// key that opens and nothing else. A rotated key's predecessor is still
    /// accepted for one epoch — until the next rotation — so a device that has
    /// not yet learned the new key is not refused in between.
    SetRule {
        rule: AdmissionRule,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mine: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        invited: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        opens: Option<String>,
    },
}

/// The relay's answer to a [`RelayOperatorRequest`] it authenticated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RelayOperatorResponse {
    /// The rule now held, and how many times each key has been rotated. A count
    /// and not a key, so a read tells nobody anything they could admit with.
    Rule {
        rule: AdmissionRule,
        mine_epoch: u64,
        invited_epoch: u64,
        /// How many times the key that opens has been set; 0 from a relay that
        /// reads no such key.
        #[serde(default)]
        opens_epoch: u64,
    },
    /// The request was the operator's and could not be done; nothing changed.
    Refused { reason: String },
}

/// The domain an operator's signature is made under, so it can never be read as
/// anything else a Kotton key signs.
pub const OPERATOR_SIG_DOMAIN: &str = "kotton-relay-operator-v1";

/// The bytes an operator signs: the domain, the operator's key (hex), the
/// timestamp, and the request body exactly as sent.
pub fn operator_signing_input(key_hex: &str, ts: i64, body: &[u8]) -> Vec<u8> {
    let mut out = format!("{OPERATOR_SIG_DOMAIN}\n{key_hex}\n{ts}\n").into_bytes();
    out.extend_from_slice(body);
    out
}

/// What a node hands a paired asker, beside the relay it reserves at
/// (`UserRequest::NodeRelay`), so the asker is admitted there under the relay's
/// rule (`TASK-a-device-presents-its-relays-admission-tag-and-the-reach-row-sets-the-rule`).
///
/// **`present`** is the key the asker presents at that relay. **`offer`** is
/// the key that opens, and it is set only by one of the person's own devices
/// answering another of them, beside a `present` that stands there (*mine*, or
/// *invited*): it is what the person's reach note carries to their contacts.
/// A vault answers its tenant with the key that opens as `present` and no
/// `offer`. The key that opens lets its holder open a door and never stand, so
/// a contact handed it on, or a contact of a contact, is never invited.
///
/// Both are secrets and print as `<redacted>`. Neither names anyone: every
/// holder of one key presents the same key, so a tag says *one of the set* and
/// never *which one*.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayAdmission {
    pub present: crate::ipc::SecretText,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offer: Option<crate::ipc::SecretText>,
}

/// One relay of a vault's reach set, as its operator's desktop tells it
/// (`UserRequest::StandAt`, RFC-0084 V10): the relay **by its key**, the address
/// the key was last found at as a hint, and the admission keys that relay's rule
/// reads — *mine*, which the vault presents there as one of its operator's
/// machines, and `opens`, the key that opens and nothing else, which it hands
/// each tenant. A vault is handed no key that stands but its own. A relay whose
/// rule nobody narrowed reads no key, and carries none.
///
/// Nothing here names a person or a vault; the relay is told none of it (V11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stand {
    /// The relay's Ed25519 public key, 64 hex — what the relay *is* (V9).
    pub key: String,
    /// Where the key was last found: dialled, and the key proved there. It
    /// is never what decides which relay this is — the key does. The vault
    /// compares it with the address it reserves at now only to tell whether a
    /// telling moves its reservations (`kvaultd::reach::stand_at`).
    pub hint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mine: Option<crate::ipc::SecretText>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opens: Option<crate::ipc::SecretText>,
}

#[cfg(test)]
mod relay_rule_tests {
    use super::*;

    /// The three rules and the two requests, byte for byte. A rename here is a
    /// relay that no longer understands its operator's desktop.
    #[test]
    fn the_rule_and_its_requests_have_a_fixed_shape_on_the_wire() {
        assert_eq!(
            serde_json::to_string(&AdmissionRule::OnlyMyDevices).unwrap(),
            "\"only_my_devices\""
        );
        assert_eq!(
            serde_json::to_string(&AdmissionRule::PeopleIInvite).unwrap(),
            "\"people_i_invite\""
        );
        assert_eq!(serde_json::to_string(&AdmissionRule::Anyone).unwrap(), "\"anyone\"");
        assert_eq!(
            serde_json::to_string(&RelayOperatorRequest::ReadRule).unwrap(),
            "\"ReadRule\""
        );
        assert_eq!(
            serde_json::to_string(&RelayOperatorRequest::SetRule {
                rule: AdmissionRule::Anyone,
                mine: None,
                invited: None,
                opens: None,
            })
            .unwrap(),
            r#"{"SetRule":{"rule":"anyone"}}"#
        );
        assert_eq!(
            serde_json::to_string(&RelayOperatorRequest::SetRule {
                rule: AdmissionRule::PeopleIInvite,
                mine: Some("m".into()),
                invited: Some("i".into()),
                opens: Some("o".into()),
            })
            .unwrap(),
            r#"{"SetRule":{"rule":"people_i_invite","mine":"m","invited":"i","opens":"o"}}"#
        );
        assert_eq!(
            serde_json::to_string(&RelayOperatorResponse::Rule {
                rule: AdmissionRule::OnlyMyDevices,
                mine_epoch: 1,
                invited_epoch: 2,
                opens_epoch: 3,
            })
            .unwrap(),
            r#"{"Rule":{"rule":"only_my_devices","mine_epoch":1,"invited_epoch":2,"opens_epoch":3}}"#
        );
        // A relay that reads no key that opens answers with no count of it.
        assert_eq!(
            serde_json::from_str::<RelayOperatorResponse>(
                r#"{"Rule":{"rule":"anyone","mine_epoch":0,"invited_epoch":0}}"#
            )
            .unwrap(),
            RelayOperatorResponse::Rule { rule: AdmissionRule::Anyone, mine_epoch: 0, invited_epoch: 0, opens_epoch: 0 }
        );
        assert_eq!(
            operator_signing_input("ab", 7, b"{}"),
            b"kotton-relay-operator-v1\nab\n7\n{}".to_vec()
        );
    }
}
