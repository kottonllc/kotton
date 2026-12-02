// SPDX-License-Identifier: AGPL-3.0-or-later
//! Wire types for `kotton-relay` that are not asks in its channel: the relay's rule, a device's
//! view of its relay, and what a node hands a paired asker for the relay it stands at.
//!
//! A relay keeps no address for a label and answers none: there is no type here to publish an
//! address or to look one up. Every ask a relay reads (to stand, to come, an open, to be
//! carried, and what its operator says) is `crate::relay`'s, made inside the relay's channel.
//!
//! ## Layer note
//!
//! This module is part of `wire` and therefore must not depend on
//! `05_runtime` or higher.

use serde::{Deserialize, Serialize};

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
    /// Whether the relay server was reachable on the most recent attempt.
    pub server_reachable: Option<bool>,
}

// ---------------------------------------------------------------------------
// The relay's one rule
// ---------------------------------------------------------------------------
//
// A relay holds one rule, and the rule is who may use it. It is checked by *proof*, never by who
// you are: a device presents a tag under an admission key, and the relay learns only that the
// caller is one of the set that holds the key. What its operator says to it, to read the rule and
// to set it, is an ask in the relay's channel (`crate::relay::OperatorAsk`), answered there.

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

    /// The three rules, byte for byte, as the user channel and the relay's kept rule spell them.
    #[test]
    fn the_rule_has_a_fixed_shape_in_json() {
        assert_eq!(
            serde_json::to_string(&AdmissionRule::OnlyMyDevices).unwrap(),
            "\"only_my_devices\""
        );
        assert_eq!(
            serde_json::to_string(&AdmissionRule::PeopleIInvite).unwrap(),
            "\"people_i_invite\""
        );
        assert_eq!(serde_json::to_string(&AdmissionRule::Anyone).unwrap(), "\"anyone\"");
    }
}
