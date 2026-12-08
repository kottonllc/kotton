// SPDX-License-Identifier: AGPL-3.0-or-later
//! The people who stand on this device, and the source a dialer asks for a person's key.
//!
//! `core/peer` is handed a source of device keys ([`kotton_peer::DeviceKeys`]) and asks it at
//! each dial for the person a connect names; it keeps no key between dials. The source here
//! answers this machine's key for every person, as a key with no sealed copy, so nothing a peer
//! sees changes while no person stands. That answer is the one place the device key type is
//! built from the machine's key.

use kotton_device_key::{DeviceKey, Ends, Held};

/// The source a dialer for people asks on this device ([`kotton_peer::DeviceKeys`]): this
/// machine's key, for every person, as [`Ends::NoSealedCopy`].
pub(crate) struct MachineKeyForEveryone {
    machine_key: ed25519_dalek::SigningKey,
}

impl MachineKeyForEveryone {
    pub(crate) fn new(machine_key: ed25519_dalek::SigningKey) -> Self {
        Self { machine_key }
    }
}

impl kotton_peer::DeviceKeys for MachineKeyForEveryone {
    fn device_key_of(&self, _person: &str) -> Option<Held> {
        Some(Held { key: DeviceKey::from_bytes(self.machine_key.as_bytes()), ends: Ends::NoSealedCopy })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kotton_peer::DeviceKeys;

    /// **The source answers the machine's key for any person named, with no sealed copy.**
    #[test]
    fn the_source_answers_the_machines_key_for_any_person_as_no_sealed_copy() {
        let machine = ed25519_dalek::SigningKey::from_bytes(&[61; 32]);
        let source = MachineKeyForEveryone::new(machine.clone());
        for person in ["alice", "bob", ""] {
            let held = source.device_key_of(person).expect("a key for every person");
            assert_eq!(held.key.public_bytes(), machine.verifying_key().to_bytes(), "{person:?}");
            assert_eq!(held.ends, Ends::NoSealedCopy, "{person:?}");
        }
    }
}
