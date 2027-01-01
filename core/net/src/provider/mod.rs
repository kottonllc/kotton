// SPDX-License-Identifier: AGPL-3.0-or-later
//! Network provider implementations

pub mod advertise;
pub mod discovery;
pub mod rendezvous;
pub mod transport;

pub use advertise::{advertise_from_env, resolve_advertise};
pub use discovery::{
    advertise_pairing_offer, announce_door, browse_doors, browse_pairing_offers, hear_doors, DiscoveredOffer,
    DoorAnnouncement, DoorListener, HeardDoor, MdnsDiscovery, PairingOffer,
};
pub use rendezvous::RendezvousError;
