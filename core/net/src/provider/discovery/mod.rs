// SPDX-License-Identifier: AGPL-3.0-or-later
//! Network discovery implementations

pub mod heard;
pub mod mdns;

pub use heard::{hear_doors, DoorListener};
pub use mdns::{
    advertise_pairing_offer, announce_door, browse_doors, browse_pairing_offers, DiscoveredOffer, DoorAnnouncement, HeardDoor,
    MdnsDiscovery, PairingOffer,
};
