// SPDX-License-Identifier: AGPL-3.0-or-later
//! Network provider implementations

pub mod advertise;
pub mod discovery;
pub mod monitor;
pub mod rendezvous;
pub mod transport;

pub use advertise::{advertise_from_env, resolve_advertise};
pub use discovery::{
    advertise_pairing_offer, announce_door, browse_doors, browse_pairing_offers, DiscoveredOffer,
    DoorAnnouncement, HeardDoor, MdnsDiscovery, PairingOffer, StaticDiscovery,
};
pub use monitor::{OsNetworkMonitor, StaticNetworkMonitor};
pub use rendezvous::RendezvousError;
pub use transport::{QuicTransport, TcpTransport, TlsConfig, WebSocketTransport};
