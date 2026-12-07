// SPDX-License-Identifier: AGPL-3.0-or-later
//! Network transport implementations

pub mod admits;
pub mod bind;
pub mod quic;
pub mod relay_channel;
pub mod relayed;
pub mod tcp;
pub mod websocket;

pub use bind::outbound_bind_addr;
pub use admits::{Admission, Admits, Admitted, HeldKeys, KnownTips, Peer};
pub use relayed::{
    rendezvous_dial, rendezvous_reserve, AwaitingAnswer, CircuitOffer, DialEnded, Door, DoorStanding, MakesClaim, Openings, Pads, Place,
    RecoveryClaim, RelayClient, RelayedByteStream, RelayedConnection, RelayedDial, RelayedInbound, RendezvousReservation,
};
pub use quic::QuicTransport;
pub use tcp::{TcpTransport, TlsConfig};
pub use websocket::WebSocketTransport;
