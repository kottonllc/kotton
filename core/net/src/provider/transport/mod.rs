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
    rendezvous_dial, rendezvous_reserve, AwaitingAnswer, CircuitOffer, DialEnded, Door, MakesClaim, Openings, Place,
    RecoveryClaim, RelayClient, RelayedByteStream, RelayedConnection, RelayedDial, RelayedInbound, RendezvousReservation,
};
pub use quic::{
    build_bootstrap_client_config, build_bootstrap_server_config,
    build_peer_client_config, build_peer_server_config,
    extract_ed25519_pubkey_from_cert,
    BootstrapCertVerifier, Ed25519DeviceCert, PairedDeviceVerifier, QuicTransport,
};
pub use tcp::{TcpTransport, TlsConfig};
pub use websocket::WebSocketTransport;
