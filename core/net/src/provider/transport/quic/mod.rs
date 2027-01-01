// SPDX-License-Identifier: AGPL-3.0-or-later
//! The QUIC doors and the dials to them
//!
//! QUIC provides:
//! - TLS 1.3 beneath (RFC 9001), which here carries no identity ([`beneath`])
//! - 1-RTT connection establishment, with no early data
//! - One bidirectional stream per connection, as [`beneath`] sets it
//! - Built-in congestion control
//!
//! # The doors and the dials
//!
//! A device's and a vault's peer listener, a contact's door behind its knock on the local
//! network, an introduced listener, and every dial to one carry the one handshake on one
//! stream, under TLS that carries no identity ([`connection::QuicDoorListener`],
//! [`connection::dial`], [`beneath`]). Pairing's socket
//! runs its ceremony on that TLS too, and the ceremony proves each side's key.

pub mod answered;
pub mod beneath;
#[cfg(test)]
mod beneath_tests;
pub mod connection;
pub mod introduced;
pub mod knocked;
mod on_link;

pub use connection::{Doors, QuicChannel, QuicDoorListener, QuicStream};
pub use on_link::{NotOnLink, OnLink};
