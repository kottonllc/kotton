// SPDX-License-Identifier: AGPL-3.0-or-later
//! QUIC transport implementation
//!
//! Implements the Transport trait for QUIC connections. QUIC provides:
//! - TLS 1.3 beneath (RFC 9001), which here carries no identity ([`beneath`])
//! - 1-RTT connection establishment, with no early data
//! - One bidirectional stream per connection, as [`beneath`] sets it
//! - Built-in congestion control
//!
//! # The doors and the dials
//!
//! A device's and a vault's peer listener, the door for a person's own devices on the
//! local network, a contact's door behind its knock, an introduced listener, and every dial
//! to one carry the one handshake on one stream, under TLS that carries no identity
//! ([`connection::QuicDoorListener`], [`connection::dial`], [`beneath`]). Pairing's socket
//! runs its ceremony on that TLS too, and the ceremony proves each side's key.
//!
//! [`QuicTransport`] is a client alone, on [`beneath`]'s dial configuration: it writes no
//! server name and no protocol name into its hello, and it does not listen.

pub mod beneath;
#[cfg(test)]
mod beneath_tests;
pub mod connection;
pub mod introduced;
pub mod knocked;

pub use connection::{Doors, QuicChannel, QuicDoorListener, QuicStream};

use async_trait::async_trait;
use connection::QuicConnection;
use kotton_sys::net::{
    Address, AddressType, Connection, Listener, Transport, TransportCapability, TransportError,
    TransportResult,
};
use quinn::{ClientConfig, Endpoint};
use std::sync::Arc;

/// QUIC transport with mandatory TLS 1.3: a client alone.
pub struct QuicTransport {
    client_config: Arc<ClientConfig>,
}

impl QuicTransport {
    /// Create a client-only QUIC transport on [`beneath`]'s dial configuration.
    pub fn new() -> Result<Self, TransportError> {
        Ok(Self {
            client_config: Arc::new(beneath::dial_config(None)?),
        })
    }
}

impl Default for QuicTransport {
    fn default() -> Self {
        Self::new().expect("Failed to create default QuicTransport")
    }
}

#[async_trait]
impl Transport for QuicTransport {
    fn supported_address_types(&self) -> &[AddressType] {
        &[AddressType::Quic]
    }

    fn supports_listening(&self) -> bool {
        false
    }

    async fn connect(&self, address: &Address) -> TransportResult<Box<dyn Connection>> {
        let socket_addr = match address {
            Address::Quic(addr) => addr,
            _ => return Err(TransportError::UnsupportedAddress(address.address_type())),
        };

        // Bind to match the destination — see `transport::bind`. The fixed IPv4
        // wildcard this replaced could not dial an IPv6 peer at all.
        let endpoint = Endpoint::client(crate::transport::outbound_bind_addr(*socket_addr))
            .map_err(|e| TransportError::ConfigError(e.to_string()))?;

        let connection = endpoint
            .connect_with((*self.client_config).clone(), *socket_addr, beneath::UNSENT_NAME)
            .map_err(|e| TransportError::ConnectionFailed(e.to_string()))?
            .await
            .map_err(|e| TransportError::ConnectionFailed(e.to_string()))?;

        Ok(Box::new(QuicConnection::new(
            connection,
            address.to_string(),
        )))
    }

    /// A door listens as a [`QuicDoorListener`]; this transport does not.
    async fn listen(&self, _bind_addr: &Address) -> TransportResult<Box<dyn Listener>> {
        Err(TransportError::ListeningNotSupported)
    }

    fn detect_capability() -> TransportCapability {
        let test_bind = std::net::UdpSocket::bind("127.0.0.1:0");
        match test_bind {
            Ok(_) => TransportCapability::available()
                .with_metadata("protocol", "QUIC")
                .with_metadata("tls", "1.3 (mandatory)")
                .with_metadata("streams", "one bidirectional at a time"),
            Err(e) => {
                TransportCapability::unavailable(format!("Cannot bind UDP socket for QUIC: {}", e))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_quic_transport_creation() {
        let transport = QuicTransport::new().unwrap();
        assert_eq!(transport.supported_address_types(), &[AddressType::Quic]);
        assert!(!transport.supports_listening());
    }

    #[test]
    fn test_quic_capability_detection() {
        let cap = QuicTransport::detect_capability();
        assert!(cap.available);
        assert_eq!(cap.metadata.get("protocol"), Some(&"QUIC".to_string()));
        assert_eq!(
            cap.metadata.get("tls"),
            Some(&"1.3 (mandatory)".to_string())
        );
    }

    #[tokio::test]
    async fn test_quic_connect_unsupported_address() {
        let transport = QuicTransport::new().unwrap();
        let addr = Address::Tcp("127.0.0.1:8080".parse().unwrap());
        let result = transport.connect(&addr).await;
        assert!(matches!(
            result.err().unwrap(),
            TransportError::UnsupportedAddress(AddressType::Tcp)
        ));
    }

    /// The transport is a client: asked to listen, it says so.
    #[tokio::test]
    async fn the_transport_does_not_listen() {
        let transport = QuicTransport::new().unwrap();
        let addr = Address::Quic("127.0.0.1:0".parse().unwrap());
        assert!(matches!(transport.listen(&addr).await.err(), Some(TransportError::ListeningNotSupported)));
    }
}
