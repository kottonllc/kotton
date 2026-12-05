// SPDX-License-Identifier: AGPL-3.0-or-later
//! The TLS a peer listener's QUIC path runs beneath the handshake, which carries no identity
//! (kotton-protocol's *One handshake admits a device, by the identity's log*: "on the QUIC path
//! the frames are one stream, and TLS still runs beneath, as QUIC requires, with a certificate
//! made for the connection and checked by nobody, no protocol name and no ticket").
//!
//! Who a peer is, and whether it is admitted, is the handshake's ([`super::connection`],
//! [`crate::transport::relayed`]). What TLS presents beneath it proves nothing and is made to
//! join nothing:
//!
//! - **TLS 1.3 only.** The listener asks for no client certificate and the dialer holds none.
//!   Neither side keeps a session, sends a ticket or takes early data.
//! - **A certificate made for each connection.** The listener answers each hello with a
//!   certificate made then, under an Ed25519 key made then and dropped with the connection.
//!   Every field but the key, and what follows from the key (its serial number, which is taken
//!   from it, and the signature), is a constant of the build: one subject, no alternative
//!   name, one fixed validity, no extension. It carries no clock reading and nothing of the
//!   machine. Two connections to one listener are shown two certificates that share no key,
//!   and the constants every Kotton listener shows. The certificate is signed by its own key,
//!   which signs nothing else: the handshake signs nothing.
//! - **Checked by nobody.** The dialer's verifier answers yes to any certificate and to its
//!   signature, and parses neither. The schemes it lists are the one the tree's TLS lists.
//! - **No name.** No protocol name is configured on either side, and the dialer writes no
//!   server name into its hello: QUIC asks for a name it can parse ([`UNSENT_NAME`]), and it is
//!   never sent.
//! - **No ticket of either kind.** A QUIC listener can hand a client a token to show in its
//!   next connection's first packet, where the path reads it: a value handed in one
//!   connection and shown in the next is a join key, so the listener sends none, and the
//!   dialer keeps no store of them.
//! - **One stream.** The listener's limit is one bidirectional stream and no unidirectional
//!   one; the dialer's is none of either. Neither side takes datagrams. The dial's keep-alive,
//!   which is QUIC's own and holds the path open, stays.

use std::sync::Arc;
use std::time::Duration;

use kotton_sys::net::TransportError;
use quinn::{ClientConfig, ServerConfig, TransportConfig, ValidationTokenConfig};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

/// The name a dial hands QUIC, which asks for one it can parse. It is never sent: the dial's
/// TLS writes no server name into its hello.
pub const UNSENT_NAME: &str = "kotton-peer";

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn config_error(e: impl std::fmt::Display) -> TransportError {
    TransportError::ConfigError(e.to_string())
}

/// A certificate and its key, made for one connection: a fresh Ed25519 key, and every other
/// field a constant of the build.
pub fn made_for_one_connection() -> Result<CertifiedKey, TransportError> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).map_err(config_error)?;
    // The default parameters: one subject, no alternative name, one fixed validity, no
    // extension, and a serial number taken from the key.
    let cert = rcgen::CertificateParams::default().self_signed(&key).map_err(config_error)?;
    let private = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    CertifiedKey::from_der(vec![cert.der().clone()], private, &provider()).map_err(config_error)
}

/// Answers each hello with a certificate made for it.
#[derive(Debug)]
struct MadeForEachHello;

impl ResolvesServerCert for MadeForEachHello {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        made_for_one_connection().ok().map(Arc::new)
    }
}

/// A verifier that answers yes to any certificate and to its signature, and parses neither.
#[derive(Debug)]
struct CheckedByNobody;

impl rustls::client::danger::ServerCertVerifier for CheckedByNobody {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        super::tls::HANDSHAKE_SCHEMES.to_vec()
    }
}

/// The listener's TLS: TLS 1.3, a certificate made for each hello, no client certificate
/// asked for, no session kept, no ticket sent, no early data.
pub fn listener_tls() -> Result<rustls::ServerConfig, TransportError> {
    let mut config = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(config_error)?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(MadeForEachHello));
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    config.max_early_data_size = 0;
    Ok(config)
}

/// The dial's TLS: TLS 1.3, no certificate held, the listener's checked by nobody, no server
/// name written, no session kept, no early data.
pub fn dial_tls() -> Result<rustls::ClientConfig, TransportError> {
    let mut config = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(config_error)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(CheckedByNobody))
        .with_no_client_auth();
    config.enable_sni = false;
    config.resumption = rustls::client::Resumption::disabled();
    config.enable_early_data = false;
    Ok(config)
}

/// What QUIC is told at the listener: one bidirectional stream, no unidirectional one, no
/// datagrams.
pub fn listener_transport() -> TransportConfig {
    let mut transport = TransportConfig::default();
    transport.max_concurrent_bidi_streams(1u32.into());
    transport.max_concurrent_uni_streams(0u32.into());
    transport.datagram_receive_buffer_size(None);
    transport
}

/// What QUIC is told on the dial: no stream of either kind opened by the listener, no
/// datagrams, and the dial's keep-alive.
pub fn dial_transport(keepalive: Option<Duration>) -> TransportConfig {
    let mut transport = TransportConfig::default();
    transport.max_concurrent_bidi_streams(0u32.into());
    transport.max_concurrent_uni_streams(0u32.into());
    transport.datagram_receive_buffer_size(None);
    transport.keep_alive_interval(keepalive);
    transport
}

/// A listener's QUIC configuration: [`listener_tls`], carried as [`listener_transport`]
/// says, handing out no token.
pub fn listener_config() -> Result<ServerConfig, TransportError> {
    listener_config_with(listener_tls()?, listener_transport())
}

/// [`listener_config`] from the TLS and transport given, handing out no token.
pub fn listener_config_with(tls: rustls::ServerConfig, transport: TransportConfig) -> Result<ServerConfig, TransportError> {
    let mut config = ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls).map_err(config_error)?,
    ));
    config.transport_config(Arc::new(transport));
    let mut tokens = ValidationTokenConfig::default();
    tokens.sent(0);
    config.validation_token_config(tokens);
    Ok(config)
}

/// A dial's QUIC configuration: [`dial_tls`], carried as [`dial_transport`] says, keeping
/// no token a listener hands it.
pub fn dial_config(keepalive: Option<Duration>) -> Result<ClientConfig, TransportError> {
    dial_config_with(dial_tls()?, dial_transport(keepalive))
}

/// [`dial_config`] from the TLS and transport given, keeping no token.
pub fn dial_config_with(tls: rustls::ClientConfig, transport: TransportConfig) -> Result<ClientConfig, TransportError> {
    let mut config = ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(config_error)?,
    ));
    config.transport_config(Arc::new(transport));
    config.token_store(Arc::new(quinn::NoneTokenStore));
    Ok(config)
}
