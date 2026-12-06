// SPDX-License-Identifier: AGPL-3.0-or-later
//! The TLS every QUIC path in the tree runs beneath, which carries no identity
//! (kotton-protocol's *One handshake admits a device, by the identity's log*: "on the QUIC path
//! the frames are one stream, and TLS still runs beneath, as QUIC requires, with a certificate
//! made for the connection and checked by nobody, no protocol name and no ticket").
//!
//! Every QUIC configuration is built here: the peer listener and the direct dial, the doors on
//! the local network and the introduced connection, which sit on a socket that puts sixteen
//! bytes on the front of every datagram ([`prefixed_listener_config`],
//! [`prefixed_dial_config`]), and pairing's socket ([`ceremony_listener_config`],
//! [`ceremony_dial_config`]). Nothing rests on this layer: who carries it holds what a relay
//! holds on a circuit, the handshake's frames and no more, and on pairing's socket the
//! ceremony's sealed frames.
//!
//! Who a peer is, and whether it is admitted, is the handshake's ([`super::connection`],
//! [`crate::transport::relayed`]), and at pairing's socket the ceremony's. What TLS presents
//! beneath it proves nothing and is made to join nothing:
//!
//! - **TLS 1.3 only.** The listener asks for no client certificate and the dialer holds none.
//!   Neither side keeps a session, sends a ticket or takes early data.
//! - **A certificate made for each connection.** The listener answers each hello with a
//!   certificate made then, under an Ed25519 key made then and dropped with the connection.
//!   Every field but the key, and what follows from the key (its serial number, which is taken
//!   from it, and the signature), is a constant of the build: one subject
//!   ([`CERTIFICATE_SUBJECT`]), no alternative name, one fixed validity
//!   ([`CERTIFICATE_NOT_BEFORE`], [`CERTIFICATE_NOT_AFTER`]), no extension. It carries no
//!   clock reading and nothing of the machine. Two connections to one listener are shown two
//!   certificates that share no key, and the constants every Kotton listener shows. The
//!   certificate is signed by its own key, which signs nothing else: the handshake signs
//!   nothing.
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
//!   one; the dialer's is none of either. At pairing's socket the joiner opens the stream
//!   whichever side dialled, so the limit of one is the issuer's side's. Neither side takes
//!   datagrams. The direct dial's keep-alive, which is QUIC's own and holds the path open,
//!   stays; a dial from a prefixed socket and a ceremony's dial carry none.
//! - **What differs on a prefixed socket.** QUIC probes no path for a larger packet; nothing
//!   else differs from the peer listener's.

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

/// The one signature scheme a dial's TLS lists for the certificate it checks nobody's.
pub(crate) const HANDSHAKE_SCHEMES: [rustls::SignatureScheme; 1] = [rustls::SignatureScheme::ED25519];

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn config_error(e: impl std::fmt::Display) -> TransportError {
    TransportError::ConfigError(e.to_string())
}

/// The one subject every listener's certificate shows: a common name that names no device,
/// person or build. It is the string the certificate library writes by default, kept here as
/// a constant so the bytes on the wire are this tree's to change, and it marks only the class
/// of listener.
pub const CERTIFICATE_SUBJECT: &str = "rcgen self signed cert";

/// The first day every listener's certificate is valid from, as (year, month, day), UTC
/// midnight: a constant, never a clock reading.
pub const CERTIFICATE_NOT_BEFORE: (i32, u8, u8) = (1975, 1, 1);

/// The day every listener's certificate is valid until, as (year, month, day), UTC midnight:
/// a constant, never a clock reading.
pub const CERTIFICATE_NOT_AFTER: (i32, u8, u8) = (4096, 1, 1);

/// A certificate and its key, made for one connection: a fresh Ed25519 key, and every other
/// field a constant of the build.
pub fn made_for_one_connection() -> Result<CertifiedKey, TransportError> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).map_err(config_error)?;
    // One subject, one fixed validity, no alternative name, no extension of any kind, and a
    // serial number the library takes from the key.
    let mut params = rcgen::CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.distinguished_name.push(rcgen::DnType::CommonName, CERTIFICATE_SUBJECT);
    let (y, m, d) = CERTIFICATE_NOT_BEFORE;
    params.not_before = rcgen::date_time_ymd(y, m, d);
    let (y, m, d) = CERTIFICATE_NOT_AFTER;
    params.not_after = rcgen::date_time_ymd(y, m, d);
    params.serial_number = None;
    params.subject_alt_names = Vec::new();
    params.is_ca = rcgen::IsCa::NoCa;
    params.key_usages = Vec::new();
    params.extended_key_usages = Vec::new();
    params.name_constraints = None;
    params.crl_distribution_points = Vec::new();
    params.custom_extensions = Vec::new();
    params.use_authority_key_identifier_extension = false;
    let cert = params.self_signed(&key).map_err(config_error)?;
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
        HANDSHAKE_SCHEMES.to_vec()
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

/// What QUIC is told on either side: one bidirectional stream the far side may open, where
/// `takes_one`, and none otherwise; no unidirectional stream; no datagrams. Every limit on
/// streams in the tree is set here.
fn streams(takes_one: bool) -> TransportConfig {
    let mut transport = TransportConfig::default();
    transport.max_concurrent_bidi_streams(u32::from(takes_one).into());
    transport.max_concurrent_uni_streams(0u32.into());
    transport.datagram_receive_buffer_size(None);
    transport
}

/// What QUIC is told at the listener: one bidirectional stream, no unidirectional one, no
/// datagrams.
pub fn listener_transport() -> TransportConfig {
    streams(true)
}

/// What QUIC is told on the dial: no stream of either kind opened by the listener, no
/// datagrams, and the dial's keep-alive.
pub fn dial_transport(keepalive: Option<Duration>) -> TransportConfig {
    let mut transport = streams(false);
    transport.keep_alive_interval(keepalive);
    transport
}

/// `transport` on a socket that puts sixteen bytes on the front of every datagram: no path is
/// probed for a larger packet, since every datagram is sixteen bytes longer than QUIC counts
/// it and a probe sized to the path would not fit.
fn prefixed(mut transport: TransportConfig) -> TransportConfig {
    transport.mtu_discovery_config(None);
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

/// A listener's QUIC configuration on a socket that puts sixteen bytes on the front of every
/// datagram (an introduced listener's, a contact's door's): [`listener_config`], with no path
/// probed for a larger packet.
pub fn prefixed_listener_config() -> Result<ServerConfig, TransportError> {
    listener_config_with(listener_tls()?, prefixed(listener_transport()))
}

/// A dial's QUIC configuration from a socket that puts sixteen bytes on the front of every
/// datagram (an introduced dial, a dial to a contact's door): [`dial_config`] with no
/// keep-alive, and no path probed for a larger packet. A session that falls quiet ends at
/// QUIC's own idle wait, and its keeper dials again.
pub fn prefixed_dial_config() -> Result<ClientConfig, TransportError> {
    dial_config_with(dial_tls()?, prefixed(dial_transport(None)))
}

/// Which side of a pairing ceremony listens on its socket. The joiner opens the ceremony's one
/// stream whichever side dialled, so the side that is not the joiner takes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ceremony {
    /// The issuer listens and the joiner dials (`device add`).
    IssuerListens,
    /// The joiner listens and the issuer dials (a node that is reached by address).
    JoinerListens,
}

impl Ceremony {
    /// Whether the side that listens takes the ceremony's one stream: where the joiner dials.
    fn listener_takes_the_stream(self) -> bool {
        self == Self::IssuerListens
    }
}

/// The QUIC configuration a pairing ceremony's socket listens under: [`listener_tls`], one
/// bidirectional stream where the issuer listens and none where the joiner does, handing out no
/// token. No key is handed to it, and the certificate it shows is made for each hello.
pub fn ceremony_listener_config(ceremony: Ceremony) -> Result<ServerConfig, TransportError> {
    listener_config_with(listener_tls()?, streams(ceremony.listener_takes_the_stream()))
}

/// The QUIC configuration a pairing ceremony dials under: [`dial_tls`], holding no certificate,
/// one bidirectional stream where the joiner listens and none where the issuer does, no
/// keep-alive, and keeping no token.
pub fn ceremony_dial_config(ceremony: Ceremony) -> Result<ClientConfig, TransportError> {
    dial_config_with(dial_tls()?, streams(!ceremony.listener_takes_the_stream()))
}
