// SPDX-License-Identifier: AGPL-3.0-or-later
//! Transport configuration types
//!
//! Each variant corresponds to a specific Transport implementation. A transport
//! that is not built has no variant here, so no configuration names a server for
//! a path this device does not make: a device reaches a paired node at the
//! address it holds, else by its relay's circuit, and on one local network by the
//! introduction inside it.

use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::PathBuf;
use url::Url;

/// Transport configuration - each variant corresponds to a specific Transport implementation
///
/// Separates transport configuration from discovery configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TransportConfig {
    /// TCP transport with TLS
    Tcp {
        listen_addr: SocketAddr,
        tls: TlsConfig,
    },

    /// QUIC transport (UDP-based, multiplexed, built-in TLS 1.3)
    Quic {
        listen_addr: SocketAddr,
        /// Use ephemeral self-signed certs (true) or load from secrets store (false)
        ephemeral: bool,
        /// Key ID in secrets store (only used if ephemeral = false)
        cert_key_id: Option<String>,
    },

    /// WebSocket transport (HTTP/HTTPS upgrade)
    WebSocket {
        /// Listen address for server mode (None = client-only)
        listen_addr: Option<SocketAddr>,
        /// Endpoint URL for client mode
        endpoint: Option<Url>,
        /// HTTP authentication
        auth: Option<HttpAuth>,
    },
}

/// TLS configuration for mutual authentication
///
/// Both client and server present certificates to establish identity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsConfig {
    /// Path to certificate file (None = auto-generate self-signed)
    pub cert_path: Option<PathBuf>,

    /// Path to private key file (None = auto-generate)
    pub key_path: Option<PathBuf>,

    /// Require client certificate for mutual TLS (default: true)
    #[serde(default = "default_require_client_cert")]
    pub require_client_cert: bool,
}

fn default_require_client_cert() -> bool {
    true
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            cert_path: None, // Auto-generate
            key_path: None,  // Auto-generate
            require_client_cert: true,
        }
    }
}

/// HTTP authentication for WebSocket
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum HttpAuth {
    /// Bearer token authentication
    Bearer { token: String },
    /// Basic authentication (username + password)
    Basic { username: String, password: String },
}

#[cfg(test)]
mod tests {
    use super::{HttpAuth, TlsConfig, TransportConfig};
    use serde::de::{self, DeserializeSeed, EnumAccess, IntoDeserializer, VariantAccess, Visitor};
    use serde::Deserialize;
    use std::cell::RefCell;

    /// The end of one read: what serde was told has been recorded, and nothing is built.
    #[derive(Debug)]
    struct Read;

    impl std::fmt::Display for Read {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("read")
        }
    }

    impl std::error::Error for Read {}

    impl de::Error for Read {
        fn custom<T: std::fmt::Display>(_: T) -> Self {
            Read
        }
    }

    /// A deserializer that builds nothing and records the names a derived
    /// `Deserialize` hands it: an enum's variants, the variant it is asked for,
    /// and that variant's (or a struct's) fields. The lists are the ones serde
    /// derives from the type itself, so a variant or field added to the type is
    /// in them without this case changing.
    struct Reader<'a> {
        /// The variant to ask for, by its place in the enum's list.
        pick: usize,
        /// The enum's variant names, once read.
        variants: &'a RefCell<&'static [&'static str]>,
        /// The names read: a variant's, then its fields; or a struct's fields.
        names: &'a RefCell<Vec<&'static str>>,
    }

    impl<'de> de::Deserializer<'de> for &Reader<'_> {
        type Error = Read;

        fn deserialize_any<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Read> {
            Err(Read)
        }

        fn deserialize_struct<V: Visitor<'de>>(
            self,
            _: &'static str,
            fields: &'static [&'static str],
            _: V,
        ) -> Result<V::Value, Read> {
            self.names.borrow_mut().extend_from_slice(fields);
            Err(Read)
        }

        fn deserialize_enum<V: Visitor<'de>>(
            self,
            _: &'static str,
            variants: &'static [&'static str],
            visitor: V,
        ) -> Result<V::Value, Read> {
            *self.variants.borrow_mut() = variants;
            if self.pick >= variants.len() {
                return Err(Read);
            }
            visitor.visit_enum(self)
        }

        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
            bytes byte_buf option unit unit_struct newtype_struct seq tuple
            tuple_struct map identifier ignored_any
        }
    }

    impl<'de> EnumAccess<'de> for &Reader<'_> {
        type Error = Read;
        type Variant = Self;

        fn variant_seed<S: DeserializeSeed<'de>>(self, seed: S) -> Result<(S::Value, Self), Read> {
            let name = self.variants.borrow()[self.pick];
            self.names.borrow_mut().push(name);
            let named: de::value::StrDeserializer<'_, Read> = name.into_deserializer();
            Ok((seed.deserialize(named)?, self))
        }
    }

    impl<'de> VariantAccess<'de> for &Reader<'_> {
        type Error = Read;

        fn unit_variant(self) -> Result<(), Read> {
            Err(Read)
        }

        fn newtype_variant_seed<S: DeserializeSeed<'de>>(self, _: S) -> Result<S::Value, Read> {
            Err(Read)
        }

        fn tuple_variant<V: Visitor<'de>>(self, _: usize, _: V) -> Result<V::Value, Read> {
            Err(Read)
        }

        fn struct_variant<V: Visitor<'de>>(
            self,
            fields: &'static [&'static str],
            _: V,
        ) -> Result<V::Value, Read> {
            self.names.borrow_mut().extend_from_slice(fields);
            Err(Read)
        }
    }

    /// Every name a type's derived `Deserialize` carries: for an enum, each variant's
    /// name with its fields; for a struct, its fields.
    fn names_of<T: for<'de> Deserialize<'de>>() -> Vec<Vec<&'static str>> {
        let variants = RefCell::new(&[][..]);
        let mut read = Vec::new();
        for pick in 0.. {
            let names = RefCell::new(Vec::new());
            let reader = Reader { pick, variants: &variants, names: &names };
            let _ = T::deserialize(&reader);
            let names = names.into_inner();
            if names.is_empty() {
                break;
            }
            read.push(names);
            if variants.borrow().is_empty() {
                break; // a struct: one read is all of it
            }
        }
        read
    }

    /// The words of a Rust name, lower case: `turn_servers` and `TurnServers` are both
    /// `turn`, `servers`.
    fn words(name: &str) -> Vec<String> {
        let mut words = Vec::new();
        let mut word = String::new();
        for c in name.chars() {
            if (c == '_' || c.is_uppercase()) && !word.is_empty() {
                words.push(std::mem::take(&mut word));
            }
            if c != '_' {
                word.extend(c.to_lowercase());
            }
        }
        if !word.is_empty() {
            words.push(word);
        }
        words
    }

    /// No transport configuration names a STUN or TURN server: the path such a
    /// server would serve is not one this device makes, so a setting for one
    /// would be read by nothing. Read from the variant and field lists serde
    /// derives from `TransportConfig` and the types its variants are built from.
    #[test]
    fn no_transport_config_names_a_stun_or_turn_server() {
        let transport = names_of::<TransportConfig>();
        let read: Vec<&'static str> = transport.iter().map(|names| names[0]).collect();
        assert!(
            read.contains(&"Tcp") && read.contains(&"Quic"),
            "the reader must see the variants the type has; it saw {read:?}"
        );

        let mut every = transport;
        every.extend(names_of::<TlsConfig>());
        every.extend(names_of::<HttpAuth>());
        for names in &every {
            for name in names {
                for word in words(name) {
                    assert!(
                        word != "stun" && word != "turn",
                        "`{name}` (in {names:?}) names a STUN or TURN server, which no path reads"
                    );
                }
            }
        }

        // A transport that is not built is not configured: its name decodes as no
        // transport, refused by name, whatever a value written for one held.
        for (name, old) in [
            (
                "WebRtc",
                serde_json::json!({ "WebRtc": {
                    "stun_servers": ["stun:stun.example.org"],
                    "turn_servers": [],
                    "signaling_url": "ws://localhost:8081",
                } }),
            ),
            (
                "Bluetooth",
                serde_json::json!({ "Bluetooth": {
                    "service_uuid": "00001101-0000-1000-8000-00805f9b34fb",
                    "adapter": null,
                } }),
            ),
        ] {
            let err = serde_json::from_value::<TransportConfig>(old)
                .expect_err("a transport that is not built must not decode");
            assert!(
                err.to_string().contains(&format!("unknown variant `{name}`")),
                "`{name}` must be refused by name, got: {err}"
            );
        }
    }
}
