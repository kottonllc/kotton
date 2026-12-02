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

/// Transport configuration - each variant corresponds to a specific Transport implementation
///
/// Separates transport configuration from discovery configuration. Every field
/// is read by `network::transport::instantiate_transport`, the path that builds
/// the transport.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TransportConfig {
    /// TCP transport
    Tcp { listen_addr: SocketAddr },

    /// QUIC transport (UDP-based, multiplexed, built-in TLS 1.3)
    Quic { listen_addr: SocketAddr },

    /// WebSocket transport (HTTP/HTTPS upgrade)
    WebSocket {
        /// Listen address for server mode (None = client-only)
        listen_addr: Option<SocketAddr>,
    },
}

#[cfg(test)]
mod tests {
    use super::TransportConfig;
    use crate::config::DiscoveryMethod;
    use serde::de::{
        self, DeserializeSeed, EnumAccess, IntoDeserializer, MapAccess, SeqAccess, VariantAccess,
        Visitor,
    };
    use serde::Deserialize;
    use std::cell::{Cell, RefCell};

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

    /// A deserializer that builds nothing and walks one path through the names a
    /// derived `Deserialize` hands it. Each step of `path` picks a variant of an enum
    /// or a field of a struct (or of a struct variant), and the walk goes on into the
    /// type that variant or field is built from; `Option`, a sequence's element, a
    /// newtype and a newtype variant are passed through. Where the path ends, the
    /// names serde lists there (an enum's variants, the fields of a struct or struct
    /// variant) are recorded. The lists are the ones serde derives from each type, so
    /// a variant or a field added under the root, in a type the walk reaches, is in
    /// them without this case changing. The walk ends unread at a tuple, a tuple
    /// struct, the contents of a tuple variant, a map (and so a field marked
    /// `#[serde(flatten)]`) and an enum serde reads self-describingly (untagged or
    /// internally tagged); a config type of one of those shapes is read by hand when
    /// it is added.
    struct Reader<'a> {
        path: &'a [usize],
        /// How many steps of `path` have been taken.
        at: Cell<usize>,
        /// The names listed where the path ends; empty at a value with none.
        seen: RefCell<Vec<&'static str>>,
    }

    impl Reader<'_> {
        /// The next step, or `None` where the path ends.
        fn step(&self) -> Option<usize> {
            let at = self.at.get();
            let next = self.path.get(at).copied();
            self.at.set(at + 1);
            next
        }

        /// The path ends here, at a node listing `names`.
        fn end(&self, names: &'static [&'static str]) -> Read {
            self.seen.borrow_mut().extend_from_slice(names);
            Read
        }

        /// Into the one name `pick` chose of `names`: a struct's field, as a map of one entry.
        fn field<'de, V: Visitor<'de>>(
            &self,
            names: &'static [&'static str],
            visitor: V,
        ) -> Result<V::Value, Read> {
            match self.step() {
                None => Err(self.end(names)),
                Some(pick) => visitor.visit_map(OneField { reader: self, name: Some(names[pick]) }),
            }
        }
    }

    impl<'de> de::Deserializer<'de> for &Reader<'_> {
        type Error = Read;

        /// A value serde lists no names for: the path ends at it.
        fn deserialize_any<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Read> {
            Err(Read)
        }

        fn deserialize_struct<V: Visitor<'de>>(
            self,
            _: &'static str,
            fields: &'static [&'static str],
            visitor: V,
        ) -> Result<V::Value, Read> {
            self.field(fields, visitor)
        }

        fn deserialize_enum<V: Visitor<'de>>(
            self,
            _: &'static str,
            variants: &'static [&'static str],
            visitor: V,
        ) -> Result<V::Value, Read> {
            match self.step() {
                None => Err(self.end(variants)),
                Some(pick) => visitor.visit_enum(OneVariant { reader: self, name: variants[pick] }),
            }
        }

        fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Read> {
            visitor.visit_some(self)
        }

        fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Read> {
            visitor.visit_seq(OneElement { reader: self, given: false })
        }

        fn deserialize_newtype_struct<V: Visitor<'de>>(
            self,
            _: &'static str,
            visitor: V,
        ) -> Result<V::Value, Read> {
            visitor.visit_newtype_struct(self)
        }

        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
            bytes byte_buf unit unit_struct tuple tuple_struct map identifier ignored_any
        }
    }

    /// One variant of an enum, by name.
    struct OneVariant<'r, 'a> {
        reader: &'r Reader<'a>,
        name: &'static str,
    }

    impl<'de, 'r, 'a> EnumAccess<'de> for OneVariant<'r, 'a> {
        type Error = Read;
        type Variant = &'r Reader<'a>;

        fn variant_seed<S: DeserializeSeed<'de>>(
            self,
            seed: S,
        ) -> Result<(S::Value, &'r Reader<'a>), Read> {
            let named: de::value::StrDeserializer<'_, Read> = self.name.into_deserializer();
            Ok((seed.deserialize(named)?, self.reader))
        }
    }

    impl<'de> VariantAccess<'de> for &Reader<'_> {
        type Error = Read;

        fn unit_variant(self) -> Result<(), Read> {
            Err(Read)
        }

        fn newtype_variant_seed<S: DeserializeSeed<'de>>(self, seed: S) -> Result<S::Value, Read> {
            seed.deserialize(self)
        }

        fn tuple_variant<V: Visitor<'de>>(self, _: usize, _: V) -> Result<V::Value, Read> {
            Err(Read)
        }

        fn struct_variant<V: Visitor<'de>>(
            self,
            fields: &'static [&'static str],
            visitor: V,
        ) -> Result<V::Value, Read> {
            self.field(fields, visitor)
        }
    }

    /// One field of a struct, by name, whose value is read on along the path.
    struct OneField<'r, 'a> {
        reader: &'r Reader<'a>,
        name: Option<&'static str>,
    }

    impl<'de> MapAccess<'de> for OneField<'_, '_> {
        type Error = Read;

        fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, Read> {
            match self.name.take() {
                None => Ok(None),
                Some(name) => {
                    let named: de::value::StrDeserializer<'_, Read> = name.into_deserializer();
                    seed.deserialize(named).map(Some)
                }
            }
        }

        fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Read> {
            seed.deserialize(self.reader)
        }
    }

    /// A sequence's one element, read on along the path.
    struct OneElement<'r, 'a> {
        reader: &'r Reader<'a>,
        given: bool,
    }

    impl<'de> SeqAccess<'de> for OneElement<'_, '_> {
        type Error = Read;

        fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>, Read> {
            if std::mem::replace(&mut self.given, true) {
                return Ok(None);
            }
            seed.deserialize(self.reader).map(Some)
        }
    }

    /// Every name under `T`'s derived `Deserialize`, each with the names on the way to
    /// it: `T`'s variants or fields, and those of every type they are built from,
    /// as far as the walk goes. It ends unread at a tuple, a tuple struct, the
    /// contents of a tuple variant, a map (and so a flattened field) and an enum
    /// serde reads self-describingly; see `Reader`.
    fn names_under<T: for<'de> Deserialize<'de>>() -> Vec<(Vec<&'static str>, &'static str)> {
        let mut read = Vec::new();
        let mut paths: Vec<(Vec<usize>, Vec<&'static str>)> = vec![(Vec::new(), Vec::new())];
        while let Some((path, way)) = paths.pop() {
            assert!(path.len() < 32, "the walk under {way:?} does not end");
            let reader = Reader { path: &path, at: Cell::new(0), seen: RefCell::new(Vec::new()) };
            let _ = T::deserialize(&reader);
            for (pick, name) in reader.seen.into_inner().into_iter().enumerate() {
                read.push((way.clone(), name));
                let mut deeper = path.clone();
                deeper.push(pick);
                let mut further = way.clone();
                further.push(name);
                paths.push((deeper, further));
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

    /// No transport or discovery configuration names a STUN or TURN server: the path
    /// such a server would serve is not one this device makes, so a setting for one
    /// would be read by nothing. Read from the variant and field lists serde derives
    /// from `TransportConfig` and `DiscoveryMethod` and from every type under them.
    #[test]
    fn no_transport_config_names_a_stun_or_turn_server() {
        let transport = names_under::<TransportConfig>();
        let discovery = names_under::<DiscoveryMethod>();
        for (seen, want) in [
            (&transport, ["Tcp", "Quic", "listen_addr"].as_slice()),
            (&discovery, ["Manual", "peers"].as_slice()),
        ] {
            for want in want {
                assert!(
                    seen.iter().any(|(_, name)| name == want),
                    "the reader must see the names the type has; it saw {seen:?}"
                );
            }
        }

        for (way, name) in transport.iter().chain(&discovery) {
            for word in words(name) {
                assert!(
                    word != "stun" && word != "turn",
                    "`{name}` (under {way:?}) names a STUN or TURN server, which no path reads"
                );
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

        // Nor is a discovery method no path builds: its name is refused the same way.
        for (name, old) in [
            ("MDns", serde_json::json!({ "MDns": {} })),
            ("Dht", serde_json::json!({ "Dht": { "bootstrap_nodes": [] } })),
            ("BluetoothScan", serde_json::json!({ "BluetoothScan": { "scan_duration_secs": 5 } })),
            (
                "HttpRendezvous",
                serde_json::json!({ "HttpRendezvous": { "server_url": "https://example.org", "auth": null } }),
            ),
        ] {
            let err = serde_json::from_value::<DiscoveryMethod>(old)
                .expect_err("a discovery method no path builds must not decode");
            assert!(
                err.to_string().contains(&format!("unknown variant `{name}`")),
                "`{name}` must be refused by name, got: {err}"
            );
        }
    }
}
