// SPDX-License-Identifier: AGPL-3.0-or-later
//! Discovery method configuration
//!
//! Discovery finds peers, transports connect to them.

use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

/// Discovery method configuration - separate from transport
///
/// Discovery finds peers, transports connect to them.
///
/// There is no mDNS method, and none is meant to return. Naming one would make
/// `DeviceRuntime::start` register `Kotton-<uuid>` on `_kotton._tcp` for the
/// runtime's life — a standing announcement on every network the
/// device was carried onto, which is a join key that composes into a location history.
/// Nothing browsed through it; the runtime only counted it. The local network is reached
/// through the door (`runtime::network::local_door`), which announces only while the
/// person holds it open, under names that change with the day. Nothing loads a
/// `RuntimeConfig` from a file: a discovery method is named in code, and a
/// serialized value that names `MDns` is refused by name when it is decoded.
///
/// Every field is read by `network::discovery::instantiate_discovery`, the path
/// that builds the method.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DiscoveryMethod {
    /// Manual discovery - explicit peer list
    Manual {
        /// Known peer addresses
        peers: Vec<SocketAddr>,
    },
}
