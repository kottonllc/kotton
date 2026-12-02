// SPDX-License-Identifier: AGPL-3.0-or-later
//! Discovery instantiation helpers
//!
//! Handles creating and configuring discovery implementations from DiscoveryMethod.

use crate::config::DiscoveryMethod;
use anyhow::Result;
use kotton_sys::net::Discovery;
use kotton_diag::{Event, EventBus, EventCategory, EventLevel};
use std::sync::Arc;

/// Instantiate a discovery mechanism from configuration
pub async fn instantiate_discovery(
    discovery_method: &DiscoveryMethod,
    event_bus: &Arc<EventBus>,
) -> Result<Box<dyn Discovery>> {
    match discovery_method {
        DiscoveryMethod::Manual { peers } => {
            use kotton_sys::net::Peer;
            use kotton_net::StaticDiscovery;

            // Convert SocketAddr peers to Peer structs
            let peer_list: Vec<Peer> = peers
                .iter()
                .map(|addr| Peer {
                    id: addr.to_string(),
                    addresses: vec![kotton_sys::net::Address::Tcp(*addr)],
                    metadata: std::collections::HashMap::new(),
                })
                .collect();

            let discovery = StaticDiscovery::new(peer_list);

            event_bus
                .publish(Event::new(
                    EventCategory::Network,
                    EventLevel::Info,
                    format!(
                        "Manual/static discovery initialized with {} peers",
                        peers.len()
                    ),
                ))
                .ok();

            Ok(Box::new(discovery) as Box<dyn Discovery>)
        }
    }
}
