// SPDX-License-Identifier: AGPL-3.0-or-later
//! Runtime configuration types
//!
//! [`RuntimeConfig`] is what a daemon builds at boot and hands its runtime: how the
//! node is reached, and which process it is. [`db`] and [`ops`] read and write the
//! stored settings.

pub mod db;
pub mod ops;
pub mod web_shell_db;
use serde::{Deserialize, Serialize};

/// Reachability parameters live in the `peer` domain — they configure
/// how this device reaches, and is reached by, the other devices its user owns.
/// Re-exported because they are still persisted as part of [`RuntimeConfig`].
pub use kotton_peer::nat::NatNetworkConfig;

/// Main runtime configuration
///
/// It names no transport and no discovery mechanism, so no configuration opens one.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RuntimeConfig {
    /// If `Some(port)`, the QUIC peer-listener is enabled on that port.
    /// Default `None` means the peer-listener is disabled (safe default).
    #[serde(default)]
    pub peer_listen_port: Option<u16>,

    /// The one address the peer listener is at, and the network it answers: what a host kept on
    /// a home network is told at each start. `None` leaves the address to
    /// [`kotton_peer::scope`]. Never persisted: it is the address of now.
    #[serde(skip)]
    pub peer_listen_on: Option<kotton_net::transport::quic::OnLink>,

    /// How this device reaches the nodes paired with it, as persisted: the relay it
    /// stands at (and the one it left, for the forwarding window), and the keep-alive.
    /// A dial goes to the address held for a node, else through its relay's circuit,
    /// and on one local network by the introduction inside it. An empty `relay_url`
    /// means this device stands at no relay.
    #[serde(default)]
    pub nat: NatNetworkConfig,

    /// The one address this host is reached at from outside, when it has one
    /// (`KOTTON_PUBLIC_ADDR`): a host has one public address. A ceremony
    /// that observes no address of its own — one met at a relay — announces
    /// this beside the peer listener's port, so the device that admits this
    /// node records something it can dial. `None` for a device, and for a host
    /// behind a NAT: such a node announces only its port and is reached where
    /// it was seen from, or through its relay.
    #[serde(default)]
    pub public_ip: Option<std::net::IpAddr>,

    /// The one user this process serves — a user DID or user id.
    ///
    /// When set, startup loads **only** this user's runtime and resolves only
    /// this user's keys, and `create_user` refuses any other id: the process
    /// boundary is the principal boundary. `None` is the unsupervised
    /// dev/compat mode, which loads every user the way one daemon always has.
    ///
    /// `#[serde(skip)]` is deliberate: the principal is process identity, not
    /// configuration. It reaches here from the supervisor's `KOTTON_USER_DID`
    /// environment (set by `kdeviced` at spawn), never from a config file a
    /// caller could edit.
    #[serde(skip)]
    pub principal: Option<String>,

    /// Where this machine's supervisor, `kdeviced`, listens — the socket a
    /// person's daemon speaks to under their own operator key.
    ///
    /// `None` is the machine's own (`kdeviced_ipc_name`); a test with a base
    /// directory of its own names its own. Skipped for the principal's reason:
    /// which process supervises this one is not a thing a config file says.
    #[serde(skip)]
    pub kdeviced: Option<kotton_sys::ipc::IpcEndpoint>,
}
