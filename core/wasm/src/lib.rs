// SPDX-License-Identifier: AGPL-3.0-or-later
//! The sandbox host: runs an app's WebAssembly component behind the app contract.
//!
//! `kotton-runner`, this crate's binary, is a process the daemon starts for one app. It
//! holds no key and opens no store. What an app asks for is asked of the daemon over the
//! runner's own stdin and stdout ([`host_channel`]), and the daemon decides.
//!
//! The contract is `wit/kotton-app.wit`. It has two worlds, `app` and `desk`, and which
//! interfaces one instance is given is decided when it is loaded, from what the daemon
//! sent: see [`sandbox`]. An interface an instance is not given is absent from its
//! linker, so a component that imports it does not instantiate.

pub mod device_port;
pub mod error;
pub mod file_port;
pub mod grant_check;
pub mod host_channel;
pub mod identity_port;
mod limits;
pub mod network_port;
pub mod sandbox;
pub mod surface_port;

pub use error::SandboxError;
pub use kotton_schemas::AppManifest;
pub use sandbox::WasmSandbox;
