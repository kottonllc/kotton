// SPDX-License-Identifier: AGPL-3.0-or-later
//! Why an app could not be loaded, or a call into it did not finish.

use thiserror::Error;
use wasmtime::component::ResourceTableError;

use crate::limits;

/// A load or a call that failed.
#[derive(Debug, Error)]
pub enum SandboxError {
    /// The component would not compile, would not instantiate, or trapped.
    #[error("wasmtime error: {0}")]
    Wasmtime(#[source] wasmtime::Error),

    /// The app passed a cap of the host's in a call whose contract has no error to answer,
    /// so the call trapped. The words name the cap.
    #[error("{0}")]
    OverLimit(String),

    /// The app answered its launch with `err`: the contract's word for a launch
    /// that failed. The words are the app's own.
    #[error("the app reported a failed launch: {0}")]
    LaunchFailed(String),
}

impl From<wasmtime::Error> for SandboxError {
    /// A full handle table is the one cap a trap can carry, ours or WASI's. It is named here,
    /// because a trap's own text is where in the app it happened.
    fn from(e: wasmtime::Error) -> Self {
        match e.downcast_ref::<ResourceTableError>() {
            Some(ResourceTableError::Full) => Self::OverLimit(limits::handles_full()),
            _ => Self::Wasmtime(e),
        }
    }
}
