// SPDX-License-Identifier: AGPL-3.0-or-later
//! Why an app could not be loaded, or a call into it did not finish.

use thiserror::Error;

/// A load or a call that failed.
#[derive(Debug, Error)]
pub enum SandboxError {
    /// The component would not compile, would not instantiate, or trapped.
    #[error("wasmtime error: {0}")]
    Wasmtime(#[from] wasmtime::Error),

    /// The app answered its launch with `err`: the contract's word for a launch
    /// that failed. The words are the app's own.
    #[error("the app reported a failed launch: {0}")]
    LaunchFailed(String),
}
