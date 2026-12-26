// SPDX-License-Identifier: AGPL-3.0-or-later
//! What a Kotton process keeps its secrets in, and the doors to it.
//!
//! - [`SealedCustody`]: the one path to a store. A person's roots are in its
//!   memory under their unlock, or nowhere.
//! - `DeviceStore`: the device's store, one file of Kotton's in format 1, which
//!   keeps the device's own entries alone.
//! - `FileSecrets`: the file a vault keeps its other entries in.
//! - `MemorySecrets`: a store in memory, for a case.
//!
//! The three stores are this crate's: another crate reaches one through a door
//! that names whose it is (`doors.rs`), and a case names them under
//! `test-support`. There is no store of the platform's here: a build check
//! (`xtask platform-store-check`) holds the whole tree to that.

mod device_store;
mod doors;
mod file;
#[cfg(any(test, feature = "test-support"))]
mod memory;
mod sealed_custody;
mod secure_enclave_binding;
mod tpm_binding;
#[cfg(any(test, feature = "test-support"))]
mod counting_binding;

pub use device_store::{
    is_a_persons_directory, what_this_install_holds, At, DeviceStoreError, Held, HowKept, AN_EARLIER_INSTALLS_WAYS_ON,
    UNREAD_WAYS_ON,
};
pub use doors::{
    custody_at_a_vault, custody_on_a_persons_device, how_it_is_kept, remove_an_earlier_builds_file,
    the_operators_key, the_vaults_own_key, the_vaults_own_key_made, OneEntry,
};
pub use sealed_custody::{CopySecret, DeviceKeyCalls, DeviceKeyRoot, SealedCustody, DEFAULT_WINDOW_SECS};
pub use secure_enclave_binding::SecureEnclaveBinding;
pub use tpm_binding::TpmBinding;

#[cfg(any(test, feature = "test-support"))]
pub use counting_binding::CountingBinding;
#[cfg(any(test, feature = "test-support"))]
pub use device_store::DeviceStore;
#[cfg(any(test, feature = "test-support"))]
pub use doors::custody_for_a_case;
#[cfg(any(test, feature = "test-support"))]
pub use file::FileSecrets;
#[cfg(any(test, feature = "test-support"))]
pub use memory::MemorySecrets;

/// The device-binding backend for the platform this was built for.
///
/// One name so callers above tier 03 do not carry `cfg` for a decision that is
/// entirely a property of the machine. On a platform with neither backend this
/// resolves to the TPM type, whose non-Windows stub reports unavailable and
/// errors on use — which is the correct behaviour (no binding is possible) with
/// no third type to maintain.
#[cfg(target_os = "macos")]
pub type PlatformBinding = SecureEnclaveBinding;
#[cfg(not(target_os = "macos"))]
pub type PlatformBinding = TpmBinding;
