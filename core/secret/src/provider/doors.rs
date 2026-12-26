// SPDX-License-Identifier: AGPL-3.0-or-later
//! The doors to a store: every way a crate outside this one reaches what a
//! Kotton process keeps, each named for whose it is.
//!
//! A crate outside this one cannot name a store. [`DeviceStore`], [`FileSecrets`]
//! and the store in memory are this crate's, exported to a case alone
//! (`test-support`), so what is here is the whole of what a shipped build can
//! open:
//!
//! | Door | Whose | What it answers |
//! | --- | --- | --- |
//! | [`custody_on_a_persons_device`] | `kuserd`'s | custody over the device's store, and nothing beneath it |
//! | [`custody_at_a_vault`] | `kvaultd`'s | custody over the device's store and the vault's file |
//! | [`the_vaults_own_key`], [`the_vaults_own_key_made`] | `kvaultd`'s, before it serves | one entry: the machine's key |
//! | [`the_operators_key`] | `kctl`'s | one entry: this machine's operator key |
//! | [`remove_an_earlier_builds_file`] | `kuserd`'s, at its start | nothing: it removes the file unread |
//! | [`how_it_is_kept`] | `device reset`'s and `daemon status`'s | how the store is kept, read with no key |
//!
//! None answers an entry of a person's but custody, and custody holds a person's
//! roots in memory under their unlock or not at all. `kdeviced` opens no store,
//! and has no door.

use super::{
    device_store::{the_devices_store, DeviceStore, DeviceStoreError, HowKept},
    file::FileSecrets,
    sealed_custody::{DeviceKeyCalls, SealedCustody},
};
use kotton_common::crypto::kdf_labels;
use kotton_sys::secret::{SecretsError, SecretsResult, SecretsStore};
use std::path::Path;
use std::sync::Arc;

/// Custody on a person's device: over the device's store under `base_dir`, open,
/// or made where the install holds nothing a store was made for
/// ([`the_devices_store`]), with nothing beneath it. Answered with the handle that
/// alone reaches a person's device key and their copy secret in it.
///
/// What it holds of a person's is in this process's memory under their unlock; a
/// label that is neither a person's nor the device's has no place here. The same
/// answer for every base directory, a temporary one included, because nothing is
/// kept outside it.
pub fn custody_on_a_persons_device(base_dir: &Path) -> Result<(SealedCustody, DeviceKeyCalls), DeviceStoreError> {
    Ok(SealedCustody::over(the_devices_store(base_dir)?, None))
}

/// Custody at a vault: over the device's store of `state_dir`, which `kvaultd
/// create` made and this never makes, and over the vault's file,
/// `system/secrets.json`, for every entry that is neither the device's nor a
/// person's root. A file there that does not read is an error, never an empty
/// store.
pub fn custody_at_a_vault(state_dir: &Path) -> SecretsResult<(SealedCustody, DeviceKeyCalls)> {
    let file = FileSecrets::for_base_dir(state_dir)?;
    Ok(SealedCustody::over(DeviceStore::for_base_dir(state_dir), Some(Arc::new(file))))
}

/// Custody over the stores handed in, for a case: over the device's store at
/// `devices`, and over `others` where a vault's file would be.
#[cfg(any(test, feature = "test-support"))]
pub fn custody_for_a_case(
    devices: DeviceStore,
    others: Option<Arc<dyn SecretsStore + Send + Sync>>,
) -> (SealedCustody, DeviceKeyCalls) {
    SealedCustody::over(devices, others)
}

/// The vault's own key, in the device's store of `state_dir`, opened and never
/// made: what a start reads before it serves, and `create` over a vault already
/// there.
pub fn the_vaults_own_key(state_dir: &Path) -> Result<OneEntry, DeviceStoreError> {
    let store = DeviceStore::for_base_dir(state_dir);
    store.open()?;
    Ok(OneEntry { store, label: kdf_labels::device_operational_key() })
}

/// [`the_vaults_own_key`] for a new vault: the device's store of `state_dir` made
/// where the state holds nothing a store was made for ([`the_devices_store`]).
pub fn the_vaults_own_key_made(state_dir: &Path) -> Result<OneEntry, DeviceStoreError> {
    Ok(OneEntry { store: the_devices_store(state_dir)?, label: kdf_labels::device_operational_key() })
}

/// This machine's operator key, in the device's store under `base_dir`, open, or
/// made where the install holds nothing a store was made for
/// ([`the_devices_store`]).
pub fn the_operators_key(base_dir: &Path) -> Result<OneEntry, DeviceStoreError> {
    Ok(OneEntry { store: the_devices_store(base_dir)?, label: kdf_labels::device_operator_key() })
}

/// Remove `system/secrets.json` under a person's device's `base_dir`, where an earlier
/// build kept entries in the clear and nothing reads now, without reading it. Whether
/// anything was there. Never a vault's: `kvaultd` keeps its file there
/// ([`custody_at_a_vault`]).
pub fn remove_an_earlier_builds_file(base_dir: &Path) -> std::io::Result<bool> {
    FileSecrets::remove_unread(base_dir)
}

/// How the device's store under `base_dir` is kept, read with no key: it derives
/// nothing and opens nothing.
pub fn how_it_is_kept(base_dir: &Path) -> HowKept {
    DeviceStore::for_base_dir(base_dir).how_it_is_kept()
}

/// One entry of the device's, and the only one this answers: a store that
/// refuses every other label, by name.
pub struct OneEntry {
    store: DeviceStore,
    label: String,
}

impl OneEntry {
    fn is_the_one(&self, key: &str) -> SecretsResult<()> {
        if key == self.label {
            return Ok(());
        }
        Err(SecretsError::Storage(format!("{key} is not the entry this was opened for, {}", self.label)))
    }
}

impl SecretsStore for OneEntry {
    fn get_secret(&self, key: &str) -> SecretsResult<Option<String>> {
        self.is_the_one(key)?;
        self.store.get_secret(key)
    }

    fn set_secret(&self, key: &str, value: &str) -> SecretsResult<()> {
        self.is_the_one(key)?;
        self.store.set_secret(key, value)
    }

    fn delete_secret(&self, key: &str) -> SecretsResult<()> {
        self.is_the_one(key)?;
        self.store.delete_secret(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// **A door to one entry answers that entry and no other**, and the
    /// vault's never makes a store where the operator's and a new vault's do.
    #[test]
    fn a_door_to_one_entry_answers_no_other() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(the_vaults_own_key(dir.path()), Err(DeviceStoreError::Absent { .. })));
        assert!(!dir.path().join("system").exists(), "a door that never makes made something");

        let (machine, operator) = (kdf_labels::device_operational_key(), kdf_labels::device_operator_key());
        let vaults = the_vaults_own_key_made(dir.path()).unwrap();
        let operators = the_operators_key(dir.path()).unwrap();
        for (door, its, others) in [(&vaults, &machine, &operator), (&operators, &operator, &machine)] {
            door.set_secret(its, "5e5e").unwrap();
            assert_eq!(door.get_secret(its).unwrap().as_deref(), Some("5e5e"));
            for refused in [door.get_secret(others).map(drop), door.set_secret(others, "6f6f"), door.delete_secret(others)] {
                let said = refused.expect_err("another entry was answered").to_string();
                assert!(said.contains(others.as_str()) && !said.contains("6f6f"), "{said}");
            }
        }
        assert_eq!(the_vaults_own_key(dir.path()).unwrap().get_secret(&machine).unwrap().as_deref(), Some("5e5e"));
        operators.delete_secret(&operator).unwrap();
        assert_eq!(operators.get_secret(&operator).unwrap(), None);
    }

    /// **Nothing leaves the base directory, and a person's root reaches no file in
    /// it.** Custody on a person's device keeps the device's entry in its store
    /// and refuses a person's root and a label of neither; a vault keeps the last
    /// in its file, and refuses the root as a person's device does.
    #[test]
    fn each_custody_keeps_what_is_its_to_keep() {
        let (root, pin) = (kdf_labels::operational_cek("avery"), kdf_labels::sealed_mount_domain("avery", "photos"));
        let dir = tempfile::tempdir().unwrap();
        let (persons, _) = custody_on_a_persons_device(dir.path()).unwrap();
        persons.set_secret(&kdf_labels::device_operational_key(), "5e5e").unwrap();
        for label in [&root, &pin] {
            persons.set_secret(label, "6f6f").expect_err(label);
        }
        assert!(!dir.path().join("system").join("secrets.json").exists(), "a person's device made a file of entries");

        let (vaults, _) = custody_at_a_vault(dir.path()).unwrap();
        assert_eq!(vaults.get_secret(&kdf_labels::device_operational_key()).unwrap().as_deref(), Some("5e5e"));
        vaults.set_secret(&root, "6f6f").expect_err("a person's root was written at a vault");
        vaults.set_secret(&pin, "7").unwrap();
        let kept = std::fs::read_to_string(dir.path().join("system").join("secrets.json")).unwrap();
        assert!(kept.contains(&pin) && !kept.contains(&root), "{kept}");

        std::fs::write(dir.path().join("system").join("secrets.json"), "not a store").unwrap();
        assert!(custody_at_a_vault(dir.path()).is_err(), "a file that does not read was taken for an empty one");
    }

    /// **An earlier build's file is removed unread**, with what a broken write left
    /// beside it; the device's store stays, and where nothing is, nothing is made.
    #[test]
    fn an_earlier_builds_file_is_removed_unread() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!remove_an_earlier_builds_file(dir.path()).unwrap());
        assert!(!dir.path().join("system").exists());

        drop(custody_on_a_persons_device(dir.path()).unwrap());
        let system = dir.path().join("system");
        for left in ["secrets.json", "secrets.json.tmp", "secrets.json.lock"] {
            std::fs::write(system.join(left), "not a store").unwrap();
        }
        assert!(remove_an_earlier_builds_file(dir.path()).unwrap());
        for left in ["secrets.json", "secrets.json.tmp", "secrets.json.lock"] {
            assert!(!system.join(left).exists(), "{left}");
        }
        assert!(matches!(how_it_is_kept(dir.path()), HowKept::Kept { .. }));
        assert!(!remove_an_earlier_builds_file(dir.path()).unwrap());
    }

    /// **A crate outside this one cannot name a bare store's constructor**: this
    /// crate's modules are private, and the three stores are exported behind
    /// `test-support` alone, which no shipped build turns on (`xtask ship-check`).
    /// Read from the source, since a crate built for a case has the feature on.
    #[test]
    fn a_bare_store_is_exported_to_a_case_alone() {
        let source = include_str!("mod.rs");
        const GATE: &str = "#[cfg(any(test, feature = \"test-support\"))]";
        let lines: Vec<&str> = source.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with("//")).collect();
        let mut gated = Vec::new();
        for (at, line) in lines.iter().enumerate() {
            assert!(!line.starts_with("pub mod"), "a module of stores is public: {line}");
            for store in ["DeviceStore", "FileSecrets", "MemorySecrets"] {
                let names_it = line.split(|c: char| !c.is_alphanumeric() && c != '_').any(|word| word == store);
                if line.starts_with("pub use") && names_it {
                    assert!(at > 0 && lines[at - 1] == GATE, "{store} is exported to a shipped build: {line}");
                    gated.push(store);
                }
            }
        }
        gated.sort_unstable();
        assert_eq!(gated, ["DeviceStore", "FileSecrets", "MemorySecrets"], "the exports this reads have moved");
        assert!(!include_str!("../lib.rs").contains("pub mod"), "the crate's module is public");
    }
}
