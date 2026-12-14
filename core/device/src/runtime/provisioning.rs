// SPDX-License-Identifier: AGPL-3.0-or-later
//! This machine, presented as [`ProvisioningHost`].
//!
//! `kotton-identity` states what provisioning a user needs from a device; this
//! says that a `DeviceRuntime` can supply it. The impl lives here rather than in
//! `identity` because `identity` must not know this type exists — it sits far
//! below the machine, and a domain that named the runtime could not be depended
//! on by it.
//!
//! Every method is one line. That is the shape to expect from a well-drawn host
//! trait: if satisfying it took work, the trait would be asking for the wrong
//! things.
//!
//! The two calls for a person's identity key go to custody's read and
//! replacement of a root held in memory. The six calls for a person's device
//! key, and the three for a sealed copy's copy secret, go to the runtime's own
//! handle of custody's calls for them, which the runtime keeps private, and
//! each is handed a token only `core/identity`'s provisioning makes, which it
//! does nothing with: the reads their own, and the keeps, the adoption, the
//! take, the clear and the removals another.

use kotton_common::crypto::kdf_labels;
use kotton_identity::provisioning::{FromProvisioning, ReadFromProvisioning};
use kotton_identity::ProvisioningHost;
use kotton_sys::secret::SecretsStore;
use std::path::Path;

impl ProvisioningHost for crate::runtime::DeviceRuntime {
    fn base_dir(&self) -> &Path {
        crate::runtime::DeviceRuntime::base_dir(self)
    }

    fn secrets(&self) -> &(dyn SecretsStore + Send + Sync) {
        crate::runtime::DeviceRuntime::secrets(self)
    }

    fn device_fingerprint(&self) -> &str {
        crate::runtime::DeviceRuntime::device_fingerprint(self)
    }

    fn shelves(&self) -> &dyn kotton_sys::store::Shelves {
        crate::runtime::DeviceRuntime::shelves(self)
    }

    fn principal(&self) -> Option<&str> {
        self.config().principal.as_deref()
    }

    fn register_device(&self, device_fingerprint: String, user_id: String) {
        crate::runtime::DeviceRuntime::register_device(self, device_fingerprint, user_id)
    }

    fn unregister_user_devices(&self, user_id: &str) {
        crate::runtime::DeviceRuntime::unregister_user_devices(self, user_id)
    }

    fn restore_device_routes(&self, routes: std::collections::HashMap<String, String>) {
        crate::runtime::DeviceRuntime::restore_device_routes(self, routes)
    }

    fn take_from_copy(&self, label: &str, value: &str) -> anyhow::Result<()> {
        Ok(self.custody().take_from_copy(label, value)?)
    }

    fn held_identity_key(&self, user_id: &str) -> Option<(zeroize::Zeroizing<String>, i64)> {
        self.custody().held(&kdf_labels::identity_signing_key(user_id)).map(|(key, until)| (zeroize::Zeroizing::new(key), until))
    }

    fn replace_held_identity_key(&self, user_id: &str, value: &str) -> anyhow::Result<bool> {
        Ok(self.custody().replace_held(&kdf_labels::identity_signing_key(user_id), value)?)
    }

    fn clear_on_platform(&self, label: &str) -> anyhow::Result<()> {
        Ok(self.custody().clear_on_platform(label)?)
    }

    fn read_device_key_root(
        &self,
        label: &str,
        from: kotton_secret::ReadsFrom,
        _: &ReadFromProvisioning,
    ) -> anyhow::Result<Option<kotton_secret::DeviceKeyRoot>> {
        Ok(self.device_keys.read_device_key_root(label, from)?)
    }

    fn keep_device_key_root(&self, label: &str, value: &str, _: &FromProvisioning) -> anyhow::Result<()> {
        Ok(self.device_keys.keep_device_key_root(label, value)?)
    }

    fn adopt_device_key_root(&self, label: &str, _: &FromProvisioning) -> anyhow::Result<bool> {
        Ok(self.device_keys.adopt_device_key_root(label)?)
    }

    fn take_device_key_from_copy(&self, label: &str, value: &str, _: &FromProvisioning) -> anyhow::Result<()> {
        Ok(self.device_keys.take_device_key_from_copy(label, value)?)
    }

    fn clear_device_key_on_platform(&self, label: &str, _: &FromProvisioning) -> anyhow::Result<()> {
        Ok(self.device_keys.clear_device_key_on_platform(label)?)
    }

    fn remove_device_key_root(&self, label: &str, _: &FromProvisioning) -> anyhow::Result<()> {
        Ok(self.device_keys.remove_device_key_root(label)?)
    }

    fn read_copy_secret(&self, label: &str, _: &ReadFromProvisioning) -> anyhow::Result<Option<kotton_secret::CopySecret>> {
        Ok(self.device_keys.read_copy_secret(label)?)
    }

    fn keep_copy_secret(&self, label: &str, value: &str, _: &FromProvisioning) -> anyhow::Result<()> {
        Ok(self.device_keys.keep_copy_secret(label, value)?)
    }

    fn remove_copy_secret(&self, label: &str, _: &FromProvisioning) -> anyhow::Result<()> {
        Ok(self.device_keys.remove_copy_secret(label)?)
    }

    fn device_key_moved(&self, user_id: &str) {
        self.person_window_moved(user_id)
    }

    fn copy_secret_labels(&self, _token: &ReadFromProvisioning) -> anyhow::Result<Vec<String>> {
        Ok(self.device_keys.copy_secret_labels()?)
    }

    fn note_device_key_at_unlock(&self, user_id: &str, words: Option<&'static str>) {
        let mut noted = self.device_key_at_unlock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        match words {
            Some(words) => noted.insert(user_id.to_string(), words),
            None => noted.remove(user_id),
        };
    }

    fn device_key_at_unlock(&self, user_id: &str) -> Option<&'static str> {
        self.device_key_at_unlock.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).get(user_id).copied()
    }
}
