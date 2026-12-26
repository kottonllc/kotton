// SPDX-License-Identifier: AGPL-3.0-or-later
//! A store beneath custody that keeps the label of every read and write it is asked, for the
//! cases that show a flow asks it for none of a person's keys.

use crate::DeviceRuntime;
use kotton_common::crypto::kdf_labels;
use kotton_sys::secret::{SecretsResult, SecretsStore};
use std::path::Path;
use std::sync::{Arc, Mutex};

#[derive(Default)]
pub(crate) struct AskedStore {
    pub(crate) inner: kotton_secret::MemorySecrets,
    asked: Mutex<Vec<(&'static str, String)>>,
    set: Mutex<std::collections::BTreeSet<String>>,
}

impl SecretsStore for AskedStore {
    fn get_secret(&self, key: &str) -> SecretsResult<Option<String>> {
        self.asked.lock().unwrap().push(("read", key.to_string()));
        self.inner.get_secret(key)
    }
    fn set_secret(&self, key: &str, value: &str) -> SecretsResult<()> {
        self.asked.lock().unwrap().push(("write", key.to_string()));
        self.set.lock().unwrap().insert(key.to_string());
        self.inner.set_secret(key, value)
    }
    fn delete_secret(&self, key: &str) -> SecretsResult<()> {
        self.inner.delete_secret(key)
    }
}

impl AskedStore {
    /// Every read and write asked so far of a label that is not the device's own.
    pub(crate) fn asked_of_a_persons(&self) -> Vec<(&'static str, String)> {
        self.asked.lock().unwrap().iter().filter(|(_, label)| !kdf_labels::is_the_devices(label)).cloned().collect()
    }

    /// The labels an entry was ever written under and still stands under.
    pub(crate) fn holds(&self) -> Vec<String> {
        let set = self.set.lock().unwrap();
        set.iter().filter(|label| self.inner.get_secret(label).unwrap().is_some()).cloned().collect()
    }
}

struct NoRows;

#[async_trait::async_trait]
impl kotton_peer::dialer::WhatKeyIs for NoRows {
    async fn to_person(&self, _: &[u8; 32], _: &str) -> kotton_peer::dialer::RowsSay {
        kotton_peer::dialer::RowsSay::NoOffer
    }
}

/// A runtime over `store` at `base`, its custody as `kuserd` has it.
pub(crate) async fn a_persons_device(base: &Path, store: &Arc<AskedStore>) -> DeviceRuntime {
    let config = crate::config::RuntimeConfig::default();
    DeviceRuntime::new_with_secrets_asking(base.to_path_buf(), config, Arc::clone(store) as _, Arc::new(NoRows)).await.unwrap()
}
