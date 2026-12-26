// SPDX-License-Identifier: AGPL-3.0-or-later
//! In-memory secrets provider.
//!
//! Simple HashMap-based implementation, holding nothing across a process exit.
//!
//! For a case, which hands it in: `test-support` alone exports it, so no shipped
//! build holds a store that keeps nothing.

use kotton_sys::secret::{SecretsResult, SecretsStore};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

/// In-memory secrets store for testing only
pub struct MemorySecrets {
    secrets: Arc<RwLock<HashMap<String, String>>>,
}

impl MemorySecrets {
    pub fn new() -> Self {
        Self {
            secrets: Arc::new(RwLock::new(HashMap::new())),
        }
    }
}

impl Default for MemorySecrets {
    fn default() -> Self {
        Self::new()
    }
}

impl SecretsStore for MemorySecrets {
    fn get_secret(&self, key: &str) -> SecretsResult<Option<String>> {
        Ok(self.secrets.read().unwrap().get(key).cloned())
    }

    fn set_secret(&self, key: &str, value: &str) -> SecretsResult<()> {
        self.secrets
            .write()
            .unwrap()
            .insert(key.to_string(), value.to_string());
        Ok(())
    }

    fn delete_secret(&self, key: &str) -> SecretsResult<()> {
        self.secrets.write().unwrap().remove(key);
        Ok(())
    }
}
