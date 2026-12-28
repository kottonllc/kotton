// SPDX-License-Identifier: AGPL-3.0-or-later
//! Which pools this vault keeps, live in this process.
//!
//! A vault is multi-tenant by construction (RFC-0084 V6): one process, many
//! people, each a pool keyed by the user id the pairing named. The map is the
//! vault's own bookkeeping — the device crate may name a user's store and may
//! not enumerate one, so the collection lives here, in the binary that decides
//! who is asking.

use kotton_device::users::residency::Residency;
use kotton_store::runtime::user::UserStore;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

/// The pools resident in this vault, by user id. Cloneable handle, shared map.
#[derive(Clone, Default)]
pub struct Pools {
    stores: Arc<RwLock<HashMap<String, Arc<UserStore>>>>,
}

impl Pools {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn ids(&self) -> Vec<String> {
        self.stores.read().unwrap().keys().cloned().collect()
    }

    pub fn count(&self) -> usize {
        self.stores.read().unwrap().len()
    }

    pub fn all(&self) -> Vec<(String, Arc<UserStore>)> {
        self.stores
            .read()
            .unwrap()
            .iter()
            .map(|(id, s)| (id.clone(), Arc::clone(s)))
            .collect()
    }

    /// Make `store` resident for `user_id`: the vault's own install, at its
    /// start and for a pool it opens.
    pub fn insert(&self, user_id: String, store: Arc<UserStore>) {
        self.stores.write().unwrap().insert(user_id, store);
    }

    pub fn remove(&self, user_id: &str) -> bool {
        self.stores.write().unwrap().remove(user_id).is_some()
    }
}

/// A vault answers a ceremony's installs with nothing held: it keeps no person's
/// lock, holds no custody and opens nobody, so there is no unlock or close of a
/// person here for an install to run beside. A store is made resident as it is
/// handed, and a reload is run and installed in the order it is asked.
#[async_trait::async_trait]
impl Residency for Pools {
    async fn install(&self, user_id: &str, store: Arc<UserStore>) -> std::io::Result<()> {
        self.stores.write().unwrap().insert(user_id.to_string(), store);
        Ok(())
    }

    async fn reload_and_install(
        &self,
        runtime: &kotton_device::DeviceRuntime,
        user_id: &str,
        first: kotton_device::users::residency::First<'_>,
    ) -> std::io::Result<kotton_device::users::residency::Arrived> {
        use kotton_device::users::DeviceUsers as _;
        first()?;
        let store = runtime.reload_user_runtime(user_id).await.map_err(std::io::Error::other)?;
        self.stores.write().unwrap().insert(user_id.to_string(), Arc::clone(&store));
        Ok(kotton_device::users::residency::Arrived { store, first_drive: None })
    }

    fn get(&self, user_id: &str) -> Option<Arc<UserStore>> {
        self.stores.read().unwrap().get(user_id).cloned()
    }
}
