// SPDX-License-Identifier: AGPL-3.0-or-later
//! **How a pack comes to rest on a shelf from outside this process.**
//!
//! A pack is immutable and uniquely named, so the pack held under a name is
//! the pack of that name and nothing writes over it. Two paths put a pack
//! made elsewhere on a shelf: the sealed door (`crate::packed::land_pack`),
//! which a pass and a peer's write reach, and a fetch on open
//! (`crate::fetch`), which fills the shelf beneath that door. Both write it
//! with [`Landing::if_absent`], which asks whether the pack is held and writes
//! it when it is not, one pack at a time, so neither writes over what the
//! other landed.
//!
//! A pack this store makes itself is written under a fresh random name no
//! other pack has, and takes none of this.
//!
//! **One per backing.** Every store and every fetching shelf this process
//! builds over one backing takes the same lock ([`Landing::of`]), whatever
//! keys it holds or lacks: the rule is about names on a shelf.
//!
//! **It is the innermost lock.** Under it a shelf is asked for one key and
//! written once; no pack is read, no drive is asked, and no other lock is
//! taken. A read made under any other lock of a store may therefore fetch and
//! fill.

use kotton_sys::store::{Backing, ObjectStorageResult, SealedObjectAccess};
use std::collections::HashMap;
use std::future::Future;
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex, Weak};

/// The lock packs land under on one backing (module doc).
#[derive(Default)]
pub(crate) struct Landing(pub(crate) tokio::sync::Mutex<()>);

/// The [`Landing`] of every backing a store of this process rests on. Weak,
/// as the pack stores' state is, so a backing no store rests on any longer
/// leaves nothing here past the next one opened.
static LANDINGS: LazyLock<Mutex<HashMap<Backing, Weak<Landing>>>> = LazyLock::new(Mutex::default);

impl Landing {
    /// The lock of `backing`: the one a live store over it takes, or a new
    /// one, which the next store over it is handed.
    pub(crate) fn of(backing: &Backing) -> Arc<Self> {
        let mut landings = LANDINGS.lock().unwrap();
        landings.retain(|_, held| held.strong_count() > 0);
        if let Some(landing) = landings.get(backing).and_then(Weak::upgrade) {
            return landing;
        }
        let landing = Arc::new(Self::default());
        landings.insert(backing.clone(), Arc::downgrade(&landing));
        landing
    }

    /// Write the sealed pack `blob` to `shelf` under `key` unless a pack is
    /// held there, and answer whether it was written. `held` asks `shelf`
    /// whether it holds `key`, and is polled only once the lock is.
    pub(crate) async fn if_absent<S: SealedObjectAccess + ?Sized>(
        &self,
        shelf: &S,
        held: impl Future<Output = ObjectStorageResult<bool>>,
        key: &Path,
        blob: &[u8],
    ) -> ObjectStorageResult<bool> {
        let _one_at_a_time = self.0.lock().await;
        if held.await? {
            return Ok(false);
        }
        shelf.put_sealed(key, blob).await?;
        Ok(true)
    }
}
