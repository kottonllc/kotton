// SPDX-License-Identifier: AGPL-3.0-or-later
//! What provisioning a user on a device needs from the device.
//!
//! Creating a user, logging one in, rotating their identity, and sealing their
//! roots under a PIN all need a handful of facts about the machine they happen
//! on. Until 2026-08-22 the code that does this took a whole `DeviceRuntime` to
//! get them, which is why it could not leave `05_runtime` (RFC-0080).
//!
//! ## Six capabilities, named
//!
//! The point is what is *absent*. A `DeviceRuntime` carries transports, an
//! event bus, a window registry, sealed custody, the schema registry, every
//! resident user's routing entry. Provisioning needs none of that, and a
//! parameter that hands it over anyway is a reach nobody chose — the same
//! argument [`crate`]'s sibling traits in the daemon make.
//!
//! Two of the six are narrower than the thing they came from, deliberately:
//!
//! - [`ProvisioningHost::principal`] replaces `config()`. Every call site read
//!   exactly one field off that config, so the trait names the field.
//! - [`ProvisioningHost::take_from_copy`] and
//!   [`ProvisioningHost::clear_on_platform`] replace `custody()`: the two
//!   operations a seal, an unlock and a repair make, and no other. Handing over
//!   the custody handle would have offered every credential-gated operation to
//!   code that wanted two of them.
//!
//! A person's device key is reached the same way: custody's six calls for its
//! entry ([`ProvisioningHost::read_device_key_root`],
//! [`ProvisioningHost::keep_device_key_root`],
//! [`ProvisioningHost::adopt_device_key_root`],
//! [`ProvisioningHost::take_device_key_from_copy`],
//! [`ProvisioningHost::clear_device_key_on_platform`],
//! [`ProvisioningHost::remove_device_key_root`]), each taking that one label, and
//! no general read of a root from memory, which provisioning has no use for.
//! So is the copy secret a sealed copy's fourth entry is sealed under: custody's
//! three calls for it ([`ProvisioningHost::read_copy_secret`],
//! [`ProvisioningHost::keep_copy_secret`],
//! [`ProvisioningHost::remove_copy_secret`]), at the device's store alone, the
//! read with the read's token and the other two with the other.
//!
//! A rotation reaches one more root by name, the identity key it retires and
//! replaces: custody's read of it from memory
//! ([`ProvisioningHost::held_identity_key`]) and its replacement of it in memory
//! ([`ProvisioningHost::replace_held_identity_key`]), each for that person's
//! identity key alone, and neither reaching the platform's store. There is
//! still no general read of a root from memory.
//!
//! **The keep, the adoption, the take, the clear and the removal are called
//! from provisioning alone.** Each takes a token ([`FromProvisioning`]) that only
//! `core/identity`'s provisioning can make: it has no public constructor and is
//! not `Clone`, `Copy` or `Default`, a host is handed it by reference and does
//! nothing with it, and provisioning hands it to those five calls and to the
//! keep and removal of a copy secret, and to nothing else. No other module of
//! this crate and no other crate can make one, so none can call them through a
//! host. The read takes a token of its own ([`ReadFromProvisioning`]), made the
//! same way, which none of them accepts.
//! Provisioning also hands it to the read a caller gives
//! [`crate::provisioning::read_device_key_under`]
//! ([`crate::provisioning::RootRead`]), so that read can read a person's entry
//! through a host, and only read it. On custody's side the calls are a handle's
//! that the host keeps (`kotton_secret::DeviceKeyCalls`).
//!
//! That is the distinction RFC-0080 draws between the withdrawn `UserHandle`
//! trait and the `MemberStore` inversion: **a trait that relocates a reach is
//! not worth having; one that shrinks it is.**

use anyhow::Result;
use kotton_secret::{CopySecret, DeviceKeyRoot, ReadsFrom};
use crate::provisioning::{FromProvisioning, ReadFromProvisioning};
use kotton_sys::secret::{DeviceBinding, SecretsStore};
use std::path::Path;

/// The machine, as user provisioning sees it.
pub trait ProvisioningHost: Send + Sync {
    /// Where this device keeps its users — `users/<id>/` hangs off here.
    fn base_dir(&self) -> &Path;

    /// The platform keychain. Provisioning writes a user's roots into it and
    /// reads them back to re-derive keys.
    fn secrets(&self) -> &(dyn SecretsStore + Send + Sync);

    /// The stable per-machine fingerprint, recorded on the device entry a newly
    /// created or newly bound user gets.
    fn device_fingerprint(&self) -> &str;

    /// The shelves this node's mounts rest on (RFC-0084 V5): a directory
    /// through the host filesystem on a device, a bucket on a rented vault.
    /// The node's configuration, decided once; provisioning builds every
    /// store over it and names no backend of its own.
    fn shelves(&self) -> &dyn kotton_sys::store::Shelves;

    /// The single principal this daemon serves, if it was started for one.
    ///
    /// `None` means a multi-user daemon. `Some(p)` is a refusal to provision
    /// anyone else — the check that keeps a single-user daemon single-user.
    fn principal(&self) -> Option<&str>;

    // ── The routing table ────────────────────────────────────────────────
    //
    // Creating a user, removing one, and restoring the set at startup each
    // change which user an incoming device fingerprint belongs to. The table is
    // the machine's; provisioning is what makes an entry true.

    /// Record that `device_fingerprint` belongs to `user_id`.
    fn register_device(&self, device_fingerprint: String, user_id: String);

    /// Drop every route pointing at `user_id`, as part of removing them.
    fn unregister_user_devices(&self, user_id: &str);

    /// Replace the whole table, used once at startup from the persisted file.
    fn restore_device_routes(&self, routes: std::collections::HashMap<String, String>);

    /// Hold `value` as the root `label` names in memory custody, as a sealed copy
    /// just written or just opened seals it (`SealedCustody::take_from_copy`):
    /// under the owner's window, or the default where none is open, with
    /// nothing read and nothing written to the platform's store. Called with the
    /// roots a sealed copy seals and no others. Refuses a label that is not a
    /// root and one that reads as a person's device key's.
    fn take_from_copy(&self, label: &str, value: &str) -> Result<()>;

    /// `user_id`'s identity key as memory custody holds it, and when custody
    /// stops holding them (`SealedCustody::held`), the two read together; `None`
    /// where memory holds none, whatever the platform's store holds under the
    /// label, and where their deadline has passed, which is then met where every
    /// end is. Read from memory alone: the read a rotation of a person with a
    /// sealed copy takes of the key it retires, which proves the person held.
    fn held_identity_key(&self, user_id: &str) -> Option<(zeroize::Zeroizing<String>, i64)>;

    /// Replace `user_id`'s identity key in their entry in memory custody with
    /// `value` (`SealedCustody::replace_held`): `true` where custody holds them
    /// and the key, and it is replaced; `false` otherwise, with memory and the
    /// platform's store as they were. Never reaches the platform's store. Where a
    /// rotation of a person with a sealed copy places the new key once its key
    /// log names it: their staged copy seals it, and an unlock restores it where
    /// this answers `false`.
    fn replace_held_identity_key(&self, user_id: &str, value: &str) -> Result<bool>;

    /// Delete the platform's entry under the root `label` names, asking the
    /// platform for nothing and leaving memory as it was
    /// (`SealedCustody::clear_on_platform`); the store's error where it refuses
    /// the delete. Refuses a label that is not a root and one that reads as a
    /// person's device key's.
    fn clear_on_platform(&self, label: &str) -> Result<()>;

    /// A person's device key, as custody's own read of it answers
    /// (`DeviceKeyCalls::read_device_key_root`): a [`DeviceKeyRoot`] of the text
    /// kept under `label`, with the time custody stops holding it where memory
    /// holds it; where memory holds none, nothing for [`ReadsFrom::Memory`]
    /// whatever the platform's store holds, and the platform's store's text with
    /// no time for [`ReadsFrom::MemoryThenPlatform`]. `label` is that key's label
    /// exactly, or the call is an error, and so is a store that cannot answer.
    ///
    /// The host offers no general read of a root from memory: this is the entry's
    /// one read, and the key's type is made from what it answers by provisioning
    /// alone. Called with the read's token, which only provisioning makes and the
    /// host does nothing with; the keep, the adoption and the removal do not
    /// accept it.
    fn read_device_key_root(
        &self,
        label: &str,
        from: ReadsFrom,
        token: &ReadFromProvisioning,
    ) -> Result<Option<DeviceKeyRoot>>;

    /// Keep `value` as a person's device key under `label`, through custody's own
    /// write of it (`DeviceKeyCalls::keep_device_key_root`): replaced in memory
    /// where custody holds it, written to the platform's store otherwise.
    fn keep_device_key_root(&self, label: &str, value: &str, token: &FromProvisioning) -> Result<()>;

    /// Take a person's device key into memory custody and remove the platform's
    /// copy, through custody's own adoption of it
    /// (`DeviceKeyCalls::adopt_device_key_root`), returning whether a copy was
    /// removed. [`Self::take_from_copy`] and [`Self::clear_on_platform`] refuse
    /// that label. It reads the platform's store, and provisioning does not call it
    /// for a key a sealed copy seals: that key comes in by
    /// [`Self::take_device_key_from_copy`].
    fn adopt_device_key_root(&self, label: &str, token: &FromProvisioning) -> Result<bool>;

    /// Hold `value` as a person's device key under `label` in their entry in
    /// memory custody, as a sealed copy just written or just opened seals it,
    /// through custody's own take of it (`DeviceKeyCalls::take_device_key_from_copy`):
    /// under the owner's window, or the default where none is open, with no store
    /// asked, the platform's or the device's. `label` is that key's label exactly,
    /// or the call is an error.
    fn take_device_key_from_copy(&self, label: &str, value: &str, token: &FromProvisioning) -> Result<()>;

    /// Delete the platform's entry under a person's device key's `label`, asking
    /// the platform for nothing and leaving memory as it was, through custody's
    /// own clear of it (`DeviceKeyCalls::clear_device_key_on_platform`); the
    /// store's error where it refuses the delete.
    fn clear_device_key_on_platform(&self, label: &str, token: &FromProvisioning) -> Result<()>;

    /// Remove a person's device key from memory custody and from the platform's
    /// store, through custody's own removal of it
    /// (`DeviceKeyCalls::remove_device_key_root`): the entry's one removal, which
    /// the general delete refuses. The store's error where it refuses the delete.
    fn remove_device_key_root(&self, label: &str, token: &FromProvisioning) -> Result<()>;

    /// A sealed copy's copy secret, as custody's own read of it answers
    /// (`DeviceKeyCalls::read_copy_secret`): a [`CopySecret`] of the text the
    /// device's store keeps under `label`, or `None` where it keeps none. Read
    /// from the device's store alone. `label` is a copy secret's exactly, or the
    /// call is an error, and so is a store that cannot answer. Called with the
    /// read's token, which the keep and the removal do not accept.
    fn read_copy_secret(&self, label: &str, token: &ReadFromProvisioning) -> Result<Option<CopySecret>>;

    /// Keep `value` as a copy secret under `label` in the device's store, where
    /// it keeps none, through custody's own keep of it
    /// (`DeviceKeyCalls::keep_copy_secret`), which never replaces one.
    fn keep_copy_secret(&self, label: &str, value: &str, token: &FromProvisioning) -> Result<()>;

    /// Remove the copy secret under `label` from the device's store, through
    /// custody's own removal of it (`DeviceKeyCalls::remove_copy_secret`): the
    /// entry's one removal, which the general delete refuses.
    fn remove_copy_secret(&self, label: &str, token: &FromProvisioning) -> Result<()>;

    /// The labels of every copy secret the device's store keeps, and none of
    /// their values, through custody's own listing of them
    /// (`DeviceKeyCalls::copy_secret_labels`). A store that cannot answer is an
    /// error.
    fn copy_secret_labels(&self, token: &ReadFromProvisioning) -> Result<Vec<String>>;

    /// What custody holds of `user_id`'s device key may have changed: an adoption of the key a
    /// sealed copy seals is done, whichever way it ended, held or not. Called once for the
    /// person at the end of every adoption, so a host that stands people reads their key again
    /// where the adoption is, with no other site to remember.
    fn device_key_moved(&self, user_id: &str);

    /// Note what `user_id`'s unlock here found of their device key: the words of
    /// what kept it from being held, or `None` where it is held or their copy seals
    /// none. Kept in this process alone, for [`Self::device_key_at_unlock`]; it
    /// names no key, no label and no secret.
    fn note_device_key_at_unlock(&self, user_id: &str, words: Option<&'static str>);

    /// What [`Self::note_device_key_at_unlock`] last noted of `user_id` in this
    /// process, or `None` where it noted nothing.
    fn device_key_at_unlock(&self, user_id: &str) -> Option<&'static str>;

    // ── The hardware binding ─────────────────────────────────────────────
    //
    // Which hardware this machine binds a vault to is the machine's fact, and
    // it is the seam a test stands a counting double in — the only way to
    // prove the credential ladder (bar flips, a PIN seals, the hardware
    // refuses) on a machine with no TPM. The defaults are the platform's
    // binding; nothing above this trait names it.

    /// Reopen a stored binding.
    fn binding_from_stored(&self, stored: Vec<u8>) -> Box<dyn DeviceBinding> {
        Box::new(kotton_secret::PlatformBinding::from_sealed(stored))
    }

    /// Create a binding for a vault sealed under `credential`, with an auth
    /// policy on the key where the platform can put one, and without where it
    /// cannot. Returns the binding and the bytes to store.
    fn create_binding(&self, credential: &str) -> Result<(Box<dyn DeviceBinding>, Vec<u8>)> {
        let (b, stored) = if kotton_secret::PlatformBinding::supports_credential_policy() {
            kotton_secret::PlatformBinding::create_with_credential(credential)
        } else {
            kotton_secret::PlatformBinding::create()
        }
        .map_err(|e| anyhow::anyhow!("could not create a hardware binding on this device: {e}"))?;
        Ok((Box::new(b), stored))
    }

    /// Whether this machine has a usable hardware-backed key store at all.
    fn binding_available(&self) -> bool {
        kotton_secret::PlatformBinding::is_available()
    }
}
