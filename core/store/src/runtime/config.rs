// SPDX-License-Identifier: AGPL-3.0-or-later
//! A user's remote set, as configured and as instantiated.
//!
//! `config.toml` records *which* backends a user has; this module reads it and
//! turns each entry into a live store. Both halves belong to `store` for the
//! same reason the mount table does: they decide where a user's bytes land,
//! which is placement, not runtime orchestration.
//!
//! The filesystem arrives as a parameter, never as a named type. `core/store`
//! keeps `kotton-fs` as a dev-dependency only, so it cannot name `OsFilesystem`
//! even by accident — that is what keeps a bare-metal port a substitution rather
//! than a rewrite, and it is why [`instantiate_remotes`] is generic where the
//! caller is concrete.

use crate::stack::{build_sealed_store, ArcStore};
use anyhow::{anyhow, Context, Result};
use kotton_context::LogIdentity;
use kotton_wire::remote::{RemoteBackend, RemoteConfig};
use kotton_sys::store::{Shelves, SyncableStore};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

/// How a person's folder is laid out, as this version makes one and the only
/// way it opens one: `data/` holds the tree a pass carries, and each drive of
/// the device's own is a store of its own beside it (`super::user::own_drives`).
/// Each loose object and each pending delete in them carries its store's count
/// (`crate::packed`).
pub const LAYOUT: u32 = 3;

/// Why a folder without [`LAYOUT`]'s mark is not opened, in the words a person
/// is shown. A door that adds words of its own to an error passes this one on
/// as it is.
#[derive(Debug, thiserror::Error)]
#[error(
    "This Kotton folder was made by an earlier version, and this version does not open it. \
     Nothing in it was changed. Open it with the version that made it, or start again with a new folder."
)]
pub struct EarlierLayout;

/// User-specific configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserConfig {
    /// The folder's layout ([`LAYOUT`]), `0` where the file says none. Written
    /// by whoever makes a store and by nothing after: a folder without it is
    /// refused ([`load_config_to_open`]) and never marked.
    #[serde(default)]
    pub layout: u32,
    #[serde(default)]
    pub sync_enabled: bool,
    #[serde(default)]
    pub auto_accept_devices: bool,
    /// Remote storage configurations.
    /// Maps remote name -> backend config (no secrets stored here).
    #[serde(default)]
    pub remotes: HashMap<String, RemoteConfig>,
}

impl Default for UserConfig {
    fn default() -> Self {
        Self {
            layout: 0,
            sync_enabled: true,
            auto_accept_devices: false,
            remotes: HashMap::new(),
        }
    }
}

impl UserConfig {
    /// Each mount resting on the node's own shelves, as this configuration
    /// names it: its name, and the path recorded for it. A configuration that
    /// names none — the default an absent `config.toml` reads as — rests on
    /// no shelf.
    pub fn shelf_mounts(&self) -> Vec<(String, PathBuf)> {
        self.remotes
            .iter()
            .filter_map(|(name, remote)| match &remote.backend {
                RemoteBackend::Local { path } => Some((name.clone(), path.clone())),
                _ => None,
            })
            .collect()
    }

    /// Put `placed` in place of each path a shelf mount rests at.
    fn place(&mut self, placed: impl Fn(&Path) -> Result<Option<PathBuf>>) -> Result<()> {
        for remote in self.remotes.values_mut() {
            if let RemoteBackend::Local { path } = &mut remote.backend {
                if let Some(placed) = placed(path)? {
                    *path = placed;
                }
            }
        }
        Ok(())
    }
}

/// Whether `path` is names alone, so that joined to a folder it stays under it.
fn is_names(path: &Path) -> bool {
    path.components().all(|part| matches!(part, Component::Normal(_)))
}

/// Where the mount written as `path` rests, where that is not `path` itself. A relative path
/// already under `base_dir` was written whole, by a daemon started with that relative folder, and
/// is kept as it is. One that leads out of the folder is refused.
fn placed_under(base_dir: &Path, path: &Path) -> Result<Option<PathBuf>> {
    if !path.is_relative() {
        return Ok(None);
    }
    let whole = path.strip_prefix(base_dir).ok();
    if !is_names(whole.unwrap_or(path)) {
        return Err(anyhow!("config.toml names a mount at '{}', which is not under this folder", path.display()));
    }
    Ok(whole.is_none().then(|| base_dir.join(path)))
}

/// Load user configuration from disk. A mount's path that is written relative is under
/// `base_dir`, wherever that is now ([`save_config`]), and is refused where it leads out of it.
///
/// An absent `config.toml` is not an error — it is a user who has configured
/// nothing yet, and the default set is what they get.
pub fn load_config(base_dir: &Path) -> Result<UserConfig> {
    let config_path = base_dir.join("config.toml");
    if config_path.exists() {
        let data = std::fs::read_to_string(&config_path).context("Failed to read config.toml")?;
        let mut config: UserConfig = toml::from_str(&data).context("Failed to parse config.toml")?;
        config.place(|path| placed_under(base_dir, path))?;
        Ok(config)
    } else {
        Ok(UserConfig::default())
    }
}

/// [`load_config`], for opening the store it describes: refused with
/// [`EarlierLayout`] unless it carries this version's mark. Reads and writes
/// nothing else.
pub fn load_config_to_open(base_dir: &Path) -> Result<UserConfig> {
    let config = load_config(base_dir)?;
    if config.layout != LAYOUT {
        return Err(EarlierLayout.into());
    }
    Ok(config)
}

/// Save user configuration to disk. A mount that rests under `base_dir` is written relative to
/// it, so that the folder, moved whole, opens where it is put.
pub fn save_config(base_dir: &Path, config: &UserConfig) -> Result<()> {
    let config_path = base_dir.join("config.toml");
    let mut config = config.clone();
    config.place(|path| Ok(path.strip_prefix(base_dir).ok().filter(|rest| is_names(rest)).map(Path::to_path_buf)))?;
    let toml_str = toml::to_string_pretty(&config).context("Failed to serialize config")?;
    std::fs::write(&config_path, toml_str).context("Failed to write config.toml")?;
    Ok(())
}

/// Instantiate remote storage backends from configuration.
///
/// * Local backends are built into the same sealed stack, under the same key
///   domain and `key_format`, as the create path, over whatever shelf the
///   node's `shelves` answers for the mount. That is what makes a *reloaded*
///   or *joined* device's mount blinded rather than only a freshly-created one.
/// * S3 and IPFS backends are not supported in this build and are skipped with
///   a warning rather than failing the load — a user with one unreachable
///   remote should still get the rest.
/// * Kotton peer remotes need a live NAT-traversal session and the daemon's DB
///   pool, so they cannot be re-established at cold start. The user re-adds them
///   over IPC once the daemon is up.
pub async fn instantiate_remotes(
    config: &UserConfig,
    user_id: &str,
    shelves: &dyn Shelves,
    cek: Option<[u8; 32]>,
    path_key: Option<[u8; 32]>,
    log: Option<&LogIdentity>,
) -> Result<HashMap<String, Arc<dyn SyncableStore>>> {
    let mut remotes: HashMap<String, Arc<dyn SyncableStore>> = HashMap::new();

    for (remote_name, remote_config) in &config.remotes {
        match &remote_config.backend {
            RemoteBackend::Local { path } => {
                // The shelf beneath this mount is the node's to choose;
                // the stack over it is the same either way.
                let backend = build_sealed_store(
                    ArcStore(shelves.open(user_id, remote_name, path)),
                    &shelves.backing(user_id, remote_name, path),
                    cek,
                    path_key,
                    log,
                    remote_config.key_format,
                );
                remotes.insert(remote_name.clone(), backend);
            }
            RemoteBackend::S3 { .. } => {
                tracing::warn!("Skipping S3 remote '{remote_name}': not supported in this build");
            }
            RemoteBackend::Ipfs { .. } => {
                tracing::warn!("Skipping IPFS remote '{remote_name}': not supported in this build");
            }
            RemoteBackend::Kotton { peer_did, .. } => {
                tracing::warn!(
                    remote = %remote_name,
                    peer = %peer_did,
                    "Skipping Kotton peer remote at startup — peer connections require \
                     a live daemon session. Re-add with `kotton remote add` after the \
                     daemon has fully started."
                );
            }
        }
    }

    // A user with no reachable mount has nowhere to put anything, which is a
    // failure to load rather than an empty success.
    if remotes.is_empty() {
        return Err(anyhow!(
            "This user has no valid storage mounts. \
             Check config.toml and ensure at least one backend is accessible."
        ));
    }

    Ok(remotes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_absent_config_is_the_default_set_rather_than_an_error() {
        let temp = tempfile::tempdir().unwrap();
        let cfg = load_config(temp.path()).unwrap();
        assert!(cfg.sync_enabled);
        assert!(!cfg.auto_accept_devices);
        assert!(cfg.remotes.is_empty());
    }

    #[test]
    fn config_round_trips_through_disk() {
        let temp = tempfile::tempdir().unwrap();
        let cfg = UserConfig {
            auto_accept_devices: true,
            ..Default::default()
        };
        save_config(temp.path(), &cfg).unwrap();

        let back = load_config(temp.path()).unwrap();
        assert!(back.auto_accept_devices);
        assert!(back.sync_enabled);
    }

    fn rests_at(path: impl Into<PathBuf>) -> UserConfig {
        let backend = RemoteBackend::Local { path: path.into() };
        let remote = RemoteConfig { backend, cache_dir: None, key_format: Default::default() };
        UserConfig { remotes: HashMap::from([("local".to_string(), remote)]), ..Default::default() }
    }

    fn placed(base: &str, written: &str) -> Result<PathBuf> {
        let mut config = rests_at(written);
        config.place(|path| placed_under(Path::new(base), path))?;
        Ok(config.shelf_mounts().remove(0).1)
    }

    /// **A path written whole under a relative folder is that path**, as a daemon started with a
    /// relative `KOTTON_BASE_DIR` wrote it; one written within the folder is joined to it, and an
    /// absolute one is itself.
    #[test]
    fn a_path_already_under_a_relative_folder_is_kept_as_it_is() {
        let base = ".kotton.dev/users/alice";
        let elsewhere = std::env::temp_dir().join("data");
        let elsewhere = elsewhere.to_str().unwrap();
        for (written, rests) in [
            (".kotton.dev/users/alice/data", ".kotton.dev/users/alice/data"),
            ("data", ".kotton.dev/users/alice/data"),
            (elsewhere, elsewhere),
        ] {
            assert_eq!(placed(base, written).unwrap(), Path::new(rests), "{written}");
        }
        assert_eq!(placed("../dev/alice", "../dev/alice/data").unwrap(), Path::new("../dev/alice/data"));
    }

    /// **A written path that leads out of the folder is refused**, and the file is not changed.
    #[test]
    fn a_path_that_leads_out_of_the_folder_is_refused() {
        for written in ["../bob/data", "data/../../bob", ".kotton.dev/users/alice/../bob/data"] {
            let refused = placed(".kotton.dev/users/alice", written).unwrap_err();
            assert!(refused.to_string().contains("not under this folder"), "{written}: {refused:#}");
        }
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("config.toml");
        let text = toml::to_string_pretty(&rests_at("../bob/data")).unwrap();
        std::fs::write(&file, &text).unwrap();
        assert!(load_config(temp.path()).is_err());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), text);
    }

    /// **A folder of layout 2 is refused** in the words an earlier folder is,
    /// as is one that says no layout, and nothing in it is changed; one of this
    /// layout opens.
    #[test]
    fn a_folder_of_layout_2_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        for layout in [0, 2, LAYOUT] {
            save_config(temp.path(), &UserConfig { layout, ..Default::default() }).unwrap();
            let before = std::fs::read(temp.path().join("config.toml")).unwrap();
            match load_config_to_open(temp.path()) {
                Ok(opened) => assert_eq!((layout, opened.layout), (LAYOUT, LAYOUT)),
                Err(refused) => {
                    assert_ne!(layout, LAYOUT, "{refused:#}");
                    assert_eq!(refused.to_string(), EarlierLayout.to_string());
                }
            }
            assert_eq!(std::fs::read(temp.path().join("config.toml")).unwrap(), before);
        }
    }

    #[tokio::test]
    async fn a_config_with_no_reachable_remote_fails_to_instantiate() {
        // Every backend in this set is one this build skips, so the result is
        // empty — and an empty remote set is a load failure, not an empty
        // success, because the user would have nowhere to write.
        let mut cfg = UserConfig::default();
        cfg.remotes.insert(
            "archive".to_string(),
            RemoteConfig {
                backend: RemoteBackend::S3 {
                    bucket: "b".to_string(),
                    region: "us-east-1".to_string(),
                    endpoint: None,
                },
                cache_dir: None,
                key_format: Default::default(),
            },
        );

        // `Ok` here is a map of trait objects, which is not `Debug`, so the
        // failure is matched rather than unwrapped.
        let shelves = crate::LocalShelves(kotton_fs::MemoryFilesystem::new());
        match instantiate_remotes(&cfg, "alice", &shelves, None, None, None).await {
            Ok(_) => panic!("a remote set this build cannot reach must not load"),
            Err(e) => assert!(e.to_string().contains("no valid storage mounts")),
        }
    }
}
