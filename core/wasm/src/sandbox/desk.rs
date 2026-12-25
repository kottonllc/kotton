// SPDX-License-Identifier: AGPL-3.0-or-later
//! The interfaces only the desk is given: `identity`, `devices`, `roots` and `network`.
//! (`layer-surface`, the fifth, is beside `surface`.)
//!
//! Every function asks the daemon and gives the app what the contract has a field for.
//! The wire says more than that in places (an identity's id on this device, a member's
//! identifier, where a root rests on disk, a relay's key), and none of it is passed on.

use kotton_wire::runner::{RunnerKeeping, RunnerResidency, RunnerRoot, RunnerRoots};
use wasmtime::component::Resource;

use super::kotton::app::{devices, identity, network, roots};
use super::{AppState, DeskPorts};

/// One of the person's roots, as the desk holds it: made by the host, so the desk can
/// name no root but those it was shown.
pub struct RootHandle(RunnerRoot);

impl AppState {
    /// The desk's ports. They are there whenever a function below can be called: the
    /// interfaces are linked from their being there.
    fn desk(&self) -> Result<&DeskPorts, String> {
        self.ports
            .desk
            .as_ref()
            .ok_or_else(|| "this app is not the desk".to_string())
    }

    fn root(&self, this: &Resource<RootHandle>) -> wasmtime::Result<&RunnerRoot> {
        Ok(&self.table.get(this)?.0)
    }
}

impl identity::Host for AppState {
    async fn read_identity(&mut self) -> Result<identity::Identity, identity::IdentityError> {
        let desk = self.desk().map_err(identity::IdentityError::DaemonError)?;
        let held = desk.identity.read_identity().await?;
        Ok(identity::Identity {
            display_name: held.display_name,
            did: held.did,
            registered_at: held.registered_at,
        })
    }

    async fn set_display_name(&mut self, name: String) -> Result<(), identity::IdentityError> {
        let desk = self.desk().map_err(identity::IdentityError::DaemonError)?;
        desk.identity.set_display_name(name).await
    }
}

impl devices::Host for AppState {
    async fn list_devices(&mut self) -> Result<Vec<devices::PairedDevice>, String> {
        let listed = self.desk()?.devices.list_devices().await?;
        Ok(listed
            .into_iter()
            .map(|d| devices::PairedDevice {
                name: d.name,
                did: d.did,
                paired_at: d.paired_at,
                is_this_device: d.is_this_device,
                opens_your_files: d.opens_your_files,
            })
            .collect())
    }

    async fn list_browsers(&mut self) -> Result<Vec<devices::AdmittedBrowser>, String> {
        let listed = self.desk()?.devices.list_browsers().await?;
        Ok(listed
            .into_iter()
            .map(|b| devices::AdmittedBrowser {
                name: b.name,
                admitted_at: b.admitted_at,
                last_visit: b.last_visit,
            })
            .collect())
    }
}

impl network::Host for AppState {
    async fn paired_relay(&mut self) -> Result<Option<network::Relay>, String> {
        let relay = self.desk()?.network.paired_relay().await?;
        Ok(relay.map(|r| network::Relay {
            name: r.name,
            reachable: r.reachable,
            relays_for: r.relays_for,
        }))
    }

    async fn enrolled_vaults(&mut self) -> Result<Vec<network::Vault>, String> {
        let vaults = self.desk()?.network.enrolled_vaults().await?;
        Ok(vaults
            .into_iter()
            .map(|v| network::Vault {
                label: v.label,
                through: v.through,
                holds: v.holds,
                held_bytes: v.held_bytes,
                bought_bytes: v.bought_bytes,
                answering: v.answering,
                yours: v.yours,
                vault_name: v.vault_name,
                relay_name: v.relay_name,
                stands_at: v.stands_at,
                told_at: v.told_at,
            })
            .collect())
    }

    async fn this_device(&mut self) -> Result<network::DeviceReadout, String> {
        let device = self.desk()?.network.this_device().await?;
        Ok(network::DeviceReadout {
            name: device.name,
            local_reach: device.local_reach,
        })
    }

    async fn operated_relays(&mut self) -> Result<Vec<network::OperatedRelay>, String> {
        let relays = self.desk()?.network.operated_relays().await?;
        Ok(relays
            .into_iter()
            .map(|r| network::OperatedRelay {
                name: r.name,
                address: r.address,
                standing: r.standing,
                here: r.here,
            })
            .collect())
    }
}

impl roots::Host for AppState {
    /// Every root, or the daemon's sentence for why they could not be read. An empty list
    /// is an index that opened and holds none.
    async fn list_roots(&mut self) -> Result<Vec<Resource<RootHandle>>, String> {
        let roots = match &self.desk()?.roots {
            RunnerRoots::Read(roots) => roots.clone(),
            RunnerRoots::Unread(why) => return Err(why.words().to_string()),
        };
        roots
            .into_iter()
            .map(|root| self.table.push(RootHandle(root)).map_err(|e| e.to_string()))
            .collect()
    }
}

impl roots::HostRoot for AppState {
    async fn name(&mut self, this: Resource<RootHandle>) -> String {
        self.root(&this).map(|r| r.name.clone()).unwrap_or_default()
    }

    async fn members(&mut self, this: Resource<RootHandle>) -> Vec<roots::TargetMember> {
        let members = self
            .root(&this)
            .map(|r| r.members.as_slice())
            .unwrap_or_default();
        members
            .iter()
            .map(|m| roots::TargetMember { is_you: m.is_you })
            .collect()
    }

    async fn targets(&mut self, this: Resource<RootHandle>) -> Vec<roots::Target> {
        let targets = self
            .root(&this)
            .map(|r| r.targets.as_slice())
            .unwrap_or_default();
        targets
            .iter()
            .map(|t| roots::Target {
                handle: t.handle.clone(),
                label: t.label.clone(),
            })
            .collect()
    }

    /// How much is here. A root that cannot be read is not said to be whole.
    async fn held(&mut self, this: Resource<RootHandle>) -> roots::Residency {
        match self.root(&this).map(|r| r.residency) {
            Ok(RunnerResidency::Full) => roots::Residency::Full,
            Ok(RunnerResidency::OnDemand) | Err(_) => roots::Residency::OnDemand,
        }
    }

    /// Whether it is carried. A root that cannot be read is not said to be kept.
    async fn kept(&mut self, this: Resource<RootHandle>) -> roots::Keeping {
        match self.root(&this).map(|r| r.kept) {
            Ok(RunnerKeeping::ThisDeviceOnly) => roots::Keeping::ThisDeviceOnly,
            Ok(RunnerKeeping::Replicated) => roots::Keeping::Replicated,
            Ok(RunnerKeeping::NotYetKeptAnywhereButHere) | Err(_) => {
                roots::Keeping::NotYetKeptAnywhereButHere
            }
        }
    }

    async fn drop(&mut self, this: Resource<RootHandle>) -> wasmtime::Result<()> {
        self.table.delete(this)?;
        Ok(())
    }
}
