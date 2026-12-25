// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kotton:app/surface`, and `kotton:app/layer-surface` for the desk.

use std::sync::Arc;

use kotton_wire::ipc::types::{InputEventPayload, PasteOrigin, PointerAction};
use kotton_wire::runner::SurfacePatch;
use kotton_wire::SurfaceHandle;
use wasmtime::component::{Resource, ResourceTableError};

use super::kotton::app::{layer_surface, surface as wit};
use super::{no_handle, AppState};
use crate::surface_port::SurfacePort;

/// One surface, as an app holds it.
///
/// The app names a surface by holding this, and the handle the daemon knows it by is read
/// from here and never from the app. So no function below asks whether the surface is the
/// app's.
pub struct SurfaceEntry {
    handle: SurfaceHandle,
    /// Which of this instance's surfaces it is, from 0. It counts the app's own and says
    /// nothing of another app's.
    ordinal: u32,
}

/// The surfaces an instance holds.
#[derive(Default)]
pub(super) struct Surfaces {
    /// Each held surface, and where its [`SurfaceEntry`] is in the table. A surface the
    /// app lets go leaves this list with its entry, because the table gives a freed place
    /// to the next entry.
    held: Vec<(SurfaceHandle, u32)>,
    /// The next surface's ordinal. It never goes back, so no two share one.
    next: u32,
}

impl AppState {
    /// Give the app `handle`. Every [`SurfaceEntry`] is made here.
    pub(super) fn hold(
        &mut self,
        handle: SurfaceHandle,
    ) -> Result<Resource<SurfaceEntry>, ResourceTableError> {
        let ordinal = self.surfaces.next;
        let resource = self.table.push(SurfaceEntry { handle, ordinal })?;
        self.surfaces.next += 1;
        self.surfaces.held.push((handle, resource.rep()));
        Ok(resource)
    }

    /// The surface the app holds for `handle`, lent back; `None` when it holds none.
    pub(super) fn lend(&self, handle: SurfaceHandle) -> Option<Resource<SurfaceEntry>> {
        let (_, rep) = self
            .surfaces
            .held
            .iter()
            .find(|(held, _)| *held == handle)?;
        Some(Resource::new_borrow(*rep))
    }

    fn release(&mut self, handle: SurfaceHandle) {
        self.surfaces.held.retain(|(held, _)| *held != handle);
    }

    fn surface(&self, this: &Resource<SurfaceEntry>) -> Result<SurfaceHandle, String> {
        self.table
            .get(this)
            .map(|entry| entry.handle)
            .map_err(|e| e.to_string())
    }

    /// The channel surfaces are asked for on. An app that runs one op and ends has none.
    fn surface_port(&self) -> Result<Arc<dyn SurfacePort>, String> {
        self.ports
            .surfaces
            .clone()
            .ok_or_else(|| "this app is not kept running, so it has no surface to ask about".into())
    }

    async fn open_surface(
        &mut self,
        role: kotton_wire::SurfaceRole,
        edge: Option<kotton_wire::PanelEdge>,
        size: wit::Size,
    ) -> Result<Resource<SurfaceEntry>, String> {
        let port = self.surface_port()?;
        let handle = port.create(role, edge, size.width, size.height).await?;
        match self.hold(handle) {
            Ok(held) => Ok(held),
            // The app cannot name it, so it goes back rather than count against the app.
            Err(why) => {
                if let Err(said) = port.close(handle).await {
                    tracing::warn!(%said, "a surface no handle was made for was not closed");
                }
                Err(no_handle(why))
            }
        }
    }
}

impl wit::Host for AppState {
    async fn create_surface(
        &mut self,
        role: wit::SurfaceRole,
        requested_size: wit::Size,
    ) -> Result<Resource<SurfaceEntry>, String> {
        let wit::SurfaceRole::Window = role;
        self.open_surface(kotton_wire::SurfaceRole::Window, None, requested_size)
            .await
    }
}

impl wit::HostSurface for AppState {
    /// Queue a patch. It goes back to the daemon with the op's result, and the daemon
    /// sends it on to the compositor.
    async fn commit(&mut self, this: Resource<SurfaceEntry>, patch: Vec<u8>) -> Result<(), String> {
        let surface = self.surface(&this)?;
        if patch.is_empty() {
            return Ok(());
        }
        let bytes = patch.len();
        self.pending_patches
            .push(SurfacePatch { surface, patch }, bytes)
    }

    async fn request_size(
        &mut self,
        this: Resource<SurfaceEntry>,
        width: u32,
        height: u32,
    ) -> Result<(), String> {
        self.surface_port()?
            .resize(self.surface(&this)?, width, height)
            .await
    }

    async fn set_title(
        &mut self,
        this: Resource<SurfaceEntry>,
        title: String,
    ) -> Result<(), String> {
        self.surface_port()?
            .set_title(self.surface(&this)?, title)
            .await
    }

    /// Give the surface back. The app keeps an entry that names nothing drawn until it
    /// drops it, and no event is lent it.
    async fn close(&mut self, this: Resource<SurfaceEntry>) -> Result<(), String> {
        let surface = self.surface(&this)?;
        self.surface_port()?.close(surface).await?;
        self.release(surface);
        Ok(())
    }

    /// Queue a raise, which the daemon forwards and the compositor decides.
    async fn raise(&mut self, this: Resource<SurfaceEntry>) -> Result<(), String> {
        let surface = self.surface(&this)?;
        self.pending_raises
            .push(surface, std::mem::size_of::<SurfaceHandle>())
    }

    async fn ordinal(&mut self, this: Resource<SurfaceEntry>) -> u32 {
        self.table.get(&this).map_or(0, |entry| entry.ordinal)
    }

    /// The app can no longer name the surface. The surface itself is the daemon's, and
    /// ends when it is closed or the instance does.
    async fn drop(&mut self, this: Resource<SurfaceEntry>) -> wasmtime::Result<()> {
        let entry = self.table.delete(this)?;
        self.release(entry.handle);
        Ok(())
    }
}

impl layer_surface::Host for AppState {
    async fn create_background(
        &mut self,
        requested_size: wit::Size,
    ) -> Result<Resource<SurfaceEntry>, String> {
        self.open_surface(kotton_wire::SurfaceRole::Background, None, requested_size)
            .await
    }

    async fn create_panel(
        &mut self,
        edge: layer_surface::PanelEdge,
        requested_size: wit::Size,
    ) -> Result<Resource<SurfaceEntry>, String> {
        let edge = match edge {
            layer_surface::PanelEdge::Top => kotton_wire::PanelEdge::Top,
            layer_surface::PanelEdge::Bottom => kotton_wire::PanelEdge::Bottom,
        };
        self.open_surface(kotton_wire::SurfaceRole::Panel, Some(edge), requested_size)
            .await
    }

    /// Every open window as the daemon says it. The contract has no place here for an
    /// error, so a list that could not be read is empty and the reason is logged.
    async fn list_windows(&mut self) -> Vec<layer_surface::Window> {
        let windows = match self.surface_port() {
            Ok(port) => port.windows().await,
            Err(why) => Err(why),
        };
        let windows = windows.unwrap_or_else(|why| {
            tracing::warn!(%why, "the window list could not be read");
            Vec::new()
        });
        windows
            .into_iter()
            .map(|w| layer_surface::Window {
                id: w.id,
                name: w.name,
                title: w.title,
                minimised: w.minimised,
            })
            .collect()
    }

    async fn raise_window(&mut self, window: u64) -> Result<(), String> {
        self.surface_port()?.raise_window(window).await
    }
}

/// An input event of the wire in the contract's words.
pub(super) fn input_event(event: InputEventPayload) -> wit::InputEvent {
    match event {
        InputEventPayload::Key {
            key,
            pressed,
            shift,
            ctrl,
            alt,
        } => wit::InputEvent::Key(wit::KeyEvent {
            pressed,
            // The wire has one string: a printable key's character, or a key's name.
            character: (key.chars().count() == 1).then(|| key.clone()),
            code: key,
            // It has no word for the meta key.
            modifiers: wit::ModifierFlags {
                shift,
                ctrl,
                alt,
                meta: false,
            },
        }),
        InputEventPayload::Pointer {
            x,
            y,
            button_pressed: _,
            action,
        } => wit::InputEvent::Pointer(wit::PointerEvent {
            kind: match action {
                PointerAction::Move | PointerAction::Leave => wit::PointerKind::Move,
                PointerAction::Down => wit::PointerKind::Press,
                PointerAction::Up => wit::PointerKind::Release,
            },
            x,
            y,
            id: 0,
            modifiers: wit::ModifierFlags {
                shift: false,
                ctrl: false,
                alt: false,
                meta: false,
            },
        }),
        InputEventPayload::Dom {
            element_id,
            event_type,
            x,
            y,
            value,
        } => wit::InputEvent::Dom(wit::DomEvent {
            element_id,
            event_type,
            x,
            y,
            value,
        }),
        InputEventPayload::Paste { text, origin } => wit::InputEvent::Paste(wit::PasteEvent {
            text,
            origin: match origin {
                PasteOrigin::HostClipboard => wit::PasteOrigin::HostClipboard,
                PasteOrigin::KottonSlot => wit::PasteOrigin::KottonSlot,
            },
        }),
        InputEventPayload::Resize { width, height } => {
            wit::InputEvent::Resize(wit::Size { width, height })
        }
        InputEventPayload::CloseRequest => wit::InputEvent::CloseRequest,
    }
}
