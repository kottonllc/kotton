// SPDX-License-Identifier: AGPL-3.0-or-later
//! One app, loaded and running behind the contract in `wit/kotton-app.wit`.
//!
//! [`WasmSandbox::load`] builds a linker for one instance and instantiates the app's
//! component against it. What the linker holds is what the app can call:
//!
//! - `surface`, for every app;
//! - `files` and `apps`, each when the person approved a grant for it;
//! - `layer-surface`, `identity`, `devices`, `roots` and `network`, when the daemon said
//!   this instance is the desk. Being the desk is the person's designation. A manifest
//!   cannot declare it and an approval cannot grant it.
//!
//! An interface an instance is not given is not there to be called, so a component that
//! imports it does not instantiate. Nothing below checks a caller for being the desk.
//!
//! WASI is linked without `wasi:sockets`: no app gets a socket.

mod desk;
mod files;
mod stderr;
mod surface;
#[cfg(test)]
mod tests;

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use kotton_schemas::{
    AppManifest, CapabilityKind, CapabilitySet, CapabilityShape, CapabilityTarget,
};
use kotton_wire::ipc::types::InputEventPayload;
use kotton_wire::note::quoted_cut;
use kotton_wire::runner::{LaunchRequest, RunnerOutsideAsk, RunnerRoots, RunnerTransferAsk, SurfacePatch};
use kotton_wire::SurfaceHandle;
use wasmtime::component::{
    Component, HasSelf, Linker, Resource, ResourceTable, ResourceTableError,
};
use wasmtime::{Engine, Store};
use wasmtime_wasi::{WasiCtx, WasiCtxBuilder, WasiCtxView, WasiView};

use crate::device_port::DevicePort;
use crate::error::SandboxError;
use crate::file_port::FilePort;
use crate::grant_check::{GrantDenied, Grants};
use crate::identity_port::IdentityPort;
use crate::limits::{self, EpochTicker, Queue};
use crate::network_port::NetworkPort;
use crate::surface_port::SurfacePort;

use stderr::AppStderr;
use surface::Surfaces;

// `desk` is `app` and five interfaces more, so generating for it gives the host's side of
// both. The exports are `app`'s, so the generated `Desk` instantiates either.
wasmtime::component::bindgen!({
    path: "wit",
    world: "desk",
    imports: {
        // Its answer has no place for an error, so past the handle cap it traps.
        "kotton:app/files.preopens": async | trappable,
        default: async,
    },
    exports: { default: async },
    // The contract's resources. An app holds a handle into the host's table and has no
    // constructor for one, so it can name only what the host handed it.
    with: {
        "kotton:app/files.directory": files::DirHandle,
        "kotton:app/surface.surface": surface::SurfaceEntry,
        "kotton:app/roots.root": desk::RootHandle,
    },
});

pub use self::kotton::app::identity::IdentityError;

/// What the desk is given and no other app is.
///
/// One value, and its presence is the designation: with it all five of the desk's own
/// interfaces are linked, and `apps` with them, and without it none of the five is.
pub struct DeskPorts {
    pub identity: Arc<dyn IdentityPort>,
    pub devices: Arc<dyn DevicePort>,
    pub network: Arc<dyn NetworkPort>,
    /// The person's roots as they were when the desk was started, or why they could not
    /// be read.
    pub roots: RunnerRoots,
}

/// How an instance reaches the daemon.
#[derive(Default)]
pub struct Ports {
    /// The person's own files. `None` for an instance started for nobody.
    pub files: Option<Arc<dyn FilePort>>,
    /// Surfaces. `None` for a runner with no live channel, which answers one op and ends.
    pub surfaces: Option<Arc<dyn SurfacePort>>,
    /// `Some` only for the app the person designated as their desk.
    pub desk: Option<DeskPorts>,
}

/// One instance's side of the host.
struct AppState {
    wasi: WasiCtx,
    table: ResourceTable,
    limits: wasmtime::StoreLimits,
    app_id: String,
    /// The file shapes the manifest declares, which is where a handle gets its label.
    shapes: Vec<CapabilityShape>,
    grants: Grants,
    ports: Ports,
    surfaces: Surfaces,
    pending_patches: Queue<SurfacePatch>,
    pending_raises: Queue<SurfaceHandle>,
    pending_launches: Queue<LaunchRequest>,
    copies: files::Copies,
    outside: files::Outside,
}

impl AppState {
    fn new(manifest: &AppManifest, grants: Grants, ports: Ports) -> Self {
        let mut table = ResourceTable::new();
        table.set_max_capacity(limits::HANDLES_MAX);
        Self {
            // The app's stderr is the runner's own, up to a cap. It is given no directory, no
            // argument, no environment and no other stream: the runner's stdout is the
            // daemon's wire.
            wasi: WasiCtxBuilder::new()
                .stderr(AppStderr::new(std::io::stderr()))
                .build(),
            table,
            limits: limits::store_limits(),
            app_id: manifest.app_id().to_owned(),
            shapes: manifest.vfs_shapes(),
            grants,
            ports,
            surfaces: Surfaces::default(),
            pending_patches: Queue::new(limits::PATCHES),
            pending_raises: Queue::new(limits::RAISES),
            pending_launches: Queue::new(limits::LAUNCHES),
            copies: files::Copies::default(),
            outside: files::Outside::default(),
        }
    }

    /// Hand the app a handle on each of `entries`, or on none of them: an app told no holds
    /// no more than it did.
    fn hand_over<T: Send + 'static>(
        &mut self,
        entries: Vec<T>,
    ) -> Result<Vec<Resource<T>>, ResourceTableError> {
        let mut handles = Vec::with_capacity(entries.len());
        for entry in entries {
            match self.table.push(entry) {
                Ok(handle) => handles.push(handle),
                Err(full) => {
                    for handle in handles {
                        self.table.delete(handle)?;
                    }
                    return Err(full);
                }
            }
        }
        Ok(handles)
    }

    /// Whether this app holds `(kind, target)` now.
    fn granted(&self, kind: &CapabilityKind, target: &CapabilityTarget) -> Result<(), GrantDenied> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.grants.check(
            &self.app_id,
            kind,
            target,
            i64::try_from(now).unwrap_or(i64::MAX),
        )
    }
}

/// Why the app has no handle, in the words it is told.
fn no_handle(why: ResourceTableError) -> String {
    match why {
        ResourceTableError::Full => limits::handles_full(),
        why => why.to_string(),
    }
}

impl WasiView for AppState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

/// Which of the contract's interfaces one instance is given, besides `surface`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct DeclaredInterfaces {
    files: bool,
    /// From a grant, or for being the desk.
    apps: bool,
    /// The five `world desk` adds. Set from [`Ports::desk`] and from nothing else.
    desk: bool,
}

impl From<&CapabilitySet> for DeclaredInterfaces {
    /// From what the person approved. No approval says which app is the desk.
    fn from(approved: &CapabilitySet) -> Self {
        let mut given = Self::default();
        for grant in approved.iter() {
            match grant.target {
                CapabilityTarget::Vfs { .. } => given.files = true,
                CapabilityTarget::AppLaunch => given.apps = true,
                // The contract has no interface for any other target.
                _ => {}
            }
        }
        given
    }
}

impl DeclaredInterfaces {
    fn add_to_linker(self, linker: &mut Linker<AppState>) -> wasmtime::Result<()> {
        use kotton::app;
        // Every app: one that cannot draw cannot run.
        app::surface::add_to_linker::<_, HasSelf<_>>(linker, |s| s)?;
        if self.files {
            app::files::add_to_linker::<_, HasSelf<_>>(linker, |s| s)?;
        }
        if self.apps {
            app::apps::add_to_linker::<_, HasSelf<_>>(linker, |s| s)?;
        }
        if self.desk {
            app::layer_surface::add_to_linker::<_, HasSelf<_>>(linker, |s| s)?;
            app::identity::add_to_linker::<_, HasSelf<_>>(linker, |s| s)?;
            app::devices::add_to_linker::<_, HasSelf<_>>(linker, |s| s)?;
            app::roots::add_to_linker::<_, HasSelf<_>>(linker, |s| s)?;
            app::network::add_to_linker::<_, HasSelf<_>>(linker, |s| s)?;
        }
        Ok(())
    }
}

/// The linker of one instance: WASI without sockets, and the interfaces it is given.
fn linker_for(engine: &Engine, given: DeclaredInterfaces) -> wasmtime::Result<Linker<AppState>> {
    let mut linker = Linker::new(engine);
    add_wasi_without_sockets(&mut linker)?;
    given.add_to_linker(&mut linker)?;
    Ok(linker)
}

/// Link WASI without `wasi:sockets`.
///
/// `wasmtime_wasi::p2::add_to_linker_async` links the sockets with the rest, so each
/// interface is named here, in that function's order. An interface a later WASI adds is
/// not linked until it is named: an upgrade can leave an app without something it
/// imports, and cannot hand it a socket.
fn add_wasi_without_sockets(l: &mut Linker<AppState>) -> wasmtime::Result<()> {
    use wasmtime_wasi::cli::{WasiCli, WasiCliView as _};
    use wasmtime_wasi::clocks::{WasiClocks, WasiClocksView as _};
    use wasmtime_wasi::filesystem::{WasiFilesystem, WasiFilesystemView as _};
    use wasmtime_wasi::p2::bindings::{cli, clocks, filesystem, random};
    use wasmtime_wasi::random::WasiRandom;
    use wasmtime_wasi_io::bindings::wasi::io;

    // wasmtime's own marker for this is private to it.
    struct HasIo;
    impl wasmtime::component::HasData for HasIo {
        type Data<'a> = &'a mut ResourceTable;
    }

    io::error::add_to_linker::<_, HasIo>(l, |t| t.ctx().table)?;
    io::poll::add_to_linker::<_, HasIo>(l, |t| t.ctx().table)?;
    io::streams::add_to_linker::<_, HasIo>(l, |t| t.ctx().table)?;

    // No directory is preopened, so these name nothing. Rust's standard library imports
    // them whether or not an app opens a file.
    filesystem::types::add_to_linker::<_, WasiFilesystem>(l, AppState::filesystem)?;
    filesystem::preopens::add_to_linker::<_, WasiFilesystem>(l, AppState::filesystem)?;

    clocks::wall_clock::add_to_linker::<_, WasiClocks>(l, AppState::clocks)?;
    clocks::monotonic_clock::add_to_linker::<_, WasiClocks>(l, AppState::clocks)?;
    random::random::add_to_linker::<_, WasiRandom>(l, |t| t.ctx().ctx.random())?;
    random::insecure::add_to_linker::<_, WasiRandom>(l, |t| t.ctx().ctx.random())?;
    random::insecure_seed::add_to_linker::<_, WasiRandom>(l, |t| t.ctx().ctx.random())?;

    cli::exit::add_to_linker::<_, WasiCli>(l, AppState::cli)?;
    cli::environment::add_to_linker::<_, WasiCli>(l, AppState::cli)?;
    cli::stdin::add_to_linker::<_, WasiCli>(l, AppState::cli)?;
    cli::stdout::add_to_linker::<_, WasiCli>(l, AppState::cli)?;
    cli::stderr::add_to_linker::<_, WasiCli>(l, AppState::cli)?;
    cli::terminal_input::add_to_linker::<_, WasiCli>(l, AppState::cli)?;
    cli::terminal_output::add_to_linker::<_, WasiCli>(l, AppState::cli)?;
    cli::terminal_stdin::add_to_linker::<_, WasiCli>(l, AppState::cli)?;
    cli::terminal_stdout::add_to_linker::<_, WasiCli>(l, AppState::cli)?;
    cli::terminal_stderr::add_to_linker::<_, WasiCli>(l, AppState::cli)?;
    Ok(())
}

impl kotton::app::apps::Host for AppState {
    async fn launch(&mut self, app_nsid: String, name: Option<String>) -> Result<(), String> {
        self.launch_with_args(app_nsid, name, Vec::new()).await
    }

    /// Queue a launch for the daemon, which starts the app under its own grants and
    /// decides what of `args` it receives.
    async fn launch_with_args(
        &mut self,
        app_nsid: String,
        name: Option<String>,
        args: Vec<(String, String)>,
    ) -> Result<(), String> {
        let held = match self.ports.desk {
            // By being the desk, which no grant says and no manifest asks for.
            Some(_) => Ok(()),
            None => self.granted(&CapabilityKind::Use, &CapabilityTarget::AppLaunch),
        };
        if let Err(why) = held {
            tracing::warn!(app_id = %self.app_id, %why, "a launch was refused");
            return Err("permission denied: this app does not hold 'apps.launch'".to_string());
        }
        // An argument is counted with the room it takes, so that empty ones are not free.
        let bytes = app_nsid.len()
            + name.as_ref().map_or(0, String::len)
            + args
                .iter()
                .map(|(k, v)| k.len() + v.len() + std::mem::size_of::<(String, String)>())
                .sum::<usize>();
        let launch = LaunchRequest {
            app_nsid,
            name,
            args,
        };
        self.pending_launches.push(launch, bytes)
    }
}

/// A loaded app.
pub struct WasmSandbox {
    store: Store<AppState>,
    exports: Desk,
    /// What makes a call's deadline come. It stops when the sandbox is dropped.
    _epoch: EpochTicker,
}

impl WasmSandbox {
    /// Compile `component` and instantiate it with what it is given: `files` and `apps`
    /// from what `grants` says the person approved, and the desk's interfaces, with `apps`,
    /// from `ports`. The manifest names the app and its file shapes, and decides no reach.
    ///
    /// `Err` where the component does not compile, or imports an interface it was not
    /// given.
    pub async fn load(
        manifest: &AppManifest,
        grants: Grants,
        ports: Ports,
        component: &[u8],
    ) -> Result<Self, SandboxError> {
        let engine = Engine::new(&limits::engine_config())?;
        let epoch = EpochTicker::spawn(&engine).map_err(wasmtime::Error::from)?;
        let approved = DeclaredInterfaces::from(&grants.approved);
        let desk = ports.desk.is_some();
        let given = DeclaredInterfaces {
            // The desk opens apps by being the desk. `files` stays a grant's alone.
            apps: approved.apps || desk,
            desk,
            ..approved
        };
        let linker = linker_for(&engine, given)?;
        let component = Component::from_binary(&engine, component)?;

        let mut store = Store::new(&engine, AppState::new(manifest, grants, ports));
        store.limiter(|state| &mut state.limits);
        // Instantiating can run the app's code, so it has a deadline as a call does.
        store.set_epoch_deadline(limits::call_deadline_ticks());
        let exports = Desk::instantiate_async(&mut store, &component, &linker).await?;
        Ok(Self {
            store,
            exports,
            _epoch: epoch,
        })
    }

    /// Set the next call's deadline. The epoch advances while an app is idle, so every
    /// call sets its own.
    fn arm(&mut self) {
        self.store.set_epoch_deadline(limits::call_deadline_ticks());
    }

    /// How a call went, once nothing it asked for is left behind it. A call that failed is
    /// answered with an error and no more, so what is held is dropped: none of it goes out
    /// with the next call or counts toward that call's caps.
    fn settled<T>(&mut self, ran: Result<T, SandboxError>) -> Result<T, SandboxError> {
        if ran.is_err() {
            self.take_patches();
            self.take_launches();
            self.take_raises();
            self.store.data_mut().copies.forget_the_ask();
            self.store.data_mut().outside.forget_the_ask();
        }
        ran
    }

    /// Start the app on `surface`, the first it draws on.
    ///
    /// An `err` from the app is a launch that failed, in its own words
    /// ([`SandboxError::LaunchFailed`]).
    pub async fn on_launch(
        &mut self,
        surface: SurfaceHandle,
        args: Vec<(String, String)>,
    ) -> Result<(), SandboxError> {
        let held = self.store.data_mut().hold(surface);
        let first = held.map_err(wasmtime::Error::from)?;
        self.arm();
        let ran = self
            .exports
            .call_on_launch(&mut self.store, first, &args)
            .await
            .map_err(SandboxError::from)
            .and_then(|answered| answered.map_err(SandboxError::LaunchFailed));
        self.settled(ran)
    }

    /// Give the app an input event on the surface it happened on.
    ///
    /// The surface is the one the app holds, lent back. An event for a surface the app no
    /// longer holds was in flight when the app let it go, and is dropped.
    pub async fn on_input(
        &mut self,
        surface: SurfaceHandle,
        event: InputEventPayload,
    ) -> Result<(), SandboxError> {
        let Some(lent) = self.store.data().lend(surface) else {
            tracing::debug!(%surface, "an event for a surface this app does not hold was dropped");
            return Ok(());
        };
        self.arm();
        self.store.data_mut().copies.may_be_asked_for = event.may_ask_for_a_transfer();
        let event = surface::input_event(event);
        let ran = self
            .exports
            .call_on_input(&mut self.store, lent, &event)
            .await;
        self.store.data_mut().copies.may_be_asked_for = false;
        self.settled(ran.map_err(SandboxError::from))
    }

    /// Give the app a string. An `err` from the app is logged, and its sender not told.
    pub async fn on_message(&mut self, msg: &str) -> Result<(), SandboxError> {
        self.arm();
        let ran = self.exports.call_on_message(&mut self.store, msg).await;
        if let Err(said) = self.settled(ran.map_err(SandboxError::from))? {
            let said = quoted_cut(&said);
            tracing::warn!(app_id = %self.store.data().app_id, %said, "on-message answered an error");
        }
        Ok(())
    }

    /// Tell the app the compositor rejected a patch.
    ///
    /// The daemon is not answered with what the app asks for here, so that stays held, counts
    /// toward the next call's caps, and goes with that call's answer.
    pub async fn on_surface_error(&mut self, reason: &str) -> Result<(), SandboxError> {
        self.arm();
        let ran = self
            .exports
            .call_on_surface_error(&mut self.store, reason)
            .await;
        self.settled(ran.map_err(SandboxError::from))
    }

    /// Tell the app it is about to end. An `err` from the app is logged.
    pub async fn on_terminate(&mut self) -> Result<(), SandboxError> {
        self.arm();
        let ran = self.exports.call_on_terminate(&mut self.store).await;
        if let Err(said) = self.settled(ran.map_err(SandboxError::from))? {
            let said = quoted_cut(&said);
            tracing::warn!(app_id = %self.store.data().app_id, %said, "on-terminate answered an error");
        }
        Ok(())
    }

    /// The patches the app committed since this was last asked, each with its surface.
    pub fn take_patches(&mut self) -> Vec<SurfacePatch> {
        self.store.data_mut().pending_patches.take()
    }

    /// The launches the app asked for since this was last asked.
    pub fn take_launches(&mut self) -> Vec<LaunchRequest> {
        self.store.data_mut().pending_launches.take()
    }

    /// The transfer the app asked for in the input it just answered, if it did.
    pub fn take_transfer(&mut self) -> Option<RunnerTransferAsk> {
        self.store.data_mut().copies.take_the_ask()
    }

    /// The file the app asked to open outside in the input it just answered, if it did.
    pub fn take_outside(&mut self) -> Option<RunnerOutsideAsk> {
        self.store.data_mut().outside.take_the_ask()
    }

    /// The surfaces the app asked to raise since this was last asked.
    pub fn take_raises(&mut self) -> Vec<SurfaceHandle> {
        self.store.data_mut().pending_raises.take()
    }
}
