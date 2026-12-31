// SPDX-License-Identifier: AGPL-3.0-or-later
//! What an instance is given, what its handles reach, and which surface it is spoken to
//! about. `tests/runner.rs` holds the same crate as a process, on its wire.

#[path = "../../tests/guest/mod.rs"]
mod guest;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use kotton_schemas::{CapabilityGrant, CapabilityKind, CapabilityTarget, GrantDrive};
use kotton_wire::runner::{
    RootsUnread, RunnerAdmittedBrowser, RunnerAvailableDrive, RunnerDeletedEntry, RunnerDirEntry, RunnerDrive, RunnerDriveFacts,
    RunnerGrantedPath, RunnerHostReply, RunnerIdentity, RunnerKeeperKind, RunnerLaunches,
    RunnerKeeping, RunnerOperatedRelay, RunnerPairedDevice, RunnerPathKind, RunnerPutBackAsk, RunnerRelay,
    RunnerLeftOut, RunnerOutsideAsk, RunnerOutsideFile, RunnerOutsideState, RunnerResidency, RunnerRoot, RunnerRootMember, RunnerRootTarget, RunnerThisDevice,
    RunnerTransfer, RunnerTransferOutcome, RunnerTransferState, RunnerVault,
    OUTSIDE_OPEN_MAX,
};
use kotton_wire::{PanelEdge, SurfaceRole, WindowView};
use wasmtime::component::Resource;

use super::files::DirHandle;
use super::kotton::app::apps::Host as _;
use super::kotton::app::files::{DirEntry, Host as _, HostDirectory, KeeperKind, LeftOutReason, OutsideState, PutBackAsk, TransferState};
use super::kotton::app::roots::{Host as _, HostRoot, Keeping, Residency};
use super::kotton::app::surface::{Host as _, HostSurface, Size};
use super::*;
use kotton_wire::runner::{LeftOutReason as Why, TransferDirection as Direction};
use crate::file_port::{DeletedPage, Page, StdioFilePort};
use crate::host_channel::test_daemon::answering;
use crate::limits::{
    COPIES, HANDLES_MAX, LAUNCHES, LISTING_MAX, PATCHES, PATH_MAX, RAISES, READ_MAX,
};

// ── What the tests load ──────────────────────────────────────────────────────

const APP: &str = "sh.kotton.test-app";

/// A manifest that declares `capabilities`, in TOML.
fn manifest(capabilities: &str) -> AppManifest {
    let head = format!("[app]\nid = \"{APP}\"\nname = \"Test\"\nversion = \"0.1.0\"\n");
    AppManifest::from_toml(&format!("{head}\n{capabilities}")).unwrap()
}

fn vfs(kind: CapabilityKind, path: &str) -> CapabilityGrant {
    CapabilityGrant::vfs(kind, GrantDrive::first(), path)
}

fn launch_grant() -> CapabilityGrant {
    CapabilityGrant::action(CapabilityTarget::AppLaunch)
}

/// Read and write on `path`.
fn both(path: &str) -> Vec<CapabilityGrant> {
    vec![
        vfs(CapabilityKind::Read, path),
        vfs(CapabilityKind::Write, path),
    ]
}

/// The number the daemon tells the instance its drive by, where a test has one drive.
const DRIVE: u32 = 7;
/// And the number of another.
const OTHER: u32 = 8;

/// What the daemon makes of an app's grants: what it sends the runner, and what it answers when
/// it is asked for the app's drives.
#[derive(Default)]
struct Grants {
    given: RunnerGiven,
    drives: Vec<RunnerDrive>,
}

/// `grants`, each on the one drive a test has.
fn approved(grants: Vec<CapabilityGrant>) -> Grants {
    let mut granted: Vec<RunnerGrantedPath> = Vec::new();
    let mut given = RunnerGiven::default();
    for grant in grants {
        let CapabilityTarget::Vfs { path, .. } = grant.target else {
            assert_eq!(grant.target, CapabilityTarget::AppLaunch);
            (given.apps, given.launches) = (true, Some(RunnerLaunches { until: None }));
            continue;
        };
        given.files = true;
        if granted.iter().all(|held| held.path != path) {
            granted.push(RunnerGrantedPath { path: path.clone(), readable: false, writable: false });
        }
        let held = granted.iter_mut().find(|held| held.path == path).unwrap();
        held.readable |= grant.kind == CapabilityKind::Read;
        held.writable |= grant.kind == CapabilityKind::Write;
    }
    Grants { given, drives: vec![RunnerDrive { number: DRIVE, granted }] }
}

/// All the daemon can say that the person approved.
fn everything() -> Vec<CapabilityGrant> {
    [both("/"), vec![launch_grant()]].concat()
}

/// The desk's daemon: it answers nothing, for the tests that are about what is linked.
struct Silent;

#[async_trait::async_trait]
impl IdentityPort for Silent {
    async fn read_identity(&self) -> Result<RunnerIdentity, IdentityError> {
        unreachable!()
    }
    async fn set_display_name(&self, _: String) -> Result<(), IdentityError> {
        unreachable!()
    }
}

#[async_trait::async_trait]
impl DevicePort for Silent {
    async fn list_devices(&self) -> Result<Vec<RunnerPairedDevice>, String> {
        unreachable!()
    }
    async fn list_browsers(&self) -> Result<Vec<RunnerAdmittedBrowser>, String> {
        unreachable!()
    }
}

#[async_trait::async_trait]
impl NetworkPort for Silent {
    async fn paired_relay(&self) -> Result<Option<RunnerRelay>, String> {
        unreachable!()
    }
    async fn enrolled_vaults(&self) -> Result<Vec<RunnerVault>, String> {
        unreachable!()
    }
    async fn this_device(&self) -> Result<RunnerThisDevice, String> {
        unreachable!()
    }
    async fn operated_relays(&self) -> Result<Vec<RunnerOperatedRelay>, String> {
        unreachable!()
    }
}

fn desk(roots: RunnerRoots) -> Ports {
    let ports = DeskPorts {
        identity: Arc::new(Silent),
        devices: Arc::new(Silent),
        network: Arc::new(Silent),
        roots,
    };
    Ports {
        desk: Some(ports),
        ..Ports::default()
    }
}

fn a_desk() -> Ports {
    desk(RunnerRoots::Read(Vec::new()))
}

async fn load(component: &[u8], grants: Grants, ports: Ports) -> Result<WasmSandbox, String> {
    WasmSandbox::load(&manifest(""), grants.given, ports, component)
        .await
        .map_err(|e| format!("{e:?}"))
}

/// Why `component` did not load.
async fn refused(component: &[u8], grants: Grants, ports: Ports) -> String {
    match load(component, grants, ports).await {
        Ok(_) => panic!("the component loaded"),
        Err(why) => why,
    }
}

/// An app that imports one more function than any app does. The functions named here answer
/// through a pointer, so each takes `params` 32-bit values.
fn importing(interface: &str, function: &str, params: usize) -> Vec<u8> {
    let params = "i32 ".repeat(params);
    guest::app(
        &format!(r#"(import "kotton:app/{interface}" "{function}" (func (param {params})))"#),
        "",
    )
}

// ── Which interfaces an instance is given ────────────────────────────────────

/// Each of the desk's interfaces, and a function of it.
const DESKS: [(&str, &str); 5] = [
    ("layer-surface", "list-windows"),
    ("identity", "read-identity"),
    ("devices", "list-devices"),
    ("roots", "list-roots"),
    ("network", "this-device"),
];

/// **An app is not given an interface of the desk.** A component that imports one does
/// not instantiate, whatever the person approved for it, and the refusal names the
/// interface. The same component loads for the desk, so it is the interface's absence
/// that refused it.
#[tokio::test]
async fn an_app_that_imports_an_interface_of_the_desk_does_not_load() {
    for (interface, function) in DESKS {
        let component = importing(interface, function, 1);
        let why = refused(&component, approved(everything()), Ports::default()).await;
        assert!(
            why.contains(&format!("kotton:app/{interface}")),
            "{interface}: {why}"
        );
        assert!(
            why.contains("was not found in the linker"),
            "{interface}: {why}"
        );
        load(&component, Grants::default(), a_desk())
            .await
            .unwrap_or_else(|e| panic!("{interface}: {e}"));
    }
}

/// `files` and `apps` are each given for a grant of their own, and for no other.
#[tokio::test]
async fn files_and_apps_are_each_given_for_their_own_grant() {
    let files = importing("files", "preopens", 1);
    let apps = importing("apps", "launch", 6);
    let may_read = || approved(vec![vfs(CapabilityKind::Read, "/notes")]);
    let may_launch = || approved(vec![launch_grant()]);

    load(&files, may_read(), Ports::default()).await.unwrap();
    load(&apps, may_launch(), Ports::default()).await.unwrap();
    for (component, grants, interface) in [
        (&files, may_launch(), "kotton:app/files"),
        (&files, Grants::default(), "kotton:app/files"),
        (&apps, may_read(), "kotton:app/apps"),
        (&apps, Grants::default(), "kotton:app/apps"),
    ] {
        let why = refused(component, grants, Ports::default()).await;
        assert!(why.contains(interface), "{why}");
    }
    // Being the desk gives it `apps`, and `files` is a grant's alone.
    load(&apps, Grants::default(), a_desk()).await.unwrap();
    assert!(refused(&files, Grants::default(), a_desk())
        .await
        .contains("kotton:app/files"));
}

/// What a manifest declares is a request. An app the person approved for nothing is given
/// nothing it declared.
#[tokio::test]
async fn a_declaration_the_person_did_not_approve_gives_nothing() {
    let asks = manifest("[capabilities]\n\"files.read\" = [\"/notes\"]\n\"apps.launch\" = []\n");
    assert_eq!(asks.requested(&GrantDrive::first()).len(), 2);
    let files = importing("files", "preopens", 1);
    let loaded = WasmSandbox::load(&asks, RunnerGiven::default(), Ports::default(), &files).await;
    assert!(loaded.is_err());
    let given = WasmSandbox::load(
        &asks,
        approved(asks.requested(&GrantDrive::first())).given,
        Ports::default(),
        &files,
    );
    given.await.unwrap();
}

/// All that a grant can give says nothing of the desk.
#[test]
fn no_grant_makes_an_app_the_desk() {
    let all = approved(everything()).given;
    let given = DeclaredInterfaces { files: true, apps: true, desk: false };
    assert_eq!(DeclaredInterfaces::of(all, false), given);
}

/// The host answers every function of each world, in the types the contract gives it: an
/// app importing all of `app` loads with the two grants, and one importing all of `desk`
/// loads for the desk and for no other app.
#[tokio::test]
async fn the_whole_of_each_world_is_answered() {
    let granted = || {
        let mut grants = both("/notes");
        grants.push(launch_grant());
        approved(grants)
    };
    load(&guest::whole_world("app"), granted(), Ports::default())
        .await
        .unwrap();
    load(&guest::whole_world("desk"), granted(), a_desk())
        .await
        .unwrap();
    refused(&guest::whole_world("desk"), granted(), Ports::default()).await;
}

/// **An app built before the calls for what was deleted still loads.** The host links more
/// than such an app imports, and what it imports is as it was.
#[tokio::test]
async fn an_app_built_before_a_files_call_was_added_loads() {
    let added = [
        "replace-file",
        "delete-dir",
        "rename",
        "list-deleted",
        "put-back",
        "delete-now",
        "import-into",
        "export-copy",
        "transfer-status",
        "open-outside",
        "close-outside",
        "outside-status",
        "outside-cut-short",
        "copy-to",
        "move-to",
        "stop-transfer",
        "drive",
        "ask-new-drive",
        "ask-drive-settings",
        "available-drives",
        "ask-add-drive",
    ];
    let mut grants = both("/notes");
    grants.push(launch_grant());
    load(
        &guest::whole_app_without(&added),
        approved(grants),
        Ports::default(),
    )
    .await
    .unwrap();
}

/// Article VIII: no app gets a socket. A component importing one does not instantiate.
///
/// The two that must load come first. A component can fail for a reason that is not the
/// socket, and these two are the same shape importing something that is linked.
#[tokio::test]
async fn a_component_that_imports_a_socket_is_not_instantiated() {
    let engine = Engine::new(&limits::engine_config()).unwrap();
    let all = DeclaredInterfaces {
        files: true,
        apps: true,
        desk: true,
    };
    let linker = linker_for(&engine, all).unwrap();
    let prepares = |import: &str| {
        let component = wat::parse_str(format!("(component (import {import}))")).unwrap();
        linker
            .instantiate_pre(&Component::from_binary(&engine, &component).unwrap())
            .map(|_| ())
    };
    let resource = |interface: &str, name: &str| {
        format!(r#""{interface}@0.2.12" (instance (export "{name}" (type (sub resource))))"#)
    };

    prepares(
        r#""wasi:clocks/monotonic-clock@0.2.12" (instance (export "now" (func (result u64))))"#,
    )
    .unwrap();
    prepares(&resource("wasi:io/streams", "input-stream")).unwrap();
    for (interface, name) in [
        ("wasi:sockets/tcp", "tcp-socket"),
        ("wasi:sockets/udp", "udp-socket"),
        ("wasi:sockets/network", "network"),
        ("wasi:sockets/ip-name-lookup", "resolve-address-stream"),
    ] {
        let why = prepares(&resource(interface, name)).expect_err(interface);
        assert!(format!("{why:#}").contains(interface), "{why:#}");
    }
}

// ── What a file handle reaches ───────────────────────────────────────────────

/// The person's drives in memory, and every path that was asked of them. A path in a drive that
/// is not [`DRIVE`] begins with its number here.
#[derive(Default)]
struct Tree {
    files: Mutex<BTreeMap<String, Vec<u8>>>,
    folders: Mutex<BTreeSet<String>>,
    asked: Mutex<Vec<String>>,
    /// The entries of a page, where the daemon stops short of what was asked for.
    page: Option<usize>,
    /// The ids and names of what was deleted, newest first.
    deleted: Mutex<Vec<(String, String)>>,
    transfer: Mutex<Option<RunnerTransfer>>,
    /// Whether the app was to be told, at each ask how its transfer stands.
    told: Mutex<Vec<bool>>,
    /// What it says was asked for outside.
    outside: Mutex<Vec<RunnerOutsideFile>>,
    /// Whether it says, at the next ask, that an open was cut short.
    cut_short: Mutex<bool>,
    /// The drives it says the instance reaches.
    drives: Mutex<Vec<RunnerDrive>>,
    /// Who it says keeps every drive.
    kept_by: Option<RunnerKeeperKind>,
}

impl Tree {
    fn holding(files: &[(&str, &str)]) -> Arc<Self> {
        let tree = Self::default();
        for (path, content) in files {
            tree.files
                .lock()
                .unwrap()
                .insert(path.to_string(), content.as_bytes().to_vec());
        }
        Arc::new(tree)
    }

    /// Note `verb` and read `path` as the store reads it, by its own rule.
    fn at(&self, verb: &str, drive: u32, path: &str) -> String {
        let of = if drive == DRIVE { String::new() } else { format!("#{drive}") };
        let path = format!("{of}/{}", kotton_schemas::to_object_key(path));
        self.asked.lock().unwrap().push(format!("{verb} {path}"));
        path
    }

    fn paths(&self) -> Vec<String> {
        self.files.lock().unwrap().keys().cloned().collect()
    }
}

#[async_trait::async_trait]
impl FilePort for Tree {
    async fn drives(&self) -> Result<Vec<RunnerDrive>, String> {
        Ok(self.drives.lock().unwrap().clone())
    }
    async fn available(&self) -> Result<Vec<RunnerAvailableDrive>, String> {
        let kept_by = self.kept_by.ok_or("not known now")?;
        Ok(vec![RunnerAvailableDrive { number: 9, name: "drive 9".into(), kept_by, keeper: Some("laptop".into()) }])
    }
    async fn facts(&self, drive: u32) -> Result<RunnerDriveFacts, String> {
        self.asked.lock().unwrap().push(format!("drive #{drive}"));
        let kept_by = self.kept_by.ok_or("not known now")?;
        Ok(RunnerDriveFacts { name: format!("drive {drive}"), kept_by, keeper: Some("laptop".into()), copies: 2, kept_back: Default::default() })
    }
    async fn read(&self, drive: u32, path: String, offset: u64, length: u32) -> Result<Vec<u8>, String> {
        let path = self.at("read", drive, &path);
        // The path is in the store's words for a file it does not have.
        let files = self.files.lock().unwrap();
        let file = files.get(&path).ok_or(format!("no object at {path}"))?;
        let from = (offset as usize).min(file.len());
        let to = (from + length as usize).min(file.len());
        Ok(file[from..to].to_vec())
    }
    async fn write(&self, drive: u32, path: String, data: Vec<u8>) -> Result<(), String> {
        let path = self.at("write", drive, &path);
        self.files.lock().unwrap().insert(path, data);
        Ok(())
    }
    async fn replace(&self, drive: u32, path: String, data: Vec<u8>) -> Result<(), String> {
        let path = self.at("replace", drive, &path);
        self.files.lock().unwrap().insert(path, data);
        Ok(())
    }
    async fn delete_dir(&self, drive: u32, path: String) -> Result<(), String> {
        let beneath = format!("{}/", self.at("delete-dir", drive, &path));
        let mut files = self.files.lock().unwrap();
        let before = files.len();
        files.retain(|file, _| !file.starts_with(&beneath));
        if files.len() == before {
            return Err("not found".into());
        }
        Ok(())
    }
    async fn rename(&self, drive: u32, path: String, name: String) -> Result<(), String> {
        let from = self.at("rename", drive, &path);
        let to = format!("{}/{name}", from.rsplit_once('/').unwrap().0);
        if from.ends_with("/open.md") {
            return Err(kotton_wire::runner::OPEN_ELSEWHERE.into());
        }
        if name == "long" {
            return Err(kotton_wire::runner::PATHS_TOO_LONG.into());
        }
        let mut files = self.files.lock().unwrap();
        let is_at = |file: &str, path: &str| file == path || file.starts_with(&format!("{path}/"));
        for (path, there, why) in [(&from, true, "not found"), (&to, false, "already exists")] {
            if files.keys().any(|file| is_at(file, path)) != there {
                return Err(why.into());
            }
        }
        let moved: Vec<_> = files.extract_if(.., |file, _| is_at(file, &from)).collect();
        files.extend(moved.into_iter().map(|(file, bytes)| (format!("{to}{}", &file[from.len()..]), bytes)));
        Ok(())
    }
    async fn list_deleted(&self, drive: u32, after: Option<String>, limit: u32) -> Result<DeletedPage, String> {
        self.asked.lock().unwrap().push(format!("list-deleted #{drive}"));
        let deleted = self.deleted.lock().unwrap();
        let from = match after {
            None => 0,
            Some(id) => 1 + deleted.iter().position(|d| d.0 == id).ok_or("not found")?,
        };
        let most = self.page.unwrap_or(usize::MAX).min(limit as usize);
        let entries: Vec<_> = deleted[from..]
            .iter()
            .take(most)
            .map(|(id, name)| RunnerDeletedEntry {
                id: id.clone(),
                name: name.clone(),
                size: 3,
                deleted: 1_700_000_000,
                expires: 1_702_592_000,
            })
            .collect();
        let more = from + entries.len() < deleted.len();
        Ok(DeletedPage { entries, more })
    }
    async fn transfer_status(&self, told: bool) -> Result<Option<RunnerTransfer>, String> {
        self.told.lock().unwrap().push(told);
        Ok(self.transfer.lock().unwrap().clone())
    }
    async fn stop_transfer(&self) -> Result<(), String> {
        let running = self.transfer.lock().unwrap().as_ref().is_some_and(|transfer| !transfer.is_over());
        running.then_some(()).ok_or("not running".into())
    }
    async fn close_outside(&self, drive: u32, path: String) -> Result<(), String> {
        let path = self.at("close-outside", drive, &path);
        match self.outside.lock().unwrap().iter_mut().find(|file| file.drive == drive && file.path == path && file.is_open()) {
            Some(file) => file.state = RunnerOutsideState::Closed,
            None => return Err("not open outside".into()),
        }
        Ok(())
    }
    async fn outside_status(&self) -> Result<Vec<RunnerOutsideFile>, String> {
        Ok(self.outside.lock().unwrap().clone())
    }
    async fn outside_cut_short(&self) -> Result<bool, String> {
        Ok(std::mem::take(&mut *self.cut_short.lock().unwrap()))
    }
    async fn put_back(&self, drive: u32, asks: Vec<RunnerPutBackAsk>) -> Result<Vec<String>, String> {
        self.asked.lock().unwrap().push(format!("put-back #{drive}"));
        let mut deleted = self.deleted.lock().unwrap();
        let mut files = self.files.lock().unwrap();
        let mut left = Vec::new();
        for RunnerPutBackAsk { id, other_name } in asks {
            let Some(at) = deleted.iter().position(|d| d.0 == id) else {
                left.push(id);
                continue;
            };
            let was = &deleted[at].1;
            let place = match (other_name, was.rsplit_once('/')) {
                (Some(name), Some((folder, _))) => format!("/{folder}/{name}"),
                (Some(name), None) => format!("/{name}"),
                (None, _) => format!("/{was}"),
            };
            if files.contains_key(&place) {
                left.push(id);
                continue;
            }
            files.insert(place, b"was".to_vec());
            deleted.remove(at);
        }
        Ok(left)
    }
    async fn delete_now(&self, drive: u32, ids: Vec<String>) -> Result<(), String> {
        self.asked.lock().unwrap().push(format!("delete-now #{drive} {}", ids.join(" ")));
        self.deleted.lock().unwrap().retain(|d| !ids.contains(&d.0));
        Ok(())
    }
    async fn delete(&self, drive: u32, path: String) -> Result<(), String> {
        let path = self.at("delete", drive, &path);
        self.files
            .lock()
            .unwrap()
            .remove(&path)
            .map(|_| ())
            .ok_or("not found".into())
    }
    async fn create_dir(&self, drive: u32, path: String) -> Result<(), String> {
        let path = self.at("create-dir", drive, &path);
        let taken = self.files.lock().unwrap().contains_key(&path);
        if taken || !self.folders.lock().unwrap().insert(path) {
            return Err("already exists".into());
        }
        Ok(())
    }
    async fn list(&self, drive: u32, path: String, after: Option<String>, limit: u32) -> Result<Page, String> {
        let path = self.at("list", drive, &path);
        let beneath = if path.ends_with('/') {
            path
        } else {
            format!("{path}/")
        };
        let mut entries: Vec<RunnerDirEntry> = Vec::new();
        for (file, data) in self.files.lock().unwrap().iter() {
            let Some(rest) = file.strip_prefix(&beneath) else {
                continue;
            };
            let (name, is_dir) = rest
                .split_once('/')
                .map_or((rest, false), |(folder, _)| (folder, true));
            if entries.iter().all(|e| e.name != name) {
                let size = if is_dir { 0 } else { data.len() as u64 };
                let modified = (!is_dir).then_some(1_700_000_000);
                entries.push(RunnerDirEntry {
                    name: name.into(),
                    is_dir,
                    size,
                    modified,
                });
            }
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        entries.retain(|e| after.as_ref().is_none_or(|after| e.name > *after));
        let found = entries.len();
        entries.truncate(self.page.unwrap_or(usize::MAX).min(limit as usize));
        let more = entries.len() < found;
        Ok(Page { entries, more })
    }
    async fn kind(&self, drive: u32, path: String) -> Result<Option<RunnerPathKind>, String> {
        let path = self.at("kind", drive, &path);
        let files = self.files.lock().unwrap();
        Ok(match files.contains_key(&path) {
            true => Some(RunnerPathKind::File),
            false => files
                .keys()
                .any(|f| f.starts_with(&format!("{path}/")))
                .then_some(RunnerPathKind::Dir),
        })
    }
}

/// An app declaring `capabilities`, holding `grants`, over `tree`.
fn over(tree: &Arc<Tree>, capabilities: &str, grants: Grants) -> AppState {
    let files: Arc<dyn FilePort> = Arc::clone(tree) as _;
    *tree.drives.lock().unwrap() = grants.drives;
    AppState::new(
        &manifest(capabilities),
        grants.given,
        Ports {
            files: Some(files),
            ..Ports::default()
        },
    )
}

fn notes_and_secrets() -> Arc<Tree> {
    Tree::holding(&[
        ("/notes/ok.txt", "in the grant"),
        ("/secrets/key.pem", "TOP SECRET"),
    ])
}

/// A second name for a handle, as an app passes one it still holds.
fn lent(dir: &Resource<DirHandle>) -> Resource<DirHandle> {
    Resource::new_borrow(dir.rep())
}

async fn the_one(state: &mut AppState) -> Resource<DirHandle> {
    let mut handles = state.preopens().await.unwrap();
    assert_eq!(handles.len(), 1, "one path was granted");
    handles.remove(0)
}

/// `paths`, held to read and to write, in the drive the daemon calls `number`.
fn whole(number: u32, paths: &[&str]) -> RunnerDrive {
    let held = |path: &&str| RunnerGrantedPath { path: path.to_string(), readable: true, writable: true };
    RunnerDrive { number, granted: paths.iter().map(held).collect() }
}

fn in_drives(drives: Vec<RunnerDrive>) -> Grants {
    Grants { given: RunnerGiven { files: true, ..Default::default() }, drives }
}

/// **An app has one handle for each drive, in the order the daemon tells them, and each acts on its
/// own drive and on no other**: one name through two handles is two files, and a file made through
/// one is not in the other.
#[tokio::test]
async fn preopens_orders_drives_by_when_they_came() {
    let tree = Tree::holding(&[("/a.md", "first"), ("#8/a.md", "other"), ("#8/picked.md", "picked")]);
    let mut state = over(&tree, "", in_drives(vec![whole(DRIVE, &["/"]), whole(OTHER, &["/", "/picked.md"])]));
    let handles = state.preopens().await.unwrap();
    let at: Vec<_> = handles.iter().map(|h| state.table.get(h).unwrap().drive_and_root()).collect();
    assert_eq!(at, [(OTHER, "/"), (DRIVE, "/"), (OTHER, "/")], "the file it was opened on, and then the drives");
    assert_eq!(state.label(lent(&handles[0])).await, "picked.md");
    let (first, other) = (&handles[1], &handles[2]);
    assert_eq!(state.read(lent(first), "a.md".into(), 0, 99).await.unwrap(), b"first");
    assert_eq!(state.read(lent(other), "a.md".into(), 0, 99).await.unwrap(), b"other");
    state.write(lent(other), "new.md".into(), b"new".to_vec()).await.unwrap();
    let listed = |entries: Vec<DirEntry>| entries.into_iter().map(|e| e.name).collect::<Vec<_>>();
    assert_eq!(listed(state.list_entries(lent(first), "".into(), None, 9).await.unwrap()), ["a.md"]);
    assert_eq!(listed(state.list_entries(lent(other), "".into(), None, 9).await.unwrap()), ["a.md", "new.md", "picked.md"]);

    tree.asked.lock().unwrap().clear();
    state.replace_file(lent(other), "a.md".into(), vec![]).await.unwrap();
    state.create_dir(lent(other), "trip".into()).await.unwrap();
    state.rename(lent(other), "new.md".into(), "newer.md".into()).await.unwrap();
    state.delete_file(lent(other), "a.md".into()).await.unwrap();
    let _ = state.delete_dir(lent(other), "trip".into()).await;
    state.list_deleted(lent(other), None, 9).await.unwrap();
    state.put_back(lent(other), vec![]).await.unwrap();
    state.delete_now(lent(other), vec!["1".into()]).await.unwrap();
    let asked = [
        "replace #8/a.md", "create-dir #8/trip", "rename #8/new.md", "delete #8/a.md", "delete-dir #8/trip", "list-deleted #8", "put-back #8", "delete-now #8 1",
    ];
    assert_eq!(*tree.asked.lock().unwrap(), asked);
    assert_eq!(tree.files.lock().unwrap()["/a.md"], b"first");

    state.copies.may_be_asked_for = true;
    state.import_into(lent(other), "trip".into()).await.unwrap();
    assert_eq!(state.copies.take_the_ask(), Some(RunnerTransferAsk::BringingIn { drive: OTHER, folder: "/trip".into() }));
    state.export_copy(lent(other), vec!["new.md".into()]).await.unwrap();
    assert_eq!(state.copies.take_the_ask(), Some(RunnerTransferAsk::SavingOut { drive: OTHER, paths: vec!["/new.md".into()] }));
}

/// A drive made while the app runs is there the next time it asks.
#[tokio::test]
async fn a_drive_made_since_is_among_them_when_asked_again() {
    let tree = Tree::holding(&[]);
    let mut state = over(&tree, "", in_drives(vec![whole(DRIVE, &["/"])]));
    assert_eq!(state.preopens().await.unwrap().len(), 1);
    tree.drives.lock().unwrap().push(whole(OTHER, &["/"]));
    assert_eq!(state.preopens().await.unwrap().len(), 2);
}

/// **One path open outside in two drives is two files**, each told by the handle on its drive and
/// closed through it.
#[tokio::test]
async fn the_same_path_open_outside_in_two_drives_is_two_files() {
    let tree = Tree::holding(&[("/a.txt", "first"), ("#8/a.txt", "other")]);
    let mut state = over(&tree, "", in_drives(vec![whole(DRIVE, &["/"]), whole(OTHER, &["/"])]));
    let handles = state.preopens().await.unwrap();
    state.copies.may_be_asked_for = true;
    for (handle, drive) in [(&handles[0], DRIVE), (&handles[1], OTHER)] {
        state.open_outside(lent(handle), "a.txt".into()).await.unwrap();
        assert_eq!(state.outside.take_the_ask(), Some(RunnerOutsideAsk { drive, path: "/a.txt".into() }));
        tree.outside.lock().unwrap().push(RunnerOutsideFile { drive, ..outside("/a.txt", RunnerOutsideState::Open) });
    }
    tree.outside.lock().unwrap()[1].saves = 3;
    state.close_outside(lent(&handles[0]), "a.txt".into()).await.unwrap();
    let mut told = Vec::new();
    for handle in &handles {
        let files = state.outside_status(lent(handle)).await;
        told.push(files.into_iter().map(|file| (file.path, file.state, file.saves)).collect::<Vec<_>>());
    }
    let row = |state, saves| vec![("a.txt".to_string(), state, saves)];
    assert_eq!(told, [row(OutsideState::Closed, 0), row(OutsideState::Open, 3)]);
}

/// **A handle on less than the whole of a drive says nothing of the drive, and the daemon is not
/// asked**, and one on the whole of it says what the daemon does, or nothing where that is not known.
#[tokio::test]
async fn a_folder_handle_answers_no_facts() {
    let mut tree = Tree::holding(&[("/one.md", "x")]);
    let grants = || in_drives(vec![whole(DRIVE, &["/", "/notes", "/one.md"])]);
    let mut state = over(&tree, "", grants());
    let handles = state.preopens().await.unwrap();
    tree.asked.lock().unwrap().clear();
    for handle in handles.iter().filter(|h| rooted(&state, h) != ("/".into(), None)).map(lent).collect::<Vec<_>>() {
        assert!(state.drive(handle).await.is_none());
    }
    assert!(tree.asked.lock().unwrap().is_empty());
    let on_the_whole = handles.iter().find(|h| rooted(&state, h) == ("/".into(), None)).unwrap();
    assert!(state.drive(lent(on_the_whole)).await.is_none(), "the daemon could not say");
    drop(state);

    for (says, told) in [
        (RunnerKeeperKind::ThisDevice, KeeperKind::ThisDevice),
        (RunnerKeeperKind::OwnComputer, KeeperKind::OwnComputer),
        (RunnerKeeperKind::Host, KeeperKind::Host),
    ] {
        Arc::get_mut(&mut tree).unwrap().kept_by = Some(says);
        let mut state = over(&tree, "", in_drives(vec![whole(DRIVE, &["/"])]));
        let dir = the_one(&mut state).await;
        let facts = state.drive(dir).await.unwrap();
        assert_eq!((facts.name.as_str(), facts.kept_by, facts.keeper.as_deref(), facts.copies), ("drive 7", told, Some("laptop"), 2));
    }
}

fn rooted(state: &AppState, dir: &Resource<DirHandle>) -> (String, Option<String>) {
    let (root, only) = state.table.get(dir).unwrap().rooted();
    (root.to_string(), only.map(str::to_string))
}

/// An app is handed what it was granted and nothing else, and reads and writes there.
#[tokio::test]
async fn an_app_is_handed_the_directory_it_was_granted() {
    let tree = notes_and_secrets();
    let mut state = over(&tree, "", approved(both("/notes")));
    let dir = the_one(&mut state).await;
    assert_eq!(rooted(&state, &dir), ("/notes".into(), None));
    assert!(state.writable(lent(&dir)).await);
    assert_eq!(
        state
            .read(lent(&dir), "ok.txt".into(), 0, 99)
            .await
            .unwrap(),
        b"in the grant"
    );
    state
        .write(lent(&dir), "trip/day-1.md".into(), b"written".to_vec())
        .await
        .unwrap();
    assert_eq!(
        tree.paths(),
        ["/notes/ok.txt", "/notes/trip/day-1.md", "/secrets/key.pem"]
    );
    state
        .delete_file(lent(&dir), "trip/day-1.md".into())
        .await
        .unwrap();
    assert_eq!(
        state.delete_file(lent(&dir), "trip/day-1.md".into()).await,
        Err("not found".into())
    );
}

/// **An app asks for copies in answer to a click or a key, once in a call and beside none that is
/// not over**, and each name resolves beneath the handle. An ask that is refused queues nothing.
#[tokio::test]
async fn copies_are_asked_for_in_answer_to_the_person_and_one_ask_at_a_time() {
    let tree = notes_and_secrets();
    let mut state = over(&tree, "", approved(both("/notes")));
    let dir = the_one(&mut state).await;
    let ok = || vec!["ok.txt".to_string()];

    let refused = state.export_copy(lent(&dir), ok()).await.unwrap_err();
    assert!(refused.starts_with("permission denied: "), "{refused}");
    state.copies.may_be_asked_for = true;
    state.export_copy(lent(&dir), vec![]).await.unwrap_err();
    for too_many in [vec!["a".to_string(); COPIES.count + 1], vec!["a".repeat(PATH_MAX); COPIES.bytes / PATH_MAX]] {
        let refused = state.export_copy(lent(&dir), too_many).await.unwrap_err();
        assert!(refused.starts_with("over the limit: "), "{refused}");
    }
    for state_of_it in [RunnerTransferState::Choosing, RunnerTransferState::Running { files: 1 }] {
        *tree.transfer.lock().unwrap() = Some(RunnerTransfer { direction: Direction::SavingOut, state: state_of_it });
        state.export_copy(lent(&dir), ok()).await.unwrap_err();
    }
    assert!(state.copies.take_the_ask().is_none(), "a refused ask was queued");

    let over = RunnerTransferState::Over { outcome: RunnerTransferOutcome::default() };
    *tree.transfer.lock().unwrap() = Some(RunnerTransfer { direction: Direction::SavingOut, state: over });
    let names = vec!["ok.txt".to_string(), "../secrets/key.pem".to_string()];
    state.export_copy(lent(&dir), names).await.unwrap();
    state.export_copy(lent(&dir), ok()).await.unwrap_err();
    let paths = ["/notes/ok.txt", "/notes/secrets/key.pem"].map(String::from).to_vec();
    assert_eq!(state.copies.take_the_ask(), Some(RunnerTransferAsk::SavingOut { drive: DRIVE, paths }));
    assert!(state.copies.take_the_ask().is_none(), "one ask went twice");
    assert_eq!(std::mem::take(&mut *tree.told.lock().unwrap()), [false; 3], "an ask is not the app being told");
    state.transfer_status().await.expect("one is over");
    assert_eq!(*tree.told.lock().unwrap(), [true]);
}

/// **An app asks for files to be brought in through a handle that writes, in answer to a click or a
/// key and at no other time**, one ask in a call whichever way it goes, and the folder resolves
/// beneath the handle.
#[tokio::test]
async fn files_are_brought_into_a_folder_beneath_a_handle_that_writes() {
    let tree = notes_and_secrets();
    let mut state = over(&tree, "", approved(both("/notes")));
    let dir = the_one(&mut state).await;
    let refused = state.import_into(lent(&dir), "".into()).await.unwrap_err();
    assert!(refused.starts_with("permission denied: "), "{refused}");
    state.copies.may_be_asked_for = true;
    let running = RunnerTransferState::Running { files: 1 };
    *tree.transfer.lock().unwrap() = Some(RunnerTransfer { direction: Direction::BringingIn, state: running });
    state.import_into(lent(&dir), "".into()).await.unwrap_err();
    assert!(state.copies.take_the_ask().is_none(), "a refused ask was queued");
    *tree.transfer.lock().unwrap() = None;

    for (folder, beneath) in [("", "/notes"), ("trip", "/notes/trip"), ("../secrets", "/notes/secrets"), ("..\\secrets", "/notes/secrets")] {
        state.import_into(lent(&dir), folder.into()).await.unwrap();
        state.import_into(lent(&dir), folder.into()).await.unwrap_err();
        state.export_copy(lent(&dir), vec!["ok.txt".into()]).await.unwrap_err();
        assert_eq!(state.copies.take_the_ask(), Some(RunnerTransferAsk::BringingIn { drive: DRIVE, folder: beneath.into() }));
    }

    for (granted, kind) in [("/notes", CapabilityKind::Read), ("/notes/ok.txt", CapabilityKind::Write)] {
        let mut state = over(&tree, "", approved(vec![CapabilityGrant::vfs(kind, GrantDrive::first(), granted)]));
        let dir = the_one(&mut state).await;
        state.copies.may_be_asked_for = true;
        for folder in ["", "ok.txt"] {
            let refused = state.import_into(lent(&dir), folder.into()).await.unwrap_err();
            assert!(refused.starts_with("permission denied: "), "{refused}");
        }
        assert!(state.copies.take_the_ask().is_none());
    }
}

/// The first drive and [`OTHER`], each held whole, as an app that may ask for a transfer holds them.
async fn two_drives(tree: &Arc<Tree>, first: RunnerDrive, other: RunnerDrive) -> (AppState, Vec<Resource<DirHandle>>) {
    let mut state = over(tree, "", in_drives(vec![first, other]));
    let handles = state.preopens().await.unwrap();
    state.copies.may_be_asked_for = true;
    (state, handles)
}

/// **An app asks for a copy or a move from drive to drive in answer to the person and at no other time,
/// once in a call and beside none that is not over**, and each name resolves beneath its own handle. It
/// stops one that runs, and is told where none does.
#[tokio::test]
async fn a_copy_to_is_asked_in_answer_to_the_person_and_once_in_a_call() {
    let tree = notes_and_secrets();
    let (mut state, dirs) = two_drives(&tree, whole(DRIVE, &["/notes"]), whole(OTHER, &["/kept"])).await;
    let (here, there) = (&dirs[0], &dirs[1]);
    state.copies.may_be_asked_for = false;
    for refused in [
        state.copy_to(lent(here), "ok.txt".into(), lent(there), "".into()).await,
        state.move_to(lent(here), "ok.txt".into(), lent(there), "".into()).await,
    ] {
        let refused = refused.unwrap_err();
        assert!(refused.starts_with("permission denied: "), "{refused}");
    }
    state.copies.may_be_asked_for = true;
    let running = RunnerTransferState::Running { files: 1 };
    *tree.transfer.lock().unwrap() = Some(RunnerTransfer { direction: Direction::CopyingAcross, state: running });
    state.copy_to(lent(here), "ok.txt".into(), lent(there), "".into()).await.unwrap_err();
    assert!(state.copies.take_the_ask().is_none(), "a refused ask was queued");
    state.stop_transfer().await.unwrap();
    *tree.transfer.lock().unwrap() = None;
    assert_eq!(state.stop_transfer().await.unwrap_err(), "no transfer between drives is running");

    let ask = |path: &str, folder: &str, removes| {
        Some(RunnerTransferAsk::Across { drive: DRIVE, path: path.into(), into: OTHER, folder: folder.into(), removes })
    };
    state.copy_to(lent(here), "ok.txt".into(), lent(there), "".into()).await.unwrap();
    state.copy_to(lent(here), "ok.txt".into(), lent(there), "".into()).await.unwrap_err();
    state.move_to(lent(here), "ok.txt".into(), lent(there), "".into()).await.unwrap_err();
    state.export_copy(lent(here), vec!["ok.txt".into()]).await.unwrap_err();
    assert_eq!(state.copies.take_the_ask(), ask("/notes/ok.txt", "/kept", false));
    state.move_to(lent(here), "../secrets".into(), lent(there), "../trip".into()).await.unwrap();
    assert_eq!(state.copies.take_the_ask(), ask("/notes/secrets", "/kept/trip", true));
}

/// **Two handles of one drive copy and move nothing between them**, whatever the paths.
#[tokio::test]
async fn a_copy_between_two_handles_of_one_drive_is_refused() {
    let tree = notes_and_secrets();
    let (mut state, dirs) = two_drives(&tree, whole(DRIVE, &["/notes", "/secrets"]), whole(OTHER, &["/"])).await;
    for (from, to) in [(0, 1), (1, 0), (0, 0)] {
        for path in ["ok.txt", "", "none"] {
            state.copy_to(lent(&dirs[from]), path.into(), lent(&dirs[to]), "".into()).await.unwrap_err();
            state.move_to(lent(&dirs[from]), path.into(), lent(&dirs[to]), "new".into()).await.unwrap_err();
        }
    }
    assert!(state.copies.take_the_ask().is_none());
}

/// Each of `asks`, of a first drive and another held as said, is refused as not permitted.
async fn not_permitted(first: RunnerDrive, other: RunnerDrive, moves: bool, path: &str) {
    let tree = notes_and_secrets();
    let (mut state, dirs) = two_drives(&tree, first, other).await;
    let (path, folder) = (path.to_string(), "".to_string());
    let answer = match moves {
        true => state.move_to(lent(&dirs[0]), path, lent(&dirs[1]), folder).await,
        false => state.copy_to(lent(&dirs[0]), path, lent(&dirs[1]), folder).await,
    };
    let refused = answer.unwrap_err();
    assert!(refused.starts_with("permission denied: "), "{refused}");
    assert!(state.copies.take_the_ask().is_none());
}

/// `path`, held as said, in the drive the daemon calls `number`.
fn held(number: u32, path: &str, readable: bool, writable: bool) -> RunnerDrive {
    RunnerDrive { number, granted: vec![RunnerGrantedPath { path: path.into(), readable, writable }] }
}

#[tokio::test]
async fn a_copy_from_a_handle_that_does_not_read_is_refused() {
    for moves in [false, true] {
        not_permitted(held(DRIVE, "/notes", false, true), whole(OTHER, &["/"]), moves, "ok.txt").await;
    }
}

/// So is one into a handle on a file, which has no folder.
#[tokio::test]
async fn a_copy_to_one_that_does_not_write_is_refused() {
    for moves in [false, true] {
        not_permitted(whole(DRIVE, &["/notes"]), held(OTHER, "/", true, false), moves, "ok.txt").await;
    }
    let tree = Tree::holding(&[("/a.txt", "a"), ("#8/b.txt", "b")]);
    let mut state = over(&tree, "", in_drives(vec![whole(DRIVE, &["/a.txt"]), whole(OTHER, &["/b.txt"])]));
    let dirs = state.preopens().await.unwrap();
    state.copies.may_be_asked_for = true;
    state.copy_to(lent(&dirs[0]), "a.txt".into(), lent(&dirs[1]), "b.txt".into()).await.unwrap_err();
    assert!(state.copies.take_the_ask().is_none());
}

/// One that only reads copies, and does not move.
#[tokio::test]
async fn a_move_from_a_handle_that_does_not_write_is_refused() {
    let reads = || held(DRIVE, "/notes", true, false);
    not_permitted(reads(), whole(OTHER, &["/"]), true, "ok.txt").await;
    let tree = notes_and_secrets();
    let (mut state, dirs) = two_drives(&tree, reads(), whole(OTHER, &["/"])).await;
    state.copy_to(lent(&dirs[0]), "ok.txt".into(), lent(&dirs[1]), "".into()).await.unwrap();
}

/// A file left out is told by the name the app asked for it by, and one it did not ask for by the
/// file's own: neither says where the app's folder is.
#[tokio::test]
async fn a_file_left_out_is_named_as_the_app_named_it() {
    let tree = notes_and_secrets();
    let mut state = over(&tree, "", approved(both("/notes")));
    assert!(state.transfer_status().await.is_none());
    let dir = the_one(&mut state).await;
    state.copies.may_be_asked_for = true;
    state.export_copy(lent(&dir), vec!["./trip/a.txt".into()]).await.unwrap();
    state.copies.take_the_ask().unwrap();

    let left = |path: &str| RunnerLeftOut { path: path.into(), why: Why::NotReached };
    let outcome = RunnerTransferOutcome {
        picked: true,
        left_out: vec![left("/notes/trip/a.txt"), left("/notes/trip/b.txt")],
        left_out_count: 2,
        ..Default::default()
    };
    let over = RunnerTransferState::Over { outcome };
    *tree.transfer.lock().unwrap() = Some(RunnerTransfer { direction: Direction::SavingOut, state: over });
    let Some(TransferState::Over(told)) = state.transfer_status().await.map(|transfer| transfer.state) else {
        panic!("it is over")
    };
    let named: Vec<_> = told.left_out.iter().map(|file| (file.name.as_str(), file.why)).collect();
    assert_eq!(named, [("./trip/a.txt", LeftOutReason::NotReached), ("b.txt", LeftOutReason::NotReached)]);

    // One that was to come in has its own name, whatever an earlier ask called that path.
    state.import_into(lent(&dir), "trip".into()).await.unwrap();
    state.copies.take_the_ask().unwrap();
    let Some(TransferState::Over(told)) = state.transfer_status().await.map(|transfer| transfer.state) else {
        panic!("it is over")
    };
    assert_eq!(told.left_out[0].name, "a.txt");
}

/// **An app asks for a card about a drive in answer to the person and at no other time, once in a
/// call**, whichever of the three it is, and for a drive's own through a handle that writes the whole of
/// it. An ask that is refused queues nothing. An app that asks is told no more than that it was taken.
#[tokio::test]
async fn a_card_is_asked_for_in_answer_to_the_person_and_once_in_a_call() {
    use kotton_wire::runner::RunnerDriveCardAsk::{Add, NewDrive, Settings};
    let tree = notes_and_secrets();
    let mut state = over(&tree, "", approved(both("/")));
    let dir = the_one(&mut state).await;
    // What may ask for a copy is no word for a card.
    state.copies.may_be_asked_for = true;
    for refused in [state.ask_new_drive().await, state.ask_add_drive(9).await, state.ask_drive_settings(lent(&dir)).await] {
        let refused = refused.unwrap_err();
        assert!(refused.starts_with("permission denied: "), "{refused}");
    }
    assert_eq!(state.drive_cards.asked, None, "a refused ask was queued");

    state.drive_cards.may_be_asked_for = true;
    state.ask_new_drive().await.unwrap();
    state.ask_drive_settings(lent(&dir)).await.unwrap_err();
    state.ask_new_drive().await.unwrap_err();
    assert_eq!(state.drive_cards.asked.take(), Some(NewDrive));
    state.ask_drive_settings(lent(&dir)).await.unwrap();
    state.ask_new_drive().await.unwrap_err();
    assert_eq!(state.drive_cards.asked.take(), Some(Settings { drive: DRIVE }));
    state.ask_add_drive(9).await.unwrap();
    state.ask_new_drive().await.unwrap_err();
    assert_eq!(state.drive_cards.asked.take(), Some(Add { drive: 9 }));

    let reads = vec![CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::first(), "/")];
    for grants in [both("/notes"), reads] {
        let mut state = over(&tree, "", approved(grants));
        let dir = the_one(&mut state).await;
        state.drive_cards.may_be_asked_for = true;
        let refused = state.ask_drive_settings(lent(&dir)).await.unwrap_err();
        assert!(refused.starts_with("permission denied: "), "{refused}");
        assert_eq!(state.drive_cards.asked, None);
    }
}

/// What the daemon says waits is told as it said it, in answer to no press; one that says nothing
/// is told as none.
#[tokio::test]
async fn an_app_is_told_which_drives_wait_with_no_press() {
    let silent = notes_and_secrets();
    assert!(over(&silent, "", approved(both("/"))).available_drives().await.is_empty());
    let tree = Arc::new(Tree { kept_by: Some(RunnerKeeperKind::Host), ..Tree::default() });
    let told = over(&tree, "", approved(both("/"))).available_drives().await;
    let [one] = &told[..] else { panic!("{} drives", told.len()) };
    assert_eq!((one.drive, one.name.as_str(), one.keeper.as_deref()), (9, "drive 9", Some("laptop")));
    assert!(matches!(one.kept_by, KeeperKind::Host));
}

/// A file open outside at `path`, as the daemon tells of it.
fn outside(path: &str, state: RunnerOutsideState) -> RunnerOutsideFile {
    RunnerOutsideFile { drive: DRIVE, path: path.into(), state, saves: 0, kept_before: false, beside: None, trouble: None }
}

/// **An app asks for a file to be opened outside through a handle that writes, in answer to a click
/// or a key and at no other time**, once in a call, for a kind that is opened, and no ninth while
/// eight are open. It goes beside an ask for copies. An ask that is refused queues nothing.
#[tokio::test]
async fn a_file_is_asked_for_outside_in_answer_to_the_person_and_once_in_a_call() {
    let tree = notes_and_secrets();
    let mut state = over(&tree, "", approved(both("/notes")));
    let dir = the_one(&mut state).await;
    let refused = state.open_outside(lent(&dir), "ok.txt".into()).await.unwrap_err();
    assert!(refused.starts_with("permission denied: "), "{refused}");
    state.copies.may_be_asked_for = true;
    for name in ["", "trip", "run.exe", "page.html"] {
        let refused = state.open_outside(lent(&dir), name.into()).await.unwrap_err();
        assert!(refused.contains("this kind of file"), "{refused}");
    }
    let eight: Vec<_> = (0..OUTSIDE_OPEN_MAX).map(|n| outside(&format!("/notes/{n}.txt"), RunnerOutsideState::Open)).collect();
    *tree.outside.lock().unwrap() = eight;
    let refused = state.open_outside(lent(&dir), "ok.txt".into()).await.unwrap_err();
    assert!(refused.starts_with("over the limit: "), "{refused}");
    tree.outside.lock().unwrap()[0].state = RunnerOutsideState::NotRemoved;
    let refused = state.open_outside(lent(&dir), "trip/../1.txt".into()).await.unwrap_err();
    assert!(refused.contains("open outside already"), "{refused}");
    assert!(state.outside.take_the_ask().is_none(), "a refused ask was queued");

    for (name, path) in [("ok.txt", "/notes/ok.txt"), ("../secrets/key.pdf", "/notes/secrets/key.pdf")] {
        state.open_outside(lent(&dir), name.into()).await.unwrap();
        state.open_outside(lent(&dir), "other.txt".into()).await.unwrap_err();
        state.export_copy(lent(&dir), vec!["ok.txt".into()]).await.unwrap();
        assert_eq!(state.outside.take_the_ask(), Some(RunnerOutsideAsk { drive: DRIVE, path: path.into() }));
        assert!(state.outside.take_the_ask().is_none(), "one ask went twice");
        state.copies.take_the_ask().expect("the copies are asked for beside it");
    }

    let mut state = over(&tree, "", approved(vec![CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::first(), "/notes")]));
    let dir = the_one(&mut state).await;
    state.copies.may_be_asked_for = true;
    for refused in [state.open_outside(lent(&dir), "ok.txt".into()).await, state.close_outside(lent(&dir), "1.txt".into()).await] {
        assert!(refused.unwrap_err().starts_with("permission denied: "));
    }
    assert!(state.outside.take_the_ask().is_none());
}

/// A file open outside is told by the name the app asked for it by, for as long as the daemon tells of
/// it, and closed by any name that is it. Neither says where the app's folder is.
#[tokio::test]
async fn a_file_open_outside_is_named_as_the_app_named_it() {
    let tree = notes_and_secrets();
    let mut state = over(&tree, "", approved(both("/notes")));
    let dir = the_one(&mut state).await;
    assert!(state.outside_status(lent(&dir)).await.is_empty());
    state.copies.may_be_asked_for = true;
    for (name, path) in [("./trip/a.txt", "/notes/trip/a.txt"), ("ok.txt", "/notes/ok.txt")] {
        state.open_outside(lent(&dir), name.into()).await.unwrap();
        state.outside.take_the_ask().unwrap();
        tree.outside.lock().unwrap().push(outside(path, RunnerOutsideState::Open));
    }
    {
        let mut files = tree.outside.lock().unwrap();
        (files[1].saves, files[1].kept_before) = (2, true);
        (files[1].beside, files[1].trouble) = (Some("ok (2).txt".into()), Some("it changed".into()));
    }
    let told = state.outside_status(lent(&dir)).await;
    let named: Vec<_> = told.iter().map(|file| (file.path.as_str(), file.state)).collect();
    assert_eq!(named, [("./trip/a.txt", OutsideState::Open), ("ok.txt", OutsideState::Open)]);
    assert_eq!((told[1].saves, told[1].kept_before), (2, true));
    assert_eq!((told[1].beside.as_deref(), told[1].trouble.as_deref()), (Some("ok (2).txt"), Some("it changed")));

    state.copies.may_be_asked_for = false;
    state.close_outside(lent(&dir), "trip/a.txt".into()).await.unwrap();
    assert_eq!(state.close_outside(lent(&dir), "trip/a.txt".into()).await, Err("not open outside".into()));
    let again = the_one(&mut state).await;
    let told = state.outside_status(again).await;
    assert_eq!((told[0].path.as_str(), told[0].state), ("./trip/a.txt", OutsideState::Closed), "one grant is one directory");
}

/// **That an open was cut short is told once, to the app**, by whichever of its directories it asks.
#[tokio::test]
async fn an_open_cut_short_is_told_once_through_any_directory() {
    let tree = notes_and_secrets();
    let mut state = over(&tree, "", approved([both("/notes"), both("/work")].concat()));
    let dirs = state.preopens().await.unwrap();
    assert!(!state.outside_cut_short(lent(&dirs[0])).await);
    *tree.cut_short.lock().unwrap() = true;
    assert!(state.outside_cut_short(lent(&dirs[1])).await);
    for dir in &dirs {
        assert!(!state.outside_cut_short(lent(dir)).await);
    }
}

/// **Each directory tells of the files asked for through it and of no other**, so two that each hold
/// an `a.txt` are not mixed up. Where one is inside the other, the file is told by the one it was
/// asked through. The eight that may be open are the app's, through all of them.
#[tokio::test]
async fn a_file_open_outside_is_told_by_the_directory_it_was_asked_through() {
    let tree = Tree::holding(&[("/notes/a.txt", "one"), ("/notes/trip/a.txt", "two"), ("/work/a.txt", "three")]);
    let grants = ["/notes", "/notes/trip", "/work", "/work/a.txt"].map(both).concat();
    let mut state = over(&tree, "", approved(grants));
    let dirs = state.preopens().await.unwrap();
    let at = |root: &str, only: Option<&str>| {
        let is = (root.to_string(), only.map(str::to_string));
        dirs.iter().find(|dir| rooted(&state, dir) == is).map(lent).expect("it was granted")
    };
    let (notes, trip, work, file) = (at("/notes", None), at("/notes/trip", None), at("/work", None), at("/work", Some("a.txt")));
    state.copies.may_be_asked_for = true;
    for (dir, name, path, now) in [
        (&notes, "a.txt", "/notes/a.txt", RunnerOutsideState::Open),
        (&notes, "trip/a.txt", "/notes/trip/a.txt", RunnerOutsideState::NotOpened),
        (&work, "a.txt", "/work/a.txt", RunnerOutsideState::Asking),
    ] {
        state.open_outside(lent(dir), name.into()).await.unwrap();
        state.outside.take_the_ask().unwrap();
        tree.outside.lock().unwrap().push(outside(path, now));
    }
    let mut told = Vec::new();
    for dir in [&notes, &trip, &work, &file] {
        let files = state.outside_status(lent(dir)).await;
        told.push(files.into_iter().map(|file| (file.path, file.state)).collect::<Vec<_>>());
    }
    let row = |name: &str, state| (name.to_string(), state);
    assert_eq!(
        told,
        [
            vec![row("a.txt", OutsideState::Open), row("trip/a.txt", OutsideState::NotOpened)],
            vec![],
            vec![row("a.txt", OutsideState::Asking)],
            vec![],
        ]
    );
    // One that was not opened is asked for again through the other, which then tells of it.
    state.open_outside(lent(&trip), "a.txt".into()).await.unwrap();
    state.outside.take_the_ask().unwrap();
    let told: Vec<_> = state.outside_status(trip).await.into_iter().map(|file| file.path).collect();
    assert_eq!(told, ["a.txt"]);
    assert_eq!(state.outside_status(notes).await.len(), 1);

    let more = (2..OUTSIDE_OPEN_MAX).map(|n| outside(&format!("/work/{n}.txt"), RunnerOutsideState::Open));
    tree.outside.lock().unwrap().extend(more);
    let refused = state.open_outside(work, "other.txt".into()).await.unwrap_err();
    assert!(refused.starts_with("over the limit: "), "{refused}");
}

/// **A name resolves beneath the handle it was asked through and nowhere else.** A name
/// that climbs, by `..`, from the root, or by the backslash the store reads as a
/// separator, is a name beneath the handle: every verb asks the daemon there, and the file
/// beside the handle's root is not reached.
#[tokio::test]
async fn a_name_resolves_beneath_its_handle_and_nowhere_else() {
    for (name, beneath) in [
        ("../secrets/key.pem", "secrets/key.pem"),
        ("../../secrets/key.pem", "secrets/key.pem"),
        ("./../secrets/key.pem", "secrets/key.pem"),
        ("/secrets/key.pem", "secrets/key.pem"),
        ("..\\secrets\\key.pem", "secrets/key.pem"),
        ("trip\\..\\..\\secrets\\key.pem", "secrets/key.pem"),
        ("trip/../../notes/../secrets/key.pem", "secrets/key.pem"),
        ("ok.txt", "ok.txt"),
    ] {
        let tree = notes_and_secrets();
        let mut state = over(&tree, "", approved(both("/notes")));
        let dir = the_one(&mut state).await;
        tree.asked.lock().unwrap().clear();

        let read = state.read(lent(&dir), name.into(), 0, 99).await;
        assert_ne!(
            read.as_deref(),
            Ok(b"TOP SECRET".as_slice()),
            "{name} left its handle"
        );
        let _ = state.list_entries(lent(&dir), name.into(), None, 9).await;
        let _ = state.create_dir(lent(&dir), name.into()).await;
        let _ = state
            .write(lent(&dir), name.into(), b"overwritten".to_vec())
            .await;
        let _ = state
            .replace_file(lent(&dir), name.into(), b"overwritten".to_vec())
            .await;
        let _ = state.delete_file(lent(&dir), name.into()).await;
        let _ = state.delete_dir(lent(&dir), name.into()).await;
        let _ = state.rename(lent(&dir), name.into(), "other".into()).await;

        let at = format!("/notes/{beneath}");
        let expected = [
            "read",
            "list",
            "create-dir",
            "write",
            "replace",
            "delete",
            "delete-dir",
            "rename",
        ]
        .map(|verb| format!("{verb} {at}"));
        assert_eq!(*tree.asked.lock().unwrap(), expected, "{name}");
        assert_eq!(
            tree.files.lock().unwrap()["/secrets/key.pem"],
            b"TOP SECRET",
            "{name}"
        );
    }
}

/// The same for a handle on the whole tree, whose root is itself where a climb ends.
#[tokio::test]
async fn a_handle_on_the_whole_tree_resolves_from_its_root() {
    let tree = notes_and_secrets();
    let mut state = over(&tree, "", approved(both("/")));
    let dir = the_one(&mut state).await;
    assert_eq!(
        state
            .read(lent(&dir), "../../notes/ok.txt".into(), 0, 99)
            .await
            .unwrap(),
        b"in the grant"
    );
    let top = state
        .list_entries(lent(&dir), "".into(), None, 9)
        .await
        .unwrap();
    assert_eq!(
        top.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
        ["notes", "secrets"]
    );
}

/// Nothing granted is no handle, and so is no person to hold files for, and so is a grant
/// that does not hold.
#[tokio::test]
async fn without_a_grant_that_holds_there_is_no_handle() {
    let tree = notes_and_secrets();
    let asks = "[capabilities]\n\"files.read\" = [\"/notes\"]\n";
    assert!(over(&tree, asks, Grants::default())
        .preopens()
        .await
        .unwrap()
        .is_empty());

    let mut for_nobody = AppState::new(&manifest(asks), approved(both("/notes")).given, Ports::default());
    assert!(for_nobody.preopens().await.unwrap().is_empty());

    // Approved once and held no more: the interface is there, and nothing behind it.
    let taken_back = Grants { drives: vec![], ..approved(both("/notes")) };
    assert!(over(&tree, asks, taken_back).preopens().await.unwrap().is_empty());
    assert!(
        tree.asked.lock().unwrap().is_empty(),
        "the store was asked about a path nobody granted"
    );
}

/// A handle that may not write refuses every verb that would, before the daemon is asked.
#[tokio::test]
async fn a_read_only_handle_asks_for_no_change() {
    let tree = notes_and_secrets();
    let mut state = over(
        &tree,
        "",
        approved(vec![vfs(CapabilityKind::Read, "/notes")]),
    );
    let dir = the_one(&mut state).await;
    assert!(!state.writable(lent(&dir)).await);
    tree.asked.lock().unwrap().clear();
    let refusals = [
        state
            .write(lent(&dir), "new.txt".into(), b"x".to_vec())
            .await,
        state.create_dir(lent(&dir), "trip".into()).await,
        state.delete_file(lent(&dir), "ok.txt".into()).await,
        state
            .replace_file(lent(&dir), "ok.txt".into(), b"x".to_vec())
            .await,
        state.delete_dir(lent(&dir), "trip".into()).await,
        state.rename(lent(&dir), "ok.txt".into(), "other.txt".into()).await,
    ];
    for refusal in refusals {
        assert!(refusal.unwrap_err().starts_with("permission denied"));
    }
    assert!(tree.asked.lock().unwrap().is_empty());
}

/// A file the person handed over is one name. Its neighbours are not nameable, its folder
/// is not listed, and that stays so when a folder takes the file's place.
#[tokio::test]
async fn a_handle_on_one_file_reaches_that_file_alone() {
    let tree = Tree::holding(&[
        ("/photos/trip.md", "the one picked"),
        ("/photos/receipts.md", "not this"),
    ]);
    let mut state = over(&tree, "", approved(both("/photos/trip.md")));
    let dir = the_one(&mut state).await;
    assert_eq!(
        rooted(&state, &dir),
        ("/photos".into(), Some("trip.md".into()))
    );
    assert_eq!(
        state
            .read(lent(&dir), "./trip.md".into(), 0, 99)
            .await
            .unwrap(),
        b"the one picked"
    );
    state
        .write(lent(&dir), "trip.md".into(), b"edited".to_vec())
        .await
        .unwrap();
    for beside in ["receipts.md", "", ".", "trip.md/x", "../photos/receipts.md"] {
        assert!(
            state.read(lent(&dir), beside.into(), 0, 99).await.is_err(),
            "{beside}"
        );
        assert!(
            state
                .write(lent(&dir), beside.into(), b"x".to_vec())
                .await
                .is_err(),
            "{beside}"
        );
    }
    tree.files.lock().unwrap().remove("/photos/trip.md");
    tree.files.lock().unwrap().insert(
        "/photos/trip.md/inside.md".into(),
        b"never handed over".to_vec(),
    );
    for name in ["", "trip.md"] {
        assert!(
            state
                .list_entries(lent(&dir), name.into(), None, 9)
                .await
                .is_err(),
            "{name}"
        );
        let why = state.delete_dir(lent(&dir), name.into()).await.unwrap_err();
        assert!(why.starts_with("permission denied"), "{name}: {why}");
        let why = state.rename(lent(&dir), name.into(), "other.md".into()).await.unwrap_err();
        assert!(why.starts_with("permission denied"), "{name}: {why}");
    }
    assert_eq!(
        tree.files.lock().unwrap()["/photos/receipts.md"],
        b"not this"
    );
}

/// The handed file comes first, under its own name, and what the app was already granted
/// is there after it.
#[tokio::test]
async fn the_file_an_app_was_opened_on_is_its_first_handle() {
    let tree = Tree::holding(&[("/photos/trip.md", "picked"), ("/documents/a.md", "a")]);
    let mut grants = both("/documents");
    grants.extend(both("/photos/trip.md"));
    let asks =
        "[capabilities]\n\"files.read\" = [\"/documents\"]\n\"files.write\" = [\"/documents\"]\n";
    let mut state = over(&tree, asks, approved(grants));
    let handles = state.preopens().await.unwrap();
    let at: Vec<_> = handles.iter().map(|h| rooted(&state, h)).collect();
    assert_eq!(
        at,
        [
            ("/photos".into(), Some("trip.md".into())),
            ("/documents".into(), None)
        ]
    );
    assert_eq!(state.label(lent(&handles[0])).await, "trip.md");
}

/// A listed name can be passed straight back, and each fact is in its own field.
#[tokio::test]
async fn a_listing_names_each_child_by_its_path_under_the_handle() {
    let tree = Tree::holding(&[("/notes/ok.txt", "12345678"), ("/notes/trip/day/1.md", "x")]);
    let mut state = over(&tree, "", approved(both("/notes")));
    let dir = the_one(&mut state).await;
    let entries = |listed: Vec<super::kotton::app::files::DirEntry>| {
        listed
            .into_iter()
            .map(|e| (e.name, e.is_dir, e.size, e.modified))
            .collect::<Vec<_>>()
    };
    let top = entries(
        state
            .list_entries(lent(&dir), "/".into(), None, 9)
            .await
            .unwrap(),
    );
    let file = ("ok.txt".to_string(), false, 8, Some(1_700_000_000));
    assert_eq!(top, [file, ("trip".into(), true, 0, None)]);
    let trip = entries(
        state
            .list_entries(lent(&dir), "trip".into(), None, 9)
            .await
            .unwrap(),
    );
    assert_eq!(trip, [("trip/day".into(), true, 0, None)]);
    assert_eq!(
        state
            .read(lent(&dir), "trip/day/1.md".into(), 0, 99)
            .await
            .unwrap(),
        b"x"
    );
}

/// **What an app asks of one call is refused past its cap, by name, and the daemon is not
/// asked.** At the cap it is asked.
#[tokio::test]
async fn a_files_call_over_a_cap_is_refused_by_name_and_not_asked() {
    let tree = notes_and_secrets();
    let mut state = over(&tree, "", approved(both("/notes")));
    let dir = the_one(&mut state).await;
    tree.asked.lock().unwrap().clear();

    let named = |refusal: String, cap: usize| {
        assert!(
            refusal.starts_with("over the limit: ") && refusal.contains(&cap.to_string()),
            "{refusal}"
        );
    };
    let most = READ_MAX as u32;
    let ok = || "ok.txt".to_string();
    let read = state.read(lent(&dir), ok(), 0, most + 1).await;
    named(read.unwrap_err(), READ_MAX);
    for limit in [0, LISTING_MAX + 1] {
        let listed = state.list_entries(lent(&dir), "".into(), None, limit).await;
        named(listed.err().unwrap(), LISTING_MAX as usize);
    }
    let long = || "a".repeat(PATH_MAX + 1);
    let on = || lent(&dir);
    named(state.read(on(), long(), 0, 1).await.unwrap_err(), PATH_MAX);
    named(
        state.write(on(), long(), vec![]).await.unwrap_err(),
        PATH_MAX,
    );
    named(state.delete_file(on(), long()).await.unwrap_err(), PATH_MAX);
    named(state.create_dir(on(), long()).await.unwrap_err(), PATH_MAX);
    named(state.delete_dir(on(), long()).await.unwrap_err(), PATH_MAX);
    named(state.rename(on(), long(), ok()).await.unwrap_err(), PATH_MAX);
    let replaced = state.replace_file(on(), long(), vec![]).await;
    named(replaced.unwrap_err(), PATH_MAX);
    for (path, after) in [(long(), None), (String::new(), Some(long()))] {
        let listed = state.list_entries(on(), path, after, 1).await;
        named(listed.err().unwrap(), PATH_MAX);
    }
    assert!(tree.asked.lock().unwrap().is_empty());

    state.read(on(), ok(), 0, most).await.unwrap();
    state
        .list_entries(on(), "".into(), None, LISTING_MAX)
        .await
        .unwrap();
    let longest = "a".repeat(PATH_MAX);
    state.write(on(), longest, vec![]).await.unwrap();
    assert_eq!(tree.asked.lock().unwrap().len(), 3);
}

/// **A folder is deleted with what is in it, and the folder a handle is on is not**, by any
/// of its spellings.
#[tokio::test]
async fn a_folder_is_deleted_and_the_root_of_a_handle_is_not() {
    let kept = ("/notes/trip-2.md", "beside it");
    let inside = [("/notes/trip/1.md", "a"), ("/notes/trip/day/2.md", "b")];
    let tree = Tree::holding(&[kept, inside[0], inside[1]]);
    for granted in ["/notes", "/"] {
        let mut state = over(&tree, "", approved(both(granted)));
        let dir = the_one(&mut state).await;
        tree.asked.lock().unwrap().clear();
        for root in ["", "/", ".", "..", "trip/.."] {
            let why = state.delete_dir(lent(&dir), root.into()).await.unwrap_err();
            assert!(why.starts_with("permission denied"), "{root}: {why}");
        }
        assert!(tree.asked.lock().unwrap().is_empty());
    }
    let mut state = over(&tree, "", approved(both("/notes")));
    let dir = the_one(&mut state).await;
    let trip = || "trip".to_string();
    state.delete_dir(lent(&dir), trip()).await.unwrap();
    assert_eq!(tree.paths(), [kept.0]);
    let again = state.delete_dir(lent(&dir), trip()).await;
    assert_eq!(again, Err("not found".into()));
}

/// **A file or a folder is renamed in the folder it is in**, and what a handle is on is not, by any of
/// its spellings. A name that is not one name is refused here, and the answers the contract promises
/// come as they are.
#[tokio::test]
async fn a_thing_is_renamed_in_its_folder_and_the_root_of_a_handle_is_not() {
    let tree = Tree::holding(&[("/notes/trip/1.md", "a"), ("/notes/trip/day/2.md", "b"), ("/notes/open.md", "o")]);
    let mut state = over(&tree, "", approved(both("/notes")));
    let dir = the_one(&mut state).await;
    tree.asked.lock().unwrap().clear();
    let longest = "a".repeat(PATH_MAX - "trip/".len());
    let over_long = format!("{longest}a");
    let refused = [("", "x"), ("/", "x"), (".", "x"), ("..", "x"), ("trip/..", "x")];
    let not_names = ["", ".", "..", "/", "a/b", "../secrets", "a\\b", &over_long].map(|name| ("trip/1.md", name));
    for (path, name) in refused.into_iter().chain(not_names) {
        let why = state.rename(lent(&dir), path.into(), name.into()).await.unwrap_err();
        assert!(why.starts_with("permission denied: "), "{path} {name:.9}: {why}");
        assert!(!why.contains("/notes"), "{why}");
    }
    assert!(tree.asked.lock().unwrap().is_empty(), "the daemon was asked");

    let mut rename = async |path: &str, name: &str| state.rename(lent(&dir), path.into(), name.into()).await;
    rename("trip/1.md", &longest).await.unwrap();
    rename(&format!("trip/{longest}"), "one.md").await.unwrap();
    rename("trip", "tour").await.unwrap();
    assert_eq!(tree.paths(), ["/notes/open.md", "/notes/tour/day/2.md", "/notes/tour/one.md"]);
    assert_eq!(rename("trip", "tour").await, Err("not found".into()));
    assert_eq!(rename("tour", "open.md").await, Err("already exists".into()));
    assert!(rename("open.md", "shut.md").await.unwrap_err().starts_with("permission denied: "));
    assert_eq!(rename("tour", "long").await, Err(kotton_wire::runner::PATHS_TOO_LONG.into()));
}

fn back(id: &str, other_name: Option<&str>) -> PutBackAsk {
    PutBackAsk { id: id.into(), other_name: other_name.map(Into::into) }
}

/// **What was deleted is answered to a handle on the whole of a drive, and to no other.** Every other is refused in the same words whether or not anything was deleted, and
/// whatever it asks, and the daemon is not asked.
#[tokio::test]
async fn only_a_handle_on_the_whole_tree_reaches_what_was_deleted() {
    let on_one_file = both("/one.md");
    for grants in [
        both("/notes"),
        on_one_file,
        vec![vfs(CapabilityKind::Write, "/")],
    ] {
        let mut told = Vec::new();
        for deleted in [vec![], vec![("del-1".to_string(), "notes/a.md".to_string())]] {
            let tree = Tree::holding(&[("/one.md", "x"), ("/notes/ok.txt", "x")]);
            *tree.deleted.lock().unwrap() = deleted.clone();
            let mut state = over(&tree, "", approved(grants.clone()));
            let dir = the_one(&mut state).await;
            tree.asked.lock().unwrap().clear();
            let on = || lent(&dir);
            let mut whys = Vec::new();
            for (after, limit) in [(None, 9), (Some("del-1".into()), 9), (None, 0)] {
                let listed = state.list_deleted(on(), after, limit).await;
                whys.push(listed.err().unwrap());
            }
            for id in ["del-1", "del-2"] {
                for other in [None, Some("b.md"), Some("../b.md")] {
                    whys.push(state.put_back(on(), vec![back(id, other)]).await.unwrap_err());
                }
                whys.push(state.delete_now(on(), vec![id.into()]).await.unwrap_err());
            }
            whys.push(state.put_back(on(), vec![]).await.unwrap_err());
            let many = vec![String::new(); LISTING_MAX as usize + 1];
            whys.push(state.delete_now(on(), many).await.unwrap_err());
            assert!(tree.asked.lock().unwrap().is_empty(), "{grants:?}");
            assert_eq!(*tree.deleted.lock().unwrap(), deleted);
            whys.dedup();
            assert_eq!(whys.len(), 2, "one for the list and one for a change: {whys:?}");
            assert!(whys.iter().all(|why| why.starts_with("permission denied")), "{whys:?}");
            told.extend(whys);
        }
        assert_eq!(told[..2], told[2..]);
    }
}

/// **A handle that only reads the whole tree lists what was deleted, and changes none of it.**
#[tokio::test]
async fn a_handle_that_reads_the_whole_tree_lists_what_was_deleted_and_no_more() {
    let tree = notes_and_secrets();
    *tree.deleted.lock().unwrap() = vec![("1".into(), "a.md".into())];
    let mut state = over(&tree, "", approved(vec![vfs(CapabilityKind::Read, "/")]));
    let dir = the_one(&mut state).await;
    let listed = state.list_deleted(lent(&dir), None, 9).await.unwrap();
    assert_eq!(listed[0].name, "a.md");
    tree.asked.lock().unwrap().clear();
    let back = state.put_back(lent(&dir), vec![back("1", None)]).await;
    let gone = state.delete_now(lent(&dir), vec!["1".into()]).await;
    for refusal in [back.map(|_| ()), gone] {
        assert!(refusal.unwrap_err().starts_with("permission denied"));
    }
    assert!(tree.asked.lock().unwrap().is_empty());
}

/// A handle on the whole tree and one on a folder are two, and only the first reaches what
/// was deleted.
#[tokio::test]
async fn a_folders_handle_beside_the_whole_trees_reaches_no_more() {
    let tree = notes_and_secrets();
    let mut grants = both("/notes");
    grants.extend(both("/"));
    let mut state = over(&tree, "", approved(grants));
    let handles = state.preopens().await.unwrap();
    assert_eq!(handles.len(), 2);
    for handle in &handles {
        let whole = rooted(&state, handle).0 == "/";
        let listed = state.list_deleted(lent(handle), None, 9).await;
        assert_eq!(listed.is_ok(), whole);
    }
}

/// **What was deleted is listed a page at a time, newest first, each file once, and a short
/// list is the last**, though the daemon stops a page short. A page after a file that is no
/// longer kept says that it is not found.
#[tokio::test]
async fn what_was_deleted_is_listed_a_page_at_a_time() {
    for page in [None, Some(1), Some(2)] {
        let mut tree = Tree::holding(&[]);
        Arc::get_mut(&mut tree).unwrap().page = page;
        let ids = ["e", "d", "c", "b", "a"].map(String::from);
        *tree.deleted.lock().unwrap() =
            ids.iter().map(|id| (id.clone(), format!("trip/{id}.md"))).collect();
        let mut state = over(&tree, "", approved(both("/")));
        let dir = the_one(&mut state).await;
        let first = state.list_deleted(lent(&dir), None, 3).await.unwrap();
        let after = first.last().map(|file| file.id.clone());
        let rest = state.list_deleted(lent(&dir), after, 3).await.unwrap();
        assert_eq!((first.len(), rest.len()), (3, 2), "{page:?}");
        assert_eq!(first[0].name, "trip/e.md");
        assert_eq!((first[0].size, first[0].deleted, first[0].expires), (3, 1_700_000_000, 1_702_592_000));
        let whole: Vec<_> = first.into_iter().chain(rest).map(|file| file.id).collect();
        assert_eq!(whole, ids, "{page:?}");

        let gone = state.list_deleted(lent(&dir), Some("f".into()), 3).await;
        assert_eq!(gone.err().unwrap(), "not found");
        for limit in [0, LISTING_MAX + 1] {
            let why = state.list_deleted(lent(&dir), None, limit).await;
            assert_eq!(why.err().unwrap(), limits::over_listing());
        }
    }
}

/// **A deleted file is put back at its place, or beside what is now there under another name,
/// and never over it.** One that cannot be is left and answered, and the rest go back. The other
/// name is one name, so it does not leave the folder.
#[tokio::test]
async fn a_deleted_file_is_put_back_at_its_place_or_beside_what_is_there() {
    let tree = Tree::holding(&[("/trip/a.md", "written since")]);
    *tree.deleted.lock().unwrap() =
        [("1", "trip/a.md"), ("2", "b.md"), ("3", "c.md")].map(|(id, n)| (id.into(), n.into())).into();
    let mut state = over(&tree, "", approved(both("/")));
    let dir = the_one(&mut state).await;
    let on = || lent(&dir);

    // One name that is refused, or more asks than the cap, and nothing is asked of the daemon.
    tree.asked.lock().unwrap().clear();
    for name in ["", ".", "..", "/a", "a/", "../a.md", "x/a.md", "..\\a.md", "x\\a.md"] {
        let why = state.put_back(on(), vec![back("2", None), back("1", Some(name))]).await;
        assert_eq!(why, Err("'other-name' is not one name in a folder".into()), "{name}");
    }
    let long = "a".repeat(PATH_MAX + 1);
    let why = state.put_back(on(), vec![back("1", Some(&long))]).await;
    assert_eq!(why, Err(limits::over_path()));
    let many = LISTING_MAX as usize + 1;
    let why = state.put_back(on(), (0..many).map(|_| back("1", None)).collect()).await;
    assert_eq!(why, Err(limits::over_ids()));
    let why = state.delete_now(on(), vec!["1".to_string(); many]).await;
    assert_eq!(why, Err(limits::over_ids()));
    assert!(tree.asked.lock().unwrap().is_empty());

    let asks = vec![back("9", None), back("1", None), back("2", None), back("3", Some("b.md"))];
    assert_eq!(state.put_back(on(), asks).await, Ok(vec!["9".into(), "1".into(), "3".into()]));
    assert_eq!(tree.paths(), ["/b.md", "/trip/a.md"]);
    let asks = vec![back("1", Some("a 2.md")), back("3", None)];
    assert_eq!(state.put_back(on(), asks).await, Ok(vec![]));
    assert_eq!(state.put_back(on(), vec![]).await, Ok(vec![]));
    assert_eq!(tree.paths(), ["/b.md", "/c.md", "/trip/a 2.md", "/trip/a.md"]);
    assert_eq!(tree.files.lock().unwrap()["/trip/a.md"], b"written since");
}

/// **A file is deleted for good by its id, and one no longer kept is passed over.**
#[tokio::test]
async fn deleting_for_good_twice_is_not_an_error() {
    let tree = Tree::holding(&[]);
    *tree.deleted.lock().unwrap() = ["4", "5", "6"].map(|id| (id.into(), id.into())).into();
    let mut state = over(&tree, "", approved(both("/")));
    let dir = the_one(&mut state).await;
    state.delete_now(lent(&dir), vec![]).await.unwrap();
    for _ in 0..2 {
        state.delete_now(lent(&dir), vec!["4".into(), "9".into(), "5".into()]).await.unwrap();
        assert_eq!(*tree.deleted.lock().unwrap(), [("6".into(), "6".into())]);
    }
}

/// A range is the bytes asked for: fewer at the end of the file, and none past it.
#[tokio::test]
async fn a_file_is_read_a_range_at_a_time() {
    let tree = Tree::holding(&[("/notes/ok.txt", "0123456789")]);
    let mut state = over(&tree, "", approved(both("/notes")));
    let dir = the_one(&mut state).await;
    for (offset, length, bytes) in [
        (0, 4, "0123"),
        (4, 4, "4567"),
        (8, 4, "89"),
        (10, 4, ""),
        (11, 4, ""),
        (4, 0, ""),
    ] {
        let read = state
            .read(lent(&dir), "ok.txt".into(), offset, length)
            .await;
        assert_eq!(read.unwrap(), bytes.as_bytes(), "{length} from {offset}");
    }
}

/// **A folder of more than one page lists whole, in order, each entry once, and a short list
/// is the last**, though the daemon stops a page short of what it was asked for.
#[tokio::test]
async fn a_folder_is_listed_a_page_at_a_time() {
    // `trip-1` is before `trip/`, and after `trip` as a name.
    let files = ["a", "b", "c", "trip-1", "trip/x", "z"].map(|f| format!("/notes/in/{f}"));
    let files: Vec<_> = files.iter().map(|f| (f.as_str(), "x")).collect();
    for page in [None, Some(1), Some(2)] {
        let mut tree = Tree::holding(&files);
        Arc::get_mut(&mut tree).unwrap().page = page;
        let mut state = over(&tree, "", approved(both("/notes")));
        let dir = the_one(&mut state).await;
        let mut whole = Vec::new();
        let mut pages = Vec::new();
        loop {
            let after = whole.last().cloned();
            let listed = state.list_entries(lent(&dir), "in".into(), after, 4).await;
            let listed = listed.unwrap();
            pages.push(listed.len());
            whole.extend(listed.into_iter().map(|e| e.name));
            if pages.last() < Some(&4) {
                break;
            }
        }
        let expected = ["in/a", "in/b", "in/c", "in/trip", "in/trip-1", "in/z"];
        assert_eq!(whole, expected, "{page:?}");
        assert_eq!(pages, [4, 2], "{page:?}");

        // A name is one this folder's listing gave.
        let elsewhere = Some("out/a".to_string());
        let listed = state
            .list_entries(lent(&dir), "in".into(), elsewhere, 4)
            .await;
        assert!(listed.is_err());
    }
}

/// **A name of the longest a path may be is paged past in any folder**: `after` is measured
/// as the daemon measures it, by the child's own name, and one byte more is refused.
#[tokio::test]
async fn the_longest_name_is_paged_past_in_a_nested_folder() {
    let longest = "a".repeat(PATH_MAX);
    let files = [format!("/notes/in/{longest}"), "/notes/in/b".into()];
    let files: Vec<_> = files.iter().map(|f| (f.as_str(), "x")).collect();
    let mut state = over(&Tree::holding(&files), "", approved(both("/notes")));
    let dir = the_one(&mut state).await;
    let mut after = None;
    for name in [format!("in/{longest}"), "in/b".into()] {
        let page = state.list_entries(lent(&dir), "in".into(), after, 1).await;
        let page: Vec<_> = page.unwrap().into_iter().map(|e| e.name).collect();
        assert_eq!(page, [name]);
        after = page.into_iter().next();
    }
    let longer = Some(format!("in/{longest}a"));
    let listed = state.list_entries(lent(&dir), "in".into(), longer, 1).await;
    assert_eq!(listed.err().unwrap(), limits::over_path());
}

/// An app that holds a handle on `/notes` over `port`, which answers every call alike.
fn holding_a_handle(port: Arc<dyn FilePort>) -> (AppState, Resource<DirHandle>) {
    let mut state = AppState::new(&manifest(""), RunnerGiven::default(), Ports::default());
    let handle = state.hand_over(vec![DirHandle::on(port, DRIVE, "/notes")]).unwrap().remove(0);
    (state, handle)
}

/// **The daemon's refusal past a bound reaches the app as it came**, and only words that
/// start as the contract says one does, up to a length.
#[tokio::test]
async fn a_refusal_of_the_daemons_past_a_bound_is_told_to_the_app() {
    let bound = "over the limit: a path may be 4096 bytes".to_string();
    let filled = |bytes: usize| format!("{bound:a<bytes$}");
    for (message, told) in [
        (bound.clone(), true),
        (filled(256), true),
        (filled(257), false),
        (format!("/clinic/2f9c: {bound}"), false),
        ("over the limit".into(), false),
    ] {
        let port = StdioFilePort::new(answering(RunnerHostReply::FileFailed {
            message: message.clone(),
        }));
        let (mut state, dir) = holding_a_handle(Arc::new(port));
        let why = state.read(lent(&dir), "a".into(), 0, 1).await.unwrap_err();
        let hidden = "files.read 'a': the host could not do this";
        assert_eq!(why, if told { message.as_str() } else { hidden });
    }
}

/// The names of one listing are held up to their cap, however many pages they came in.
#[tokio::test]
async fn the_names_of_one_listing_are_bounded() {
    let long = "a".repeat(READ_MAX / 2 - 1);
    let files = [1, 2, 3].map(|n| format!("/notes/{n}{long}"));
    let files: Vec<_> = files.iter().map(|f| (f.as_str(), "x")).collect();
    let mut tree = Tree::holding(&files);
    Arc::get_mut(&mut tree).unwrap().page = Some(1);
    let mut state = over(&tree, "", approved(both("/notes")));
    let dir = the_one(&mut state).await;
    let two = state.list_entries(lent(&dir), "".into(), None, 2).await;
    assert_eq!(two.unwrap().len(), 2);
    let three = state.list_entries(lent(&dir), "".into(), None, 3).await;
    let why = three.err().unwrap();
    assert!(
        why.starts_with("over the limit: ") && why.contains(&READ_MAX.to_string()),
        "{why}"
    );
}

/// A handle is called what the manifest calls its shape. Where the person put the
/// directory somewhere else, neither its name nor an error says where: the path a person
/// chose is a name two apps could join on.
#[tokio::test]
async fn no_answer_tells_an_app_the_path_its_handle_is_at() {
    let labelled = "[[capabilities]]\nid = \"docs\"\ntype = \"vfs-tree\"\naccess = [\"read\"]\n\
                    default = \"/documents\"\nlabel = \"Your documents\"\n";
    let flat = "[capabilities]\n\"files.read\" = [\"/documents\"]\n";
    let tree = Tree::holding(&[]);
    for (asks, granted, label) in [
        (labelled, "/documents", "Your documents"),
        (flat, "/documents", "vfs:0"),
        (labelled, "/clinic/2f9c", "Your files"),
    ] {
        let mut state = over(
            &tree,
            asks,
            approved(vec![vfs(CapabilityKind::Read, granted)]),
        );
        let dir = the_one(&mut state).await;
        assert_eq!(state.label(lent(&dir)).await, label);
        let missing = state
            .read(lent(&dir), "missing.md".into(), 0, 99)
            .await
            .unwrap_err();
        let read_only = state
            .write(lent(&dir), "new.md".into(), Vec::new())
            .await
            .unwrap_err();
        assert!(missing.contains("missing.md"), "{missing}");
        for said in [missing, read_only] {
            assert!(
                !said.contains(granted) && !said.contains("clinic"),
                "{said}"
            );
        }
    }
}

// ── Launching another app ────────────────────────────────────────────────────

/// A launch is queued as it was asked for while a grant to open apps holds, and refused with
/// nothing queued under none and once the grant has ended, though `interface apps` is there.
#[tokio::test]
async fn a_launch_is_queued_only_under_a_grant_that_holds() {
    let until = |until| RunnerGiven { apps: true, launches: Some(RunnerLaunches { until }), ..Default::default() };
    let asks = "[capabilities]\n\"apps.launch\" = []\n";
    for given in [RunnerGiven { apps: true, ..Default::default() }, until(Some(1))] {
        let mut state = AppState::new(&manifest(asks), given, Ports::default());
        let plain = state.launch("sh.kotton.files".into(), None).await;
        let with_args = state
            .launch_with_args("sh.kotton.files".into(), None, vec![])
            .await;
        assert!(plain.unwrap_err().contains("apps.launch"));
        assert!(with_args.unwrap_err().contains("apps.launch"));
        assert!(state.pending_launches.is_empty());
    }
    assert!(AppState::new(&manifest(asks), until(Some(i64::MAX)), Ports::default()).may_launch());

    let mut state = AppState::new(&manifest(asks), until(None), Ports::default());
    state
        .launch("sh.kotton.files".into(), Some("Files".into()))
        .await
        .unwrap();
    let args = vec![("path".to_string(), "notes/trip.md".to_string())];
    state
        .launch_with_args("sh.kotton.editor".into(), None, args.clone())
        .await
        .unwrap();
    let [first, second] = &state.pending_launches[..] else {
        panic!("two launches were asked for")
    };
    assert_eq!(
        (first.app_nsid.as_str(), first.name.as_deref()),
        ("sh.kotton.files", Some("Files"))
    );
    assert!(first.args.is_empty());
    assert_eq!(
        (second.app_nsid.as_str(), &second.args),
        ("sh.kotton.editor", &args)
    );
}

/// **The desk may ask that an app be opened by being the desk.** Its manifest asks for nothing,
/// it was granted nothing, and its launch is queued as it was asked for.
#[tokio::test]
async fn the_desk_launches_with_no_grant() {
    let mut state = AppState::new(&manifest(""), RunnerGiven::default(), a_desk());
    state.launch("sh.kotton.files".into(), None).await.unwrap();
    assert_eq!(state.pending_launches[0].app_nsid, "sh.kotton.files");
}

// ── Surfaces ─────────────────────────────────────────────────────────────────

/// A daemon that gives every surface asked for, and notes what was asked.
#[derive(Default)]
struct Glass {
    asked: Mutex<Vec<String>>,
}

impl Glass {
    fn note(&self, said: String) {
        self.asked.lock().unwrap().push(said);
    }
}

#[async_trait::async_trait]
impl SurfacePort for Glass {
    async fn create(
        &self,
        role: SurfaceRole,
        edge: Option<PanelEdge>,
        width: u32,
        height: u32,
    ) -> Result<SurfaceHandle, String> {
        self.note(format!("create {role:?} {edge:?} {width}x{height}"));
        Ok(SurfaceHandle::mint())
    }
    async fn close(&self, surface: SurfaceHandle) -> Result<(), String> {
        self.note(format!("close {surface}"));
        Ok(())
    }
    async fn resize(&self, surface: SurfaceHandle, width: u32, height: u32) -> Result<(), String> {
        self.note(format!("resize {surface} {width}x{height}"));
        Ok(())
    }
    async fn set_title(&self, surface: SurfaceHandle, title: String) -> Result<(), String> {
        self.note(format!("title {surface} {title}"));
        Ok(())
    }
    async fn windows(&self) -> Result<Vec<WindowView>, String> {
        Err("no list".into())
    }
    async fn raise_window(&self, window: u64) -> Result<(), String> {
        self.note(format!("raise {window}"));
        Ok(())
    }
}

fn drawing() -> (AppState, Arc<Glass>) {
    let glass = Arc::new(Glass::default());
    let ports = Ports {
        surfaces: Some(Arc::clone(&glass) as _),
        ..a_desk()
    };
    (
        AppState::new(&manifest(""), RunnerGiven::default(), ports),
        glass,
    )
}

/// The surface an app holds is lent back, not given again: a second entry would be a
/// surface it has never drawn on. One it does not hold is not lent.
#[tokio::test]
async fn a_held_surface_is_lent_back_and_keeps_its_ordinal() {
    let (mut state, _) = drawing();
    let (first, second) = (SurfaceHandle::mint(), SurfaceHandle::mint());
    for (handle, ordinal) in [(first, 0), (second, 1)] {
        let held = state.hold(handle).unwrap();
        assert_eq!(state.ordinal(held).await, ordinal);
    }
    let lent = state.lend(second).unwrap();
    assert_eq!(state.ordinal(lent).await, 1);
    assert!(state.lend(SurfaceHandle::mint()).is_none());
}

/// A surface the app let go or closed is not lent, and the next surface does not take its
/// ordinal: two surfaces under one number are one to an app that tells them by it.
#[tokio::test]
async fn a_surface_let_go_is_not_lent_and_its_ordinal_is_not_used_again() {
    let (mut state, _) = drawing();
    let handles = [(); 3].map(|()| SurfaceHandle::mint());
    let first = state.hold(handles[0]).unwrap();
    let second = state.hold(handles[1]).unwrap();
    HostSurface::drop(&mut state, second).await.unwrap();
    assert!(state.lend(handles[1]).is_none());
    let third = state.hold(handles[2]).unwrap();
    assert_eq!(state.ordinal(third).await, 2);
    state.close(first).await.unwrap();
    assert!(state.lend(handles[0]).is_none());
    assert!(state.lend(handles[2]).is_some());
}

/// Each verb is asked for the surface the app holds, by the handle the daemon gave it.
#[tokio::test]
async fn a_surface_verb_is_asked_for_the_surface_it_was_called_on() {
    use super::kotton::app::layer_surface::{Host as _, PanelEdge as Edge};
    let (mut state, glass) = drawing();
    let size = Size {
        width: 640,
        height: 30,
    };
    state
        .create_surface(super::kotton::app::surface::SurfaceRole::Window, size)
        .await
        .unwrap();
    state.create_background(size).await.unwrap();
    state.create_panel(Edge::Top, size).await.unwrap();
    assert_eq!(
        std::mem::take(&mut *glass.asked.lock().unwrap()),
        [
            "create Window None 640x30",
            "create Background None 640x30",
            "create Panel Some(Top) 640x30"
        ]
    );

    let handle = SurfaceHandle::mint();
    let rep = state.hold(handle).unwrap().rep();
    let held = || Resource::new_borrow(rep);
    state.request_size(held(), 5, 6).await.unwrap();
    state.set_title(held(), "Notes".into()).await.unwrap();
    state.raise(held()).await.unwrap();
    state.commit(held(), b"patch".to_vec()).await.unwrap();
    state.commit(held(), Vec::new()).await.unwrap();
    state.close(held()).await.unwrap();
    let asked = [
        format!("resize {handle} 5x6"),
        format!("title {handle} Notes"),
        format!("close {handle}"),
    ];
    assert_eq!(*glass.asked.lock().unwrap(), asked);
    assert_eq!(*state.pending_raises, [handle]);
    let [patch] = &state.pending_patches[..] else {
        panic!("an empty patch is no patch")
    };
    assert_eq!(
        (patch.surface, patch.patch.as_slice()),
        (handle, b"patch".as_slice())
    );
    // The contract has no error to give here, so a list that was not read is empty.
    assert!(state.list_windows().await.is_empty());
}

/// An event reaches the app on the surface it happened on, as the case the contract has
/// for it. One for a surface the app does not hold reaches it nowhere.
#[tokio::test]
async fn an_event_is_delivered_on_the_surface_it_happened_on() {
    let mut sandbox = load(&guest::app("", ""), Grants::default(), Ports::default())
        .await
        .unwrap();
    let launch = SurfaceHandle::mint();
    sandbox.on_launch(launch, vec![]).await.unwrap();
    let second = SurfaceHandle::mint();
    sandbox.store.data_mut().hold(second).unwrap();
    sandbox.take_patches();

    let key = || InputEventPayload::Key {
        key: "a".into(),
        pressed: true,
        shift: false,
        ctrl: false,
        alt: false,
    };
    let resize = InputEventPayload::Resize {
        width: 640,
        height: 480,
    };
    sandbox.on_input(second, key()).await.unwrap();
    sandbox.on_input(launch, resize).await.unwrap();
    sandbox
        .on_input(launch, InputEventPayload::CloseRequest)
        .await
        .unwrap();
    sandbox
        .on_input(SurfaceHandle::mint(), key())
        .await
        .unwrap();

    let told: Vec<_> = sandbox
        .take_patches()
        .into_iter()
        .map(|p| (p.surface, p.patch))
        .collect();
    // Each patch is which of its surfaces the app was told, and the case of `input-event`.
    assert_eq!(
        told,
        [
            (second, vec![1, 0]),
            (launch, vec![0, 2]),
            (launch, vec![0, 5])
        ]
    );
}

/// The contract: an `err` from `on-launch` reports a failed launch.
#[tokio::test]
async fn an_app_that_answers_its_launch_with_an_error_did_not_launch() {
    let mut sandbox = load(&guest::app("", ""), Grants::default(), Ports::default())
        .await
        .unwrap();
    let args = vec![("path".to_string(), "a.md".to_string())];
    let failed = sandbox
        .on_launch(SurfaceHandle::mint(), args)
        .await
        .unwrap_err();
    assert!(matches!(failed, SandboxError::LaunchFailed(said) if said == "no"));
}

// ── The person's roots ───────────────────────────────────────────────────────

/// An index that opened and holds none is an empty list. One that was not read is the
/// daemon's sentence for why.
#[tokio::test]
async fn roots_that_were_not_read_are_not_an_empty_list() {
    let state = |roots| AppState::new(&manifest(""), RunnerGiven::default(), desk(roots));
    assert!(state(RunnerRoots::Read(vec![]))
        .list_roots()
        .await
        .unwrap()
        .is_empty());
    for why in [
        RootsUnread::Nobody,
        RootsUnread::NoIdentity,
        RootsUnread::StoreNotLoaded,
        RootsUnread::Locked,
        RootsUnread::IndexUnopenable,
    ] {
        let said = state(RunnerRoots::Unread(why))
            .list_roots()
            .await
            .unwrap_err();
        assert_eq!(said, why.words());
    }
}

#[tokio::test]
async fn a_root_says_what_the_daemon_read_of_it() {
    let root = RunnerRoot {
        id: "r1".into(),
        name: "Family".into(),
        members: [true, false]
            .map(|is_you| RunnerRootMember {
                aid: "did:kel:a".into(),
                is_you,
            })
            .into(),
        targets: vec![RunnerRootTarget {
            handle: "v1".into(),
            label: Some("Attic".into()),
        }],
        residency: RunnerResidency::Full,
        kept: RunnerKeeping::Replicated,
        tree_path: "/where/it/rests".into(),
        granted: false,
        writable: false,
    };
    let mut state = AppState::new(
        &manifest(""),
        RunnerGiven::default(),
        desk(RunnerRoots::Read(vec![root])),
    );
    let rep = state.list_roots().await.unwrap()[0].rep();
    let held = || Resource::new_borrow(rep);
    assert_eq!(state.name(held()).await, "Family");
    assert_eq!(
        state
            .members(held())
            .await
            .iter()
            .map(|m| m.is_you)
            .collect::<Vec<_>>(),
        [true, false]
    );
    let targets = state.targets(held()).await;
    assert_eq!(
        (targets[0].handle.as_str(), targets[0].label.as_deref()),
        ("v1", Some("Attic"))
    );
    assert!(matches!(state.held(held()).await, Residency::Full));
    assert!(matches!(state.kept(held()).await, Keeping::Replicated));
}

// ── What one app may cost the host ───────────────────────────────────────────

/// What an app commits, raises and launches in a call is held up to a cap, and the call
/// past it is answered with an error that names it. Once the daemon has been given what is
/// held, the app may ask again.
#[tokio::test]
async fn a_call_past_a_queues_cap_is_told_so() {
    let given = approved(vec![launch_grant()]).given;
    let mut state = AppState::new(&manifest(""), given, Ports::default());
    let rep = state.hold(SurfaceHandle::mint()).unwrap().rep();
    let held = || Resource::new_borrow(rep);
    let named = |why: String, cap: usize, what: &str| {
        assert!(why.starts_with("over the limit: "), "{why}");
        assert!(
            why.contains(&cap.to_string()) && why.contains(what),
            "{why}"
        );
    };

    state.commit(held(), vec![1; PATCHES.bytes]).await.unwrap();
    let why = state.commit(held(), vec![1]).await.unwrap_err();
    named(why, PATCHES.bytes, "patches");
    // An empty patch is nothing to hold, so it is refused nothing.
    state.commit(held(), Vec::new()).await.unwrap();
    assert_eq!(state.pending_patches.take().len(), 1);
    for _ in 0..PATCHES.count {
        state.commit(held(), vec![1]).await.unwrap();
    }
    let why = state.commit(held(), vec![1]).await.unwrap_err();
    named(why, PATCHES.count, "patches");

    for _ in 0..RAISES.count {
        state.raise(held()).await.unwrap();
    }
    let why = state.raise(held()).await.unwrap_err();
    named(why, RAISES.count, "raises");

    for _ in 0..LAUNCHES.count {
        state.launch("a".into(), None).await.unwrap();
    }
    let why = state.launch("a".into(), None).await.unwrap_err();
    named(why, LAUNCHES.count, "launches");
    state.pending_launches.take();
    let (nsid, name) = ("a".repeat(LAUNCHES.bytes - 1), Some("n".to_string()));
    state.launch(nsid.clone(), name.clone()).await.unwrap();
    state.pending_launches.take();
    // An argument takes room though it is empty.
    let args = vec![(String::new(), String::new())];
    let why = state.launch_with_args(nsid, name, args).await.unwrap_err();
    named(why, LAUNCHES.bytes, "launches");
}

/// A call that fails leaves nothing it asked for: none of it goes out with the next call, and
/// the next call has the whole of each cap.
#[tokio::test]
async fn a_failed_call_leaves_nothing_held_or_counted() {
    // It commits what it was given until it is refused, and traps on `!trap`.
    let app = guest::app(
        "",
        r#"(loop $again
             (call $say (local.get $ptr) (local.get $len))
             (br_if $again (i32.eqz (i32.load8_u (i32.const 48)))))
           (if (i32.eq (local.get $len) (i32.const 5)) (then (unreachable)))"#,
    );
    let mut sandbox = load(&app, Grants::default(), Ports::default())
        .await
        .unwrap();
    // The app answers its launch with an error, and can be called again.
    let args = vec![("path".to_string(), "a.md".to_string())];
    let surface = SurfaceHandle::mint();
    let failed = sandbox.on_launch(surface, args).await.unwrap_err();
    assert!(matches!(failed, SandboxError::LaunchFailed(_)));
    sandbox.on_message("!").await.unwrap();
    let patches = sandbox.take_patches();
    assert_eq!(patches.len(), PATCHES.count);
    assert!(patches.iter().all(|p| p.patch == b"!"));

    // A call that traps, with each queue holding something and the patches full.
    let state = sandbox.store.data_mut();
    state.pending_raises.push(surface, 1).unwrap();
    let launch = LaunchRequest {
        app_nsid: "a".into(),
        name: None,
        args: vec![],
    };
    state.pending_launches.push(launch, 1).unwrap();
    sandbox.on_message("!trap").await.unwrap_err();
    let state = sandbox.store.data_mut();
    assert!(state.pending_patches.is_empty());
    assert!(state.pending_raises.is_empty());
    assert!(state.pending_launches.is_empty());
}

/// What an app commits when it is told of a rejected patch has no answer of its own to go
/// with. It is held for the next call's, and counts toward that call's caps.
#[tokio::test]
async fn a_patch_committed_on_a_surface_error_goes_with_the_next_call() {
    let mut sandbox = load(&guest::app("", ""), Grants::default(), Ports::default())
        .await
        .unwrap();
    sandbox
        .on_launch(SurfaceHandle::mint(), vec![])
        .await
        .unwrap();
    sandbox.take_patches();
    let half = "a".repeat(40_000);
    sandbox.on_surface_error(&half).await.unwrap();
    let state = sandbox.store.data_mut();
    let rest = PATCHES.bytes - half.len();
    let surface = SurfaceHandle::mint();
    let patch = |len| SurfacePatch {
        surface,
        patch: vec![0; len],
    };
    let queue = &mut state.pending_patches;
    queue.push(patch(rest + 1), rest + 1).unwrap_err();
    queue.push(patch(rest - 4), rest - 4).unwrap();
    sandbox.on_message("next").await.unwrap();
    let went = sandbox.take_patches();
    assert_eq!(went.len(), 3);
    assert_eq!(went[0].patch, half.as_bytes());
    assert_eq!(went[2].patch, b"next");
}

/// An app holds so many handles and no more, whatever they are of. A call refused for that
/// leaves it holding what it held, and dropping one makes room for one.
#[tokio::test]
async fn an_app_holds_up_to_its_cap_of_handles() {
    let root = |id: &str| RunnerRoot {
        id: id.into(),
        name: "Family".into(),
        members: vec![],
        targets: vec![],
        residency: RunnerResidency::Full,
        kept: RunnerKeeping::Replicated,
        tree_path: "/where/it/rests".into(),
        granted: false,
        writable: false,
    };
    let glass = Arc::new(Glass::default());
    let ports = Ports {
        surfaces: Some(Arc::clone(&glass) as _),
        ..desk(RunnerRoots::Read(vec![root("a"), root("b")]))
    };
    let mut state = AppState::new(&manifest(""), RunnerGiven::default(), ports);
    let mut last = None;
    for _ in 0..HANDLES_MAX / 2 {
        last = state.list_roots().await.unwrap().pop();
    }
    let full = limits::handles_full();
    assert!(full.contains(&HANDLES_MAX.to_string()));
    assert_eq!(state.list_roots().await.unwrap_err(), full);

    // Room for one is not room for two, and the one is not taken by the refusal.
    HostRoot::drop(&mut state, last.unwrap()).await.unwrap();
    assert_eq!(state.list_roots().await.unwrap_err(), full);
    let window = super::kotton::app::surface::SurfaceRole::Window;
    let size = Size {
        width: 1,
        height: 1,
    };
    state.create_surface(window, size).await.unwrap();

    // A surface there is no handle for goes back to the daemon.
    glass.asked.lock().unwrap().clear();
    let why = state.create_surface(window, size).await.unwrap_err();
    assert_eq!(why, full);
    let asked = glass.asked.lock().unwrap();
    assert!(
        asked.len() == 2 && asked[1].starts_with("close "),
        "{asked:?}"
    );
}

/// `preopens` has no error to answer, so an app that asks for more handles than it may hold
/// is stopped there, and the call's error names the cap.
#[tokio::test]
async fn an_app_that_never_drops_a_directory_is_stopped_at_the_cap() {
    let app = guest::app(
        r#"(import "kotton:app/files" "preopens" (func $preopens (param i32)))"#,
        "(loop $again (call $preopens (global.get $ret)) (br $again))",
    );
    let tree = notes_and_secrets();
    *tree.drives.lock().unwrap() = approved(both("/notes")).drives;
    let ports = Ports {
        files: Some(tree as _),
        ..Ports::default()
    };
    let mut sandbox = load(&app, approved(both("/notes")), ports).await.unwrap();
    sandbox
        .on_launch(SurfaceHandle::mint(), vec![])
        .await
        .unwrap();
    let why = sandbox.on_message("!").await.unwrap_err().to_string();
    assert_eq!(why, limits::handles_full());
}

/// A file too large to be one frame is not asked of the daemon, and the app is told why.
#[tokio::test]
async fn a_write_over_one_frame_is_refused_by_name() {
    let port = StdioFilePort::new(answering(RunnerHostReply::FileKind { kind: None }));
    let (mut state, dir) = holding_a_handle(Arc::new(port));
    let why = state
        .write(lent(&dir), "a.bin".into(), vec![0; 48 * 1024 * 1024])
        .await
        .unwrap_err();
    assert_eq!(why, crate::limits::over_frame(kotton_wire::runner::WRITE_FRAME_MAX));
}
