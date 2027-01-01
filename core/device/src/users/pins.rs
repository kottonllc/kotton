// SPDX-License-Identifier: AGPL-3.0-or-later
//! **What each device keeps of the person's drives** (kotton #55, #171): the
//! pin settings, kept on the device that set them and resolved to what a pass
//! keeps; the whole-keeper claims a device publishes in a drive; and the two
//! notices, read from them.
//!
//! The protocol's storage model (kotton-protocol's *A drive is where things live
//! and a device keeps what its person chose*; kotton-protocol #26), on
//! what a person's devices keep: every device of the person's sees every
//! drive; a device holds a drive a host keeps as its person answered there, by
//! `pin <drive> whole` or `pin <drive> on-demand`, and until then keeps its
//! index and none of the person's files ([`super::added`], [`keep_the_index`]);
//! each device has one default for the drives it has added whose own setting
//! is `default`, which adds none, and a drive or a folder is set the other way
//! on that device; the nearest setting wins, a folder's over its drive's over
//! the device's default, and `default` at any level means follow the one
//! above. The first device's default is whole and a device paired later
//! defaults to on demand.
//! The device that creates a drive keeps it whole until told otherwise. When
//! no device keeps a drive whole the person is told; when a device that keeps
//! a drive whole runs short of room it says so and names the setting that
//! keeps less. One verb collects: `pin <drive> whole`.
//!
//! **A setting is the device's own, and stays on it.** The default and every
//! exception live in this device's own database (`pin_settings`, migration
//! `0030`), one row per person and scope ([`settings`], [`write`]); nothing of
//! them replicates, and no setting is written to any drive. That is the
//! per-device "keep on this device / fetch when opened" switch people know
//! from other services, and a device wiped and paired again comes back to on
//! demand ([`JOINED`]). On the wire a setting is `kotton_wire::ipc::PinSetting`,
//! sent only to this device's own client, and it names no device.
//!
//! **What a device publishes: one claim per drive it keeps whole.** A
//! whole-keeper claim ([`Claim`]) is a sealed record in that drive
//! (`keeps-whole`, `kotton_schemas`'s core set) holding the device,
//! by the DID of the key it presents, and the drive's id
//! (`kotton_peer::daemon::drives::Drive::id`), and nothing else; that it
//! exists is the claim. Its record id is a digest of the two, so a device
//! claims a drive once. **It is written by that device alone** ([`claim`]):
//! each device reconciles its own claims to its own settings — at every `pin`
//! and before every pass, so the first device's first pass writes its claim —
//! and never touches another device's. **A claim is withdrawn by a delete**,
//! when its device stops keeping the drive whole (`pin … on-demand`), and the
//! delete replicates as one: every write of a record is a new version
//! (kotton #158), so a device flipping whole, on demand and whole again in one
//! second still says each. The cost is bounded: one small record per keeping
//! device per drive, written only when the claim changes, never a walk.
//!
//! **What a claim weighs on a pass.** A claim is one changeset row — the
//! device's DID and the drive's id — sealed into the history log by the pass
//! that made it (`kotton_record::replication::log_records`). A pass whose only
//! new record is a claim, as the first device's first pass is, commits it as
//! one index pack (`kotton_store::pack::INDEX_PACK_SIZE`, fixed whatever it
//! holds) and one superblock generation, and a push moves those two beside the
//! person's files, to any remote, the person's own directory as well as a
//! drive (kotton #229). A holder that cannot open them learns that a pass wrote
//! the log, which every record write already showed it, and nothing of what
//! the claim says. Each pack's size is fixed; how *many* index packs a drive's
//! claims and records add up to is kotton #144's.
//!
//! **The telling reads the claims, and nothing else** ([`Read`], [`whole_on`],
//! [`notices`]): `drive list`'s and `status`'s *which devices keep it whole*,
//! and the notice that none does, read the claims for each drive this device
//! records, by its id. A claim counts for nothing once its device is no longer
//! in the person's device set ([`devices`], the membership set's own filter):
//! a removed device cannot write, and nobody else may delete its claims, so
//! readers set them aside instead. A claim is matched to a device by the key
//! its DID names, and a device in the set by the key it holds, never by the
//! DID spelled beside that key (kottonllc/kotton#597, 29A). A device lost but not removed is counted
//! until the person removes it. A drive retired by a move leaves no claim:
//! its claims are in it and go with it, and a drive this device no longer
//! records is told of to nobody. Claims ride the history log in the index
//! packs every device always keeps, so the drive reads none of them.
//!
//! **The index comes first.** A pass pulls every index pack — and with it
//! every claim — before anything consults a setting: the first step of a pass
//! skips content packs only, without reading what the settings say of them,
//! and the settings decide only which content packs the second step fetches
//! (`kotton_store::runtime::user::sync::UserStore::sync_mount_keeping`). So
//! nothing a setting or a claim says can withhold the index.
//!
//! **Where claims live, today: `personal`.** A device keeps a tree of the
//! person's first drive and of no other made drive yet (drive paths, kotton
//! #58), so a device keeps, and claims, only `personal`, under
//! `kotton_wire::ipc::FIRST_DRIVE_ID`, wherever it lives (kotton-protocol's storage model; kotton
//! #124), and its claims ride the person's record log in that drive, so a move
//! carries them too. The device that makes `personal`, at the first vault it
//! enrols, keeps it whole until told otherwise
//! (`crate::users::drive_verbs::make_first`): a drive setting is written there
//! when its settings would not keep it whole already, and its claim is written
//! by the pass that first carries its tree to the drive. A setting for another
//! made drive is refused, and no claim names one, so `status` says of every
//! such drive that only its vault holds it — which is true. **Seam, not
//! built:** the creating device's claim at `drive create` of another drive is
//! written once a device keeps a tree of a made drive (#58); and a person's
//! claims in a drive are to be
//! sealed under that person's key and under no key a drive's holders would
//! share, which today's record log is (one person per log) and a shared drive
//! must keep.
//!
//! **What kotton #155 wrote is migrated in place** ([`migrate`]): it kept
//! every setting as a `pin` record in the person's drive. The first
//! time this device reads its settings it moves each of its own such records
//! into its own database — never over a setting stated here since — and
//! deletes it from the drive, and the delete replicates. Another device's are
//! that device's to move; nothing reads them meanwhile.
//!
//! **Resolution is a rule, not a check.** [`resolve`] answers, for a place in
//! a drive, the nearest setting and its value; nothing else decides what a
//! device keeps, and nothing refuses a setting for being "too far". A folder's
//! setting covers the folders beneath it, and the deepest wins. This device's
//! silence is its behaviour before pins, which kept everything — whole.
//!
//! **What is kept is the person's tree.** A pin is over the paths the person
//! names (`files/` in the store). The daemon's own objects — the membership
//! set, read marks, a model's weights — are kept whole on every device whatever
//! the pins say, because a device needs them to run offline; they are named by
//! no setting, so they are never the setting a short-of-room notice names.

use super::added;
use crate::DeviceRuntime;
use kotton_crypto::ed25519::VerifyingKey;
use kotton_record::{registry::SchemaRegistry, record_cmds::Record, SqliteRecordStore};
use kotton_schemas::membership::{Posture, Role};
use kotton_store::runtime::user::sync::{Keep, KeepReport};
use kotton_store::runtime::user::UserStore;
use kotton_wire::ipc::{
    DeviceStatus, DriveHeld, KeptBack, PinNotice, PinReadout, PinScope, PinSetting, PinValue, FIRST_DRIVE_ID, FIRST_DRIVE_NAME,
};
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::collections::BTreeSet;
use std::io;
use std::sync::{Arc, RwLock};

/// The NSID kotton #155 wrote settings under, read only to migrate them.
const PIN_NSID: &str = kotton_common::namespace::NSID_PIN;

/// The NSID a whole-keeper claim is written under.
const CLAIM_NSID: &str = kotton_common::namespace::NSID_KEEPS_WHOLE;

/// The store key the person's tree is rooted at: a pin is over these paths.
const PERSON_TREE: &str = kotton_store::runtime::user::files::PERSON_TREE_ROOT;

/// What this device keeps when it has stated nothing: what every device kept
/// before pins, and the first device's default.
pub const UNSTATED: PinValue = PinValue::Whole;

/// What a device that joins the person keeps by default (the protocol's
/// storage model: a device paired later defaults to on demand), of a drive it
/// has added whose own setting is `default`.
pub const JOINED: PinValue = PinValue::OnDemand;

/// What this device is called where it names itself among the person's devices.
pub const THIS_DEVICE: &str = "this device";

fn err(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

/// A scope as the `pin_settings` row keys it: the scope's kind, the drive and
/// the folder, empty where the kind has none.
fn scope_row(scope: &PinScope) -> (&'static str, &str, &str) {
    match scope {
        PinScope::Default => ("default", "", ""),
        PinScope::Drive { drive } => ("drive", drive, ""),
        PinScope::Folder { drive, folder } => ("folder", drive, folder),
    }
}

fn scope_of(kind: &str, drive: String, folder: String) -> Option<PinScope> {
    Some(match kind {
        "default" => PinScope::Default,
        "drive" => PinScope::Drive { drive },
        "folder" => PinScope::Folder { drive, folder },
        _ => return None,
    })
}

/// Every pin setting this device holds for `user_id`, from its own database.
pub async fn settings(db: &SqlitePool, user_id: &str) -> io::Result<Vec<PinSetting>> {
    let rows: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT scope, drive, folder, value FROM pin_settings WHERE user_id = ? ORDER BY scope, drive, folder",
    )
    .bind(user_id)
    .fetch_all(db)
    .await
    .map_err(err)?;
    Ok(rows
        .into_iter()
        .filter_map(|(kind, drive, folder, value)| Some(PinSetting { scope: scope_of(&kind, drive, folder)?, value: PinValue::parse(&value)? }))
        .collect())
}

/// Write this device's setting at `scope` as `value`, in its own database;
/// `None` is `default` — the drive or folder follows the setting above it,
/// which is its row removed. The device's default has nothing above it, and is
/// refused `None`. Nothing is written to any drive.
pub async fn write(db: &SqlitePool, user_id: &str, scope: &PinScope, value: Option<PinValue>) -> io::Result<()> {
    let (kind, drive, folder) = scope_row(scope);
    match value {
        Some(value) => {
            sqlx::query(
                "INSERT INTO pin_settings (user_id, scope, drive, folder, value, set_at) VALUES (?, ?, ?, ?, ?, ?) \
                 ON CONFLICT (user_id, scope, drive, folder) DO UPDATE SET value = excluded.value, set_at = excluded.set_at",
            )
            .bind(user_id)
            .bind(kind)
            .bind(drive)
            .bind(folder)
            .bind(value.said())
            .bind(kotton_common::time::now_secs())
            .execute(db)
            .await
            .map_err(err)?;
        }
        None if *scope == PinScope::Default => {
            return Err(err("a device's default has nothing above it to follow: say `whole` or `on-demand`"))
        }
        None => {
            sqlx::query("DELETE FROM pin_settings WHERE user_id = ? AND scope = ? AND drive = ? AND folder = ?")
                .bind(user_id)
                .bind(kind)
                .bind(drive)
                .bind(folder)
                .execute(db)
                .await
                .map_err(err)?;
        }
    }
    Ok(())
}

/// The name a setting has the drive whose id is `drive` by, where this device keeps a tree of it.
pub fn drive_named(drive: &str) -> Option<&'static str> {
    KEPT_TREES.iter().find(|(id, _)| *id == drive).map(|(_, name)| *name)
}

/// Remove this device's settings of the drive whose id is `drive` and of its folders, as where it is
/// ejected. The device's default stays, and nothing is written to any drive.
pub async fn clear(db: &SqlitePool, user_id: &str, drive: &str) -> io::Result<()> {
    let settings = sqlx::query("DELETE FROM pin_settings WHERE user_id = ? AND scope IN ('drive', 'folder') AND drive = ?");
    settings.bind(user_id).bind(drive_named(drive)).execute(db).await.map_err(err)?;
    Ok(())
}

/// A setting as kotton #155 wrote it, a `pin` record: the device
/// it was about, and the setting.
fn from_pin_record(body: &Value) -> Option<(String, PinSetting)> {
    let text = |f: &str| body.get(f).and_then(Value::as_str).map(str::to_string);
    let scope = scope_of(&text("scope")?, text("drive").unwrap_or_default(), text("folder").unwrap_or_default())?;
    Some((text("device")?, PinSetting { scope, value: PinValue::parse(&text("value")?)? }))
}

/// **Move this device's settings out of the drive** (module doc): each
/// `pin` record kotton #155 wrote about `me` is kept in this
/// device's own database, unless a setting at that scope is stated here
/// already, and deleted from the drive; the delete replicates. Another
/// device's records are left for that device to move. Returns how many it
/// moved. Idempotent: once moved, there are none of this device's to move.
pub async fn migrate(
    registry: &RwLock<SchemaRegistry>,
    records: &SqliteRecordStore,
    db: &SqlitePool,
    user_id: &str,
    me: &str,
) -> io::Result<usize> {
    let rows = Record::new(registry, records).query(PIN_NSID, Vec::new(), None, None, None).await.map_err(err)?;
    let mut moved = 0;
    for body in rows {
        let (Some((device, setting)), Some(id)) = (from_pin_record(&body), body.get("_id").and_then(Value::as_str)) else {
            continue;
        };
        if device != me {
            continue;
        }
        let (kind, drive, folder) = scope_row(&setting.scope);
        sqlx::query(
            "INSERT INTO pin_settings (user_id, scope, drive, folder, value, set_at) VALUES (?, ?, ?, ?, ?, ?) \
             ON CONFLICT (user_id, scope, drive, folder) DO NOTHING",
        )
        .bind(user_id)
        .bind(kind)
        .bind(drive)
        .bind(folder)
        .bind(setting.value.said())
        .bind(kotton_common::time::now_secs())
        .execute(db)
        .await
        .map_err(err)?;
        withdraw(registry, records, PIN_NSID, id).await.map_err(|e| {
            tracing::warn!(user_id, error = format!("{e:#}"), "pins: a setting kept in the drive was not deleted from it");
            err("a pin setting this device kept in the drive was moved here, and was not deleted from the drive; it is tried again at the next pass")
        })?;
        moved += 1;
    }
    Ok(moved)
}

/// Delete the record `id` under `nsid`, **a delete already made counted as
/// made**: a withdrawal is idempotent, so two callers withdrawing one record
/// at once — a `pin` while a pass runs, or the first `status` after an
/// upgrade during the first pass — both succeed, and the tombstone is the
/// state both wanted. No lock is needed for it: this device is the only
/// writer of its own claims and its own #155 settings, so a record found
/// already deleted was deleted by this device, for the same reason.
async fn withdraw(registry: &RwLock<SchemaRegistry>, records: &SqliteRecordStore, nsid: &str, id: &str) -> anyhow::Result<()> {
    match Record::new(registry, records).delete(nsid, id).await {
        Err(e) if matches!(e.downcast_ref(), Some(kotton_record::record_store::RecordStoreError::RecordNotFound(_))) => Ok(()),
        done => done,
    }
}

/// This device's default, as its settings say it, or `None` when it has
/// stated none.
fn stated_default(all: &[PinSetting]) -> Option<PinValue> {
    all.iter().find(|s| s.scope == PinScope::Default).map(|s| s.value)
}

/// **The nearest setting wins** (module doc): at `folder` (a path in `drive`
/// from its root, or `None` for the drive as a whole), the value this device
/// keeps and the setting that decided it — the deepest folder setting at or
/// above `folder`, else the drive's, else the device's default, else
/// [`UNSTATED`].
pub fn resolve(all: &[PinSetting], drive: &str, folder: Option<&str>) -> (PinValue, PinScope) {
    if let Some(path) = folder {
        let nearest = all
            .iter()
            .filter_map(|s| match &s.scope {
                PinScope::Folder { drive: d, folder: f } if d == drive && covers(f, path) => Some((f.len(), s)),
                _ => None,
            })
            .max_by_key(|(depth, _)| *depth);
        if let Some((_, s)) = nearest {
            return (s.value, s.scope.clone());
        }
    }
    if let Some(s) = all.iter().find(|s| matches!(&s.scope, PinScope::Drive { drive: d } if d == drive)) {
        return (s.value, s.scope.clone());
    }
    (stated_default(all).unwrap_or(UNSTATED), PinScope::Default)
}

/// Whether the folder `folder` is `path` or holds it.
fn covers(folder: &str, path: &str) -> bool {
    path == folder || path.strip_prefix(folder).is_some_and(|rest| rest.starts_with('/'))
}

/// Whether this device's settings keep `drive` whole: the drive as a whole
/// resolves whole, and no folder of it is set on demand.
pub fn keeps_whole(all: &[PinSetting], drive: &str) -> bool {
    resolve(all, drive, None).0 == PinValue::Whole
        && !all
            .iter()
            .any(|s| s.value == PinValue::OnDemand && matches!(&s.scope, PinScope::Folder { drive: d, .. } if d == drive))
}

/// The person's path a store key names, or `None` for one of the daemon's own objects.
fn persons_path(key: &str) -> Option<&str> {
    key.strip_prefix(PERSON_TREE).filter(|rest| rest.starts_with('/'))
}

/// What a pass keeps of a drive this device has not added ([`super::added`]):
/// the index, as every pass does, and the daemon's own objects, with none of
/// the person's files fetched. With `lets_go`, those here already, by a read
/// at a terminal or a write not yet sent, go too, each once the drive the pass
/// is with holds it. No room bounds it, so it is never short of any.
pub fn keep_the_index(lets_go: bool) -> Keep {
    Keep { whole: Box::new(|key: &str| persons_path(key).is_none().then(String::new)), budget: None, lets_go }
}

/// What a pass keeps of the person's first drive on this device (the one
/// drive a device keeps a tree of), within `budget`: each path the store
/// names, read as the person's path, resolved; the daemon's own objects kept
/// whole by no setting (module doc).
pub fn keep(all: Vec<PinSetting>, budget: Option<u64>) -> Keep {
    Keep {
        whole: Box::new(move |key: &str| {
            let Some(path) = persons_path(key) else {
                return Some(String::new());
            };
            let (value, scope) = resolve(&all, FIRST_DRIVE_NAME, Some(path));
            (value == PinValue::Whole).then(|| match scope {
                PinScope::Default => "default".to_string(),
                other => other.said(),
            })
        }),
        budget,
        lets_go: false,
    }
}

/// A whole-keeper claim (module doc): `device` keeps the drive whose id is
/// `drive` whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    /// The DID of the key the device presents.
    pub device: String,
    /// The drive's id (`kotton_peer::daemon::drives::Drive::id`).
    pub drive: String,
}

impl Claim {
    /// The record id: one per device and drive, a digest so it is as opaque
    /// as the rest of the sealed record and the same on every device.
    fn record_id(&self) -> String {
        let said = serde_json::to_string(&(&self.device, &self.drive)).unwrap_or_default();
        format!("keeps-whole-{}", &blake3::hash(said.as_bytes()).to_hex()[..32])
    }

    fn to_record(&self) -> Value {
        json!({ "id": self.record_id(), "device": self.device, "drive": self.drive })
    }

    fn from_record(body: &Value) -> Option<Self> {
        let text = |f: &str| body.get(f).and_then(Value::as_str).map(str::to_string);
        Some(Self { device: text("device")?, drive: text("drive")? })
    }

    /// The key the claiming device presents: the key its DID names, decoded
    /// under the Ed25519 rule, which gives one only for that key's own
    /// `did:key`. A claim under a string that names no key is no device's.
    fn key(&self) -> Option<[u8; 32]> {
        let did = kotton_wire::did::Did::parse(&self.device).ok()?;
        kotton_crypto::did::DidKeyMethod::to_public_key(&did).ok().map(|key| *key.as_bytes())
    }
}

/// Every whole-keeper claim this device has read: its own, and every other
/// device's its passes have brought from the drive.
pub async fn claims(registry: &RwLock<SchemaRegistry>, records: &SqliteRecordStore) -> io::Result<Vec<Claim>> {
    let rows = Record::new(registry, records).query(CLAIM_NSID, Vec::new(), None, None, None).await.map_err(err)?;
    Ok(rows.iter().filter_map(Claim::from_record).collect())
}

/// The drives this device keeps a tree of, by id: the first drive, and no
/// made drive yet (module doc).
const KEPT_TREES: &[(&str, &str)] = &[(FIRST_DRIVE_ID, FIRST_DRIVE_NAME)];

/// **This device's claims, made to say what its settings keep** (module doc):
/// a claim for each drive it keeps a tree of, has added (`added`, by id) and
/// keeps whole, and none for any other. Only `me`'s claims are read or written; a claim already there
/// is not written again, and one no longer true is deleted. Returns whether
/// it changed any.
pub async fn claim(
    registry: &RwLock<SchemaRegistry>,
    records: &SqliteRecordStore,
    all: &[PinSetting],
    added: &BTreeSet<String>,
    me: &str,
) -> io::Result<bool> {
    let wanted: Vec<Claim> = KEPT_TREES
        .iter()
        .filter(|(id, name)| added.contains(*id) && keeps_whole(all, name))
        .map(|(id, _)| Claim { device: me.to_string(), drive: id.to_string() })
        .collect();
    let mine: Vec<Claim> = claims(registry, records)
        .await
        .map_err(|e| {
            tracing::warn!(error = %e, "pins: this device's claims did not read");
            err("this device's claims to keep a drive whole did not read, so none was made or withdrawn")
        })?
        .into_iter()
        .filter(|c| c.device == me)
        .collect();
    let mut changed = false;
    for gone in mine.iter().filter(|c| !wanted.contains(c)) {
        withdraw(registry, records, CLAIM_NSID, &gone.record_id()).await.map_err(|e| {
            tracing::warn!(error = format!("{e:#}"), "pins: a claim was not withdrawn");
            err("this device's claim to keep a drive whole was not withdrawn; it is tried again at the next pass")
        })?;
        changed = true;
    }
    for new in wanted.iter().filter(|c| !mine.contains(c)) {
        Record::new(registry, records).insert(CLAIM_NSID, new.to_record()).await.map_err(|e| {
            tracing::warn!(error = format!("{e:#}"), "pins: a claim was not written");
            err("this device's claim to keep a drive whole was not written; it is tried again at the next pass")
        })?;
        changed = true;
    }
    Ok(changed)
}

/// The person's devices whose claims count, by key and name: this device, by
/// the key it presents (`me`), where one of the person's reads here, and every own device of theirs that holds the
/// data keys (`Posture::Full`) in the membership set. A device removed is no
/// member, so its claims count for nothing — which is how a removed device
/// stops keeping anything whole.
///
/// **A device is its key's bytes, not the DID spelled beside them.** The
/// member that holds `me` is this device, whatever DID the set holds it
/// under, and is listed once, as [`THIS_DEVICE`]; two members that hold one
/// key are one device. That device is named by the member under its key's own
/// `did:key`, the one name this build's writer gives an own device; where no
/// member is under it, by the first the set lists, in the order the mount
/// keeps the set's objects. Its DID as stored is read only as the name shown
/// where the member has no label.
///
/// With no `me` (no device key of the person's reads here) this device is named by nothing
/// and is no row: the set's own devices are listed as the set holds them.
pub async fn devices(store: &UserStore, me: Option<&VerifyingKey>) -> Vec<([u8; 32], String)> {
    use kotton_peer::membership::Membership as _;
    match store.list_members().await {
        Ok(members) => devices_among(members, me),
        Err(e) => {
            tracing::warn!(error = format!("{e:#}"), "pins: the membership set did not read; only this device's claims are counted");
            devices_among(Vec::new(), me)
        }
    }
}

/// [`devices`], of `members` as the set listed them.
fn devices_among(members: Vec<kotton_schemas::membership::Member>, me: Option<&VerifyingKey>) -> Vec<([u8; 32], String)> {
    let mut out: Vec<([u8; 32], String)> = me.map(|me| (*me.as_bytes(), THIS_DEVICE.to_string())).into_iter().collect();
    let mut own: Vec<_> = members
        .into_iter()
        .filter(|m| matches!(m.role, Role::OwnDevice) && matches!(m.posture, None | Some(Posture::Full)))
        .collect();
    // A stable sort: the members under their key's own `did:key` first, each
    // kind in the order the set listed them.
    own.sort_by_key(|m| !under_its_did_key(m));
    for m in own {
        if !out.iter().any(|(key, _)| *key == m.public_key) {
            let name = m.label.clone().unwrap_or_else(|| m.did.clone());
            out.push((m.public_key, name));
        }
    }
    out
}

/// Whether `m` is under its key's own `did:key`: its bytes pass the rule and
/// its DID as stored is their derivation.
fn under_its_did_key(m: &kotton_schemas::membership::Member) -> bool {
    VerifyingKey::from_bytes(&m.public_key).is_ok_and(|key| did_of(&key) == m.did)
}

/// The names of the devices among `devices` that claim the drive whose id is
/// `drive` whole: the claims, and nothing else (module doc). `None` — a drive
/// recorded before ids, until its vault is next listed — is claimed by nobody.
/// A claim counts for the device that holds the key it names
/// ([`Claim::key`]), whatever DID the set holds that device under.
pub fn whole_on(claims: &[Claim], devices: &[([u8; 32], String)], drive: Option<&str>) -> Vec<String> {
    let Some(drive) = drive else { return Vec::new() };
    let claiming: Vec<[u8; 32]> = claims.iter().filter(|c| c.drive == drive).filter_map(Claim::key).collect();
    devices.iter().filter(|(key, _)| claiming.contains(key)).map(|(_, name)| name.clone()).collect()
}

/// The person's drives, by name, once each, in the order recorded: every
/// drive their vaults list, `personal` among them
/// (`kotton_peer::daemon::drives::kept`).
pub async fn drive_names(db: &Arc<SqlitePool>, user_id: &str) -> io::Result<Vec<String>> {
    let mut names: Vec<String> = Vec::new();
    for d in kotton_peer::daemon::drives::kept(db, user_id).await? {
        if !names.contains(&d.name) {
            names.push(d.name);
        }
    }
    Ok(names)
}

/// Every notice, `personal`'s first (kotton-protocol's storage model; kotton #124): where it is not
/// found, or found twice; that no device keeps it whole, since losing the one
/// vault it lives on then loses it; then each other drive this device records
/// that no device claims whole, and each drive this device's last pass found
/// short of room. A drive kept at several vaults is one drive, by its id, and
/// told of once.
pub async fn notices(db: &Arc<SqlitePool>, user_id: &str, claims: &[Claim], devices: &[([u8; 32], String)]) -> io::Result<Vec<PinNotice>> {
    use kotton_peer::daemon::drives as record;
    let mut out = where_personal_is(db, user_id).await?;
    let mut told: Vec<(String, Option<String>)> = Vec::new();
    for d in record::kept(db, user_id).await? {
        let key = (d.name.clone(), d.id.clone());
        if told.contains(&key) {
            continue;
        }
        told.push(key);
        let notice = PinNotice::NoWholeDevice { drive: d.name.clone() };
        if whole_on(claims, devices, d.id.as_deref()).is_empty() && !out.contains(&notice) {
            if d.id.as_deref() == Some(FIRST_DRIVE_ID) {
                out.insert(0, notice);
            } else {
                out.push(notice);
            }
        }
    }
    let rows: Vec<(String, i64, Option<i64>, i64, String)> = sqlx::query_as(
        "SELECT drive, held, budget, wanted, settings FROM pin_room WHERE user_id = ? ORDER BY drive",
    )
    .bind(user_id)
    .fetch_all(db.as_ref())
    .await
    .map_err(err)?;
    for (drive, held, budget, wanted, settings) in rows {
        out.push(PinNotice::ShortOfRoom {
            drive,
            settings: serde_json::from_str(&settings).unwrap_or_default(),
            held: held as u64,
            budget: budget.map(|b| b as u64),
            wanted: wanted as u64,
        });
    }
    Ok(out)
}

/// What `status` says of where `personal` is, from what the vaults listed to
/// this device alone (`kotton_peer::daemon::drives::first`): nothing when one
/// tree is sealed as it; [`PinNotice::NotFound`] when the person keeps drives
/// on a vault and none lists it, so this device's tree syncs with nothing; and
/// [`PinNotice::Twice`] when two or more do, naming them, the one this
/// device keeps syncing with, if any, and the vault this device's own
/// unfinished move of it went to, when they are that move's two. A person with no vault yet is told
/// nothing: `personal` is made at the first one.
async fn where_personal_is(db: &Arc<SqlitePool>, user_id: &str) -> io::Result<Vec<PinNotice>> {
    use kotton_peer::daemon::drives as record;
    if record::list(db, user_id).await?.is_empty() {
        return Ok(Vec::new());
    }
    let found = record::firsts(db, user_id).await?;
    Ok(match found.len() {
        0 => vec![PinNotice::NotFound { drive: FIRST_DRIVE_NAME.into() }],
        1 => Vec::new(),
        _ => {
            let synced = record::first(db, user_id).await?.map(|d| d.node.id);
            // This device's own unfinished move, when the two are its two.
            let trees: Vec<record::TreeAt> = found.iter().map(|d| (d.vault_key, d.tree.clone())).collect();
            let moving = record::move_begun(db, user_id)
                .await?
                .filter(|b| b.names_exactly(&trees))
                .and_then(|b| found.iter().find(|d| d.vault_key == b.to.0 && d.tree == b.to.1).map(|d| d.node.id.clone()));
            vec![PinNotice::Twice { drive: FIRST_DRIVE_NAME.into(), vaults: found.into_iter().map(|d| d.node.id).collect(), synced, moving }]
        }
    })
}

/// Keep what a pass of `drive` found of the room: a row while it is short, and
/// none once it fits. The settings named are the person's; the daemon's own
/// objects are named by none (module doc).
pub async fn note_room(db: &SqlitePool, user_id: &str, drive: &str, report: &KeepReport) -> io::Result<()> {
    let settings: Vec<&String> = report.short.iter().filter(|s| !s.is_empty()).collect();
    if report.short.is_empty() {
        sqlx::query("DELETE FROM pin_room WHERE user_id = ? AND drive = ?")
            .bind(user_id)
            .bind(drive)
            .execute(db)
            .await
            .map_err(err)?;
        return Ok(());
    }
    sqlx::query(
        "INSERT INTO pin_room (user_id, drive, held, budget, wanted, settings, observed_at) VALUES (?, ?, ?, ?, ?, ?, ?) \
         ON CONFLICT (user_id, drive) DO UPDATE SET held = excluded.held, budget = excluded.budget, \
         wanted = excluded.wanted, settings = excluded.settings, observed_at = excluded.observed_at",
    )
    .bind(user_id)
    .bind(drive)
    .bind(report.held as i64)
    .bind(report.budget.map(|b| b as i64))
    .bind(report.wanted as i64)
    .bind(serde_json::to_string(&settings).map_err(err)?)
    .bind(kotton_common::time::now_secs())
    .execute(db)
    .await
    .map_err(err)?;
    Ok(())
}

/// Keep what a pass of `drive`, by its id, kept back: a row while it kept a pack, and none once it
/// kept nothing back, but where the drive is marked ([`mark_unsent`]), which this leaves as it is.
pub async fn note_kept_back(db: &SqlitePool, user_id: &str, drive: &str, kept: KeptBack) -> io::Result<()> {
    let noted = if kept.is_none() {
        sqlx::query("UPDATE kept_back SET not_at_host = 0, not_shown = 0 WHERE user_id = ? AND drive_id = ?").bind(user_id).bind(drive)
    } else {
        sqlx::query(
            "INSERT INTO kept_back (user_id, drive_id, not_at_host, not_shown) VALUES (?, ?, ?, ?) ON CONFLICT (user_id, drive_id) \
             DO UPDATE SET not_at_host = excluded.not_at_host, not_shown = excluded.not_shown",
        )
        .bind(user_id)
        .bind(drive)
        .bind(kept.not_at_host)
        .bind(kept.not_shown)
    };
    noted.execute(db).await.map_err(err)?;
    drop_an_empty_note(db, user_id, drive).await
}

/// Mark `drive`, by its id, as one with something not known to be sent to its host, or take the
/// mark off. It outlasts the daemon, which counts changes in memory alone
/// (`kotton_sys::store::Changes`). An eject sets it, and the pass with that host that sent
/// everything and kept nothing back takes it off, unless a change was made while it ran.
pub async fn mark_unsent(db: &SqlitePool, user_id: &str, drive: &str, unsent: bool) -> io::Result<()> {
    let marked = if unsent {
        "INSERT INTO kept_back (user_id, drive_id, not_at_host, not_shown, unsent) VALUES (?, ?, 0, 0, 1) \
         ON CONFLICT (user_id, drive_id) DO UPDATE SET unsent = 1"
    } else {
        "UPDATE kept_back SET unsent = 0 WHERE user_id = ? AND drive_id = ?"
    };
    sqlx::query(marked).bind(user_id).bind(drive).execute(db).await.map_err(err)?;
    drop_an_empty_note(db, user_id, drive).await
}

/// Whether `drive`, by its id, is marked ([`mark_unsent`]).
pub async fn is_marked_unsent(db: &SqlitePool, user_id: &str, drive: &str) -> io::Result<bool> {
    let mark = sqlx::query("SELECT 1 FROM kept_back WHERE user_id = ? AND drive_id = ? AND unsent = 1").bind(user_id).bind(drive);
    Ok(mark.fetch_optional(db).await.map_err(err)?.is_some())
}

/// Delete the row of a drive that says nothing any more.
async fn drop_an_empty_note(db: &SqlitePool, user_id: &str, drive: &str) -> io::Result<()> {
    let empty = "DELETE FROM kept_back WHERE user_id = ? AND drive_id = ? AND not_at_host = 0 AND not_shown = 0 AND unsent = 0";
    sqlx::query(empty).bind(user_id).bind(drive).execute(db).await.map_err(err)?;
    Ok(())
}

/// What this device's last pass with `drive`, by its id, kept back ([`note_kept_back`]).
pub async fn kept_back(db: &SqlitePool, user_id: &str, drive: &str) -> io::Result<KeptBack> {
    let row: Option<(u32, u32)> =
        sqlx::query_as("SELECT not_at_host, not_shown FROM kept_back WHERE user_id = ? AND drive_id = ?")
            .bind(user_id)
            .bind(drive)
            .fetch_optional(db)
            .await
            .map_err(err)?;
    Ok(row.map(|(not_at_host, not_shown)| KeptBack { not_at_host, not_shown }).unwrap_or_default())
}

/// The room this device gives the drive reached through the node `node_id`:
/// the cache budget the person's mount for that node records (`mount_configs`
/// in their own database, as `peer mount add <node> … --budget <bytes>` sets
/// it), or `None` for no bound but the disk's. The mount's `pins` column is
/// the mesh's and is not read: what a device keeps is its pin settings.
pub async fn budget(db: &SqlitePool, user_id: &str, node_id: &str) -> io::Result<Option<u64>> {
    let b: Option<i64> = sqlx::query_scalar(
        "SELECT cache_budget_bytes FROM mount_configs WHERE user_id = ? AND node_id = ? \
         AND cache_budget_bytes IS NOT NULL ORDER BY mounted_at DESC LIMIT 1",
    )
    .bind(user_id)
    .bind(node_id)
    .fetch_optional(db)
    .await
    .map_err(err)?;
    Ok(b.map(|b| b as u64))
}

/// Everything a reader of this device's pins needs, read once: this device's
/// settings, the drives it has added by id, every claim it has read, and the devices whose claims
/// count, by key ([`devices`]).
pub struct Read {
    pub settings: Vec<PinSetting>,
    pub added: BTreeSet<String>,
    pub claims: Vec<Claim>,
    pub devices: Vec<([u8; 32], String)>,
}

/// The DID this device writes its own records under: its key's `did:key`.
fn did_of(me: &VerifyingKey) -> String {
    kotton_crypto::did::DidKeyMethod::from_public_key(me).to_string()
}

impl Read {
    /// Read them, for this device `me`, by the key it presents, moving any of
    /// this device's settings kotton #155 left in the drive into its own
    /// database first ([`migrate`]).
    ///
    /// With no `me`, where no device key of the person's reads here, they are read all the
    /// same: this device's own settings, every claim, and the set's devices, with no row for
    /// this device and nothing moved, since a move writes under this device's name.
    pub async fn now(
        runtime: &DeviceRuntime,
        records: &SqliteRecordStore,
        store: &UserStore,
        db: &SqlitePool,
        user_id: &str,
        me: Option<&VerifyingKey>,
    ) -> io::Result<Self> {
        let registry = &runtime.schema_registry;
        if let Some(me) = me {
            migrate(registry, records, db, user_id, &did_of(me)).await?;
        }
        Ok(Self {
            settings: settings(db, user_id).await?,
            added: added::all(runtime, user_id),
            claims: claims(registry, records).await?,
            devices: devices(store, me).await,
        })
    }

    /// The names of the devices that claim the drive whose id is `drive` whole.
    pub fn whole_on(&self, drive: Option<&str>) -> Vec<String> {
        whole_on(&self.claims, &self.devices, drive)
    }

    /// `pin list`: this device's default and exceptions, and the notices.
    pub async fn readout(&self, db: &Arc<SqlitePool>, user_id: &str) -> io::Result<PinReadout> {
        let mut exceptions: Vec<PinSetting> = self.settings.iter().filter(|s| s.scope != PinScope::Default).cloned().collect();
        exceptions.sort_by_key(|s| s.scope.said());
        Ok(PinReadout {
            default: stated_default(&self.settings).unwrap_or(UNSTATED),
            exceptions,
            notices: notices(db, user_id, &self.claims, &self.devices).await?,
        })
    }

    /// `status`: what this device keeps of each drive, the devices that claim
    /// each whole, and the notices, `personal`'s first ([`notices`]). How many
    /// outbox entries did not read is not said here: this crate does not read
    /// the outbox, and the daemon that does fills it in.
    pub async fn status(&self, db: &Arc<SqlitePool>, user_id: &str, last_sync_at: Option<i64>) -> io::Result<DeviceStatus> {
        let readout = self.readout(db, user_id).await?;
        let recorded = kotton_peer::daemon::drives::kept(db, user_id).await?;
        let mut drives = Vec::new();
        for name in drive_names(db, user_id).await? {
            let copies: Vec<_> = recorded.iter().filter(|d| d.name == name).collect();
            let vaults: BTreeSet<String> = copies.iter().map(|d| d.node.id.clone()).collect();
            let mut pinned_whole: Vec<String> = Vec::new();
            for d in &copies {
                for device in self.whole_on(d.id.as_deref()) {
                    if !pinned_whole.contains(&device) {
                        pinned_whole.push(device);
                    }
                }
            }
            let folders = readout
                .exceptions
                .iter()
                .filter(|s| matches!(&s.scope, PinScope::Folder { drive, .. } if *drive == name))
                .cloned()
                .collect();
            let kept_back = match copies.iter().find_map(|d| d.id.as_deref()) {
                Some(id) => kept_back(db, user_id, id).await?,
                None => KeptBack::default(),
            };
            drives.push(DriveHeld {
                kept_back,
                keeps: (name == FIRST_DRIVE_NAME && self.added.contains(FIRST_DRIVE_ID)).then(|| resolve(&self.settings, &name, None).0),
                pinned_whole,
                vaults: vaults.into_iter().collect(),
                folders,
                name,
            });
        }
        Ok(DeviceStatus { last_sync_at, default: readout.default, drives, notices: readout.notices, outbox_skipped: None, held: Vec::new() })
    }
}

/// The refusal of a pin on `drive`, which is not among `names`, the drives this
/// device records. With none recorded it says what the device records: no vault
/// (`drive enrol` adds one), or a vault whose listing it has not read (`sync`
/// reads them); with some, it names them.
fn no_such_drive(drive: &str, names: &[String], has_vault: bool) -> String {
    if names.is_empty() {
        return if has_vault {
            format!(
                "you have no drive called '{drive}' on this device yet: no vault listing it has \
                 read names one; `sync` reads them"
            )
        } else {
            format!(
                "you have no drive called '{drive}' yet: this device keeps drives on no vault; \
                 `drive enrol <invite>` adds one"
            )
        };
    }
    let had = names.join(", ");
    format!("you have no drive called '{drive}' (you have {had}); `drive list` names them")
}

/// `pin <scope> <value>`, on this device `me`, by the key it presents: refused for a drive the person
/// does not have, else written to this device's own database, this device's
/// claims made to say what it now keeps ([`claim`]), and answered with what
/// this device keeps after.
///
/// **`whole` or `on-demand` for a drive adds it here** ([`super::added`]): it
/// is the person's answer to how this device holds it. No other scope adds
/// one, and `default` for a drive neither adds it nor is taken where this
/// device has no default to follow.
#[allow(clippy::too_many_arguments)]
pub async fn set(
    runtime: &DeviceRuntime,
    records: &SqliteRecordStore,
    store: &UserStore,
    db: &Arc<SqlitePool>,
    user_id: &str,
    me: &VerifyingKey,
    scope: &PinScope,
    value: Option<PinValue>,
) -> io::Result<Result<PinReadout, String>> {
    // Held here, where the setting is kept, whatever client sent the scope: a
    // folder no setting could keep is refused, not kept.
    let scope = &match scope.clone().normalised() {
        Ok(scope) => scope,
        Err(e) => return Ok(Err(e)),
    };
    if let PinScope::Drive { drive } | PinScope::Folder { drive, .. } = scope {
        let names = drive_names(db, user_id).await?;
        if !names.contains(drive) {
            match store.own_drives() {
                Ok(own) if own.iter().any(|d| d.name == *drive) => {
                    return Ok(Err(format!(
                        "'{drive}' is kept on this device alone, so all of it is here already and it takes no pin"
                    )));
                }
                Ok(_) => {}
                Err(e) => {
                    return Ok(Err(format!(
                        "whether '{drive}' is a drive this device alone keeps could not be read: {e:#}"
                    )));
                }
            }
            let has_vault = if names.is_empty() {
                !kotton_peer::daemon::drives::list(db, user_id).await?.is_empty()
            } else {
                true
            };
            return Ok(Err(no_such_drive(drive, &names, has_vault)));
        }
        if drive != FIRST_DRIVE_NAME {
            return Ok(Err(format!(
                "'{drive}' is a drive this device keeps no tree of yet, so there is nothing of it to keep \
                 whole or on demand here; its vault holds all of it. Pins hold for '{FIRST_DRIVE_NAME}' until \
                 a device can keep a made drive (kotton #58)"
            )));
        }
    }
    let (me_did, registry) = (did_of(me), &runtime.schema_registry);
    migrate(registry, records, db, user_id, &me_did).await?;
    if let (PinScope::Drive { drive }, None) = (scope, value) {
        if stated_default(&settings(db, user_id).await?).is_none() {
            return Ok(Err(format!(
                "this device has no default for '{drive}' to follow; `pin default whole` or `pin default on-demand` gives it one"
            )));
        }
    }
    if let Err(e) = write(db, user_id, scope, value).await {
        return Ok(Err(e.to_string()));
    }
    if let (PinScope::Drive { drive }, Some(_)) = (scope, value) {
        for (id, _) in KEPT_TREES.iter().filter(|(_, name)| name == drive) {
            added::add(runtime, db, user_id, id).await?;
        }
    }
    claim(registry, records, &settings(db, user_id).await?, &added::all(runtime, user_id), &me_did).await?;
    Ok(Ok(Read::now(runtime, records, store, db, user_id, Some(me)).await?.readout(db, user_id).await?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(scope: PinScope, value: PinValue) -> PinSetting {
        PinSetting { scope, value }
    }
    fn folder(f: &str) -> PinScope {
        PinScope::Folder { drive: "personal".into(), folder: f.into() }
    }

    /// **The nearest setting wins**: a folder's over its drive's over the
    /// device's default, the deepest folder first, a folder covering what is
    /// beneath it and not a sibling that shares its prefix.
    #[test]
    fn the_nearest_setting_wins() {
        let all = vec![
            at(PinScope::Default, PinValue::OnDemand),
            at(folder("/photos"), PinValue::Whole),
            at(folder("/photos/raw"), PinValue::OnDemand),
            at(PinScope::Drive { drive: "work".into() }, PinValue::Whole),
        ];
        let v = |drive: &str, path: &str| resolve(&all, drive, Some(path)).0;
        assert_eq!(v("personal", "/notes/a.md"), PinValue::OnDemand, "the default");
        assert_eq!(v("personal", "/photos/a.jpg"), PinValue::Whole, "the folder over the default");
        assert_eq!(v("personal", "/photos"), PinValue::Whole, "the folder itself");
        assert_eq!(v("personal", "/photos/raw/a.dng"), PinValue::OnDemand, "the deeper folder");
        assert_eq!(v("personal", "/photosynthesis.md"), PinValue::OnDemand, "a sibling sharing a prefix");
        assert_eq!(v("work", "/x"), PinValue::Whole, "the drive over the default");
        assert_eq!(resolve(&[], "personal", None).0, UNSTATED, "silence is the behaviour before pins");
        assert_eq!(resolve(&all, "personal", Some("/photos/a")).1, folder("/photos"), "it names the setting");

        assert!(keeps_whole(&all, "work"));
        assert!(!keeps_whole(&all, "personal"), "the default is on demand");
        let mut whole = all.clone();
        whole.push(at(PinScope::Drive { drive: "personal".into() }, PinValue::Whole));
        assert!(!keeps_whole(&whole, "personal"), "a folder on demand is not the drive whole");
        assert!(keeps_whole(&[], FIRST_DRIVE_NAME), "silence keeps everything");
    }

    /// **A pass keeps what the pins say, and names the setting that keeps
    /// it**: a path in the person's tree resolves; the daemon's own objects
    /// are kept by no setting.
    #[test]
    fn a_pass_keeps_what_resolves_whole_and_names_the_setting() {
        let all = vec![at(PinScope::Default, PinValue::OnDemand), at(folder("/photos"), PinValue::Whole)];
        let keep = keep(all, Some(9));
        assert_eq!((keep.whole)("files/photos/a.jpg").as_deref(), Some("personal:/photos"));
        assert_eq!((keep.whole)("files/notes/a.md"), None);
        assert_eq!((keep.whole)("network/members/did"), Some(String::new()), "a daemon object is kept, by no setting");
        assert_eq!(keep.budget, Some(9));
        let unstated = super::keep(vec![], None);
        assert_eq!((unstated.whole)("files/notes/a.md").as_deref(), Some("default"), "silence keeps everything");
    }

    /// **A pin on a drive this device does not record is refused, and the
    /// refusal says what this device records**: no vault, so `drive enrol`; a
    /// vault whose listing names no such drive, so `sync`; or the drives it
    /// has (kotton #491).
    #[test]
    fn a_pin_on_no_drive_is_refused_with_what_this_device_records() {
        let some = no_such_drive("work", &["personal".to_string()], true);
        assert_eq!(
            some,
            "you have no drive called 'work' (you have personal); `drive list` names them"
        );
        let no_vault = no_such_drive("personal", &[], false);
        assert_eq!(
            no_vault,
            "you have no drive called 'personal' yet: this device keeps drives on no vault; \
             `drive enrol <invite>` adds one"
        );
        let unread = no_such_drive("personal", &[], true);
        assert_eq!(
            unread,
            "you have no drive called 'personal' on this device yet: no vault listing it has \
             read names one; `sync` reads them"
        );
        for none in [&no_vault, &unread] {
            assert!(!none.contains("drive list"), "sent to a list it cannot fill: {none}");
        }
    }

    fn claimed(device: &str, drive: &str) -> Claim {
        Claim { device: device.into(), drive: drive.into() }
    }

    /// A device's key, from a seed, as the rule's type.
    fn key(seed: u8) -> VerifyingKey {
        kotton_crypto::ed25519::verifying_key(&ed25519_dalek::SigningKey::from_bytes(&[seed; 32]))
    }

    /// **The telling reads the claims and nothing else, and a removed
    /// device's claim counts for nothing** (kotton #171's rules): a device in
    /// the set that claims the drive keeps it whole; a claim by a device no
    /// longer in the set (`c`, removed) is set aside, though nobody deleted
    /// it; a claim for another drive's id says nothing of this one; a drive
    /// recorded with no id is claimed by nobody.
    #[test]
    fn whole_on_reads_claims_only_and_counts_no_removed_device() {
        let (a, b, c) = (key(1), key(2), key(3));
        let devices = vec![(*a.as_bytes(), THIS_DEVICE.to_string()), (*b.as_bytes(), "laptop".to_string())];
        let claims = vec![claimed(&did_of(&b), FIRST_DRIVE_ID), claimed(&did_of(&c), FIRST_DRIVE_ID), claimed(&did_of(&a), "another-drive")];
        assert_eq!(whole_on(&claims, &devices, Some(FIRST_DRIVE_ID)), ["laptop"]);
        assert_eq!(whole_on(&claims, &devices, Some("another-drive")), [THIS_DEVICE]);
        assert!(whole_on(&claims[1..2], &devices, Some(FIRST_DRIVE_ID)).is_empty(), "a removed device's claim was counted");
        assert!(whole_on(&claims, &devices, None).is_empty());
        assert!(whole_on(&[], &devices, Some(FIRST_DRIVE_ID)).is_empty(), "silence was read as a claim");
    }

    /// An own device's member as an earlier build could have stored it: under
    /// another spelling of its key's `did:key`, which names no key
    /// (`spelled_otherwise`), beside the key's own bytes. Written to the set's
    /// store directly, since its writer refuses such a DID.
    async fn store_as_spelled_otherwise(store: &UserStore, key: &VerifyingKey, label: &str) -> kotton_schemas::membership::Member {
        use kotton_peer::membership::MemberStore as _;
        let m = kotton_schemas::membership::Member {
            did: kotton_crypto::DidKeyMethod::spelled_otherwise(key.as_bytes()).to_string(),
            public_key: *key.as_bytes(),
            role: Role::OwnDevice,
            admitted_by: kotton_schemas::membership::Ceremony::DeviceEnroll,
            added_at: "2026-11-21T00:00:00Z".to_string(),
            posture: Some(Posture::Full),
            label: Some(label.to_string()),
            reach: None,
        };
        assert_ne!(m.did, did_of(key));
        store.member_write(&m.vfs_path(), &serde_json::to_vec(&m).unwrap()).await.unwrap();
        m
    }

    /// **A claim counts for the member that holds the claiming device's key,
    /// and this device is found among the members by its key**
    /// (kottonllc/kotton#597, 29A). This device and a laptop are each in the
    /// set under another spelling of their key's `did:key`, as an earlier
    /// build could have stored them. This device is listed once, as itself;
    /// the laptop's claim, under its key's `did:key` as every device writes
    /// one, counts for the laptop; a claim under the member's DID as stored
    /// names no key and counts for no device; and a second member under the
    /// laptop's key is the same device, listed once, under the label of the
    /// member under its key's own `did:key`. `status` says the same.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_claim_counts_for_the_member_that_holds_its_key_and_this_device_is_listed_once() {
        use kotton_peer::membership::Membership as _;
        let f = fixture().await;
        let (me, laptop) = (key(1), key(2));
        store_as_spelled_otherwise(&f.store, &me, "this desk").await;
        let spelled = store_as_spelled_otherwise(&f.store, &laptop, "laptop").await;

        let found = devices(&f.store, Some(&me)).await;
        assert_eq!(
            found,
            [(*me.as_bytes(), THIS_DEVICE.to_string()), (*laptop.as_bytes(), "laptop".to_string())],
            "this device is listed twice, or a member under another spelling is not its key's"
        );
        let claims = [claimed(&did_of(&laptop), FIRST_DRIVE_ID), claimed(&did_of(&me), "another-drive")];
        assert_eq!(whole_on(&claims, &found, Some(FIRST_DRIVE_ID)), ["laptop"], "the laptop's claim did not count for it");
        assert_eq!(whole_on(&claims, &found, Some("another-drive")), [THIS_DEVICE]);
        assert!(
            whole_on(&[claimed(&spelled.did, FIRST_DRIVE_ID)], &found, Some(FIRST_DRIVE_ID)).is_empty(),
            "a claim under a string that names no key counted for a device"
        );

        let again = kotton_schemas::membership::Member { did: did_of(&laptop), label: Some("laptop again".into()), ..spelled.clone() };
        f.store.write_member(&again).await.unwrap();
        let found = devices(&f.store, Some(&me)).await;
        assert_eq!(found.iter().filter(|(k, _)| k == laptop.as_bytes()).count(), 1, "one key was listed as two devices: {found:?}");
        assert_eq!(found.len(), 2, "{found:?}");
        assert_eq!(
            found[1],
            (*laptop.as_bytes(), "laptop again".to_string()),
            "the device is not named by the member under its key's own did:key"
        );
        // Whatever order the set lists them in: the members under the
        // laptop's key in both orders, beside more under strings that name no
        // key, give the label of the one under its `did:key`.
        let others: Vec<_> = ["did:example:laptop", "did:web:laptop.example"]
            .into_iter()
            .map(|did| kotton_schemas::membership::Member { did: did.into(), label: Some(format!("not {did}")), ..spelled.clone() })
            .collect();
        for listed in [
            [vec![spelled.clone()], others.clone(), vec![again.clone()]].concat(),
            [vec![again.clone()], others.clone(), vec![spelled.clone()]].concat(),
        ] {
            let named = devices_among(listed.clone(), Some(&me));
            assert_eq!(
                named,
                [(*me.as_bytes(), THIS_DEVICE.to_string()), (*laptop.as_bytes(), "laptop again".to_string())],
                "listed as {:?}",
                listed.iter().map(|m| &m.did).collect::<Vec<_>>()
            );
        }
        let none_under_its_did_key = [others.clone(), vec![spelled.clone()]].concat();
        assert_eq!(devices_among(none_under_its_did_key, Some(&me))[1].1, "not did:example:laptop", "with none under its did:key, the first listed");

        Record::new(&f.rt.schema_registry, &f.records).insert(CLAIM_NSID, claims[0].to_record()).await.unwrap();
        claim(&f.rt.schema_registry, &f.records, &[], &first_added(), &did_of(&me)).await.unwrap();
        let status = Read::now(&f.rt, &f.records, &f.store, &f.db, "alice", Some(&me)).await.unwrap().status(&f.db, "alice", None).await.unwrap();
        let personal = status.drives.iter().find(|d| d.name == FIRST_DRIVE_NAME).expect("personal is not in the status");
        let mut whole = personal.pinned_whole.clone();
        whole.sort();
        let mut expected = vec![THIS_DEVICE.to_string(), found.iter().find(|(k, _)| k == laptop.as_bytes()).unwrap().1.clone()];
        expected.sort();
        assert_eq!(whole, expected, "status names a device twice, or misses one");
    }

    /// A daemon, its records and its machine database, for one person, with a
    /// vault recorded as theirs and `personal` listed there.
    struct Fixture {
        _temp: tempfile::TempDir,
        rt: crate::DeviceRuntime,
        store: Arc<UserStore>,
        records: SqliteRecordStore,
        db: Arc<SqlitePool>,
    }

    async fn fixture() -> Fixture {
        use crate::users::DeviceUsers as _;
        let temp = tempfile::TempDir::new().unwrap();
        let secrets = Arc::new(kotton_secret::MemorySecrets::new());
        let rt = crate::DeviceRuntime::new_with_secrets(temp.path().to_path_buf(), crate::config::RuntimeConfig::default(), secrets)
            .await
            .unwrap();
        let (_, store) = rt.create_user("alice", "canyon-orbit-velvet-fish-hospital").await.unwrap();
        let records = kotton_record::open::user_record_store(rt.base_dir(), "alice", rt.secrets()).unwrap();
        let db = Arc::new(kotton_record::open_sqlite(&temp.path().join("machine.db")).await.unwrap());
        crate::db::MIGRATOR.run(db.as_ref()).await.unwrap();
        let vault = ed25519_dalek::SigningKey::from_bytes(&[9; 32]).verifying_key().to_bytes();
        kotton_peer::daemon::db::insert_paired_node(&db, "vault", "alice", &kotton_crypto::ed25519::VerifyingKey::from_bytes(&vault).unwrap(), "[]", 0, None).await.unwrap();
        kotton_peer::daemon::drives::record(&db, "alice", &vault).await.unwrap();
        kotton_peer::daemon::drives::reconcile(&db, "alice", &vault, &[personal_at(1)]).await.unwrap();
        Fixture { _temp: temp, rt, store, records, db }
    }

    /// The ids of the drives added, where the first drive is the one.
    fn first_added() -> BTreeSet<String> {
        [FIRST_DRIVE_ID.to_owned()].into()
    }

    /// **`pin <drive> whole` and `pin <drive> on-demand` each add the drive
    /// here**, and nothing else `pin` sets does: not this device's default,
    /// not a folder's setting, and not `default` for the drive, which is
    /// refused where this device has no default, saying how to give it one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pin_for_a_drive_adds_it() {
        let me = &key(1);
        let drive = || PinScope::Drive { drive: FIRST_DRIVE_NAME.into() };
        for value in [PinValue::Whole, PinValue::OnDemand] {
            let f = fixture().await;
            let set = |scope: PinScope, value: Option<PinValue>| {
                let f = &f;
                async move { super::set(&f.rt, &f.records, &f.store, &f.db, "alice", me, &scope, value).await.unwrap() }
            };
            let is_added = || added::is_added(&f.rt, "alice", FIRST_DRIVE_ID);
            let refused = set(drive(), None).await.unwrap_err();
            assert!(refused.contains("'personal'") && refused.contains("`pin default "), "{refused}");
            set(PinScope::Default, Some(PinValue::Whole)).await.unwrap();
            set(folder("/photos"), Some(PinValue::Whole)).await.unwrap();
            set(drive(), None).await.expect("it follows the default there is");
            assert!(!is_added(), "a setting that is no answer for the drive added it");
            set(drive(), Some(value)).await.unwrap();
            assert!(is_added(), "`pin personal {}` did not add it", value.said());
            set(drive(), None).await.unwrap();
            assert!(is_added(), "`default` took the answer back");
        }
    }

    /// **A drive not added is claimed by nothing and said to be kept by nothing**, though every
    /// setting would keep it whole; a claim there was is withdrawn. Another drive added says
    /// nothing of it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_drive_not_added_is_claimed_by_nothing() {
        let f = fixture().await;
        let me = key(1);
        let whole = [at(PinScope::Drive { drive: FIRST_DRIVE_NAME.into() }, PinValue::Whole)];
        let claims_of = |added: BTreeSet<String>| {
            let (f, whole) = (&f, &whole);
            async move {
                claim(&f.rt.schema_registry, &f.records, whole, &added, &did_of(&me)).await.unwrap();
                claims(&f.rt.schema_registry, &f.records).await.unwrap().len()
            }
        };
        let kept = || async {
            let read = Read::now(&f.rt, &f.records, &f.store, &f.db, "alice", Some(&me)).await.unwrap();
            read.status(&f.db, "alice", None).await.unwrap().drives.remove(0).keeps
        };
        assert_eq!(claims_of(["another".to_owned()].into()).await, 0);
        assert_eq!(kept().await, None);
        assert_eq!(claims_of(first_added()).await, 1);
        added::add(&f.rt, &f.db, "alice", FIRST_DRIVE_ID).await.unwrap();
        assert_eq!(kept().await, Some(PinValue::Whole));
        assert_eq!(claims_of(BTreeSet::new()).await, 0, "the claim was not withdrawn");
    }

    /// **The index alone is what a pass keeps of a drive not added**: none of the person's files,
    /// and each of the daemon's own objects, by no setting and with no bound.
    #[test]
    fn the_index_and_the_daemons_own_objects_are_kept_of_a_drive_not_added() {
        for lets_go in [true, false] {
            let keep = keep_the_index(lets_go);
            assert_eq!((keep.whole)("files/photos/a.jpg"), None);
            assert_eq!((keep.whole)("network/members/did"), Some(String::new()));
            assert_eq!((keep.budget, keep.lets_go), (None, lets_go));
        }
    }

    /// `personal` as a vault lists it: a made tree sealed with the first
    /// drive's id.
    fn personal_at(tree: u8) -> kotton_peer::daemon::drives::Listed {
        kotton_peer::daemon::drives::Listed {
            tree: kotton_wire::ipc::MadeDrive([tree; 16]).tree(),
            name: FIRST_DRIVE_NAME.into(),
            id: FIRST_DRIVE_ID.into(),
            called: None,
        }
    }

    impl Fixture {
        async fn rows(&self, nsid: &str) -> Vec<Value> {
            Record::new(&self.rt.schema_registry, &self.records).query(nsid, Vec::new(), None, None, None).await.unwrap()
        }
        /// The record store's version of `id`: its revision, which every
        /// write raises (kotton #158), and whether it is a tombstone.
        async fn version(&self, id: &str) -> Option<(i64, bool)> {
            use kotton_record::record_store::RecordStore as _;
            self.records.export_changeset(0).await.unwrap().into_iter().find(|r| r.id == id).map(|r| (r.revision, r.deleted_at.is_some()))
        }
    }

    /// **Settings stay in the device's own database, and none is written to
    /// any drive** (kotton #171's first clause): `pin` at every scope keeps a
    /// row in `pin_settings`, and the person's record store — what rides the
    /// history log to the drive — holds no `pin` record and no
    /// record but this device's one claim.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn settings_stay_in_the_devices_own_database_and_none_reaches_a_drive() {
        let f = fixture().await;
        let me = &key(1);
        let set = |scope: PinScope, value: Option<PinValue>| {
            let f = &f;
            async move { super::set(&f.rt, &f.records, &f.store, &f.db, "alice", me, &scope, value).await.unwrap().unwrap() }
        };
        set(PinScope::Default, Some(PinValue::OnDemand)).await;
        set(PinScope::Drive { drive: FIRST_DRIVE_NAME.into() }, Some(PinValue::Whole)).await;
        let read = set(PinScope::Folder { drive: FIRST_DRIVE_NAME.into(), folder: "/raw".into() }, Some(PinValue::OnDemand)).await;
        assert_eq!((read.default, read.exceptions.len()), (PinValue::OnDemand, 2), "{read:?}");
        let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pin_settings WHERE user_id = 'alice'").fetch_one(f.db.as_ref()).await.unwrap();
        assert_eq!(rows, 3, "a setting is not in the device's own database");
        assert!(f.rows(PIN_NSID).await.is_empty(), "a setting was written to the record log");
        use kotton_record::record_store::RecordStore as _;
        let log = f.records.export_changeset(0).await.unwrap();
        assert!(log.iter().all(|r| r.schema_nsid != PIN_NSID), "a setting rides the log: {log:?}");
        // A folder on demand: the drive is not kept whole, so nothing is claimed.
        assert!(f.rows(CLAIM_NSID).await.is_empty(), "a device keeping a folder on demand claims the drive whole");
    }

    /// **Each device writes only its own claim; a claim is written by `pin …
    /// whole`, withdrawn by a delete at `pin … on-demand`, and written again —
    /// each a new version, so each replicates** (kotton #171's rules, on
    /// #158). Another device's claim, as a pass brought it, is never touched.
    /// And the cost is bounded: a claim already there is not written again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_device_writes_only_its_own_claim_and_withdraws_it_by_a_delete() {
        let f = fixture().await;
        let me_key = &key(1);
        let me_did = did_of(me_key);
        let me = me_did.as_str();
        let other = claimed("did:key:z6Mkother", FIRST_DRIVE_ID);
        Record::new(&f.rt.schema_registry, &f.records).insert(CLAIM_NSID, other.to_record()).await.unwrap();
        let mine = claimed(me, FIRST_DRIVE_ID);
        let personal = PinScope::Drive { drive: FIRST_DRIVE_NAME.into() };
        let set = |value: PinValue| {
            let (f, personal) = (&f, personal.clone());
            async move { super::set(&f.rt, &f.records, &f.store, &f.db, "alice", me_key, &personal, Some(value)).await.unwrap().unwrap() }
        };

        set(PinValue::Whole).await;
        let written = f.version(&mine.record_id()).await.expect("`pin personal whole` wrote no claim");
        assert!(!written.1);
        let all = settings(&f.db, "alice").await.unwrap();
        assert!(!claim(&f.rt.schema_registry, &f.records, &all, &first_added(), me).await.unwrap(), "a claim already there was written again");
        assert_eq!(f.version(&mine.record_id()).await, Some(written), "a claim already there was written again");

        set(PinValue::OnDemand).await;
        let withdrawn = f.version(&mine.record_id()).await.expect("the withdrawn claim left no tombstone");
        assert!(withdrawn.1 && withdrawn.0 > written.0, "the withdrawal is not a delete of a later version: {withdrawn:?}");
        set(PinValue::Whole).await;
        let again = f.version(&mine.record_id()).await.unwrap();
        assert!(!again.1 && again.0 > withdrawn.0, "the claim made again is not a later version: {again:?}");

        let claims = claims(&f.rt.schema_registry, &f.records).await.unwrap();
        assert!(claims.contains(&other), "this device touched another device's claim");
        assert_eq!(claims.iter().filter(|c| c.device == me).count(), 1, "one record per device and drive");
        assert_eq!(f.version(&other.record_id()).await.map(|v| v.1), Some(false));
    }

    /// **A withdrawal is idempotent, so two callers withdrawing at once both
    /// succeed** (what `stating_the_default_does_not_write_over_one_stated_meanwhile`
    /// held of the default before settings left the drive, in its new shape).
    /// `pin … on-demand` runs [`claim`] while a pass runs it too, and the first
    /// `status` after an upgrade runs [`migrate`] while the first pass does:
    /// twenty rounds of each pair at once end with both `Ok` and one tombstone
    /// at a higher revision than the record withdrawn. No lock holds it: a
    /// record this device finds already deleted was deleted by this device.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn two_withdrawals_at_once_both_succeed_and_leave_one_tombstone() {
        let f = fixture().await;
        let me = "did:key:z6Mkme";
        let (registry, records, added) = (&f.rt.schema_registry, &f.records, first_added());
        let mine = claimed(me, FIRST_DRIVE_ID);
        let whole = [at(PinScope::Default, PinValue::Whole)];
        let on_demand = [at(PinScope::Default, PinValue::OnDemand)];
        for round in 0..20 {
            assert!(claim(registry, records, &whole, &added, me).await.unwrap(), "round {round}: no claim was made");
            let made = f.version(&mine.record_id()).await.unwrap();
            let (one, two) = tokio::join!(claim(registry, records, &on_demand, &added, me), claim(registry, records, &on_demand, &added, me));
            assert!(one.is_ok() && two.is_ok(), "round {round}: a withdrawal at once failed: {one:?} {two:?}");
            let left = f.version(&mine.record_id()).await.unwrap();
            assert!(left.1 && left.0 > made.0, "round {round}: no tombstone above {made:?}: {left:?}");

            let id = format!("pin-round-{round}");
            let row = json!({"id": id, "device": me, "scope": "folder", "drive": FIRST_DRIVE_NAME, "folder": format!("/r{round}"), "value": "whole"});
            Record::new(registry, records).insert(PIN_NSID, row).await.unwrap();
            let written = f.version(&id).await.unwrap();
            let (one, two) = tokio::join!(migrate(registry, records, &f.db, "alice", me), migrate(registry, records, &f.db, "alice", me));
            assert!(one.is_ok() && two.is_ok(), "round {round}: a migration at once failed: {one:?} {two:?}");
            let left = f.version(&id).await.unwrap();
            assert!(left.1 && left.0 > written.0, "round {round}: no tombstone above {written:?}: {left:?}");
            let folder = PinScope::Folder { drive: FIRST_DRIVE_NAME.into(), folder: format!("/r{round}") };
            assert!(settings(&f.db, "alice").await.unwrap().iter().any(|s| s.scope == folder), "round {round}: the setting was not moved");
        }
    }

    /// **What kotton #155 wrote is migrated in place**: this device's
    /// `pin` records move into its own database and are deleted
    /// from the log; another device's are left; a setting stated here since
    /// is not written over; and a second run moves nothing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_settings_155_wrote_move_into_the_devices_own_database() {
        let f = fixture().await;
        let me = "did:key:z6Mkme";
        let as_155 = |device: &str, scope: &str, drive: Option<&str>, folder: Option<&str>, value: &str| {
            json!({
                "id": format!("pin-{}", blake3::hash(format!("{device}{scope}{drive:?}{folder:?}").as_bytes()).to_hex()),
                "device": device, "scope": scope, "drive": drive, "folder": folder, "value": value,
            })
        };
        let writer = Record::new(&f.rt.schema_registry, &f.records);
        for body in [
            as_155(me, "default", None, None, "on-demand"),
            as_155(me, "folder", Some(FIRST_DRIVE_NAME), Some("/photos"), "whole"),
            as_155(me, "drive", Some(FIRST_DRIVE_NAME), None, "on-demand"),
            as_155("did:key:z6Mkother", "default", None, None, "whole"),
        ] {
            writer.insert(PIN_NSID, body).await.unwrap();
        }
        write(&f.db, "alice", &PinScope::Drive { drive: FIRST_DRIVE_NAME.into() }, Some(PinValue::Whole)).await.unwrap();

        assert_eq!(migrate(&f.rt.schema_registry, &f.records, &f.db, "alice", me).await.unwrap(), 3);
        let mut all = settings(&f.db, "alice").await.unwrap();
        all.sort_by_key(|s| s.scope.said());
        assert_eq!(
            all,
            [
                at(PinScope::Default, PinValue::OnDemand),
                at(PinScope::Drive { drive: FIRST_DRIVE_NAME.into() }, PinValue::Whole),
                at(PinScope::Folder { drive: FIRST_DRIVE_NAME.into(), folder: "/photos".into() }, PinValue::Whole),
            ],
            "the stated setting was written over, or a record was not moved"
        );
        let left = f.rows(PIN_NSID).await;
        assert_eq!(left.len(), 1, "this device's records were not deleted, or another's were: {left:?}");
        assert_eq!(left[0]["device"], "did:key:z6Mkother");
        assert_eq!(migrate(&f.rt.schema_registry, &f.records, &f.db, "alice", me).await.unwrap(), 0, "a second run moved something");
    }

    /// **A folder no setting could keep is never kept**, whatever client
    /// sent it: `pins::set` holds every scope to `PinScope::normalised`, the
    /// normaliser `parse` ends in. `/photos/` is kept as `/photos`, and then
    /// keeps `/photos/x` whole; `photos` and `""` are refused with a sentence
    /// and nothing is written.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_folder_is_held_to_its_form_where_the_setting_is_kept() {
        let f = fixture().await;
        let me = &key(1);
        let folder = |p: &str| PinScope::Folder { drive: FIRST_DRIVE_NAME.into(), folder: p.into() };
        let set = |scope: PinScope| {
            let f = &f;
            async move { super::set(&f.rt, &f.records, &f.store, &f.db, "alice", me, &scope, Some(PinValue::Whole)).await.unwrap() }
        };
        set(PinScope::Default).await.unwrap();
        write(&f.db, "alice", &PinScope::Default, Some(PinValue::OnDemand)).await.unwrap();
        for bad in ["photos", ""] {
            let refused = set(folder(bad)).await.expect_err("a folder no setting could keep was kept");
            assert!(refused.contains("beginning '/'"), "{bad:?}: {refused}");
        }
        let kept = set(folder("/photos/")).await.unwrap();
        assert_eq!(kept.exceptions.iter().map(|s| s.scope.clone()).collect::<Vec<_>>(), [folder("/photos")]);
        let all = settings(&f.db, "alice").await.unwrap();
        assert_eq!(resolve(&all, FIRST_DRIVE_NAME, Some("/photos/x")).0, PinValue::Whole);
        assert_eq!(resolve(&all, FIRST_DRIVE_NAME, Some("/notes/x")).0, PinValue::OnDemand);
        assert!(write(&f.db, "alice", &PinScope::Default, None).await.is_err(), "the default was told to follow nothing");
    }

    /// **A drive that no longer exists is told of to nobody, and a claim for
    /// it counts for nothing** (kotton #171: a retired drive leaves no claim
    /// behind): the telling walks the drives this device records, never the
    /// claims, so a claim naming an id no recorded drive has — a drive moved
    /// away and retired here — is neither a notice nor a keeper; the first
    /// drive, claimed by nobody, is told of.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_retired_drive_leaves_no_claim_in_the_telling() {
        let f = fixture().await;
        let me = key(1);
        let devices = vec![(*me.as_bytes(), THIS_DEVICE.to_string())];
        let claims = vec![claimed(&did_of(&me), &"ab".repeat(16))];
        let told = notices(&f.db, "alice", &claims, &devices).await.unwrap();
        assert_eq!(told, [PinNotice::NoWholeDevice { drive: FIRST_DRIVE_NAME.into() }], "{told:?}");
        let claims = vec![claimed(&did_of(&me), FIRST_DRIVE_ID)];
        assert!(notices(&f.db, "alice", &claims, &devices).await.unwrap().is_empty());
    }

    /// **`personal`'s notices come first** (kotton-protocol's storage model; kotton #124): that no
    /// device keeps it whole is said before another drive's, since losing the
    /// one vault it lives on then loses it; a person whose vaults list no
    /// `personal` is told it is not found, as this device's tree then syncs
    /// with nothing; and two vaults listing a tree sealed as it are named,
    /// with the one this device keeps syncing with when it synced with one
    /// before, and none when it did not.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn personal_is_told_of_first_where_it_is_not_found_found_twice_or_kept_whole_by_none() {
        use kotton_peer::daemon::drives as record;
        let f = fixture().await;
        let home = ed25519_dalek::SigningKey::from_bytes(&[9; 32]).verifying_key().to_bytes();
        let photos = record::Listed { tree: kotton_wire::ipc::MadeDrive([2; 16]).tree(), name: "photos".into(), id: "ab".repeat(16), called: None };
        record::reconcile(&f.db, "alice", &home, &[photos.clone(), personal_at(1)]).await.unwrap();
        let me = key(1);
        let devices = vec![(*me.as_bytes(), THIS_DEVICE.to_string())];
        let told = notices(&f.db, "alice", &[], &devices).await.unwrap();
        assert_eq!(
            told,
            [PinNotice::NoWholeDevice { drive: FIRST_DRIVE_NAME.into() }, PinNotice::NoWholeDevice { drive: "photos".into() }],
            "personal is not told of first"
        );

        record::reconcile(&f.db, "alice", &home, &[photos]).await.unwrap();
        let told = notices(&f.db, "alice", &[claimed(&did_of(&me), FIRST_DRIVE_ID)], &devices).await.unwrap();
        assert_eq!(told[0], PinNotice::NotFound { drive: FIRST_DRIVE_NAME.into() }, "{told:?}");

        // A second vault, and personal at both.
        let office = ed25519_dalek::SigningKey::from_bytes(&[4; 32]).verifying_key().to_bytes();
        kotton_peer::daemon::db::insert_paired_node(&f.db, "office", "alice", &kotton_crypto::ed25519::VerifyingKey::from_bytes(&office).unwrap(), "[]", 0, None).await.unwrap();
        record::record(&f.db, "alice", &office).await.unwrap();
        record::reconcile(&f.db, "alice", &home, &[personal_at(1)]).await.unwrap();
        record::reconcile(&f.db, "alice", &office, &[personal_at(3)]).await.unwrap();
        let mut vaults = vec![(home, "vault".to_string()), (office, "office".to_string())];
        vaults.sort();
        let vaults: Vec<String> = vaults.into_iter().map(|(_, label)| label).collect();
        let claims = [claimed(&did_of(&me), FIRST_DRIVE_ID)];
        let told = notices(&f.db, "alice", &claims, &devices).await.unwrap();
        assert_eq!(told, [PinNotice::Twice { drive: FIRST_DRIVE_NAME.into(), vaults: vaults.clone(), synced: None, moving: None }]);
        record::mark_synced(&f.db, "alice", &office, &personal_at(3).tree).await.unwrap();
        let told = notices(&f.db, "alice", &claims, &devices).await.unwrap();
        assert_eq!(told, [PinNotice::Twice { drive: FIRST_DRIVE_NAME.into(), vaults: vaults.clone(), synced: Some("office".into()), moving: None }]);
        // The two are what this device's own move to the office left: the
        // notice names where to rerun it.
        let begun = record::MoveBegun { from: (home, personal_at(1).tree), to: (office, personal_at(3).tree) };
        record::begin_move(&f.db, "alice", &begun).await.unwrap();
        let told = notices(&f.db, "alice", &claims, &devices).await.unwrap();
        assert_eq!(
            told,
            [PinNotice::Twice { drive: FIRST_DRIVE_NAME.into(), vaults, synced: Some("office".into()), moving: Some("office".into()) }]
        );
        assert!(told[0].said().contains("`drive move personal --to office` on this device finishes the move"), "{}", told[0].said());
    }

    /// **`status` says of a drive what the last pass with it kept back**, found by the drive's id and
    /// for its person alone; the next pass's numbers stand in place of the last's, and a pass that kept
    /// nothing back leaves nothing to say.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn status_says_what_the_last_pass_with_a_drive_kept_back() {
        use kotton_peer::daemon::drives as record;
        let f = fixture().await;
        let home = ed25519_dalek::SigningKey::from_bytes(&[9; 32]).verifying_key().to_bytes();
        let photos = record::Listed { tree: kotton_wire::ipc::MadeDrive([2; 16]).tree(), name: "photos".into(), id: "ab".repeat(16), called: None };
        record::reconcile(&f.db, "alice", &home, &[photos.clone(), personal_at(1)]).await.unwrap();
        let said = || async {
            let read = Read::now(&f.rt, &f.records, &f.store, &f.db, "alice", Some(&key(1))).await.unwrap();
            let drives = read.status(&f.db, "alice", None).await.unwrap().drives;
            let of = |name: &str| drives.iter().find(|d| d.name == name).unwrap().kept_back;
            (of(FIRST_DRIVE_NAME), of("photos"))
        };
        let none = KeptBack::default();
        let (away, unshown) = (KeptBack { not_at_host: 2, not_shown: 0 }, KeptBack { not_at_host: 1, not_shown: 3 });
        note_kept_back(&f.db, "bob", FIRST_DRIVE_ID, away).await.unwrap();
        assert_eq!(said().await, (none, none), "another person's");
        note_kept_back(&f.db, "alice", FIRST_DRIVE_ID, away).await.unwrap();
        assert_eq!(said().await, (away, none));
        note_kept_back(&f.db, "alice", &photos.id, unshown).await.unwrap();
        note_kept_back(&f.db, "alice", FIRST_DRIVE_ID, unshown).await.unwrap();
        assert_eq!(said().await, (unshown, unshown));
        note_kept_back(&f.db, "alice", FIRST_DRIVE_ID, none).await.unwrap();
        assert_eq!(said().await, (none, unshown));
    }

    /// **The mark that something is unsent stands beside what a pass kept back**: neither clears
    /// the other, `status` says nothing of the mark, it is for its person and drive alone, and the
    /// row goes once it says nothing.
    #[tokio::test]
    async fn the_unsent_mark_and_what_a_pass_kept_back_clear_apart() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::db::open_machine_db(dir.path().join("agent.db")).await.unwrap();
        let marked = |person: &'static str, drive: &'static str| is_marked_unsent(&db, person, drive);
        let rows = || async { sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM kept_back").fetch_one(&db).await.unwrap() };
        let (none, away) = (KeptBack::default(), KeptBack { not_at_host: 2, not_shown: 1 });
        for _ in 0..2 {
            mark_unsent(&db, "alice", "one", true).await.unwrap();
        }
        assert_eq!(kept_back(&db, "alice", "one").await.unwrap(), none);
        assert!(!marked("alice", "two").await.unwrap() && !marked("bob", "one").await.unwrap());
        for kept in [away, none] {
            note_kept_back(&db, "alice", "one", kept).await.unwrap();
            assert_eq!(kept_back(&db, "alice", "one").await.unwrap(), kept);
            assert!(marked("alice", "one").await.unwrap(), "{kept:?} cleared the mark");
        }
        note_kept_back(&db, "alice", "one", away).await.unwrap();
        mark_unsent(&db, "alice", "one", false).await.unwrap();
        assert!(!marked("alice", "one").await.unwrap());
        assert_eq!((kept_back(&db, "alice", "one").await.unwrap(), rows().await), (away, 1));
        note_kept_back(&db, "alice", "one", none).await.unwrap();
        mark_unsent(&db, "alice", "one", false).await.unwrap();
        assert_eq!(rows().await, 0);
    }

    /// The record is the claim, field for field — the device and the drive
    /// and nothing else — and its id is the two, so a device claims a drive
    /// once.
    #[test]
    fn a_claim_is_one_record_per_device_and_drive() {
        let c = claimed("did:key:z6Mk", FIRST_DRIVE_ID);
        assert_eq!(Claim::from_record(&c.to_record()).unwrap(), c);
        assert_eq!(c.record_id(), claimed("did:key:z6Mk", FIRST_DRIVE_ID).record_id());
        assert_ne!(c.record_id(), claimed("did:key:other", FIRST_DRIVE_ID).record_id());
        assert_ne!(c.record_id(), claimed("did:key:z6Mk", "another").record_id());
        let schema = kotton_schemas::core::CoreSchema::KeepsWhole.definition();
        let fields: Vec<&str> = schema.fields.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(fields, ["device", "drive"], "a claim carries more than the device and the drive");
        let body = c.to_record();
        let mut keys: Vec<&str> = body.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort();
        assert_eq!(keys, ["device", "drive", "id"]);
    }
}
