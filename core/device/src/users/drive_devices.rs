// SPDX-License-Identifier: AGPL-3.0-or-later
//! Introducing a person's devices to their drives, and withdrawing them:
//! pairing introduces a device's key to the set a drive admits.
//!
//! A drive — a tenancy on a vault — holds no data keys, so it cannot read the
//! person's member list; it admits the device that enrolled it, and learns of
//! every other one from this. **The device that admits a new device of the
//! person's tells each drive the person has enrolled**, at the ceremony's end,
//! in a `TenantDevice` request signed under the identity; **and `device revoke`
//! withdraws it the same way.** The drive checks the signature against the
//! identity's current key in the key log it keeps (`kvaultd::devices`).
//!
//! Only a device holding the identity's signing key can say this: a device
//! that joined holds no part of the identity's key, and introduces nobody. That is the device
//! that ran the ceremony, which is the one that calls [`introduce`].
//!
//! Drive by drive and bounded: a drive that is asleep is not told, and what
//! came of each is returned ([`Told`]). At a ceremony's end a drive that was
//! not told is logged and the device is refused there; at revoke the person is
//! told by name which drives still admit the device ([`revoke`]).
//!
//! **Owed withdrawals** (kottonllc/kotton#977). A withdrawal is owed to each
//! of the person's drives from before the first is told until that drive
//! answers that it took it: it is queued in this device's database
//! (`withdrawals_owed`) before any drive is asked, a drive's row goes when it
//! takes it, and every later sync pass tells each drive still owed one again
//! ([`tell_owed`]), so a drive that was asleep at `device revoke` is told when
//! it wakes, across a restart of this device. What is told again is the one
//! withdrawal, its time as it was said, signed afresh under the identity's
//! current key, since that is the key a drive checks it under. A drive that
//! took it is not told again. An introduction of the same key takes the
//! place of a withdrawal still owed: the person's later word is that the
//! device is admitted ([`introduce`]).
//!
//! **Owed introductions** (kottonllc/kotton#1321) are the same for the other
//! word: an introduction is owed to each drive until it takes it
//! (`introductions_owed`), and [`tell_owed`] tells it again. Removing the
//! device here deletes what is owed for it ([`withdraw`]), and one the person's
//! set no longer names is not told again ([`named_computers`]).
//!
//! **A host enrolled later** is introduced to the person's other computers at
//! the end of its enrolment ([`introduce_others_to`]), so one that joined
//! before the host existed is admitted there with no second pairing. Those
//! are the computers this device admitted at a pairing and introduced
//! (`introduced_devices`) that the person's set still names. The set alone
//! introduces nobody: every device of the person's writes it, and a drive's
//! rule is that only the identity introduces.
//!
//! **Which nodes are drives** is the drive record this device keeps
//! ([`kotton_peer::daemon::drives`]: the vault's key and the tenancy, and the
//! node it is reached through), which enrolling a vault and `kotton id recover`
//! both write — never a paired node row's posture, which a vault added by
//! address does not carry.

use crate::DeviceRuntime;
use kotton_wire::ipc::{TenantDeviceAct, TenantDeviceChange, UserResponse, VaultPeerRequest};
use kotton_wire::peer::PairedNode;
use sqlx::SqlitePool;
use std::sync::Arc;
use std::time::Duration;

/// How long one drive is given to answer.
const EACH_DRIVE: Duration = Duration::from_secs(15);

/// What telling the person's drives of a device came to.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Told {
    /// Every drive the person has enrolled, by its row's id.
    pub drives: Vec<String>,
    /// The drives that took the change.
    pub took: Vec<String>,
    /// The drives that did not, each with why.
    pub missed: Vec<(String, String)>,
    /// Of `missed`, the drives the change is still owed to, which every
    /// later sync pass tells again ([`tell_owed`]).
    pub owed: Vec<String>,
    /// Whether this device holds the identity's signing key. Without it no
    /// drive is told anything, and `took` is empty.
    pub holds_identity: bool,
}

impl Told {
    /// Every drive took it — vacuously, when the person has none.
    pub fn all_took(&self) -> bool {
        self.took.len() == self.drives.len()
    }
}

/// Tell each of `user_id`'s drives to admit `device` from now on. A withdrawal
/// of its key still owed to any drive is not told again: this is the person's
/// later word ([`forgo`]). Where that cannot be set aside, the introduction
/// still goes ahead, and the next pass withdraws the device at each drive
/// still owed it: the error is toward refusing the device, which is logged.
pub async fn introduce(runtime: &DeviceRuntime, db: &Arc<SqlitePool>, user_id: &str, device: &PairedNode) -> Told {
    if let Err(e) = forgo(db, user_id, &device.public_key).await {
        tracing::warn!(user_id, error = %e, "a withdrawal still owed for a device introduced again was not set aside");
    }
    tell(runtime, db, user_id, device, TenantDeviceAct::Admit).await
}

/// **Tell `host`, which this device just enrolled and recorded, of each of
/// `user_id`'s other computers** (*A host enrolled later*, module doc): over
/// one connection, within [`EACH_DRIVE`], and owed until it takes each. With
/// no other computer to tell of, or no identity here, nothing is dialled.
pub async fn introduce_others_to(
    runtime: &DeviceRuntime,
    store: &dyn kotton_peer::membership::MemberStore,
    db: &Arc<SqlitePool>,
    user_id: &str,
    host: &PairedNode,
) -> Told {
    if identity_key(runtime, user_id).is_none() {
        return Told::default();
    }
    let owed = async {
        let now = u64::try_from(kotton_common::time::now_millis()).unwrap_or(0);
        for member in named_computers(store).await? {
            let Some(computer) = member_as_node(&member) else { continue };
            owe(db, user_id, std::slice::from_ref(host), &change_for(&computer, TenantDeviceAct::Admit, now)).await?;
        }
        introductions_owed(db, user_id).await
    };
    let mut rows = match owed.await {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!(user_id, error = %e, "a host just enrolled was not told of the person's other computers");
            return Told::default();
        }
    };
    rows.retain(|o| o.vault_key == host.public_key);
    let signed = sign_owed(user_id, identity_key(runtime, user_id).as_ref(), rows);
    let mut reach = Dialled { runtime, user_id };
    Box::pin(told_again(db, user_id, Some(store), signed, &mut reach)).await
}

/// The person's computers as their set names them here now: the only ones a
/// host is introduced to, at its enrolment and whenever it is told again.
async fn named_computers(
    store: &dyn kotton_peer::membership::MemberStore,
) -> std::io::Result<Vec<kotton_schemas::membership::Member>> {
    use kotton_peer::membership::Membership as _;
    use kotton_schemas::membership::Posture;
    let mut members = store.list_members().await.map_err(std::io::Error::other)?;
    members.retain(|m| m.is_own_device() && m.posture == Some(Posture::Full));
    Ok(members)
}

/// Whether `change` may be told by the person's set: a withdrawal always, and
/// an introduction while the set names its key among [`named_computers`]. A
/// set not open here, or that does not read, names nobody this pass.
async fn set_allows(
    store: Option<&dyn kotton_peer::membership::MemberStore>,
    user_id: &str,
    change: &TenantDeviceChange,
) -> bool {
    if change.act == TenantDeviceAct::Withdraw {
        return true;
    }
    let Some(store) = store else { return false };
    match named_computers(store).await {
        Ok(named) => named.iter().any(|m| m.public_key == change.public_key),
        Err(e) => {
            tracing::warn!(user_id, error = %e, "the person's set did not read, so an introduction owed is not told this pass");
            false
        }
    }
}

/// Tell each of `user_id`'s drives to admit `device` no longer. It is first
/// no computer to introduce, and no introduction of it is owed ([`retract`]),
/// before the drives are listed: a host enrolled meanwhile is either listed
/// here, and so told, or is never introduced to it.
pub async fn withdraw(runtime: &DeviceRuntime, db: &Arc<SqlitePool>, user_id: &str, device: &PairedNode) -> Told {
    if let Err(e) = retract(db, user_id, &device.public_key).await {
        tracing::warn!(user_id, error = %e, "an introduction still owed for a device withdrawn was not set aside");
    }
    tell(runtime, db, user_id, device, TenantDeviceAct::Withdraw).await
}

/// The identity's signing key, when this device holds it.
fn identity_key(runtime: &DeviceRuntime, user_id: &str) -> Option<ed25519_dalek::SigningKey> {
    kotton_peer::daemon::nodes::load_signing_key(user_id, runtime.secrets()).ok()
}

/// The change, signed under the identity: `None` when this device does not
/// hold the identity's signing key.
pub fn signed_change(
    runtime: &DeviceRuntime,
    user_id: &str,
    device: &PairedNode,
    act: TenantDeviceAct,
) -> Option<(TenantDeviceChange, Vec<u8>)> {
    use ed25519_dalek::Signer as _;
    let identity = identity_key(runtime, user_id)?;
    let change = change_for(device, act, u64::try_from(kotton_common::time::now_millis()).unwrap_or(0));
    let signature = identity.sign(&change.signed_bytes(user_id)).to_bytes().to_vec();
    Some((change, signature))
}

/// The change a drive is told of `device`. Its key is named by the `did:key` the
/// derivation makes of the row's bytes, never by the DID stored beside them,
/// which may be another spelling (kottonllc/kotton#597): a row stands by its
/// bytes, so a device under such a row is admitted at its person's drive as
/// any other is. Where the bytes are no key the row's DID is told as stored,
/// so a withdrawal is matched to what the drive stored for it; an admit under
/// them is refused at the drive, which says why.
pub fn change_for(device: &PairedNode, act: TenantDeviceAct, said_at_ms: u64) -> TenantDeviceChange {
    let device_did = kotton_crypto::DidKeyMethod::from_public_key_bytes(&device.public_key)
        .map(|did| did.to_string())
        .unwrap_or_else(|_| device.device_did.to_string());
    TenantDeviceChange { act, device_did, public_key: device.public_key, said_at_ms }
}

/// A member of the person's set as the node a drive is told of: its DID as
/// stored and its stored bytes, under its label or its DID. `None` when the DID
/// as stored does not read as a DID.
fn member_as_node(member: &kotton_schemas::membership::Member) -> Option<PairedNode> {
    Some(PairedNode {
        id: member.label.clone().unwrap_or_else(|| member.did.clone()),
        device_did: kotton_wire::did::Did::parse(&member.did).ok()?,
        public_key: member.public_key,
        paired_at: 0,
        addresses: Vec::new(),
        relay_url: None,
        posture: member.posture.map(|p| p.as_str().to_string()),
    })
}

/// The nodes `user_id`'s drives are reached through, other than `device`
/// itself, as the drive record names them.
async fn drives_of(db: &Arc<SqlitePool>, user_id: &str, device: &PairedNode) -> std::io::Result<Vec<PairedNode>> {
    let drives = kotton_peer::daemon::drives::nodes(db, user_id).await?;
    Ok(drives.into_iter().filter(|d| d.public_key != device.public_key).collect())
}

async fn tell(
    runtime: &DeviceRuntime,
    db: &Arc<SqlitePool>,
    user_id: &str,
    device: &PairedNode,
    act: TenantDeviceAct,
) -> Told {
    let mut told = Told { holds_identity: identity_key(runtime, user_id).is_some(), ..Told::default() };
    let drives = match drives_of(db, user_id, device).await {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!(user_id, error = %e, "could not list the person's drives to tell them of a device");
            told.missed.push(("(the person's drives)".to_string(), format!("could not be listed: {e}")));
            return told;
        }
    };
    told.drives = drives.iter().map(|d| d.id.clone()).collect();
    if drives.is_empty() {
        return told;
    }
    let Some((change, signature)) = signed_change(runtime, user_id, device, act) else {
        tracing::warn!(user_id, "this device does not hold the identity, so it tells no drive of another device");
        told.missed = told.drives.iter().map(|d| (d.clone(), "this device does not hold the identity".to_string())).collect();
        return told;
    };
    // Boxed, here and below: the telling and each dial are on the heap, so a
    // caller's future (a request's dispatch, a pass) grows by a pointer.
    Box::pin(told_drives(db, user_id, drives, change, signature, told, |drive, request| {
        Box::pin(ask(runtime, drive, user_id, request))
    }))
    .await
}

/// Tell each of `drives` `change`, signed: what [`tell`] does once it holds the
/// signature, with `ask` the one call that reaches a drive ([`ask`]).
async fn told_drives<A, F>(
    db: &SqlitePool,
    user_id: &str,
    drives: Vec<PairedNode>,
    change: TenantDeviceChange,
    signature: Vec<u8>,
    mut told: Told,
    mut ask: A,
) -> Told
where
    A: FnMut(PairedNode, VaultPeerRequest) -> F,
    F: std::future::Future<Output = Result<(), String>>,
{
    let act = change.act;
    // A change is owed to every drive before the first is asked, so a stop
    // anywhere after this leaves each drive that has not taken it owed.
    let owing = match owe(db, user_id, &drives, &change).await {
        Ok(owing) => owing,
        Err(e) => {
            tracing::warn!(user_id, act = ?act, error = %e, "a change was not queued, so a drive that misses it is not told again");
            false
        }
    };
    let request = VaultPeerRequest::TenantDevice { user_id: user_id.to_string(), change: change.clone(), signature };
    for drive in drives {
        let id = drive.id.clone();
        let vault_key = drive.public_key;
        match ask(drive, request.clone()).await {
            Ok(()) => {
                if owing {
                    settle(db, user_id, &vault_key, &change).await;
                }
                told.took.push(id);
            }
            Err(e) => {
                tracing::warn!(user_id, drive = %id, act = ?act, error = %e, "a drive was not told of a device");
                if owing {
                    told.owed.push(id.clone());
                }
                told.missed.push((id, e));
            }
        }
    }
    told
}

/// Ask `drive` to take `request`, a change to `user_id`'s devices there,
/// within [`EACH_DRIVE`]: taken, or why not ([`drive_took`]).
async fn ask(runtime: &DeviceRuntime, drive: PairedNode, user_id: &str, request: VaultPeerRequest) -> Result<(), String> {
    tokio::time::timeout(EACH_DRIVE, async {
        let client = runtime.dialer().connect(drive, user_id).await.map_err(|e| e.to_string())?;
        drive_took(client.send_to_vault(&request).await.map_err(|e| e.to_string())?)
    })
    .await
    .unwrap_or_else(|_| Err("the drive did not answer in time".to_string()))
}

/// A change owed to one of the person's drives: the drive's vault, as the
/// drive record names it, and the change as it was said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owed {
    /// The key of the vault the drive is kept at.
    pub vault_key: [u8; 32],
    /// The withdrawal or the introduction.
    pub change: TenantDeviceChange,
}

fn db_err(e: sqlx::Error) -> std::io::Error {
    std::io::Error::other(e.to_string())
}

/// The table that holds what is owed of `act`.
fn owed_in(act: TenantDeviceAct) -> &'static str {
    match act {
        TenantDeviceAct::Admit => "introductions_owed",
        TenantDeviceAct::Withdraw => "withdrawals_owed",
    }
}

/// Owe `change` to each of `drives`, in one transaction, and say whether it is
/// owed. The same word of the same key already owed to a drive gives way to
/// this one. An introduction is owed only for a computer this device
/// introduced ([`forgo`]) and has not removed since ([`retract`]), read in the
/// statement that queues it.
async fn owe(db: &SqlitePool, user_id: &str, drives: &[PairedNode], change: &TenantDeviceChange) -> std::io::Result<bool> {
    let said_at = i64::try_from(change.said_at_ms).map_err(std::io::Error::other)?;
    let only = match change.act {
        TenantDeviceAct::Admit => "EXISTS (SELECT 1 FROM introduced_devices WHERE user_id = ?1 AND public_key = ?3)",
        TenantDeviceAct::Withdraw => "TRUE",
    };
    let queue = format!(
        "INSERT OR REPLACE INTO {} (user_id, vault_key, public_key, device_did, said_at_ms) SELECT ?1, ?2, ?3, ?4, ?5 WHERE {only}",
        owed_in(change.act)
    );
    let mut queued = false;
    let mut tx = db.begin().await.map_err(db_err)?;
    for drive in drives {
        let row = sqlx::query(&queue)
        .bind(user_id)
        .bind(drive.public_key.as_slice())
        .bind(change.public_key.as_slice())
        .bind(&change.device_did)
        .bind(said_at)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        queued |= row.rows_affected() > 0;
    }
    tx.commit().await.map_err(db_err)?;
    Ok(queued)
}

/// The drive at `vault_key` took `change`: it is owed no longer. The same word
/// of the key said later, and queued since, stays owed. A row that could not
/// be removed is told again, which a drive takes as it took this one.
async fn settle(db: &SqlitePool, user_id: &str, vault_key: &[u8; 32], change: &TenantDeviceChange) {
    let Ok(said_at) = i64::try_from(change.said_at_ms) else { return };
    let removed = sqlx::query(&format!(
        "DELETE FROM {} WHERE user_id = ? AND vault_key = ? AND public_key = ? AND said_at_ms <= ?",
        owed_in(change.act)
    ))
    .bind(user_id)
    .bind(vault_key.as_slice())
    .bind(change.public_key.as_slice())
    .bind(said_at)
    .execute(db)
    .await;
    if let Err(e) = removed {
        tracing::warn!(user_id, error = %e, "a change a drive took is still queued, and is told to it again");
    }
}

/// Set aside every withdrawal of `public_key` still owed to `user_id`'s
/// drives, and keep it as a computer a host enrolled later is introduced to:
/// the device is introduced here, or again.
async fn forgo(db: &SqlitePool, user_id: &str, public_key: &[u8; 32]) -> std::io::Result<()> {
    both(db, user_id, public_key, [
        "DELETE FROM withdrawals_owed WHERE user_id = ? AND public_key = ?",
        "INSERT OR IGNORE INTO introduced_devices (user_id, public_key) VALUES (?, ?)",
    ])
    .await
}

/// Set aside every introduction of `public_key` still owed to `user_id`'s
/// drives, and introduce it to no host enrolled later: the device is removed.
async fn retract(db: &SqlitePool, user_id: &str, public_key: &[u8; 32]) -> std::io::Result<()> {
    both(db, user_id, public_key, [
        "DELETE FROM introduced_devices WHERE user_id = ? AND public_key = ?",
        "DELETE FROM introductions_owed WHERE user_id = ? AND public_key = ?",
    ])
    .await
}

/// Run `statements`, each of a person and a key, in one transaction.
async fn both(db: &SqlitePool, user_id: &str, public_key: &[u8; 32], statements: [&str; 2]) -> std::io::Result<()> {
    let mut tx = db.begin().await.map_err(db_err)?;
    for statement in statements {
        sqlx::query(statement).bind(user_id).bind(public_key.as_slice()).execute(&mut *tx).await.map_err(db_err)?;
    }
    tx.commit().await.map_err(db_err)
}

/// Every withdrawal still owed to `user_id`'s drives, oldest said first.
pub async fn owed(db: &SqlitePool, user_id: &str) -> std::io::Result<Vec<Owed>> {
    owed_of(db, user_id, TenantDeviceAct::Withdraw).await
}

/// Every introduction still owed to `user_id`'s drives, oldest said first.
pub async fn introductions_owed(db: &SqlitePool, user_id: &str) -> std::io::Result<Vec<Owed>> {
    owed_of(db, user_id, TenantDeviceAct::Admit).await
}

async fn owed_of(db: &SqlitePool, user_id: &str, act: TenantDeviceAct) -> std::io::Result<Vec<Owed>> {
    use sqlx::Row as _;
    let rows = sqlx::query(&format!(
        "SELECT vault_key, public_key, device_did, said_at_ms FROM {} \
         WHERE user_id = ? ORDER BY said_at_ms, vault_key, public_key",
        owed_in(act)
    ))
    .bind(user_id)
    .fetch_all(db)
    .await
    .map_err(db_err)?;
    let key = |bytes: Vec<u8>| -> std::io::Result<[u8; 32]> {
        bytes.try_into().map_err(|_| std::io::Error::other("a queued change holds a key that is not 32 bytes"))
    };
    rows.into_iter()
        .map(|row| {
            Ok(Owed {
                vault_key: key(row.get("vault_key"))?,
                change: TenantDeviceChange {
                    act,
                    device_did: row.get("device_did"),
                    public_key: key(row.get("public_key"))?,
                    said_at_ms: u64::try_from(row.get::<i64, _>("said_at_ms")).map_err(std::io::Error::other)?,
                },
            })
        })
        .collect()
}

/// **Tell each drive a change is still owed to, again**, withdrawals before
/// introductions — what every sync pass does first for each person. Nothing owed
/// reads no key and dials nothing. Each change is signed afresh under the identity, its time as
/// it was said, and the key is dropped before the first drive is dialled. A
/// drive owed any is dialled once and told each over that connection, the
/// whole within [`EACH_DRIVE`]; a drive that does not connect is told nothing
/// more this pass. A drive that takes a change is owed it no longer, and
/// one that does not is told again at the next pass. A drive the record no
/// longer names is not dialled, and stays owed: it is told if the record
/// names it again.
///
/// **A change set aside since this pass read it is not told** ([`forgo`],
/// [`retract`]): each row is read again immediately before it is told, and one that is gone,
/// or whose time is not the one signed, is passed over. What this does not
/// cover is a withdrawal already on its way to a drive at the instant the
/// device is introduced again; that drive refuses the device, and the
/// introduction's telling is what admits it there again. An introduction on
/// its way as the device is removed was said before the withdrawal, and a
/// drive that took the withdrawal first does not take it.
///
/// **An introduction is told only while the person's set, `store`, names the
/// computer** ([`set_allows`]), as at a host's enrolment: read here, so a drive
/// owed nothing else is not dialled, and again before it is told. Until the
/// set names it, it stays owed and is passed over. `store` is `None` where
/// this device has not opened the person's store.
pub async fn tell_owed(
    runtime: &DeviceRuntime,
    store: Option<&dyn kotton_peer::membership::MemberStore>,
    db: &Arc<SqlitePool>,
    user_id: &str,
) -> Told {
    let mut rows = Vec::new();
    for act in [TenantDeviceAct::Withdraw, TenantDeviceAct::Admit] {
        match owed_of(db, user_id, act).await {
            Ok(owed) => {
                for o in owed {
                    if set_allows(store, user_id, &o.change).await {
                        rows.push(o);
                    }
                }
            }
            Err(e) => tracing::warn!(user_id, act = ?act, error = %e, "what is owed to the person's drives does not read"),
        }
    }
    if rows.is_empty() {
        return Told::default();
    }
    // The key is read, used and dropped within this statement.
    let signed = sign_owed(user_id, identity_key(runtime, user_id).as_ref(), rows);
    let mut reach = Dialled { runtime, user_id };
    Box::pin(told_again(db, user_id, store, signed, &mut reach)).await
}

/// The changes owed, each with its signature under `identity`, or none
/// where this device does not hold it.
struct Signed {
    holds_identity: bool,
    rows: Vec<SignedRow>,
}

/// One change owed, and its signature when this device holds the identity.
type SignedRow = (Owed, Option<Vec<u8>>);

/// Sign each of `owed` under `identity`, as [`tell_owed`] tells it.
fn sign_owed(user_id: &str, identity: Option<&ed25519_dalek::SigningKey>, owed: Vec<Owed>) -> Signed {
    use ed25519_dalek::Signer as _;
    let rows = owed
        .into_iter()
        .map(|o| {
            let signature = identity.map(|key| key.sign(&o.change.signed_bytes(user_id)).to_bytes().to_vec());
            (o, signature)
        })
        .collect();
    Signed { holds_identity: identity.is_some(), rows }
}

/// How [`told_again`] reaches a drive: dial it once, then ask it each
/// change over that one connection. [`Dialled`] is the daemon's.
trait Reach {
    type Connection;
    /// Dial `drive`.
    async fn connect(&mut self, drive: PairedNode) -> Result<Self::Connection, String>;
    /// Ask the drive at the end of `connection` to take `request`.
    async fn ask(&mut self, connection: &Self::Connection, request: &VaultPeerRequest) -> Result<(), String>;
}

/// The drive dialled through this device's runtime, as [`ask`] dials it.
struct Dialled<'a> {
    runtime: &'a DeviceRuntime,
    user_id: &'a str,
}

impl Reach for Dialled<'_> {
    type Connection = kotton_peer::KottonPeerObjectStorage;

    async fn connect(&mut self, drive: PairedNode) -> Result<Self::Connection, String> {
        self.runtime.dialer().connect(drive, self.user_id).await.map_err(|e| e.to_string())
    }

    async fn ask(&mut self, connection: &Self::Connection, request: &VaultPeerRequest) -> Result<(), String> {
        drive_took(connection.send_to_vault(request).await.map_err(|e| e.to_string())?)
    }
}

/// Whether `o` is still owed as it was read: its row is there, its time is the
/// one signed, and the person's set allows it ([`set_allows`]). A row that
/// does not read is taken as not owed this pass;
/// it is read again at the next.
async fn still_owed(
    db: &SqlitePool,
    user_id: &str,
    store: Option<&dyn kotton_peer::membership::MemberStore>,
    o: &Owed,
) -> bool {
    if !set_allows(store, user_id, &o.change).await {
        return false;
    }
    let said: Result<Option<i64>, _> = sqlx::query_scalar(&format!(
        "SELECT said_at_ms FROM {} WHERE user_id = ? AND vault_key = ? AND public_key = ?",
        owed_in(o.change.act)
    ))
    .bind(user_id)
    .bind(o.vault_key.as_slice())
    .bind(o.change.public_key.as_slice())
    .fetch_optional(db)
    .await;
    match said {
        Ok(said) => said.and_then(|s| u64::try_from(s).ok()) == Some(o.change.said_at_ms),
        Err(e) => {
            tracing::warn!(user_id, error = %e, "a change owed did not read again, and is not told this pass");
            false
        }
    }
}

/// [`tell_owed`] once the changes are read and signed, with `reach` what
/// reaches a drive.
async fn told_again<R: Reach>(
    db: &Arc<SqlitePool>,
    user_id: &str,
    store: Option<&dyn kotton_peer::membership::MemberStore>,
    signed: Signed,
    reach: &mut R,
) -> Told {
    let mut told = Told { holds_identity: signed.holds_identity, ..Told::default() };
    if signed.rows.is_empty() {
        return told;
    }
    let drives = match kotton_peer::daemon::drives::nodes(db, user_id).await {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!(user_id, error = %e, "could not list the person's drives to tell them a change again");
            return told;
        }
    };
    // Each drive once, with every change owed to it, in the order given.
    let mut by_drive: Vec<([u8; 32], Vec<SignedRow>)> = Vec::new();
    for row in signed.rows {
        match by_drive.iter_mut().find(|(key, _)| *key == row.0.vault_key) {
            Some((_, rows)) => rows.push(row),
            None => by_drive.push((row.0.vault_key, vec![row])),
        }
    }
    for (vault_key, rows) in by_drive {
        let Some(drive) = drives.iter().find(|d| d.public_key == vault_key).cloned() else {
            tracing::debug!(user_id, "a change is owed to a drive the record no longer names");
            continue;
        };
        let id = drive.id.clone();
        told.drives.push(id.clone());
        if !signed.holds_identity {
            told.owed.push(id.clone());
            told.missed.push((id, "this device does not hold the identity".to_string()));
            continue;
        }
        let mut refused: Option<String> = None;
        let reached = tokio::time::timeout(EACH_DRIVE, async {
            let connection = Box::pin(reach.connect(drive)).await?;
            for (o, signature) in rows {
                let Some(signature) = signature else { continue };
                // Read again: a change set aside since is not told.
                if !still_owed(db, user_id, store, &o).await {
                    tracing::debug!(user_id, drive = %id, "a change owed was set aside during the pass; not told");
                    continue;
                }
                let request = VaultPeerRequest::TenantDevice { user_id: user_id.to_string(), change: o.change.clone(), signature };
                match Box::pin(reach.ask(&connection, &request)).await {
                    Ok(()) => settle(db, user_id, &o.vault_key, &o.change).await,
                    Err(e) => {
                        refused.get_or_insert(e);
                    }
                }
            }
            Ok::<(), String>(())
        })
        .await
        .unwrap_or_else(|_| Err("the drive did not answer in time".to_string()));
        match reached.and_then(|()| refused.map_or(Ok(()), Err)) {
            Ok(()) => {
                tracing::info!(user_id, drive = %id, "a drive took the changes it was owed");
                told.took.push(id);
            }
            Err(e) => {
                tracing::debug!(user_id, drive = %id, error = %e, "a drive owed a change did not take it; told again at the next pass");
                told.owed.push(id.clone());
                told.missed.push((id, e));
            }
        }
    }
    told
}

/// What a drive's answer to a device change says: taken, or why not. A
/// vault's refusal, an `Error` or a refusal to keep for this device under the
/// person's name ([`UserResponse::NotPairedAs`]), is said in its sentence,
/// printed as data and to the bound ([`kotton_wire::note::quoted_cut`]; how
/// another node's text is printed), and the kind decides nothing here. An
/// answer not asked for is said by its name and no field of it
/// ([`kotton_wire::ipc::unasked`]).
fn drive_took(answer: UserResponse) -> Result<(), String> {
    match answer {
        UserResponse::Ok => Ok(()),
        UserResponse::Error { message } | UserResponse::NotPairedAs { message, .. } => {
            Err(format!("the vault answered: {}", kotton_wire::note::quoted_cut(&message)))
        }
        other => Err(format!("the vault answered {}", kotton_wire::ipc::unasked(&other))),
    }
}

/// `device revoke`: withdraw the node from the person's drives, then revoke it
/// here. The one body both the `NodeRevoke` request and the shell's surface
/// run, so neither can mean less than the other.
///
/// **What it names is the one resolver's** (`kotton_peer::daemon::nodes::node_named`):
/// a row of the person's, or, asked [`Asked::Locally`] only, an own-device member
/// of their set that no row stands for, by its DID as stored. A member with no
/// row is withdrawn at the person's drives as a row is, from the member's stored
/// bytes and DID ([`change_for`]); a drive matches a withdrawal under bytes that
/// are no key as stored and records nothing (`kvaultd::devices`).
///
/// **Never success while a drive still admits the device.** On a device that
/// does not hold the identity, with drives to tell, nothing is revoked and the
/// answer says which device can do it. When some drive does not take the
/// withdrawal, the device is still revoked here — the revocation takes effect
/// wherever it can — and the answer is an error naming each drive that still
/// admits it and why, and that each is told again at every sync pass until it
/// takes it: the withdrawal is owed to it (*Owed withdrawals*, module doc).
/// A drive no withdrawal could be queued for (a member whose DID as stored is
/// not a DID is told to no drive) is said to be told nothing again, and that
/// running revoke again will not reach it — the row is gone here, so a second
/// run finds no such device. Where another row of the person's still holds the
/// revoked row's key (kottonllc/kotton#597, 34A), the answer names each such
/// row, says it is still listed, and says that `device revoke` given its name
/// tells the drives of the key again, as it does, since a withdrawal names the
/// key ([`change_for`]) ([`missed_answer`]).
///
/// [`Asked::Locally`]: kotton_peer::daemon::nodes::Asked::Locally
pub async fn revoke(
    runtime: &DeviceRuntime,
    member_store: &dyn kotton_peer::membership::MemberStore,
    db: &Arc<SqlitePool>,
    user_id: String,
    node_id: String,
    asked: kotton_peer::daemon::nodes::Asked,
) -> std::io::Result<UserResponse> {
    use kotton_peer::daemon::nodes::{node_named, revoke_named, Named};
    if is_the_device_here(runtime, member_store, db, &user_id, &node_id).await? {
        return Ok(UserResponse::Error {
            message: format!(
                "not revoked: {} is the device you are using. Run `device revoke` on another of your devices to remove this one.",
                kotton_wire::note::quoted(&node_id)
            ),
        });
    }
    // Read before anything goes: the withdrawal names the device's key.
    // `node_id` is what the person named, within what the asker reaches
    // (`Asked::reach`). A label two rows carry is refused here, before the
    // drives are asked anything, rather than read as whichever row came first.
    let Some(named) = node_named(db, &user_id, &node_id, asked.reach(member_store)).await? else {
        return Ok(UserResponse::Error {
            message: format!("node '{}' not found for user '{}'", node_id, user_id),
        });
    };
    // What the drives are told of: the row, or each member as a node of its
    // stored bytes and DID. A member whose DID as stored does not read as a DID
    // can be told to no drive, and is said to be missed at each.
    let mut devices: Vec<PairedNode> = Vec::new();
    let mut untold: Vec<String> = Vec::new();
    match &named {
        Named::Row(node) => {
            if !kotton_peer::daemon::drives::is_drive(db, &user_id, node).await? {
                devices.push(node.clone());
            }
        }
        Named::Members(found) => {
            for f in found {
                match member_as_node(&f.member) {
                    Some(node) => devices.push(node),
                    None => untold.push(f.member.did.clone()),
                }
            }
        }
    }
    let mut missed: Vec<Missed> = Vec::new();
    for device in &devices {
        let drives = drives_of(db, &user_id, device).await?;
        if !drives.is_empty() && identity_key(runtime, &user_id).is_none() {
            let names: Vec<String> = drives.iter().map(|d| d.id.clone()).collect();
            return Ok(UserResponse::Error {
                message: format!(
                    "not revoked: '{node_id}' is admitted at {} ({}), and only the device that holds \
                     the identity can withdraw it there. This device does not. Run `device revoke \
                     {node_id}` on the device that holds the identity.",
                    if names.len() == 1 { "a drive" } else { "drives" },
                    names.join(", ")
                ),
            });
        }
    }
    for device in &devices {
        let told = withdraw(runtime, db, &user_id, device).await;
        missed.extend(told.missed.into_iter().map(|(drive, why)| Missed {
            told_again: told.owed.contains(&drive),
            drive,
            why,
        }));
    }
    if !untold.is_empty() {
        for drive in kotton_peer::daemon::drives::nodes(db, &user_id).await? {
            missed.push(Missed {
                drive: drive.id,
                why: "the member's DID as stored is not a DID, so it was not told".to_string(),
                told_again: false,
            });
        }
    }
    #[cfg(feature = "test-support")]
    runtime.test_hooks.revoke_told().await;
    // What was resolved is what is revoked: the row the drives were just told
    // of, or the members the set's own listing returned.
    let revoked = revoke_named(member_store, db, &user_id, &named, &runtime.set_for(&user_id).unwrap_or_default()).await?;
    // A row's revoke that leaves another row of the person's under its key
    // answers with an error that names it (kottonllc/kotton#597, 34A). Where a
    // drive was missed too, one answer says both, and says what revoking that
    // row does.
    if !matches!(revoked, UserResponse::NodeRevoked | UserResponse::Error { .. }) || missed.is_empty() {
        return Ok(revoked);
    }
    let still_listed = match &named {
        Named::Row(node) => kotton_peer::daemon::nodes::still_paired_as(
            &kotton_peer::daemon::db::list_paired_nodes(db, &user_id).await?,
            &node.public_key,
        ),
        Named::Members(_) => Vec::new(),
    };
    Ok(UserResponse::Error { message: missed_answer(&node_id, &missed, &still_listed) })
}

/// Whether `named` names the device this runs on: its DID, or the name its own entry in the
/// person's set carries where no row of theirs carries it.
async fn is_the_device_here(
    runtime: &DeviceRuntime,
    member_store: &dyn kotton_peer::membership::MemberStore,
    db: &Arc<SqlitePool>,
    user_id: &str,
    named: &str,
) -> std::io::Result<bool> {
    use kotton_peer::membership::Membership as _;
    if runtime.device_did_of(user_id).is_some_and(|here| here == named) {
        return Ok(true);
    }
    let rows = kotton_peer::daemon::db::list_paired_nodes(db, user_id).await?;
    if rows.iter().any(|r| r.id == named || r.device_did.to_string() == named) {
        return Ok(false);
    }
    let members = member_store.list_members().await.unwrap_or_default();
    Ok(members.iter().any(|m| m.label.as_deref() == Some(named) && member_store.is_this_device(&m.public_key)))
}

/// A drive a revoke's withdrawal did not reach: its id, why, and whether the
/// withdrawal is owed to it, and so told again at every sync pass.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Missed {
    drive: String,
    why: String,
    told_again: bool,
}

/// The answer to a revoke that drives in `missed` did not take, for the device
/// the person named `node_id`. `still_listed` is the name `device revoke` takes
/// to each other row of the person's that still holds the revoked row's key
/// ([`kotton_peer::daemon::nodes::still_paired_as`]).
///
/// A drive the withdrawal is owed to is said to be told again at every sync
/// pass until it takes it. A drive it is not owed to is told nothing again:
/// with no other row, a second run of `device revoke` finds no such device,
/// and the answer says so. With some, the device is still listed under each,
/// and revoking one by that name withdraws it at every drive again: a
/// withdrawal names the key ([`change_for`]), whichever row it was revoked
/// through. Each name of a row is printed as data ([`kotton_wire::note::quoted`]).
fn missed_answer(node_id: &str, missed: &[Missed], still_listed: &[String]) -> String {
    let one = missed.len() == 1;
    let still: Vec<String> = missed.iter().map(|m| format!("{} ({})", m.drive, m.why)).collect();
    let head = format!(
        "'{node_id}' is revoked on this device, but {} still admit{} it: {}.",
        if one { "a drive" } else { "these drives" },
        if one { "s" } else { "" },
        still.join("; "),
    );
    let again: Vec<&str> = missed.iter().filter(|m| m.told_again).map(|m| m.drive.as_str()).collect();
    let never: Vec<&str> = missed.iter().filter(|m| !m.told_again).map(|m| m.drive.as_str()).collect();
    let mut said = vec![head];
    if !again.is_empty() {
        let who = if never.is_empty() {
            (if one { "It is" } else { "They are" }).to_string()
        } else {
            format!("{} {}", again.join(", "), if again.len() == 1 { "is" } else { "are" })
        };
        said.push(format!(
            "{who} told again at every sync pass until {} the withdrawal.",
            if again.len() == 1 { "it takes" } else { "each takes" }
        ));
    }
    if !still_listed.is_empty() {
        let rows_one = still_listed.len() == 1;
        said.push(format!(
            "This device still pairs its key for you as {}, and {} still listed: `device revoke` \
             given {} name removes it here and tells your drives of the key again.",
            still_listed.iter().map(|n| kotton_wire::note::quoted(n)).collect::<Vec<_>>().join(", "),
            if rows_one { "that row is" } else { "those rows are" },
            if rows_one { "its" } else { "each" },
        ));
    } else if !never.is_empty() {
        let never_one = never.len() == 1;
        let whom = if again.is_empty() {
            (if never_one { "it" } else { "them" }).to_string()
        } else {
            never.join(", ")
        };
        said.push(format!(
            "Nothing tells {whom} again, and running `device revoke` again will not reach {}: the device is \
             no longer listed here.",
            if never_one { "it" } else { "them" },
        ));
    }
    said.push(format!(
        "Until {} told, that device can still reach the sealed copy kept there.",
        if one { "it is" } else { "they are" }
    ));
    said.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A machine database with `alice`'s drives `vault` (seed 9) and
    /// `office` (seed 10), each at a vault of its own.
    async fn alice_with_two_drives(dir: &std::path::Path) -> Arc<SqlitePool> {
        let db = Arc::new(crate::db::open_machine_db(dir.join("agent.db")).await.unwrap());
        for (id, seed) in [("vault", 9u8), ("office", 10u8)] {
            let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]).verifying_key().to_bytes();
            let verifying = kotton_crypto::ed25519::VerifyingKey::from_bytes(&key).unwrap();
            kotton_peer::daemon::db::insert_paired_node(&db, id, "alice", &verifying, "[]", 0, Some("blind-storage"))
                .await
                .unwrap();
            kotton_peer::daemon::drives::record(&db, "alice", &key).await.unwrap();
        }
        db
    }

    /// `laptop` (seed 6), the device withdrawn.
    fn laptop() -> PairedNode {
        let key = ed25519_dalek::SigningKey::from_bytes(&[6u8; 32]).verifying_key().to_bytes();
        PairedNode {
            id: "laptop".to_string(),
            device_did: kotton_wire::did::Did::parse(&kotton_crypto::DidKeyMethod::from_public_key_bytes(&key).unwrap().to_string())
                .unwrap(),
            public_key: key,
            paired_at: 0,
            addresses: Vec::new(),
            relay_url: None,
            posture: Some("full".to_string()),
        }
    }

    /// **A withdrawal the drive took is not told again** (kottonllc/kotton#977).
    /// `laptop` is withdrawn at two drives: `vault` takes it, `office` is
    /// asleep. Only `office` is owed it, and the next pass asks `office` alone,
    /// with the one withdrawal, its time as it was said, signed under the
    /// identity; once `office` takes it, a pass after asks no drive anything.
    #[tokio::test]
    async fn a_withdrawal_the_drive_took_is_not_told_again() {
        use ed25519_dalek::Signer as _;
        let dir = tempfile::tempdir().unwrap();
        let db = alice_with_two_drives(dir.path()).await;
        let identity = ed25519_dalek::SigningKey::from_bytes(&[1u8; 32]);
        let change = change_for(&laptop(), TenantDeviceAct::Withdraw, 1_000);
        let signature = identity.sign(&change.signed_bytes("alice")).to_bytes().to_vec();
        let drives = drives_of(&db, "alice", &laptop()).await.unwrap();
        assert_eq!(drives.len(), 2, "{drives:?}");

        let told = told_drives(&db, "alice", drives, change.clone(), signature, Told::default(), |drive, _| {
            async move { if drive.id == "vault" { Ok(()) } else { Err("asleep".to_string()) } }
        })
        .await;
        assert_eq!(told.took, vec!["vault".to_string()], "{told:?}");
        assert_eq!(told.owed, vec!["office".to_string()], "{told:?}");
        let office = ed25519_dalek::SigningKey::from_bytes(&[10u8; 32]).verifying_key().to_bytes();
        assert_eq!(owed(&db, "alice").await.unwrap(), vec![Owed { vault_key: office, change: change.clone() }]);

        // The next pass: `office` alone is asked, with the same withdrawal.
        let signed = sign_owed("alice", Some(&identity), owed(&db, "alice").await.unwrap());
        let mut drives = Drives::answering(|request| match request {
            VaultPeerRequest::TenantDevice { change: said, signature, .. } => {
                let signature = kotton_crypto::ed25519::Signature::from_slice(signature).unwrap();
                let key = kotton_crypto::ed25519::VerifyingKey::from_bytes(&identity.verifying_key().to_bytes()).unwrap();
                match key.verify(&said.signed_bytes("alice"), &signature) {
                    Ok(()) if *said == change => Ok(()),
                    _ => Err("not the withdrawal".to_string()),
                }
            }
            _ => Err("not a device change".to_string()),
        });
        let told = told_again(&db, "alice", None, signed, &mut drives).await;
        assert_eq!(drives.asked(), vec!["office".to_string()], "a drive that took the withdrawal was told it again");
        assert_eq!(told.took, vec!["office".to_string()], "{told:?}");
        assert_eq!(owed(&db, "alice").await.unwrap(), Vec::new());

        // A pass after: nothing owed, nobody dialled.
        let signed = sign_owed("alice", Some(&identity), owed(&db, "alice").await.unwrap());
        let mut drives = Drives::answering(|_| Ok(()));
        let told = told_again(&db, "alice", None, signed, &mut drives).await;
        assert!(drives.dialled.is_empty(), "a pass with nothing owed dialled a drive: {told:?}");
    }

    /// **An introduction a host missed is told at the next pass**
    /// (kottonllc/kotton#1321). `laptop` is introduced to two hosts: `vault`
    /// takes it, `office` is asleep. The next pass asks `office` alone, with
    /// the one introduction, its time as it was said, signed under the
    /// identity; once it takes it, nothing is owed.
    #[tokio::test]
    async fn an_introduction_a_host_missed_is_told_at_the_next_pass() {
        use ed25519_dalek::Signer as _;
        let dir = tempfile::tempdir().unwrap();
        let db = alice_with_two_drives(dir.path()).await;
        let identity = ed25519_dalek::SigningKey::from_bytes(&[1u8; 32]);
        let change = change_for(&laptop(), TenantDeviceAct::Admit, 1_000);
        let signature = identity.sign(&change.signed_bytes("alice")).to_bytes().to_vec();
        let drives = drives_of(&db, "alice", &laptop()).await.unwrap();
        forgo(&db, "alice", &laptop().public_key).await.unwrap();
        let store = a_set_that_names_laptop(dir.path()).await;

        let told = told_drives(&db, "alice", drives, change.clone(), signature, Told::default(), |drive, _| {
            async move { if drive.id == "vault" { Ok(()) } else { Err("asleep".to_string()) } }
        })
        .await;
        assert_eq!((told.took, told.owed), (vec!["vault".to_string()], vec!["office".to_string()]));
        let office = ed25519_dalek::SigningKey::from_bytes(&[10u8; 32]).verifying_key().to_bytes();
        let left = introductions_owed(&db, "alice").await.unwrap();
        assert_eq!(left, vec![Owed { vault_key: office, change: change.clone() }]);

        let mut drives = Drives::answering(|request| {
            let VaultPeerRequest::TenantDevice { change: said, signature, .. } = request else { panic!("{request:?}") };
            let signature = kotton_crypto::ed25519::Signature::from_slice(signature).unwrap();
            let key = kotton_crypto::ed25519::VerifyingKey::from_bytes(&identity.verifying_key().to_bytes()).unwrap();
            assert_eq!(*said, change);
            key.verify(&said.signed_bytes("alice"), &signature).map_err(|e| e.to_string())
        });
        let told = told_again(&db, "alice", Some(&store), sign_owed("alice", Some(&identity), left), &mut drives).await;
        assert_eq!(drives.asked(), vec!["office".to_string()], "{told:?}");
        assert_eq!(introductions_owed(&db, "alice").await.unwrap(), Vec::new());
    }

    /// Alice's store, whose set names `laptop`.
    async fn a_set_that_names_laptop(dir: &std::path::Path) -> kotton_store::runtime::user::UserStore {
        let keys = kotton_store::runtime::UserKeys::new(Some([7; 32]));
        let shelves = kotton_store::LocalShelves(kotton_fs::OsFilesystem);
        let at = dir.join("alice");
        let store = kotton_store::runtime::user::UserStore::create("alice", "did:key:z6MkAliceDesk", at, keys, &shelves).unwrap();
        let full = kotton_schemas::membership::Posture::Full;
        kotton_peer::daemon::nodes::record_own_device_member(&store, &laptop(), full).await.unwrap();
        store
    }

    /// **A pass under way does not introduce a computer the set dropped since
    /// it read it** (kottonllc/kotton#1321). `laptop` is owed to both hosts and
    /// the first dialled is slow; while it waits, the set stops naming
    /// `laptop`. Neither host is told of it.
    #[tokio::test]
    async fn a_pass_under_way_does_not_introduce_a_computer_the_set_dropped() {
        use kotton_peer::membership::Membership as _;
        let dir = tempfile::tempdir().unwrap();
        let db = alice_with_two_drives(dir.path()).await;
        let store = a_set_that_names_laptop(dir.path()).await;
        let identity = ed25519_dalek::SigningKey::from_bytes(&[1u8; 32]);
        let drives = drives_of(&db, "alice", &laptop()).await.unwrap();
        forgo(&db, "alice", &laptop().public_key).await.unwrap();
        assert!(owe(&db, "alice", &drives, &change_for(&laptop(), TenantDeviceAct::Admit, 1_000)).await.unwrap());

        let signed = sign_owed("alice", Some(&identity), introductions_owed(&db, "alice").await.unwrap());
        let began = Arc::new(tokio::sync::Notify::new());
        let go_on = Arc::new(tokio::sync::Notify::new());
        let mut drives = Drives::answering(|_| Ok(()));
        drives.slow = Some((began.clone(), go_on.clone()));
        let (told, ()) = tokio::join!(told_again(&db, "alice", Some(&store), signed, &mut drives), async {
            began.notified().await;
            for found in store.list_found().await.unwrap() {
                store.remove_found(&found).await.unwrap();
            }
            go_on.notify_one();
        });
        assert_eq!(drives.dialled.len(), 2, "{told:?}");
        assert!(drives.asks.is_empty(), "a computer the set dropped was introduced: {:?}", drives.asks);
    }

    /// The person's drives as a pass reaches them in a case: what each was
    /// dialled and asked, with `answer` each drive's answer. A drive in
    /// `asleep` does not connect; the first dial waits on `slow`, when set,
    /// after saying it began.
    struct Drives<F> {
        answer: F,
        asleep: Vec<String>,
        slow: Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>,
        dialled: Vec<String>,
        asks: Vec<(String, TenantDeviceChange)>,
    }

    impl<F: FnMut(&VaultPeerRequest) -> Result<(), String>> Drives<F> {
        fn answering(answer: F) -> Self {
            Drives { answer, asleep: Vec::new(), slow: None, dialled: Vec::new(), asks: Vec::new() }
        }

        /// The drives asked anything, in order, once each time asked.
        fn asked(&self) -> Vec<String> {
            self.asks.iter().map(|(drive, _)| drive.clone()).collect()
        }
    }

    impl<F: FnMut(&VaultPeerRequest) -> Result<(), String>> Reach for Drives<F> {
        type Connection = String;

        async fn connect(&mut self, drive: PairedNode) -> Result<String, String> {
            self.dialled.push(drive.id.clone());
            if let Some((began, go_on)) = self.slow.take() {
                began.notify_one();
                go_on.notified().await;
            }
            if self.asleep.contains(&drive.id) {
                return Err("asleep".to_string());
            }
            Ok(drive.id)
        }

        async fn ask(&mut self, connection: &String, request: &VaultPeerRequest) -> Result<(), String> {
            if let VaultPeerRequest::TenantDevice { change, .. } = request {
                self.asks.push((connection.clone(), change.clone()));
            }
            (self.answer)(request)
        }
    }

    /// `phone` (seed 7), a second device withdrawn.
    fn phone() -> PairedNode {
        let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]).verifying_key().to_bytes();
        PairedNode { id: "phone".to_string(), public_key: key, ..laptop() }
    }

    /// **A drive owed withdrawals is dialled once a pass** (kottonllc/kotton#977).
    /// `laptop` and `phone` are each owed to both drives. `office` does not
    /// connect: it is dialled once, asked nothing, and owes both still. `vault`
    /// is dialled once and told both over that one connection, and owes none.
    #[tokio::test]
    async fn a_drive_owed_withdrawals_is_dialled_once_a_pass() {
        let dir = tempfile::tempdir().unwrap();
        let db = alice_with_two_drives(dir.path()).await;
        let identity = ed25519_dalek::SigningKey::from_bytes(&[1u8; 32]);
        for device in [laptop(), phone()] {
            let drives = drives_of(&db, "alice", &device).await.unwrap();
            owe(&db, "alice", &drives, &change_for(&device, TenantDeviceAct::Withdraw, 1_000)).await.unwrap();
        }
        assert_eq!(owed(&db, "alice").await.unwrap().len(), 4);

        let signed = sign_owed("alice", Some(&identity), owed(&db, "alice").await.unwrap());
        let mut drives = Drives::answering(|_| Ok(()));
        drives.asleep.push("office".to_string());
        let told = told_again(&db, "alice", None, signed, &mut drives).await;
        let mut dialled = drives.dialled.clone();
        dialled.sort();
        assert_eq!(dialled, vec!["office".to_string(), "vault".to_string()], "a drive was dialled more than once in a pass");
        assert_eq!(drives.asked(), vec!["vault".to_string(), "vault".to_string()], "{told:?}");
        assert_eq!(told.took, vec!["vault".to_string()], "{told:?}");
        assert_eq!(told.owed, vec!["office".to_string()], "{told:?}");
        let office = ed25519_dalek::SigningKey::from_bytes(&[10u8; 32]).verifying_key().to_bytes();
        let left = owed(&db, "alice").await.unwrap();
        assert_eq!(left.len(), 2, "{left:?}");
        assert!(left.iter().all(|o| o.vault_key == office), "{left:?}");
    }

    /// **A pass under way does not tell a withdrawal set aside since it read
    /// it** (kottonllc/kotton#977). `laptop` is owed to both drives. The pass
    /// reads both, and the first drive it dials is slow; while it waits,
    /// `laptop` is introduced again, which sets its withdrawals aside
    /// ([`forgo`], what [`introduce`] does first). Neither drive is then
    /// asked to withdraw it, the slow one included.
    #[tokio::test]
    async fn a_pass_under_way_does_not_tell_a_withdrawal_set_aside_since_it_read_it() {
        let dir = tempfile::tempdir().unwrap();
        let db = alice_with_two_drives(dir.path()).await;
        let identity = ed25519_dalek::SigningKey::from_bytes(&[1u8; 32]);
        let drives = drives_of(&db, "alice", &laptop()).await.unwrap();
        owe(&db, "alice", &drives, &change_for(&laptop(), TenantDeviceAct::Withdraw, 1_000)).await.unwrap();

        let signed = sign_owed("alice", Some(&identity), owed(&db, "alice").await.unwrap());
        assert_eq!(signed.rows.len(), 2, "the pass read both withdrawals");
        let began = Arc::new(tokio::sync::Notify::new());
        let go_on = Arc::new(tokio::sync::Notify::new());
        let mut drives = Drives::answering(|_| Ok(()));
        drives.slow = Some((began.clone(), go_on.clone()));
        let (told, ()) = tokio::join!(told_again(&db, "alice", None, signed, &mut drives), async {
            began.notified().await;
            forgo(&db, "alice", &laptop().public_key).await.unwrap();
            go_on.notify_one();
        });
        assert_eq!(drives.dialled.len(), 2, "{told:?}");
        assert!(drives.asks.is_empty(), "a withdrawal set aside during the pass was told: {:?}", drives.asks);
        assert_eq!(owed(&db, "alice").await.unwrap(), Vec::new());
    }

    /// **A drive's refusal to keep for this device is said in its sentence,
    /// as data and to the bound** (how a device reads a vault's refusal to
    /// keep for it), whichever its kind.
    #[test]
    fn a_drives_refusal_of_a_device_change_is_printed_as_data_and_to_the_bound() {
        use kotton_wire::ipc::NotPairedAsKind;
        let long = "x".repeat(kotton_wire::note::MAX_SAID_CHARS + 2);
        for kind in [NotPairedAsKind::AsAnother, NotPairedAsKind::Unsaid] {
            let said = drive_took(UserResponse::NotPairedAs { kind, message: "no `drive`\nhere".into() });
            assert_eq!(said, Err("the vault answered: `no \\u{60}drive\\u{60}\\nhere`".to_string()), "{kind:?}");
            let said = drive_took(UserResponse::NotPairedAs { kind, message: long.clone() });
            let want = format!("the vault answered: `{}` (cut: 2 more characters)", "x".repeat(kotton_wire::note::MAX_SAID_CHARS));
            assert_eq!(said, Err(want), "{kind:?}");
        }
        assert_eq!(drive_took(UserResponse::Ok), Ok(()));
    }

    /// **A drive's `Error` is said as data and to the bound, and an answer not
    /// asked for by its name and no field** (how another node's text is
    /// printed; how an answer not asked for is said).
    #[test]
    fn a_drives_error_is_printed_as_data_and_an_unasked_answer_by_its_name() {
        let said = drive_took(UserResponse::Error { message: "no `drive`\nhere".into() });
        assert_eq!(said, Err("the vault answered: `no \\u{60}drive\\u{60}\\nhere`".to_string()));
        let long = "x".repeat(kotton_wire::note::MAX_SAID_CHARS + 2);
        let want = format!("the vault answered: `{}` (cut: 2 more characters)", "x".repeat(kotton_wire::note::MAX_SAID_CHARS));
        assert_eq!(drive_took(UserResponse::Error { message: long }), Err(want));
        let said = drive_took(UserResponse::VaultFull { held: 17, quota: 9 });
        assert_eq!(said, Err("the vault answered `VaultFull`".to_string()));
    }

    fn missed(drive: &str, why: &str, told_again: bool) -> Missed {
        Missed { drive: drive.to_string(), why: why.to_string(), told_again }
    }

    /// **The missed-drive answer, where no other row holds the key**, word for
    /// word: a drive the withdrawal is owed to is told again at every sync pass
    /// until it takes it (kottonllc/kotton#977), for one drive and for two; a
    /// drive it is not owed to is told nothing again, and a second revoke does
    /// not reach it; and both, where some are owed and some are not.
    #[test]
    fn the_missed_drive_answer_with_no_second_row_says_which_drives_are_told_again() {
        let one = [missed("vault", "it did not answer", true)];
        assert_eq!(
            missed_answer("laptop", &one, &[]),
            "'laptop' is revoked on this device, but a drive still admits it: vault (it did not answer). \
             It is told again at every sync pass until it takes the withdrawal. Until it is told, that device can \
             still reach the sealed copy kept there."
        );
        let two = [one[0].clone(), missed("office", "refused", true)];
        assert_eq!(
            missed_answer("laptop", &two, &[]),
            "'laptop' is revoked on this device, but these drives still admit it: vault (it did not answer); \
             office (refused). They are told again at every sync pass until each takes the withdrawal. Until they \
             are told, that device can still reach the sealed copy kept there."
        );
        let none = [missed("vault", "not a DID", false)];
        assert_eq!(
            missed_answer("laptop", &none, &[]),
            "'laptop' is revoked on this device, but a drive still admits it: vault (not a DID). Nothing tells it \
             again, and running `device revoke` again will not reach it: the device is no longer listed here. \
             Until it is told, that device can still reach the sealed copy kept there."
        );
        let mixed = [one[0].clone(), missed("office", "not a DID", false)];
        assert_eq!(
            missed_answer("laptop", &mixed, &[]),
            "'laptop' is revoked on this device, but these drives still admit it: vault (it did not answer); \
             office (not a DID). vault is told again at every sync pass until it takes the withdrawal. Nothing \
             tells office again, and running `device revoke` again will not reach it: the device is no longer \
             listed here. Until they are told, that device can still reach the sealed copy kept there."
        );
    }

    /// **Where a second row of the person's holds the key, the answer says the
    /// row is still listed and that revoking it by its name tells the drives
    /// again** (kottonllc/kotton#597, 34A), and does not say the device is gone
    /// or that a revoke will not reach it. Each name is printed as data.
    #[test]
    fn the_missed_drive_answer_with_a_second_row_names_it_as_still_listed() {
        let one = [missed("vault", "it did not answer", true)];
        for (names, says) in [
            (vec!["old-laptop".to_string()], "as `old-laptop`, and that row is still listed: `device revoke` given its name"),
            (
                vec!["did:key:z6Mk`x".to_string(), "spare".to_string()],
                "as `did:key:z6Mk\\u{60}x`, `spare`, and those rows are still listed: `device revoke` given each name",
            ),
        ] {
            let said = missed_answer("laptop", &one, &names);
            assert!(said.contains(says), "{said}");
            assert!(said.contains("tells your drives of the key again"), "{said}");
            assert!(said.contains("still admits it: vault (it did not answer)"), "{said}");
            assert!(!said.contains("no longer listed") && !said.contains("will not reach"), "{said}");
            assert!(said.contains("It is told again at every sync pass"), "{said}");
        }
    }
}
