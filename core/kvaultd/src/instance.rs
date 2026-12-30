// SPDX-License-Identifier: AGPL-3.0-or-later
//! A vault is created for its operator's key, and does not start without one
//! (RFC-0084, the amendment of 2026-10-01: V18, V19, V20).
//!
//! **Creation is the one way into an empty operator set.** `kvaultd create
//! --state-dir <dir> --operator <key>` runs once, offline, before any process
//! serves: it makes the vault's state and its own key, records the key it was
//! given as the first operator — the row `OperatorAdmit` writes — and prints
//! the vault's line as its last output. Over state that has an operator it
//! refuses and changes nothing; over state that has none — a vault from before
//! creation existed — it adopts it, keeping its key and its tenants, and it
//! never mints a key over existing state. The vault gets no offline `operator
//! enrol`: an operator added later is added at the running vault's door.
//!
//! **What existing state is, is read from the state.** The vault's machine db
//! (`system/agent.db`) is the file a vault opens.
//!
//! **The vault's key is in the device's store** of its state directory,
//! `system/device-store`, on every host: made there by `create`, where the
//! state holds nothing a store was made for, and read there alone by every
//! start ([`the_vaults_key`]). A start never makes a store or a key. Every
//! other entry a vault keeps, which names its tenants, is in the file
//! `system/secrets.json` beside it ([`custody`]), on every host as
//! well, so no setting chooses where either is and nothing beside the store
//! records it: the store's own header says how it is kept. `KOTTON_SECRETS`
//! is not read, and a value other than `file` is refused by name
//! ([`refuse_unless_secrets_is_file`]).
//!
//! **A vault with no operator does not start.** [`refuse_unless_operated`] runs
//! before the vault binds any port or door, and ends the start with one
//! sentence naming the state directory and `create --operator <key>`.
//!
//! **`create` and a serving vault exclude each other** by [`StateLock`]: an
//! exclusive advisory lock on [`LOCK_FILE`] in the state directory, held by
//! `create` for its whole run and by a serving vault for its whole life, and
//! refused — never waited for — by whichever comes second. The machine db is a
//! pooled SQLite whose writer waits for SQLite's own lock, which serialises
//! writes and does not keep a second process out; this does.

use kotton_secret::{DeviceStoreError, OneEntry};
use kotton_sys::secret::SecretsStore;
use kotton_wire::ipc::OperatedService;
use kotton_wire::line::InstanceLine;
use std::io;
use std::path::{Path, PathBuf};

/// The file in the state directory whose exclusive lock says an instance —
/// serving, or being created — holds the state. Empty; only its lock means
/// anything.
pub const LOCK_FILE: &str = "instance.lock";

/// The vault's machine db under its state directory: what says a vault is
/// there.
pub fn machine_db(state_dir: &Path) -> PathBuf {
    state_dir.join("system").join("agent.db")
}

/// The state directory's exclusive lock, held for as long as this value is.
#[derive(Debug)]
pub struct StateLock {
    file: std::fs::File,
}

impl Drop for StateLock {
    /// Let go of the lock itself, not only of this descriptor: a process
    /// started meanwhile holds a copy of the descriptor until it has finished
    /// starting, and the lock stays with any copy left open.
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

impl StateLock {
    /// Take the lock on `state_dir`, or refuse at once when anything holds it.
    /// The directory must exist; the lock file is made in it, `0600`.
    pub fn take(state_dir: &Path) -> io::Result<Self> {
        let path = state_dir.join(LOCK_FILE);
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let file = opts.open(&path)?;
        match file.try_lock() {
            Ok(()) => Ok(Self { file }),
            Err(std::fs::TryLockError::WouldBlock) => Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                format!(
                    "{} is held by another kvaultd — a vault serving from it, or `kvaultd create` making it; \
                     nothing was changed",
                    state_dir.display()
                ),
            )),
            Err(std::fs::TryLockError::Error(e)) => Err(e),
        }
    }
}

/// The one sentence a vault with no operator ends its start with.
pub fn no_operator(state_dir: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "this vault has no operator, so it does not start: create it for its operator's key — \
             `kvaultd create --state-dir {} --operator <key>`, which keeps any state already there",
            state_dir.display()
        ),
    )
}

/// Whether the vault at `state_dir` may start: its machine db is there and
/// names at least one operator. Reads, and makes nothing: a vault started
/// before it was created leaves no state behind for `create` to mistake for an
/// older vault's.
pub async fn refuse_unless_operated(state_dir: &Path) -> io::Result<()> {
    let db_path = machine_db(state_dir);
    if !db_path.exists() {
        return Err(no_operator(state_dir));
    }
    let db = kotton_device::db::open_machine_db(&db_path)
        .await
        .map_err(|e| io::Error::other(format!("failed to open machine db: {e}")))?;
    let operators = kotton_peer::daemon::db::operator_keys(&db).await;
    // Closed before the answer, whatever it is: a refused start leaves nothing
    // open on the state.
    kotton_record::close_sqlite(&db).await;
    if !operators?.is_empty() {
        Ok(())
    } else {
        Err(no_operator(state_dir))
    }
}

/// Whether `operator` (64 hex) is an operator of the vault at `state_dir`. Reads, makes nothing.
pub async fn is_operated_by(state_dir: &Path, operator: &str) -> io::Result<bool> {
    let operator = crate::operator::parse_key(operator)?;
    let db_path = machine_db(state_dir);
    if !db_path.exists() {
        return Ok(false);
    }
    let db = kotton_device::db::open_machine_db(&db_path)
        .await
        .map_err(|e| io::Error::other(format!("failed to open machine db: {e}")))?;
    let operators = kotton_peer::daemon::db::operator_keys(&db).await;
    kotton_record::close_sqlite(&db).await;
    Ok(operators?.iter().any(|key| key == operator.as_bytes()))
}

/// The way on where a vault's state holds no store a start can use: the
/// kvaultd that made the state, where that was an earlier one, still runs it;
/// or a new vault, with a new key, in an empty state directory.
pub const A_NEW_VAULT_IS_THE_WAY_ON: &str = "if an earlier kvaultd created this vault, it still runs it, since \
     nothing was moved; or create a new vault in an empty state directory (`kvaultd create --state-dir <dir> \
     --operator <key>`) and enrol its line at the operator's desktop: a new vault has a new key, and keeps \
     nothing of this one's. Carrying a vault's key over is not built yet";

/// A vault's refusal over its device's store: what was found, what did not
/// happen, and the way on, in the vault's words (`act`, `create` or a start).
fn store_refused(state_dir: &Path, e: DeviceStoreError, act: Act) -> io::Error {
    let at = state_dir.display();
    let refused = act.refused();
    let (kind, said) = match e {
        DeviceStoreError::Absent { path } => (
            io::ErrorKind::NotFound,
            format!(
                "the vault at {at} has no device's store at {}: it was created before the device's store, or its \
                 store is gone, {refused}. The way on: {A_NEW_VAULT_IS_THE_WAY_ON}",
                path.display()
            ),
        ),
        DeviceStoreError::MadeBeforeThis { path, held } => (
            io::ErrorKind::AlreadyExists,
            format!(
                "{at} holds {held} and no device's store at {}: it was made before the device's store, or its \
                 store is gone, {refused}. The way on: {A_NEW_VAULT_IS_THE_WAY_ON}",
                path.display()
            ),
        ),
        DeviceStoreError::WhoIsHereUnread { what, .. } => (
            io::ErrorKind::InvalidData,
            format!(
                "{at} has no device's store, and what it holds could not be read ({what}), {refused}. The way on: \
                 make that file readable by the user kvaultd runs as, or put it back from a copy of the state \
                 directory, and {} again",
                act.verb()
            ),
        ),
        e @ (DeviceStoreError::Closed { .. } | DeviceStoreError::Newer { .. }) => (
            io::ErrorKind::InvalidData,
            format!("{e}; {refused}. The way on: run the kvaultd that keeps it so, or {A_NEW_VAULT_IS_THE_WAY_ON}"),
        ),
        e @ DeviceStoreError::Unreadable { .. } => (
            io::ErrorKind::InvalidData,
            format!(
                "{e}; {refused}. The way on: put back a copy of the state directory from before it broke, or \
                 {A_NEW_VAULT_IS_THE_WAY_ON}"
            ),
        ),
        e => (io::ErrorKind::Other, format!("{e}; {refused}")),
    };
    io::Error::new(kind, said)
}

/// The vault's own key, in the device's store of `state_dir`, opened for a start:
/// never made, so a store that is not
/// open is refused in the vault's words ([`store_refused`]).
pub fn the_vaults_key(state_dir: &Path) -> io::Result<OneEntry> {
    kotton_secret::the_vaults_own_key(state_dir).map_err(|e| store_refused(state_dir, e, Act::Start))
}

/// Whether the vault's device's store holds its key: a start never makes a key
/// over a vault's state, as `create` never does. A vault that was created
/// always has one, so none here is refused, naming the way on.
///
/// A store that could not be read, or holds a value that is not a key, is
/// refused with that error rather than as one that holds no key: the key may
/// well be there.
pub fn refuse_unless_keyed(state_dir: &Path, store: &(dyn SecretsStore + Send + Sync)) -> io::Result<()> {
    match kotton_device::runtime::stored_machine_key(store) {
        Ok(Some(_)) => Ok(()),
        Err(e) => Err(io::Error::other(format!(
            "the vault at {} could not read its key from its device's store, so it does not start: {e}",
            state_dir.display()
        ))),
        Ok(None) => Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "the vault at {} has no key in its device's store, so it does not start: a start never makes a \
                 new key over a vault's state. The way on: {A_NEW_VAULT_IS_THE_WAY_ON}",
                state_dir.display()
            ),
        )),
    }
}

/// The vault's custody ([`kotton_secret::custody_at_a_vault`]): its own key in the
/// device's store of `state_dir`, and every entry that is not the device's in the file
/// `system/secrets.json` beside it, on every host. A file there that does not
/// read is refused with the way on, never taken for an empty store.
pub fn custody(state_dir: &Path) -> io::Result<kotton_device::runtime::Custody> {
    kotton_secret::custody_at_a_vault(state_dir).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "the vault at {}: its entries in system/secrets.json could not be read ({e}), {}. The way on: make \
                 system/secrets.json readable by the user kvaultd runs as, or put it back from a copy of the state \
                 directory from before it broke, and {} again",
                state_dir.display(),
                Act::Start.refused(),
                Act::Start.verb()
            ),
        )
    })
}

/// `KOTTON_SECRETS`, as a vault answers it: not read, and refused by name
/// where set to anything but `file`, since an operator who set it expects a
/// store the vault no longer chooses. `file` is what a vault keeps on every
/// host, so it is accepted and changes nothing. The refusal names the
/// variable, not its value.
pub fn refuse_unless_secrets_is_file(set: Option<&std::ffi::OsStr>, act: Act) -> io::Result<()> {
    match set {
        None => Ok(()),
        Some(set) if set == "file" => Ok(()),
        Some(_) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "KOTTON_SECRETS is set, and kvaultd does not read it, {}: a vault keeps its own key in the device's \
                 store (system/device-store) and its other entries in system/secrets.json, on every host. The way \
                 on: unset KOTTON_SECRETS, or set it to `file`, and {} again",
                act.refused(),
                act.verb()
            ),
        )),
    }
}

/// [`refuse_unless_secrets_is_file`] over this process's environment.
pub fn refuse_unless_the_environments_secrets_is_file(act: Act) -> io::Result<()> {
    refuse_unless_secrets_is_file(std::env::var_os("KOTTON_SECRETS").as_deref(), act)
}

/// Where a vault says it is reached: the host's one address and the peer port,
/// or nothing when either is missing. One rule, read by creation from the
/// settings and by every start from what the runtime was told, so the line
/// creation prints names the address the start announces.
pub fn hint(public_ip: Option<std::net::IpAddr>, peer_port: Option<u16>) -> String {
    match (public_ip, peer_port) {
        (Some(ip), Some(port)) => std::net::SocketAddr::new(ip, port).to_string(),
        _ => String::new(),
    }
}

/// The vault's line: its kind, its own address, of kind 2, its key; and no relay, which a
/// vault names only once its operator's desktop has told it where it stands
/// ([`line_standing_at`]). A `hint` that is no address names none.
pub fn line(hint: String, key: [u8; 32]) -> InstanceLine {
    InstanceLine::new(OperatedService::Vault, &hint, key)
        .unwrap_or(InstanceLine { kind: OperatedService::Vault, addresses: None, key, relay: None })
}

/// The [`line`] of the vault already at `state_dir`. Reads its key, and makes none.
pub fn line_of(state_dir: &Path, hint: String) -> io::Result<InstanceLine> {
    let store = kotton_secret::the_vaults_own_key(state_dir).map_err(|e| store_refused(state_dir, e, Act::Create))?;
    let key = kotton_device::runtime::stored_machine_key(&store).map_err(|e| unreadable_key(state_dir, e))?;
    let key = key.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "its device's store holds no key for it"))?;
    Ok(line(hint, key.verifying_key().to_bytes()))
}

/// The vault's [`line`], naming the relay it stands at by its key and its list of addresses
/// (kotton-protocol: "a vault's line where it names the relay the vault stands at").
pub fn line_standing_at(hint: String, key: [u8; 32], relay: Option<([u8; 32], kotton_wire::address::AddressList)>) -> InstanceLine {
    InstanceLine { relay, ..line(hint, key) }
}

/// Create the vault at `state_dir` for `operator` (64 hex), or adopt the state
/// there when it names no operator, and return the vault's line (RFC-0084
/// V18). The vault's own key is kept in the device's store of `state_dir`,
/// which a new vault's creation makes, and which every start reads.
pub async fn create(state_dir: &Path, operator: &str, hint: String) -> io::Result<InstanceLine> {
    create_with(state_dir, operator, hint).await
}

/// What the state directory is checked for: the sentence a refusal ends with
/// says what did not happen and what to run instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    Create,
    Start,
}

impl Act {
    fn refused(self) -> &'static str {
        match self {
            Act::Create => "so nothing was created and nothing changed",
            Act::Start => "so the vault does not start and nothing changed",
        }
    }

    /// What to run again.
    fn verb(self) -> &'static str {
        match self {
            Act::Create => "run create",
            Act::Start => "start the vault",
        }
    }

    fn flag(self) -> &'static str {
        match self {
            Act::Create => "--state-dir",
            Act::Start => "KOTTON_BASE_DIR",
        }
    }
}

/// **The state directory's one maker and its one check**, for `create`
/// (`TASK-kvaultd-create-chmods-any-existing-directory-it-is-pointed-at`).
///
/// An absent `state_dir` is made `0700` by the mode `mkdir` is given, with any
/// missing parent made the same way (`kotton_common::fs::create_dir_all_owner_only`,
/// the one `DirBuilder` site for a node's base dir, its `system/` and this).
/// A present one is used only as [`check_state_dir`] says: a directory, not a
/// symlink, owned by the uid this runs as, granting group and other nothing.
/// Anything else is refused in one sentence naming the path and the fix, and
/// nothing is written and no mode is changed — `create` tightens no directory
/// it did not make. Nothing under the state directory is checked.
///
/// It runs before anything under the state directory is opened: `kvaultd
/// create` calls it on the path as given, before it canonicalizes, and
/// `create` before its [`StateLock`]. So the order is the check, then the
/// lock, then the device's store, and an in-process caller is held to it as
/// the binary is.
pub fn own_state_dir(state_dir: &Path) -> io::Result<()> {
    if kotton_common::fs::create_dir_all_owner_only(state_dir)? {
        return Ok(());
    }
    check(state_dir, Act::Create)
}

/// The check half of [`own_state_dir`], for a start: it never makes the state
/// directory, and an absent one is refused as a vault never created, naming
/// `kvaultd create` (`TASK-the-base-dir-and-system-are-said-to-be-0700-and-nothing-makes-them-so`).
/// Run by `Vault::new` before anything under the state is opened and by
/// `Vault::open` before its lock.
pub fn check_state_dir(state_dir: &Path) -> io::Result<()> {
    check(state_dir, Act::Start)
}

fn check(state_dir: &Path, act: Act) -> io::Result<()> {
    let path = state_dir.display();
    // Its own entry, a symlink there not followed — however the leaf is
    // spelled: `link/` is read as `link` (`kotton_common::fs::own_entry`).
    let own = kotton_common::fs::own_entry(state_dir);
    let entry = match std::fs::symlink_metadata(&own) {
        Ok(entry) => entry,
        Err(e) if e.kind() == io::ErrorKind::NotFound && act == Act::Start => return Err(no_operator(state_dir)),
        Err(e) => return Err(io::Error::new(e.kind(), format!("{path}: {e}"))),
    };
    if entry.file_type().is_symlink() {
        let to = std::fs::read_link(&own).map(|t| format!(" (to {})", t.display())).unwrap_or_default();
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "{path} is a symlink{to}, {}: give the directory it points to as {}",
                act.refused(),
                act.flag()
            ),
        ));
    }
    if !entry.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{path} is not a directory, {}: give a directory as {}", act.refused(), act.flag()),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let me = rustix::process::geteuid().as_raw();
        if entry.uid() != me {
            let owner = user_name(entry.uid());
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{path} is owned by {owner}, not by {}, the user this runs as, {}: {} as {owner}",
                    user_name(me),
                    act.refused(),
                    act.verb()
                ),
            ));
        }
        let mode = entry.mode() & 0o7777;
        if mode & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{path} is open to other users (mode {mode:04o}), {}: `chmod 700 {path}`, then {} again",
                    act.refused(),
                    act.verb()
                ),
            ));
        }
    }
    Ok(())
}

/// `uid`'s name in the local user database, or the number when it has none —
/// a sentence names the owner a person would type.
#[cfg(unix)]
fn user_name(uid: u32) -> String {
    std::fs::read_to_string("/etc/passwd")
        .ok()
        .and_then(|users| {
            users.lines().find_map(|line| {
                let mut fields = line.split(':');
                let name = fields.next()?;
                (fields.nth(1)? == uid.to_string()).then(|| name.to_string())
            })
        })
        .unwrap_or_else(|| uid.to_string())
}

/// `create`'s refusal when the store could not answer whether it holds the
/// vault's key: nothing was created, and nothing was made over a key it may hold.
fn unreadable_key(state_dir: &Path, e: anyhow::Error) -> io::Error {
    io::Error::other(format!(
        "{}: the device's store could not be read, so nothing was created and no key was made over one it may \
         hold: {e}",
        state_dir.display()
    ))
}

/// `create`'s refusal of a new vault where the state holds
/// `system/secrets.json`, the file a vault keeps its other entries in, and no
/// machine db: that state was made by a kvaultd, and a new vault is not made
/// over it. Answered by the file's presence alone; it is not read.
fn refuse_where_other_entries_are(state_dir: &Path) -> io::Result<()> {
    let at = state_dir.display();
    let refused = Act::Create.refused();
    match std::fs::symlink_metadata(state_dir.join("system").join("secrets.json")) {
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "{at} holds system/secrets.json and no machine db (system/agent.db): it was made by a kvaultd, \
                 {refused}. The way on: {A_NEW_VAULT_IS_THE_WAY_ON}"
            ),
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io::Error::new(
            e.kind(),
            format!(
                "{at}: whether it holds system/secrets.json could not be told ({e}), {refused}. The way on: make \
                 {at}/system readable by the user kvaultd runs as, and {} again",
                Act::Create.verb()
            ),
        )),
    }
}

async fn create_with(state_dir: &Path, operator: &str, hint: String) -> io::Result<InstanceLine> {
    let operator = crate::operator::parse_key(operator)?;
    // The directory the lock lives in: made `0700` when it is not there — the
    // one write before the lock — and otherwise used only if it is this user's
    // and closed, refused unchanged if not (`own_state_dir`).
    own_state_dir(state_dir)?;
    // 1. The state's exclusive lock, held to the end of this function, before
    // anything in the state is read or changed.
    let _held = StateLock::take(state_dir)?;
    // 2. Whether a vault is here, read from the state.
    let db_path = machine_db(state_dir);
    let existing = db_path.exists();
    let key = if existing {
        let db = kotton_device::db::open_machine_db(&db_path)
            .await
            .map_err(|e| io::Error::other(format!("failed to open machine db: {e}")))?;
        let operators = kotton_peer::daemon::db::operator_keys(&db).await;
        kotton_record::close_sqlite(&db).await;
        // 3. A vault with an operator is not created again.
        if !operators?.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "{} holds a vault that has an operator, so nothing was created and nothing changed: \
                     an operator is added at the running vault — `kvaultd operator enrol <key>`",
                    state_dir.display()
                ),
            ));
        }
        // 4. Adopted: its own key, from its own device's store, which is
        // opened and never made, or nothing at all.
        let store = kotton_secret::the_vaults_own_key(state_dir).map_err(|e| store_refused(state_dir, e, Act::Create))?;
        kotton_device::runtime::stored_machine_key(&store)
            .map_err(|e| unreadable_key(state_dir, e))?
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!(
                        "{} holds a vault, and its device's store holds no key for it, so nothing was created: \
                         create never makes a new key over a vault's state. The way on: {A_NEW_VAULT_IS_THE_WAY_ON}",
                        state_dir.display()
                    ),
                )
            })?
    } else {
        // A state with no machine db that holds the vault's other entries
        // was made by a kvaultd: refused by the file's presence alone, unread.
        refuse_where_other_entries_are(state_dir)?;
        // 6. A new vault's own key, in the device's store, made where the
        // state holds nothing a store was made for. One the store already
        // keeps is kept, and one is made only when the store answered that it
        // holds none: a store it could not read may hold one, and is refused.
        let store = kotton_secret::the_vaults_own_key_made(state_dir).map_err(|e| store_refused(state_dir, e, Act::Create))?;
        match kotton_device::runtime::stored_machine_key(&store).map_err(|e| unreadable_key(state_dir, e))? {
            Some(key) => key,
            None => kotton_device::runtime::make_machine_key(&store).map_err(|e| io::Error::other(e.to_string()))?,
        }
    };
    // 5 and 7. The state, and the operator as its first row.
    let db = kotton_device::db::open_machine_db(&db_path)
        .await
        .map_err(|e| io::Error::other(format!("failed to open machine db: {e}")))?;
    let enrolled = kotton_peer::daemon::db::enrol_operator_key(&db, operator.as_bytes()).await;
    kotton_record::close_sqlite(&db).await;
    enrolled?;
    tracing::info!(
        adopted = existing,
        operator = %hex::encode(operator.as_bytes()),
        "a vault is created for its operator's key"
    );
    // 8. The line.
    Ok(line(hint, key.verifying_key().to_bytes()))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use kotton_secret::{DeviceStore, MemorySecrets};
    use std::sync::Arc;

    /// An operator key with a public half on the curve, 64 hex.
    fn a_key() -> (ed25519_dalek::SigningKey, String) {
        let key = ed25519_dalek::SigningKey::from_bytes(&rand::random());
        let hex = hex::encode(key.verifying_key().to_bytes());
        (key, hex)
    }

    /// A state directory of the test's own, `0700` as `create` makes one and
    /// an installer leaves one. `tempfile` makes its directories by the umask
    /// — `0755` under `022` — and `create` and a start use an existing state
    /// directory only when it is closed
    /// (`TASK-kvaultd-create-chmods-any-existing-directory-it-is-pointed-at`).
    pub(crate) fn a_state_dir() -> tempfile::TempDir {
        #[cfg(unix)]
        let dir = {
            use std::os::unix::fs::PermissionsExt as _;
            let mut dir = tempfile::Builder::new();
            dir.permissions(std::fs::Permissions::from_mode(0o700));
            dir
        };
        #[cfg(not(unix))]
        let dir = tempfile::Builder::new();
        dir.tempdir().unwrap()
    }

    /// A vault created at `base` for a key this returns — what every test that
    /// starts a vault in this crate does first.
    pub(crate) async fn created(base: &Path) -> String {
        let (_, operator) = a_key();
        create(base, &operator, String::new()).await.expect("the vault is created");
        operator
    }

    /// The vault's key, read from the device's store of its state directory,
    /// the one place a vault keeps it.
    fn the_key(base: &Path) -> Option<ed25519_dalek::SigningKey> {
        kotton_device::runtime::stored_machine_key(&DeviceStore::for_base_dir(base)).unwrap()
    }

    /// The device's store of `base`, as bytes: what a refusal must leave as it
    /// found.
    fn store_bytes(base: &Path) -> Option<Vec<u8>> {
        std::fs::read(DeviceStore::for_base_dir(base).path()).ok()
    }

    /// A device's store at `base` that does not read: bytes that are not one.
    fn an_unreadable_store(base: &Path) {
        let path = DeviceStore::for_base_dir(base).path().to_path_buf();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, b"this is not a device's store").unwrap();
    }

    async fn operators(base: &Path) -> Vec<[u8; 32]> {
        let db = kotton_device::db::open_machine_db(machine_db(base)).await.unwrap();
        let keys = kotton_peer::daemon::db::operator_keys(&db).await.unwrap();
        kotton_record::close_sqlite(&db).await;
        keys
    }

    /// A vault from before creation existed: its operator set emptied in place.
    async fn with_no_operator(base: &Path) {
        let db = kotton_device::db::open_machine_db(machine_db(base)).await.unwrap();
        sqlx::query("DELETE FROM operator_key").execute(&db).await.unwrap();
        kotton_record::close_sqlite(&db).await;
    }

    fn unhex(hex_text: &str) -> [u8; 32] {
        hex::decode(hex_text).unwrap().try_into().unwrap()
    }

    /// **`create` makes the state, the vault's own key and its first operator,
    /// and returns the vault's line naming that key** — the line `kvaultd
    /// create` prints as its last output.
    #[tokio::test]
    async fn an_instance_is_created_for_its_operators_key_and_creation_prints_its_line() {
        let base = a_state_dir();
        let (_, operator) = a_key();
        let line = create(base.path(), &operator, "vault.example:7710".into()).await.unwrap();
        let key = the_key(base.path()).expect("its own key is made in the device's store");
        assert_eq!(
            line,
            InstanceLine::new(OperatedService::Vault, "vault.example:7710", key.verifying_key().to_bytes()).unwrap()
        );
        assert_eq!(operators(base.path()).await, [unhex(&operator)], "the key it was created for is its first operator");
        assert!(machine_db(base.path()).exists());
        assert!(
            !base.path().join("system/secrets-provider").exists(),
            "nothing beside the store records how it is kept"
        );
    }

    /// **A second `create`, with another key, over a vault that has an
    /// operator, refuses and changes nothing.**
    #[tokio::test]
    async fn creating_over_an_existing_instance_refuses_and_changes_nothing() {
        let base = a_state_dir();
        let (_, first) = a_key();
        let line = create(base.path(), &first, String::new()).await.unwrap();
        // At `0700`, the state directory passes the check, so the refusal here
        // is the operator's. Its `0750` case — where the mode refusal now comes
        // first — is
        // `creating_over_an_existing_instance_at_0750_is_refused_for_its_mode_and_changes_nothing`.
        let (_, second) = a_key();
        let e = create(base.path(), &second, String::new()).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AlreadyExists, "{e}");
        #[cfg(unix)]
        assert_eq!(mode_of(base.path()), 0o700, "the directory's mode is as it was");
        assert!(e.to_string().contains("kvaultd operator enrol"), "{e}");
        assert_eq!(operators(base.path()).await, [unhex(&first)], "the operator set is as it was");
        let key = the_key(base.path()).unwrap();
        assert_eq!(line.key, key.verifying_key().to_bytes(), "the key is as it was");
    }

    /// **State that names no operator is adopted** (fork 4, the owner's ruling):
    /// `create --operator K` records K, keeps the key the vault already had —
    /// the line names it — and keeps its tenants.
    #[tokio::test]
    async fn create_adopts_state_with_no_operator_keeping_its_key() {
        let base = a_state_dir();
        let first = create(base.path(), &a_key().1, String::new()).await.unwrap();
        let db = Arc::new(kotton_device::db::open_machine_db(machine_db(base.path())).await.unwrap());
        let sams = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]).verifying_key().to_bytes();
        kotton_peer::daemon::db::insert_paired_node(&db, "sams-laptop", "sam", &kotton_crypto::ed25519::VerifyingKey::from_bytes(&sams).unwrap(), "[]", 0, Some("full"))
            .await
            .unwrap();
        kotton_record::close_sqlite(&db).await;
        with_no_operator(base.path()).await;

        let (_, adopter) = a_key();
        let line = create(base.path(), &adopter, String::new()).await.unwrap();
        assert_eq!(line.key, first.key, "the key the state already had");
        assert_eq!(operators(base.path()).await, [unhex(&adopter)]);
        let db = Arc::new(kotton_device::db::open_machine_db(machine_db(base.path())).await.unwrap());
        assert!(
            kotton_peer::daemon::db::is_pubkey_paired_to_user(&db, &sams, "sam").await.unwrap(),
            "its tenant is kept"
        );
        kotton_record::close_sqlite(&db).await;
    }

    /// **`create` never mints a key over existing state**: over a vault whose
    /// device's store is gone, it refuses with the way on, and the state is as
    /// it was — no operator, and no store made.
    #[tokio::test]
    async fn create_never_mints_a_key_over_existing_state() {
        let base = a_state_dir();
        create(base.path(), &a_key().1, String::new()).await.unwrap();
        with_no_operator(base.path()).await;
        std::fs::remove_file(DeviceStore::for_base_dir(base.path()).path()).unwrap();
        let e = create(base.path(), &a_key().1, String::new()).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotFound, "{e}");
        let said = e.to_string();
        assert!(said.contains("created before the device's store") && said.contains(A_NEW_VAULT_IS_THE_WAY_ON), "{said}");
        assert!(said.contains("nothing was created"), "{said}");
        assert_eq!(store_bytes(base.path()), None, "a store was made over a vault's state");
        assert!(operators(base.path()).await.is_empty(), "the refusal recorded an operator");
    }

    /// **`create` over a device's store that holds no key for the vault it
    /// adopts refuses, and mints none**: the store is there and open, the key
    /// is not.
    #[tokio::test]
    async fn adopting_state_whose_store_holds_no_key_refuses_and_mints_none() {
        let base = a_state_dir();
        create(base.path(), &a_key().1, String::new()).await.unwrap();
        with_no_operator(base.path()).await;
        let store = DeviceStore::for_base_dir(base.path());
        store.delete_secret(&kotton_common::crypto::kdf_labels::device_operational_key()).unwrap();
        let e = create(base.path(), &a_key().1, String::new()).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotFound, "{e}");
        assert!(e.to_string().contains("never makes a new key"), "{e}");
        assert!(the_key(base.path()).is_none(), "a key was minted");
        assert!(operators(base.path()).await.is_empty(), "the refusal recorded an operator");
    }

    /// A state holds its operator's host alone, and nobody's where there is no state.
    #[tokio::test]
    async fn a_state_is_operated_by_the_key_it_was_created_for_and_no_other() {
        let base = a_state_dir();
        assert!(!is_operated_by(base.path(), &a_key().1).await.unwrap());
        let operator = created(base.path()).await;
        assert!(is_operated_by(base.path(), &operator).await.unwrap());
        assert!(!is_operated_by(base.path(), &a_key().1).await.unwrap());
    }

    /// **`create` over a state that holds what a device's store was made for,
    /// and no store, refuses and makes nothing**: the state was made before
    /// the device's store, and the refusal says so with the way on.
    #[tokio::test]
    async fn create_over_state_made_before_the_store_refuses_and_makes_nothing() {
        let base = a_state_dir();
        std::fs::create_dir(base.path().join("system")).unwrap();
        std::fs::write(base.path().join("system/users.json"), br#"{"users":[{"user_id":"sam"}]}"#).unwrap();
        let e = create(base.path(), &a_key().1, String::new()).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AlreadyExists, "{e}");
        let said = e.to_string();
        assert!(said.contains("made before the device's store") && said.contains(A_NEW_VAULT_IS_THE_WAY_ON), "{said}");
        assert_eq!(store_bytes(base.path()), None, "a store was made");
        assert!(!machine_db(base.path()).exists(), "vault state was made");
    }

    /// A provider whose every read fails — a store that cannot answer — and
    /// which counts the writes it is asked for, refusing none, so a start that
    /// minted over it would be seen doing it
    /// (`TASK-a-key-the-store-cannot-read-is-taken-for-no-key-and-a-new-one-is-minted`).
    #[derive(Default)]
    struct UnreadableProvider {
        writes: std::sync::atomic::AtomicUsize,
    }

    impl SecretsStore for UnreadableProvider {
        fn get_secret(&self, _key: &str) -> kotton_sys::secret::SecretsResult<Option<String>> {
            Err(kotton_sys::secret::SecretsError::Storage("the store did not answer".into()))
        }
        fn set_secret(&self, _key: &str, _value: &str) -> kotton_sys::secret::SecretsResult<()> {
            self.writes.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
        fn delete_secret(&self, _key: &str) -> kotton_sys::secret::SecretsResult<()> {
            Ok(())
        }
    }

    /// **`create` over a device's store it cannot read refuses and makes
    /// nothing** — the new-vault arm, where an unreadable store may hold a
    /// key: it is left byte for byte, and no vault state is made.
    #[tokio::test]
    async fn create_over_a_store_it_cannot_read_refuses_and_makes_nothing() {
        let base = a_state_dir();
        an_unreadable_store(base.path());
        let before = store_bytes(base.path());
        let e = create(base.path(), &a_key().1, String::new()).await.unwrap_err();
        let said = e.to_string();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{said}");
        assert!(said.contains("nothing was created") && said.contains("put back a copy"), "{said}");
        assert_eq!(store_bytes(base.path()), before, "the store was written over");
        assert!(!machine_db(base.path()).exists(), "no vault state was made");
    }

    /// **Adopting existing state over a device's store it cannot read refuses,
    /// records no operator and writes nothing to the store.**
    #[tokio::test]
    async fn adopting_state_over_a_store_it_cannot_read_refuses_and_mints_nothing() {
        let base = a_state_dir();
        create(base.path(), &a_key().1, String::new()).await.unwrap();
        with_no_operator(base.path()).await;
        an_unreadable_store(base.path());
        let before = store_bytes(base.path());
        let e = create(base.path(), &a_key().1, String::new()).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{e}");
        assert!(e.to_string().contains("nothing was created"), "{e}");
        assert_eq!(store_bytes(base.path()), before, "the store was written over");
        assert!(operators(base.path()).await.is_empty(), "the refusal recorded an operator");
    }

    /// **A start over a store it cannot read is refused with the read's own
    /// error**, not as a store that holds no key — the refusal names what
    /// went wrong, and nothing is written.
    #[test]
    fn a_start_over_a_store_it_cannot_read_is_refused_naming_the_read() {
        let base = a_state_dir();
        let unreadable = UnreadableProvider::default();
        let e = refuse_unless_keyed(base.path(), &unreadable).unwrap_err();
        assert!(e.to_string().contains("the store did not answer"), "the read's error is named: {e}");
        assert_eq!(unreadable.writes.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// **A vault whose device's store does not read does not start**, says so
    /// with the way on, and the store is left as it was.
    #[tokio::test]
    async fn a_vault_whose_store_does_not_read_does_not_start() {
        let (_door_dir, door) = crate::control::tests::a_door();
        let base = a_state_dir();
        created(base.path()).await;
        an_unreadable_store(base.path());
        let before = store_bytes(base.path());
        let e = crate::Vault::new_with_base_and_secrets(base.path().to_owned(), door, Arc::new(MemorySecrets::new()))
            .await
            .err()
            .expect("a vault started over a store that does not read");
        let said = e.to_string();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{said}");
        assert!(said.contains("does not start") && said.contains("put back a copy"), "{said}");
        assert_eq!(store_bytes(base.path()), before, "the start wrote over the store");
    }

    /// **`KOTTON_SECRETS` is not read: `file` and no value change nothing, and
    /// any other value is refused by name**, for `create` and a start alike,
    /// with what a vault keeps where and the way on.
    #[test]
    fn kotton_secrets_other_than_file_is_refused_by_name() {
        for act in [Act::Create, Act::Start] {
            refuse_unless_secrets_is_file(None, act).expect("unset is no setting");
            refuse_unless_secrets_is_file(Some("file".as_ref()), act).expect("`file` is what a vault keeps");
            for other in ["keychain", "memory", ""] {
                let e = refuse_unless_secrets_is_file(Some(other.as_ref()), act).unwrap_err();
                let said = e.to_string();
                assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{said}");
                assert!(said.contains("KOTTON_SECRETS is set, and kvaultd does not read it"), "{said}");
                assert!(other.is_empty() || !said.contains(other), "the refusal repeats the value: {said}");
                assert!(said.contains(act.refused()), "{said}");
                assert!(said.contains("system/device-store") && said.contains("unset KOTTON_SECRETS"), "{said}");
            }
        }
    }

    /// **`create` makes no new vault over a state that holds
    /// `system/secrets.json` and no machine db**: refused by the file's
    /// presence alone, which is not read — a file that does not parse is
    /// refused the same way, not for its parse — with the way on, and nothing
    /// is made.
    #[tokio::test]
    async fn create_refuses_a_new_vault_where_its_other_entries_are() {
        for bytes in [&br#"{"kotton:sealed_mount_domain:sam:docs":"x"}"#[..], &b"this is not a secrets store"[..]] {
            let base = a_state_dir();
            std::fs::create_dir(base.path().join("system")).unwrap();
            std::fs::write(base.path().join("system/secrets.json"), bytes).unwrap();
            let e = create(base.path(), &a_key().1, String::new()).await.unwrap_err();
            let said = e.to_string();
            assert_eq!(e.kind(), io::ErrorKind::AlreadyExists, "{said}");
            assert!(said.contains("holds system/secrets.json and no machine db"), "{said}");
            assert!(said.contains("nothing was created") && said.contains(A_NEW_VAULT_IS_THE_WAY_ON), "{said}");
            assert_eq!(store_bytes(base.path()), None, "a store was made");
            assert!(!machine_db(base.path()).exists(), "vault state was made");
            assert_eq!(std::fs::read(base.path().join("system/secrets.json")).unwrap(), bytes, "the file was changed");
        }
    }

    /// **A vault whose `system/secrets.json` does not read does not start**,
    /// and the refusal says why and the way on.
    #[tokio::test]
    async fn a_vault_whose_other_entries_do_not_read_is_refused_with_the_way_on() {
        let base = a_state_dir();
        created(base.path()).await;
        std::fs::write(base.path().join("system/secrets.json"), b"this is not a secrets store").unwrap();
        let e = custody(base.path()).err().expect("entries that do not read were opened");
        let said = e.to_string();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{said}");
        assert!(said.contains("so the vault does not start"), "{said}");
        assert!(said.contains("The way on: make system/secrets.json readable") && said.contains("put it back from a copy"), "{said}");
    }

    /// **A vault whose state names no operator does not start**, with one
    /// sentence naming the state directory and `create --operator` — a state
    /// never created, and one whose set is empty — and nothing is made for the
    /// first.
    #[tokio::test]
    async fn an_instance_with_no_operator_refuses_to_start_and_names_create() {
        let (_door_dir, door) = crate::control::tests::a_door();
        let base = a_state_dir();
        let secrets: Arc<dyn SecretsStore + Send + Sync> = Arc::new(MemorySecrets::new());
        let refused = |e: io::Error| {
            let said = e.to_string();
            assert_eq!(said, no_operator(base.path()).to_string());
            assert!(said.contains(&base.path().display().to_string()) && said.contains("create --state-dir"), "{said}");
            assert!(said.contains("--operator <key>"), "{said}");
        };
        let e = crate::Vault::new_with_base_and_secrets(base.path().to_owned(), door.clone(), Arc::clone(&secrets))
            .await
            .err()
            .expect("a vault never created started");
        refused(e);
        let made: Vec<_> = std::fs::read_dir(base.path()).unwrap().flatten().map(|e| e.file_name()).collect();
        assert_eq!(made, [LOCK_FILE], "the refusal made something but its lock");

        created(base.path()).await;
        with_no_operator(base.path()).await;
        let e = crate::Vault::new_with_base_and_secrets(base.path().to_owned(), door, secrets)
            .await
            .err()
            .expect("a vault with no operator started");
        refused(e);
    }

    /// **`create` and a serving vault exclude each other on one state**, each
    /// refusing rather than waiting: a vault holds the state for its life, so
    /// `create` is refused; and a state `create` holds is refused its start.
    #[tokio::test]
    async fn create_refuses_while_an_instance_runs_on_the_state() {
        let (_door_dir, door) = crate::control::tests::a_door();
        let base = a_state_dir();
        let secrets: Arc<dyn SecretsStore + Send + Sync> = Arc::new(MemorySecrets::new());
        let first = created(base.path()).await;
        let vault = crate::Vault::new_with_base_and_secrets(base.path().to_owned(), door, Arc::clone(&secrets))
            .await
            .expect("a created vault starts");
        // Refused by the lock, before the state is read: `WouldBlock`, not the
        // refusal of a vault that has an operator.
        let e = create(base.path(), &a_key().1, String::new()).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::WouldBlock, "{e}");
        assert!(e.to_string().contains("held by another kvaultd"), "{e}");
        assert_eq!(operators(base.path()).await, [unhex(&first)], "create wrote under a serving vault");
        vault.shutdown().await;
        drop(vault);
        let e = create(base.path(), &a_key().1, String::new()).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AlreadyExists, "once the vault is gone, the state is read: {e}");
    }

    /// **A vault does not start on a state `create` holds**, and starts once it
    /// lets go.
    #[tokio::test]
    async fn an_instance_does_not_start_while_create_holds_its_state() {
        let (_door_dir, door) = crate::control::tests::a_door();
        let base = a_state_dir();
        let secrets: Arc<dyn SecretsStore + Send + Sync> = Arc::new(MemorySecrets::new());
        created(base.path()).await;
        // What `create` takes for its whole run.
        let held = StateLock::take(base.path()).unwrap();
        let e = crate::Vault::new_with_base_and_secrets(base.path().to_owned(), door.clone(), Arc::clone(&secrets))
            .await
            .err()
            .expect("a vault started on a state create holds");
        assert_eq!(e.kind(), io::ErrorKind::WouldBlock, "{e}");
        drop(held);
        crate::Vault::new_with_base_and_secrets(base.path().to_owned(), door, secrets)
            .await
            .expect("it starts once create lets go");
    }

    /// **A state is free as soon as its lock is dropped**, though a process
    /// started on another thread while the lock was held has not yet finished
    /// starting and still holds a copy of its descriptor.
    #[cfg(unix)]
    #[test]
    #[allow(unsafe_code)]
    fn a_state_is_free_once_its_lock_is_dropped_while_a_process_is_still_starting() {
        use std::os::unix::process::CommandExt as _;
        let base = a_state_dir();
        let held = StateLock::take(base.path()).unwrap();
        let starting = std::thread::spawn(|| {
            let mut cmd = std::process::Command::new("true");
            // SAFETY: the closure only sleeps, which is safe between fork and exec.
            unsafe {
                cmd.pre_exec(|| {
                    std::thread::sleep(std::time::Duration::from_millis(500));
                    Ok(())
                });
            }
            cmd.status().unwrap()
        });
        // Long enough for the child to be forked, well inside its half second.
        std::thread::sleep(std::time::Duration::from_millis(100));
        drop(held);
        let again = StateLock::take(base.path());
        assert!(starting.join().unwrap().success());
        again.expect("the state is free once its lock is dropped");
    }

    /// **The last operator cannot be revoked** (fork 3, the owner's ruling):
    /// naming it is refused, *every one but* a key not enrolled is refused, and
    /// with two, one goes and `--all --keep` leaves exactly the one named.
    #[tokio::test]
    async fn the_last_operator_cannot_be_revoked() {
        let (_door_dir, door) = crate::control::tests::a_door();
        let base = a_state_dir();
        let secrets: Arc<dyn SecretsStore + Send + Sync> = Arc::new(MemorySecrets::new());
        let first = created(base.path()).await;
        let vault = crate::Vault::new_with_base_and_secrets(base.path().to_owned(), door, secrets).await.unwrap();
        let ctx = &vault.control.peer;
        let e = crate::operator::revoke(ctx, &first).await.unwrap_err();
        assert_eq!(e.to_string(), crate::operator::LAST_OPERATOR);
        let (_, other) = a_key();
        let e = crate::operator::revoke_all_but(ctx, &other).await.unwrap_err();
        assert!(e.to_string().contains("never left with none"), "{e}");
        assert_eq!(operators(base.path()).await, [unhex(&first)], "a refused revoke changed the set");

        crate::operator::admit(ctx, &other).await.unwrap();
        crate::operator::revoke(ctx, &first).await.unwrap();
        assert_eq!(operators(base.path()).await, [unhex(&other)]);
        crate::operator::admit(ctx, &first).await.unwrap();
        assert_eq!(crate::operator::revoke_all_but(ctx, &first).await.unwrap(), 1);
        assert_eq!(operators(base.path()).await, [unhex(&first)]);
        vault.shutdown().await;
    }

    /// **A start never makes a store or a key over existing state**: a created
    /// vault whose device's store is gone is refused, saying so with the way
    /// on, and no store is made; one whose store holds no key is refused, and
    /// no key is made.
    #[tokio::test]
    async fn a_start_never_makes_a_store_or_a_key_over_existing_state() {
        let (_door_dir, door) = crate::control::tests::a_door();
        let base = a_state_dir();
        created(base.path()).await;
        let store = DeviceStore::for_base_dir(base.path());
        let kept = std::fs::read(store.path()).unwrap();
        std::fs::remove_file(store.path()).unwrap();
        let e = crate::Vault::new_with_base_and_secrets(base.path().to_owned(), door.clone(), Arc::new(MemorySecrets::new()))
            .await
            .err()
            .expect("a vault started with no device's store");
        let said = e.to_string();
        assert_eq!(e.kind(), io::ErrorKind::NotFound, "{said}");
        assert!(said.contains("so the vault does not start") && said.contains(A_NEW_VAULT_IS_THE_WAY_ON), "{said}");
        assert_eq!(store_bytes(base.path()), None, "a start made a store");

        std::fs::write(store.path(), kept).unwrap();
        store.delete_secret(&kotton_common::crypto::kdf_labels::device_operational_key()).unwrap();
        let e = crate::Vault::new_with_base_and_secrets(base.path().to_owned(), door, Arc::new(MemorySecrets::new()))
            .await
            .err()
            .expect("a vault started with no key in its store");
        assert!(e.to_string().contains("no key in its device's store"), "{e}");
        assert!(the_key(base.path()).is_none(), "a key was minted");
    }

    /// **A started vault serves with the key its line names, read from the
    /// device's store**, and keeps none of it among its other entries in
    /// `system/secrets.json`, which a start leaves as it found it.
    #[tokio::test]
    async fn a_started_vault_serves_with_the_key_in_its_devices_store() {
        let (_door_dir, door) = crate::control::tests::a_door();
        let base = a_state_dir();
        let line = create(base.path(), &a_key().1, String::new()).await.unwrap();
        let secrets: Arc<dyn SecretsStore + Send + Sync> =
            Arc::new(kotton_secret::FileSecrets::for_base_dir(base.path()).unwrap());
        let pin = kotton_common::crypto::kdf_labels::sealed_mount_domain("avery", "photos");
        secrets.set_secret(&pin, "7").unwrap();
        let vault = crate::Vault::new_with_base_and_secrets(base.path().to_owned(), door, Arc::clone(&secrets))
            .await
            .expect("a created vault starts");
        assert_eq!(secrets.get_secret(&pin).unwrap().as_deref(), Some("7"), "the start took the vault's own entry");
        assert_eq!(vault.peer.runtime.machine_key_bytes(), line.key, "the vault serves with another key");
        assert!(
            kotton_device::runtime::stored_machine_key(secrets.as_ref()).unwrap().is_none(),
            "the vault's key was written among its other entries"
        );
        vault.shutdown().await;
    }

    /// The permission bits of `path`'s own entry, a symlink's not followed.
    #[cfg(unix)]
    fn mode_of(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
    }

    #[cfg(unix)]
    fn set_mode(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// Every file under `dir` with its bytes, and every directory, sorted: what
    /// a refusal that "writes nothing" must leave exactly as it found. Read only by
    /// the unix-only refusals above.
    #[cfg(unix)]
    fn snapshot(dir: &Path) -> Vec<(PathBuf, Option<Vec<u8>>)> {
        let mut all = Vec::new();
        let mut dirs = vec![dir.to_path_buf()];
        while let Some(d) = dirs.pop() {
            for e in std::fs::read_dir(&d).unwrap().flatten() {
                let p = e.path();
                if e.file_type().unwrap().is_dir() {
                    all.push((p.clone(), None));
                    dirs.push(p);
                } else {
                    all.push((p.clone(), std::fs::read(&p).ok()));
                }
            }
        }
        all.sort();
        all
    }

    /// **(1) `create` refuses an existing directory at `0755` and leaves its
    /// mode** (`TASK-kvaultd-create-chmods-any-existing-directory-it-is-pointed-at`):
    /// it names the directory and `chmod 700`, the directory is still `0755`,
    /// and it is still empty. `create` changes the mode of no directory it did
    /// not make.
    #[cfg(unix)]
    #[tokio::test]
    async fn create_refuses_a_0755_directory_and_leaves_its_mode() {
        let base = a_state_dir();
        set_mode(base.path(), 0o755);
        let e = create(base.path(), &a_key().1, String::new()).await.unwrap_err();
        let said = e.to_string();
        assert!(said.contains(&format!("chmod 700 {}", base.path().display())), "{said}");
        assert_eq!(mode_of(base.path()), 0o755, "create changed the mode of a directory it did not make");
        assert!(snapshot(base.path()).is_empty(), "the refusal wrote into it: {:?}", snapshot(base.path()));
    }

    /// **`create` checks the state directory before it opens the device's
    /// store**: over a `0755` directory holding a `system/device-store` that
    /// does not read, the refusal is the `chmod 700` sentence, not the
    /// store's, and nothing is written.
    #[cfg(unix)]
    #[tokio::test]
    async fn create_refuses_a_0755_directory_before_it_opens_the_store() {
        let base = a_state_dir();
        an_unreadable_store(base.path());
        set_mode(base.path(), 0o755);
        let before = snapshot(base.path());
        let e = create(base.path(), &a_key().1, String::new()).await.unwrap_err();
        assert!(e.to_string().contains(&format!("chmod 700 {}", base.path().display())), "{e}");
        assert_eq!(snapshot(base.path()), before, "the refusal wrote into it");
        assert_eq!(mode_of(base.path()), 0o755);
    }

    /// **(1)'s family: a created vault whose state directory is then `0750` is
    /// refused for its mode before its operator is read**, and nothing changes —
    /// not the mode, not the operator set, not the key.
    #[cfg(unix)]
    #[tokio::test]
    async fn creating_over_an_existing_instance_at_0750_is_refused_for_its_mode_and_changes_nothing() {
        let base = a_state_dir();
        let (_, first) = a_key();
        let line = create(base.path(), &first, String::new()).await.unwrap();
        set_mode(base.path(), 0o750);
        let before = snapshot(base.path());
        let e = create(base.path(), &a_key().1, String::new()).await.unwrap_err();
        assert!(e.to_string().contains(&format!("chmod 700 {}", base.path().display())), "{e}");
        assert_eq!(mode_of(base.path()), 0o750, "the directory's mode is as it was");
        assert_eq!(snapshot(base.path()), before, "the refusal wrote into the state");
        assert_eq!(operators(base.path()).await, [unhex(&first)], "the operator set is as it was");
        let key = the_key(base.path()).unwrap();
        assert_eq!(line.key, key.verifying_key().to_bytes(), "the key is as it was");
    }

    /// **(2) `create` refuses a directory another uid owns, naming that owner,
    /// and leaves it as it was** — mode, owner and contents. Arranging another
    /// owner needs `CAP_CHOWN`, so this runs only as root and otherwise says it
    /// was skipped and why; where it is skipped, the owner check is held by
    /// reading `own_state_dir` alone.
    #[cfg(unix)]
    #[tokio::test]
    async fn create_refuses_a_directory_another_uid_owns() {
        use std::os::unix::fs::MetadataExt as _;
        let base = a_state_dir();
        // The uid this test runs as: the owner of the directory it just made.
        if std::fs::metadata(base.path()).unwrap().uid() != 0 {
            eprintln!("skipped: not root — giving a directory to another uid needs CAP_CHOWN");
            return;
        }
        let theirs = base.path().join("theirs");
        std::fs::create_dir(&theirs).unwrap();
        set_mode(&theirs, 0o700);
        std::os::unix::fs::chown(&theirs, Some(65534), Some(65534)).unwrap();
        let e = create(&theirs, &a_key().1, String::new()).await.unwrap_err();
        let said = e.to_string();
        assert!(said.contains(&theirs.display().to_string()), "{said}");
        // Its owner by name where this machine has one for 65534, else by number.
        let owner = std::fs::read_to_string("/etc/passwd")
            .unwrap_or_default()
            .lines()
            .find_map(|l| {
                let f: Vec<_> = l.split(':').collect();
                (f.get(2) == Some(&"65534")).then(|| f[0].to_string())
            })
            .unwrap_or_else(|| "65534".into());
        assert!(said.contains(&format!("run create as {owner}")), "{said}");
        let meta = std::fs::symlink_metadata(&theirs).unwrap();
        assert_eq!((meta.uid(), meta.gid()), (65534, 65534), "the owner changed");
        assert_eq!(mode_of(&theirs), 0o700, "the mode changed");
        assert!(snapshot(&theirs).is_empty(), "root's files were written into it: {:?}", snapshot(&theirs));
    }

    /// **The library refuses a symlinked state directory too** — not only the
    /// CLI, which canonicalizes: `instance::create` handed a symlink to a
    /// `0700` directory of the caller's own refuses it, naming the link, and
    /// writes nothing through it.
    #[cfg(unix)]
    #[tokio::test]
    async fn instance_create_refuses_a_symlinked_state_directory() {
        let base = a_state_dir();
        let real = base.path().join("real");
        std::fs::create_dir(&real).unwrap();
        set_mode(&real, 0o700);
        let link = base.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        // `link/` too: a trailing separator makes the kernel resolve the last
        // component (the Fable reviewer's refusal of `80b8458da`).
        let slashed = PathBuf::from(format!("{}/", link.display()));
        for spelled in [link.clone(), slashed] {
            let e = create(&spelled, &a_key().1, String::new()).await.unwrap_err();
            let said = e.to_string();
            assert!(said.contains(&link.display().to_string()) && said.contains("give the directory it points to"), "{}: {said}", spelled.display());
            assert!(snapshot(&real).is_empty(), "create wrote through {}: {:?}", spelled.display(), snapshot(&real));
            assert_eq!(mode_of(&real), 0o700);
        }
    }

    /// **(5) A started vault's state, `run/` and all, is adopted by a second
    /// `create`** once its operators are gone: created into an absent
    /// directory, served at the door `runtime_dir_in` resolves for an
    /// environment naming only `KOTTON_BASE_DIR` — tier 3, `<state>/run/`, as a
    /// hand-started vault with neither `XDG_RUNTIME_DIR` nor `TMPDIR` gets it —
    /// stopped with `run/` present, and left with no operator. The second
    /// `create` succeeds, keeps the key and leaves the state directory `0700`:
    /// nothing under it is read for who wrote it.
    #[cfg(unix)]
    #[tokio::test]
    async fn create_adopts_a_started_vault_in_its_own_0700_directory() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        let secrets: Arc<dyn SecretsStore + Send + Sync> = Arc::new(MemorySecrets::new());
        let first = create(&state, &a_key().1, String::new()).await.unwrap();
        let only_base = |k: &str| (k == "KOTTON_BASE_DIR").then(|| state.display().to_string());
        let door = kotton_common::paths::daemon_socket_path_in(&only_base, "vault").unwrap();
        assert!(door.starts_with(state.join("run")), "{} is not tier 3", door.display());
        let endpoint = kotton_sys::ipc::IpcEndpoint::UnixSocket(door);
        let vault = crate::Vault::new_with_base_and_secrets(state.clone(), endpoint.clone(), Arc::clone(&secrets))
            .await
            .expect("a created vault starts");
        let serving = tokio::spawn(crate::control::serve(endpoint.clone(), Arc::clone(&vault.control)));
        let mut bound = false;
        for _ in 0..100 {
            if crate::control::connect_to_door(&endpoint).await.is_ok()
            {
                bound = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(bound, "the door never listened");
        serving.abort();
        vault.shutdown().await;
        drop(vault);
        assert!(state.join("run").is_dir(), "the start left no run/");
        with_no_operator(&state).await;

        let (_, adopter) = a_key();
        let line = create(&state, &adopter, String::new()).await.expect("its own state is adopted");
        assert_eq!(line.key, first.key, "the key the state already had");
        assert_eq!(operators(&state).await, [unhex(&adopter)]);
        assert_eq!(mode_of(&state), 0o700);
    }

    /// **A start refuses a state directory wider than `0700`, and leaves it**
    /// (`TASK-the-base-dir-and-system-are-said-to-be-0700-and-nothing-makes-them-so`,
    /// (i)): a created vault whose state directory is then `0755` is refused at
    /// its next start, which writes nothing, names the state directory and
    /// `chmod 700 <state>`, and leaves it `0755`.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_vault_start_refuses_a_state_directory_wider_than_0700_and_leaves_it() {
        let (_door_dir, door) = crate::control::tests::a_door();
        let base = a_state_dir();
        let secrets: Arc<dyn SecretsStore + Send + Sync> = Arc::new(MemorySecrets::new());
        created(base.path()).await;
        set_mode(base.path(), 0o755);
        let before = snapshot(base.path());
        let e = crate::Vault::new_with_base_and_secrets(base.path().to_owned(), door, secrets)
            .await
            .err()
            .expect("a vault started over a state directory open to others");
        assert!(e.to_string().contains(&format!("chmod 700 {}", base.path().display())), "{e}");
        assert_eq!(mode_of(base.path()), 0o755, "the start changed the mode");
        assert_eq!(snapshot(base.path()), before, "the refused start wrote into the state");
    }

    /// **A vault whose `system/` is `0755` inside its `0700` state directory
    /// starts, and is created again** (the base-dir record's (ii)): nothing
    /// checks a subdirectory and nothing chmods it — beneath a closed state
    /// directory its mode grants nobody anything.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_vault_whose_system_is_0755_inside_its_0700_state_directory_starts_and_is_created_again() {
        let (_door_dir, door) = crate::control::tests::a_door();
        let base = a_state_dir();
        let secrets: Arc<dyn SecretsStore + Send + Sync> = Arc::new(MemorySecrets::new());
        let first = create(base.path(), &a_key().1, String::new()).await.unwrap();
        let system = base.path().join("system");
        set_mode(&system, 0o755);
        let vault = crate::Vault::new_with_base_and_secrets(base.path().to_owned(), door, Arc::clone(&secrets))
            .await
            .expect("a vault whose system/ is 0755 starts");
        vault.shutdown().await;
        drop(vault);
        with_no_operator(base.path()).await;
        let line = create(base.path(), &a_key().1, String::new()).await.expect("it is created again");
        assert_eq!(line.key, first.key);
        assert_eq!(mode_of(&system), 0o755, "system/ was chmodded");
        assert_eq!(mode_of(base.path()), 0o700);
    }
}
