// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kvaultd` — the node a person rents to keep their data (RFC-0084).
//!
//! ```text
//! kvaultd create --state-dir <dir> --operator <key>
//!                               create the vault for its operator's key, offline
//!                               and before it serves, and print its line
//! kvaultd                       serve: the peer port and the landlord's door
//! kvaultd --until-input-ends    serve the peer port, and what standard input
//!                               says to standard output, until that input ends:
//!                               how Kotton keeps a host on a person's own computer
//! kvaultd join <user> <code>    hand a pairing code to the running vault's door
//! kvaultd invite <user> [--ttl secs] [--quota bytes]
//!                               mint an invite, set the pool's quota if
//!                               given, and wait at the relay to be admitted
//! kvaultd capacity <user> [--set bytes]
//!                               bytes held and the pool's own quota; with
//!                               --set, change the quota first
//! kvaultd tenants               every tenant: name, bytes held, quota, and
//!                               how many of their devices are paired here
//! kvaultd drop <user> [--yes]   drop exactly one tenant — their pool, chain,
//!                               sealed recovery copy, pairing and quota —
//!                               after the tenant's name is typed back; where
//!                               the vault holds a key that opens, one more line
//!                               names the relay and `relay rotate`, and where
//!                               the door could not be asked, one line says so
//! kvaultd operator enrol <key>  add an operator credential by its public
//!                               half, and print where this vault is
//! kvaultd operator revoke <key>  revoke one (its desktop's standing ends,
//!                               every other operator's stands); never the last
//! kvaultd operator revoke --all --keep <key>
//!                               revoke every operator but the one named
//! ```
//!
//! **A vault is created with its operator, and does not start without one**
//! (RFC-0084 V18, V19; [`kvaultd::instance`]). `create` records the key it is
//! given as the first operator and prints the vault's line; a vault whose
//! state names no operator ends its start in one sentence that names `create`.
//! Every start prints the line again. The line carries no secret.
//!
//! A pool the landlord gave no `--quota` is held to `KVAULTD_QUOTA_BYTES`.
//!
//! **When the key a dropped pool held rotates**, for a drop made here: when
//! the person says `relay rotate [<r>]` at the desktop that operates the relay
//! this vault stands at, and not before. This vault holds no relay's operator
//! credential and cannot rotate; `drop` says so in one line after `dropped=`,
//! with the relay's address and that command, only where the vault holds a
//! key that opens for that relay ([`kvaultd::reach::left_to_rotate`]); where the
//! door could not be asked whether it does, the line says that instead, with
//! the same command, since printing nothing says it holds none. A drop said
//! at the desktop rotates the key itself, once the vault no longer lists the
//! pool.
//!
//! `invite` is the way a person at home admits a rented vault: their laptop
//! cannot be dialled and nothing here listens to be, so both meet at the relay
//! this vault stands at — the relay its operator's desktop told it — the three words of the
//! invite being the password. The address the laptop records for the vault is
//! the host's one address, `KOTTON_PUBLIC_ADDR`, announced inside the ceremony.
//!
//! ```sh
//! KOTTON_BASE_DIR=/var/lib/kotton KVAULTD_IPC_NAME=kvaultd \
//! KOTTON_PEER_LISTEN_PORT=7710 KVAULTD_QUOTA_BYTES=1099511627776 kvaultd
//! ```
//!
//! `KVAULTD_LISTEN_ADDR` names the one address the peer port is at and the network it answers,
//! `192.168.4.31/22`: how Kotton keeps a host to a home network. A packet from an address that is
//! not on that network is dropped unread. Unset, the port is bound where it always was.
//!
//! **Started with `--until-input-ends`, it makes no door.** What starts it holds its input, and
//! tells it there to join a ceremony or whether the six digits matched, and nothing else; it answers
//! on its output, after its line. `KVAULTD_IPC_NAME` is not read, and no verb below reaches it.
//!
//! The door is a local socket named by `KVAULTD_IPC_NAME` (default `kvaultd`).
//! `join`, `invite`, `capacity`, `tenants`, `drop` and `operator` are what a
//! landlord does at it, so they are in this binary rather than in a device's shell: a vault's
//! host need not carry the tools of a machine that can read.
//!
//! **A verb typed bare at a host finds the vault running there.** `install.sh`
//! places this binary at `<root>/usr/local/bin/kvaultd` and the vault's settings
//! at `<root>/etc/kotton/vault.env`, which the unit hands the daemon with
//! `EnvironmentFile=`. A verb run from that binary reads the same file itself,
//! so it looks for the door where the daemon made it, and is told the host's
//! address as the daemon was — not where root's login session would put a
//! socket ([`installed_env_file`], [`take_installed_env`]). A caller who names
//! a door in `KVAULTD_IPC_NAME` gets that door, and the file is not read.

use kotton_ipc::{IpcClient, OsConnection};
use kotton_sys::ipc::IpcEndpoint;
use kotton_wire::ipc::{UserRequest, UserResponse, VaultRequest, VaultTenant};
#[cfg(unix)]
use kotton_common::daemon_socket_path;
use kvaultd::settings::env_file_pairs;
use kvaultd::Vault;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use tracing_subscriber::fmt::writer::BoxMakeWriter;
use tracing_subscriber::{fmt, EnvFilter};

fn endpoint() -> io::Result<IpcEndpoint> {
    let name = std::env::var("KVAULTD_IPC_NAME").unwrap_or_else(|_| "kvaultd".to_string());
    #[cfg(windows)]
    return Ok(IpcEndpoint::NamedPipe(name));
    #[cfg(unix)]
    Ok(IpcEndpoint::UnixSocket(
        daemon_socket_path(&name).map_err(|e| io::Error::other(e.to_string()))?,
    ))
}

/// Connect to the door as a client of `$req`, or end in the sentence
/// [`unanswered`] says. A macro because the client's bounds are serde's, which
/// this crate does not name.
macro_rules! door {
    ($req:ty) => {{
        let ep = endpoint()?;
        open_door(&ep).await.map(IpcClient::<$req, UserResponse>::from_connection)
    }};
}

/// The vault's door at `ep`, opened as its clients open it
/// ([`kvaultd::control::connect_to_door`]): a door served by another user is refused
/// in the refusal's own words, and a door that does not answer ends in the sentence
/// [`unanswered`] says.
async fn open_door(ep: &IpcEndpoint) -> io::Result<OsConnection> {
    kvaultd::control::connect_to_door(ep).await.map_err(|e| {
        if e.kind() == io::ErrorKind::PermissionDenied {
            e
        } else {
            unanswered(ep)
        }
    })
}

/// The sentence a verb ends with when the door does not answer. The client's
/// own error carries no kind, so the door's path is looked at instead: a
/// directory the caller may not enter is the door's policy, anything else is a
/// vault that is not running.
fn unanswered(ep: &IpcEndpoint) -> io::Error {
    #[cfg(unix)]
    let IpcEndpoint::UnixSocket(path) = ep;
    #[cfg(windows)]
    let IpcEndpoint::NamedPipe(path) = ep;
    #[cfg(unix)]
    if matches!(std::fs::metadata(path), Err(e) if e.kind() == io::ErrorKind::PermissionDenied) {
        return io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "the vault's door at {} is open to root and the vault's own user, and this is neither",
                Path::new(path).display()
            ),
        );
    }
    io::Error::new(
        io::ErrorKind::NotFound,
        format!(
            "no vault is running here: nothing answers at {} (`systemctl status kotton-vault` says why)",
            Path::new(path).display()
        ),
    )
}

/// The env file `install.sh` placed beside this binary, when it was installed:
/// `<root>/usr/local/bin/kvaultd` has its settings at `<root>/etc/kotton/vault.env`,
/// `/` on a host and a directory of its own under `KOTTON_ROOT`. `None` for a
/// binary anywhere else — a build under `target/` has no installed settings.
fn installed_env_file(exe: &Path) -> Option<PathBuf> {
    let bin = exe.parent()?;
    if !bin.ends_with("usr/local/bin") {
        return None;
    }
    Some(bin.parent()?.parent()?.parent()?.join("etc/kotton/vault.env"))
}


/// Take the installed vault's settings into this process, as the unit gives
/// them to the daemon, so a verb typed bare at the host's shell finds the running
/// vault. The file's values win over the caller's, as `EnvironmentFile=` wins
/// over the environment systemd starts with: root's login has an
/// `XDG_RUNTIME_DIR` of its own, which is not where the vault's door is.
///
/// Nothing is read when the caller names a door (`KVAULTD_IPC_NAME`) or when
/// this binary was not installed; a file that is there and closed to the caller
/// is refused in one sentence rather than silently skipped, which would send
/// the verb to a door nobody made. Root reads it only when root alone can change
/// it, and reads the entry it held ([`read_root_settings`]); a door named by
/// `KVAULTD_IPC_NAME` in root's own environment is taken at root's own word, the
/// settings file is not read, and only the door's own path is held
/// (`OsConnection::connect_holding_root_or_door_owner`). Called before the
/// runtime starts a thread, so setting the environment races nothing.
fn take_installed_env() -> Result<(), String> {
    if std::env::var_os("KVAULTD_IPC_NAME").is_some() {
        return Ok(());
    }
    let Some(file) = std::env::current_exe().ok().as_deref().and_then(installed_env_file) else {
        return Ok(());
    };
    let Some(text) = read_settings(&file)? else {
        return Ok(());
    };
    // Read as the installer and systemd read it, or not at all: a line in another form is
    // refused naming it, never trimmed into a setting or taken with its quotes.
    let pairs = env_file_pairs(&text).map_err(|why| {
        format!(
            "{}: {why}; the vault reads its settings only in the plain form install.sh writes (docs/use/run-a-vault.md)",
            file.display()
        )
    })?;
    for (key, value) in pairs {
        std::env::set_var(key, value);
    }
    Ok(())
}

/// The settings file's bytes, or `None` when it is not there: as root, only by
/// [`read_root_settings`]; as any other user, as the file's mode lets it read.
fn read_settings(file: &Path) -> Result<Option<Vec<u8>>, String> {
    #[cfg(unix)]
    if kotton_ipc::own_uid() == 0 {
        return read_root_settings(file);
    }
    match std::fs::read(file) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!(
            "cannot read {}, where the running vault is named ({e}): run this as root or as the vault's own user",
            file.display()
        )),
    }
}

/// **Root takes a door's path from the settings file only when root alone can
/// change it** (kottonllc/kotton#527): every directory above the file, up to `/`,
/// is root's and grants group and other no write ([`kotton_ipc::check_ancestors`]
/// with root as the owner), and the file is a regular file, not a symlink, owned by
/// root and granting group and other no write. A root client holds the door it is
/// pointed at to the owner of the door's directory, so where it is pointed is held
/// first.
///
/// The hold and the read are one observation, in this order:
///
/// - **The ancestors are held before the file is asked for.** If one that is there
///   does not hold, the verb is refused in one sentence naming it, whether or not
///   the file or the directories below it are there.
/// - **A directory above the file that is not there, under ancestors that hold, is
///   nothing to read**, as an absent file is: every ancestor that is there is held,
///   up to `/`, and only root could make the missing one ([`first_missing_above`]).
/// - **The file is opened once**, not following a symlink at its own name
///   (`O_NOFOLLOW`; `O_NONBLOCK`, so a FIFO there is refused rather than waited
///   on). Not there under ancestors that hold: `None`, nothing to read, and the
///   caller reads nothing. A symlink there is refused by name.
/// - **Its type, owner and mode are read from the open file** (`fstat`), and its
///   bytes from that same file: what is read is the entry that was held, not the
///   path looked up again.
///
/// What is held by path rather than by handle is the ancestors: the walk reads
/// each by name, then the open resolves the path again. Under the walk's
/// predicate only root can change any of them in between, so what the open
/// resolves is what root left there.
#[cfg(unix)]
fn read_root_settings(file: &Path) -> Result<Option<Vec<u8>>, String> {
    use rustix::fs::{Mode, OFlags};
    use rustix::io::Errno;
    use std::io::Read as _;
    use std::os::unix::fs::MetadataExt as _;
    let rule = "root takes the vault's door from a settings file only when it is a file, not a symlink, \
                owned by root and granting group and other no write, under directories that are root's and grant them no write";
    let missing = first_missing_above(file);
    kotton_ipc::check_ancestors(missing.as_deref().unwrap_or(file), 0).map_err(|e| format!("{e}; {rule}"))?;
    if missing.is_some() {
        return Ok(None);
    }
    let refuse = |why: String| format!("{} {why}; {rule}", file.display());
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let mut opened = match rustix::fs::open(file, flags, Mode::empty()) {
        Ok(fd) => std::fs::File::from(fd),
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::LOOP) => return Err(refuse("is a symlink".into())),
        Err(e) => return Err(refuse(format!("cannot be read ({})", io::Error::from(e)))),
    };
    let entry = opened.metadata().map_err(|e| refuse(format!("cannot be read ({e})")))?;
    if !entry.is_file() {
        return Err(refuse("is not a file".into()));
    }
    if entry.uid() != 0 {
        return Err(refuse(format!("is owned by uid {}", entry.uid())));
    }
    let mode = entry.mode() & 0o7777;
    if mode & 0o022 != 0 {
        return Err(refuse(format!("is writable by other users (mode {mode:04o})")));
    }
    let mut text = Vec::new();
    opened.read_to_end(&mut text).map_err(|e| refuse(format!("cannot be read ({e})")))?;
    Ok(Some(text))
}

/// The highest directory above `file` that is not there, when the directory
/// `file` is in is not there: its ancestors are then the ones that are, and
/// holding them holds every entry above `file` that exists. `None` when the
/// file's directory is there, or when an entry above cannot be looked at for
/// any reason but its absence — the walk over `file` itself then names it.
#[cfg(unix)]
fn first_missing_above(file: &Path) -> Option<PathBuf> {
    let mut missing = None;
    for above in kotton_common::fs::own_entry(file).ancestors().skip(1) {
        match std::fs::symlink_metadata(above) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => missing = Some(above.to_path_buf()),
            _ => break,
        }
    }
    missing
}

fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let command = parse(&args);
    // Started by Kotton, the host writes its log to standard error; standard output carries its
    // line, then what it answers its starter.
    let log = match command {
        Ok(Command::Serve { until_input_ends: true }) => BoxMakeWriter::new(io::stderr),
        _ => BoxMakeWriter::new(io::stdout),
    };
    // The caller's log level, taken before the installed settings: the file's
    // RUST_LOG is the journal's.
    fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .with_target(false)
        .with_writer(log)
        .init();
    tracing_log::LogTracer::init().ok();

    let command = match command {
        Ok(command) => command,
        Err(why) => {
            if !why.is_empty() {
                eprintln!("{why}");
            }
            eprintln!("{USAGE}");
            std::process::exit(2)
        }
    };
    // The daemon is told by its unit; a verb — `create` among them — reads the
    // settings the unit hands the daemon, so it is told what the daemon is.
    let serving = matches!(command, Command::Serve { .. });
    if !serving {
        if let Err(why) = take_installed_env() {
            eprintln!("{why}");
            std::process::exit(1);
        }
    }
    let runtime = tokio::runtime::Runtime::new()?;
    let outcome = runtime.block_on(async {
        match command {
            Command::Serve { until_input_ends } => {
                let vault = std::sync::Arc::new(Vault::new(if until_input_ends { None } else { Some(endpoint()?) }).await?);
                // Every start prints the vault's line (RFC-0084 V20): it names
                // the vault's key and where it is reached, and confers nothing.
                println!("{}", vault.line().to_text());
                if until_input_ends {
                    vault.run_for_its_starter(tokio::io::stdin(), tokio::io::stdout()).await
                } else {
                    vault.run().await
                }
            }
            Command::Create { state_dir, operator } => create(state_dir, operator).await,
            Command::Join { user, code } => join(user, code).await,
            Command::Invite { user, ttl, quota } => invite(user, ttl, quota).await,
            Command::Capacity { user, set } => capacity(user, set).await,
            Command::Tenants => tenants().await,
            Command::Drop { user, yes } => drop_tenant(user, yes).await,
            Command::OperatorEnrol { key } => operator_enrol(key).await,
            Command::OperatorRevoke { key } => operator_revoke(key).await,
        }
    });
    match outcome {
        // A failure is a sentence for the person at the shell or in the
        // journal, not a Debug dump — a start refused for want of an operator
        // most of all.
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1)
        }
        Ok(()) => Ok(()),
    }
}

const USAGE: &str = "usage: kvaultd [--until-input-ends] | kvaultd create --state-dir <dir> --operator <key> | \
                     kvaultd join <user> <code> | \
                     kvaultd invite <user> [--ttl secs] [--quota bytes] | \
                     kvaultd capacity <user> [--set bytes] | \
                     kvaultd tenants | kvaultd drop <user> [--yes] | \
                     kvaultd operator enrol <key> | \
                     kvaultd operator revoke <key> | kvaultd operator revoke --all --keep <key>";

/// What the landlord typed.
#[derive(Debug, PartialEq, Eq)]
enum Command<'a> {
    Serve { until_input_ends: bool },
    Create { state_dir: &'a str, operator: &'a str },
    Join { user: &'a str, code: &'a str },
    Invite { user: &'a str, ttl: u64, quota: Option<u64> },
    Capacity { user: &'a str, set: Option<u64> },
    Tenants,
    Drop { user: &'a str, yes: bool },
    OperatorEnrol { key: &'a str },
    OperatorRevoke { key: Revoke<'a> },
}

/// Which operators a revocation ends: always naming a key, because a vault
/// keeps a set and is never left with none (RFC-0084 V19, fork 3).
#[derive(Debug, PartialEq, Eq)]
enum Revoke<'a> {
    /// This one, never the last.
    One(&'a str),
    /// Every one but this one.
    AllBut(&'a str),
}

/// Read the arguments; `Err` carries the sentence to print above the usage.
fn parse<'a>(args: &[&'a str]) -> Result<Command<'a>, String> {
    let number = |flag: &str, v: &str| {
        v.parse::<u64>()
            .map_err(|_| format!("{flag} takes a number, got '{v}'"))
    };
    match args {
        [] => Ok(Command::Serve { until_input_ends: false }),
        ["--until-input-ends"] => Ok(Command::Serve { until_input_ends: true }),
        ["create", rest @ ..] => {
            let (mut state_dir, mut operator) = (None, None);
            let mut flags = rest.iter();
            while let Some(flag) = flags.next() {
                let value = flags.next().ok_or_else(|| format!("{flag} takes a value"))?;
                match *flag {
                    "--state-dir" if state_dir.is_none() => state_dir = Some(*value),
                    "--operator" if operator.is_none() => operator = Some(*value),
                    other => return Err(format!("create does not take '{other}' here")),
                }
            }
            match (state_dir, operator) {
                (Some(state_dir), Some(operator)) => Ok(Command::Create { state_dir, operator }),
                _ => Err("create takes --state-dir <dir> and --operator <key>, the operator's public key \
                          (64 hex, what the desktop's `mint vault` printed)"
                    .to_string()),
            }
        }
        ["join", user, code] => Ok(Command::Join { user, code }),
        ["invite", user, rest @ ..] => {
            let (mut ttl, mut quota) = (None, None);
            let mut flags = rest.iter();
            while let Some(flag) = flags.next() {
                let value = flags.next().ok_or_else(|| format!("{flag} takes a value"))?;
                match *flag {
                    "--ttl" if ttl.is_none() => ttl = Some(number("--ttl", value)?),
                    "--quota" if quota.is_none() => quota = Some(number("--quota", value)?),
                    other => return Err(format!("invite does not take '{other}' here")),
                }
            }
            Ok(Command::Invite {
                user,
                ttl: ttl.unwrap_or(kvaultd::control::INVITE_TTL_SECS),
                quota,
            })
        }
        ["capacity", user] => Ok(Command::Capacity { user, set: None }),
        ["capacity", user, "--set", bytes] => Ok(Command::Capacity {
            user,
            set: Some(number("--set", bytes)?),
        }),
        ["tenants"] => Ok(Command::Tenants),
        ["drop", user] => Ok(Command::Drop { user, yes: false }),
        ["drop", user, "--yes"] => Ok(Command::Drop { user, yes: true }),
        ["drop", _, other, ..] => Err(format!("drop does not take '{other}' — the flag is --yes")),
        ["operator", "enrol", key] => Ok(Command::OperatorEnrol { key }),
        ["operator", "revoke", "--all", "--keep", keep] => Ok(Command::OperatorRevoke { key: Revoke::AllBut(keep) }),
        ["operator", "revoke", "--all", ..] => Err(
            "revoke --all names the key that stays — `--all --keep <key>`: a vault is never left with no operator"
                .to_string(),
        ),
        ["operator", "revoke", key] if !key.starts_with("--") => Ok(Command::OperatorRevoke { key: Revoke::One(key) }),
        ["operator", "revoke", ..] => Err(
            "revoke takes the key to revoke, or --all --keep <key> — this vault may keep several operators".to_string(),
        ),
        ["operator", ..] => Err("operator takes `enrol <key>`, `revoke <key>` or `revoke --all --keep <key>`".to_string()),
        _ => Err(String::new()),
    }
}

/// Hand a pairing code to the running vault and see the ceremony through: the
/// six digits appear here, the person confirms them on their device, and the
/// landlord confirms here. The vault joins blind; a payload with keys in it is
/// refused by the vault itself, not by this tool.
async fn join(user: &str, code: &str) -> io::Result<()> {
    let ep = endpoint()?;
    let client = IpcClient::<UserRequest, UserResponse>::from_connection(open_door(&ep).await?);
    let rx = client
        .send_streaming(&UserRequest::DeviceJoin {
            user_id: user.to_string(),
            code: kotton_wire::ipc::SecretText::new(code),
            as_name: None,
            // A vault's join keeps no key: nothing is sealed under a passphrase.
            passphrase: None,
        })
        .await?;
    joined(user, &ep, rx).await
}

/// Read a join's ceremony from the door at `ep` until it ends: act on the
/// ceremony's own frames, and on nothing else — as [`admitted`] reads an
/// invite's.
///
/// **What it does not act on, it says when the door ends the stream** (#121).
/// A join the vault refuses before the ceremony starts (a code that is not
/// one, no operational key) is answered as the handler's error, in the
/// refusal's own words, and the door closes after it; one a later release
/// adds is answered in its own frame. Neither is named here: the last frame
/// this reader did not act on is held and, once the door ends the stream,
/// said in [`kotton_wire::ipc::own_daemon_said`], exit 1 — never dropped, as a
/// catch-all that ignored it dropped it and said only that the ceremony
/// closed. The door is this machine's own daemon, so its `Error` is said as
/// written; a joining device's text reaches this reader only inside the
/// door's `PairFailed` sentence, already quoted there.
async fn joined(user: &str, ep: &IpcEndpoint, mut rx: tokio::sync::mpsc::Receiver<UserResponse>) -> io::Result<()> {
    let mut unread = None;
    while let Some(frame) = rx.recv().await {
        match frame {
            UserResponse::PairConnecting => println!("connecting to the device that offered the code…"),
            UserResponse::PairConnected => println!("connected."),
            UserResponse::PairShowCode { token, sas, peer_label } => {
                println!("{}", show_code(peer_label.as_deref(), sas));
                print!("join? [y/N] ");
                io::stdout().flush()?;
                let mut line = String::new();
                io::stdin().read_line(&mut line)?;
                let matches = matches!(line.trim(), "y" | "Y" | "yes");
                let mut confirm = IpcClient::<UserRequest, UserResponse>::from_connection(
                    kvaultd::control::connect_to_door(ep).await?,
                );
                confirm
                    .send(&UserRequest::PairConfirmCode {
                        user_id: user.to_string(),
                        token,
                        matches,
                    })
                    .await?;
                if !matches {
                    println!("refused.");
                }
            }
            UserResponse::PairAwaitingPeer => println!("waiting for the device to confirm…"),
            UserResponse::PairTransferring => println!("receiving the chain and the sealed recovery copy…"),
            UserResponse::PairingComplete { node, .. } => {
                println!("{}", completed(user, &node).said);
                return Ok(());
            }
            UserResponse::PairFailed { reason } => return Err(io::Error::other(format!("pairing failed: {reason}"))),
            not_the_ceremonys => unread = Some(not_the_ceremonys),
        }
    }
    Err(io::Error::other(match unread {
        Some(answer) => kotton_wire::ipc::own_daemon_said(&answer),
        None => "the vault closed the ceremony without a result".to_string(),
    }))
}

/// The line a join prints beside the six digits, before the person answers:
/// the admitting device's label as the `PairShowCode` frame carries it, the
/// name its row is recorded under, as data by [`kotton_wire::note::quoted`]
/// (kottonllc/kotton#652); with none, this program's own words.
fn show_code(peer_label: Option<&str>, sas: u32) -> String {
    let who = peer_label.map_or_else(|| "the device".to_string(), kotton_wire::note::quoted);
    format!("type these six digits on {who}: {sas:06}")
}

/// The lines a completed join prints, made of the node it paired.
struct Completed {
    /// `enrolled=` and the joined node's DID: the one `key=value` line of a
    /// completion, which a script reads as one plain word for every label
    /// (kottonllc/kotton#597, 60B).
    enrolled: String,
    /// The sentence a person reads, with the node's label as data, by
    /// [`kotton_wire::note::quoted`] (43A, 59B): `join` prints it on stdout,
    /// `invite` on stderr.
    said: String,
}

/// The lines a join that completed for `user` with `node` prints
/// (kottonllc/kotton#655). `user` is what was typed at this terminal, not a
/// label, and is printed as typed.
fn completed(user: &str, node: &kotton_wire::peer::PairedNode) -> Completed {
    Completed {
        enrolled: format!("enrolled={}", node.device_did),
        said: format!(
            "this vault now keeps for {user}: paired with {} ({}).",
            kotton_wire::note::quoted(&node.id),
            node.device_did
        ),
    }
}

/// Mint an invite and wait to be admitted through the relay: print the invite
/// for the landlord to hand the person, then the six digits when their device
/// dials. Nothing listens on a public port, so this can run on the day the host
/// is set up rather than the minute of pairing; the default window is a day.
/// The person's device is the gate — they type the six there — so this side
/// confirms on sight, as a gateway does. Lines are `key=value` on stdout:
/// `invite=` the invite, `sas=` the six digits, and `enrolled=` the joined
/// node's DID once the join completes (kottonllc/kotton#597, 60B); the
/// sentences beside them, the label among them, are on stderr.
///
/// `quota`, when given, is set once the vault has minted the invite and before
/// the invite is printed (`TASK-networking-is-the-drawn-one`, 2026-09-23): an
/// invite the vault refuses — `user` is someone it already keeps — sets
/// nothing, and the pool is still never admitted under anything but the
/// landlord's number, because nobody can take an invite not yet printed.
async fn invite(user: &str, ttl_seconds: u64, quota: Option<u64>) -> io::Result<()> {
    let ep = endpoint()?;
    let client = IpcClient::<UserRequest, UserResponse>::from_connection(open_door(&ep).await?);
    let rx = client
        .send_streaming(&UserRequest::DeviceInvite {
            user_id: user.to_string(),
            ttl_seconds,
            as_name: None,
            // A vault's join keeps no key: nothing is sealed under a passphrase.
            passphrase: None,
        })
        .await?;
    admitted(user, quota, &ep, rx).await
}

/// Read an invite's ceremony from the door at `ep` until it ends: act on the
/// invite and the ceremony's own frames, and on nothing else.
///
/// **What it does not act on, it says when the door ends the stream** (#112,
/// #114). There is no list of refusals here: an answer that is not the
/// ceremony's — `Error`, `VaultKeepsAlready`, or one a later release adds —
/// is held, and when the door closes the stream after it
/// (`kvaultd::control::mint_invite` answers every refusal as a stream that
/// ends), said in [`kotton_wire::ipc::own_daemon_said`] (the door is this
/// machine's own daemon: its `Error` as written), exit 1. Which frame is
/// the last is the door's to say by ending the stream, not this reader's to
/// guess by name: a frame a later vault adds mid-ceremony would otherwise end
/// a ceremony that was going well.
async fn admitted(
    user: &str,
    quota: Option<u64>,
    ep: &IpcEndpoint,
    mut rx: tokio::sync::mpsc::Receiver<UserResponse>,
) -> io::Result<()> {
    let mut unread = None;
    while let Some(frame) = rx.recv().await {
        match frame {
            UserResponse::PairAdvertising { code, expires_at } => {
                if let Some(q) = quota {
                    set_quota(user, q).await?;
                }
                let code = code.expose();
                println!("invite={code}");
                eprintln!("on the person's device: `drive enrol {code}`  (until {expires_at})");
            }
            UserResponse::PairShowCode { token, sas, .. } => {
                println!("sas={sas:06}");
                eprintln!("type these six on the person's device. nothing is handed over until they match there.");
                let mut confirm = IpcClient::<UserRequest, UserResponse>::from_connection(
                    kvaultd::control::connect_to_door(ep).await?,
                );
                confirm
                    .send(&UserRequest::PairConfirmCode {
                        user_id: user.to_string(),
                        token,
                        matches: true,
                    })
                    .await?;
            }
            UserResponse::PairTransferring => eprintln!("receiving the chain and the sealed recovery copy…"),
            UserResponse::PairingComplete { node, .. } => {
                let Completed { enrolled, said } = completed(user, &node);
                println!("{enrolled}");
                eprintln!("{said}");
                return Ok(());
            }
            UserResponse::PairFailed { reason } => return Err(io::Error::other(format!("pairing failed: {reason}"))),
            not_the_ceremonys => unread = Some(not_the_ceremonys),
        }
    }
    Err(io::Error::other(match unread {
        Some(answer) => kotton_wire::ipc::own_daemon_said(&answer),
        None => "the vault closed the ceremony without a result".to_string(),
    }))
}

/// What a verb reader at the vault's door says of an answer it did not ask
/// for: the door is this device's own daemon, and the answer is said by its
/// name and no field ([`kotton_wire::ipc::unasked`]; an answer not asked for is
/// said by its name and no field). The door's `Error` is said as written,
/// here as at every reader that reads it before this: a reader of this
/// device's own daemon says the daemon's `Error` as written.
fn unexpected(other: &UserResponse) -> io::Error {
    match other {
        UserResponse::Error { message } => io::Error::other(message.clone()),
        other => io::Error::other(format!("unexpected answer: {}", kotton_wire::ipc::unasked(other))),
    }
}

/// Set the pool's own quota at the door. The verb is the door's alone
/// (`VaultRequest::SetQuota`): a tenant's device has no way to say it.
async fn set_quota(user: &str, quota: u64) -> io::Result<(u64, Option<u64>)> {
    let mut client = door!(VaultRequest)?;
    match client
        .send(&VaultRequest::SetQuota {
            user_id: user.to_string(),
            quota,
        })
        .await?
    {
        UserResponse::VaultCapacityResult { held, quota } => Ok((held, quota)),
        UserResponse::Error { message } => Err(io::Error::other(message)),
        other => Err(unexpected(&other)),
    }
}

/// The pool's readout — bytes held and its own quota — after setting the
/// quota when `--set` was given.
async fn capacity(user: &str, set: Option<u64>) -> io::Result<()> {
    let (held, quota) = match set {
        Some(q) => set_quota(user, q).await?,
        None => {
            let mut client = door!(UserRequest)?;
            match client
                .send(&UserRequest::VaultCapacity {
                    user_id: user.to_string(),
                })
                .await?
            {
                UserResponse::VaultCapacityResult { held, quota } => (held, quota),
                UserResponse::Error { message } => return Err(io::Error::other(message)),
                other => return Err(unexpected(&other)),
            }
        }
    };
    println!("held   {held} bytes");
    match quota {
        Some(q) => println!("quota  {q} bytes"),
        None => println!("quota  none"),
    }
    Ok(())
}

/// Ask the door for every tenant's readout.
async fn list_tenants() -> io::Result<Vec<VaultTenant>> {
    let mut client = door!(VaultRequest)?;
    match client.send(&VaultRequest::Tenants).await? {
        UserResponse::VaultTenants { tenants } => Ok(tenants),
        UserResponse::Error { message } => Err(io::Error::other(message)),
        other => Err(unexpected(&other)),
    }
}

fn quota_text(quota: Option<u64>) -> String {
    quota.map_or_else(|| "none".to_string(), |q| q.to_string())
}

/// Every tenant, one line each: the name, bytes held, the quota and how many
/// devices are paired. Nothing that names a device or a key.
async fn tenants() -> io::Result<()> {
    let tenants = list_tenants().await?;
    if tenants.is_empty() {
        println!("this vault keeps for no one");
        return Ok(());
    }
    let width = tenants.iter().map(|t| t.user_id.len()).max().unwrap_or(0).max("tenant".len());
    println!("{:<width$}  {:>15}  {:>15}  {:>7}", "tenant", "held (bytes)", "quota (bytes)", "devices");
    for t in &tenants {
        println!(
            "{:<width$}  {:>15}  {:>15}  {:>7}",
            t.user_id,
            t.held,
            quota_text(t.quota),
            t.devices
        );
    }
    Ok(())
}

/// Drop exactly one tenant. Says what goes, and asks for the tenant's name
/// back unless `--yes` — the one confirmation, since `docker compose down -v`
/// asks none.
async fn drop_tenant(user: &str, yes: bool) -> io::Result<()> {
    let Some(tenant) = list_tenants().await?.into_iter().find(|t| t.user_id == user) else {
        eprintln!("this vault keeps nothing under '{user}' — `kvaultd tenants` lists who it keeps for");
        std::process::exit(1);
    };
    println!(
        "drop '{user}': their sealed pool ({} bytes), identity chain and sealed recovery copy,",
        tenant.held
    );
    println!(
        "the pairing of {} device(s) and their quota ({}). Nothing of any other tenant's is touched.",
        tenant.devices,
        quota_text(tenant.quota)
    );
    println!("Their data stays theirs, on their own devices; a device of theirs that holds only the");
    println!("phrase can no longer recover from this vault.");
    if !yes {
        print!("type the tenant's name to confirm: ");
        io::stdout().flush()?;
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        if line.trim() != user {
            println!("not dropped");
            std::process::exit(1);
        }
    }
    let mut client = door!(VaultRequest)?;
    match client
        .send(&VaultRequest::DropTenant {
            user_id: user.to_string(),
        })
        .await?
    {
        UserResponse::TenantDropped { tenant } => {
            println!(
                "dropped={}  ({} bytes, {} device(s) unpaired)",
                tenant.user_id, tenant.held, tenant.devices
            );
            // When the key a dropped pool held rotates: at the desktop, by
            // `relay rotate`, for a drop made here. Said where this vault
            // holds a key that opens, and where the door could not be asked
            // whether it does.
            let asked = ask_door(&VaultRequest::NodeRelay { user_id: String::new() }).await.ok();
            if let Some(line) = kvaultd::reach::left_to_rotate(asked.as_ref()) {
                println!("{line}");
            }
            Ok(())
        }
        UserResponse::Error { message } => {
            eprintln!("{message}");
            std::process::exit(1);
        }
        other => Err(unexpected(&other)),
    }
}

/// Connect to the door, waiting for it while the vault starts: `operator enrol`
/// may be typed the moment `systemctl enable --now` returns, before the vault
/// has necessarily bound its socket. Thirty seconds of nothing ends in the
/// sentence [`unanswered`] says.
async fn door_when_ready() -> io::Result<IpcClient<VaultRequest, UserResponse>> {
    let ep = endpoint()?;
    let mut tries = 0;
    loop {
        match kvaultd::control::connect_to_door(&ep).await {
            Ok(c) => return Ok(IpcClient::from_connection(c)),
            // A door another user serves is refused now, not waited on.
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return Err(e),
            Err(e) if tries < 30 => {
                tries += 1;
                tracing::debug!(error = %e, "the door is not up yet");
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
            Err(_) => return Err(unanswered(&ep)),
        }
    }
}

/// Ask the door one thing and read one answer.
async fn ask_door(request: &VaultRequest) -> io::Result<UserResponse> {
    door_when_ready().await?.send(request).await
}

/// Create the vault at `state_dir` for `operator` and print its line as the
/// last output (RFC-0084 V18). Its key is made in the device's store of the
/// state directory, the one every start reads, on every host and wherever the
/// state directory is; and the line names the address and port the settings
/// announce. `KOTTON_SECRETS` is not read; a value other than `file` is refused
/// by name before anything is made.
async fn create(state_dir: &str, operator: &str) -> io::Result<()> {
    kvaultd::instance::refuse_unless_the_environments_secrets_is_file(kvaultd::instance::Act::Create)?;
    // The directory first — the one write `create` makes before its lock —
    // made `0700` when absent, and on the path as given checked before it is
    // resolved: a symlinked leaf is refused here, not followed, and an
    // existing directory that is not this user's and closed is refused
    // unchanged (`instance::own_state_dir`). Then the path is decided from what
    // it really is: `..` and a symlinked parent resolve.
    let asked = std::path::absolute(state_dir)?;
    kvaultd::instance::own_state_dir(&asked)?;
    let state_dir = std::fs::canonicalize(&asked)?;
    let public_ip = match std::env::var("KOTTON_PUBLIC_ADDR") {
        Ok(v) if !v.trim().is_empty() => Some(kotton_net::resolve_advertise(&format!("{}:0", v.trim())).await?.ip()),
        _ => None,
    };
    let port = std::env::var("KOTTON_PEER_LISTEN_PORT").ok().and_then(|p| p.trim().parse::<u16>().ok());
    let line = match kvaultd::instance::create(&state_dir, operator, kvaultd::instance::hint(public_ip, port)).await {
        Ok(line) => line,
        // Refused either way. The status tells a starter that was stopped after an earlier create
        // that this state is the one it asked for, and is told that vault's line as a create is.
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            if kvaultd::instance::is_operated_by(&state_dir, operator).await? {
                eprintln!("{e}");
                println!("{}", kvaultd::instance::line_of(&state_dir, kvaultd::instance::hint(public_ip, port))?.to_text());
                std::process::exit(kotton_wire::ipc::CREATED_ALREADY);
            }
            return Err(e);
        }
        Err(e) => return Err(e),
    };
    if line.hint().is_empty() {
        eprintln!(
            "this vault announces no address (KOTTON_PUBLIC_ADDR and KOTTON_PEER_LISTEN_PORT), so its line names \
             nowhere to reach it — a vault with no public address is not on 0.1's path"
        );
    }
    println!("{}", line.to_text());
    Ok(())
}

/// Enrol the operator credential's public half — a second operator, beside the
/// one the vault was created for — then print the vault's line (RFC-0084 V20):
/// its key, and the host's one address and the peer port, as creation and every
/// start print it. The line confers nothing. The person pastes it into their
/// desktop's `enrol <line>`, which completes the key it minted
/// (DEC-0083) and holds the vault to the key the line names. No relay: where a
/// vault stands is what its operator's desktop tells it after the enrol
/// (`TASK-the-desktop-tells-the-vault-which-relays-to-stand-at`).
async fn operator_enrol(key: &str) -> io::Result<()> {
    match ask_door(&VaultRequest::OperatorAdmit { key: key.to_string() }).await? {
        UserResponse::Ok => {}
        UserResponse::Error { message } => {
            eprintln!("{message}");
            std::process::exit(1);
        }
        other => return Err(unexpected(&other)),
    }
    let vault_key: [u8; 32] = match ask_door(&VaultRequest::GetNodeIdentity).await? {
        UserResponse::NodeIdentity { signing_pubkey_hex, .. } => hex::decode(&signing_pubkey_hex)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| io::Error::other(format!("the vault named a key that is not 32 bytes: {signing_pubkey_hex}")))?,
        other => return Err(unexpected(&other)),
    };
    let public_ip = match std::env::var("KOTTON_PUBLIC_ADDR") {
        Ok(v) if !v.trim().is_empty() => Some(kotton_net::resolve_advertise(&format!("{}:0", v.trim())).await?.ip()),
        _ => None,
    };
    let port = std::env::var("KOTTON_PEER_LISTEN_PORT").ok().and_then(|p| p.trim().parse::<u16>().ok());
    // The relay the vault stands at, as its operator's desktop last told it, named on its line
    // by its key and its list of addresses (kotton-protocol, "An address says its kind, and a key
    // may have more than one") where the vault holds both.
    let stands = match ask_door(&VaultRequest::NodeRelay { user_id: String::new() }).await? {
        UserResponse::NodeRelayResult { relay_url: Some(url), relay_key, .. } => Some((url, relay_key)),
        _ => None,
    };
    let named = stands.as_ref().and_then(|(url, key)| {
        let key: [u8; 32] = hex::decode(key.as_deref()?).ok()?.try_into().ok()?;
        Some((key, kotton_wire::address::AddressList::of_relay_url(url).ok()?))
    });
    let line = kvaultd::instance::line_standing_at(kvaultd::instance::hint(public_ip, port), vault_key, named);
    if line.hint().is_empty() {
        eprintln!(
            "this vault announces no address (KOTTON_PUBLIC_ADDR), so its desktop has nowhere to reach it — \
             a vault with no public address is not on 0.1's path"
        );
    }
    println!("{}", line.to_text());
    match stands {
        Some((url, _)) => eprintln!("this vault stands at {url}, as its operator's desktop last told it"),
        None => eprintln!("this vault stands at no relay until its operator's desktop tells it where — its `enrol <this line>` does"),
    }
    eprintln!("the operator credential is enrolled: its desktop may invite, list, resize and drop, and nothing else");
    Ok(())
}

/// Revoke one operator credential, or every one but the one named. The
/// desktop holding a revoked one is refused its next request; every other
/// operator's stands. The vault refuses to revoke its last.
async fn operator_revoke(key: Revoke<'_>) -> io::Result<()> {
    let request = match key {
        Revoke::One(key) => VaultRequest::OperatorRevoke { key: key.to_string() },
        Revoke::AllBut(keep) => VaultRequest::OperatorRevokeAllBut { keep: keep.to_string() },
    };
    match ask_door(&request).await? {
        UserResponse::Ok => {
            match key {
                Revoke::One(_) => println!("revoked: that operator credential has no standing at this vault"),
                Revoke::AllBut(_) => println!("revoked: only the operator credential named has standing at this vault"),
            }
            Ok(())
        }
        UserResponse::Error { message } => {
            eprintln!("{message}");
            std::process::exit(1);
        }
        other => Err(unexpected(&other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// **`kvaultd invite` ends on an answer it does not read, says it, and
    /// sends nothing after it** (#112, #114). The door answers the invite with
    /// a typed refusal this reader names nowhere (`VaultFull`, standing in for
    /// one a later release adds) and ends the stream, as `mint_invite` ends
    /// every refusal. The verb returns — it does not wait — with the answer
    /// said in `own_daemon_said` and no field of it printed. Nothing answers at the
    /// door named here, so a number set or a confirm sent after it would have
    /// failed in other words than these. The door's own refusal, a command in
    /// it, is said as written, so the command prints as typed; and a joining
    /// device's reason, inside the door's `PairFailed`, prints quoted once.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_invite_answered_with_what_the_verb_does_not_read_ends_saying_it() {
        let dir = tempfile::tempdir_in("/tmp").expect("a directory under /tmp");
        let nobody = IpcEndpoint::UnixSocket(dir.path().join("nobody.sock"));
        let unnamed = UserResponse::VaultFull { held: 3, quota: 2 };
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        tx.send(unnamed.clone()).await.expect("queued");
        drop(tx);
        let ended = tokio::time::timeout(std::time::Duration::from_secs(5), admitted("sam", Some(25), &nobody, rx))
            .await
            .expect("the verb waited on after the door ended the stream")
            .expect_err("an answer other than the ceremony's was taken as one");
        assert_eq!(ended.to_string(), kotton_wire::ipc::own_daemon_said(&unnamed));
        assert!(ended.to_string().starts_with("the answer was `VaultFull`"), "{ended}");

        let (tx, rx) = tokio::sync::mpsc::channel(1);
        tx.send(UserResponse::Error { message: kvaultd::control::NO_RELAY.into() }).await.expect("queued");
        drop(tx);
        let ended = admitted("sam", None, &nobody, rx).await.expect_err("a refusal was taken as an invite");
        assert_eq!(ended.to_string(), kvaultd::control::NO_RELAY);
        assert!(ended.to_string().contains("`enrol <the vault's line>`"), "{ended}");

        let why = "no `room`\nhere";
        let reason = kotton_peer::daemon::nodes::join_not_kept_copy(&kotton_peer::pairing::JoinNotKept::Refused(why.into()));
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        tx.send(UserResponse::PairFailed { reason: reason.clone() }).await.expect("queued");
        drop(tx);
        let ended = admitted("sam", None, &nobody, rx).await.expect_err("a failed ceremony was taken as admitted");
        assert_eq!(ended.to_string(), format!("pairing failed: {reason}"));
        let quoted = kotton_wire::note::quoted_cut(why);
        assert_eq!(ended.to_string().matches(&quoted).count(), 1, "{ended}");
        assert!(!ended.to_string().contains(why) && !ended.to_string().contains(&kotton_wire::note::quoted_cut(&quoted)), "{ended}");

        // A stream that ends with nothing in it says so.
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        drop(tx);
        let ended = admitted("sam", None, &nobody, rx).await.expect_err("nothing was admitted");
        assert_eq!(ended.to_string(), "the vault closed the ceremony without a result");
    }

    /// **`kvaultd join` holds an answer it does not read and says it when the
    /// door ends the stream** (#121). It named the vault's `Error` and dropped
    /// anything else (`_ => {}`), saying only that the ceremony closed; now it
    /// names neither. `VaultFull` stands in for a typed answer a later release
    /// adds: the verb returns with it said in `own_daemon_said`, no field of it
    /// printed. A refusal in the vault's words is said in those words, as
    /// written (the door is this machine's own daemon), though the reader names
    /// no `Error`; and a frame of the ceremony after an unread one does not
    /// lose it.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_join_answered_with_what_the_verb_does_not_read_ends_saying_it() {
        let dir = tempfile::tempdir_in("/tmp").expect("a directory under /tmp");
        let nobody = IpcEndpoint::UnixSocket(dir.path().join("nobody.sock"));
        let ended_on = |frames: Vec<UserResponse>| {
            let nobody = nobody.clone();
            async move {
                let (tx, rx) = tokio::sync::mpsc::channel(frames.len().max(1));
                for f in frames {
                    tx.send(f).await.expect("queued");
                }
                drop(tx);
                tokio::time::timeout(std::time::Duration::from_secs(5), joined("sam", &nobody, rx))
                    .await
                    .expect("the verb waited on after the door ended the stream")
                    .expect_err("an answer other than the ceremony's was taken as one")
                    .to_string()
            }
        };
        let unnamed = UserResponse::VaultFull { held: 3, quota: 2 };
        let said = ended_on(vec![unnamed.clone()]).await;
        assert_eq!(said, kotton_wire::ipc::own_daemon_said(&unnamed));
        assert!(said.starts_with("the answer was `VaultFull`") && !said.contains('{'), "{said}");

        let refused = UserResponse::Error { message: "invalid connection code: not one".into() };
        assert_eq!(ended_on(vec![refused]).await, "invalid connection code: not one");

        let said = ended_on(vec![unnamed.clone(), UserResponse::PairConnecting]).await;
        assert_eq!(said, kotton_wire::ipc::own_daemon_said(&unnamed));

        assert_eq!(ended_on(Vec::new()).await, "the vault closed the ceremony without a result");
    }

    /// **An answer not asked for is said by its name and no field**: a verb
    /// reader at the vault's door names the answer it did not ask for, and
    /// prints nothing it carries.
    #[test]
    fn an_answer_the_door_was_not_asked_for_is_said_by_its_name_alone() {
        let said = unexpected(&UserResponse::VaultFull { held: 7_340_117, quota: 9 }).to_string();
        assert!(!said.contains("7340117"), "a field of the answer was said: {said}");
        assert!(said.contains("`VaultFull`"), "the answer was not named: {said}");
    }

    /// **A reader of this device's own daemon says the daemon's `Error` as
    /// written**: the door's `Error`, where a verb reader such as
    /// `operator_enrol`'s `GetNodeIdentity` meets it, is said as the door wrote it.
    #[test]
    fn the_doors_own_error_is_said_as_written() {
        let said = unexpected(&UserResponse::Error { message: "the vault is not serving yet".into() }).to_string();
        assert_eq!(said, "the vault is not serving yet");
    }

    #[test]
    fn only_an_installed_binary_has_an_env_file_beside_it() {
        assert_eq!(
            installed_env_file(Path::new("/usr/local/bin/kvaultd")),
            Some(PathBuf::from("/etc/kotton/vault.env"))
        );
        assert_eq!(
            installed_env_file(Path::new("/srv/staged/usr/local/bin/kvaultd")),
            Some(PathBuf::from("/srv/staged/etc/kotton/vault.env")),
            "under KOTTON_ROOT, the file install.sh placed beside it"
        );
        assert_eq!(installed_env_file(Path::new("/home/me/kotton/target/debug/kvaultd")), None);
        assert_eq!(installed_env_file(Path::new("/usr/bin/kvaultd")), None);
        assert_eq!(installed_env_file(Path::new("/opt/local/bin/kvaultd")), None);
    }

    #[test]
    fn invite_takes_a_quota_and_a_ttl_in_either_order() {
        assert_eq!(
            parse(&["invite", "alice"]),
            Ok(Command::Invite {
                user: "alice",
                ttl: 86_400,
                quota: None
            })
        );
        assert_eq!(
            parse(&["invite", "alice", "--quota", "1073741824"]),
            Ok(Command::Invite {
                user: "alice",
                ttl: 86_400,
                quota: Some(1 << 30)
            })
        );
        assert_eq!(
            parse(&["invite", "alice", "--quota", "5", "--ttl", "60"]),
            parse(&["invite", "alice", "--ttl", "60", "--quota", "5"]),
        );
        assert!(parse(&["invite", "alice", "--quota"]).is_err(), "a flag with no value");
        assert!(parse(&["invite", "alice", "--quota", "lots"]).is_err());
        assert!(parse(&["invite", "alice", "--quota", "1", "--quota", "2"]).is_err());
        assert!(parse(&["invite", "alice", "--size", "1"]).is_err());
    }

    #[test]
    fn capacity_reads_or_sets_the_pools_number() {
        assert_eq!(
            parse(&["capacity", "bob"]),
            Ok(Command::Capacity { user: "bob", set: None })
        );
        assert_eq!(
            parse(&["capacity", "bob", "--set", "4096"]),
            Ok(Command::Capacity {
                user: "bob",
                set: Some(4096)
            })
        );
        assert!(parse(&["capacity", "bob", "--set", "-1"]).is_err());
        assert!(parse(&["capacity", "bob", "--raise", "1"]).is_err());
    }

    #[test]
    fn tenants_takes_nothing_and_drop_takes_one_name_and_yes() {
        assert_eq!(parse(&["tenants"]), Ok(Command::Tenants));
        assert!(parse(&["tenants", "alice"]).is_err());
        assert_eq!(
            parse(&["drop", "alice"]),
            Ok(Command::Drop { user: "alice", yes: false })
        );
        assert_eq!(
            parse(&["drop", "alice", "--yes"]),
            Ok(Command::Drop { user: "alice", yes: true })
        );
        assert!(parse(&["drop"]).is_err(), "a drop names one tenant");
        assert!(parse(&["drop", "alice", "bob"]).is_err(), "and only one");
        assert!(parse(&["drop", "alice", "--force"]).is_err());
    }

    #[test]
    fn operator_enrols_one_key_or_revokes() {
        assert_eq!(
            parse(&["operator", "enrol", "ab"]),
            Ok(Command::OperatorEnrol { key: "ab" })
        );
        assert_eq!(
            parse(&["operator", "revoke", "--all", "--keep", "cd"]),
            Ok(Command::OperatorRevoke { key: Revoke::AllBut("cd") })
        );
        assert_eq!(
            parse(&["operator", "revoke", "ab"]),
            Ok(Command::OperatorRevoke { key: Revoke::One("ab") })
        );
        // A vault keeps a set: a bare revoke would not say whose standing ends,
        // and `--all` alone would leave it with none (RFC-0084 V19, fork 3).
        assert!(parse(&["operator", "revoke"]).is_err());
        assert!(parse(&["operator", "revoke", "--all"]).is_err());
        assert!(parse(&["operator", "revoke", "--all", "--keep"]).is_err());
        assert!(parse(&["operator"]).is_err());
        assert!(parse(&["operator", "enrol"]).is_err(), "enrol names the key");
        assert!(parse(&["operator", "revoke", "ab", "cd"]).is_err(), "revoke names one key");
    }

    #[test]
    fn create_takes_a_state_directory_and_an_operator_key_in_either_order() {
        assert_eq!(
            parse(&["create", "--state-dir", "/var/lib/kotton-vault", "--operator", "ab"]),
            Ok(Command::Create { state_dir: "/var/lib/kotton-vault", operator: "ab" })
        );
        assert_eq!(
            parse(&["create", "--operator", "ab", "--state-dir", "/s"]),
            parse(&["create", "--state-dir", "/s", "--operator", "ab"]),
        );
        assert!(parse(&["create"]).is_err(), "creation is for a key, in a directory");
        assert!(parse(&["create", "--state-dir", "/s"]).is_err(), "no operator, no vault");
        assert!(parse(&["create", "--operator", "ab"]).is_err());
        assert!(parse(&["create", "--state-dir", "/s", "--operator"]).is_err());
        assert!(parse(&["create", "--state-dir", "/s", "--operator", "ab", "--operator", "cd"]).is_err());
        assert!(parse(&["claim"]).is_err(), "there is no claim");
    }

    /// Serving to the end of its input is asked for by its own argument, and of no verb.
    #[test]
    fn until_input_ends_is_a_way_to_serve_and_goes_with_no_verb() {
        assert_eq!(parse(&[]), Ok(Command::Serve { until_input_ends: false }));
        assert_eq!(parse(&["--until-input-ends"]), Ok(Command::Serve { until_input_ends: true }));
        assert!(parse(&["tenants", "--until-input-ends"]).is_err());
        assert!(parse(&["--until-input-ends", "tenants"]).is_err());
    }

    /// The shell's labels a completion's lines are held over
    /// (`client/shell/src/commands/device.rs`, `LABELS`), mirrored here because a
    /// vault does not link the shell: each holds a character of a class `shown`
    /// prints by its escape (kottonllc/kotton#597, 42A), or a backtick, a letter of
    /// another script and a quote, which are printed as they are. A change to the
    /// shell's set is made here too.
    const LABELS: [&str; 13] = [
        "bell\u{7}",
        "two\nlines",
        "\u{202e}enohp",
        "ph\u{200d}one",
        "ph\u{e000}one",
        "ph\u{378}one",
        "ph\u{2029}one",
        "ph\u{115f}one",
        "ph\u{2800}one",
        "\u{301}phone",
        "a\\b",
        "a`b",
        "\u{5c4b}\u{6839}'s",
    ];

    /// **The line a join prints beside the digits gives the label as data**
    /// (kottonllc/kotton#652; kottonllc/kotton#597, 54C), over [`LABELS`]: it is
    /// the plain word's line with that word's `quoted` print replaced by the
    /// label's, so it is one line holding the label's print once, no character
    /// `shown` escapes, and its own words after the name once. With no label it
    /// is this program's own words.
    #[test]
    fn the_join_prompt_prints_the_label_as_data() {
        use kotton_wire::note::{quoted, shown};
        const PLAIN: &str = "laptop";
        let plain = show_code(Some(PLAIN), 4_729);
        let (_, own) = plain.split_once(&quoted(PLAIN)).expect("the plain word is printed by `quoted`");
        assert_eq!(own, ": 004729");
        for label in LABELS {
            let line = show_code(Some(label), 4_729);
            assert!(!line.contains(['\n', '\r']), "{label:?}: not one line: {line:?}");
            assert_eq!(line, plain.replace(&quoted(PLAIN), &quoted(label)), "{label:?}: printed outside its quote");
            assert_eq!(line.matches(&quoted(label)).count(), 1, "{label:?}: {line:?}");
            assert_eq!(line.matches(own).count(), 1, "{label:?}: its own words do not follow the name once: {line:?}");
            assert!(line.ends_with(&format!("{}{own}", quoted(label))), "{label:?}: {line:?}");
            let printed = shown(label);
            for c in label.chars().filter(|c| !printed.contains(*c)) {
                assert!(!line.contains(c), "{label:?}: {c:?} was printed as it is: {line:?}");
            }
        }
        assert_eq!(show_code(None, 4_729), "type these six digits on the device: 004729");
    }

    /// **The lines a completed join prints give the label as data, and
    /// `enrolled=` the joined node's DID** (kottonllc/kotton#655;
    /// kottonllc/kotton#597, 43A, 59B and 60B), over [`LABELS`], each on a node
    /// whose DID is not its label:
    ///
    /// - each line is one line;
    /// - the sentence is the plain-word label's with that label's `quoted` print
    ///   replaced by this label's, so it holds no character `shown` escapes, and
    ///   as many backticks as the plain word's;
    /// - `enrolled=` is followed by one plain word, the node's DID, for every label.
    #[test]
    fn a_completed_joins_lines_give_the_label_as_data_and_enrolled_the_did() {
        use kotton_wire::note::{one_plain_word, quoted, shown};
        const DID: &str = "did:key:z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX";
        const PLAIN: &str = "laptop";
        let node = |label: &str| kotton_wire::peer::PairedNode {
            id: label.into(),
            device_did: kotton_wire::did::Did::parse(DID).expect("a DID"),
            public_key: [0xab; 32],
            paired_at: 0,
            addresses: vec![],
            relay_url: None,
            posture: None,
        };
        let plain = completed("sam", &node(PLAIN));
        for label in LABELS.into_iter().chain([PLAIN]) {
            let Completed { enrolled, said } = completed("sam", &node(label));
            for line in [&enrolled, &said] {
                assert!(!line.contains(['\n', '\r']), "{label:?}: not one line: {line:?}");
            }
            assert_eq!(said, plain.said.replace(&quoted(PLAIN), &quoted(label)), "{label:?}: printed outside its quote");
            let printed = shown(label);
            for c in label.chars().filter(|c| !printed.contains(*c)) {
                assert!(!said.contains(c), "{label:?}: {c:?} was printed as it is: {said:?}");
            }
            assert_eq!(said.matches('`').count(), plain.said.matches('`').count(), "{label:?}: {said:?}");
            let word = enrolled.strip_prefix("enrolled=").expect("the line keeps its key");
            assert!(one_plain_word(word), "{label:?}: `enrolled=` is not followed by one plain word: {enrolled:?}");
            assert_eq!(word, DID, "{label:?}: `enrolled=` does not carry the node's DID");
        }
    }

    /// The characters a person reads as the delimiter, spelled here as the decision on
    /// which characters the quoted print's rule names spells them, not read from the
    /// rule's constant: the backtick and each character drawn as it. The shell's test
    /// spells the same set (`client/shell/src/commands/device.rs`,
    /// `DRAWN_AS_THE_DELIMITER`), mirrored here because a vault does not link the shell.
    const DRAWN_AS_THE_DELIMITER: [char; 6] = ['`', '\u{2cb}', '\u{2f4}', '\u{1fef}', '\u{2035}', '\u{ff40}'];

    /// The two marks drawn as the delimiter where what they are drawn on is the space.
    const DRAWN_AS_THE_DELIMITER_ON_SPACE: [char; 2] = ['\u{300}', '\u{340}'];

    /// How many delimiters a person reads in `line`, as it is written: each character
    /// drawn as the delimiter, and each of the two marks where what it is drawn on is the
    /// space. What a mark is drawn on is the character before it, or, past marks written
    /// as they are, the one those marks are drawn on. The shell's `delimiters_read`,
    /// mirrored here for the same reason.
    fn delimiters_read(line: &str) -> usize {
        use kotton_schemas::petname::is_printed_as_is;
        let mut drawn_on = None;
        let mut count = 0;
        for c in line.chars() {
            let mark = is_printed_as_is(c, false) && !is_printed_as_is(c, true);
            if DRAWN_AS_THE_DELIMITER.contains(&c) || (DRAWN_AS_THE_DELIMITER_ON_SPACE.contains(&c) && drawn_on == Some(' ')) {
                count += 1;
            }
            if !mark {
                drawn_on = Some(c);
            }
        }
        count
    }

    /// **A person reading the sentence a completed join prints can tell where the
    /// label's quote ends** (the decision on which characters the quoted print's rule
    /// names: the delimiter, and what is drawn as it). For a label that holds each
    /// character drawn as the backtick, a space with each grave mark drawn on it (after
    /// another mark too), and all of them at once, the sentence `kvaultd join` and
    /// `kvaultd invite` print holds exactly as many delimiters as a person reads in the
    /// same sentence for a plain word.
    #[test]
    fn a_completed_joins_sentence_holds_no_delimiter_a_person_reads_as_the_labels_end() {
        const DID: &str = "did:key:z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX";
        let node = |label: &str| kotton_wire::peer::PairedNode {
            id: label.into(),
            device_did: kotton_wire::did::Did::parse(DID).expect("a DID"),
            public_key: [0xab; 32],
            paired_at: 0,
            addresses: vec![],
            relay_url: None,
            posture: None,
        };
        let mut labels: Vec<String> = DRAWN_AS_THE_DELIMITER.iter().map(|c| format!("ph{c}one")).collect();
        for m in DRAWN_AS_THE_DELIMITER_ON_SPACE {
            labels.push(format!("ph {m}one"));
            labels.push(format!("ph \u{301}{m}one"));
        }
        let mut all: String = DRAWN_AS_THE_DELIMITER.iter().collect();
        for m in DRAWN_AS_THE_DELIMITER_ON_SPACE {
            all.push(' ');
            all.push(m);
        }
        labels.push(format!("a{all}b"));
        for label in &labels {
            assert!(delimiters_read(label) > 0, "{label:?} holds no character the rule names");
        }

        let plain = completed("sam", &node("laptop")).said;
        assert_eq!(delimiters_read(&plain), 2, "{plain:?}");
        for label in &labels {
            let said = completed("sam", &node(label)).said;
            assert_eq!(delimiters_read(&said), delimiters_read(&plain), "the sentence for {label:?}: {said:?}");
        }
    }
}
