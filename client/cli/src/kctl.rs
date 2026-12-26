// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kctl` — Kotton device-owner operator CLI.
//!
//! Communicates with the `kdeviced` device daemon via IPC.  All commands
//! except `daemon ping` require the caller to prove DID ownership with their
//! Ed25519 recovery mnemonic before the daemon will accept them.
//!
//! ## Usage
//!
//! ```
//! kctl daemon ping
//! kctl daemon status
//! kctl sudoers list
//! ```

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use clap::{Parser, Subcommand};
use ed25519_dalek::Signer;
use kotton_sys::crypto::MnemonicProvider;
use kotton_sys::ipc::IpcEndpoint;
use kotton_operator::DeviceClient;
use kotton_crypto::{
    derive_identity_key, mnemonic_to_seed32, Bip39MnemonicProvider, DidKeyMethod,
};
use kotton_ipc::IpcClient;
#[cfg(unix)]
use kotton_common::{daemon_socket_path, kdeviced_door};
#[cfg(windows)]
use kotton_common::kdeviced_ipc_name;
use std::io;
use std::process::ExitCode;
use tracing_subscriber::{fmt, EnvFilter};

#[derive(Parser)]
#[command(name = "kctl", about = "Device-owner operator CLI for Kotton")]
struct Cli {
    /// Break-glass: authenticate with the recovery mnemonic instead of this
    /// machine's operator key (e.g. from a device that has never run kctl).
    #[arg(long, global = true)]
    recover: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Communicate with the kdeviced daemon
    Daemon {
        #[command(subcommand)]
        cmd: DaemonCmd,
    },
    /// Manage device identity and name
    Device {
        #[command(subcommand)]
        cmd: DeviceCmd,
    },
    /// Manage user sessions on this device
    User {
        #[command(subcommand)]
        cmd: UserCmd,
    },
    /// Manage the device sudoers set
    Sudoers {
        #[command(subcommand)]
        cmd: SudoersCmd,
    },
    /// IPC session inspection
    Ipc {
        #[command(subcommand)]
        cmd: IpcCmd,
    },
}

#[derive(Subcommand)]
enum DaemonCmd {
    /// Check connectivity (no authentication required)
    Ping,
    /// Show how this device keeps its own keys (with no key and no daemon), then daemon status
    Status,
    /// Gracefully restart the kdeviced daemon
    Restart,
}

#[derive(Subcommand)]
enum DeviceCmd {
    /// Show device identity and name
    Show,
    /// Set a human-readable name for this device
    Rename {
        /// The new device name
        name: String,
    },
}

#[derive(Subcommand)]
enum UserCmd {
    /// List all active user sessions on this device
    List,
    /// Create a user on this device: start its daemon, mint its identity,
    /// and enroll the new identity as a device owner
    Create {
        /// The user id (short name) for the new user
        user_id: String,
    },
    /// Stop a user's daemon and wipe local session material and VFS cache
    Remove {
        /// The user DID to remove
        did: String,
    },
}

#[derive(Subcommand)]
enum SudoersCmd {
    /// List this device's operators: each key, and whose it is
    List,
    /// Make a person with an account here an operator, holding a key of their own
    Add {
        /// The key (did:key) the new operator authenticates with
        did: String,
        /// The account on this device it answers for — its DID in the users
        /// registry. Defaults to the key itself, for an account whose DID is
        /// its own `did:key`
        #[arg(long)]
        person: Option<String>,
    },
    /// Step an operator down — one key, or a person and every key of theirs.
    /// The last operator is never removed.
    Remove {
        /// The key, or the person, to step down
        did: String,
    },
}

#[derive(Subcommand)]
enum IpcCmd {
    /// List authenticated kctl operator sessions on kdeviced.
    Inspect,
}

// ── Entry point ───────────────────────────────────────────────────────────────

#[tokio::main]
async fn main() -> ExitCode {
    kotton_cli::finish(run().await)
}

async fn run() -> io::Result<()> {
    fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .with_target(false)
        .init();
    let cli = Cli::parse();
    let recover = cli.recover;

    // How this device keeps its own keys, said first and with no key and no
    // daemon: read from the device's store's keyless read, so it is said where
    // `kdeviced` is not running and where the store does not open, when the
    // rest of the status cannot be.
    if matches!(cli.command, Commands::Daemon { cmd: DaemonCmd::Status }) {
        let base = kotton_common::base_dir().map_err(io::Error::other)?;
        for line in kotton_cli::device_store::how_this_device_keeps_its_keys(&base).lines() {
            println!("{line}");
        }
    }

    let endpoint = kdeviced_endpoint()?;
    // kdeviced is this user's own process: on Unix nothing is sent unless the socket's
    // server is this uid (`IpcClient::connect_to_own_user`, `kotton_wire::sys_ipc`).
    let mut dev = DeviceClient::new(IpcClient::connect_to_own_user(endpoint).await?);

    match cli.command {
        Commands::Daemon {
            cmd: DaemonCmd::Ping,
        } => {
            dev.diag().ping().await?;
            println!("pong");
        }

        Commands::Daemon {
            cmd: DaemonCmd::Status,
        } => {
            let _did = authenticate(&mut dev, recover).await?;
            let s = dev.diag().status().await?;
            println!("version:      {}", s.version);
            println!("uptime:       {}s", s.uptime_secs);
            println!("active users: {}", s.active_user_count);
        }

        Commands::Daemon {
            cmd: DaemonCmd::Restart,
        } => {
            let _did = authenticate(&mut dev, recover).await?;
            dev.diag().restart().await?;
            println!("daemon is restarting");
        }

        Commands::Device {
            cmd: DeviceCmd::Show,
        } => {
            let _did = authenticate(&mut dev, recover).await?;
            let info = dev.device().show().await?;
            println!(
                "did:  {}",
                info.did.as_deref().unwrap_or("(not yet assigned)")
            );
            println!("name: {}", info.name.as_deref().unwrap_or("(unnamed)"));
        }

        Commands::Device {
            cmd: DeviceCmd::Rename { name },
        } => {
            let _did = authenticate(&mut dev, recover).await?;
            dev.device().rename(&name).await?;
            println!("device renamed to {name:?}");
        }

        Commands::User { cmd: UserCmd::List } => {
            let _did = authenticate(&mut dev, recover).await?;
            let sessions = dev.session().list().await?;
            if sessions.is_empty() {
                println!("(no active user sessions)");
            } else {
                for s in &sessions {
                    println!("{} — socket: {}  pid: {}", s.user_did, s.socket_name, s.pid);
                }
            }
        }

        Commands::User {
            cmd: UserCmd::Create { user_id },
        } => {
            // The RFC-0063 supervised create: the device daemon starts a
            // per-user daemon, the identity is minted inside it (a supervised
            // kuserd may create exactly its own principal), and the new
            // identity is enrolled as a device owner — see
            // DEC-0017.
            let caller_did = authenticate(&mut dev, recover).await?;
            let (socket_name, _pid, already) = dev.device().start_user(&user_id).await?;
            if already {
                eprintln!("daemon for '{user_id}' already running on {socket_name}");
            }

            let mut user_client = connect_user_daemon(&socket_name).await?;
            println!();
            println!("Choose how you'll unlock '{user_id}' on this device.");
            let passphrase = kotton_cli::commands::id::choose_passphrase()?;
            let (did, device_fingerprint) =
                user_client.create_user(&user_id, &passphrase).await?;

            // The first person on a device is its operator (trust on first
            // use, DEC-0017): the key this kctl authenticated with — the
            // machine's first-run key — is bound to them. Their account's DID
            // is a `did:kel`, which names the person and signs nothing here, so
            // it is the row's person and never its key. Anyone after that has
            // whatever standing an operator hands them, and no more
            // (TASK-a-device-has-operators-not-an-operator).
            let operators = dev.device().sudoers().await?;
            let first_person = operators.iter().all(|o| o.person.is_none());
            if first_person {
                dev.device().sudoers_add(&caller_did, &did).await?;
            }

            println!("user created: {user_id}");
            println!("did:          {did}");
            println!("device:       {device_fingerprint}");
            println!("socket:       {socket_name}");
            if first_person {
                println!("an operator of this device — the first person on it");
            } else {
                println!(
                    "not an operator — an operator makes them one with `kctl sudoers add <their key> --person {did}`"
                );
            }
            println!();
            println!("no recovery authority yet — this identity has no way back in.");
        }

        Commands::User {
            cmd: UserCmd::Remove { did },
        } => {
            let _did = authenticate(&mut dev, recover).await?;
            let user_did = dev.device().remove_user(&did).await?;
            println!("removed and wiped: {user_did}");
        }

        Commands::Sudoers {
            cmd: SudoersCmd::List,
        } => {
            let _did = authenticate(&mut dev, recover).await?;
            let operators = dev.device().sudoers().await?;
            for line in sudoers_list_lines(&operators) {
                println!("{line}");
            }
        }

        Commands::Sudoers {
            cmd: SudoersCmd::Add { did, person },
        } => {
            let _did = authenticate(&mut dev, recover).await?;
            let person = person.unwrap_or_else(|| did.clone());
            dev.device().sudoers_add(&did, &person).await?;
            println!("{person} is an operator of this device, holding {did}");
        }

        Commands::Sudoers {
            cmd: SudoersCmd::Remove { did },
        } => {
            let caller_did = authenticate(&mut dev, recover).await?;
            if did == caller_did {
                eprintln!("stepping yourself down as an operator");
            }
            dev.device().sudoers_remove(&did).await?;
            println!("{did} is no longer an operator of this device");
        }

        Commands::Ipc {
            cmd: IpcCmd::Inspect,
        } => {
            let _did = authenticate(&mut dev, recover).await?;
            let sessions = dev.diag().ipc_sessions().await?;
            if sessions.is_empty() {
                println!("(no authenticated kdeviced sessions)");
            } else {
                println!("{:<66}  {:<8}  REQUESTS", "DID", "SINCE");
                println!("{}", "─".repeat(82));
                for s in &sessions {
                    let since = format_kctl_since(s.authenticated_at);
                    let requests = format_kctl_count(s.request_count);
                    println!("{:<66}  {:<8}  {}", s.did, since, requests);
                }
            }
        }
    }

    Ok(())
}

// ── Challenge-response authentication ────────────────────────────────────────

/// Authenticate to kdeviced and return the caller's DID.
///
/// The default credential is this machine's **warm operator key** — minted on
/// first use and auto-enrolled as the first sudoer (trust on first use: the
/// person at a fresh install is the owner/operator;
/// `DEC-0017`). `--recover` derives the
/// identity key from the recovery mnemonic instead — the break-glass path, no
/// longer the daily one: the mnemonic is a safety deposit box, not a login
/// (RFC-0031).
///
/// Once this returns `Ok`, all subsequent requests on the same `client`
/// connection are authorized by kdeviced for the lifetime of the connection.
async fn authenticate(dev: &mut DeviceClient, recover: bool) -> io::Result<String> {
    // Request a challenge and decode it. The answer is a public key and a
    // signature over the login message the challenge makes
    // (`kotton_wire::sys_ipc::login_message`: the tag, a zero byte, the
    // challenge); a challenge of any length but 32 bytes is refused before
    // anything is signed.
    //
    // The signing happens here rather than inside `kotton-operator`, which takes a
    // finished signature. The operator facade never holds a key — the same
    // separation the crate's own docs claim, kept honest at its only caller.
    let nonce_b64 = dev.session().challenge().await?;
    let nonce_raw = URL_SAFE_NO_PAD
        .decode(&nonce_b64)
        .map_err(|e| io::Error::other(format!("server returned invalid nonce: {e}")))?;

    let (public, sig, made_now) = if recover {
        // Prompt for the recovery mnemonic (hidden — no echo to terminal) and
        // derive: BIP-39 mnemonic → seed32 →
        // HKDF-SHA256("kotton:identity:ed25519:v1") → scalar.
        let mnemonic_str = rpassword::prompt_password("Recovery mnemonic: ")?;
        Bip39MnemonicProvider
            .validate(&mnemonic_str)
            .map_err(|e| io::Error::other(format!("invalid mnemonic: {e}")))?;
        let seed32 = mnemonic_to_seed32(&mnemonic_str);
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&derive_identity_key(&seed32));
        let message = kotton_wire::sys_ipc::login_message(&nonce_raw)
            .map_err(|e| io::Error::other(format!("server returned an unusable challenge: {e}")))?;
        (kotton_crypto::ed25519::verifying_key(&signing_key), signing_key.sign(&message), false)
    } else {
        let base = kotton_common::base_dir().map_err(io::Error::other)?;
        let answer = answer_with_the_operator_key(&base, &nonce_raw)?;
        (answer.public, answer.signature, answer.made_now)
    };
    let did = DidKeyMethod::from_public_key(&public).to_string();
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());

    let did = dev
        .session()
        .authenticate(&did, &nonce_b64, &sig_b64)
        .await
        .map_err(|e| not_admitted(e, recover, made_now, &did))?;
    eprintln!("authenticated as {did}");
    Ok(did)
}

/// What kctl says where kdeviced does not admit the key it answered with, and
/// the way on: by the recovery phrase; or, with this machine's operator key,
/// by enrolling it, and where that key was made just now, why it is new.
fn not_admitted(e: impl std::fmt::Display, recover: bool, made_now: bool, did: &str) -> io::Error {
    if recover {
        return io::Error::other(format!("authentication failed: {e}"));
    }
    let why = if made_now {
        "this machine's operator key was made just now, in the device's store, which held none, and kdeviced \
         does not admit it. "
    } else {
        "this machine's operator key is not enrolled on this device. "
    };
    io::Error::other(format!(
        "authentication failed: {e}\n\
         {why}The way on: if you are the owner, retry with --recover to authenticate with your recovery \
         mnemonic, then `kctl sudoers add` this machine's operator DID ({did})"
    ))
}

/// What the door answers: the operator key's public half, its signature over
/// the login message, and whether the key was made by this answer.
struct Answer {
    public: kotton_crypto::ed25519::VerifyingKey,
    signature: ed25519_dalek::Signature,
    made_now: bool,
}

/// **The one door by which kctl reaches this machine's operator key**: it takes
/// `kdeviced`'s challenge and answers the key's public half and a signature over
/// the login message that challenge makes, and nothing else. No parameter names
/// anything else to sign, and the key does not leave it.
///
/// The key is the device's, kept in the device's store under `base`, which
/// [`kotton_secret::the_operators_key`] opens, or makes where the install holds
/// nothing a store was made for, and answers this one entry of. It is minted
/// there where the store answers it holds none, and the answer says so. The
/// store is defense-in-depth, never
/// the trust boundary — what admits the key is kdeviced's sudoers set, and
/// revoking it there revokes it everywhere.
fn answer_with_the_operator_key(base: &std::path::Path, challenge: &[u8]) -> io::Result<Answer> {
    let store = kotton_secret::the_operators_key(base).map_err(io::Error::other)?;
    answer_from(&store, challenge)
}

/// [`answer_with_the_operator_key`] over the store it is handed: the login
/// message is made before the key is read, so a challenge that makes none reads
/// and mints nothing.
fn answer_from(store: &dyn kotton_sys::secret::SecretsStore, challenge: &[u8]) -> io::Result<Answer> {
    let message = kotton_wire::sys_ipc::login_message(challenge)
        .map_err(|e| io::Error::other(format!("server returned an unusable challenge: {e}")))?;
    let (key, made_now) = operator_signing_key_in(store)?;
    Ok(Answer { public: kotton_crypto::ed25519::verifying_key(&key), signature: key.sign(&message), made_now })
}

/// The operator key in `store`, read, or minted where the store holds none,
/// with whether it was minted: [`answer_from`]'s, and read nowhere else.
///
/// A key is minted only when the store answered that it holds none. A store
/// that could not be read — a locked keychain — and a value that does not
/// decode are both refused, naming the label: the key they stand for is the one
/// kdeviced's sudoers set enrolled, and minting would replace it with one
/// nobody enrolled
/// (`TASK-a-key-the-store-cannot-read-is-taken-for-no-key-and-a-new-one-is-minted`).
/// Until 2026-10-02 the read was `if let Ok(Some(..))`, which took both for
/// first use, and a corrupt value was replaced with a warning.
fn operator_signing_key_in(
    store: &dyn kotton_sys::secret::SecretsStore,
) -> io::Result<(ed25519_dalek::SigningKey, bool)> {
    let label = kotton_common::crypto::kdf_labels::device_operator_key();

    let stored = store
        .get_secret(&label)
        .map_err(|e| io::Error::other(format!("could not read this machine's operator key ({label}): {e}")))?;
    if let Some(hex_seed) = stored {
        let seed = hex::decode(&hex_seed)
            .ok()
            .and_then(|bytes| <[u8; 32]>::try_from(bytes.as_slice()).ok())
            .ok_or_else(|| {
                io::Error::other(format!(
                    "this machine's operator key ({label}) does not read as a key, so nothing was minted over it"
                ))
            })?;
        return Ok((ed25519_dalek::SigningKey::from_bytes(&seed), false));
    }

    let key = ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng);
    store
        .set_secret(&label, &hex::encode(key.to_bytes()))
        .map_err(|e| io::Error::other(format!("could not store the operator key: {e}")))?;
    eprintln!("made this machine's operator key, in the device's store, which held none");
    Ok((key, true))
}

// ── IPC endpoints ─────────────────────────────────────────────────────────────

/// This machine's `kdeviced`: the door it binds, asked of `kotton_common` rather
/// than composed here from its name.
fn kdeviced_endpoint() -> io::Result<IpcEndpoint> {
    #[cfg(windows)]
    {
        Ok(IpcEndpoint::NamedPipe(kdeviced_ipc_name()))
    }
    #[cfg(unix)]
    {
        Ok(IpcEndpoint::UnixSocket(kdeviced_door().map_err(io::Error::other)?))
    }
}

/// Build the IPC endpoint for a per-user daemon's socket name — the one
/// `start_user` returns — the same way that daemon binds it.
fn endpoint_for(name: &str) -> io::Result<IpcEndpoint> {
    #[cfg(windows)]
    {
        Ok(IpcEndpoint::NamedPipe(name.to_string()))
    }
    #[cfg(unix)]
    {
        Ok(IpcEndpoint::UnixSocket(
            daemon_socket_path(name).map_err(io::Error::other)?,
        ))
    }
}

/// Connect to a freshly started per-user daemon, retrying while it binds its
/// socket.
async fn connect_user_daemon(socket_name: &str) -> io::Result<kotton::KottonClient> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        match kotton::KottonClient::connect_to(endpoint_for(socket_name)?).await {
            Ok(client) => return Ok(client),
            Err(_) if std::time::Instant::now() < deadline => {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            Err(e) => {
                return Err(io::Error::other(format!(
                    "user daemon on '{socket_name}' did not accept a connection within 30s: {e}"
                )))
            }
        }
    }
}

// ── kctl ipc inspect helpers ──────────────────────────────────────────────────

fn format_kctl_since(ts: i64) -> String {
    if ts <= 0 {
        return "—".to_string();
    }
    let secs_in_day = ts % 86400;
    let h = secs_in_day / 3600;
    let m = (secs_in_day % 3600) / 60;
    let s = secs_in_day % 60;
    format!("{h:02}:{m:02}:{s:02}")
}

fn format_kctl_count(n: u64) -> String {
    let s = n.to_string();
    let mut result = String::with_capacity(s.len() + s.len() / 3);
    for (i, c) in s.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            result.push(',');
        }
        result.push(c);
    }
    result.chars().rev().collect()
}

/// The verb that removes an operator row or a kept key by its DID as stored: the one
/// a note's sentence names (`kotton_wire::note::sentence`).
const SUDOERS_REMOVE: &str = "kctl sudoers remove";

/// What `kctl sudoers list` prints: each operator, every field of its row printed by
/// [`kotton_wire::note::shown`] (kottonllc/kotton#637), then a sentence for each row or
/// kept key the device noted as naming no key, with [`SUDOERS_REMOVE`].
fn sudoers_list_lines(listed: &kotton_wire::note::Listed<kotton_wire::DeviceOperator>) -> Vec<String> {
    let mut lines: Vec<String> = if listed.rows.is_empty() {
        vec!["(no operators enrolled)".to_string()]
    } else {
        listed
            .rows
            .iter()
            .map(|o| {
                let person = o.person.as_deref().map_or_else(|| "(first-run key, answering for nobody yet)".to_string(), kotton_wire::note::shown);
                format!("{}  {person}  added by {}", kotton_wire::note::shown(&o.did), kotton_wire::note::shown(&o.added_by))
            })
            .collect()
    };
    lines.extend(listed.notes.iter().map(|n| kotton_wire::note::sentence(n, SUDOERS_REMOVE)));
    lines
}

#[cfg(test)]
mod tests {
    use super::{answer_from, answer_with_the_operator_key, not_admitted, operator_signing_key_in};

    /// **`kctl sudoers list` prints a sentence for each row that names no key, naming a
    /// verb kctl has, and that verb with the note's name is `sudoers remove` of that DID**
    /// (kottonllc/kotton#605), for every key vector the Ed25519 rule refuses.
    #[test]
    fn sudoers_list_says_each_row_that_names_no_key_with_the_remove_kctl_has() {
        use clap::Parser as _;
        for (name, bytes) in kotton_crypto::ed25519::refused_keys() {
            let did = kotton_crypto::DidKeyMethod::spelled_over(&bytes).to_string();
            let listed = kotton_wire::note::Listed {
                rows: vec![kotton_wire::DeviceOperator { did: did.clone(), person: None, added_at: 0, added_by: "bootstrap".into() }],
                notes: vec![kotton_wire::note::RowNote::names_no_key(did.clone())],
            };
            let lines = super::sudoers_list_lines(&listed);
            let typed = format!("{} {did}", super::SUDOERS_REMOVE);
            assert!(lines.iter().any(|l| l.contains("names no Ed25519 key") && l.contains(&typed)), "{name}: {lines:?}");
            let cli = super::Cli::try_parse_from(typed.split(' ')).unwrap_or_else(|e| panic!("{name}: kctl has no `{typed}`: {e}"));
            assert!(
                matches!(cli.command, super::Commands::Sudoers { cmd: super::SudoersCmd::Remove { did: ref d } } if *d == did),
                "{name}: `{typed}` is not the removal of that DID"
            );
        }
    }
    /// **`kctl sudoers list` tells a row with no plain name `kctl sudoers remove` and
    /// composes no command** (kottonllc/kotton#618, 23A): a name in another script, one with
    /// a quote, and one that starts with `-`. The verb is in the line, and no command with
    /// the name is.
    #[test]
    fn sudoers_list_tells_a_row_with_no_plain_name_its_verb_and_no_command() {
        for did in ["did:key:\u{5c4b}\u{6839}\u{88cf}", "did:key:it's", "-did:key:zOld"] {
            let listed = kotton_wire::note::Listed {
                rows: vec![kotton_wire::DeviceOperator { did: did.to_string(), person: None, added_at: 0, added_by: "bootstrap".into() }],
                notes: vec![kotton_wire::note::RowNote::names_no_key(did)],
            };
            let lines = super::sudoers_list_lines(&listed);
            let said = lines.iter().find(|l| l.contains("names no Ed25519 key")).unwrap_or_else(|| panic!("{lines:?}"));
            assert!(said.contains(&format!("`{}` is the verb that removes it, by this name, as recorded", super::SUDOERS_REMOVE)), "{said}");
            assert!(said.contains(&format!("`{did}`")), "{said}");
            assert!(!said.contains(&format!("{} ", super::SUDOERS_REMOVE)), "a command was composed: {said}");
        }
    }
    /// **A row of `kctl sudoers list` prints each of its fields by `shown`**
    /// (kottonllc/kotton#637; kottonllc/kotton#597, 39A, 42A): the key, the person it answers
    /// for and who added it, each holding a character of each class `shown` escapes. A row is
    /// one line, and none of a field's characters that `shown` escapes is in it.
    #[test]
    fn sudoers_list_prints_each_field_of_a_row_by_shown() {
        use kotton_wire::note::shown;
        let classes = [
            ("bell", "a\u{7}b", "\\u{7}"),
            ("line break", "a\nb", "\\n"),
            ("tab", "a\tb", "\\t"),
            ("carriage return", "a\rb", "\\r"),
            ("bidi override", "a\u{202e}b", "\\u{202e}"),
            ("joiner", "a\u{200d}b", "\\u{200d}"),
            ("private use", "a\u{e000}b", "\\u{e000}"),
            ("unassigned", "a\u{378}b", "\\u{378}"),
            ("paragraph separator", "a\u{2029}b", "\\u{2029}"),
            ("filler", "a\u{115f}b", "\\u{115f}"),
            ("braille blank", "a\u{2800}b", "\\u{2800}"),
            ("backslash", "a\\b", "a\\\\b"),
        ];
        for (class, name, escaped) in classes {
            let row = kotton_wire::DeviceOperator {
                did: format!("did:key:{name}"),
                person: Some(name.to_string()),
                added_at: 0,
                added_by: name.to_string(),
            };
            let lines = super::sudoers_list_lines(&kotton_wire::note::Listed { rows: vec![row], notes: vec![] });
            assert_eq!(lines.len(), 1, "{class}: a row is one line: {lines:?}");
            let shown_name = shown(name);
            assert_eq!(lines[0], format!("did:key:{shown_name}  {shown_name}  added by {shown_name}"), "{class}");
            assert_eq!(lines[0].matches(escaped).count(), 3, "{class}: each field prints the escape {escaped}: {lines:?}");
            if class != "backslash" {
                let odd = name.chars().find(|c| !matches!(c, 'a' | 'b')).unwrap();
                assert!(!lines[0].contains(odd), "{class}: printed as stored: {lines:?}");
            }
        }
        // A row with no person names no one, and says so as it did.
        let row = kotton_wire::DeviceOperator { did: "did:key:zOld".into(), person: None, added_at: 0, added_by: "bootstrap".into() };
        let lines = super::sudoers_list_lines(&kotton_wire::note::Listed { rows: vec![row], notes: vec![] });
        assert_eq!(lines, ["did:key:zOld  (first-run key, answering for nobody yet)  added by bootstrap"]);
    }

    use kotton_sys::secret::{SecretsError, SecretsResult, SecretsStore};
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A store whose every read fails — a locked or unreachable keychain — and
    /// which counts the writes it is asked for, refusing none, so a caller that
    /// minted over it would be seen doing it
    /// (`TASK-a-key-the-store-cannot-read-is-taken-for-no-key-and-a-new-one-is-minted`).
    #[derive(Default)]
    struct UnreadableStore {
        writes: AtomicUsize,
    }

    impl SecretsStore for UnreadableStore {
        fn get_secret(&self, _key: &str) -> SecretsResult<Option<String>> {
            Err(SecretsError::Storage("the keychain did not answer".into()))
        }
        fn set_secret(&self, _key: &str, _value: &str) -> SecretsResult<()> {
            self.writes.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        fn delete_secret(&self, _key: &str) -> SecretsResult<()> {
            Ok(())
        }
    }

    /// **An operator key the store cannot read is refused, never minted over.**
    /// The key is enrolled in kdeviced's sudoers set; a fresh one would be a key
    /// nobody enrolled, and the enrolled one would be gone from the store.
    #[test]
    fn an_operator_key_the_store_cannot_read_is_refused_and_never_minted_over() {
        let store = UnreadableStore::default();
        let e = operator_signing_key_in(&store).expect_err("an unreadable store must refuse");
        assert!(e.to_string().contains("the keychain did not answer"), "the read's error is named: {e}");
        assert_eq!(store.writes.load(Ordering::SeqCst), 0, "set_secret was called: a key was minted");
    }

    /// **A stored operator key that does not read as a key is refused, naming
    /// the label, and left as it was** — the record's default for the open half.
    #[test]
    fn a_stored_operator_key_that_does_not_read_as_a_key_is_refused_not_replaced() {
        let store = kotton_secret::MemorySecrets::new();
        let label = kotton_common::crypto::kdf_labels::device_operator_key();
        store.set_secret(&label, "not a key").unwrap();
        let e = operator_signing_key_in(&store).expect_err("a corrupt key must refuse");
        assert!(e.to_string().contains(&label), "the label is named: {e}");
        assert_eq!(store.get_secret(&label).unwrap().as_deref(), Some("not a key"), "left as it was");
    }

    /// **The door answers a challenge and signs nothing else.** Its signature
    /// verifies over the login message the challenge makes, under the public
    /// half it answers, which is the kept key's; it does not verify over the
    /// challenge itself. A challenge that makes no login message is refused,
    /// and nothing is read or minted. Over a device's store, the key is kept
    /// there.
    #[test]
    fn the_operator_key_answers_a_challenge_and_signs_nothing_else() {
        let dir = tempfile::tempdir().unwrap();
        let challenge = [7u8; 32];
        let answer = answer_with_the_operator_key(dir.path(), &challenge).unwrap();
        assert!(answer.made_now, "the first answer's key is not told as made now");
        let (public, sig) = (answer.public, answer.signature);
        let message = kotton_wire::sys_ipc::login_message(&challenge).unwrap();
        assert!(public.verify(&message, &sig).is_ok(), "the signature is not over the login message");
        assert!(public.verify(&challenge, &sig).is_err(), "the signature is over the bare challenge");
        let store = kotton_secret::DeviceStore::for_base_dir(dir.path());
        let label = kotton_common::crypto::kdf_labels::device_operator_key();
        let kept = store.get_secret(&label).map_err(|e| e.to_string());
        let kept_public = kept.as_ref().ok().cloned().flatten().map(|hex_seed| {
            let seed: [u8; 32] = hex::decode(hex_seed).unwrap().try_into().unwrap();
            kotton_crypto::ed25519::verifying_key(&ed25519_dalek::SigningKey::from_bytes(&seed)).as_bytes().to_owned()
        });
        assert_eq!(kept_public, Some(public.as_bytes().to_owned()), "the key answered is not the device's store's: {kept:?}");
        let again = answer_with_the_operator_key(dir.path(), &challenge).unwrap();
        assert!(!again.made_now && again.public.as_bytes() == public.as_bytes(), "the kept key is not answered again");

        let empty = kotton_secret::MemorySecrets::new();
        assert!(answer_from(&empty, &[7u8; 31]).is_err(), "a challenge of 31 bytes was answered");
        assert_eq!(empty.get_secret(&label).unwrap(), None, "a refused challenge minted a key");

        // Over a device with people and no store: refused, nothing made.
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("users").join("avery")).unwrap();
        let answer = answer_with_the_operator_key(dir.path(), &challenge);
        assert!(answer.is_err(), "the door answered over an install made before the store");
        assert!(!dir.path().join("system").exists(), "the refused door made system/");
    }

    /// A store that holds no operator key is the first use: one is minted and kept.
    #[test]
    fn an_empty_store_mints_and_keeps_the_operator_key() {
        let store = kotton_secret::MemorySecrets::new();
        let (key, made) = operator_signing_key_in(&store).unwrap();
        let (again, made_again) = operator_signing_key_in(&store).unwrap();
        assert_eq!(again.to_bytes(), key.to_bytes(), "the kept key is read back");
        assert!(made && !made_again, "made now told wrong: {made}, {made_again}");
    }

    /// **A key made just now and not admitted is told so, with the way on**:
    /// kdeviced does not admit it, so the person is told to recover and enroll
    /// this machine's key, and why it is new. A kept key
    /// not admitted is told as not enrolled; a recovery as failed alone.
    #[test]
    fn a_key_made_now_and_not_admitted_says_the_way_on() {
        let did = "did:key:z6Mk";
        let made = not_admitted("not an operator", false, true, did).to_string();
        assert!(made.contains("made just now") && made.contains("does not admit it.") && !made.contains("enrolled with another key"), "{made}");
        assert!(made.contains("--recover") && made.contains("kctl sudoers add") && made.contains(did), "{made}");
        let kept = not_admitted("not an operator", false, false, did).to_string();
        assert!(!kept.contains("made just now") && kept.contains("not enrolled") && kept.contains("--recover"), "{kept}");
        let recovered = not_admitted("not an operator", true, false, did).to_string();
        assert!(!recovered.contains("--recover"), "{recovered}");
    }
}
