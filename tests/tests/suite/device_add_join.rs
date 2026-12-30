// SPDX-License-Identifier: AGPL-3.0-or-later
//! End-to-end: the RFC-0040 streamed six-digit pairing ceremony across two
//! daemons. Drives the real `device_add_stream` / `device_join_stream` +
//! `pair_confirm_code` SDK path (the CLI's `device add` / `device join`), proving
//! the committed handshake, the streamed §7 states, the out-of-band SAS confirm,
//! and the shared completion (share persistence, AID adoption, session issuance).
//!
//! Self-contained: two in-process daemons on loopback, direct QUIC, no relay.
//!
//! The same ceremony is then walked the way a person walks it, each side a `kotton`
//! process at its own device's terminal: `kotton device add` where the identity is,
//! `kotton id join` on a device with none, the six digits read off one and typed
//! into the other.

use kotton_sys::secret::SecretsStore;
use kotton_secret::MemorySecrets;
use kotton_schemas::membership::Posture;
use kotton::{KottonClient, UserResponse};
use kuserd::DeviceDaemon;
use std::sync::Arc;
use tokio::sync::oneshot;

use crate::common::window::Window;
use crate::common::{connect_when_ready, unique_ipc, wait_for_daemon};

fn init_crypto() {
    use std::sync::Once;
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        rustls::crypto::ring::default_provider()
            .install_default()
            .ok();
    });
}

/// Outcome collected from one side's ceremony stream.
struct Outcome {
    /// The SAS shown to this side's human (they must match across both sides).
    sas: u32,
    /// The terminal frame: the paired node + an optional session token.
    node_id: String,
    session_token: Option<String>,
}

/// Drive one ceremony stream to completion, auto-confirming the SAS via
/// `pair_confirm_code`. Optionally forwards the connection code (issuer only).
async fn drive(
    client: KottonClient,
    user: String,
    mut rx: tokio::sync::mpsc::Receiver<UserResponse>,
    mut code_tx: Option<oneshot::Sender<String>>,
) -> Result<Outcome, String> {
    let mut sas_seen: Option<u32> = None;
    while let Some(frame) = rx.recv().await {
        match frame {
            UserResponse::PairAdvertising { code, .. } => {
                if let Some(tx) = code_tx.take() {
                    let _ = tx.send(code.expose().to_string());
                }
            }
            UserResponse::PairShowCode { token, sas, .. } => {
                sas_seen = Some(sas);
                client
                    .pair_confirm_code(&user, token.expose(), true)
                    .await
                    .map_err(|e| format!("confirm failed: {e}"))?;
            }
            UserResponse::PairingComplete {
                node,
                session_token,
                ..
            } => {
                return Ok(Outcome {
                    sas: sas_seen.expect("a SAS was shown before completion"),
                    node_id: node.id,
                    session_token: session_token.map(|t| t.expose().to_owned()),
                });
            }
            UserResponse::PairFailed { reason } => return Err(reason),
            _ => {}
        }
    }
    Err("stream closed before completion".to_string())
}

#[tokio::test]
async fn device_add_join_streams_a_confirmed_six_digit_ceremony() {
    init_crypto();

    // Both daemons share this host: bind the bootstrap listener to loopback and skip
    // mDNS, so the OS firewall never prompts on a LAN-facing socket during the test.
    // The joiner uses the connection code, not discovery, so nothing is lost.
    #[allow(unsafe_code)] // env::set_var is unsafe in Rust 1.81+; single test, set before any daemon binds
    unsafe {
        std::env::set_var("KOTTON_PAIR_LOCAL_ONLY", "1");
    }

    // ── Two in-process daemons on unique sockets ──────────────────────────────
    let base_e = tempfile::tempdir().expect("base_e");
    let ipc_e = unique_ipc();
    let secrets_e: Arc<dyn SecretsStore + Send + Sync> = Arc::new(MemorySecrets::new());
    let daemon_e = DeviceDaemon::new_with_base_and_secrets(
        base_e.path().to_owned(),
        ipc_e.clone(),
        Arc::clone(&secrets_e),
    )
    .await
    .expect("daemon E");

    let base_n = tempfile::tempdir().expect("base_n");
    let ipc_n = unique_ipc();
    let secrets_n: Arc<dyn SecretsStore + Send + Sync> = Arc::new(MemorySecrets::new());
    let daemon_n = DeviceDaemon::new_with_base_and_secrets(
        base_n.path().to_owned(),
        ipc_n.clone(),
        Arc::clone(&secrets_n),
    )
    .await
    .expect("daemon N");

    let _task_e = tokio::spawn(async move { std::sync::Arc::new(daemon_e).run().await });
    let daemon_n = std::sync::Arc::new(daemon_n);
    let runtime_n = daemon_n.runtime();
    let _task_n = tokio::spawn({
        let daemon_n = Arc::clone(&daemon_n);
        async move { daemon_n.run().await }
    });
    wait_for_daemon(&ipc_e, "daemon E").await;
    wait_for_daemon(&ipc_n, "daemon N").await;

    let mut client_e = connect_when_ready(&ipc_e, "client_e").await;
    let client_n = connect_when_ready(&ipc_n, "client_n").await;

    // E creates the user (this authenticates client_e for the session-gated add).
    let (did_e, _fp) = client_e.create_user("alice", crate::common::TEST_PASSPHRASE).await.expect("create_user E");

    // N's window is open before the join, and welcomes a person: the device holds nobody.
    let mut window = Window::open(&daemon_n).await;
    let (_, asked) = window.asked().await;
    assert_eq!(asked, serde_json::json!({ "Welcome": { "refused": null } }));

    // ── Run the streamed ceremony: E adds, N joins, both confirm the SAS. ──────
    let (code_tx, code_rx) = oneshot::channel::<String>();

    // Each device announces its OWN name; the peer adopts it (RFC-0040 §1). E is
    // the existing device, N is the new one.
    // Port 0: E's daemon binds what the OS gives it and says it in the code. A
    // port picked here and bound there is a race with every other test binding
    // one meanwhile (#110).
    let issuer = tokio::spawn(async move {
        let rx = client_e
            .device_add_stream("alice", Some("device-e"), 30, 0, Posture::Full)
            .await
            .expect("device_add_stream");
        drive(client_e, "alice".to_string(), rx, Some(code_tx)).await
    });

    let joiner = tokio::spawn(async move {
        let code = code_rx.await.expect("issuer produced a connection code");
        let rx = client_n
            .device_join_stream("alice", &code, Some("device-n"), Some(crate::common::TEST_PASSPHRASE))
            .await
            .expect("device_join_stream");
        drive(client_n, "alice".to_string(), rx, None).await
    });

    let issuer_out = issuer.await.unwrap().expect("issuer ceremony completed");
    let joiner_out = joiner.await.unwrap().expect("joiner ceremony completed");

    // ── The security invariant: both humans saw the SAME six digits. ──────────
    assert_eq!(
        issuer_out.sas, joiner_out.sas,
        "both sides derived the same SAS ({} vs {})",
        issuer_out.sas, joiner_out.sas
    );
    assert!(issuer_out.sas < 1_000_000, "SAS is six decimal digits");

    // ── The window that was open across the join asks for her, with no restart (#1179),
    //    and the passphrase the join sealed under is the one that opens. ──
    let (id, asked) = window.asked().await;
    assert_eq!(asked, serde_json::json!({ "Unlock": { "name": "", "refused": null } }), "the open window does not ask for who joined");
    let typed = kotton_wire::PromptAnswer::Typed(kotton_wire::ipc::SecretText::new(crate::common::TEST_PASSPHRASE));
    window.answer(id, typed).await;
    let (_, asked) = window.asked().await;
    assert_eq!(asked, "NoDesk", "she is in, and no desk is beside this daemon");

    // The issuer recorded the joiner; the joiner recorded the issuer.
    assert_eq!(issuer_out.node_id, "device-n");
    assert_eq!(joiner_out.node_id, "device-e");

    // The join cryptographically authenticated the new device, so it was issued a
    // session; the issuer keeps its existing session (no new token).
    assert!(
        joiner_out.session_token.is_some(),
        "the joined device received a session"
    );
    assert!(
        issuer_out.session_token.is_none(),
        "the issuer keeps its existing session"
    );

    // ── A join hands no share, and no device keeps one. The joiner holds what it
    //    was handed in memory, sealed in its copy under the passphrase it was given,
    //    and the store beneath its custody holds none of it. ──
    use kotton_common::crypto::kdf_labels;
    for label in [
        kdf_labels::operational_cek("alice"),
        kdf_labels::operational_cek_epoch("alice"),
        kdf_labels::master_secret_keychain_key("alice"),
    ] {
        assert_eq!(secrets_n.get_secret(&label).unwrap(), None, "the store beneath the joiner's custody holds {label}");
    }
    let copy: kotton_crypto::AtRestVault = serde_json::from_str(
        &std::fs::read_to_string(base_n.path().join("users").join("alice").join("vault.json")).expect("the joiner's copy"),
    )
    .unwrap();
    assert_eq!(
        copy.entries.as_deref(),
        Some(&["master_secret", "cek", "device_key"].map(String::from)[..]),
        "the joiner's copy lists what it was handed"
    );
    assert!(
        kotton_identity::provisioning::open_vault_under(runtime_n.as_ref(), "alice", "not-the-passphrase").is_err(),
        "the joiner's copy opened under another passphrase"
    );

    // ── RFC-0038: the joiner adopted the issuer's did:kel AID via the attested,
    //    delivered KEL — the whole fleet agrees on one identity. ───────────────
    let kel_n = kotton_identity::kel_store::load_chain(base_n.path(), "alice")
        .expect("load N's stored KEL");
    assert!(!kel_n.is_empty(), "the joiner stored the delivered KEL");
    assert_eq!(
        kel_n[0].aid.to_string(),
        did_e,
        "the joined device adopts the issuer's did:kel AID as its user identity"
    );
}

/// A `kotton` process on pipes, and everything it has written to either stream so far.
struct Typed {
    child: std::process::Child,
    said: Arc<std::sync::Mutex<Said>>,
    pumps: Vec<std::thread::JoinHandle<()>>,
}

/// What a `kotton` process wrote, **each stream kept on its own**.
///
/// Its two streams are pipes read by two threads. One string for both held them
/// in whatever order the threads ran, so under load a refusal on stderr landed on
/// the line where stdout's `[y/N] $` prompt waits with no newline, and a case
/// counting lines that *start* `error:` counted none (#136). Nothing here reads
/// where one stream's text falls against the other's: what a person waits for is
/// read off stdout's own lines, and a refusal off stderr's, where the CLI writes it.
#[derive(Clone, Default)]
struct Said {
    out: String,
    err: String,
}

impl Said {
    /// The lines it wrote to stdout: its prompts, the code, the digits, the result.
    fn lines(&self) -> std::str::Lines<'_> {
        self.out.lines()
    }

    /// Each sentence of refusal it wrote: each stderr line that starts `error:`.
    ///
    /// That is the CLI's contract, in one place: `finish()` (`client/cli/src/bridge.rs`)
    /// writes a refusal as `error: {e}` at the start of a stderr line, once, and never
    /// on stdout. An `error:` a refusal quotes, or one in the middle of a warning's
    /// line, is not another refusal (#156).
    fn refusals(&self) -> Vec<&str> {
        self.err.lines().filter(|line| line.starts_with("error:")).collect()
    }
}

impl std::fmt::Display for Said {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "--- stdout ---\n{}\n--- stderr ---\n{}", self.out, self.err)
    }
}

impl Typed {
    fn start(cli: &crate::common::cli::Cli, args: &[&str]) -> Self {
        use std::io::Read as _;
        let mut child = cli.spawn_on_pipes(args);
        let said = Arc::new(std::sync::Mutex::new(Said::default()));
        // Each stream into its own string: `false` is stdout, `true` stderr.
        let streams: [(Box<dyn std::io::Read + Send>, bool); 2] = [
            (Box::new(child.stdout.take().expect("stdout")), false),
            (Box::new(child.stderr.take().expect("stderr")), true),
        ];
        let pumps = streams
            .into_iter()
            .map(|(mut stream, is_err)| {
                let said = Arc::clone(&said);
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    while let Ok(n @ 1..) = stream.read(&mut buf) {
                        let mut said = said.lock().unwrap();
                        let into = if is_err { &mut said.err } else { &mut said.out };
                        into.push_str(&String::from_utf8_lossy(&buf[..n]));
                    }
                })
            })
            .collect();
        Self { child, said, pumps }
    }

    fn said(&self) -> Said {
        self.said.lock().unwrap().clone()
    }

    /// Wait for a line this process prints to stdout that `read` finds something in —
    /// what a person waits for before reading it off the screen.
    async fn shows<T>(&self, what: &str, read: impl Fn(&str) -> Option<T>) -> T {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        loop {
            if let Some(found) = self.said().lines().find_map(&read) {
                return found;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "it never showed {what}\n--- its terminal ---\n{}",
                self.said()
            );
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }

    fn types(&mut self, line: &str) {
        use std::io::Write as _;
        let stdin = self.child.stdin.as_mut().expect("stdin");
        writeln!(stdin, "{line}").expect("type at its prompt");
    }

    /// Wait for it to exit; whether it succeeded, and all it said.
    async fn exits(mut self) -> (bool, Said) {
        drop(self.child.stdin.take());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
        let status = loop {
            if let Some(status) = self.child.try_wait().expect("try_wait") {
                break status;
            }
            if std::time::Instant::now() >= deadline {
                let _ = self.child.kill();
                panic!("it never exited\n--- its terminal ---\n{}", self.said());
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        };
        for pump in self.pumps.drain(..) {
            pump.join().expect("the output is read");
        }
        (status.success(), self.said())
    }
}

impl Drop for Typed {
    fn drop(&mut self) {
        let _ = self.child.kill();
    }
}

/// A `kotton` process **at a terminal of its own**, and everything it has written there so
/// far: the join, whose passphrase is read at the terminal and never from a pipe. A
/// terminal is one stream, so what it said is that one stream, read as stdout's lines and
/// as stderr's both.
struct AtATerminal(kotton_pty_drive::Live);

impl AtATerminal {
    fn start(cli: &crate::common::cli::Cli, args: &[&str]) -> Self {
        Self(cli.live_on_a_terminal(args))
    }

    fn said(&self) -> Said {
        let text = self.0.text();
        Said { out: text.clone(), err: text }
    }

    /// Wait until it has written something and then nothing for a while: what *it is
    /// waiting for me* looks like from outside, without knowing a prompt's words.
    async fn waits(&self) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let mut last = String::new();
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            let now = self.0.text();
            if !now.is_empty() && now == last {
                return;
            }
            assert!(std::time::Instant::now() < deadline, "it never waited\n--- its terminal ---\n{now}");
            last = now;
        }
    }

    async fn shows<T>(&self, what: &str, read: impl Fn(&str) -> Option<T>) -> T {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        loop {
            if let Some(found) = self.said().lines().find_map(&read) {
                return found;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "it never showed {what}\n--- its terminal ---\n{}",
                self.said()
            );
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }

    fn types(&mut self, line: &str) {
        self.0.type_line(line);
    }

    async fn exits(mut self) -> (bool, Said) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
        let ok = loop {
            if let Some(ok) = self.0.exited() {
                break ok;
            }
            assert!(std::time::Instant::now() < deadline, "it never exited\n--- its terminal ---\n{}", self.said());
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        };
        let text = self.0.finish();
        (ok, Said { out: text.clone(), err: text })
    }
}

/// The connection code a `device add` prints, from the line it tells the new device to
/// type: `kotton id join <name> <code>`.
fn code_in(line: &str) -> Option<String> {
    match line.split_whitespace().collect::<Vec<_>>().as_slice() {
        ["kotton", "id", "join", "alice", code] => Some(code.to_string()),
        _ => None,
    }
}

/// The six digits the new device shows, as `NNN NNN` on a line of their own.
fn digits_in(line: &str) -> Option<String> {
    match line.split_whitespace().collect::<Vec<_>>().as_slice() {
        [a, b] if a.len() == 3 && b.len() == 3 && a.chars().chain(b.chars()).all(|c| c.is_ascii_digit()) => {
            Some(format!("{a}{b}"))
        }
        _ => None,
    }
}

/// Two devices, each a daemon a `kotton` process finds on its own: the one you have,
/// where `alice` lives and whose session its terminal holds, and a new one with no
/// identity at all. The add runs at the first's terminal; the join is started at the
/// second's with the code the add printed, and has shown its six digits.
async fn an_add_and_a_join_showing_digits() -> (
    crate::common::TestEnv,
    crate::common::TestEnv,
    Typed,
    AtATerminal,
    String,
) {
    use crate::common::{cli::Cli, TestEnv};
    init_crypto();
    // Both daemons are in this process and on this host: loopback, no mDNS, as above.
    #[allow(unsafe_code)] // env::set_var is unsafe in Rust 1.81+; set before either daemon binds
    unsafe {
        std::env::set_var("KOTTON_PAIR_LOCAL_ONLY", "1");
    }
    let mut have = TestEnv::spawn_cli_reachable().await;
    let new = TestEnv::spawn_cli_reachable().await;
    have.client
        .create_user("alice", crate::common::TEST_PASSPHRASE)
        .await
        .expect("create_user");
    let at_have = Cli::for_env(&have);
    at_have.seed_session("alice", have.client.session_token.as_deref().expect("create_user bound a session"));

    let add = Typed::start(&at_have, &["device", "--user", "alice", "add", "--as", "device-e"]);
    let code = add.shows("a code for the new device", code_in).await;
    let mut join = AtATerminal::start(&Cli::for_env(&new), &["id", "join", "alice", &code]);
    // It asks for the passphrase the join seals under before it dials: nothing of the
    // ceremony is shown until one is chosen, here typed and typed again.
    join.waits().await;
    assert!(join.said().lines().find_map(digits_in).is_none(), "digits before a passphrase\n{}", join.said());
    join.types(crate::common::TEST_PASSPHRASE);
    join.waits().await;
    join.types(crate::common::TEST_PASSPHRASE);
    let digits = join.shows("six digits", digits_in).await;
    (have, new, add, join, digits)
}

/// What the new device's terminal showed of a join that was completed.
pub(crate) async fn a_join_at_a_terminal() -> String {
    let (_have, _new, mut add, mut join, digits) = an_add_and_a_join_showing_digits().await;
    join.types("y");
    add.types(&digits);
    let (added, add_said) = add.exits().await;
    let (joined, join_said) = join.exits().await;
    assert!(added && joined, "the add\n{add_said}\nthe join\n{join_said}");
    join_said.out
}

/// **Joining an identity from a second device is one command at its terminal.** On
/// the device you have, `kotton device add` prints the command; on a device with no
/// identity, `kotton id join alice <code>` asks for the passphrase the join seals under,
/// then shows six digits, they are typed where the add asks for them, and the join
/// answers `y`. Both exit 0; the new device acts as `alice` and says so as it ends, its
/// terminal never shows the passphrase, and its next command, with no
/// terminal to ask a credential at, acts as `alice` on the session the ceremony issued
/// and says her vault is open until a time and she is answered here until one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn id_join_at_a_terminal_with_no_identity_takes_the_digits_device_add_asks_for() {
    let (_have, new, mut add, mut join, digits) = an_add_and_a_join_showing_digits().await;
    join.types("y");
    add.types(&digits);
    let (added, add_said) = add.exits().await;
    let (joined, join_said) = join.exits().await;
    assert!(added, "the add, given the digits the new device showed, failed\n{add_said}");
    assert!(joined, "the join failed\n--- the new device ---\n{join_said}");
    // The last line but the one of the drive this device made for her, which `cli_identity` reads.
    let mut from_the_end = join_said.lines().rev().map(str::trim).filter(|l| !l.is_empty());
    let last = from_the_end.find(|l| !l.contains("Made a drive called")).unwrap_or_default();
    assert!(
        last.contains("this device acts as") && last.contains("alice"),
        "the join does not end by saying the device acts as alice: {last:?}\n{join_said}"
    );

    let at_new = crate::common::cli::Cli::for_env(&new);
    assert_eq!(
        std::fs::read_to_string(new.base_dir.join("active_identity")).ok().as_deref().map(str::trim),
        Some("alice"),
        "the new device does not act as alice"
    );
    let listed = at_new.run(&["device", "list"]);
    let said = crate::common::cli::said(&listed);
    assert!(listed.status.success(), "the new device's next command could not act as alice\n{said}");
    assert!(said.contains("device-e"), "the new device does not list the one it joined\n{said}");
    assert!(!join_said.to_string().contains(crate::common::TEST_PASSPHRASE), "the terminal showed the passphrase");
    let status = at_new.run(&["whoami"]);
    let status = crate::common::cli::said(&status);
    assert!(status.contains("open, locks in"), "the new device's vault is not open until a time\n{status}");
    assert!(status.contains("ends in"), "the new device's standing has no end\n{status}");
}

/// **When the device you have refuses, the join says so in one sentence and exits
/// non-zero**, and the new device is left acting as nobody.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn id_join_refused_by_the_device_you_have_exits_non_zero_in_one_sentence() {
    let (_have, new, mut add, mut join, digits) = an_add_and_a_join_showing_digits().await;
    let shown: u32 = digits.parse().expect("six digits");
    join.types("y");
    add.types(&format!("{:06}", (shown + 1) % 1_000_000));
    let (added, add_said) = add.exits().await;
    let (joined, join_said) = join.exits().await;
    assert!(!added, "the add took digits the new device never showed\n{add_said}");
    assert!(!joined, "the join completed though the other device refused it\n{join_said}");
    let refusals = join_said.refusals();
    assert_eq!(refusals.len(), 1, "not one sentence of refusal: {refusals:?}\n{join_said}");
    assert!(!join_said.to_string().contains("this device acts as"), "{join_said}");
    assert!(
        !new.base_dir.join("active_identity").exists(),
        "a refused join left the new device acting as someone"
    );
}

/// **A refusal is one sentence, read where the CLI writes it** (#136, #156): a stderr
/// line that starts `error:`, whatever stdout's prompt was doing when it came — and
/// neither an `error:` the sentence quotes nor one inside a warning's line counts again.
#[test]
fn a_refusal_is_found_wherever_the_terminal_put_it() {
    let refusal = "error: Lost the connection before anything was shared. Try again.";
    let nested = "error: Joined, but saving your keys failed: io error: No space left on device";
    let warning = "warning: the relay said error: busy, trying the next one";
    let prompt = "  join \"device-e\"? [y/N] $ ";
    for (out, err, sentence) in [
        // After a prompt that waits with no newline.
        (prompt.to_string(), format!("{refusal}\n"), refusal),
        // A refusal that quotes an inner error is still one sentence.
        (prompt.to_string(), format!("{nested}\n"), nested),
        // A warning with `error:` mid-line is not a refusal; the refusal after it is.
        (format!("{prompt}\n"), format!("{warning}\n{refusal}\n"), refusal),
    ] {
        let said = Said { out, err };
        assert_eq!(said.refusals(), [sentence], "{said}");
    }
    let warned = Said { out: String::new(), err: format!("{warning}\n") };
    assert!(warned.refusals().is_empty(), "{warned}");
    // The CLI never writes a refusal to stdout, so nothing there is read as one.
    let on_stdout = Said { out: format!("{refusal}\n"), err: String::new() };
    assert!(on_stdout.refusals().is_empty(), "{on_stdout}");
    let twice = Said { out: String::new(), err: format!("{refusal}\n{refusal}\n") };
    assert_eq!(twice.refusals().len(), 2, "{twice}");
}

/// What a stranger at pairing's socket read: every byte off the stream, as it arrived.
struct ReadOff {
    recv: quinn::RecvStream,
    read: Arc<std::sync::Mutex<Vec<u8>>>,
}

impl tokio::io::AsyncRead for ReadOff {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let read = Arc::clone(&self.read);
        let polled = std::pin::Pin::new(&mut self.recv).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = &polled {
            read.lock().unwrap().extend_from_slice(&buf.filled()[before..]);
        }
        polled
    }
}

/// A stranger who reaches the comparison and does not confirm, holding what it opened: the
/// label the channel showed it.
#[derive(Default)]
struct DoesNotConfirm(std::sync::Mutex<Option<String>>);

#[async_trait::async_trait]
impl kotton_peer::pair_channel::SasConfirmer for DoesNotConfirm {
    async fn confirm(&self, _sas: u32, peer_label: Option<&str>) -> bool {
        *self.0.lock().unwrap() = Some(peer_label.unwrap_or_default().to_owned());
        false
    }
}

/// What a stranger learned at one ceremony's socket: the certificate it was shown, every byte
/// it read, and what it opened under the keys it derived.
struct Learned {
    certificate: Vec<u8>,
    read: Vec<u8>,
    opened: Vec<u8>,
}

/// One stranger at the socket `device add` opened, holding `sid` as its offer's id, with
/// `confirmer` at the comparison.
async fn a_stranger_at(addr: std::net::SocketAddr, sid: [u8; 16], confirmer: &DoesNotConfirm) -> Learned {
    use kotton_net::transport::quic::beneath::{self, Ceremony};
    let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let conn = endpoint
        .connect_with(beneath::ceremony_dial_config(Ceremony::IssuerListens).unwrap(), addr, beneath::UNSENT_NAME)
        .unwrap()
        .await
        .expect("the stranger completes TLS");
    let certificate = conn
        .peer_identity()
        .expect("a certificate")
        .downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
        .expect("a chain")[0]
        .to_vec();
    let (send, recv) = conn.open_bi().await.unwrap();
    let read = Arc::new(std::sync::Mutex::new(Vec::new()));
    let recv = ReadOff { recv, read: Arc::clone(&read) };
    let ended = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        kotton_peer::pair_channel::joiner_establish(
            send,
            recv,
            sid,
            confirmer,
            kotton_peer::pair_channel::PeerName::Shown(|s| s.to_owned()),
        ),
    )
    .await
    .expect("the stranger's ceremony ends");
    assert!(ended.is_err(), "a stranger established a channel");
    conn.close(0u32.into(), b"");
    let read = read.lock().unwrap().clone();
    let opened = confirmer.0.lock().unwrap().clone().unwrap_or_default().into_bytes();
    Learned { certificate, read, opened }
}

/// **A stranger who reaches the pairing socket learns no key.** Two strangers, at the sockets
/// two `device add` ceremonies open, since each socket takes one connection. One completes
/// TLS and sends a hello for another offer: it is written nothing on the stream. One holds the
/// offer's id, runs the ceremony to the comparison and does not confirm. For each, the
/// certificate shown is neither the device's key nor the identity's, in either form, and the
/// two ceremonies show two certificates; and nothing the stranger read, as bytes and as it
/// opened under the keys it derived, holds either key in either form.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stranger_who_reaches_the_pairing_socket_learns_no_key() {
    init_crypto();
    let mut env = crate::common::TestEnv::spawn().await;
    env.client.create_user("alice", crate::common::TEST_PASSPHRASE).await.expect("create_user");
    let device = env.daemon.runtime().person_standing("alice").expect("alice stands under her device key").public;
    let chain = kotton_identity::kel_store::load_chain(&env.base_dir, "alice").expect("the identity's chain");
    let identity = chain.last().expect("an inception").key_state.group_key;
    let forms = |key: [u8; 32]| {
        let public = kotton_crypto::ed25519::VerifyingKey::from_bytes(&key).unwrap();
        [key, kotton_crypto::x25519::ed25519_pub_to_x25519(&public).to_bytes()]
    };
    let keys: Vec<(&str, [u8; 32])> = forms(device)
        .into_iter()
        .map(|f| ("the device's key", f))
        .chain(forms(identity).into_iter().map(|f| ("the identity's key", f)))
        .collect();
    let holds = |haystack: &[u8], needle: &[u8]| haystack.windows(needle.len()).any(|w| w == needle);

    let mut certificates = Vec::new();
    for (stranger, offer_known) in [("the stranger with another offer", false), ("the stranger who does not confirm", true)] {
        let mut rx = env
            .client
            .device_add_stream("alice", Some("device-e"), 30, 0, Posture::Full)
            .await
            .expect("device_add_stream");
        let code = loop {
            match rx.recv().await.expect("the ceremony advertises") {
                UserResponse::PairAdvertising { code, .. } => break code.expose().to_owned(),
                UserResponse::PairFailed { reason } => panic!("device add failed: {reason}"),
                _ => {}
            }
        };
        let (sid, addr) = kotton_peer::pairing::parse_connection_code(&code).expect("a connection code");
        let addr = std::net::SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), addr.port());
        let held = if offer_known { sid } else { rand::random::<[u8; 16]>() };
        let confirmer = Arc::new(DoesNotConfirm::default());
        let at_the_socket = tokio::spawn({
            let confirmer = Arc::clone(&confirmer);
            async move { a_stranger_at(addr, held, &confirmer).await }
        });
        // This side's person, too, declines the digits a stranger reached.
        let ended = tokio::time::timeout(std::time::Duration::from_secs(30), async {
            while let Some(frame) = rx.recv().await {
                match frame {
                    UserResponse::PairShowCode { token, .. } => {
                        let _ = env.client.pair_confirm_code("alice", token.expose(), false).await;
                    }
                    UserResponse::PairFailed { .. } => return,
                    UserResponse::PairingComplete { .. } => panic!("{stranger}: the ceremony completed"),
                    _ => {}
                }
            }
        })
        .await;
        assert!(ended.is_ok(), "{stranger}: the ceremony did not end");
        let learned = at_the_socket.await.unwrap();

        if !offer_known {
            assert!(learned.read.is_empty(), "{stranger} was written {} bytes", learned.read.len());
        } else {
            assert!(!learned.read.is_empty() && !learned.opened.is_empty(), "{stranger} reached the comparison");
        }
        for (what, form) in &keys {
            assert!(!holds(&learned.certificate, form), "{stranger} was shown {what} in the certificate");
            assert!(!holds(&learned.read, form), "{stranger} read {what}");
            assert!(!holds(&learned.opened, form), "{stranger} opened {what}");
            assert!(!holds(&learned.opened, hex::encode(form).as_bytes()), "{stranger} opened {what}, as text");
        }
        certificates.push(learned.certificate);
    }
    assert_ne!(certificates[0], certificates[1], "two ceremonies showed one certificate");
}
