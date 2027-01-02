// SPDX-License-Identifier: AGPL-3.0-or-later
//! The `id` subcommands, run as separate `kotton` processes.
//!
//! ## What this suite is for
//!
//! Not the daemon — `user_lifecycle` covers that, through a library client, and
//! covered it correctly while six of the eleven `id` subcommands were broken.
//! This is for what the library path structurally cannot see: **a fresh process
//! with a fresh connection, finding the daemon and its session for itself.**
//!
//! `TASK-six-id-subcommands-connected-without-a-session` is the defect. It lived
//! for months behind a green suite, and it was found by a person typing a command.
//! That is the loop this file closes. See `common/cli.rs` for what the child gets
//! and what is deliberately not faked.

use crate::common::cli::{said, Cli};
use crate::common::{TestEnv, TEST_PASSPHRASE};
use kotton_device::users::drive_verbs::STARTING_NAME;
use kotton_wire::ipc::{PinValue, FIRST_DRIVE_ID, FIRST_DRIVE_NAME};

const USER: &str = "alice";

/// The passphrase a recovered device is sealed under: five distinct wordlist words,
/// above the bar a passphrase is held to.
const NEW_PASSPHRASE: &str = "abandon-ability-able-about-above";

/// Words that prove nothing: the first BIP-39 test vector, a phrase of the list that
/// is no authority for anyone.
const NOT_THEIRS: &str = "abandon abandon abandon abandon abandon abandon abandon abandon \
                          abandon abandon abandon abandon abandon abandon abandon abandon \
                          abandon abandon abandon abandon abandon abandon abandon art";

/// Create `USER` on a CLI-reachable daemon and give a child process the session a
/// person would have after `id create` or `id unlock`.
async fn ready() -> (TestEnv, Cli) {
    ready_on(TestEnv::spawn_cli_reachable().await).await
}

/// [`ready`], on `env`, which a `kotton` process can find.
async fn ready_on(mut env: TestEnv) -> (TestEnv, Cli) {
    env.client
        .create_user(USER, TEST_PASSPHRASE)
        .await
        .expect("create_user");
    let token = env
        .client
        .session_token
        .clone()
        .expect("create_user binds a session token to the client");
    let cli = Cli::for_env(&env);
    cli.seed_session(USER, &token);
    (env, cli)
}

/// **The defect, end to end.**
///
/// Red before 2026-09-11: `IdCommand::execute` opened `KottonClient::connect()`,
/// which never authenticates, so the daemon refused `AddRecoveryPhrase` with
/// `NoActiveSession` and the CLI exited non-zero. This is the assertion the whole
/// file exists for, and note what it is *not*: it does not check any wording. It
/// checks that the command a person runs, from a process, works.
#[tokio::test]
async fn add_recovery_from_a_fresh_process_succeeds() {
    let (_env, cli) = ready().await;

    let out = cli.run(&["id", "add-recovery", USER]);
    assert!(out.status.success(), "`kotton id add-recovery` failed.\n{}", said(&out));

    // A phrase came back, which is the point of the command. Twenty-four words,
    // printed once; asserting the count rather than the words keeps this a test of
    // behaviour and not of copy.
    let stdout = String::from_utf8_lossy(&out.stdout);
    let longest = stdout
        .lines()
        .map(|l| l.split_whitespace().count())
        .max()
        .unwrap_or(0);
    assert_eq!(longest, 24, "no 24-word phrase in the output.\n{}", said(&out));
}

/// The other five that were broken the same way, each from its own process.
///
/// `rm` is last because it removes the user. `rotate` and `bind-device` prompt for a
/// secret after connecting, so with no terminal they fail — but they must fail
/// *there*, having authenticated, rather than being refused at the daemon.
/// `set-passphrase` prompts too. `recover` asks for everything before it connects
/// and opens its own session by the words, so with no terminal it fails before
/// reaching the daemon at all. So what this asserts for those four is the thing
/// that was wrong: that the failure is never the daemon refusing an
/// unauthenticated connection.
#[tokio::test]
async fn the_session_scoped_subcommands_reach_the_daemon() {
    let (_env, cli) = ready().await;

    for args in [
        vec!["id", "rotate", USER],
        vec!["id", "recover", USER],
        vec!["id", "set-passphrase", USER],
        vec!["id", "bind-device", USER],
    ] {
        let out = cli.run(&args);
        let text = said(&out);
        assert!(
            !text.contains("unexpected response"),
            "`kotton {}` still swallows the daemon's answer.\n{text}",
            args.join(" ")
        );
        assert!(
            !text.contains("no authenticated session"),
            "`kotton {}` connected without a session.\n{text}",
            args.join(" ")
        );
    }

    // `rm --force` takes no secret at all, so it runs to completion.
    let out = cli.run(&["id", "rm", USER, "--force"]);
    assert!(out.status.success(), "`kotton id rm --force` failed.\n{}", said(&out));

    let out = cli.run(&["id", "list"]);
    let listed = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(!listed.contains(USER), "`id rm` left the identity behind.\n{listed}");
}

/// A command that needs no session still needs no session.
///
/// The fix routes six subcommands through `connect_as`, which prompts when there
/// is nothing cached. Routing the other five through it too would have made
/// `id list` — the command a person runs *to find out who they could log in as* —
/// demand a login first. This is the test that would go red if somebody "fixed"
/// the bug by authenticating everything.
#[tokio::test]
async fn a_session_less_subcommand_needs_no_session() {
    let mut env = TestEnv::spawn_cli_reachable().await;
    env.client.create_user(USER, TEST_PASSPHRASE).await.expect("create_user");
    let cli = Cli::for_env(&env);
    // Deliberately no `seed_session`.

    let out = cli.run(&["id", "list"]);
    assert!(out.status.success(), "`kotton id list` needed a session.\n{}", said(&out));
    assert!(
        String::from_utf8_lossy(&out.stdout).contains(USER),
        "`id list` did not list the identity.\n{}",
        said(&out)
    );
}

/// When a command *does* need a session and there is none, the failure has to be
/// actionable — and it has to not hang.
///
/// This is the second half of the same defect. The daemon answered
/// `NoActiveSession`, naming the remedy, and the client discarded it at one of 119
/// identical `_` arms, so a person read `"unexpected response"` and had to go
/// source-diving. Asserting the *absence* of that string is a test of copy, which
/// is usually the wrong thing — it earns its place here because that exact string
/// is the defect, and because the positive half (it names a next step) is what a
/// person actually needs.
#[tokio::test]
async fn a_command_with_no_session_says_what_to_do() {
    let mut env = TestEnv::spawn_cli_reachable().await;
    env.client.create_user(USER, TEST_PASSPHRASE).await.expect("create_user");
    let cli = Cli::for_env(&env);
    // No `seed_session`, and the child has no terminal: exactly a script, a CI
    // job, or an agent.

    let out = cli.run(&["id", "add-recovery", USER]);
    let text = said(&out);
    assert!(!out.status.success(), "expected a refusal with no session.\n{text}");
    assert!(
        !text.contains("unexpected response"),
        "the daemon's answer was discarded — this is the defect.\n{text}"
    );
    assert!(
        text.contains("kotton login") || text.contains("terminal"),
        "the failure names no next step, so a person cannot act on it.\n{text}"
    );
}

/// The harness derives the session cache's path a second time, and this is what
/// keeps the two derivations honest.
///
/// `common::cli::session_file` mirrors `sessions_dir`, which has no form that takes
/// an environment, so there are two copies of one rule — and a second copy is only
/// safe while something compares them. The daemon's socket was the other copy until
/// `discoverable_socket` began asking `daemon_socket_path_in` for it
/// (`TASK-two-harnesses-still-derive-a-daemons-door-by-a-copy-of-the-rule`); there is
/// no second copy of that rule left here to compare.
///
/// Serial, because it sets process-wide environment variables to put this process
/// in the child's shoes.
#[test]
#[cfg(unix)]
#[serial_test::serial]
fn the_session_cache_derivation_matches_the_products() {
    let base = tempfile::tempdir().expect("tempdir");

    let saved = std::env::var("KOTTON_BASE_DIR").ok();

    // The one variable `Cli::run` gives the child that `sessions_dir` reads.
    std::env::set_var("KOTTON_BASE_DIR", base.path());

    let sessions = kotton_common::sessions_dir().expect("sessions_dir");

    match saved {
        Some(v) => std::env::set_var("KOTTON_BASE_DIR", v),
        None => std::env::remove_var("KOTTON_BASE_DIR"),
    }

    assert_eq!(
        sessions, crate::common::cli::session_file(base.path(), "alice").parent().unwrap(),
        "the harness and the product disagree about where the session cache is, so \
         `seed_session` would write a token the child never reads — and every test \
         above would pass or fail for the wrong reason"
    );
}

/// **The identity ceremony, as a sequence of separate processes, through a real
/// terminal.**
///
/// `TASK-no-test-walks-the-cli-the-way-a-person-does` left this half open: `id
/// create` reads its passphrase through `rpassword`, which opens `/dev/tty`, so
/// no test in the repository had ever run it. The seam is a terminal rather than
/// an environment variable holding a passphrase — see `Cli::run_on_a_terminal`
/// for why that distinction is not a preference.
///
/// Each command is its own process with its own connection, which is the
/// boundary every defect this suite exists for sits on.
#[tokio::test]
async fn the_ceremony_runs_as_separate_processes_at_a_terminal() {
    let env = TestEnv::spawn_cli_reachable().await;
    let cli = Cli::for_env(&env);

    // `id create` asks for a passphrase and then asks again to confirm. Two
    // answers, because that is what a person types.
    let created = cli.run_on_a_terminal(
        &["id", "create", USER],
        &[TEST_PASSPHRASE, TEST_PASSPHRASE],
    );
    assert!(created.ok, "`kotton id create` failed at a terminal.\n{created}");

    // The session `id create` cached is the one the next process finds; nothing
    // here writes it. That is the whole point of running these separately.
    let out = cli.run(&["id", "add-recovery", USER]);
    assert!(
        out.status.success(),
        "`id add-recovery` did not find the session `id create` left.\n{}",
        said(&out)
    );

    let out = cli.run(&["id", "list"]);
    assert!(
        String::from_utf8_lossy(&out.stdout).contains(USER),
        "`id list` does not know the identity `id create` made.\n{}",
        said(&out)
    );
}

/// **The M1 demonstration, in one command.**
///
/// A person sets up recovery, writes down what the product told them to write
/// down — the twenty-four words — and saves a host file, and loses everything. A
/// wiped device is given *only those* — no fixture value, no address only
/// the harness knew — and `kotton id recover` with no name asks for the name, the
/// words, the line and a passphrase, and ends with the identity and the person's
/// things on the machine. Before that, the same command given words that prove
/// nothing is refused and leaves the machine holding nothing, so the recovery
/// that follows starts from a machine as clean as it was.
///
/// The only channel between the two halves is the text `kotton id add-recovery`
/// printed, read the way a person reads it off paper, and the file `kotton host file` wrote.
///
/// **What is driven through the library, and why.** Setting up the person's side
/// — creating the identity, admitting the vault, writing a file — is library work
/// here. The vault joins by the ceremony a device enrols one by, driven through the
/// library on both sides with the six digits confirmed for them. The rest is
/// arrange rather than assert. Everything on the *recovering* side is a separate
/// `kotton` process, because that side is the claim.
///
/// **Multi-threaded on purpose.** `Cli::run` blocks until the child exits, and the
/// daemons this test runs are in *this* process. On the default current-thread
/// runtime that block freezes their accept loops, so the vault stops answering for
/// as long as `kotton` is running — and the first thing the child makes the daemon
/// do is dial it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wiped_device_given_only_the_words_and_the_line_recovers_in_one_command() {
    recover_from_the_card(None, Door::OneShot).await;
}

/// **The REPL's `id recover`, the piece, on a wiped device: it records the vault as
/// the person's drive, and the REPL's history keeps no phrase.**
///
/// The pieces `kotton id recover` runs are kept, and this drives them by hand:
/// `kotton id login` claims the name, and a bare `kotton` enters the REPL as the
/// claimed identity, where `id recover` is typed and asks for the words, the line
/// and a passphrase, as the one-shot does. No `peer add` comes first: the REPL
/// sends the same `Recover`, with the line, and the daemon adds the vault and
/// records it as the person's drive once the words prove (#80; #76, which this
/// door used to miss). The phrase is asked at a hidden prompt, read from the
/// terminal and never by the line editor, and the terminal never shows it.
///
/// The same REPL then pulls from the vault and reads the person's file back, on the
/// session it entered with — opened on the claim, which held no data key. Recovery
/// is what puts the keys back, and the daemon tells the connection that ran it so,
/// so a REPL that stayed as it was would refuse the read; this one reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wiped_device_recovers_in_the_repl_and_its_history_keeps_no_phrase() {
    recover_from_the_card(None, Door::Repl).await;
}

/// Where the recovering device recovers.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Door {
    /// `kotton id recover`, its own process, the whole of it.
    OneShot,
    /// The claim by hand, and `id recover` inside the REPL a bare `kotton` enters.
    Repl,
    /// `kotton id recover` on the device that set recovery up, which still holds the
    /// identity and pairs the vault.
    Held,
    /// `kotton id recover` on a device that pairs the vault for the name already, added
    /// by address and key alone (`kotton peer add`) under a claim of the name: a row
    /// that says nothing of what the node keeps.
    AddedByHand,
}

/// **`kotton id recover` makes the vault a drive on a device where it was added by
/// hand, and only once the phrase proves.** The person claimed the name and added the
/// line's vault with a plain `kotton peer add` — a row with no posture, and no drive.
/// Words that prove nothing are refused and leave it so. The words then recover: the
/// claim is removed with every row under the name but the one under the line's key,
/// and the vault, already paired by that row, is recorded as the person's drive — the
/// record enrolling the vault writes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_vault_added_by_hand_becomes_a_drive_when_the_words_recover_and_not_before() {
    recover_from_the_card(None, Door::AddedByHand).await;
}

/// A vault's own row as `daemon` records it: the vault key (hex), the tenancy, the
/// node it is reached through, and that node's posture.
type VaultRow = (String, String, String, Option<String>);

/// A made drive as `daemon` records it: the vault key (hex) of the vault it is
/// kept at, the tenancy, the node it is reached through, the person's name for
/// it, and its id.
type MadeDrive = (String, String, String, String, Option<String>);

/// Every row `daemon` records of `name`'s drives: each vault's own row and each
/// drive made there (`DeviceDaemon::drives`).
async fn every_drive_row_of(
    daemon: &kuserd::DeviceDaemon,
    name: &str,
) -> Vec<kotton_peer::daemon::drives::Drive> {
    daemon.drives(name).await.expect("read the drive record")
}

/// The vaults `daemon` records `name` keeps drives on: each vault's own row, the
/// tenancy's own tree, which is what `drives::list` returns.
async fn vault_rows_of(daemon: &kuserd::DeviceDaemon, name: &str) -> Vec<VaultRow> {
    every_drive_row_of(daemon, name)
        .await
        .into_iter()
        .filter(|d| d.is_tenancy_tree())
        .map(|d| (hex::encode(d.vault_key), d.tenancy, d.node.id, d.node.posture))
        .collect()
}

/// The drives `daemon` records made at `name`'s vaults, learned from the vaults'
/// listings (#447): every row but the vaults' own.
async fn made_drives_of(daemon: &kuserd::DeviceDaemon, name: &str) -> Vec<MadeDrive> {
    every_drive_row_of(daemon, name)
        .await
        .into_iter()
        .filter(|d| !d.is_tenancy_tree())
        .map(|d| (hex::encode(d.vault_key), d.tenancy, d.node.id, d.name, d.id))
        .collect()
}

/// The one vault a recovery from `line` records for `name`, reached through `label`.
fn the_lines_vault(line: &str, name: &str, label: &str) -> Vec<VaultRow> {
    let key = kotton_wire::line::InstanceLine::parse(line).expect("the card's line parses").key;
    vec![(hex::encode(key), name.to_string(), label.to_string(), Some("blind-storage".to_string()))]
}

/// `personal`, the one drive made at the line's vault, as a device that has read
/// that vault's listing records it for `name`, reached through `label`: the first
/// drive is found by its id (#447, #491).
fn personal_at_the_lines_vault(line: &str, name: &str, label: &str) -> Vec<MadeDrive> {
    let key = kotton_wire::line::InstanceLine::parse(line).expect("the card's line parses").key;
    vec![(
        hex::encode(key),
        name.to_string(),
        label.to_string(),
        FIRST_DRIVE_NAME.to_string(),
        Some(FIRST_DRIVE_ID.to_string()),
    )]
}

/// **A device that already acts as someone else recovers in one command, and the
/// vault lands in the identity being recovered.**
///
/// The device holds `bob`, made active by `id use` as a person makes it. `kotton id
/// recover <name>` claims the name, adds the vault the line names to *that* name,
/// recovers it, and makes it the identity the device acts as; `bob` is not handed
/// the vault.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_acting_as_another_identity_recovers_in_one_command() {
    recover_from_the_card(Some("bob"), Door::OneShot).await;
}

/// **A device that still holds the identity recovers it in one command, and words
/// that prove nothing take back nothing that was there.**
///
/// The device is the one that set recovery up: it holds `alice`, her log, her keys,
/// a cached session and the vault, paired under the line's key and address. `kotton
/// id recover`, given the name, the words and the line, proves the words against the
/// log this device holds, finds the vault already paired where the line says and
/// adds nothing, recovers, and ends with the device acting as `alice` and her note
/// read back. Before that, the same command given words that prove nothing is
/// refused, and `alice` is still held, still listed, still has her session and still
/// reads her note: a refusal takes back only what the command wrote, and on this
/// device it wrote nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_that_holds_the_identity_recovers_it_and_a_refusal_takes_back_nothing() {
    recover_from_the_card(None, Door::Held).await;
}

/// The person's side, the card, and a new device given only the card. `someone_else`
/// is an identity the new device already holds and acts as before the recovery;
/// `None` is a device that has never held one.
async fn recover_from_the_card(someone_else: Option<&str>, door: Door) {
    use crate::common::connect_when_ready;

    const NOTE: &[u8] = b"the whole of what alice owns";

    // ── The person's side ────────────────────────────────────────────────────
    let (env, cli) = ready().await;

    // A vault that keeps and cannot read, admitted by the ceremony a device enrols
    // one by, on a second connection carrying the session the CLI uses.
    let vault = crate::vault::spawn_vault("the vault").await;
    let token = env.client.session_token.clone().expect("create_user bound a session");
    let mut alice = connect_when_ready(&env.endpoint, "alice's device").await;
    alice.authenticate(&token).await.expect("present the session");
    let (mut alice, _vault_identity) = crate::vault::enrol_vault(alice, &vault, USER, "vault").await;

    alice.write_file(USER, "notes.txt", NOTE).await.expect("write a file");
    // `sync`: this device's drives, the vault among them.
    let out = cli.run(&["sync", "--user", USER]);
    assert!(out.status.success(), "`kotton sync` failed.\n{}", said(&out));
    let synced = said(&out);
    let pushed: u64 = synced
        .lines()
        .find_map(|l| l.trim().strip_prefix("synced "))
        .and_then(|rest| rest.split_whitespace().next()?.parse().ok())
        .unwrap_or_else(|| panic!("`sync` did not report what it synced.\n{synced}"));
    assert!(pushed >= 1, "nothing was synced, so there is nothing to recover.\n{synced}");

    // ── The one moment the product tells the person anything ─────────────────
    let out = cli.run(&["id", "add-recovery", USER]);
    assert!(out.status.success(), "`kotton id add-recovery` failed.\n{}", said(&out));
    // The words are a payload, on stdout; the messages — the name among
    // them — go where the shell's messages go, which off a terminal is stderr. Read
    // both, the way a person reads a terminal.
    let printout = String::from_utf8_lossy(&out.stdout).to_string();
    let heard = said(&out);
    let phrase = twenty_four_words(&printout)
        .unwrap_or_else(|| panic!("no 24-word phrase in the printout.\n{heard}"));
    assert_eq!(the_vaults_line(&heard), None, "the card prints a host's line, which is no part of the words.\n{heard}");
    assert!(heard.contains("`kotton host file`"), "the card does not say what saves where the host is.\n{heard}");
    // Where the words are used: the host file, kept apart from them.
    let file = the_host_file(&cli, &env.base_dir, None);
    let line = std::fs::read_to_string(&file).unwrap().trim().to_string();
    assert!(
        !heard.lines().any(|l| l.trim().starts_with("kotton ")),
        "the card spells a command line to type.\n{heard}"
    );
    // The name, as the card says it. The fixture's `USER` is not used past this
    // point on the new device.
    let name = the_name_on_the_card(&heard)
        .unwrap_or_else(|| panic!("the card does not say whose recovery it is.\n{heard}"));

    if door == Door::Held {
        recover_where_it_is_held(&env, &cli, &name, &phrase, &line, NOTE).await;
        return;
    }

    // Everything of the person's is gone. From here on, the only things that cross
    // are the name and the words, read out of the text above, and the host file's line.
    drop(alice);
    drop(env);

    // ── A device that has never held this identity ───────────────────────────
    let mut fresh = TestEnv::spawn_cli_reachable().await;
    let new_cli = Cli::for_env(&fresh);
    if let Some(other) = someone_else {
        fresh
            .client
            .create_user(other, TEST_PASSPHRASE)
            .await
            .expect("create the identity the device already holds");
        let token = fresh.client.session_token.clone().expect("create_user bound a session");
        new_cli.seed_session(other, &token);
        let out = new_cli.run(&["id", "use", other]);
        assert!(out.status.success(), "`kotton id use {other}` failed.\n{}", said(&out));
    }

    let mut holds = PinValue::Whole;
    match door {
        Door::OneShot => {
            // Words that prove nothing are refused, and the machine holds nothing of
            // the name — so the recovery that follows runs on it as found.
            if someone_else.is_none() {
                let refused = new_cli.run_on_a_terminal(
                    &["id", "recover"],
                    &[NOT_THEIRS, &line, NEW_PASSPHRASE, NEW_PASSPHRASE],
                );
                assert!(!refused.ok, "words that prove nothing recovered.\n{refused}");
                assert!(
                    refused.transcript.contains("nothing was changed"),
                    "the refusal does not say the machine was left as it was.\n{refused}"
                );
                let out = new_cli.run(&["id", "list"]);
                assert!(
                    out.status.success() && !said(&out).contains(&name),
                    "a refused recovery left '{name}' on the machine.\n{}",
                    said(&out)
                );
                // No session is cached for the name: a recovery makes no claim.
                let cached = crate::common::cli::session_file(&fresh.base_dir, &name);
                assert!(
                    !cached.exists(),
                    "a refused recovery left a session cached at {}",
                    cached.display()
                );
                assert!(
                    every_drive_row_of(&fresh.daemon, &name).await.is_empty(),
                    "a refused recovery recorded a drive"
                );
            }

            // The recovery: the words, the line, then a
            // passphrase and its confirmation, all asked before anything is sent.
            // Where someone else is here, the line is given as the path of a file that holds it.
            let (name, phrase, line) = (name.as_str(), phrase.as_str(), line.as_str());
            let line_file = fresh.base_dir.join("host-line.txt");
            std::fs::write(&line_file, format!("\n{line}\n")).expect("write the line's file");
            let line_file = line_file.to_str().expect("a test's path is text");
            let (args, answers): (Vec<&str>, Vec<&str>) = match someone_else {
                None => (vec!["id", "recover"], vec![phrase, line, NEW_PASSPHRASE, NEW_PASSPHRASE, ""]),
                Some(_) => (vec!["id", "recover", name], vec![phrase, line_file, NEW_PASSPHRASE, NEW_PASSPHRASE, "when needed"]),
            };
            holds = if someone_else.is_none() { PinValue::Whole } else { PinValue::OnDemand };
            let recovered = new_cli.run_on_a_terminal(&args, &answers);
            assert!(recovered.ok, "recovery failed on a device given only the printout.\n{recovered}");
            assert!(
                !recovered.transcript.contains(phrase) && !recovered.transcript.contains(NEW_PASSPHRASE),
                "the terminal showed the words or the passphrase: they were not read at a hidden prompt.\n{recovered}"
            );
            assert!(
                recovered.transcript.contains(&format!("'{name}' is yours on this machine again")),
                "the recovery did not end on the line that says so.\n{recovered}"
            );
            // The identity this machine acts as is the one recovered.
            let out = new_cli.run(&["whoami"]);
            assert!(
                String::from_utf8_lossy(&out.stdout).contains(&format!("you are acting as: {name}")),
                "the recovered identity is not the one this machine acts as.\n{}",
                said(&out)
            );
            // The vault the line names is a vault the person keeps drives on here, as
            // `id recover` added it; and the recovery's own pass read its listing, so
            // `personal` is back on this device, found at that vault.
            assert_eq!(
                vault_rows_of(&fresh.daemon, name).await,
                the_lines_vault(line, name, "vault"),
                "`kotton id recover` did not record the line's vault as the person's"
            );
            assert_eq!(
                made_drives_of(&fresh.daemon, name).await,
                personal_at_the_lines_vault(line, name, "vault"),
                "the recovered device did not find '{FIRST_DRIVE_NAME}' at the line's vault"
            );
        }
        Door::AddedByHand => {
            assert!(someone_else.is_none(), "the by-hand door is driven on a device that held no identity");
            // The claim, then the line's vault by address and key alone.
            let login = new_cli.run_on_a_terminal(&["id", "login", &name], &[&phrase]);
            assert!(login.ok, "`kotton id login` refused the phrase on a fresh device.\n{login}");
            let parsed = kotton_wire::line::InstanceLine::parse(&line).expect("the card's line parses");
            let did = kotton_crypto::DidKeyMethod::from_public_key_bytes(&parsed.key)
                .expect("the line's key")
                .to_string();
            let key = hex::encode(parsed.key);
            // Under a label of the person's own, `home`, so the drive below is seen to
            // be reached through this row and not through one the recovery added.
            let out = new_cli.run(&["peer", "--user", &name, "add", "home", &did, &key, &parsed.hint()]);
            assert!(out.status.success(), "`kotton peer add` of the line's vault failed.\n{}", said(&out));
            assert!(
                every_drive_row_of(&fresh.daemon, &name).await.is_empty(),
                "a plain `peer add` recorded a drive"
            );
            // The claim stays: the recovery removes it, and every row under the name
            // but the one under the line's key, which is this one.

            // Words that prove nothing: refused, and the vault is still no drive.
            let refused = new_cli.run_on_a_terminal(
                &["id", "recover", &name],
                &[NOT_THEIRS, &line, NEW_PASSPHRASE, NEW_PASSPHRASE],
            );
            assert!(!refused.ok, "words that prove nothing recovered.\n{refused}");
            assert!(
                every_drive_row_of(&fresh.daemon, &name).await.is_empty(),
                "a refused recovery made the vault a drive.\n{refused}"
            );

            // The words: the vault, already paired, becomes the person's drive.
            let recovered = new_cli.run_on_a_terminal(
                &["id", "recover", &name],
                &[&phrase, &line, NEW_PASSPHRASE, NEW_PASSPHRASE, ""],
            );
            assert!(recovered.ok, "recovery failed on a device that added its vault by hand.\n{recovered}");
            // The vault paired by hand is the person's vault, and the recovery's pass
            // found `personal` there, reached through the row the person added, the one
            // row under the line's key the recovery keeps.
            assert_eq!(
                vault_rows_of(&fresh.daemon, &name).await,
                the_lines_vault(&line, &name, "home"),
                "`kotton id recover` did not record the vault paired by hand as the person's"
            );
            assert_eq!(
                made_drives_of(&fresh.daemon, &name).await,
                personal_at_the_lines_vault(&line, &name, "home"),
                "the recovered device did not find '{FIRST_DRIVE_NAME}' at the vault paired \
                 by hand"
            );
        }
        Door::Repl => {
            assert!(someone_else.is_none(), "the REPL door is driven on a device that held no identity");
            // The claim, by hand; nothing else. The vault is the REPL's `id recover`'s
            // to add, from the line.
            let login = new_cli.run_on_a_terminal(&["id", "login", &name], &[&phrase]);
            assert!(login.ok, "`kotton id login` refused the phrase on a fresh device.\n{login}");
            assert!(
                every_drive_row_of(&fresh.daemon, &name).await.is_empty(),
                "the claim recorded a drive"
            );

            let typed = "id recover".to_string();
            let session = new_cli.run_on_a_terminal(
                &[],
                &[&typed, &phrase, &line, NEW_PASSPHRASE, NEW_PASSPHRASE, "", "sync", "cat notes.txt", "exit"],
            );
            assert!(session.ok, "the REPL did not exit cleanly.\n{session}");
            // The vault the line names is the person's vault here, as the one-shot
            // records it: the REPL's door no longer leaves it a row with no posture.
            // The `sync` typed after it read the vault's listing, so `personal` is back.
            assert_eq!(
                vault_rows_of(&fresh.daemon, &name).await,
                the_lines_vault(&line, &name, "vault"),
                "the REPL's `id recover` did not record the line's vault as the \
                 person's.\n{session}"
            );
            assert_eq!(
                made_drives_of(&fresh.daemon, &name).await,
                personal_at_the_lines_vault(&line, &name, "vault"),
                "the recovered device did not find '{FIRST_DRIVE_NAME}' at the line's \
                 vault.\n{session}"
            );
            assert!(
                !session.transcript.contains(phrase.as_str()) && !session.transcript.contains(NEW_PASSPHRASE),
                "the terminal showed the phrase or the passphrase.\n{session}"
            );
            assert!(
                session.transcript.contains(std::str::from_utf8(NOTE).expect("the note is text")),
                "the REPL did not read the person's file back on the session it recovered on.\n{session}"
            );
            let history_path = fresh.base_dir.join("users").join(&name).join("history");
            let history = std::fs::read_to_string(&history_path).unwrap_or_else(|e| {
                panic!("no REPL history at {}: {e}\n{session}", history_path.display())
            });
            assert!(history.contains(&typed), "history missed the verb:\n{history}");
            assert!(!history.contains(phrase.as_str()), "the phrase is in the REPL's history:\n{history}");
            assert!(!history.contains(NEW_PASSPHRASE), "the passphrase is in the REPL's history:\n{history}");
            assert!(
                twenty_four_words(&history).is_none(),
                "a phrase-shaped line is in the REPL's history:\n{history}"
            );
        }
        Door::Held => unreachable!("the held door recovers before the person's device is dropped"),
    }

    // And what came back is the person's data, not merely a successful exit. For the
    // one command no further sync is typed: it synced. The read is the library's, on
    // the session the recovery cached, so this stands on what the processes above
    // produced and nothing else.
    let token = std::fs::read_to_string(crate::common::cli::session_file(&fresh.base_dir, &name))
        .expect("the recovery cached a session on the recovered device");
    let mut cold = connect_when_ready(&fresh.endpoint, "the recovered device").await;
    cold.authenticate(token.trim()).await.expect("present that session");
    // The last question was how this device holds the drive, and the answer is what it says it does.
    let drives = cold.status(&name).await.expect("status").drives;
    let personal = drives.iter().find(|drive| drive.name == FIRST_DRIVE_NAME).expect("the drive is listed");
    assert_eq!(personal.keeps, Some(holds));
    let got = cold.read_file(&name, "notes.txt").await.expect("read the file back");
    assert_eq!(got.as_slice(), NOTE, "the file came back changed");

    // And the identity the device already held was not handed the vault.
    if let Some(other) = someone_else {
        let out = new_cli.run(&["peer", "--user", other, "list"]);
        assert!(out.status.success(), "`kotton peer --user {other} list` failed.\n{}", said(&out));
        assert!(
            !said(&out).contains("vault"),
            "the recovery added the vault to `{other}`'s peers.\n{}",
            said(&out)
        );
    }
    drop(vault);
}

/// **`kotton device reset` starts this device fresh, and refuses until it is told
/// twice.** `TASK-a-device-has-no-verb-to-start-fresh`, `DEC-0069` §6.
///
/// The one `device` subcommand that is not the REPL's, so this is the only place
/// it can be tested the way it is used: as a process, against a base directory,
/// with **no daemon running** — which is both the state it is built for and the
/// state it insists on.
///
/// The listing names every identity found on disk, the refusal without `--yes`
/// leaves the tree untouched, and `--yes` removes it. Nothing a device keeps is
/// outside that directory.
#[tokio::test]
async fn device_reset_lists_what_it_will_delete_and_refuses_until_told_twice() {
    let tmp = tempfile::tempdir().expect("a base dir to reset");
    let base = tmp.path();
    for id in ["alice", "bob"] {
        std::fs::create_dir_all(base.join("users").join(id)).expect("create an identity dir");
        std::fs::write(base.join("users").join(id).join("config.toml"), b"x=1")
            .expect("something inside it");
    }
    std::fs::create_dir_all(base.join("system")).expect("create system dir");
    std::fs::write(base.join("system").join("users.json"), b"{}").expect("write the registry");

    let cli = Cli::for_base(base);

    // Refuses, and says what it would take with it.
    let out = cli.run(&["device", "reset"]);
    assert!(
        !out.status.success(),
        "`device reset` without --yes must refuse.\n{}",
        said(&out)
    );
    let listing = String::from_utf8_lossy(&out.stdout).to_string();
    for id in ["alice", "bob"] {
        assert!(
            listing.contains(id),
            "the listing does not name the identity `{id}` it would delete.\n{}",
            said(&out)
        );
    }
    assert!(
        base.join("users").join("alice").exists(),
        "a refused reset deleted something.\n{}",
        said(&out)
    );

    // Told twice, it goes.
    let out = cli.run(&["device", "reset", "--yes"]);
    assert!(out.status.success(), "`device reset --yes` failed.\n{}", said(&out));
    assert!(
        !base.exists(),
        "the base directory survived `device reset --yes`.\n{}",
        said(&out)
    );
}

/// A base directory that is not there is not an error.
///
/// The second run of a reset, and the first run on a machine that has never
/// started Kotton, are the same state — and neither is a failure. A non-zero exit
/// here would make `device reset --yes` unusable in a script that does not
/// already know the answer.
#[tokio::test]
async fn device_reset_on_a_device_with_nothing_on_it_succeeds() {
    let tmp = tempfile::tempdir().expect("a parent for the missing base dir");
    let base = tmp.path().join("never-used");
    let cli = Cli::for_base(&base);

    let out = cli.run(&["device", "reset", "--yes"]);
    assert!(
        out.status.success(),
        "resetting a device with no Kotton directory must succeed.\n{}",
        said(&out)
    );
}

/// `kotton id recover` on the device that set recovery up, which still holds `name`,
/// her session and the vault the line names. Words that prove nothing first, then
/// the words. See `a_device_that_holds_the_identity_recovers_it_and_a_refusal_takes_back_nothing`.
async fn recover_where_it_is_held(env: &TestEnv, cli: &Cli, name: &str, phrase: &str, line: &str, note: &[u8]) {
    use crate::common::connect_when_ready;

    let cached = crate::common::cli::session_file(&env.base_dir, name);
    let reads_the_note = |why: &'static str| async move {
        let token = std::fs::read_to_string(crate::common::cli::session_file(&env.base_dir, name))
            .unwrap_or_else(|e| panic!("{why}: no session is cached for '{name}': {e}"));
        let mut conn = connect_when_ready(&env.endpoint, "the device that holds the identity").await;
        conn.authenticate(token.trim()).await.unwrap_or_else(|e| panic!("{why}: the cached session: {e}"));
        let got = conn.read_file(name, "notes.txt").await.unwrap_or_else(|e| panic!("{why}: read the note: {e}"));
        assert_eq!(got.as_slice(), note, "{why}: the note came back changed");
    };

    // The line is read again here with nothing made: `peer show` prints it first.
    let out = cli.run(&["peer", "--user", name, "show", "vault"]);
    assert!(
        out.status.success() && said(&out).contains(line),
        "`kotton peer --user {name} show vault` does not print the card's line.\nthe line: {line}\n{}",
        said(&out)
    );

    // The vault this device enrolled, and `personal` made there, which the `sync`
    // above read back from the vault's listing.
    let vaults_before = vault_rows_of(&env.daemon, name).await;
    let made_before = made_drives_of(&env.daemon, name).await;
    assert_eq!(vaults_before, the_lines_vault(line, name, "vault"), "before the refusal");
    let personal = personal_at_the_lines_vault(line, name, "vault");
    assert_eq!(made_before, personal, "before the refusal");

    // Words that prove nothing, checked against the log this device holds.
    let refused = cli.run_on_a_terminal(&["id", "recover", name], &[NOT_THEIRS, line, NEW_PASSPHRASE, NEW_PASSPHRASE]);
    assert!(!refused.ok, "words that prove nothing recovered a held identity.\n{refused}");
    let out = cli.run(&["id", "list"]);
    assert!(
        out.status.success() && said(&out).contains(name),
        "a refused recovery took '{name}' off a device that held it.\n{}",
        said(&out)
    );
    assert!(cached.exists(), "a refused recovery took back the session '{name}' had before it.\n{refused}");
    reads_the_note("after the refusal").await;
    // The vault this device enrolled, and the drives made there, as the refusal found
    // them.
    let (vaults_after, made_after) =
        (vault_rows_of(&env.daemon, name).await, made_drives_of(&env.daemon, name).await);
    assert_eq!(vaults_after, vaults_before, "the vault's row, after the refusal");
    assert_eq!(made_after, made_before, "the made drives, after the refusal");

    // The words.
    let recovered = cli.run_on_a_terminal(&["id", "recover"], &[phrase, line, NEW_PASSPHRASE, NEW_PASSPHRASE]);
    assert!(recovered.ok, "recovery failed on the device that holds the identity.\n{recovered}");
    assert!(
        !recovered.transcript.contains(phrase) && !recovered.transcript.contains(NEW_PASSPHRASE),
        "the terminal showed the words or the passphrase.\n{recovered}"
    );
    assert!(
        recovered.transcript.contains(&format!("'{name}' is yours on this machine again")),
        "the recovery did not end on the line that says so.\n{recovered}"
    );
    // Everything was here already, so nothing came back, and that is what it says.
    assert!(
        recovered.transcript.contains("nothing came back") && recovered.transcript.contains("held the identity already"),
        "a recovery where the identity was held does not say why nothing came back.\n{recovered}"
    );
    let out = cli.run(&["whoami"]);
    assert!(
        String::from_utf8_lossy(&out.stdout).contains(&format!("you are acting as: {name}")),
        "the recovered identity is not the one this device acts as.\n{}",
        said(&out)
    );
    // The vault was paired where the line says, so nothing was added beside it.
    let out = cli.run(&["peer", "--user", name, "list"]);
    assert!(
        out.status.success() && !said(&out).contains("vault-"),
        "the recovery paired the vault a second time.\n{}",
        said(&out)
    );
    let vaults = vault_rows_of(&env.daemon, name).await;
    assert_eq!(vaults, the_lines_vault(line, name, "vault"), "after the recovery");
    assert_eq!(made_drives_of(&env.daemon, name).await, personal, "after the recovery");
    reads_the_note("after the recovery").await;
}


// ── Every set of words a person made ─────────────────────────────────────────

/// What `alice` keeps: a line of text, bytes that are no text, and a file in a folder.
fn her_things() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("notes.txt", b"the whole of what alice owns".to_vec()),
        ("photo.bin", (0..200_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8).collect()),
        ("papers/plan.md", b"# plan\n\nkeep it\n".to_vec()),
    ]
}

/// What `kotton id add-recovery` printed, one set of words, and what is given beside them: the line
/// of the host the person's drives are on, as `kotton host file` wrote it then, or a host file's path.
#[derive(Clone)]
pub(crate) struct Words {
    pub(crate) phrase: String,
    pub(crate) line: String,
}

/// A machine a `kotton` process runs on, holding `alice` or about to.
pub(crate) struct Machine {
    pub(crate) env: TestEnv,
    pub(crate) cli: Cli,
}

impl Machine {
    /// A machine that has never held an identity.
    pub(crate) async fn clean() -> Self {
        let env = TestEnv::spawn_cli_reachable().await;
        let cli = Cli::for_env(&env);
        Self { env, cli }
    }

    /// `kotton id add-recovery`, read off the printout, and the line in the host file this machine
    /// writes.
    pub(crate) fn adds_words(&self) -> Words {
        let out = self.cli.run(&["id", "add-recovery", USER]);
        assert!(out.status.success(), "`kotton id add-recovery` failed.\n{}", said(&out));
        let printout = String::from_utf8_lossy(&out.stdout).to_string();
        Words {
            phrase: twenty_four_words(&printout).unwrap_or_else(|| panic!("no words were printed.\n{}", said(&out))),
            line: std::fs::read_to_string(the_host_file(&self.cli, &self.env.base_dir, None)).unwrap().trim().to_string(),
        }
    }

    /// The host file `kotton host file` writes on this machine, of `host` or of the one the
    /// person's drives are on: where it is.
    pub(crate) fn writes_host_file(&self, host: Option<&str>) -> std::path::PathBuf {
        the_host_file(&self.cli, &self.env.base_dir, host)
    }

    /// `kotton id recover`, at a terminal, given `words` and their line, and Enter at its last
    /// question: this device keeps all of the drive.
    pub(crate) fn recovers_with(&self, words: &Words) -> crate::common::cli::Session {
        self.cli.run_on_a_terminal(
            &["id", "recover"],
            &[&words.phrase, &words.line, NEW_PASSPHRASE, NEW_PASSPHRASE, ""],
        )
    }

    /// [`Self::recovers_with`], where how the device holds the drive is not asked: words that are
    /// refused, and a device the drive is added on.
    fn is_given(&self, words: &Words) -> crate::common::cli::Session {
        self.cli.run_on_a_terminal(
            &["id", "recover"],
            &[&words.phrase, &words.line, NEW_PASSPHRASE, NEW_PASSPHRASE],
        )
    }

    /// Every one of [`her_things`], read back here on the session the recovery cached and
    /// compared byte for byte; `recovered`, which brought them, does not say nothing came back.
    pub(crate) async fn holds_her_things(&self, case: &str, recovered: &crate::common::cli::Session) {
        assert!(
            !recovered.transcript.contains("nothing came back"),
            "{case}: a recovery that brought her things says that nothing came back.\n{recovered}"
        );
        self.reads_her_things(case).await;
    }

    /// Every one of [`her_things`], read here on the session cached here and compared byte for
    /// byte; answers the connection they were read on.
    pub(crate) async fn reads_her_things(&self, case: &str) -> kotton::KottonClient {
        let token = std::fs::read_to_string(crate::common::cli::session_file(&self.env.base_dir, USER))
            .unwrap_or_else(|e| panic!("{case}: no session is cached: {e}"));
        let mut conn = crate::common::connect_when_ready(&self.env.endpoint, "alice's machine").await;
        conn.authenticate(token.trim()).await.unwrap_or_else(|e| panic!("{case}: the cached session: {e}"));
        for (name, bytes) in her_things() {
            let got = conn.read_file(USER, name).await.unwrap_or_else(|e| panic!("{case}: read {name}: {e}"));
            assert!(got == bytes, "{case}: {name} came back changed");
        }
        conn
    }
}

/// `alice`'s machine, holding [`her_things`], and a vault she enrolled; `synced`, whether
/// `kotton sync` has sent it anything.
pub(crate) async fn alice_and_her_vault(synced: bool) -> (Machine, crate::vault::RunningVault) {
    alice_and_her_vault_on(TestEnv::spawn_cli_reachable().await, synced).await
}

/// [`alice_and_her_vault`], her machine being `env`.
pub(crate) async fn alice_and_her_vault_on(env: TestEnv, synced: bool) -> (Machine, crate::vault::RunningVault) {
    let (env, cli) = ready_on(env).await;
    let vault = crate::vault::spawn_vault("the vault").await;
    let token = env.client.session_token.clone().expect("create_user bound a session");
    let mut alice = crate::common::connect_when_ready(&env.endpoint, "alice's device").await;
    alice.authenticate(&token).await.expect("present the session");
    let (mut alice, _) = crate::vault::enrol_vault(alice, &vault, USER, "vault").await;
    for (name, bytes) in her_things() {
        alice.write_file(USER, name, &bytes).await.unwrap_or_else(|e| panic!("write {name}: {e}"));
    }
    if synced {
        let out = cli.run(&["sync", "--user", USER]);
        assert!(out.status.success(), "`kotton sync` failed.\n{}", said(&out));
    }
    (Machine { env, cli }, vault)
}

/// `made` sets of words made on one identity, and each tried alone: for each set, a person,
/// a vault and a clean machine of its own, so no set is tried after another's recovery. Each
/// brings back every file, and the person is told how many other sets that recovery retired.
async fn each_set_alone_recovers(made: usize) {
    for tried in 0..made {
        let case = format!("set {} of {made}", tried + 1);
        let (hers, _vault) = alice_and_her_vault(true).await;
        let sets: Vec<Words> = (0..made).map(|_| hers.adds_words()).collect();
        drop(hers);

        let clean = Machine::clean().await;
        let recovered = clean.recovers_with(&sets[tried]);
        assert!(recovered.ok, "{case} did not recover.\n{recovered}");
        clean.holds_her_things(&case, &recovered).await;
        assert!(
            recovered.transcript.contains(&format!("{} other set", made - 1)),
            "{case}: the person is not told how many sets this recovery retired.\n{recovered}"
        );

        // What it says is so: a set it retired is refused after it.
        let retired = &sets[(tried + 1) % made];
        let refused = Machine::clean().await.is_given(retired);
        assert!(!refused.ok, "{case}: a set the recovery retired still recovers.\n{refused}");
    }
}

/// **Each of two sets of words recovers the identity alone, with every file.**
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_of_two_sets_of_words_recovers_on_a_clean_machine() {
    each_set_alone_recovers(2).await;
}

/// **Each of three sets of words recovers the identity alone, with every file.** Three is
/// the first count at which a member's proof is not one sibling.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_of_three_sets_of_words_recovers_on_a_clean_machine() {
    each_set_alone_recovers(3).await;
}

/// **After a recovery, words made then recover the identity, and so do the words it was made
/// with.** The first words recover once; on the machine they recovered, a second set is made.
/// Each of the two is then tried alone on a clean machine, each from a history of its own, and
/// brings back every file; and the set that made that second recovery makes a third.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn words_made_after_a_recovery_recover_and_so_do_the_words_it_was_made_with() {
    for (case, newer) in [("the words made after a recovery", true), ("the words that recovery was made with", false)] {
        let (hers, _vault) = alice_and_her_vault(true).await;
        let first = hers.adds_words();
        drop(hers);

        let second_machine = Machine::clean().await;
        let recovered = second_machine.recovers_with(&first);
        assert!(recovered.ok, "{case}: the premise, the first recovery.\n{recovered}");
        assert!(
            !recovered.transcript.contains("other set"),
            "{case}: the only words there are retired none.\n{recovered}"
        );
        let after = second_machine.adds_words();
        drop(second_machine);

        let words = if newer { &after } else { &first };
        let third_machine = Machine::clean().await;
        let again = third_machine.recovers_with(words);
        assert!(again.ok, "{case} did not recover.\n{again}");
        third_machine.holds_her_things(case, &again).await;
        drop(third_machine);

        let fourth_machine = Machine::clean().await;
        let once_more = fourth_machine.recovers_with(words);
        assert!(once_more.ok, "{case} did not recover a second time.\n{once_more}");
        fourth_machine.holds_her_things(case, &once_more).await;
    }
}

/// Which of `sets` the vault answers for `alice`: each named by whether a claim by its first
/// rung, the one a clean machine makes, is answered for her, and whether the copy the vault
/// keeps opens under it.
pub(crate) fn answered_by(vault: &crate::vault::RunningVault, sets: &[&Words]) -> Vec<(bool, bool)> {
    sets.iter()
        .map(|words| {
            let seed = kotton_crypto::try_mnemonic_to_seed32(&words.phrase).expect("the words are a phrase");
            let first = kotton_crypto::kel_verify::kel_recovery_pubkey(&kotton_crypto::kdf::derive_kel_recovery_key(&seed, 0));
            let copy = kotton_identity::provisioning::read_recovery_bundle(&vault.base_path, USER, &seed);
            (vault.vault.runtime().node_admission().authority(&first).is_some(), copy.expect("the vault's copy reads").is_some())
        })
        .collect()
}

pub(crate) const IN_FORCE: (bool, bool) = (true, true);
const NOT_IN_FORCE: (bool, bool) = (false, false);

/// A clean machine given `words` that are not in force is refused by the vault itself: it is
/// served no key history to hold the words against.
async fn is_served_nothing(case: &str, words: &Words) {
    let refused = Machine::clean().await.is_given(words);
    assert!(!refused.ok, "{case}: words that are not in force recovered.\n{refused}");
    assert!(
        !refused.transcript.contains("is not an authority for the identity"),
        "{case}: the vault served the key history to words that are not in force.\n{refused}"
    );
}

/// **A vault answers words in force, and keeps the copies sealed under them alone.** Alice has
/// two sets of words. She recovers with the first seven times, each on a clean machine: on its
/// first rung, on its second, and on to its seventh, and her things come back on the first, the
/// second and the seventh. After each, the vault answers the first set by its first rung and
/// its copy opens under it; the second set it does not answer, and nothing it keeps opens
/// under it. Two sets made after that are answered beside the first. The last of them recovers,
/// and the first and the third, which the key log committed before it, are answered still.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_vault_answers_words_in_force_however_many_recoveries_they_have_made() {
    let (hers, vault) = alice_and_her_vault(true).await;
    let (first, second) = (hers.adds_words(), hers.adds_words());
    assert_eq!(answered_by(&vault, &[&first, &second]), [IN_FORCE; 2], "the premise");
    drop(hers);

    let mut stands_on = None;
    for rung in 0..=6 {
        drop(stands_on.take());
        let clean = Machine::clean().await;
        let case = format!("the first set, on rung {rung}");
        let recovered = clean.recovers_with(&first);
        assert!(recovered.ok, "{case} did not recover.\n{recovered}");
        assert_eq!(answered_by(&vault, &[&first, &second]), [IN_FORCE, NOT_IN_FORCE], "after {case}");
        if [0, 1, 6].contains(&rung) {
            clean.holds_her_things(&case, &recovered).await;
        }
        if rung == 0 {
            is_served_nothing("the second set, after the first recovered", &second).await;
        }
        stands_on = Some(clean);
    }

    let hers = stands_on.expect("the machine she recovered on last");
    let (third, fourth) = (hers.adds_words(), hers.adds_words());
    drop(hers);
    assert_eq!(
        answered_by(&vault, &[&first, &second, &third, &fourth]),
        [IN_FORCE, NOT_IN_FORCE, IN_FORCE, IN_FORCE],
        "with two sets made after the recoveries"
    );
    let clean = Machine::clean().await;
    let recovered = clean.recovers_with(&fourth);
    assert!(recovered.ok, "the last set did not recover.\n{recovered}");
    clean.holds_her_things("the last set", &recovered).await;
    assert_eq!(
        answered_by(&vault, &[&first, &second, &third, &fourth]),
        [IN_FORCE, NOT_IN_FORCE, IN_FORCE, IN_FORCE],
        "after the last set recovered"
    );
}

/// **What an earlier machine delivers brings back no words a recovery retired.** Alice has two
/// sets of words and recovers with the first on a clean machine. Her earlier machine, which
/// the vault still pairs, then hands the vault the copies and the log it holds, both from
/// before the recovery. The second set is not answered after it and opens nothing at the
/// vault, and the first is answered and opens its copy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_earlier_machines_delivery_brings_back_no_retired_words_at_the_vault() {
    let (hers, vault) = alice_and_her_vault(true).await;
    let (first, second) = (hers.adds_words(), hers.adds_words());
    let clean = Machine::clean().await;
    let recovered = clean.recovers_with(&first);
    assert!(recovered.ok, "the premise, the recovery.\n{recovered}");
    assert_eq!(answered_by(&vault, &[&first, &second]), [IN_FORCE, NOT_IN_FORCE], "the premise");

    let rt = hers.env.daemon.runtime();
    let bundle = kotton_identity::provisioning::read_recovery_bundle_raw(rt.base_dir(), USER).unwrap().expect("her copies");
    let kel = kotton_identity::kel_store::load_chain(rt.base_dir(), USER).unwrap();
    let nodes = kotton_peer::daemon::db::list_paired_nodes(&hers.env.daemon.machine_db(), USER).await.unwrap();
    let node = nodes.into_iter().find(|n| n.posture.as_deref() == Some("blind-storage")).expect("the vault is paired");
    let client = rt.dialer().connect(node, USER).await.expect("the vault admits it");
    let answer = client.send(&kotton::UserRequest::RecoveryStore { user_id: USER.to_string(), bundle, kel }).await;
    assert!(answer.is_ok(), "the vault did not answer: {answer:?}");
    assert_eq!(answered_by(&vault, &[&first, &second]), [IN_FORCE, NOT_IN_FORCE], "{answer:?}");
}

/// **After `kotton id rotate` the vault answers the words it was made with and the words the
/// key log committed before them, and no others.** Alice has three sets of words and rotates
/// her key with the second; the vault is told as the command runs, with no sync after it. The
/// vault and her own machine then keep a copy under the first and the second, and none under
/// the third. The second set recovers on a clean machine, with her things.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_a_rotation_the_vault_answers_the_words_it_was_made_with_and_those_before() {
    let (hers, vault) = alice_and_her_vault(true).await;
    let (first, second, third) = (hers.adds_words(), hers.adds_words(), hers.adds_words());
    let rotated = hers.cli.run_on_a_terminal(&["id", "rotate", USER], &[&second.phrase, TEST_PASSPHRASE]);
    assert!(rotated.ok, "`kotton id rotate` failed.\n{rotated}");
    assert_eq!(answered_by(&vault, &[&first, &second, &third]), [IN_FORCE, IN_FORCE, NOT_IN_FORCE]);
    let own = hers.env.daemon.runtime();
    let copies = [&first, &second, &third].map(|words| {
        let seed = kotton_crypto::try_mnemonic_to_seed32(&words.phrase).unwrap();
        kotton_identity::provisioning::read_recovery_bundle(own.base_dir(), USER, &seed).unwrap().is_some()
    });
    assert_eq!(copies, [true, true, false], "the copies her own machine keeps");
    drop((own, hers));

    is_served_nothing("the third set, after the rotation", &third).await;
    let clean = Machine::clean().await;
    let recovered = clean.recovers_with(&second);
    assert!(recovered.ok, "the words of the rotation did not recover.\n{recovered}");
    clean.holds_her_things("the words of the rotation", &recovered).await;
}

/// **After a drive moves, the words made before the move and the line printed after it recover
/// everything.** Alice makes her words with two vaults enrolled, then moves `personal`, where her
/// things live, to the second. `kotton drive move` prints the line of the vault the drive is kept
/// at now and says nothing of paper, and `kotton drive list` prints the same line again, with no
/// new words. Her machine is then gone, and so is the vault she left. A clean machine given the
/// words and that line brings back every file.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_a_drive_moves_the_words_made_before_and_the_line_printed_after_recover() {
    let (hers, first) = alice_and_her_vault(true).await;
    let second = crate::vault::spawn_vault("the second vault").await;
    let token = hers.env.client.session_token.clone().expect("create_user bound a session");
    let mut alice = crate::common::connect_when_ready(&hers.env.endpoint, "alice's device").await;
    alice.authenticate(&token).await.expect("present the session");
    let (alice, second_id) = crate::vault::enrol_vault(alice, &second, USER, "vault-2").await;
    drop(alice);
    let words = hers.adds_words();
    assert_ne!(words.line, second_id.line(), "the premise: the line on the paper is the first vault's");

    let run = |args: &[&str]| {
        let out = hers.cli.run(&[&["drive", "--user", USER], args].concat());
        assert!(out.status.success(), "`kotton drive {}` failed.\n{}", args.join(" "), said(&out));
        out
    };
    let before = run(&["list"]);
    assert_eq!(the_vaults_line(&String::from_utf8_lossy(&before.stdout)), Some(words.line.clone()), "{}", said(&before));

    let moved = run(&["move", FIRST_DRIVE_NAME, "--to", "vault-2"]);
    let new_line = the_vaults_line(&String::from_utf8_lossy(&moved.stdout));
    assert_eq!(new_line, Some(second_id.line()), "the move did not print the new line.\n{}", said(&moved));
    assert!(said(&moved).contains("is kept at 'vault-2' now.") && !said(&moved).contains("paper"), "{}", said(&moved));
    let listed = run(&["list"]);
    let printed: Vec<String> = String::from_utf8_lossy(&listed.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("kotton-instance:vault:"))
        .map(str::to_string)
        .collect();
    assert_eq!(printed, [second_id.line()], "the current line, and no other.\n{}", said(&listed));
    assert!(twenty_four_words(&said(&listed)).is_none(), "`drive list` made words.\n{}", said(&listed));
    drop(hers);
    first.stop().await;

    let clean = Machine::clean().await;
    let recovered = clean.recovers_with(&Words { phrase: words.phrase, line: printed[0].clone() });
    assert!(recovered.ok, "the words and the line printed after the move did not recover.\n{recovered}");
    clean.holds_her_things("after the move", &recovered).await;
}

/// Alice's machine and vault, her first words, and a second device that joined after them.
pub(crate) async fn alice_with_words_and_a_joined_device() -> (Machine, Machine, crate::vault::RunningVault, Words) {
    let (hers, vault) = alice_and_her_vault(true).await;
    let a = hers.adds_words();
    let joined = joins_from(&hers).await;
    (hers, joined, vault, a)
}

/// A second device that joins `alice` from her machine, in full.
pub(crate) async fn joins_from(hers: &Machine) -> Machine {
    joins_from_on(hers, TestEnv::spawn_cli_reachable().await).await
}

/// [`joins_from`], the second device being `env`.
pub(crate) async fn joins_from_on(hers: &Machine, env: TestEnv) -> Machine {
    let joined = Machine { cli: Cli::for_env(&env), env };
    let token = hers.env.client.session_token.clone().expect("create_user bound a session");
    let mut have = crate::common::connect_when_ready(&hers.env.endpoint, "alice's device").await;
    have.authenticate(&token).await.expect("present the session");
    let new = crate::common::connect_when_ready(&joined.env.endpoint, "the joining device").await;
    let full = kotton_schemas::membership::Posture::Full;
    let (_have, new, _) =
        crate::common::enroll_streamed_as(have, new, USER, "device-a", "device-b", full).await;
    joined.cli.seed_session(USER, new.session_token.as_deref().expect("the join issued a session"));
    joined
}

/// **A device that joined makes no words, and trying takes nothing from the words there are.**
/// A join hands the data keys and the log, and not the identity key, so `id add-recovery` on
/// the second device is refused and the vault answers the first words as before. Both devices
/// are then gone, and the first words bring every file back on a clean machine.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joined_device_makes_no_words_and_the_words_made_before_it_joined_recover() {
    let (hers, joined, vault, a) = alice_with_words_and_a_joined_device().await;
    let out = joined.cli.run(&["id", "add-recovery", USER]);
    println!("add-recovery on the joined device:\n{}", said(&out));
    assert!(!out.status.success(), "a joined device made words.\n{}", said(&out));
    let synced = joined.cli.run(&["sync", "--user", USER]);
    assert!(synced.status.success(), "the joined device's sync.\n{}", said(&synced));
    assert_eq!(answered_by(&vault, &[&a]), [IN_FORCE]);
    drop((hers, joined));

    let clean = Machine::clean().await;
    let recovered = clean.recovers_with(&a);
    assert!(recovered.ok, "the words made before the join did not recover.\n{recovered}");
    clean.holds_her_things("the words made before the join", &recovered).await;
}

/// What is at the root of alice's tree in `data` on `env`'s device, by name, and whether it is a folder.
async fn at_the_root(env: &TestEnv) -> Vec<(String, bool)> {
    let store = env.daemon.users().get(USER).expect("alice is resident");
    let mut listed: Vec<_> =
        store.list_children("/").await.expect("the root lists").into_iter().map(|c| (c.name, c.is_dir)).collect();
    listed.sort();
    listed
}

/// Each drive of `env`'s device's own that is alice's, with what is at its root.
async fn own_drives(env: &TestEnv) -> Vec<(String, Vec<(String, bool)>)> {
    let store = env.daemon.users().get(USER).expect("alice is resident");
    let mut held = Vec::new();
    for drive in store.own_drives().expect("they are open") {
        let tree = store.own_drive(&drive.id).expect("it is open");
        let mut listed: Vec<_> =
            tree.list_children("/").await.expect("the root lists").into_iter().map(|c| (c.name, c.is_dir)).collect();
        listed.sort();
        held.push((drive.name, listed));
    }
    held
}

/// **A new identity starts with one drive of its device's own, two empty folders in it, `Documents`
/// and `Photos`, and nothing in `data`; one the person deletes stays deleted, and no second drive is
/// made**: after the device is locked as a restart leaves it, and unlocked.
#[tokio::test]
async fn a_new_identity_has_one_drive_with_two_folders_and_a_deleted_one_does_not_return() {
    let (mut env, _cli) = ready().await;
    let folder = |name: &str| (name.to_string(), true);
    assert_eq!(own_drives(&env).await, [(STARTING_NAME.to_string(), vec![folder("Documents"), folder("Photos")])]);
    assert!(at_the_root(&env).await.is_empty(), "something is in `data`");
    let store = env.daemon.users().get(USER).expect("alice is resident");
    let id = store.own_drives().expect("they are open").remove(0).id;
    for name in ["Documents", "Photos"] {
        let inside = store.own_drive(&id).expect("open").list_children(name).await.expect("it lists");
        assert!(inside.is_empty(), "{name} is not empty");
    }

    store.own_drive(&id).expect("open").delete_dir("Documents").await.expect("the person deletes it");
    drop(store);
    for again in ["the first", "the second"] {
        env.lock_as_a_restart_would(USER).await;
        let opened = env.client.unlock_with_pin(USER, TEST_PASSPHRASE).await.expect("unlock");
        assert_eq!(opened, kotton::PinUnlock::Unlocked);
        assert_eq!(own_drives(&env).await, [(STARTING_NAME.to_string(), vec![folder("Photos")])], "after {again} unlock");
        assert!(at_the_root(&env).await.is_empty(), "after {again} unlock");
    }
}

/// **A device that joins an identity, or recovers it, makes one drive of its own and no folder**: the
/// drive is empty, and what is in `data` is what alice kept there. Her other things are there on both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_join_and_a_recovery_make_a_drive_and_no_folder() {
    let one_empty = [(STARTING_NAME.to_string(), Vec::new())];
    let (hers, _vault) = alice_and_her_vault(true).await;
    let theirs = at_the_root(&hers.env).await;
    assert_eq!(theirs, [("notes.txt".into(), false), ("papers".into(), true), ("photo.bin".into(), false)]);
    let words = hers.adds_words();

    let joined = joins_from(&hers).await;
    assert_eq!(own_drives(&joined.env).await, one_empty, "the joined device");
    let synced = joined.cli.run(&["sync", "--user", USER]);
    assert!(synced.status.success(), "the joined device's sync.\n{}", said(&synced));
    assert_eq!(at_the_root(&joined.env).await, theirs, "the joined device");
    drop((hers, joined));

    let clean = Machine::clean().await;
    let recovered = clean.recovers_with(&words);
    assert!(recovered.ok, "the words did not recover.\n{recovered}");
    clean.holds_her_things("a recovery", &recovered).await;
    assert_eq!(at_the_root(&clean.env).await, theirs, "the recovered device");
    assert_eq!(own_drives(&clean.env).await, one_empty, "the recovered device");
}

/// **The terminal ends by saying the drive the device made**, that it is one copy and how to rename
/// it: `kotton id create`, `kotton id join` and `kotton id recover` alike.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_terminal_says_the_drive_it_made() {
    let line = format!(
        "Made a drive called \"{STARTING_NAME}\" on this device. One copy. Rename it with: kotton drive rename \"{STARTING_NAME}\" <new>"
    );
    let ends_with_it = |verb: &str, terminal: &str| {
        let last = terminal.lines().rev().map(str::trim).find(|l| !l.is_empty()).unwrap_or_default();
        assert!(last.ends_with(&line), "`{verb}` ends otherwise: {last:?}\n{terminal}");
    };
    let env = TestEnv::spawn_cli_reachable().await;
    let created = Cli::for_env(&env).run_on_a_terminal(&["id", "create", USER], &[TEST_PASSPHRASE, TEST_PASSPHRASE]);
    assert!(created.ok, "{created}");
    ends_with_it("id create", &created.transcript);

    ends_with_it("id join", &crate::device_add_join::a_join_at_a_terminal().await);

    let (hers, _vault) = alice_and_her_vault(true).await;
    let words = hers.adds_words();
    drop(hers);
    let recovered = Machine::clean().await.recovers_with(&words);
    assert!(recovered.ok, "{recovered}");
    ends_with_it("id recover", &recovered.transcript);
}

/// **An app that ships opens on a device her words recovered**, in the real runner: it is given
/// what it asks by one grant recorded there, and reads her files: the drive was added there by her answer at the end of the recovery.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_app_that_ships_opens_on_a_recovered_device_and_reads_her_files() {
    const SHIPS: &str = "sh.kotton.test-files-probe";
    let (hers, _vault) = alice_and_her_vault(true).await;
    let words = hers.adds_words();
    drop(hers);

    let env = TestEnv::spawn_with_real_runner().await;
    let clean = Machine { cli: Cli::for_env(&env), env };
    let (manifest, wasm) = crate::joined_device::the_files_probe();
    let ships = clean.env.desk.with_file_name("apps").join(SHIPS);
    std::fs::create_dir_all(&ships).unwrap();
    std::fs::write(ships.join("manifest.toml"), manifest).unwrap();
    std::fs::write(ships.join("app.wasm"), wasm).unwrap();
    let recovered = clean.recovers_with(&words);
    assert!(recovered.ok, "the words did not recover.\n{recovered}");

    let mut alice = clean.reads_her_things("a recovery").await;
    alice.write_file(USER, "/Notebook/today.txt", b"a note").await.expect("she keeps a file");
    let read = crate::joined_device::read_by(&mut alice, SHIPS, &[("read", "today.txt")]).await.expect("it opens");
    assert_eq!(read[0]["bytes"], serde_json::json!(b"a note"), "{read:?}");
    let held = alice.app_grants(SHIPS).await.expect("what it holds");
    assert_eq!(held.envelopes.len(), 1, "one opening is one grant: {:?}", held.envelopes);
}

/// A joined device of alice's as a recovery finds it, for a case to compare: her key log, her
/// sealed copy and the device's registry as bytes, her recovery copies, the nodes she pairs
/// there and the drives recorded there.
async fn as_it_stands(joined: &Machine) -> (Vec<Option<Vec<u8>>>, Vec<PairedRow>, Vec<VaultRow>, Vec<MadeDrive>) {
    let base = &joined.env.base_dir;
    let hers = base.join("users").join(USER);
    let files = [
        hers.join("identity").join("kel.json"),
        hers.join(kotton_identity::provisioning::VAULT_FILE),
        kotton_identity::provisioning::recovery_bundle_path(base, USER),
        base.join("system").join("users.json"),
    ];
    (
        files.iter().map(|f| std::fs::read(f).ok()).collect(),
        paired_rows_of(joined).await,
        vault_rows_of(&joined.env.daemon, USER).await,
        made_drives_of(&joined.env.daemon, USER).await,
    )
}

/// A node a device pairs, by its key, its label, its posture and its addresses.
type PairedRow = (String, String, Option<String>, Vec<std::net::SocketAddr>);

async fn paired_rows_of(machine: &Machine) -> Vec<PairedRow> {
    kotton_peer::daemon::db::list_paired_nodes(&machine.env.daemon.machine_db(), USER)
        .await
        .unwrap()
        .into_iter()
        .map(|n| (hex::encode(n.public_key), n.id, n.posture, n.addresses))
        .collect()
}

/// **A joined device recovers on itself, and then does what the person's own device does.**
/// Alice's first machine is gone and the second, which joined it, holds her files, her drives
/// and her pairings. `kotton id recover` there with the words made before
/// it joined ends with the identity on it: her files read, the nodes and drives are the ones
/// it had, and `id add-recovery`, which it was refused before, makes a second set. What she
/// writes then reaches the vault. Each set, tried alone on a clean machine from a history of
/// its own, brings back every file, the new one among them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joined_device_recovers_with_her_words_and_both_sets_recover_after() {
    for with_b in [false, true] {
        let case = if with_b { "the words made on it after" } else { "the words made before it joined" };
        let (hers, joined, vault, a) = alice_with_words_and_a_joined_device().await;
        let synced = joined.cli.run(&["sync", "--user", USER]);
        assert!(synced.status.success(), "{case}: the joined device's sync.\n{}", said(&synced));
        let refused = joined.cli.run(&["id", "add-recovery", USER]);
        assert!(!refused.status.success(), "{case}: the premise, a joined device makes no words.\n{}", said(&refused));
        drop(hers);
        let (_, nodes, vaults, made) = as_it_stands(&joined).await;

        let here = joined.recovers_with(&a);
        assert!(here.ok, "{case}: the joined device did not recover.\n{here}");
        assert_eq!(paired_rows_of(&joined).await, nodes, "{case}: the nodes she pairs there");
        assert_eq!(vault_rows_of(&joined.env.daemon, USER).await, vaults, "{case}: the vaults recorded there");
        assert_eq!(made_drives_of(&joined.env.daemon, USER).await, made, "{case}: the drives recorded there");
        joined.reads_her_things(case).await.write_file(USER, "after.txt", b"written after").await.expect("write");

        let b = joined.adds_words();
        let synced = joined.cli.run(&["sync", "--user", USER]);
        assert!(synced.status.success(), "{case}: the sync after the recovery.\n{}", said(&synced));
        assert_eq!(answered_by(&vault, &[&a, &b]), [IN_FORCE; 2], "{case}");
        drop(joined);

        let clean = Machine::clean().await;
        let recovered = clean.recovers_with(if with_b { &b } else { &a });
        assert!(recovered.ok, "{case} did not recover.\n{recovered}");
        clean.holds_her_things(case, &recovered).await;
        let after = clean.reads_her_things(case).await.read_file(USER, "after.txt").await;
        assert_eq!(after.expect("read after.txt"), b"written after", "{case}");
    }
}

/// **A joined device whose key log is behind the vault's recovers with words made since.**
/// Alice makes a second set of words on her first machine after the second joined it, so the
/// second device's log commits only the first: it was locked meanwhile, and told nothing. With the second set it takes the vault's longer
/// log, whose beginning is its own, and recovers on it; both sets are answered after.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joined_device_behind_the_vaults_log_recovers_with_words_made_since() {
    let (hers, joined, vault, a) = alice_with_words_and_a_joined_device().await;
    joined.env.lock_as_a_restart_would(USER).await;
    let b = hers.adds_words();
    drop(hers);
    let log = |base: &std::path::Path| kotton_identity::kel_store::load_chain(base, USER).unwrap();
    let (held, served) = (log(&joined.env.base_dir), log(&vault.base_path));
    assert!(served.len() > held.len() && served.starts_with(&held), "the premise: the device is behind");

    let recovered = joined.recovers_with(&b);
    assert!(recovered.ok, "the words made since the join did not recover.\n{recovered}");
    let stands = log(&joined.env.base_dir);
    assert!(stands.starts_with(&served) && stands.len() == served.len() + 1, "the longer log and one rotation");
    assert_eq!(log(&vault.base_path), stands, "the vault stands on the recovery");
    joined.reads_her_things("behind the vault").await;
    assert_eq!(answered_by(&vault, &[&a, &b]), [IN_FORCE; 2]);
}

/// **A joined device whose key log is ahead of the vault's keeps it, and the vault catches up.**
/// Words are made on alice's first machine while the vault is told nothing, and a second device
/// joins with the longer log. The first set recovers there: the event the vault had not seen
/// stands in the device's log and in the vault's, under the rotation, and her things sync.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joined_device_ahead_of_the_vaults_log_keeps_it_and_the_vault_catches_up() {
    let (hers, vault) = alice_and_her_vault(true).await;
    let a = hers.adds_words();
    let runtime = hers.env.daemon.runtime();
    kotton_device::users::commands::add_recovery_phrase(runtime.base_dir(), runtime.secrets(), USER).await.unwrap();
    let joined = joins_from(&hers).await;
    drop((runtime, hers));
    let log = |base: &std::path::Path| kotton_identity::kel_store::load_chain(base, USER).unwrap();
    let (held, served) = (log(&joined.env.base_dir), log(&vault.base_path));
    assert!(held.len() > served.len() && held.starts_with(&served), "the premise: the device is ahead");

    let recovered = joined.recovers_with(&a);
    assert!(recovered.ok, "the joined device did not recover.\n{recovered}");
    let stands = log(&joined.env.base_dir);
    assert!(stands.starts_with(&held) && stands.len() == held.len() + 1, "the log it held and one rotation");
    assert_eq!(log(&vault.base_path), stands, "the vault stands on the recovery");
    joined.reads_her_things("ahead of the vault").await;
    let synced = joined.cli.run(&["sync", "--user", USER]);
    assert!(synced.status.success(), "the sync after the recovery.\n{}", said(&synced));
}

/// **A device that holds a copy, whose key log is ahead of the vault's, recovers and syncs.**
/// Words are made on alice's own machine while the vault is told nothing. The words made before
/// them recover there: the event the vault had not seen stands in its log under the rotation,
/// and what she writes after reaches the vault.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_that_holds_a_copy_ahead_of_the_vaults_log_recovers_and_syncs() {
    let (hers, vault) = alice_and_her_vault(true).await;
    let a = hers.adds_words();
    let runtime = hers.env.daemon.runtime();
    kotton_device::users::commands::add_recovery_phrase(runtime.base_dir(), runtime.secrets(), USER).await.unwrap();
    drop(runtime);
    let log = |base: &std::path::Path| kotton_identity::kel_store::load_chain(base, USER).unwrap();
    let (held, served) = (log(&hers.env.base_dir), log(&vault.base_path));
    assert!(held.len() > served.len() && held.starts_with(&served), "the premise: the device is ahead");

    let recovered = hers.is_given(&a);
    assert!(recovered.ok, "the device did not recover.\n{recovered}");
    let stands = log(&hers.env.base_dir);
    assert!(stands.starts_with(&held) && stands.len() == held.len() + 1, "the log it held and one rotation");
    assert_eq!(log(&vault.base_path), stands, "the vault stands on the recovery");
    hers.reads_her_things("ahead of the vault").await.write_file(USER, "after.txt", b"written after").await.expect("write");
    let synced = hers.cli.run(&["sync", "--user", USER]);
    assert!(synced.status.success(), "the sync after the recovery.\n{}", said(&synced));
    drop(hers);

    let clean = Machine::clean().await;
    let again = clean.recovers_with(&a);
    assert!(again.ok, "the words did not recover on a clean machine.\n{again}");
    let after = clean.reads_her_things("after the sync").await.read_file(USER, "after.txt").await;
    assert_eq!(after.expect("read after.txt"), b"written after");
}

/// **A joined device that holds a copy her words open recovers with no host answering.** Her
/// first machine is gone and the host is stopped; the second was handed the copy when it joined.
/// Words that prove nothing are refused there and nothing changes. Her own
/// are asked of the host, which is not reached, and get her in by the log and the copy held: one
/// rotation onto the device's own key, her files read, and the passphrase she chose opens her and
/// the one before it does not. The host, started again, is offered the rotation by her next sync
/// and stands on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joined_device_that_holds_a_copy_recovers_with_no_host_answering() {
    let (hers, joined, vault, a) = alice_with_words_and_a_joined_device().await;
    let synced = joined.cli.run(&["sync", "--user", USER]);
    assert!(synced.status.success(), "the joined device's sync.\n{}", said(&synced));
    let copy_on = |machine: &Machine| std::fs::read(kotton_identity::provisioning::recovery_bundle_path(&machine.env.base_dir, USER));
    assert!(copy_on(&joined).expect("the join handed it a copy") == copy_on(&hers).unwrap(), "it holds another copy");
    drop(hers);
    let off = vault.goes_off().await;
    let (before, log) = (as_it_stands(&joined).await, kotton_identity::kel_store::load_chain(&joined.env.base_dir, USER).unwrap());

    let refused = joined.is_given(&Words { phrase: NOT_THEIRS.to_string(), line: a.line.clone() });
    assert!(!refused.ok && refused.transcript.contains("nothing was changed"), "words that prove nothing.\n{refused}");
    assert_eq!(as_it_stands(&joined).await, before, "a refusal changed something");

    let recovered = joined.recovers_with(&a);
    // The command fails for the sync it could not finish, and says she is back.
    let said_to_her = recovered.transcript.split_whitespace().collect::<Vec<_>>().join(" ");
    for says in ["'alice' is yours again on this device. You were recovered from this computer alone: your host did not answer", "The host 'vault' did not take the recovery: it was not reached.", "the sync did not finish"] {
        assert!(said_to_her.contains(says), "the words did not recover by the copy held, or `{says}` is not said.\n{recovered}");
    }
    let stands = kotton_identity::kel_store::load_chain(&joined.env.base_dir, USER).unwrap();
    assert!(stands.starts_with(&log) && stands.len() == log.len() + 1, "the log it held and one rotation");
    let own = *joined.env.daemon.runtime().device_public_key(USER).expect("her key on the device").as_bytes();
    assert_eq!(stands.last().unwrap().key_state.group_key, own, "the log names another key than the device's own");
    let mut conn = joined.reads_her_things("with no host answering").await;
    for (passphrase, opens) in [(TEST_PASSPHRASE, false), (NEW_PASSPHRASE, true)] {
        let opened = matches!(conn.unlock_with_pin(USER, passphrase).await, Ok(kotton::PinUnlock::Unlocked));
        assert_eq!(opened, opens, "`{passphrase}` after the recovery");
    }
    joined.cli.seed_session(USER, conn.session_token.as_deref().expect("the unlock opened a session"));

    let vault = off.starts("the vault").await;
    let synced = joined.cli.run(&["sync", "--user", USER]);
    assert!(synced.status.success(), "the sync once the host is back.\n{}", said(&synced));
    assert_eq!(kotton_identity::kel_store::load_chain(&vault.base_path, USER).unwrap(), stands, "the host stands on the recovery");
}

/// **A recovery a joined device refuses changes nothing on it.** Words that prove nothing, a
/// line at an address nobody answers, and a vault that is off are each refused, saying nothing
/// was changed; where nobody answers, the refusal names the host asked, by its label and
/// address, and words her log does not commit are told only that no host answered for them. After
/// each her key log, sealed copies, registry, nodes and drives are as they were, and her files read
/// on the session she had. Where the host does not answer, the device holds no recovery copy, as
/// one that joined before copies were handed and has had no pass since.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_recovery_on_a_joined_device_changes_nothing_and_names_the_host_asked() {
    let (hers, joined, vault, a) = alice_with_words_and_a_joined_device().await;
    let synced = joined.cli.run(&["sync", "--user", USER]);
    assert!(synced.status.success(), "the joined device's sync.\n{}", said(&synced));
    drop(hers);
    let mut before = as_it_stands(&joined).await;
    assert!(before.0[2].is_some(), "the premise: a joined device holds the recovery copy");

    let (key, at) = kotton_wire::line::InstanceLine::vault(&a.line).expect("the words' line");
    let nobody = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let vaults = kotton_wire::ipc::OperatedService::Vault;
    let elsewhere = kotton_wire::line::InstanceLine::new(vaults, &nobody.to_string(), key);
    let elsewhere = elsewhere.expect("a vault's line").to_text();
    let mut vault = Some(vault);
    let label = "'vault'".to_string();
    for (case, phrase, line, names) in [
        ("words that prove nothing", NOT_THEIRS, a.line.clone(), vec!["does not name a host that answered for these words".to_string()]),
        ("a line where nobody answers", a.phrase.as_str(), elsewhere, vec![label.clone(), nobody.to_string()]),
        ("the vault is off", a.phrase.as_str(), a.line.clone(), vec![label, at.to_string()]),
    ] {
        // With the host stopped, no pass brings the copy back.
        if let Some(vault) = vault.take_if(|_| case != "words that prove nothing") {
            vault.stop().await;
            std::fs::remove_file(kotton_identity::provisioning::recovery_bundle_path(&joined.env.base_dir, USER)).unwrap();
            before = as_it_stands(&joined).await;
        }
        let refused = joined.is_given(&Words { phrase: phrase.to_string(), line });
        assert!(!refused.ok, "{case}: recovered.\n{refused}");
        for says in names.iter().map(String::as_str).chain(["nothing was changed"]) {
            assert!(refused.transcript.contains(says), "{case}: the refusal does not say `{says}`.\n{refused}");
        }
        assert_eq!(as_it_stands(&joined).await, before, "{case}");
        joined.reads_her_things(case).await;
    }
}

/// **A log an earlier build wrote with a second `id add-recovery` recovers with either set.**
/// The two events and the copy are built here as that build's `add_recovery_phrase` built
/// them, step for step, and written where it wrote them; the vault is handed them at its
/// enrolment. (`a_log_an_earlier_build_wrote_recovers_with_either_set`, in `core/device`, holds
/// the same over bytes that build wrote.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_log_an_earlier_builds_second_add_recovery_wrote_recovers_with_either_set() {
    use kotton_crypto::kel_verify::{build_add_recovery, committed_set, kel_recovery_pubkey};
    use kotton_sys::crypto::MnemonicProvider as _;
    for tried in 0..2 {
        let case = format!("set {} of an earlier build's two", tried + 1);
        let (env, cli) = ready().await;
        let runtime = env.daemon.runtime();
        let (base, secrets) = (runtime.base_dir(), runtime.secrets());
        let mut phrases = Vec::new();
        for _ in 0..2 {
            let chain = kotton_identity::kel_store::load_chain(base, USER).unwrap();
            let prev = chain.last().unwrap();
            let mut set = committed_set(prev).unwrap_or_default().to_vec();
            let phrase = kotton_crypto::Bip39MnemonicProvider.generate().unwrap();
            let seed = kotton_crypto::try_mnemonic_to_seed32(&phrase).unwrap();
            set.push(kel_recovery_pubkey(&kotton_crypto::kdf::derive_kel_recovery_key(&seed, 0)));
            let sk = kotton_identity::identity_signing_key_for(USER, secrets).expect("alice's identity key");
            let event = build_add_recovery(prev, &set, &sk);
            kotton_identity::kel_store::extend(base, USER, std::slice::from_ref(&event)).unwrap();
            let ms = kotton_identity::provisioning::resolve_master_secret(secrets, USER).unwrap().unwrap();
            let cek = kotton_identity::provisioning::resolve_operational_cek(secrets, USER).unwrap().unwrap();
            let made = kotton_identity::provisioning::MadeAt { identity: &sk, event: &event };
            kotton_identity::provisioning::write_recovery_bundle(base, USER, &seed, &ms, &cek, &made).unwrap();
            phrases.push(phrase);
        }
        let vault = crate::vault::spawn_vault("the vault").await;
        let token = env.client.session_token.clone().expect("create_user bound a session");
        let mut alice = crate::common::connect_when_ready(&env.endpoint, "alice's device").await;
        alice.authenticate(&token).await.expect("present the session");
        let (mut alice, identity) = crate::vault::enrol_vault(alice, &vault, USER, "vault").await;
        for (name, bytes) in her_things() {
            alice.write_file(USER, name, &bytes).await.unwrap();
        }
        let out = cli.run(&["sync", "--user", USER]);
        assert!(out.status.success(), "`kotton sync` failed.\n{}", said(&out));
        drop((alice, cli, runtime, env));

        let clean = Machine::clean().await;
        let recovered = clean.recovers_with(&Words { phrase: phrases[tried].clone(), line: identity.line() });
        assert!(recovered.ok, "{case} did not recover.\n{recovered}");
        clean.holds_her_things(&case, &recovered).await;
    }
}

/// **A recovery that brings back nothing says so as a warning, with the likely reason.** The
/// person enrolled a vault and lost the machine before it sent anything. The identity is theirs
/// again and the command succeeds; what it prints is not a success alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recovery_that_brings_back_nothing_is_a_warning() {
    let (hers, _vault) = alice_and_her_vault(false).await;
    let words = hers.adds_words();
    drop(hers);
    let clean = Machine::clean().await;
    let recovered = clean.recovers_with(&words);
    assert!(recovered.ok, "the identity did not recover.\n{recovered}");
    assert!(
        recovered.transcript.contains("nothing came back") && recovered.transcript.contains("kotton sync"),
        "a recovery that brought back nothing does not say so, or not why.\n{recovered}"
    );
}

/// The 24 words, read off the printout the way a person reads them off a card.
fn twenty_four_words(printout: &str) -> Option<String> {
    printout
        .lines()
        .map(str::trim)
        .find(|l| l.split_whitespace().count() == 24)
        .map(str::to_string)
}

/// The vault's line on the printout, `kotton-instance:vault:<key>@<address>`, read
/// the way a person reads it off paper — parsed rather than taken from a fixture,
/// because *the printout is the only thing that crosses*.
fn the_vaults_line(printout: &str) -> Option<String> {
    printout
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("kotton-instance:vault:"))
        .map(str::to_string)
}

/// What `kotton host file` wrote in `folder`, of `host` or of the one the person's drives are on: the
/// path it said, where there is a host file that holds one line of a host and nothing else.
fn the_host_file(cli: &Cli, folder: &std::path::Path, host: Option<&str>) -> std::path::PathBuf {
    let out = cli.run_in(folder, &[&["host", "--user", USER, "file"], host.as_slice()].concat());
    assert!(out.status.success(), "`kotton host file` failed.\n{}", said(&out));
    let path = std::path::PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    assert!(path.is_absolute(), "the whole path was not said.\n{}", said(&out));
    let held = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let line = kotton_wire::host_file::read(&held).expect("it is a host file");
    assert_eq!(held, format!("{line}\n").into_bytes());
    let (key, _) = kotton_wire::line::InstanceLine::vault(&line).expect("a host's line");
    assert!(path.file_name().is_some_and(|name| name == kotton_wire::host_file::name(&key).as_str()), "{}", path.display());
    path
}

/// The name the card says recovery was set up for: `… set up for '<name>'.`
fn the_name_on_the_card(printout: &str) -> Option<String> {
    let at = printout.find("set up for '")? + "set up for '".len();
    let name = &printout[at..];
    Some(name[..name.find('\'')?].to_string())
}
