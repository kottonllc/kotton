// SPDX-License-Identifier: AGPL-3.0-or-later
//! The REPL reaches the verbs `kotton` has, or says which door to use.
//!
//! `TASK-the-repl-reaches-only-five-of-the-kotton-verbs-so-recovery-needs-a-second-terminal`.
//! On 2026-09-28 the owner, living in the REPL on a headless machine, typed
//! `id add-recovery` three times and was answered with the REPL's own `id` usage
//! line: the verb existed only as `kotton id add-recovery <name>`, in a second
//! terminal.
//!
//! For the things a person meets:
//!
//! - the verb runs **through the REPL's registry** — the table the REPL itself
//!   dispatches on — as the REPL's identity, and hands back the phrase and the card;
//! - at a real terminal, the phrase appears **once**, and no recovery phrase lands in
//!   the REPL's history file;
//! - `id rotate` runs in the REPL at a real terminal, asks for the phrase and the
//!   passphrase at hidden prompts, and leaves neither in the history file, and the
//!   same REPL goes on reading the person's data under the new key. `id recover` at
//!   the REPL is `cli_identity`'s, beside the card it recovers from;
//! - `id recover` on a device that kept its sealed copy asks for a new passphrase at
//!   the same hidden prompt before it begins, and ends sealed under it; with no
//!   passphrase chosen it refuses before anything changes;
//! - `device admit`, a word the command-tree decision retired for `drive enrol`, is refused
//!   at the REPL through the registry with the retired line, exit 2.
//! - `logs --level warn` answers the same at both doors: the REPL's registry and
//!   `kotton logs`, which runs the one verb through `bridge::run_verb` (kotton #355).
//! - the `peer add` line `peer show` prints is one the daemon takes, typed back at
//!   the REPL, for a row under its key's derivation and for one under another
//!   spelling, and it adds no row (kottonllc/kotton#620).

use std::sync::Arc;

use kotton::KottonClient;
use kotton_shell::out::Out;
use kotton_shell::{ExitCode, ShellState};
use tokio::sync::Mutex;

use crate::common::cli::Cli;
use crate::common::{TestEnv, TEST_PASSPHRASE};

const USER: &str = "alice";

/// The line in `text` that is a 24-word phrase, if exactly one is.
fn phrase_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| {
            let words: Vec<&str> = l.split_whitespace().collect();
            words.len() == 24 && words.iter().all(|w| w.chars().all(|c| c.is_ascii_lowercase()))
        })
        .map(str::to_string)
        .collect()
}

/// **The defect, as a test.** Red before this branch: the REPL's `id` answered
/// `add-recovery` with `usage: id list | id use <name> | id lock` and exit 1.
#[tokio::test]
async fn id_add_recovery_runs_through_the_repls_registry_and_hands_back_the_card() {
    let mut env = TestEnv::spawn().await;
    env.client.create_user(USER, TEST_PASSPHRASE).await.expect("create_user");
    let token = env.client.session_token.clone().expect("create_user binds a session");

    // The REPL's own connection: a client of its own, authenticated as its identity,
    // which is what `establish_session` builds.
    let mut client = KottonClient::connect_to(env.endpoint.clone()).await.expect("connect");
    client.authenticate(&token).await.expect("authenticate as the REPL's identity");
    let mut state = ShellState::new(USER.to_string(), Arc::new(Mutex::new(client)));

    // The registry the REPL dispatches on, as the REPL builds it.
    let executor = kotton_cli::bridge::repl_executor();
    let out = executor
        .registry()
        .execute("id", &["add-recovery".to_string()], &mut state)
        .await
        .expect("id add-recovery");

    assert!(
        matches!(out.exit_code, ExitCode::Success),
        "the REPL refused `id add-recovery`: {:?}",
        out.stderr
    );

    // The phrase is a security display, not a payload: never on `stdout`, which is
    // the channel a pipe consumes and `>` writes into a file that syncs.
    assert!(out.stdout.is_none(), "the phrase went out on stdout: {:?}", out.stdout);

    let reveals: Vec<&str> = out
        .out
        .iter()
        .filter_map(|o| match o {
            Out::Reveal(r) => Some(r.as_str()),
            _ => None,
        })
        .collect();
    let phrases: Vec<&&str> = reveals.iter().filter(|r| r.split_whitespace().count() == 24).collect();
    assert_eq!(phrases.len(), 1, "expected the phrase exactly once, got {reveals:?}");

    // The card. This identity has admitted no node, so there is nowhere a new device
    // could ask — and the card must say so, and say what to do, rather than print
    // nothing and leave the person holding a phrase with nothing to prove it to.
    let text: String = out
        .out
        .iter()
        .map(|o| match o {
            Out::Note(t) | Out::Hint(t) | Out::Reveal(t) | Out::Data(t) => t.clone(),
            Out::Warn { what, consequence } => format!("{what} {consequence}"),
            other => format!("{other:?}"),
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        text.contains("No node has a copy of your sealed keys") && text.contains("drive enrol"),
        "no card after the phrase:\n{text}"
    );
}

/// At a real terminal, in the REPL entered by bare `kotton`: the phrase prints once,
/// and after `id login` the REPL's history holds no phrase.
///
/// `id login` claims a name before a shell runs as it, so the REPL answers it by
/// naming the one-shot form; the answer below is consumed as a *command*, and none
/// is left over as an unasked prompt. `id rotate` and `id recover`, which the REPL
/// answers, are typed at their hidden prompts in the tests that drive them.
#[tokio::test]
async fn the_repl_prints_the_phrase_once_and_keeps_none_in_its_history() {
    let mut env = TestEnv::spawn_cli_reachable().await;
    env.client.create_user(USER, TEST_PASSPHRASE).await.expect("create_user");
    let token = env.client.session_token.clone().expect("create_user binds a session");
    let cli = Cli::for_env(&env);
    cli.seed_session(USER, &token);

    // Bare `kotton` enters as the active identity; `id use` is how a person sets it.
    let used = cli.run(&["id", "use", USER]);
    assert!(used.status.success(), "{}", crate::common::cli::said(&used));

    let session = cli.run_on_a_terminal(
        &[],
        &["id add-recovery", "id login alice", "exit"],
    );
    assert!(session.ok, "the REPL did not exit cleanly.\n{session}");

    let printed = phrase_lines(&session.transcript);
    assert_eq!(printed.len(), 1, "the phrase should print exactly once.\n{session}");
    let phrase = &printed[0];

    assert!(
        session.transcript.contains("kotton id login alice"),
        "the REPL did not name the one-shot form `kotton id login alice`.\n{session}"
    );

    // `<base>/users/<user>/history` — `history_file` in `client/shell/src/shell.rs`,
    // over `kotton_common::user_config_dir`. Asserted to exist, so a wrong path
    // fails here instead of passing on a file that was never written.
    let history_path = env.base_dir.join("users").join(USER).join("history");
    let history = std::fs::read_to_string(&history_path)
        .unwrap_or_else(|e| panic!("no REPL history at {}: {e}\n{session}", history_path.display()));
    assert!(history.contains("id login alice"), "history missed the verbs:\n{history}");
    assert!(!history.contains(phrase.as_str()), "the phrase is in the REPL's history:\n{history}");
    assert!(phrase_lines(&history).is_empty(), "a phrase-shaped line is in the history:\n{history}");
}

/// **`id rotate` runs in the REPL, asks for both secrets at hidden prompts, and
/// keeps neither in the history file.**
///
/// Red before the shell answered it: the REPL refused `id rotate` with a line
/// naming `kotton id rotate alice`, the phrase typed next was read by the line
/// editor as a command, and the history file kept it.
///
/// **Hidden** is checked at the terminal itself: the pty's transcript is everything
/// the terminal showed, including whatever it echoed of what was typed, and neither
/// secret is in it. A prompt that read a visible line would echo both there while
/// still keeping them out of the history file.
///
/// Rotation is checked where it happens — the stored identity key changed — and the
/// same REPL then goes on, on the session it already had: a rotation replaces the
/// identity key and leaves the session and the data key alone, so nothing has to be
/// re-established. `id add-recovery`, the next command, appends a key-log event
/// signed with the key in custody, and the whole log replays to the new key — so
/// the command after a rotation signed with the new key, not the retired one. And
/// the REPL reads a file it wrote before the rotation.
#[tokio::test]
async fn id_rotate_at_the_repl_asks_at_hidden_prompts_and_keeps_neither_secret_in_its_history() {
    use kotton_common::crypto::kdf_labels;

    const NOTE: &str = "written before the key rotated";

    let mut env = TestEnv::spawn_cli_reachable().await;
    env.client.create_user(USER, TEST_PASSPHRASE).await.expect("create_user");
    let phrase = env.client.add_recovery_phrase(USER).await.expect("a recovery phrase");
    env.client.write_file(USER, "notes.txt", NOTE.as_bytes()).await.expect("write a file");
    let token = env.client.session_token.clone().expect("create_user binds a session");
    let cli = Cli::for_env(&env);
    cli.seed_session(USER, &token);
    let used = cli.run(&["id", "use", USER]);
    assert!(used.status.success(), "{}", crate::common::cli::said(&used));

    let events = |env: &TestEnv| {
        kotton_identity::kel_store::load_chain(&env.base_dir, USER).expect("the key log").len()
    };
    let key = |env: &TestEnv| {
        env.runtime
            .secrets()
            .get_secret(&kdf_labels::identity_signing_key(USER))
            .expect("custody answers")
            .expect("an identity key")
    };
    let (events_before, key_before) = (events(&env), key(&env));

    // The phrase and the passphrase are answers to the two hidden prompts; were
    // either read as a REPL line instead, it would be one answer short at `exit`
    // and the run would not end cleanly.
    let session = cli.run_on_a_terminal(
        &[],
        &["id rotate", &phrase, TEST_PASSPHRASE, "id add-recovery", "cat notes.txt", "exit"],
    );
    assert!(session.ok, "the REPL did not exit cleanly.\n{session}");
    assert!(
        !session.transcript.contains(phrase.as_str()),
        "the terminal showed the phrase: it was not read at a hidden prompt.\n{session}"
    );
    assert!(
        !session.transcript.contains(TEST_PASSPHRASE),
        "the terminal showed the passphrase: it was not read at a hidden prompt.\n{session}"
    );

    // The rotation, then the add-recovery event the next command signed.
    assert_eq!(events(&env), events_before + 2, "the rotation and the next event were not both appended.\n{session}");
    let key_after = key(&env);
    assert_ne!(key_after, key_before, "the stored identity key did not change.\n{session}");
    let public_of = |hex_key: &str| {
        let bytes: [u8; 32] = hex::decode(hex_key).expect("hex").try_into().expect("32 bytes");
        ed25519_dalek::SigningKey::from_bytes(&bytes).verifying_key().to_bytes()
    };
    let replayed = kotton_identity::kel_store::resolve_current_key_for(&env.base_dir, USER, false)
        .unwrap_or_else(|e| panic!("the key log does not replay after the next command signed it: {e:#}\n{session}"))
        .expect("a key log");
    let replayed = *replayed.as_bytes();
    assert_eq!(replayed, public_of(&key_after), "the key log does not resolve to the new key.\n{session}");
    assert_ne!(replayed, public_of(&key_before), "the key log still resolves to the retired key.\n{session}");
    assert!(
        session.transcript.contains(NOTE),
        "the REPL could not read its own file after the rotation, on the session it had.\n{session}"
    );

    let history_path = env.base_dir.join("users").join(USER).join("history");
    let history = std::fs::read_to_string(&history_path)
        .unwrap_or_else(|e| panic!("no REPL history at {}: {e}\n{session}", history_path.display()));
    assert!(history.contains("id rotate"), "history missed the verb:\n{history}");
    assert!(!history.contains(phrase.as_str()), "the phrase is in the REPL's history:\n{history}");
    assert!(phrase_lines(&history).is_empty(), "a phrase-shaped line is in the history:\n{history}");
    assert!(!history.contains(TEST_PASSPHRASE), "the passphrase is in the REPL's history:\n{history}");
}

/// **`id recover` on a device that kept its sealed copy asks for a new passphrase at
/// the hidden prompt, and ends with the device sealed under it.**
///
/// The device holds the copy of alice's keys sealed under her passphrase, which
/// creation wrote. After the phrase, the REPL asks for a new passphrase and asks
/// again to confirm, as `kotton id create` does, at the same hidden prompt, before
/// anything is sent; the recovery replaces the key that copy seals and the copy
/// with it, sealed under the new passphrase in the same act. The pty's
/// transcript holds neither secret and says, in one line, that the copy under the
/// old passphrase is replaced; the copy on disk opens under the new passphrase to
/// this device's key and not under the old one; the history file holds neither.
///
/// The line asked for between the phrase and the passphrase is the line of the vault
/// this device enrolled, given as the path of a file that holds it: `Recover` takes it, and finds the
/// vault paired where the line says. Multi-threaded because the vault runs in this
/// process while the REPL's process waits on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn id_recover_where_a_sealed_copy_was_kept_asks_for_a_new_passphrase_at_a_hidden_prompt() {
    use kotton_identity::provisioning::open_vault_under;

    /// Five distinct wordlist words, above the bar a passphrase is held to.
    const NEW_PASSPHRASE: &str = "abandon-ability-able-about-above";

    let mut env = TestEnv::spawn_cli_reachable().await;
    env.client.create_user(USER, TEST_PASSPHRASE).await.expect("create_user");
    let phrase = env.client.add_recovery_phrase(USER).await.expect("a recovery phrase");
    let token = env.client.session_token.clone().expect("create_user binds a session");
    let vault = crate::vault::spawn_vault("the vault").await;
    let mut alice = crate::common::connect_when_ready(&env.endpoint, "alice's device").await;
    alice.authenticate(&token).await.expect("present the session");
    let (_alice, identity) = crate::vault::enrol_vault(alice, &vault, USER, "vault").await;
    let line_file = env.base_dir.join("host-line.txt");
    std::fs::write(&line_file, format!("\n{}\n", identity.line())).expect("write the line's file");
    let line_file = line_file.to_str().expect("a test's path is text");
    let cli = Cli::for_env(&env);
    cli.seed_session(USER, &token);
    let used = cli.run(&["id", "use", USER]);
    assert!(used.status.success(), "{}", crate::common::cli::said(&used));
    assert!(
        open_vault_under(env.runtime.as_ref(), USER, TEST_PASSPHRASE).is_ok(),
        "the premise: this device keeps a copy sealed under the old passphrase"
    );

    // The phrase, the line, the new passphrase and its confirmation answer the four
    // prompts, the secrets at the hidden one; were any read as a REPL line instead,
    // the run would be an answer short at `exit` and would not end cleanly.
    let session = cli.run_on_a_terminal(
        &[],
        &["id recover", &phrase, line_file, NEW_PASSPHRASE, NEW_PASSPHRASE, "exit"],
    );
    assert!(session.ok, "the REPL did not exit cleanly.\n{session}");
    assert!(
        !session.transcript.contains(phrase.as_str()),
        "the terminal showed the phrase: it was not read at a hidden prompt.\n{session}"
    );
    assert!(
        !session.transcript.contains(NEW_PASSPHRASE),
        "the terminal showed the new passphrase: it was not read at a hidden prompt.\n{session}"
    );
    assert!(
        session.transcript.contains("The copy sealed under your old passphrase is replaced."),
        "the transcript does not say the old copy is replaced.\n{session}"
    );

    let sealed = open_vault_under(env.runtime.as_ref(), USER, NEW_PASSPHRASE)
        .unwrap_or_else(|e| panic!("the copy on disk does not open under the new passphrase: {e:#}\n{session}"));
    let installed = *kotton_identity::kel_store::resolve_current_key_for(&env.base_dir, USER, false)
        .expect("the key log replays")
        .expect("a key log")
        .as_bytes();
    assert_eq!(
        ed25519_dalek::SigningKey::from_bytes(&sealed.identity_key).verifying_key().to_bytes(),
        installed,
        "the new copy seals a key other than the one the recovery installed.\n{session}"
    );
    assert!(
        open_vault_under(env.runtime.as_ref(), USER, TEST_PASSPHRASE).is_err(),
        "the old passphrase still opens a copy on this device.\n{session}"
    );

    let history_path = env.base_dir.join("users").join(USER).join("history");
    let history = std::fs::read_to_string(&history_path)
        .unwrap_or_else(|e| panic!("no REPL history at {}: {e}\n{session}", history_path.display()));
    assert!(history.contains("id recover"), "history missed the verb:\n{history}");
    assert!(!history.contains(phrase.as_str()), "the phrase is in the REPL's history:\n{history}");
    assert!(!history.contains(NEW_PASSPHRASE), "the new passphrase is in the REPL's history:\n{history}");
    drop(vault);
}

/// **`id recover` refuses before anything happens when no passphrase is chosen.**
/// The phrase, the line and the passphrase are all read before `Recover` is sent,
/// so a line nobody is here to give, a file that does not hold it, or a passphrase not confirmed, refuses with
/// the key log and the sealed copy as they were: there is no recovered device
/// waiting for a passphrase.
#[tokio::test]
async fn id_recover_refuses_before_anything_when_no_passphrase_is_chosen() {
    let mut env = TestEnv::spawn().await;
    env.client.create_user(USER, TEST_PASSPHRASE).await.expect("create_user");
    let phrase = env.client.add_recovery_phrase(USER).await.expect("a recovery phrase");
    let token = env.client.session_token.clone().expect("create_user binds a session");
    let mut client = KottonClient::connect_to(env.endpoint.clone()).await.expect("connect");
    client.authenticate(&token).await.expect("authenticate as the REPL's identity");
    let mut state = ShellState::new(USER.to_string(), Arc::new(Mutex::new(client)));
    let sealed = env.base_dir.join("users").join(USER).join(kotton_identity::provisioning::VAULT_FILE);
    let events = || kotton_identity::kel_store::load_chain(&env.base_dir, USER).expect("the key log").len();
    let (events_before, copy_before) = (events(), std::fs::read(&sealed).expect("the sealed copy"));
    let executor = kotton_cli::bridge::repl_executor();
    let other = env.base_dir.join("other.txt");
    std::fs::write(&other, "something else\n").expect("write a file that holds no line");

    for (answers, refusal) in [
        (vec![phrase.clone()], "kotton id recover alice"),
        (
            vec![phrase.clone(), other.to_str().expect("a test's path is text").to_string()],
            "a host's line, which starts with",
        ),
        (
            vec![
                phrase.clone(),
                kotton_wire::line::InstanceLine::new(kotton_wire::ipc::OperatedService::Vault, "127.0.0.1:9", [7; 32])
                    .unwrap()
                    .to_text(),
                "abandon-ability-able-about-above".to_string(),
                "something else".to_string(),
            ],
            "did not match",
        ),
    ] {
        state.asking = kotton_shell::Asking::Given(answers.into());
        let out = executor
            .registry()
            .execute("id", &["recover".to_string()], &mut state)
            .await
            .unwrap_or_else(|e| panic!("id recover: {e:#}"));
        assert!(matches!(out.exit_code, ExitCode::Code(1)), "`id recover` did not exit 1: {:?}", out.exit_code);
        let said = out.stderr.clone().unwrap_or_default();
        assert!(said.contains(refusal), "the refusal does not say `{refusal}`: {said}");
        assert!(
            !out.out.iter().any(|o| matches!(o, Out::Reveal(_))),
            "a suggested passphrase nobody took was printed: {:?}",
            out.out
        );
    }
    assert_eq!(events(), events_before, "a refused recovery changed the key log");
    assert_eq!(std::fs::read(&sealed).expect("the sealed copy"), copy_before, "a refused recovery changed the sealed copy");
}

/// **With nobody at a terminal, `id rotate` and `id recover` ask nothing and say
/// where to run them.** A secret is never read from stdin: under a pipe, the next
/// line is the script's, and taking it for a phrase would act on it. Each verb is
/// run through the REPL's registry with nobody to answer, is refused with the
/// command to run at a terminal, and the key log is left as it was.
#[tokio::test]
async fn with_nobody_at_a_terminal_rotate_and_recover_ask_nothing_and_name_the_terminal_form() {
    let mut env = TestEnv::spawn().await;
    env.client.create_user(USER, TEST_PASSPHRASE).await.expect("create_user");
    env.client.add_recovery_phrase(USER).await.expect("a recovery phrase");
    let token = env.client.session_token.clone().expect("create_user binds a session");
    let mut client = KottonClient::connect_to(env.endpoint.clone()).await.expect("connect");
    client.authenticate(&token).await.expect("authenticate as the REPL's identity");
    let mut state = ShellState::new(USER.to_string(), Arc::new(Mutex::new(client)));
    let events = || kotton_identity::kel_store::load_chain(&env.base_dir, USER).expect("the key log").len();
    let before = events();

    let executor = kotton_cli::bridge::repl_executor();
    for verb in ["rotate", "recover"] {
        state.asking = kotton_shell::Asking::Nobody;
        let out = executor
            .registry()
            .execute("id", &[verb.to_string()], &mut state)
            .await
            .unwrap_or_else(|e| panic!("id {verb}: {e:#}"));
        assert!(!matches!(out.exit_code, ExitCode::Success), "`id {verb}` ran with nobody to ask");
        let said = out.stderr.unwrap_or_default();
        assert!(
            said.contains(&format!("kotton id {verb} {USER}")) && said.contains("terminal"),
            "`id {verb}` did not name the command to run at a terminal: {said}"
        );
    }
    assert_eq!(events(), before, "a refused verb changed the key log");
}

/// `device admit` typed at the REPL is refused through the registry's `execute` (the REPL's
/// door, not the sessionless one the clap door uses): the gone line and `drive enrol
/// <invite>`, exit 2, whether or not an invite follows.
#[tokio::test]
async fn device_admit_at_the_repl_is_refused_naming_drive_enrol_with_exit_two() {
    let mut env = TestEnv::spawn().await;
    env.client.create_user(USER, TEST_PASSPHRASE).await.expect("create_user");
    let token = env.client.session_token.clone().expect("create_user binds a session");
    let mut client = KottonClient::connect_to(env.endpoint.clone()).await.expect("connect");
    client.authenticate(&token).await.expect("authenticate as the REPL's identity");
    let mut state = ShellState::new(USER.to_string(), Arc::new(Mutex::new(client)));

    let executor = kotton_cli::bridge::repl_executor();
    for line in [&["admit"][..], &["admit", "CODE"], &["admit", "CODE", "extra"]] {
        let words: Vec<String> = line.iter().map(|w| w.to_string()).collect();
        let out = executor
            .registry()
            .execute("device", &words, &mut state)
            .await
            .unwrap_or_else(|e| panic!("device {line:?}: {e:#}"));
        assert!(matches!(out.exit_code, ExitCode::Code(2)), "`device {line:?}` did not exit 2");
        let [Out::Fail { what, try_: Some(try_) }] = out.out.as_slice() else {
            panic!("`device {line:?}`: not one failure with a next step: {:?}", out.out)
        };
        assert_eq!(
            format!("{what} / try `{try_}`"),
            "`device admit` is gone / try `drive enrol <invite>`",
            "{line:?}"
        );
    }
}

/// A `device` word the noun does not have, typed at the REPL, is the usage line with exit 2
/// through the registry's `execute` (the REPL's door; the clap door's sessionless one is held
/// by the kotton-cli door test): the same refusal, the same code.
#[tokio::test]
async fn an_unknown_device_word_at_the_repl_is_the_usage_line_with_exit_two() {
    let mut env = TestEnv::spawn().await;
    env.client.create_user(USER, TEST_PASSPHRASE).await.expect("create_user");
    let token = env.client.session_token.clone().expect("create_user binds a session");
    let mut client = KottonClient::connect_to(env.endpoint.clone()).await.expect("connect");
    client.authenticate(&token).await.expect("authenticate as the REPL's identity");
    let mut state = ShellState::new(USER.to_string(), Arc::new(Mutex::new(client)));

    let executor = kotton_cli::bridge::repl_executor();
    for line in [&["admitx"][..], &["frob", "--as", "x"], &[], &["add", "--cosigner"], &["add", "--blind", "--blind"]] {
        let words: Vec<String> = line.iter().map(|w| w.to_string()).collect();
        let out = executor
            .registry()
            .execute("device", &words, &mut state)
            .await
            .unwrap_or_else(|e| panic!("device {line:?}: {e:#}"));
        assert!(matches!(out.exit_code, ExitCode::Code(2)), "`device {line:?}` did not exit 2");
        let [Out::Fail { what, .. }] = out.out.as_slice() else {
            panic!("`device {line:?}`: not one failure: {:?}", out.out)
        };
        assert!(what.starts_with("usage: device add [--as NAME] [--blind] |"), "{line:?}: {what}");
    }
}

/// **`kotton logs --level warn` answers what the REPL's `logs --level warn` answers**
/// (kotton #355): the note a `drive move` that refused keys ends on names that line, and
/// before this the terminal had no `logs` to type it at. Both doors run the one verb, so
/// the test reads one log through each and holds the answers equal: the REPL's through
/// its registry, the terminal's as the shapes `--json` serializes, which are the shapes
/// the person's line renders, and the plain line for its exit and what it shows.
#[tokio::test]
async fn kotton_logs_answers_what_the_repls_logs_answers() {
    use kotton_diag::service::{Event, EventCategory, EventLevel};

    let mut env = TestEnv::spawn_cli_reachable().await;
    env.client.create_user(USER, TEST_PASSPHRASE).await.expect("create_user");
    let token = env.client.session_token.clone().expect("create_user binds a session");
    let cli = Cli::for_env(&env);
    cli.seed_session(USER, &token);

    // Short, so the rendered table at the terminal's width shows each whole.
    const WARNED: &str = "said at warn";
    const INFORMED: &str = "said at info";
    for (level, line) in [(EventLevel::Warn, WARNED), (EventLevel::Info, INFORMED)] {
        env.runtime
            .event_bus()
            .publish(Event::for_user(USER, EventCategory::Storage, level, line))
            .expect("the bus has subscribers: the device log is always one");
    }
    // The log is a task on the bus: wait for its write, bounded, rather than sleep.
    let mut written = false;
    for _ in 0..300 {
        let lines = env.client.query_events(None, None, None, Some(500)).await.expect("the log is read");
        if [WARNED, INFORMED].iter().all(|l| lines.iter().any(|e| e.message == *l)) {
            written = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(written, "the two lines never reached {USER}'s log");

    let mut client = KottonClient::connect_to(env.endpoint.clone()).await.expect("connect");
    client.authenticate(&token).await.expect("authenticate as the REPL's identity");
    let mut state = ShellState::new(USER.to_string(), Arc::new(Mutex::new(client)));
    let words = vec!["--level".to_string(), "warn".to_string()];
    let repl = kotton_cli::bridge::repl_executor()
        .registry()
        .execute("logs", &words, &mut state)
        .await
        .expect("the REPL's `logs --level warn`");
    assert!(matches!(repl.exit_code, ExitCode::Success), "the REPL's `logs --level warn` failed: {:?}", repl.out);
    let [Out::Table { rows, .. }] = repl.out.as_slice() else {
        panic!("the REPL's `logs --level warn` is not one table: {:?}", repl.out)
    };
    assert!(rows.iter().any(|r| r.last().map(String::as_str) == Some(WARNED)), "the REPL's answer lacks the warn line: {rows:?}");
    assert!(!rows.iter().any(|r| r.last().map(String::as_str) == Some(INFORMED)), "the REPL's answer has the info line: {rows:?}");

    let shapes = cli.run(&["--json", "logs", "--user", USER, "--level", "warn"]);
    assert!(shapes.status.success(), "`kotton --json logs --level warn` failed.\n{}", crate::common::cli::said(&shapes));
    let terminal: serde_json::Value = serde_json::from_slice(&shapes.stdout)
        .unwrap_or_else(|e| panic!("`kotton --json logs` printed no JSON ({e}).\n{}", crate::common::cli::said(&shapes)));
    assert_eq!(
        terminal,
        serde_json::to_value(&repl.out).expect("the REPL's shapes serialize"),
        "`kotton logs --level warn` and the REPL's `logs --level warn` answered differently"
    );

    let line = cli.run(&["logs", "--user", USER, "--level", "warn"]);
    let text = crate::common::cli::said(&line);
    assert_eq!(line.status.code(), Some(0), "`kotton logs --level warn` did not exit 0.\n{text}");
    assert!(text.contains(WARNED) && !text.contains(INFORMED), "`kotton logs --level warn` did not show the warn line alone.\n{text}");
}

/// **The `peer add` line `peer show` prints is a command the daemon takes**
/// (kottonllc/kotton#620). Two rows of the person's, each for a key made from a seed:
/// one stored under the key's derivation, and one stored as an earlier build could
/// have stored it, under another spelling of its key's `did:key` (through the seed
/// writer: no writer of this build stores one, kottonllc/kotton#597, 27A). For each,
/// the line `peer show` prints, typed back at the REPL's registry word for word, is
/// taken, and the store after it holds the same two rows: the row the key had, under
/// its DID as stored, with its label and address, and no second row for the key
/// (kottonllc/kotton#597, 30A).
#[tokio::test]
async fn the_peer_add_line_peer_show_prints_is_one_the_daemon_takes() {
    use kotton_crypto::DidKeyMethod;
    use kotton_peer::daemon::db::{list_paired_nodes, seed_paired_node_as_stored};

    let mut env = TestEnv::spawn().await;
    env.client.create_user(USER, TEST_PASSPHRASE).await.expect("create_user");
    let token = env.client.session_token.clone().expect("create_user binds a session");
    let mut client = KottonClient::connect_to(env.endpoint.clone()).await.expect("connect");
    client.authenticate(&token).await.expect("authenticate as the REPL's identity");
    let mut state = ShellState::new(USER.to_string(), Arc::new(Mutex::new(client)));
    let executor = kotton_cli::bridge::repl_executor();

    let key = |seed: u8| kotton_crypto::ed25519::verifying_key(&ed25519_dalek::SigningKey::from_bytes(&[seed; 32]));
    let (laptop, phone) = (key(61), key(62));
    let derived = DidKeyMethod::from_public_key(&laptop).to_string();
    let spelled = DidKeyMethod::spelled_otherwise(phone.as_bytes()).to_string();
    assert_ne!(spelled, DidKeyMethod::from_public_key(&phone).to_string());
    let db = env.daemon.machine_db();
    seed_paired_node_as_stored(&db, "laptop", USER, &derived, laptop.as_bytes(), "[\"127.0.0.1:7\"]", 5, None)
        .await
        .expect("a row under the key's derivation");
    seed_paired_node_as_stored(&db, "phone", USER, &spelled, phone.as_bytes(), "[\"[::1]:9\"]", 5, None)
        .await
        .expect("a row under another spelling of the key's did:key");
    let before = list_paired_nodes(&db, USER).await.expect("the rows");
    assert_eq!(before.len(), 2, "{before:?}");

    for (label, k, stored) in [("laptop", &laptop, &derived), ("phone", &phone, &spelled)] {
        let shown = executor
            .registry()
            .execute("peer", &["show".to_string(), label.to_string()], &mut state)
            .await
            .unwrap_or_else(|e| panic!("peer show {label}: {e:#}"));
        assert!(matches!(shown.exit_code, ExitCode::Success), "`peer show {label}` failed: {:?}", shown.out);
        let [Out::Record(pairs)] = shown.out.as_slice() else {
            panic!("`peer show {label}` is not one record: {:?}", shown.out)
        };
        let line = pairs
            .iter()
            .find(|(k, _)| k == "to add it")
            .map(|(_, v)| v.clone())
            .unwrap_or_else(|| panic!("`peer show {label}` has no `peer add` row: {pairs:?}"));
        let words: Vec<String> = line.split_whitespace().map(str::to_owned).collect();
        assert_eq!(words.first().map(String::as_str), Some("peer"), "{line}");

        let added = executor
            .registry()
            .execute("peer", &words[1..], &mut state)
            .await
            .unwrap_or_else(|e| panic!("`{line}`: {e:#}"));
        assert!(matches!(added.exit_code, ExitCode::Success), "the daemon refused `{line}`: {:?}", added.out);

        let after = list_paired_nodes(&db, USER).await.expect("the rows");
        assert_eq!(after.len(), 2, "`{line}` added a row: {after:?}");
        let mine: Vec<_> = after.iter().filter(|n| n.public_key == *k.as_bytes()).collect();
        let was = before.iter().find(|n| n.public_key == *k.as_bytes()).expect("the row before");
        assert_eq!(mine.len(), 1, "`{line}`: {after:?}");
        assert_eq!(
            (mine[0].id.as_str(), mine[0].device_did.to_string(), &mine[0].addresses),
            (label, stored.clone(), &was.addresses),
            "`{line}` did not leave the key's row as it was, under its DID as stored"
        );
    }
}
