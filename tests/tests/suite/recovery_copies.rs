// SPDX-License-Identifier: AGPL-3.0-or-later
//! Every computer of a person's holds the sealed copy their words open.
//!
//! A computer that joins is handed the copies with the person's log. One that holds none, or was
//! away when words were made, takes them from a host at its next pass, and keeps those its log
//! shows the identity signed. Where a case says from whom a copy came, every other holder is
//! stopped, or was away, before it could have handed it. A computer that is away here is locked as
//! a restart leaves it: it passes with no host and answers no other computer.

use crate::change_host::{
    a_host_enrolled_later, a_pass, an_edit_passes_each_way, copies_at, finds_the_new_host, moves, on, unsigned,
};
use crate::cli_identity::{alice_and_her_vault, alice_with_words_and_a_joined_device, joins_from, Machine, Words};
use crate::common::TEST_PASSPHRASE;
use kotton_identity::kel_store::load_chain;
use kotton_identity::provisioning::{read_recovery_bundle, recovery_bundle_path};

const USER: &str = "alice";

/// The recovery file on `machine`, where there is one.
fn copies_on(machine: &Machine) -> Option<String> {
    std::fs::read_to_string(recovery_bundle_path(&machine.env.base_dir, USER)).ok()
}

/// Whether `machine` holds a copy `words` open.
fn opens_a_copy_on(machine: &Machine, words: &Words) -> bool {
    let seed = kotton_crypto::try_mnemonic_to_seed32(&words.phrase).expect("the words are a phrase");
    read_recovery_bundle(&machine.env.base_dir, USER, &seed).expect("the copies read").is_some()
}

/// `machine` comes back from being away: it is opened with its passphrase.
async fn comes_back(machine: &Machine) {
    let mut opening = crate::common::connect_when_ready(&machine.env.endpoint, "her second computer").await;
    let unlocked = opening.unlock_with_pin(USER, TEST_PASSPHRASE).await;
    assert!(matches!(unlocked, Ok(kotton::PinUnlock::Unlocked)), "her second computer does not open: {unlocked:?}");
    machine.cli.seed_session(USER, opening.session_token.as_deref().expect("the unlock opened a session"));
}

/// **A computer that joins holds the copy before it reaches any host.** The host is stopped through
/// the join: the second computer's file is the first one's, byte for byte.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_computer_that_joins_holds_the_copy_before_it_reaches_any_host() {
    let (hers, vault) = alice_and_her_vault(true).await;
    let words = hers.adds_words();
    let _off = vault.goes_off().await;
    let joined = joins_from(&hers).await;
    assert!(opens_a_copy_on(&joined, &words), "the join handed no copy the words open");
    assert_eq!(copies_on(&joined), copies_on(&hers));
}

/// **A computer that joined before takes the copy at its next pass**, and the first computer hands
/// it none: it was stopped. The second holds no copy, as one that joined before copies were handed
/// at a join; after a pass it holds the host's, byte for byte.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_computer_that_joined_before_takes_the_copy_at_its_next_pass() {
    let (hers, joined, vault, words) = alice_with_words_and_a_joined_device().await;
    drop(hers);
    joined.env.lock_as_a_restart_would(USER).await;
    std::fs::remove_file(recovery_bundle_path(&joined.env.base_dir, USER)).expect("the join handed it one");
    comes_back(&joined).await;
    a_pass(&joined);
    assert!(opens_a_copy_on(&joined, &words), "the pass brought no copy the words open");
    assert_eq!(copies_on(&joined).unwrap(), std::fs::read_to_string(copies_at(&vault)).unwrap());
}

/// **Words made while a computer was away reach it at its next pass.** There are two sets when it
/// joins. The first computer gives up the second, which a rotation with the first does, makes new
/// words, and is stopped before the other comes back. After one pass the other holds the host's
/// log, the copy under the new words and none under those given up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn words_made_while_a_computer_was_away_reach_it_at_its_next_pass() {
    let (hers, vault) = alice_and_her_vault(true).await;
    let (first, old) = (hers.adds_words(), hers.adds_words());
    let joined = joins_from(&hers).await;
    joined.env.lock_as_a_restart_would(USER).await;
    let held = load_chain(&joined.env.base_dir, USER).unwrap();
    let rotated = hers.cli.run_on_a_terminal(&["id", "rotate", USER], &[&first.phrase, TEST_PASSPHRASE]);
    assert!(rotated.ok, "the rotation.\n{rotated}");
    let new = hers.adds_words();
    drop(hers);
    let at_host = load_chain(&vault.base_path, USER).unwrap();
    assert!(at_host.len() == held.len() + 2 && load_chain(&joined.env.base_dir, USER).unwrap() == held, "the premise: it is behind");
    assert!(opens_a_copy_on(&joined, &old) && !opens_a_copy_on(&joined, &new), "the premise: it was handed nothing");

    comes_back(&joined).await;
    a_pass(&joined);
    assert_eq!(load_chain(&joined.env.base_dir, USER).unwrap(), at_host);
    assert!(opens_a_copy_on(&joined, &new) && !opens_a_copy_on(&joined, &old), "the copies it holds are not of the words in force");
}

/// `joined` listens, and `hers` holds where: two computers of a person's on one network, which no
/// harness computer is until it is told.
pub(crate) async fn is_reached_from(joined: &Machine, hers: &Machine) {
    joined.env.daemon.start_peer_listener_background(0).await.expect("her second computer listens");
    let runtime = joined.env.daemon.runtime();
    let at = std::net::SocketAddr::from(([127, 0, 0, 1], crate::common::peer_port(&runtime)));
    let did = runtime.device_did_of(USER).expect("its key");
    let db = hers.env.daemon.machine_db();
    kotton_peer::daemon::db::update_paired_node_address(&db, USER, &did, at).await.expect("where it is");
}

/// **A computer that is on is handed the copy where words are made**, one that holds none among
/// them: the host is stopped, so no pass brought it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn words_made_at_one_computer_are_handed_to_another_that_holds_no_copy() {
    let (hers, vault) = alice_and_her_vault(true).await;
    let joined = joins_from(&hers).await;
    is_reached_from(&joined, &hers).await;
    assert_eq!(copies_on(&joined), None, "the premise: there are no words yet");
    // The words' host file is written from what the computer records, so the host may be off.
    let _off = vault.goes_off().await;
    let words = hers.adds_words();
    assert!(opens_a_copy_on(&joined, &words), "the other computer was not handed the copy");
}

/// **A computer learns at its next pass that its person recovered elsewhere.** Her first computer
/// holds the identity's key and the words recover on a clean machine. After a pass the first
/// holds the host's log, which names the other's key. It makes no words and adds no device, which
/// it says in its own words with no code given out, and nothing of it changes. It is not shut out:
/// it passes again, and an edit goes each way between it and the one she recovered on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_computer_learns_at_its_next_pass_that_its_person_recovered_elsewhere() {
    let (hers, vault) = alice_and_her_vault(true).await;
    let words = hers.adds_words();
    let clean = Machine::clean().await;
    let recovered = clean.recovers_with(&words);
    assert!(recovered.ok, "{recovered}");
    a_pass(&hers);
    let log = load_chain(&hers.env.base_dir, USER).unwrap();
    assert_eq!(log, load_chain(&vault.base_path, USER).unwrap());
    let theirs = *clean.env.daemon.runtime().device_public_key(USER).expect("her key there").as_bytes();
    assert_eq!(log.last().unwrap().key_state.group_key, theirs, "the log names another key than the recovered one");

    let held = copies_on(&hers);
    let refused = hers.cli.run(&["id", "add-recovery", USER]);
    assert!(!refused.status.success(), "words were made by a retired key.\n{}", crate::common::cli::said(&refused));
    let full = kotton_schemas::membership::Posture::Full;
    let said = match on(&hers).await.device_add_stream(USER, None, 30, 0, full).await {
        Err(e) => e.to_string(),
        Ok(mut frames) => {
            let mut said = String::new();
            while let Some(frame) = frames.recv().await {
                assert!(!matches!(frame, kotton_wire::UserResponse::PairAdvertising { .. }), "it gave out a code");
                said += &format!("{frame:?}");
            }
            said
        }
    };
    assert!(said.contains("the key of your identity on this computer has been replaced by a newer one"), "{said}");
    assert!(load_chain(&hers.env.base_dir, USER).unwrap() == log && copies_on(&hers) == held, "a refusal changed something");

    a_pass(&hers);
    an_edit_passes_each_way("after she recovered elsewhere", &hers, &clean).await;
}

/// **A computer takes no copy from a host that it cannot check.** The host's copy has no signature,
/// and a pass keeps nothing of it. The first computer then hands the host its own, while the other
/// is away, and the other's next pass keeps that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_computer_takes_no_copy_from_a_host_that_it_cannot_check() {
    let (hers, joined, vault, words) = alice_with_words_and_a_joined_device().await;
    joined.env.lock_as_a_restart_would(USER).await;
    std::fs::write(copies_at(&vault), unsigned(&copies_at(&vault))).unwrap();
    std::fs::remove_file(recovery_bundle_path(&joined.env.base_dir, USER)).expect("the join handed it one");
    comes_back(&joined).await;
    a_pass(&joined);
    assert_eq!(copies_on(&joined), None, "a copy it cannot check was kept");

    joined.env.lock_as_a_restart_would(USER).await;
    hers.adds_words();
    comes_back(&joined).await;
    a_pass(&joined);
    assert!(opens_a_copy_on(&joined, &words), "the copy the first computer signed was not kept");
}

/// **The words get a person back on a joined computer when the first and the host are gone.** Both
/// are stopped and their folders removed. Given the words, the line of the host that is gone and a
/// new passphrase, the second computer has her files and opens under that passphrase, and the key
/// her log names is its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_words_get_a_person_back_on_a_joined_computer_when_the_first_and_the_host_are_gone() {
    let (hers, joined, vault, words) = alice_with_words_and_a_joined_device().await;
    a_pass(&joined);
    let folders = [hers.env.base_dir.clone(), vault.base_path.clone()];
    drop(hers);
    vault.stop().await;
    for folder in folders {
        // Gone with what ran there, or taken now.
        let _ = std::fs::remove_dir_all(&folder);
        assert!(!folder.exists(), "{folder:?}");
    }

    let recovered = joined.recovers_with(&words);
    let said = recovered.transcript.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(said.contains("'alice' is yours again on this device. You were recovered from this computer alone"), "{recovered}");
    let mut conn = joined.reads_her_things("with both gone").await;
    let opened = conn.unlock_with_pin(USER, crate::front_door::NEW_PASSPHRASE).await;
    assert!(matches!(opened, Ok(kotton::PinUnlock::Unlocked)), "{opened:?}");
    let own = *joined.env.daemon.runtime().device_public_key(USER).expect("her key on the device").as_bytes();
    assert_eq!(load_chain(&joined.env.base_dir, USER).unwrap().last().unwrap().key_state.group_key, own);
}

/// **A move from a joined computer hands the copy it holds.** The old host's copy is removed, and
/// the new host is handed none until the move: it serves the second computer's, and a clean machine
/// recovers from that host alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_move_from_a_joined_computer_hands_the_copy_it_holds() {
    let (hers, joined, old, words) = alice_with_words_and_a_joined_device().await;
    let (new, new_id) = a_host_enrolled_later(&hers).await;
    finds_the_new_host(&hers, &joined).await;
    drop(hers);
    for host in [&old, &new] {
        std::fs::remove_file(copies_at(host)).expect("each host was handed one");
    }

    let moved = moves(&joined);
    assert!(moved.status.success(), "the move failed.\n{}", crate::common::cli::said(&moved));
    assert!(!copies_at(&old).exists(), "the old host has a copy again");
    assert_eq!(std::fs::read_to_string(copies_at(&new)).unwrap(), copies_on(&joined).unwrap());
    drop(joined);
    old.stop().await;
    let clean = Machine::clean().await;
    let recovered = clean.recovers_with(&Words { phrase: words.phrase, line: new_id.line() });
    assert!(recovered.ok, "the words did not recover at the new host.\n{recovered}");
    clean.holds_her_things("from the new host alone", &recovered).await;
}
