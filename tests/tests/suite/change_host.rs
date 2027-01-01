// SPDX-License-Identifier: AGPL-3.0-or-later
//! A person's drive moved to another host, and the words they made before it.
//!
//! Two hosts and two computers of one person. The second computer joined before the new host
//! existed. A computer that joined enrols no host, and a host admits a computer its person's first
//! one introduces at a pairing, so the two computers are paired once more after the first enrols
//! the new host. The new host was away when the words were made, so neither it nor the second
//! computer holds a sealed recovery copy, or the log since. The move is run from the second
//! computer: what the new host serves came from the old host.

use crate::cli_identity::{alice_and_her_vault, joins_from, Machine, Words};
use crate::common::cli::{said, session_file};
use crate::drive_sync::{sealed_in, trees_at};
use crate::vault::{RunningVault, VaultIdentity};
use kotton_wire::ipc::FIRST_DRIVE_NAME;

const USER: &str = "alice";

/// What `vault` keeps of the person's sealed recovery copies, where it keeps any.
fn copies_at(vault: &RunningVault) -> std::path::PathBuf {
    kotton_identity::provisioning::recovery_bundle_path(&vault.base_path, USER)
}

/// Alice's first computer, a second that joined it, the host her drive is on, the words she made,
/// and a second host the first computer enrolled, which was away when she made them.
async fn a_new_host_with_no_copy_and_a_joined_computer() -> (Machine, Machine, RunningVault, Words, RunningVault, VaultIdentity) {
    let (hers, old) = alice_and_her_vault(true).await;
    let joined = joins_from(&hers).await;
    let new = crate::vault::spawn_vault("the new host").await;
    let token = hers.env.client.session_token.clone().expect("create_user bound a session");
    let mut alice = crate::common::connect_when_ready(&hers.env.endpoint, "her first computer").await;
    alice.authenticate(&token).await.expect("present the session");
    let (alice, new_id) = crate::vault::enrol_vault_from(alice, "device-a", &new, USER, "new-host").await;
    let token = std::fs::read_to_string(session_file(&joined.env.base_dir, USER)).expect("the joined computer's session");
    let mut second = crate::common::connect_when_ready(&joined.env.endpoint, "the joined computer").await;
    second.authenticate(token.trim()).await.expect("present the session");
    let full = kotton_schemas::membership::Posture::Full;
    let (_, second, _) = crate::common::enroll_streamed_as(alice, second, USER, "device-a", "device-b", full).await;
    joined.cli.seed_session(USER, second.session_token.as_deref().expect("the pairing left a session"));

    let away = new.goes_off().await;
    let words = hers.adds_words();
    let new = away.starts("the new host").await;
    assert!(!copies_at(&new).exists(), "the premise: the new host was handed no copy");
    assert!(!kotton_identity::provisioning::recovery_bundle_path(&joined.env.base_dir, USER).exists(), "nor was the joined computer");
    let log = |base: &std::path::Path| kotton_identity::kel_store::load_chain(base, USER).unwrap();
    assert!(log(&joined.env.base_dir).len() < log(&old.base_path).len(), "the premise: it was not told of the words");
    (hers, joined, old, words, new, new_id)
}

fn moves(machine: &Machine) -> std::process::Output {
    machine.cli.run(&["drive", "--user", USER, "move", FIRST_DRIVE_NAME, "--to", "new-host"])
}

/// **The old host keeps the drive until the new one serves the words made earlier.** The move is
/// run from the joined computer. With both computers gone and the old host stopped, a clean
/// machine given the words made on the first computer and the new host's line brings back every
/// file. The old host is not left: it still has the log and the copy it had.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_old_host_keeps_the_drive_until_the_new_one_serves_the_words_made_earlier() {
    let (hers, joined, old, words, new, new_id) = a_new_host_with_no_copy_and_a_joined_computer().await;
    let log = |host: &RunningVault| kotton_identity::kel_store::load_chain(&host.base_path, USER).unwrap();
    let had = (std::fs::read(copies_at(&old)).expect("the old host's copy"), log(&old));

    let moved = moves(&joined);
    assert!(moved.status.success(), "the move failed.\n{}", said(&moved));
    assert!(!said(&moved).contains("paper"), "{}", said(&moved));
    assert!((std::fs::read(copies_at(&old)).unwrap(), log(&old)) == had, "the old host's log or copy changed");
    assert!(log(&new) == had.1, "the new host's log is not the old host's");

    drop((hers, joined));
    old.stop().await;
    let clean = Machine::clean().await;
    let recovered = clean.recovers_with(&Words { phrase: words.phrase, line: new_id.line() });
    assert!(recovered.ok, "the words made before the move did not recover at the new host.\n{recovered}");
    clean.holds_her_things("after the move", &recovered).await;
}

/// **A new host that does not keep the copy is not moved to.** One that cannot store it, and then
/// one that says it did and serves another: each move refuses and says why, the old host holds
/// the drive whole, object for object, and lists it, the new one has no tree of it, and the old
/// host still answers the words with every file.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_host_that_does_not_keep_the_copy_is_not_moved_to() {
    let (hers, joined, old, words, new, _) = a_new_host_with_no_copy_and_a_joined_computer().await;
    let at_old = || async {
        let mut trees = Vec::new();
        for tree in trees_at(&old) {
            trees.push((tree.clone(), sealed_in(&old, &tree).await));
        }
        trees
    };
    let (whole, before) = (at_old().await, trees_at(&new));
    assert!(whole.iter().any(|(_, objects)| !objects.is_empty()), "the premise: the old host holds the drive");

    let refuses = |case: &str| {
        let out = moves(&joined);
        assert!(!out.status.success(), "{case}: the drive was moved.\n{}", said(&out));
        for says in ["was not moved", "is still on", "could not keep what gets you back in"] {
            assert!(said(&out).contains(says), "{case}: the refusal does not say `{says}`.\n{}", said(&out));
        }
    };

    // A directory where its file goes: nothing is stored.
    std::fs::create_dir(copies_at(&new)).expect("stand in the way of the copy");
    refuses("a host that cannot store it");
    assert!(at_old().await == whole && trees_at(&new) == before, "the refused move retired or left something");

    // A copy under the same words with one byte other: the host keeps the one it has, and says `Ok`.
    std::fs::remove_dir(copies_at(&new)).unwrap();
    let mut other: serde_json::Value = serde_json::from_slice(&std::fs::read(copies_at(&old)).unwrap()).unwrap();
    for copy in other["copies"].as_object_mut().expect("the copies, by words").values_mut() {
        let sealed = copy["master_secret"]["ciphertext"].as_str().unwrap();
        let first = if sealed.starts_with('0') { "1" } else { "0" };
        copy["master_secret"]["ciphertext"] = format!("{first}{}", &sealed[1..]).into();
    }
    std::fs::write(copies_at(&new), other.to_string()).unwrap();
    refuses("a host that serves another");
    assert!(at_old().await == whole && trees_at(&new) == before, "the refused move retired or left something");

    let listed = joined.cli.run(&["drive", "--user", USER, "list", "--json"]);
    let drives: serde_json::Value = serde_json::from_slice(&listed.stdout).unwrap_or_else(|e| panic!("{e}\n{}", said(&listed)));
    let personal: Vec<_> = drives.as_array().unwrap().iter().filter(|d| d["name"] == FIRST_DRIVE_NAME).collect();
    assert!(personal.len() == 1 && personal[0].to_string().contains("\"vault\""), "{}", said(&listed));

    drop((hers, joined));
    let clean = Machine::clean().await;
    let recovered = clean.recovers_with(&words);
    assert!(recovered.ok, "the old host no longer answers the words.\n{recovered}");
    clean.holds_her_things("after the refused moves", &recovered).await;
}
