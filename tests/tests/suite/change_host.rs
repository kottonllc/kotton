// SPDX-License-Identifier: AGPL-3.0-or-later
//! A person's drive moved to another host, and the words they made before it.
//!
//! Two hosts and two computers of one person. The second computer joined before the new host
//! existed. A computer that joined enrols no host; the first one enrols the new host and introduces
//! the second there, so the two are paired once. What the second is not told is where the new host
//! is: the harness gives it the address. In the cases of a move, the new host was away when the
//! words were made, so neither it nor the second computer holds a sealed recovery copy, or the log
//! since. The move is run from the second computer: what the new host serves came from the old one.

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

/// A new host that `hers` enrols.
async fn a_host_enrolled_later(hers: &Machine) -> (RunningVault, VaultIdentity) {
    let new = crate::vault::spawn_vault("the new host").await;
    let token = hers.env.client.session_token.clone().expect("create_user bound a session");
    let mut alice = crate::common::connect_when_ready(&hers.env.endpoint, "her first computer").await;
    alice.authenticate(&token).await.expect("present the session");
    let (_, new_id) = crate::vault::enrol_vault_from(alice, "device-a", &new, USER, "new-host").await;
    (new, new_id)
}

/// `joined` finds the new host in the person's set at its next pass, and is given its address.
async fn finds_the_new_host(hers: &Machine, joined: &Machine, new_id: &VaultIdentity) {
    for machine in [hers, joined] {
        let synced = machine.cli.run(&["sync", "--user", USER]);
        assert!(synced.status.success(), "a pass.\n{}", said(&synced));
    }
    let token = std::fs::read_to_string(session_file(&joined.env.base_dir, USER)).expect("the joined computer's session");
    let mut second = crate::common::connect_when_ready(&joined.env.endpoint, "the joined computer").await;
    second.authenticate(token.trim()).await.expect("present the session");
    second.peer_add(USER, "new-host", &new_id.did, &new_id.pubkey_hex, new_id.op_addr).await.expect("the new host's address");
}

/// Alice's first computer, a second that joined it, the host her drive is on, the words she made,
/// and a second host the first computer enrolled, which was away when she made them.
async fn a_new_host_with_no_copy_and_a_joined_computer() -> (Machine, Machine, RunningVault, Words, RunningVault, VaultIdentity) {
    let (hers, old) = alice_and_her_vault(true).await;
    let joined = joins_from(&hers).await;
    let (new, new_id) = a_host_enrolled_later(&hers).await;
    finds_the_new_host(&hers, &joined, &new_id).await;

    let away = new.goes_off().await;
    let words = hers.adds_words();
    let new = away.starts("the new host").await;
    assert!(!copies_at(&new).exists(), "the premise: the new host was handed no copy");
    assert!(!kotton_identity::provisioning::recovery_bundle_path(&joined.env.base_dir, USER).exists(), "nor was the joined computer");
    let log = |base: &std::path::Path| kotton_identity::kel_store::load_chain(base, USER).unwrap();
    assert!(log(&joined.env.base_dir).len() < log(&old.base_path).len(), "the premise: it was not told of the words");
    (hers, joined, old, words, new, new_id)
}

/// The copies `old` keeps, each with one byte of it other and signed again by `hers`, which holds
/// the identity.
fn another_signed_copy(hers: &Machine, old: &RunningVault) -> String {
    let runtime = hers.env.daemon.runtime();
    let identity = kotton_identity::identity_signing_key_for(USER, runtime.secrets()).expect("the identity's key");
    let mut file: serde_json::Value = serde_json::from_slice(&std::fs::read(copies_at(old)).unwrap()).unwrap();
    for (words, copy) in file["copies"].as_object_mut().expect("the copies, by words") {
        let sealed = copy["master_secret"]["ciphertext"].as_str().unwrap();
        let first = if sealed.starts_with('0') { "1" } else { "0" };
        copy["master_secret"]["ciphertext"] = format!("{first}{}", &sealed[1..]).into();
        let bytes = |hex: &str| <[u8; 32]>::try_from(hex::decode(hex).unwrap()).unwrap();
        let made = copy.as_object_mut().unwrap().remove("made").expect("the premise: the copy is signed");
        let event = bytes(made["event"].as_str().unwrap());
        let signature = kotton_crypto::recovery_copy::sign(&copy.to_string(), &bytes(words), &event, &identity);
        copy["made"] = serde_json::json!({ "event": made["event"], "signature": hex::encode(signature) });
    }
    file.to_string()
}

/// The file at `path` with the signature of each copy left out, as it was before copies were signed.
fn unsigned(path: &std::path::Path) -> String {
    let mut file: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    for copy in file["copies"].as_object_mut().expect("the copies, by words").values_mut() {
        copy.as_object_mut().unwrap().remove("made").expect("the premise: the copy is signed");
    }
    file.to_string()
}

fn moves(machine: &Machine) -> std::process::Output {
    machine.cli.run(&["drive", "--user", USER, "move", FIRST_DRIVE_NAME, "--to", "new-host"])
}

/// **A host enrolled later admits the computer that joined before it.** The two computers are
/// paired once, before the host exists. When its enrolment ends, before either computer's next
/// pass, the host holds a row for the joined computer's key. Given the
/// address, that computer moves the drive there and syncs with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_host_enrolled_later_admits_the_computer_that_joined_before_it() {
    let (hers, _old) = alice_and_her_vault(true).await;
    let joined = joins_from(&hers).await;
    let (new, new_id) = a_host_enrolled_later(&hers).await;
    let db = kvaultd::instance::machine_db(&new.base_path);
    let db = std::sync::Arc::new(kotton_device::db::open_machine_db(db).await.expect("the host's database"));
    let theirs = kotton_peer::daemon::db::list_paired_nodes(&db, USER).await.expect("the host's rows");
    let key = joined.env.daemon.runtime().device_did_of(USER).expect("the joined computer's key");
    assert!(theirs.iter().any(|row| row.device_did.to_string() == key), "the host holds no row for {key}: {theirs:?}");

    finds_the_new_host(&hers, &joined, &new_id).await;
    for args in [vec!["drive", "--user", USER, "move", FIRST_DRIVE_NAME, "--to", "new-host"], vec!["sync", "--user", USER]] {
        let out = joined.cli.run(&args);
        assert!(out.status.success(), "the joined computer's {args:?}.\n{}", said(&out));
    }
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

    // Another copy under the same words, which the identity signed too: the host keeps the one it
    // has, and says `Ok`.
    std::fs::remove_dir(copies_at(&new)).unwrap();
    std::fs::write(copies_at(&new), another_signed_copy(&hers, &old)).unwrap();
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

/// **A host that held a copy it cannot check takes the first computer's own.** Every copy is as it
/// was before copies were signed, and the new host has other bytes under the same words. From the
/// joined computer, which has no copy, the move is refused and says where to run it, and neither
/// host's copy changes. From the first computer it goes: the copy is signed there, the new host's
/// file is the first computer's, and a clean machine recovers with the words from that host alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_host_that_held_an_unchecked_copy_takes_the_first_computers_own() {
    let (hers, joined, old, words, new, new_id) = a_new_host_with_no_copy_and_a_joined_computer().await;
    let hers_at = kotton_identity::provisioning::recovery_bundle_path(&hers.env.base_dir, USER);
    for path in [&hers_at, &copies_at(&old)] {
        std::fs::write(path, unsigned(path)).unwrap();
    }
    let mut other: serde_json::Value = serde_json::from_slice(&std::fs::read(copies_at(&old)).unwrap()).unwrap();
    for copy in other["copies"].as_object_mut().unwrap().values_mut() {
        copy["master_secret"]["ciphertext"] = "00".repeat(48).into();
    }
    std::fs::write(copies_at(&new), other.to_string()).unwrap();

    let kept = || [&old, &new].map(|host| (std::fs::read(copies_at(host)).unwrap(), trees_at(host)));
    let before = kept();
    let refused = moves(&joined);
    assert!(!refused.status.success(), "a copy nothing checked was handed on.\n{}", said(&refused));
    for says in ["was not moved", "is still on", "Run the move from the computer where"] {
        assert!(said(&refused).contains(says), "the refusal does not say `{says}`.\n{}", said(&refused));
    }
    assert!(kept() == before, "the refused move changed a copy or a tree at a host");

    let moved = moves(&hers);
    assert!(moved.status.success(), "the first computer's move failed.\n{}", said(&moved));
    let (at_new, own) = (std::fs::read_to_string(copies_at(&new)).unwrap(), std::fs::read_to_string(&hers_at).unwrap());
    assert_eq!(at_new, own, "the new host's file is not the first computer's");
    assert!(own.contains("\"made\""), "the first computer did not sign its copy: {own}");

    drop((hers, joined));
    old.stop().await;
    let clean = Machine::clean().await;
    let recovered = clean.recovers_with(&Words { phrase: words.phrase, line: new_id.line() });
    assert!(recovered.ok, "the words did not recover at the new host.\n{recovered}");
    clean.holds_her_things("from the new host alone", &recovered).await;
}
