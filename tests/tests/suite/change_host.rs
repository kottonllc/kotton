// SPDX-License-Identifier: AGPL-3.0-or-later
//! A person's drive moved to another host, and the words they made before it.
//!
//! Two hosts and two computers of one person. The second computer joined before the new host
//! existed. A computer that joined enrols no host; the first one enrols the new host and introduces
//! the second there, so the two are paired once. What the second is not told is where the new host
//! is: it opens the host file the first wrote, and the harness gives no computer an address. In the
//! cases of a move, the new host was away when the
//! words were made, so it holds no sealed recovery copy and no log since. The second computer was on,
//! and was handed both when the words were made, as every computer of a person's is. The move is
//! run from it: what the new host serves came from it or from the old host, whose copies are one.

mod window;

use crate::cli_identity::{alice_and_her_vault, joins_from, Machine, Words};
use crate::common::cli::{said, session_file};
use crate::drive_sync::{sealed_in, trees_at};
use crate::vault::{RunningVault, VaultIdentity};
use kotton_wire::ipc::FIRST_DRIVE_NAME;
use kotton_wire::line::InstanceLine;

const USER: &str = "alice";

/// What `vault` keeps of the person's sealed recovery copies, where it keeps any.
pub(crate) fn copies_at(vault: &RunningVault) -> std::path::PathBuf {
    kotton_identity::provisioning::recovery_bundle_path(&vault.base_path, USER)
}

/// A new host that `hers` enrols.
pub(crate) async fn a_host_enrolled_later(hers: &Machine) -> (RunningVault, VaultIdentity) {
    let new = crate::vault::spawn_vault("the new host").await;
    let token = hers.env.client.session_token.clone().expect("create_user bound a session");
    let mut alice = crate::common::connect_when_ready(&hers.env.endpoint, "her first computer").await;
    alice.authenticate(&token).await.expect("present the session");
    let (_, new_id) = crate::vault::enrol_vault_from(alice, "device-a", &new, USER, "new-host").await;
    (new, new_id)
}

/// `kotton sync` on `machine`, which does not fail.
pub(crate) fn a_pass(machine: &Machine) {
    let synced = machine.cli.run(&["sync", "--user", USER]);
    assert!(synced.status.success(), "a pass.\n{}", said(&synced));
}

/// `kotton host open`, at no terminal: whatever it asked would fail it.
fn opens(machine: &Machine, file: &std::path::Path) -> std::process::Output {
    machine.cli.run(&["host", "--user", USER, "open", file.to_str().expect("a test's path is text")])
}

/// `machine` opens `file` and is told the host is reached at the address in it.
fn reaches(machine: &Machine, file: &std::path::Path) {
    let opened = opens(machine, file);
    let (_, at) = InstanceLine::vault(&std::fs::read_to_string(file).unwrap()).expect("a host's line");
    assert!(opened.status.success() && said(&opened).contains(&format!("is reached at {at}.")), "{}", said(&opened));
}

/// A connection to `machine`'s daemon, on the session kept there.
pub(crate) async fn on(machine: &Machine) -> kotton::KottonClient {
    let token = std::fs::read_to_string(session_file(&machine.env.base_dir, USER)).expect("the computer's session");
    let mut client = crate::common::connect_when_ready(&machine.env.endpoint, "her computer").await;
    client.authenticate(token.trim()).await.expect("present the session");
    client
}

/// What is written on either computer is on the other after a pass of each.
pub(crate) async fn an_edit_passes_each_way(case: &str, one: &Machine, other: &Machine) {
    for (n, (from, to)) in [(one, other), (other, one)].into_iter().enumerate() {
        let (name, body) = (format!("{case} {n}.txt"), format!("{case}, the {n}"));
        on(from).await.write_file(USER, &name, body.as_bytes()).await.expect("write");
        a_pass(from);
        a_pass(to);
        let got = on(to).await.read_file(USER, &name).await.unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(got == body.as_bytes(), "{name} came changed");
    }
}

/// A clean machine given `words` and the host file `file`, by its path, has her things.
async fn a_clean_machine_recovers(case: &str, words: &Words, file: &[u8]) {
    let clean = Machine::clean().await;
    let path = clean.env.base_dir.join("from my other computer.kotton-host");
    std::fs::write(&path, file).unwrap();
    let given = Words { phrase: words.phrase.clone(), line: path.to_str().unwrap().to_string() };
    let recovered = clean.recovers_with(&given);
    assert!(recovered.ok, "{case}: the words and the host file did not recover.\n{recovered}");
    clean.holds_her_things(case, &recovered).await;
}

/// `joined` finds the new host in the person's set at its next pass, and opens the host file
/// `hers` wrote.
pub(crate) async fn finds_the_new_host(hers: &Machine, joined: &Machine) {
    a_pass(hers);
    a_pass(joined);
    reaches(joined, &hers.writes_host_file(Some("new-host")));
}

/// Alice's first computer, a second that joined it, the host her drive is on, the words she made,
/// and a second host the first computer enrolled, which was away when she made them.
async fn a_new_host_with_no_copy_and_a_joined_computer() -> (Machine, Machine, RunningVault, Words, RunningVault, VaultIdentity) {
    let (hers, old) = alice_and_her_vault(true).await;
    let joined = joins_from(&hers).await;
    let (new, new_id) = a_host_enrolled_later(&hers).await;
    finds_the_new_host(&hers, &joined).await;
    crate::recovery_copies::is_reached_from(&joined, &hers).await;

    let away = new.goes_off().await;
    let words = hers.adds_words();
    let new = away.starts("the new host").await;
    assert!(!copies_at(&new).exists(), "the premise: the new host was handed no copy");
    let held = std::fs::read(kotton_identity::provisioning::recovery_bundle_path(&joined.env.base_dir, USER));
    assert!(held.expect("the joined computer was handed a copy") == std::fs::read(copies_at(&old)).unwrap(), "the two hold another");
    let log = |base: &std::path::Path| kotton_identity::kel_store::load_chain(base, USER).unwrap();
    assert!(log(&joined.env.base_dir) == log(&old.base_path), "the premise: it was told of the words");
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
pub(crate) fn unsigned(path: &std::path::Path) -> String {
    let mut file: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    for copy in file["copies"].as_object_mut().expect("the copies, by words").values_mut() {
        copy.as_object_mut().unwrap().remove("made").expect("the premise: the copy is signed");
    }
    file.to_string()
}

pub(crate) fn moves(machine: &Machine) -> std::process::Output {
    machine.cli.run(&["drive", "--user", USER, "move", FIRST_DRIVE_NAME, "--to", "new-host"])
}

/// **A host enrolled later admits the computer that joined before it.** The two computers are
/// paired once, before the host exists. When its enrolment ends, before either computer's next
/// pass, the host holds a row for the joined computer's key. Given the
/// host file, that computer moves the drive there and syncs with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_host_enrolled_later_admits_the_computer_that_joined_before_it() {
    let (hers, _old) = alice_and_her_vault(true).await;
    let joined = joins_from(&hers).await;
    let (new, _) = a_host_enrolled_later(&hers).await;
    let db = kvaultd::instance::machine_db(&new.base_path);
    let db = std::sync::Arc::new(kotton_device::db::open_machine_db(db).await.expect("the host's database"));
    let theirs = kotton_peer::daemon::db::list_paired_nodes(&db, USER).await.expect("the host's rows");
    let key = joined.env.daemon.runtime().device_did_of(USER).expect("the joined computer's key");
    assert!(theirs.iter().any(|row| row.device_did.to_string() == key), "the host holds no row for {key}: {theirs:?}");

    finds_the_new_host(&hers, &joined).await;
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
/// joined computer, whose copy is removed and which no host can give one it checks, the move is refused and says where to run it, and neither
/// host's copy changes. From the first computer it goes: the copy is signed there, the new host's
/// file is the first computer's, and a clean machine recovers with the words from that host alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_host_that_held_an_unchecked_copy_takes_the_first_computers_own() {
    let (hers, joined, old, words, new, new_id) = a_new_host_with_no_copy_and_a_joined_computer().await;
    let hers_at = kotton_identity::provisioning::recovery_bundle_path(&hers.env.base_dir, USER);
    for path in [&hers_at, &copies_at(&old)] {
        std::fs::write(path, unsigned(path)).unwrap();
    }
    std::fs::remove_file(kotton_identity::provisioning::recovery_bundle_path(&joined.env.base_dir, USER)).unwrap();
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

/// **A second computer opens the host file and syncs with the new host.** The first computer enrols
/// the new host, and each passes once with the host it has. The second then holds the new one as
/// its person's, with nowhere to reach it. The first moves the drive there and writes the file; the
/// second opens it and is asked nothing. An edit passes each way, and again with the old host
/// stopped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_computer_opens_the_host_file_and_syncs_with_the_new_host() {
    let (hers, old) = alice_and_her_vault(true).await;
    let joined = joins_from(&hers).await;
    let (_new, new_id) = a_host_enrolled_later(&hers).await;
    a_pass(&hers);
    a_pass(&joined);
    let moved = moves(&hers);
    assert!(moved.status.success(), "the move failed.\n{}", said(&moved));
    let file = hers.writes_host_file(None);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), format!("{}\n", new_id.line()), "it is of the host the drive is on now");

    let held = on(&joined).await.list_nodes(USER).await.unwrap().rows;
    let of_new: Vec<_> = held.iter().filter(|row| hex::encode(row.public_key) == new_id.pubkey_hex).collect();
    assert!(matches!(of_new[..], [row] if row.addresses.is_empty()), "one row, and no address: {held:?}");

    reaches(&joined, &file);
    an_edit_passes_each_way("with both hosts up", &hers, &joined).await;
    old.stop().await;
    an_edit_passes_each_way("with the old host gone", &hers, &joined).await;
}

/// **A second computer that had no pass between the enrolment and the move is told to be added
/// again, and that is what brings it to the new host.** The person's records move with the drive,
/// so its pass after the move, with the host it has, tells it of no other. The file is then of a
/// host it does not hold: nothing of it changes. Added again from the first computer, it syncs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_computer_with_no_pass_before_the_move_is_added_again() {
    is_added_again(false).await;
}

/// **The same holds where the first computer alone had a pass between them.**
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pass_by_the_first_computer_alone_before_the_move_ends_the_same() {
    is_added_again(true).await;
}

/// The second computer had no pass between the enrolment and the move; the first had one where
/// `first_passes`. A computer that is open passes by itself, so the second is locked from before the
/// enrolment until after the move.
async fn is_added_again(first_passes: bool) {
    let (hers, old) = alice_and_her_vault(true).await;
    let joined = joins_from(&hers).await;
    joined.env.lock_as_a_restart_would(USER).await;
    let (_new, _) = a_host_enrolled_later(&hers).await;
    if first_passes {
        a_pass(&hers);
    }
    let moved = moves(&hers);
    assert!(moved.status.success(), "the move failed.\n{}", said(&moved));
    let file = hers.writes_host_file(None);

    let mut opening = crate::common::connect_when_ready(&joined.env.endpoint, "her second computer").await;
    let unlocked = opening.unlock_with_pin(USER, crate::common::TEST_PASSPHRASE).await;
    assert!(matches!(unlocked, Ok(kotton::PinUnlock::Unlocked)), "her second computer does not open: {unlocked:?}");
    joined.cli.seed_session(USER, opening.session_token.as_deref().expect("the unlock opened a session"));
    a_pass(&joined);
    let rows = || async { format!("{:?}", on(&joined).await.list_nodes(USER).await.unwrap().rows) };
    let before = rows().await;
    let opened = opens(&joined, &file);
    assert_eq!(opened.status.code(), Some(1), "{}", said(&opened));
    for says in ["This computer does not have that host.", "add this computer again from one that uses it"] {
        assert!(said(&opened).contains(says), "{}", said(&opened));
    }
    assert_eq!(rows().await, before);

    let (have, new) = (on(&hers).await, on(&joined).await);
    let full = kotton_schemas::membership::Posture::Full;
    drop(crate::common::enroll_streamed_as(have, new, USER, "device-a", "device-b", full).await);
    old.stop().await;
    an_edit_passes_each_way("added again", &hers, &joined).await;
}

/// **A clean machine recovers from the host file and the words made earlier.** The words were made
/// before the move, and the file is the one the first computer wrote after it. Both computers are
/// gone and the old host is stopped; every file comes back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_clean_machine_recovers_from_the_host_file_and_the_words_made_earlier() {
    let (hers, joined, old, words, _new, _) = a_new_host_with_no_copy_and_a_joined_computer().await;
    let moved = moves(&hers);
    assert!(moved.status.success(), "the move failed.\n{}", said(&moved));
    let file = std::fs::read(hers.writes_host_file(None)).unwrap();
    drop((hers, joined));
    old.stop().await;
    a_clean_machine_recovers("after the move", &words, &file).await;
}

/// **A host whose folder moved is reached again by its file.** It is stopped, its state folder is
/// moved and it is started at another address: its line shows the key it had. The first computer
/// opens a file made from that line, and is asked nothing; it writes the file, the second opens it,
/// and both sync. The words made before recover with it on a clean machine.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_host_whose_folder_moved_is_reached_again_by_its_file() {
    let (hers, host) = alice_and_her_vault(true).await;
    let words = hers.adds_words();
    let joined = joins_from(&hers).await;
    an_edit_passes_each_way("before", &hers, &joined).await;
    let (key, was_at) = InstanceLine::vault(&words.line).unwrap();

    let (moved, _nothing_else_is_there) = host.goes_off().await.moves();
    let moved = moved.starts("the host in its new folder").await;
    assert_eq!(moved.vault.line().key, key, "the host's line shows another key");
    let at = std::net::SocketAddr::from(([127, 0, 0, 1], crate::common::peer_port(moved.vault.runtime())));
    assert_ne!(at, was_at, "the premise: it is at another address");

    let by_hand = hers.env.base_dir.join("my host.txt");
    let line = InstanceLine::new(kotton_wire::ipc::OperatedService::Vault, &at.to_string(), moved.vault.line().key).unwrap();
    std::fs::write(&by_hand, line.to_text()).unwrap();
    reaches(&hers, &by_hand);
    let file = hers.writes_host_file(None);
    reaches(&joined, &file);
    // Opened again, it is reached as it was.
    reaches(&joined, &file);
    an_edit_passes_each_way("after", &hers, &joined).await;

    let file = std::fs::read(file).unwrap();
    drop((hers, joined));
    a_clean_machine_recovers("after the host's folder moved", &words, &file).await;
}

/// **A file for a host this computer does not hold changes nothing.** A key it does not have, at an
/// address the test listens at: its rows are as they were, and the listener hears nothing. Another
/// key at the address of the host it has is another host's: its rows are as they were.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_for_a_host_this_computer_does_not_hold_changes_nothing() {
    let (hers, _host) = alice_and_her_vault(true).await;
    let rows = || async { format!("{:?}", on(&hers).await.list_nodes(USER).await.unwrap().rows) };
    let before = rows().await;
    let held = InstanceLine::vault(&std::fs::read_to_string(hers.writes_host_file(None)).unwrap()).unwrap();
    let listener = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();

    let another = ed25519_dalek::SigningKey::from_bytes(&[5; 32]).verifying_key().to_bytes();
    let file = hers.env.base_dir.join("host.kotton-host");
    for (at, says) in [
        (listener.local_addr().unwrap(), "This computer does not have that host."),
        (held.1, "this file is another host's. Nothing was changed."),
    ] {
        let line = InstanceLine::new(kotton_wire::ipc::OperatedService::Vault, &at.to_string(), another).unwrap();
        std::fs::write(&file, kotton_wire::host_file::write(&line)).unwrap();
        let opened = opens(&hers, &file);
        assert_eq!(opened.status.code(), Some(1), "{}", said(&opened));
        assert!(said(&opened).contains(says), "{at}: {}", said(&opened));
        assert_eq!(rows().await, before, "{at}: a row changed");
    }
    // The command ends when the daemon is done with the file, so a dial would have been made.
    let heard = listener.recv_from(&mut [0; 2048]);
    assert!(heard.as_ref().is_err_and(|e| e.kind() == std::io::ErrorKind::WouldBlock), "the listener heard {heard:?}");

    for (held, says) in [("kotton", "is no host file"), (&"x".repeat(5000), "over 4 KB")] {
        std::fs::write(&file, held).unwrap();
        let opened = opens(&hers, &file);
        assert!(opened.status.code() == Some(2) && said(&opened).contains(says), "{}", said(&opened));
    }
}
