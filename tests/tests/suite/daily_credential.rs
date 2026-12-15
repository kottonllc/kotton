// SPDX-License-Identifier: AGPL-3.0-or-later
//! Integration tests — the daily unlock credential (RFC-0053 steps 2 and 3).
//!
//! The property under test is a product one: **a daemon restart must not cost
//! the user their root secret.** Sessions live in daemon memory, so every
//! restart destroys them, and until step 2 the only credential that could mint
//! a new one was the recovery phrase — the mnemonic whose job under RFC-0031 is
//! to be the safety-deposit-box key, handled rarely. Asking for it several times
//! a day is what drives it into shell history and environment variables.
//!
//! These tests exercise the daemon half of that path over real IPC:
//! `GetUnlockMethods` before a session exists, `UnlockWithPin` opening one, the
//! attempt budget refusing when it is spent, and the step-3 strength rule
//! refusing a credential too weak to stand up to offline guessing. The
//! interactive prompting in `connect_as` sits on top and is not testable without
//! a terminal.

use crate::common::TestEnv;
use kotton::{CustodyState, KottonClient, LockMode, PinUnlock};
use kotton_common::time::now_secs;

const USER: &str = "avery";
/// Five distinct wordlist words — the shape `kotton id set-passphrase` offers,
/// and above the RFC-0053 bar.
const PASSPHRASE: &str = "abandon-ability-able-about-above";

/// Give `USER` a daily passphrase on an authenticated connection, as
/// `kotton id set-passphrase` does. This seals the operational roots into the
/// at-rest vault *and* records the authenticator hash — the two mechanisms
/// RFC-0053 distinguishes.
async fn user_with_a_passphrase(env: &mut TestEnv) {
    env.client.create_user(USER, crate::common::TEST_PASSPHRASE).await.expect("create_user");
    env.client
        .set_lock_policy(USER, LockMode::Passphrase, 0, Some(PASSPHRASE))
        .await
        .expect("set_lock_policy");
}

/// A client must be able to learn *which* credential to ask for before it holds
/// a session — the chicken-and-egg that kept `connect_as` on the recovery-phrase
/// path. `GetRecoveryStatus` cannot answer it: that requires a session.
#[tokio::test]
async fn unlock_methods_are_readable_before_any_session() {
    let mut env = TestEnv::spawn().await;

    // A brand-new connection, holding nothing.
    let mut fresh = KottonClient::connect_to(env.endpoint.clone())
        .await
        .expect("connect_to");

    // An identity that does not exist reports no daily credential — the same
    // answer a real identity without one gives, so this is not a way to probe
    // who exists on the device.
    assert_eq!(
        fresh.get_unlock_methods("nobody").await.expect("pre-auth"),
        (false, true)
    );

    user_with_a_passphrase(&mut env).await;

    let mut after = KottonClient::connect_to(env.endpoint.clone())
        .await
        .expect("connect_to");
    assert_eq!(
        after.get_unlock_methods(USER).await.expect("pre-auth"),
        (true, true),
        "a user with a passphrase must advertise it to an unauthenticated caller"
    );
}

/// The headline: the daily credential opens a session on a connection holding
/// nothing, and that session actually works. This is what a daemon restart costs
/// after RFC-0053 step 2 — a passphrase, not the mnemonic.
#[tokio::test]
async fn the_daily_credential_opens_a_working_session_without_the_recovery_phrase() {
    let mut env = TestEnv::spawn().await;
    user_with_a_passphrase(&mut env).await;

    // A fresh connection stands in for the next CLI invocation after the
    // daemon's in-memory sessions are gone.
    let mut fresh = KottonClient::connect_to(env.endpoint.clone())
        .await
        .expect("connect_to");

    assert_eq!(
        fresh.unlock_with_pin(USER, PASSPHRASE).await.expect("unlock"),
        PinUnlock::Unlocked
    );

    // The session is real, not just minted: an authenticated call succeeds on
    // this connection.
    let users = fresh.list_users().await.expect("list_users after unlock");
    assert!(
        users.contains(&USER.to_string()),
        "an unlocked session should be able to act; got {users:?}"
    );
}

/// RFC-0053 step 3, enforced end to end: the daemon refuses to *accept* a
/// credential too weak to survive offline guessing, on a device where nothing
/// outside Kotton counts failed attempts — which is every device today.
#[tokio::test]
async fn a_short_pin_is_refused_as_a_daily_credential() {
    let mut env = TestEnv::spawn().await;
    env.client.create_user(USER, crate::common::TEST_PASSPHRASE).await.expect("create_user");

    let err = env
        .client
        .set_lock_policy(USER, LockMode::Passphrase, 0, Some("135790"))
        .await
        .expect_err("a six-digit PIN must be refused");
    assert!(
        err.to_string().contains("hardware"),
        "the refusal should explain that nothing here counts failures, got: {err}"
    );

    // And the credential is unchanged — a refused set must not half-apply.
    //
    // This asserted `(false, true)` — *no* credential — until 2026-08-29, when
    // `create_user` began requiring one. The property under test is the same and
    // is now the stronger form of it: a refused change must leave the working
    // credential working, rather than leave the account with none. An assertion
    // that a refusal leaves nothing behind would, after this change, be
    // indistinguishable from a refusal that wiped it.
    let mut fresh = KottonClient::connect_to(env.endpoint.clone())
        .await
        .expect("connect_to");
    assert_eq!(
        fresh.get_unlock_methods(USER).await.expect("pre-auth"),
        (true, true),
        "the passphrase set at creation must survive a refused change"
    );
}

/// The budget refuses, over real IPC. Before step 2 it counted down to zero and
/// then went on verifying, so `attempts_remaining: 0` was advice rather than a
/// bound — and `UnlockWithPin` was reachable from a gateway session, which made
/// it a short secret on the network.
#[tokio::test]
async fn the_daemon_stops_checking_the_credential_once_the_budget_is_spent() {
    let mut env = TestEnv::spawn().await;
    user_with_a_passphrase(&mut env).await;

    let mut fresh = KottonClient::connect_to(env.endpoint.clone())
        .await
        .expect("connect_to");

    // Spend the budget. Each response counts down; the last one reports a wait
    // instead of a zero the user cannot act on.
    let mut spent = false;
    for _ in 0..10 {
        match fresh.unlock_with_pin(USER, "wrong-wrong-wrong").await.expect("unlock") {
            PinUnlock::Wrong { attempts_remaining } => {
                assert!(attempts_remaining > 0, "Wrong must always leave a try");
            }
            PinUnlock::RateLimited { retry_after_secs } => {
                assert!(retry_after_secs > 0);
                spent = true;
                break;
            }
            PinUnlock::Unlocked => panic!("a wrong credential must not unlock"),
        }
    }
    assert!(spent, "the attempt budget never refused");

    // And now the *correct* credential is refused too. A brake that only
    // rejected wrong ones would not be a brake: an attacker who guessed right on
    // the attempt after the budget ran out must still be turned away.
    assert!(
        matches!(
            fresh.unlock_with_pin(USER, PASSPHRASE).await.expect("unlock"),
            PinUnlock::RateLimited { .. }
        ),
        "a correct credential must be refused while the cooldown is in force"
    );

    // No session was minted along the way.
    let mut check = KottonClient::connect_to(env.endpoint.clone())
        .await
        .expect("connect_to");
    assert!(
        check.get_active_session().await.expect("get_active_session").is_none(),
        "a refused unlock must leave no session behind"
    );
}

/// The daily credential must give the **account** back, not only a session.
///
/// `UnlockWithPin` restores the operational roots to the secrets store, but a
/// user's `UserStore` binds its CEK at **load time** — so a daemon that started
/// before its user was unlocked holds a keyless store for the whole of its life.
/// Every VFS read and write against that user then fails while `UnlockOk` says
/// the account is open, and the failures are quiet: `list_members` turns its
/// error into an empty list, so a node reports success at every step and knows
/// nobody. The enrollment and recovery paths already call `reload_user_runtime`
/// for exactly this reason; the unlock path did not.
///
/// **The cold-daemon state is established here, not assumed.** The read is
/// asserted to fail *before* the unlock, so a change that left the store keyed
/// all along would fail this test rather than pass it vacuously.
#[tokio::test]
async fn the_daily_credential_gives_back_the_key_and_not_only_a_session() {
    let mut env = TestEnv::spawn().await;
    user_with_a_passphrase(&mut env).await;

    const PATH: &str = "/notes/ferry.txt";
    const BODY: &[u8] = b"8:40 on the Saturday";

    env.client.write_file(USER, PATH, BODY).await.expect("write while unlocked");
    assert_eq!(
        env.client.read_file(USER, PATH).await.expect("read while unlocked"),
        BODY
    );

    // The state every restart begins in. See the helper for why each step is the
    // product's own mechanism rather than a stub, and for the two ways of writing
    // it by hand that pass while asserting nothing.
    env.lock_as_a_restart_would(USER).await;

    env.client.read_file(USER, PATH).await.expect_err(
        "precondition: a keyless store must not be able to read the user's own file",
    );

    // A fresh connection stands in for the next CLI invocation after a restart.
    let mut fresh = KottonClient::connect_to(env.endpoint.clone())
        .await
        .expect("connect_to");
    assert_eq!(
        fresh.unlock_with_pin(USER, PASSPHRASE).await.expect("unlock"),
        PinUnlock::Unlocked
    );

    assert_eq!(
        fresh
            .read_file(USER, PATH)
            .await
            .expect("an unlocked account must be able to read its own data"),
        BODY,
        "unlock reported success, so the account's own file must open"
    );
}

/// A node that cannot read its own membership must say so, not say the person
/// knows nobody.
///
/// This is the second half of why the defect above went unseen for as long as it
/// did. `list_members` ended `unwrap_or_default()`, so a store that could not
/// open its own objects reported an **empty membership set** — and every computed
/// view is projected from that set, so the contact list, the People screens, the
/// paired-key allowlist and the vault's doors all went empty while every step
/// reported success. A wrong answer that is indistinguishable from a right one is
/// worse than an error, and it is what sent two sessions into the storage layers
/// looking for a listing bug that did not exist
/// (`TASK-listing-a-blinded-store-answers-in-blinded-keys`).
///
/// The contact is written first on purpose: with nobody there, "empty" would be
/// merely uninformative. With somebody there it is false.
#[tokio::test]
async fn a_cold_daemon_says_it_cannot_read_the_contacts_rather_than_that_there_are_none() {
    use kotton_peer::membership::Membership as _;
    use kotton_schemas::membership::{Ceremony, Member, Role};

    let mut env = TestEnv::spawn().await;
    user_with_a_passphrase(&mut env).await;

    let contact_did = "did:key:z6MkSomeoneTheyPairedWith";
    env.users
        .get(USER)
        .expect("the user is resident")
        .write_member(&Member {
            did: contact_did.to_string(),
            public_key: ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]).verifying_key().to_bytes(),
            role: Role::Contact,
            admitted_by: Ceremony::Pairing,
            added_at: "2026-09-09T00:00:00Z".to_string(),
            posture: None,
            label: Some("sarah".to_string()),
            reach: None,
        })
        .await
        .expect("write the membership record while the account is open");

    let open = env.client.contact_list(USER).await.expect("list while unlocked");
    assert_eq!(open.len(), 1, "the contact is there to be missed: {open:?}");

    env.lock_as_a_restart_would(USER).await;

    // The whole property: refused, not empty.
    let err = env
        .client
        .contact_list(USER)
        .await
        .expect_err("a store that cannot open its own objects must not report zero contacts");
    let text = err.to_string();
    assert!(
        !text.is_empty(),
        "the refusal has to carry a reason a person can act on, got: {text}"
    );

    // And once the account is open again, the contact is back — so the refusal
    // above is about the lock and not about the record having gone missing.
    let mut fresh = KottonClient::connect_to(env.endpoint.clone())
        .await
        .expect("connect_to");
    assert_eq!(
        fresh.unlock_with_pin(USER, PASSPHRASE).await.expect("unlock"),
        PinUnlock::Unlocked
    );
    let after = fresh.contact_list(USER).await.expect("list after unlock");
    assert_eq!(after.len(), 1, "the contact survived the lock: {after:?}");
}

/// **Unlock ends** (`TASK-unlock-never-ends-and-nothing-reports-it`, `Done when` 4).
///
/// Before 2026-09-12 the daily credential opened custody for the life of the
/// daemon: `lock_identity` had no production caller and `auto_lock_minutes` was
/// stored and enforced nowhere, so a person whose twelve-hour session had
/// expired was asked for a passphrase to open a vault that never closed. This
/// walks the window end to end, over real IPC, on the verb `whoami` reads:
///
/// 1. unlocked, the verb reports a session with an end and a vault with an end;
/// 2. the window elapses and the sweep runs — the read refuses, the verb says
///    *locked*, and the session is **still live**, because they are two
///    lifetimes and closing one is not closing the other;
/// 3. the credential reopens the vault and re-arms the window from the policy.
///
/// The clock is not waited on. The deadline is moved into the past with the
/// primitive's own verb, and the sweep is called as the timer would call it —
/// "later" is the only thing being modelled, and it is modelled with the
/// product's mechanism rather than a stub.
#[tokio::test]
async fn custody_closes_when_its_window_elapses_and_the_credential_reopens_it() {
    let mut env = TestEnv::spawn().await;
    user_with_a_passphrase(&mut env).await;

    const PATH: &str = "/notes/window.txt";
    const BODY: &[u8] = b"locks at twelve";
    env.client.write_file(USER, PATH, BODY).await.expect("write while unlocked");

    // 1. Open, with an end — and the end is the policy's. `0` in the policy is
    // the default bound, not "never": that reading is what made the vault
    // stay open for the life of the daemon.
    let open = env.client.get_unlock_state(USER).await.expect("state while open");
    assert!(open.session_live, "create_user left this connection a session");
    assert!(open.session_until.is_some(), "a human session has an end");
    let now = now_secs();
    match open.custody {
        CustodyState::Open { until } => assert!(
            until > now && until <= now + kotton_secret::sealed_custody::DEFAULT_WINDOW_SECS,
            "custody opened by a credential closes within the default window, got until={until} now={now}"
        ),
        other => panic!("the vault is open and must say so, got {other:?}"),
    }

    // 2. The window elapses.
    assert!(
        env.runtime.custody().set_open_until(USER, now_secs() - 1),
        "precondition: the roots were in custody to have a window at all"
    );
    let closed =
        env.daemon.close_expired_custody(now_secs()).await;
    assert_eq!(closed, vec![USER.to_string()], "the sweep names what it closed");

    env.client
        .read_file(USER, PATH)
        .await
        .expect_err("a closed vault must refuse the user's own file, not read it from a store that kept the key");
    let locked = env.client.get_unlock_state(USER).await.expect("state while locked");
    assert_eq!(locked.custody, CustodyState::Locked);
    assert!(
        locked.session_live,
        "custody closing is not the session ending: the readout must show a live session and a locked vault, which is the state the report described"
    );

    // 3. The credential reopens it and re-arms the window — for a session that
    // is fresh, so the two ends arrive together again.
    let mut fresh = KottonClient::connect_to(env.endpoint.clone()).await.expect("connect_to");
    assert_eq!(
        fresh.unlock_with_pin(USER, PASSPHRASE).await.expect("unlock"),
        PinUnlock::Unlocked
    );
    assert_eq!(
        fresh.read_file(USER, PATH).await.expect("an unlocked account reads its own file"),
        BODY
    );
    let reopened = fresh.get_unlock_state(USER).await.expect("state after unlock");
    assert!(reopened.session_live);
    assert!(
        matches!(reopened.custody, CustodyState::Open { until } if until > now_secs()),
        "the credential re-armed the window, got {:?}",
        reopened.custody
    );
}

/// **The unlock state is answered after the close it reports.** The window
/// elapses and the first thing to meet it is the person asking for their unlock
/// state, with no sweep called: the answer is *locked*, and so are their stores
/// — their own file is refused — until the credential opens them again.
#[tokio::test]
async fn the_unlock_state_says_locked_only_once_the_stores_are_closed() {
    let mut env = TestEnv::spawn().await;
    user_with_a_passphrase(&mut env).await;

    const PATH: &str = "/notes/asked.txt";
    const BODY: &[u8] = b"closed when it says so";
    env.client.write_file(USER, PATH, BODY).await.expect("write while unlocked");

    assert!(
        env.runtime.custody().set_open_until(USER, now_secs() - 1),
        "precondition: the roots were in custody to have a window at all"
    );

    let locked = env.client.get_unlock_state(USER).await.expect("state past the deadline");
    assert_eq!(locked.custody, CustodyState::Locked);
    env.client
        .read_file(USER, PATH)
        .await
        .expect_err("a vault that reads as locked must refuse the user's own file");

    let mut fresh = KottonClient::connect_to(env.endpoint.clone()).await.expect("connect_to");
    assert_eq!(
        fresh.unlock_with_pin(USER, PASSPHRASE).await.expect("unlock"),
        PinUnlock::Unlocked
    );
    assert_eq!(
        fresh.read_file(USER, PATH).await.expect("an unlocked account reads its own file"),
        BODY
    );
}

/// The window is the person's to set (RFC-0066: "the single dial trading
/// convenience against exposure, and it is the user's to set"). Minutes in the
/// policy are minutes on the deadline, and setting the policy — a credential
/// presented — is what arms it.
#[tokio::test]
async fn the_lock_policy_sets_the_length_of_the_window() {
    let mut env = TestEnv::spawn().await;
    env.client.create_user(USER, crate::common::TEST_PASSPHRASE).await.expect("create_user");

    let before = now_secs();
    env.client
        .set_lock_policy(USER, LockMode::Passphrase, 30, Some(PASSPHRASE))
        .await
        .expect("set_lock_policy");

    let state = env.client.get_unlock_state(USER).await.expect("state");
    match state.custody {
        CustodyState::Open { until } => assert!(
            (before + 30 * 60..=now_secs() + 30 * 60).contains(&until),
            "thirty minutes in the policy is thirty minutes on the window, got until={until}"
        ),
        other => panic!("setting a passphrase seals and opens the vault, got {other:?}"),
    }
}

/// **Custody closes on request** (`TASK-nothing-closes-custody-on-request`).
///
/// The security line of the window record: a person who can see their vault
/// is open should be able to close it before stepping away. `LockCustody` is
/// the same two steps the sweep takes — drop the roots, rebuild the store
/// cold — so the read refuses afterwards rather than succeeding from a store
/// that kept the key; and it is *not* `LockSession`: the session stays live,
/// which is what lets `whoami` afterwards say exactly which lifetime ended.
#[tokio::test]
async fn locking_custody_on_request_seals_the_vault_and_leaves_the_session() {
    let mut env = TestEnv::spawn().await;
    user_with_a_passphrase(&mut env).await;

    const PATH: &str = "/notes/away.txt";
    env.client.write_file(USER, PATH, b"back in five").await.expect("write while unlocked");

    env.client.lock_custody(USER).await.expect("lock");

    env.client
        .read_file(USER, PATH)
        .await
        .expect_err("a locked vault refuses the user's own file");
    let state = env.client.get_unlock_state(USER).await.expect("state");
    assert_eq!(state.custody, CustodyState::Locked);
    assert!(state.session_live, "locking the vault is not logging out");

    // Locking again is routine, and the credential reopens it.
    env.client.lock_custody(USER).await.expect("lock twice");
    let mut fresh = KottonClient::connect_to(env.endpoint.clone()).await.expect("connect_to");
    assert_eq!(
        fresh.unlock_with_pin(USER, PASSPHRASE).await.expect("unlock"),
        PinUnlock::Unlocked
    );
    assert_eq!(fresh.read_file(USER, PATH).await.expect("reads again"), b"back in five");
}

/// `USER` held by an issuing device and joined to another under `TEST_PASSPHRASE`: the
/// joined device's environment and a client holding the session the join opened.
async fn a_joined_device() -> (TestEnv, TestEnv, KottonClient) {
    crate::common::pair_local_only();
    let mut issuer = TestEnv::spawn().await;
    issuer.client.create_user(USER, crate::common::TEST_PASSPHRASE).await.expect("create_user");
    let issuing =
        std::mem::replace(&mut issuer.client, crate::common::connect_when_ready(&issuer.endpoint, "issuer").await);
    let joiner = TestEnv::spawn().await;
    let joining = crate::common::connect_when_ready(&joiner.endpoint, "joiner").await;
    let (_issuing, joined, _) = crate::common::enroll_streamed(
        issuing,
        joining,
        USER,
        "device-n",
        kotton_schemas::membership::Posture::Full,
    )
    .await;
    (issuer, joiner, joined)
}

/// What a join hands a device, by the labels an earlier join kept them under.
fn handed_labels() -> Vec<String> {
    use kotton_common::crypto::kdf_labels;
    vec![
        kdf_labels::frost_share(USER),
        kdf_labels::frost_pubkey_package(USER),
        kdf_labels::operational_cek(USER),
        kdf_labels::operational_cek_epoch(USER),
        kdf_labels::master_secret_keychain_key(USER),
    ]
}

/// **The passphrase given at the join opens the joined device.** Restarted, the device's
/// vault reads locked; another passphrase is refused and the one the join was given opens
/// it on a connection holding nothing, whose session then acts.
#[tokio::test]
async fn the_passphrase_given_at_the_join_opens_the_joined_device() {
    let (_issuer, joiner, _joined) = a_joined_device().await;
    joiner.lock_as_a_restart_would(USER).await;

    let mut fresh = KottonClient::connect_to(joiner.endpoint.clone()).await.expect("connect_to");
    assert_eq!(fresh.get_unlock_methods(USER).await.expect("pre-auth"), (true, true), "the joined device's methods");
    assert!(
        !matches!(fresh.unlock_with_pin(USER, PASSPHRASE).await, Ok(PinUnlock::Unlocked)),
        "a passphrase the join was not given opened the joined device"
    );
    assert_eq!(
        fresh.unlock_with_pin(USER, crate::common::TEST_PASSPHRASE).await.expect("unlock"),
        PinUnlock::Unlocked
    );
    let state = fresh.get_unlock_state(USER).await.expect("the state");
    assert!(matches!(state.custody, CustodyState::Open { .. }), "the opened vault: {:?}", state.custody);
    assert!(fresh.list_users().await.expect("list_users").contains(&USER.to_string()), "the session acts");
}

/// **`id set-passphrase` on a device joined the earlier way seals what it holds and gives
/// it a locked state and an end.** The joined device's copy is removed and what the join
/// handed it, with the warm key and its delegation, is put in its platform's store, as an
/// earlier join left them. The passphrase set seals a copy that lists what it holds, the
/// platform's store keeps none of it, the person stands until a time, and once the device
/// restarts its vault reads locked until that passphrase opens it.
#[tokio::test]
async fn set_passphrase_on_a_device_joined_the_earlier_way_seals_it_and_gives_it_an_end() {
    use kotton_wire::ipc::StandingState;
    use kotton_common::crypto::kdf_labels;
    let (_issuer, joiner, mut joined) = a_joined_device().await;
    let copy = joiner.base_dir.join("users").join(USER).join("vault.json");
    let mut earlier = handed_labels();
    earlier.extend([kdf_labels::warm_signing_key(USER), kdf_labels::warm_key_delegation(USER)]);
    for label in &earlier {
        let value = joiner.runtime.secrets().get_secret(label).unwrap().unwrap_or_else(|| "00".repeat(32));
        joiner.secrets.set_secret(label, &value).unwrap();
    }
    std::fs::remove_file(&copy).expect("the joined device's copy is removed");

    joined
        .set_lock_policy(USER, LockMode::Passphrase, 0, Some(PASSPHRASE))
        .await
        .expect("set-passphrase on the earlier-joined device");
    for label in &earlier {
        assert_eq!(joiner.secrets.get_secret(label).unwrap(), None, "the platform's store keeps {label}");
    }
    let sealed: kotton_crypto::AtRestVault =
        serde_json::from_str(&std::fs::read_to_string(&copy).expect("a copy is sealed")).unwrap();
    assert_eq!(
        sealed.entries.as_deref(),
        Some(&["master_secret", "cek", "device_key", "threshold_share", "threshold_package"].map(String::from)[..]),
        "the copy lists what the device holds"
    );
    let state = joined.get_unlock_state(USER).await.expect("the state");
    assert!(matches!(state.custody, CustodyState::Open { .. }), "the vault: {:?}", state.custody);
    assert!(matches!(state.standing, Some(StandingState::Until { .. })), "the person's standing: {:?}", state.standing);

    joiner.lock_as_a_restart_would(USER).await;
    assert_eq!(joined.get_unlock_state(USER).await.expect("the state").custody, CustodyState::Locked);
    assert_eq!(joined.unlock_with_pin(USER, PASSPHRASE).await.expect("unlock"), PinUnlock::Unlocked);
}

/// **A name claimed by a login by recovery key says nothing is kept.** On a device that holds
/// nothing under the name, a phrase claims it, and the session the claim opens is told, in the
/// words `status` shows, that this device keeps nothing of the identity and is not answered for
/// it; the platform's store holds none of its three roots.
#[tokio::test]
async fn a_name_claimed_by_a_login_by_recovery_key_says_nothing_is_kept() {
    use kotton_common::crypto::kdf_labels;
    use kotton_sys::crypto::MnemonicProvider as _;
    use kotton_wire::ipc::StandingState;
    let mut env = TestEnv::spawn().await;
    let phrase = kotton_crypto::Bip39MnemonicProvider.generate().expect("a phrase nobody holds here");
    env.client
        .login_with_recovery_key(&phrase, Some(USER.to_string()), None)
        .await
        .expect("the phrase claims a name this device holds nothing under");

    let state = env.client.get_unlock_state(USER).await.expect("the state");
    assert_eq!(state.custody, CustodyState::NothingKept, "the claimed name's vault");
    assert!(
        matches!(state.standing, None | Some(StandingState::NotStanding)),
        "the claimed name stands here: {:?}",
        state.standing
    );
    let said: Vec<(String, String)> = state.readout(USER, now_secs());
    let vault = &said.iter().find(|(label, _)| label == "vault").expect("a vault line").1;
    assert!(
        vault.starts_with("nothing of this identity is kept on this device")
            && vault.contains(&format!("`kotton id recover {USER}`")),
        "the vault line: {vault}"
    );
    for label in [
        kdf_labels::master_secret_keychain_key(USER),
        kdf_labels::identity_signing_key(USER),
        kdf_labels::operational_cek(USER),
    ] {
        assert_eq!(env.secrets.get_secret(&label).unwrap(), None, "the platform's store holds {label}");
    }
}

/// A platform's store that records each operational root's label written to it, so a case
/// holds that a root was never written there, not only that none is there at its end.
#[derive(Default)]
struct RecordsRoots {
    inner: kotton_secret::MemorySecrets,
    written: std::sync::Mutex<Vec<String>>,
}

impl kotton_sys::secret::SecretsStore for RecordsRoots {
    fn get_secret(&self, key: &str) -> kotton_sys::secret::SecretsResult<Option<String>> {
        self.inner.get_secret(key)
    }
    fn set_secret(&self, key: &str, value: &str) -> kotton_sys::secret::SecretsResult<()> {
        if kotton_common::crypto::kdf_labels::is_operational_root(key) {
            self.written.lock().unwrap().push(key.to_string());
        }
        self.inner.set_secret(key, value)
    }
    fn delete_secret(&self, key: &str) -> kotton_sys::secret::SecretsResult<()> {
        self.inner.delete_secret(key)
    }
}

/// `USER` created under `TEST_PASSPHRASE` and given a recovery phrase on a daemon over a
/// recording store, then locked as a restart would, with nothing yet recorded: the
/// environment, the store and the phrase.
async fn locked_on_a_recording_store() -> (TestEnv, std::sync::Arc<RecordsRoots>, String) {
    let platform = std::sync::Arc::new(RecordsRoots::default());
    let mut env = TestEnv::spawn_over(platform.clone()).await;
    env.client.create_user(USER, crate::common::TEST_PASSPHRASE).await.expect("create_user");
    let phrase = env.client.add_recovery_phrase(USER).await.expect("add_recovery_phrase");
    env.lock_as_a_restart_would(USER).await;
    platform.written.lock().unwrap().clear();
    (env, platform, phrase)
}

/// The login by recovery key, at the daemon's door on a connection holding nothing: it is
/// refused, the refusal says it keeps no key and names each of `names` and none of
/// `names_not`, the connection holds no session, and the person's vault stays locked.
async fn a_login_by_recovery_key_is_refused(env: &TestEnv, phrase: &str, names: &[&str], names_not: &[&str]) {
    let mut fresh = KottonClient::connect_to(env.endpoint.clone()).await.expect("connect_to");
    let refused = fresh
        .login_with_recovery_key(phrase, Some(USER.to_string()), None)
        .await
        .expect_err("a login by recovery key for a locked person opened a session")
        .to_string();
    assert!(refused.contains("a login by recovery key keeps no key"), "the refusal: {refused}");
    for name in names {
        assert!(refused.contains(name), "the refusal does not name {name}: {refused}");
    }
    for name in names_not {
        assert!(!refused.contains(name), "the refusal names {name}: {refused}");
    }
    let state = fresh.get_unlock_state(USER).await.expect("the state");
    assert!(!state.session_live, "the refused login left a session on the connection");
    assert_eq!(state.custody, CustodyState::Locked, "the refused login opened the vault");
}

/// The command the refusal named has left `USER` sealed under `passphrase` and open, the
/// sealed copy opens again after a restart under it, and no root was ever written to the
/// platform's store.
async fn sealed_under(env: &TestEnv, platform: &RecordsRoots, passphrase: &str) {
    let copy = env.base_dir.join("users").join(USER).join("vault.json");
    assert!(copy.exists(), "no sealed copy stands");
    let mut fresh = KottonClient::connect_to(env.endpoint.clone()).await.expect("connect_to");
    assert_eq!(fresh.unlock_with_pin(USER, passphrase).await.expect("unlock"), PinUnlock::Unlocked);
    assert!(
        matches!(fresh.get_unlock_state(USER).await.expect("the state").custody, CustodyState::Open { .. }),
        "the vault is not open"
    );
    env.lock_as_a_restart_would(USER).await;
    assert_eq!(fresh.unlock_with_pin(USER, passphrase).await.expect("unlock again"), PinUnlock::Unlocked);
    assert_eq!(
        *platform.written.lock().unwrap(),
        Vec::<String>::new(),
        "a root label was written to the platform's store"
    );
}

/// A vault line at an address nothing answers on: the recovery points at it, and its
/// admission is counted as not admitting.
fn a_line_nobody_answers() -> String {
    let key = ed25519_dalek::SigningKey::from_bytes(&[9; 32]).verifying_key().to_bytes();
    kotton_wire::line::InstanceLine::new(kotton_wire::ipc::OperatedService::Vault, "127.0.0.1:9", key)
        .unwrap()
        .to_text()
}

/// **Where a sealed copy stands, the refusal's `id unlock` opens it.** A login by recovery
/// key for a locked person is refused at the daemon's door, naming `id unlock` and
/// `id recover`; the unlock it names opens the copy under the passphrase it is sealed under,
/// and no root is ever written to the platform's store.
#[tokio::test]
async fn where_a_copy_stands_the_refusals_unlock_opens_it_and_writes_no_root() {
    let (env, platform, phrase) = locked_on_a_recording_store().await;
    a_login_by_recovery_key_is_refused(
        &env,
        &phrase,
        &[&format!("`kotton id unlock {USER}`"), &format!("`kotton id recover {USER}`")],
        &["set-passphrase"],
    )
    .await;
    sealed_under(&env, &platform, crate::common::TEST_PASSPHRASE).await;
}

/// **Where a sealed copy stands, the refusal's `id recover` restores the keys under a new
/// passphrase.** Refused as above, the recovery runs on a connection holding no session,
/// seals under the passphrase chosen there, and no root is ever written to the platform's
/// store.
#[tokio::test]
async fn where_a_copy_stands_the_refusals_recover_seals_under_a_new_passphrase_and_writes_no_root() {
    let (env, platform, phrase) = locked_on_a_recording_store().await;
    a_login_by_recovery_key_is_refused(
        &env,
        &phrase,
        &[&format!("`kotton id unlock {USER}`"), &format!("`kotton id recover {USER}`")],
        &["set-passphrase"],
    )
    .await;
    let mut fresh = KottonClient::connect_to(env.endpoint.clone()).await.expect("connect_to");
    fresh
        .recover(USER, &phrase, PASSPHRASE, &a_line_nobody_answers())
        .await
        .expect("a recovery on a connection holding no session");
    sealed_under(&env, &platform, PASSPHRASE).await;
}

/// **Where no sealed copy stands, the refusal names `id recover` alone, and it restores the
/// keys under a passphrase.** The copy is removed once the person is locked; the login is
/// refused naming the recovery and not the unlock, the recovery runs on a connection
/// holding no session, and no root is ever written to the platform's store.
#[tokio::test]
async fn where_no_copy_stands_the_refusals_recover_seals_under_a_passphrase_and_writes_no_root() {
    let (env, platform, phrase) = locked_on_a_recording_store().await;
    assert!(
        kotton_identity::provisioning::remove_sealed_copy(env.runtime.as_ref(), USER).expect("remove the copy"),
        "the premise: a sealed copy stood"
    );
    a_login_by_recovery_key_is_refused(
        &env,
        &phrase,
        &[&format!("`kotton id recover {USER}`")],
        &["id unlock", "set-passphrase"],
    )
    .await;
    let mut fresh = KottonClient::connect_to(env.endpoint.clone()).await.expect("connect_to");
    fresh
        .recover(USER, &phrase, PASSPHRASE, &a_line_nobody_answers())
        .await
        .expect("a recovery on a connection holding no session");
    sealed_under(&env, &platform, PASSPHRASE).await;
}
