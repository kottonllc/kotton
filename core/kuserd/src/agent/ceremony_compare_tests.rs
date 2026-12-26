// SPDX-License-Identifier: AGPL-3.0-or-later
//! **A contact pairing's digits reach its stream with no name beside them.**
//!
//! A contact pairing's prompt carries no label on either side: the person
//! compares the digits with the person who read them the code, and the contact
//! is recorded under the name in the other side's signed identity record, read
//! once the pairing completes. So whichever side alice is on, the
//! `PairShowCode` on her stream holds `peer_label: None`.
//!
//! Through the daemon and loopback relay of [`super`]: alice's stream is opened
//! by the streamed door's `answer`, and bob is the other half of the ceremony
//! itself (`contact_pairing::run_joiner` or `run_issuer`), saying yes at once.

use super::*;

/// Alice's `ContactPairJoin` of `code`, opened through the streamed door's
/// `answer`, as `alice_starts` opens her start.
async fn alice_joins(ctx: &AgentContext, conn: &streamed::ConnSession, code: &str) -> mpsc::Receiver<UserResponse> {
    let (changes, _) = broadcast::channel(16);
    let (_watching, watcher) = watch::channel(kotton_sync::engine::FsWatchState::Watching);
    let vfs = streamed::VfsWatchSource { changes: &changes, watcher: &watcher };
    let request = UserRequest::ContactPairJoin { user_id: "alice".into(), code: SecretText::new(code), as_name: None };
    streamed::answer(ctx, &request, conn, vfs)
        .await
        .expect("answered as a stream")
        .expect("the join starts")
}

/// Bob starts a ceremony under `code` at `relay_url`, on a task of his own.
fn bob_starts(relay_url: &str, code: &str) -> tokio::task::JoinHandle<anyhow::Result<contact_pairing::PairedContact>> {
    let (relay_url, code) = (relay_url.to_string(), code.to_string());
    tokio::spawn(async move {
        let (ours, key) = bob();
        contact_pairing::run_issuer(
            &relay_url,
            None,
            &code,
            &ours,
            &key,
            &Yes,
            BOUND,
            &kotton_peer::relay_keys::Presenting::handed(None),
        )
        .await
    })
}

/// The label beside the six digits alice's stream shows her.
async fn label_shown(stream: &mut mpsc::Receiver<UserResponse>) -> Option<String> {
    loop {
        match next(stream, "the six digits").await {
            UserResponse::PairShowCode { peer_label, .. } => return peer_label,
            UserResponse::PairFailed { reason } => panic!("the ceremony failed before the digits: {reason}"),
            _ => {}
        }
    }
}

/// **Alice joins a contact pairing bob started.** Her side is the channel's
/// joiner, which reads bob's first frame and makes no label of it.
#[tokio::test]
async fn a_contact_join_compares_with_no_label() {
    let relay = relay::spawn().await;
    let temp = tempfile::tempdir().unwrap();
    let (daemon, conn) = alice_at(temp.path(), &relay.url).await;
    let ctx = daemon.agent_context();
    let code = contact_pairing::generate_code();
    let issuer = bob_starts(&relay.url, &code);
    let mut stream = alice_joins(&ctx, &conn, &code).await;

    assert_eq!(label_shown(&mut stream).await, None, "a contact pairing's joiner was shown a name beside the digits");
    issuer.abort();
}

/// **Alice starts a contact pairing bob joins.** Her side is the channel's
/// issuer, whose confirmer is given no label.
#[tokio::test]
async fn a_contact_start_compares_with_no_label() {
    let relay = relay::spawn().await;
    let temp = tempfile::tempdir().unwrap();
    let (daemon, conn) = alice_at(temp.path(), &relay.url).await;
    let ctx = daemon.agent_context();
    let mut stream = alice_starts(&ctx, &conn).await;
    let code = advertised(&mut stream).await;
    let joiner = bob_joins(&relay.url, &code);

    assert_eq!(label_shown(&mut stream).await, None, "a contact pairing's issuer was shown a name beside the digits");
    joiner.abort();
}
