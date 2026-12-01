// SPDX-License-Identifier: AGPL-3.0-or-later
//! A door for strangers, spoken to on the relay's route as a device speaks to it
//! (kotton-protocol's *A device connects to the relay it stands at, and to nothing else beyond
//! its own network*: "A door for strangers admits an open that carries no tag").
//!
//! A holder the rule lets stand says its door is for strangers, of one of two kinds: a
//! ceremony's, which admits one open and ends, or one for the hour, which admits any number
//! within its places. The relay admits an open with no tag to either, whatever its rule. To an
//! open with no tag at any other door, and at no door, a narrowed relay answers not admitted,
//! the same bytes, so the answer does not say whether a door stands.

use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use kotton_handshake::relay::CallerChannel;
use kotton_wire::relay::{Answer, Stand, Strangers};
use kotton_wire::rendezvous::AdmissionRule;

use crate::admission::{Opener, RuleState, Tier};
use crate::channel::tests::{
    channel, come, key, open_over, open_to, sealed_ask, serve_under, stand_by, Conn, Holder,
};
use crate::circuit::{Circuits, NotTold, Presented};
use crate::server::AppState;

const MINE: [u8; 32] = [0x71; 32];
const INVITED: [u8; 32] = [0x72; 32];
const OPENS: [u8; 32] = [0x73; 32];

fn tier(k: [u8; 32]) -> Tier {
    Tier { epoch: 1, current: Some(k), previous: None }
}

/// A relay under `rule`, with all three keys set.
async fn relay(rule: AdmissionRule) -> (String, Arc<AppState>) {
    serve_under(RuleState { rule, mine: tier(MINE), invited: tier(INVITED), opens: tier(OPENS), last_set: 0 }).await
}

/// The three rules, each with the key its holder stands with.
const RULES: [AdmissionRule; 3] = [AdmissionRule::OnlyMyDevices, AdmissionRule::PeopleIInvite, AdmissionRule::Anyone];

/// Stand as `sk` at a door `strangers` says the kind of, of `places`, with a tag under `tag`.
async fn stand_at(
    addr: &str,
    sk: &SigningKey,
    tag: Option<&[u8; 32]>,
    strangers: Strangers,
    places: u16,
) -> Result<Holder, Option<Answer>> {
    let (mut conn, mut ch) = channel(addr).await;
    let stand = Stand { for_strangers: strangers, places, ..stand_by(ch.hash(), sk, tag) };
    match answered(&mut conn, &mut ch, &stand.encode().expect("stand")).await.as_deref() {
        Some([1]) => Ok(Holder::of(conn, ch)),
        Some(other) => Err(Answer::decode(other).ok()),
        None => Err(None),
    }
}

/// Make `ask` and read its one answer as the bytes the channel opened, whatever they are.
async fn answered(conn: &mut Conn, ch: &mut CallerChannel, ask: &[u8]) -> Option<Vec<u8>> {
    conn.send(&ch.channel().seal(ask).expect("seal")).await;
    let body = conn.read_frame().await?;
    ch.channel().open(&body).ok()
}

/// An open by a key made for it to the label `door`, with a tag under `tag`: the answer's bytes,
/// and the length of the sealed frame they came in.
async fn open_bytes(addr: &str, door: &[u8; 32], tag: Option<&[u8; 32]>) -> (Vec<u8>, usize) {
    let (mut conn, mut ch) = channel(addr).await;
    let open = open_over(&ch, &SigningKey::generate(&mut rand::rngs::OsRng), door, tag);
    let made = sealed_ask(&ch, &open);
    conn.send(&ch.channel().seal(&made).expect("seal")).await;
    let body = conn.read_frame().await.expect("an answer");
    (ch.channel().open(&body).expect("sealed in the channel"), body.len())
}

fn label(sk: &SigningKey) -> [u8; 32] {
    sk.verifying_key().to_bytes()
}

/// An open with no tag to the door `target` holds, and the holder's coming: joined both ways.
async fn a_stranger_joins(addr: &str, holder: &mut Holder, target: &SigningKey) {
    let (a, t) = (addr.to_owned(), target.clone());
    let opener = SigningKey::generate(&mut rand::rngs::OsRng);
    let open = tokio::spawn(async move { open_to(&a, &opener, &t, None).await });
    let value = holder.value().await.expect("the holder is told of the open with no tag");
    let mut came = come(addr, value).await.expect("the holder comes");
    let mut open = open.await.unwrap().expect("the open with no tag joins");
    came.send(b"through").await;
    assert_eq!(open.read_exact(7).await.as_deref(), Some(&b"through"[..]), "the circuit carries");
}

/// **A door for strangers admits an open with no tag, whatever the rule.** Under each of the
/// three rules, a holder that stands with the key that lets it stand there makes a door for
/// strangers of each kind, and an open that carries no tag is told to it and joins.
#[tokio::test]
async fn a_door_for_strangers_admits_an_open_with_no_tag_whatever_the_rule() {
    for rule in RULES {
        let (addr, _) = relay(rule).await;
        for (strangers, places) in [(Strangers::Ceremony, 1), (Strangers::Hour, 16)] {
            let target = SigningKey::generate(&mut rand::rngs::OsRng);
            let mut holder = stand_at(&addr, &target, Some(&MINE), strangers, places)
                .await
                .unwrap_or_else(|e| panic!("{rule:?} {strangers:?}: the holder did not stand: {e:?}"));
            a_stranger_joins(&addr, &mut holder, &target).await;
        }
    }
}

/// **A ceremony's door admits one open and ends.** Its first open, with no tag, joins; the
/// holder's standing channel then ends, and the relay holds no reservation under that label.
/// After it, an open with no tag is answered not admitted and one with a tag the rule reads
/// nobody holds that door: the door is gone, as if it had never stood. And at the relay's
/// registry, of opens that race to one ceremony's door, exactly one is told, a member's or a
/// stranger's alike, and every other is answered as at no door (nobody holds it to a member, not
/// for strangers to a stranger), never full.
#[tokio::test]
async fn a_ceremonys_door_admits_one_open_and_ends() {
    let (addr, state) = relay(AdmissionRule::PeopleIInvite).await;
    let target = SigningKey::generate(&mut rand::rngs::OsRng);
    let mut holder = stand_at(&addr, &target, Some(&INVITED), Strangers::Ceremony, 1).await.expect("stands");
    a_stranger_joins(&addr, &mut holder, &target).await;
    assert_eq!(
        holder.conn().rest(Duration::from_secs(5)).await,
        Some(Vec::new()),
        "the ceremony's standing channel did not end with its one open"
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(state.circuits.holders_of(&label(&target)), 0, "the ceremony's door still stands");
    assert_eq!(state.circuits.reservation_count(), 0);
    assert_eq!(open_bytes(&addr, &label(&target), None).await.0, Answer::NotAdmitted.encode(), "a second stranger");
    assert_eq!(
        open_to(&addr, &key(0x40), &target, Some(&OPENS)).await.err(),
        Some(Some(Answer::NobodyHolds)),
        "a second open with a tag the rule reads"
    );

    for opener in [Opener::Member, Opener::Stranger] {
        let ended = match opener {
            Opener::Member => NotTold::NobodyHolds,
            Opener::Stranger => NotTold::NotForStrangers,
        };
        for _ in 0..100 {
            let circuits = Circuits::new();
            let door = [7u8; 32];
            let (_, _rx) = circuits.reserve(door, Presented::default(), 1, Strangers::Ceremony).unwrap();
            let told = std::sync::atomic::AtomicUsize::new(0);
            let together = std::sync::Barrier::new(8);
            std::thread::scope(|s| {
                for _ in 0..8 {
                    s.spawn(|| {
                        together.wait();
                        match circuits.try_open(&door, opener) {
                            Ok(_) => {
                                told.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            }
                            // An open that lost the race finds the door ended, as at no door:
                            // never full.
                            Err(not) => assert_eq!(not, ended, "{opener:?}: an open that lost the race"),
                        }
                    });
                }
            });
            assert_eq!(told.into_inner(), 1, "{opener:?}: a ceremony's door was told of other than one open");
            assert_eq!(circuits.holders_of(&door), 0, "{opener:?}: the ceremony's door did not end");
            assert_eq!(circuits.reservation_count(), 0);
        }
    }
}

/// **A door for the hour admits any number of opens, within its reservation's places.** A
/// door of two places is opened by more strangers than its places, one after another; two opens
/// whose holder has not yet come take both places, and a third at once is answered full.
#[tokio::test]
async fn a_door_for_the_hour_admits_any_number_within_its_places() {
    let (addr, state) = relay(AdmissionRule::OnlyMyDevices).await;
    let target = SigningKey::generate(&mut rand::rngs::OsRng);
    let mut holder = stand_at(&addr, &target, Some(&MINE), Strangers::Hour, 2).await.expect("stands");
    for _ in 0..3 {
        a_stranger_joins(&addr, &mut holder, &target).await;
    }
    let waiting: Vec<_> = (0..2)
        .map(|_| {
            let (a, t) = (addr.clone(), target.clone());
            tokio::spawn(async move { open_to(&a, &SigningKey::generate(&mut rand::rngs::OsRng), &t, None).await })
        })
        .collect();
    let values = [holder.value().await.expect("told"), holder.value().await.expect("told")];
    assert_eq!(open_bytes(&addr, &label(&target), None).await.0, Answer::Full.encode(), "a third, past its places");
    for value in values {
        come(&addr, value).await.expect("comes");
    }
    for w in waiting {
        assert!(w.await.unwrap().is_ok(), "an open within the places did not join");
    }
    assert_eq!(state.circuits.holders_of(&label(&target)), 1, "a door for the hour ended");
}

/// **A narrowed relay answers an open with no tag the same at a door not for strangers and at
/// no door.** Under each narrowed rule, a holder stands at a door not for strangers. An open
/// with no tag to it, an open with no tag to a label nobody holds, and an open whose tag the
/// rule does not read are answered with the same bytes, in sealed frames of one length; the
/// holder is told of none of them and still stands.
#[tokio::test]
async fn a_narrowed_relay_answers_an_open_with_no_tag_the_same_at_a_door_not_for_strangers_and_at_no_door() {
    for rule in [AdmissionRule::OnlyMyDevices, AdmissionRule::PeopleIInvite] {
        let (addr, state) = relay(rule).await;
        let target = SigningKey::generate(&mut rand::rngs::OsRng);
        let mut holder = stand_at(&addr, &target, Some(&MINE), Strangers::No, 16).await.expect("stands");
        let nobody = label(&SigningKey::generate(&mut rand::rngs::OsRng));
        let at_a_door = open_bytes(&addr, &label(&target), None).await;
        let at_no_door = open_bytes(&addr, &nobody, None).await;
        let under_no_key = open_bytes(&addr, &label(&target), Some(&[0x5a; 32])).await;
        assert_eq!(at_a_door, at_no_door, "{rule:?}: the answer says whether a door stands");
        assert_eq!(at_a_door.0, Answer::NotAdmitted.encode(), "{rule:?}");
        assert_eq!(at_a_door, under_no_key, "{rule:?}: not the rule's one refusal");
        assert!(
            tokio::time::timeout(Duration::from_millis(300), holder.value()).await.is_err(),
            "{rule:?}: the holder was told of an open with no tag"
        );
        assert_eq!(state.circuits.holders_of(&label(&target)), 1, "{rule:?}: the holder no longer stands");
    }
}

/// **One the rule does not let stand makes no door for strangers.** Under each narrowed rule, a
/// stand for strangers, of either kind, with no tag, with a tag under the key that opens, or under
/// a key the relay does not hold, is answered not admitted and holds no reservation; an open with
/// no tag to that label is then answered not admitted, as at no door.
#[tokio::test]
async fn one_the_rule_does_not_let_stand_makes_no_door_for_strangers() {
    for rule in [AdmissionRule::OnlyMyDevices, AdmissionRule::PeopleIInvite] {
        let (addr, state) = relay(rule).await;
        for (strangers, places) in [(Strangers::Ceremony, 1), (Strangers::Hour, 16)] {
            for tag in [None, Some(OPENS), Some([0x5a; 32])] {
                let target = SigningKey::generate(&mut rand::rngs::OsRng);
                let said = stand_at(&addr, &target, tag.as_ref(), strangers, places).await.err();
                assert_eq!(said, Some(Some(Answer::NotAdmitted)), "{rule:?} {strangers:?} {tag:?}: it stood");
                assert_eq!(state.circuits.holders_of(&label(&target)), 0, "{rule:?} {strangers:?}: a door stands");
                assert_eq!(
                    open_bytes(&addr, &label(&target), None).await.0,
                    Answer::NotAdmitted.encode(),
                    "{rule:?} {strangers:?}: an open with no tag found a door"
                );
            }
        }
        assert_eq!(state.circuits.reservation_count(), 0, "{rule:?}");
    }
}

/// The registry's own rule for a stranger: told only to holders whose door is for strangers,
/// and where a label has none, whether it is held by others or by nobody, the one answer
/// [`NotTold::NotForStrangers`]. A member is told every holder.
#[test]
fn a_stranger_is_told_only_to_a_door_for_strangers() {
    let circuits = Circuits::new();
    let (members, mixed, nobody) = ([1u8; 32], [2u8; 32], [3u8; 32]);
    let (_, _m) = circuits.reserve(members, Presented::default(), 4, Strangers::No).unwrap();
    let (_, mut not_for) = circuits.reserve(mixed, Presented::default(), 4, Strangers::No).unwrap();
    let (_, mut hour) = circuits.reserve(mixed, Presented::default(), 4, Strangers::Hour).unwrap();
    assert_eq!(circuits.try_open(&members, Opener::Stranger).err(), Some(NotTold::NotForStrangers));
    assert_eq!(circuits.try_open(&nobody, Opener::Stranger).err(), Some(NotTold::NotForStrangers));
    assert_eq!(circuits.try_open(&nobody, Opener::Member).err(), Some(NotTold::NobodyHolds));
    assert!(circuits.try_open(&mixed, Opener::Stranger).is_ok());
    assert!(hour.try_recv().is_ok(), "the door for the hour was not told");
    assert!(not_for.try_recv().is_err(), "a door not for strangers was told of a stranger");
    assert!(circuits.try_open(&mixed, Opener::Member).is_ok());
    assert!(hour.try_recv().is_ok() && not_for.try_recv().is_ok(), "a member is told every holder");
    assert!(circuits.try_open(&members, Opener::Member).is_ok());
}
