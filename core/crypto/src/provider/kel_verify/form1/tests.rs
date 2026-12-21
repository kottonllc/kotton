// SPDX-License-Identifier: AGPL-3.0-or-later
//! Form 1 checked against its committed vectors, `core/wire/vectors/kel-event-v1.txt`, whole and
//! from the roots alone, and `settle` held to its order over generated logs.

use super::*;
use crate::kept_pair::KeptSigningKey;
use ed25519_dalek::Signer as _;
use kotton_wire::kel::form1::{
    commitment, device_root, signer_blind, signers_path, signers_root, Change, Key, Whole, MAX_SIGNER_PATH,
};

const VECTORS: &str = include_str!("../../../../../wire/vectors/kel-event-v1.txt");

fn entries() -> Vec<(&'static str, &'static str)> {
    VECTORS
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| l.split_once(" = ").expect("a vector line is `name = value`"))
        .collect()
}

fn value(name: &str) -> &'static str {
    entries().into_iter().find(|(k, _)| *k == name).unwrap_or_else(|| panic!("no entry {name}")).1
}

fn bytes(name: &str) -> Vec<u8> {
    hex::decode(value(name)).unwrap_or_else(|_| panic!("{name} is not hex"))
}

fn event(name: &str) -> Event {
    Event::decode(&bytes(&format!("{name}.event"))).unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// The events from the inception to `name`, by the names each follows.
fn events_to(name: &str) -> Vec<Event> {
    let after = value(&format!("{name}.after"));
    let mut chain = if after == "none" { Vec::new() } else { events_to(after) };
    chain.push(event(name));
    chain
}

/// Every event the file answers on, by name.
fn answered() -> Vec<&'static str> {
    entries()
        .into_iter()
        .filter(|(k, _)| k.ends_with(".answer") && !k.starts_with("settle."))
        .map(|(k, _)| k.trim_end_matches(".answer"))
        .collect()
}

/// What a holder answers on the last of `events`, having taken every one before it.
fn answer(events: &[Event]) -> Result<Verdict, Refusal> {
    let (last, before) = events.split_last().expect("an event");
    if before.is_empty() {
        return check_inception(last).map(Verdict::Valid);
    }
    let chain = check_chain(before).unwrap_or_else(|e| panic!("the events before: {e}"));
    assert!(chain.behind().is_none() && chain.len() == before.len(), "the events before are taken");
    check(chain.taken().last().unwrap(), last)
}

fn word(verdict: &Result<Verdict, Refusal>) -> &'static str {
    match verdict {
        Ok(Verdict::Valid(_)) => "valid",
        Ok(Verdict::Behind(_)) => "behind",
        Ok(Verdict::NotRead(_)) => "not read",
        Err(_) => "refused",
    }
}

fn roots_alone(events: &[Event]) -> Vec<Event> {
    events.iter().map(Event::root_alone).collect()
}

/// The answer on the vector `name`, whole and from the roots alone, which must be one.
fn answer_on(name: &str) -> Result<Verdict, Refusal> {
    let events = events_to(name);
    let whole = answer(&events);
    let alone = answer(&roots_alone(&events));
    assert_eq!(word(&whole), word(&alone), "{name}: whole and the roots alone");
    match (&whole, &alone) {
        (Err(a), Err(b)) => assert_eq!(a, b, "{name}"),
        (Ok(Verdict::Behind(a)), Ok(Verdict::Behind(b))) => assert_eq!(a.why(), b.why(), "{name}"),
        _ => {}
    }
    whole
}

fn refused(name: &str) -> Refusal {
    match answer_on(name) {
        Err(r) => r,
        other => panic!("{name}: {}", word(&other)),
    }
}

fn behind(name: &str) -> Behind {
    match answer_on(name) {
        Ok(Verdict::Behind(m)) => m.why(),
        other => panic!("{name}: {}", word(&other)),
    }
}

fn valid(name: &str) -> Standing {
    match answer_on(name) {
        Ok(Verdict::Valid(s)) => s,
        other => panic!("{name}: {}", word(&other)),
    }
}

fn chain(name: &str) -> Chain {
    check_chain(&events_to(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn settled(case: &str) -> Settled {
    let (a, b) = (value(&format!("settle.{case}.first")), value(&format!("settle.{case}.second")));
    let got = settle(&chain(a), &chain(b)).unwrap();
    let alone = |n: &str| check_chain(&roots_alone(&events_to(n))).unwrap();
    assert_eq!(settle(&alone(a), &alone(b)), Ok(got), "{case}: the roots alone");
    let back = settle(&chain(b), &chain(a)).unwrap();
    assert_eq!(
        back,
        match got {
            Settled::First => Settled::Second,
            Settled::Second => Settled::First,
            Settled::Neither => Settled::Neither,
        },
        "{case}: the other way"
    );
    got
}

// ── Every vector ─────────────────────────────────────────────────────────────

/// Every event the file answers on is answered as it says, and every settling as it says.
#[test]
fn every_vector_is_answered_as_the_file_says() {
    let mut wrong = Vec::new();
    for name in answered() {
        let expected = value(&format!("{name}.answer"));
        let got = match Event::decode(&bytes(&format!("{name}.event"))) {
            Err(_) => "no-event",
            Ok(_) => word(&answer_on(name)),
        };
        if got != expected {
            wrong.push(format!("{name}: {got}, the file says {expected}"));
        }
    }
    for (k, expected) in entries().into_iter().filter(|(k, _)| k.starts_with("settle.") && k.ends_with(".answer")) {
        let case = k.trim_start_matches("settle.").trim_end_matches(".answer");
        let got = match settled(case) {
            Settled::First => "first",
            Settled::Second => "second",
            Settled::Neither => "neither",
        };
        if got != expected {
            wrong.push(format!("settle {case}: {got}, the file says {expected}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A holder of the roots alone reaches the answer a holder of whole copies does, on every
/// vector, both ways: each event whole after the roots alone, and alone after whole copies.
#[test]
fn a_holder_of_the_roots_alone_reaches_the_answer_a_holder_of_whole_copies_does() {
    let mut n = 0;
    for name in answered() {
        if Event::decode(&bytes(&format!("{name}.event"))).is_err() {
            continue;
        }
        let events = events_to(name);
        let (last, before) = events.split_last().unwrap();
        let whole = word(&answer(&events));
        let alone_before: Vec<Event> = [roots_alone(before), vec![last.clone()]].concat();
        let alone_last: Vec<Event> = [before.to_vec(), vec![last.root_alone()]].concat();
        assert_eq!(word(&answer(&roots_alone(&events))), whole, "{name}: all the roots alone");
        assert_eq!(word(&answer(&alone_before)), whole, "{name}: whole after the roots alone");
        assert_eq!(word(&answer(&alone_last)), whole, "{name}: alone after whole copies");
        n += 1;
    }
    for name in ["signed.device_admitted", "signed.form"] {
        let alone = Event::decode(&bytes(&format!("{name}.roots_alone"))).unwrap();
        assert_eq!(alone, event(name).root_alone(), "{name}: the committed copy with the roots alone");
        let mut events = events_to(name);
        *events.last_mut().unwrap() = alone;
        assert_eq!(word(&answer(&events)), "valid", "{name}");
        n += 1;
    }
    assert_eq!(n, 40, "every event the file answers on that is form 1, and the two copies with the roots alone");
}

// ── Who signs ────────────────────────────────────────────────────────────────

#[test]
fn an_event_signed_by_fewer_devices_than_its_kind_needs_is_refused() {
    // After counts of two, a device event one device signs.
    assert!(matches!(refused("fewer_devices_than_the_kind_needs"), Refusal::TooFewSigners { .. }));
    valid("signed.device_withdrawn");
    // A key under the root, shown with five values: no signer, and the event has too few.
    assert!(matches!(refused("path_of_five_alone"), Refusal::TooFewSigners { noted: false }));
}

#[test]
fn one_device_and_a_committed_authority_sign_an_act_that_changes_the_identity() {
    valid("one_device_and_a_committed_authority");
    // The authority alone is no device.
    assert!(matches!(refused("a_committed_authority_and_no_device"), Refusal::TooFewSigners { .. }));
    // An authority beside a device in way 2, on the form event, whole and with the roots alone.
    valid("signed.form");
}

#[test]
fn a_signer_the_log_does_not_name_counts_for_nothing() {
    // Beside one that checks it spoils nothing.
    valid("a_signer_the_log_does_not_name");
    // A path that is not six values shows the key under no root, and never refuses the event.
    valid("path_of_five_beside_one_that_checks");
    let e = event("path_of_five_beside_one_that_checks");
    assert!(e.signatures.iter().any(|s| matches!(&s.signer, Signer::Device { path, .. } if path.len() == MAX_SIGNER_PATH - 1)));
    // A way not known is stepped over by its length.
    valid("way_not_known_stepped_over");
    // A signature that does not check, beside one that does, spoils nothing.
    let mut events = events_to("signed.count");
    let mut bad = events.last().unwrap().signatures[0].clone();
    bad.signature[0] ^= 1;
    events.last_mut().unwrap().signatures.insert(0, bad);
    assert_eq!(word(&answer(&events)), "valid");
}

#[test]
fn one_device_signing_twice_counts_once() {
    assert!(matches!(refused("one_device_signing_twice"), Refusal::TooFewSigners { .. }));
}

/// The counts in force are those the last event's digest covers: a count event changes them, and
/// needs a count event's count where it does; a form event that changes them is refused.
#[test]
fn the_count_is_changed_by_an_event_and_by_nothing_else() {
    let before = valid("signed.device_admitted");
    assert_eq!(before.covered().counts, Counts::ONE);
    let after = valid("signed.count");
    assert_eq!(after.covered().counts, Counts::TWO);
    // After it, a device event needs two.
    assert!(matches!(refused("fewer_devices_than_the_kind_needs"), Refusal::TooFewSigners { .. }));
    // A recovery rotation sets them anew, under no count.
    assert_eq!(valid("signed.recovery_rotation_alone").covered().counts, Counts::TWO);
    // A form event that changes them changes what its kind keeps.
    let mut events = events_to("signed.form");
    let form = events.last_mut().unwrap();
    form.covered.counts = Counts::ONE;
    assert_eq!(answer(&events), Err(Refusal::ChangesWhatItsKindKeeps));
    // Raising the counts takes as many as a count event needed before.
    assert_eq!(needed(&Counts::ONE, Kind::Count, &Counts::TWO), 1);
    assert_eq!(needed(&Counts::TWO, Kind::Device, &Counts::ONE), 2);
    assert_eq!(needed(&Counts::TWO, Kind::NotKnown(0x40), &Counts::TWO), 2);
}

// ── Recovery rotations ───────────────────────────────────────────────────────

#[test]
fn a_recovery_rotation_stands_under_its_authoritys_kept_key_and_no_count() {
    let e = event("signed.recovery_rotation_alone");
    assert_eq!(e.signatures.len(), 1, "the authority's signature alone, where the counts are two");
    let s = valid("signed.recovery_rotation_alone");
    assert!(!s.commits(&e.covered.authority_leaf.unwrap()));
    assert!(s.spent.contains(&e.covered.authority_leaf.unwrap()));
}

#[test]
fn a_rotation_whose_kept_key_does_not_make_the_leaf_is_refused() {
    assert_eq!(refused("rotation_whose_kept_key_makes_no_leaf"), Refusal::KeptKeyMakesNoLeaf);
}

#[test]
fn a_rotation_that_commits_its_own_leaf_is_refused() {
    assert_eq!(refused("rotation_that_commits_its_own_leaf"), Refusal::CommitsASpentLeaf);
}

/// No commitment is empty: 32 zero bytes are made by no authority carried beside them.
#[test]
fn an_empty_commitment_is_refused() {
    assert_eq!(refused("empty_commitment_beside_an_authority"), Refusal::CommitmentNotMade);
    assert!(Event::decode(&bytes("empty_commitment_with_no_authority.event")).is_err());
}

#[test]
fn an_event_that_drops_a_leaf_is_refused() {
    assert_eq!(refused("event_that_drops_a_leaf"), Refusal::DropsALeaf);
}

#[test]
fn a_rotation_made_beside_a_device_carries_that_devices_signature() {
    let s = valid("signed.recovery_rotation_beside_a_device");
    assert_eq!(s.covered().made, Made::BesideDevice);
}

#[test]
fn the_same_without_it_is_refused() {
    assert_eq!(refused("rotation_beside_a_device_without_its_signature"), Refusal::NoDeviceBeside);
}

#[test]
fn a_devices_signature_beside_a_rotation_made_alone_counts_for_nothing() {
    valid("rotation_alone_with_a_device_beside");
    // A device's signature that does not check, beside a rotation made alone, spoils nothing.
    let mut events = events_to("rotation_alone_with_a_device_beside");
    events.last_mut().unwrap().signatures[1].signature[3] ^= 1;
    assert_eq!(word(&answer(&events)), "valid");
}

#[test]
fn a_rotation_that_says_255_or_a_value_not_known_is_held_behind_and_ranked_as_one_made_alone() {
    assert_eq!(behind("rotation_that_says_255"), Behind::MadeNotKnown(255));
    assert_eq!(behind("rotation_that_says_a_value_not_known"), Behind::MadeNotKnown(0x80));
    assert_eq!(settled("a_rotation_that_says_255_against_one_made_alone"), Settled::Neither);
    assert_eq!(settled("a_rotation_that_says_a_value_not_known_against_one_made_alone"), Settled::Neither);
    assert_eq!(settled("a_rotation_made_alone_against_one_made_beside_a_device"), Settled::Neither);
    // Against a chain whose rotation does not count, it stands, as one made alone does.
    let marked = chain("rotation_that_says_255");
    assert_eq!(marked.marked().map(Marked::why), Some(Behind::MadeNotKnown(255)));
    let under_added = chain("rotation_under_an_authority_added_after_the_parting");
    assert_eq!(settle(&marked, &under_added), settle(&chain("signed.recovery_rotation_alone"), &under_added));
}

#[test]
fn a_pair_with_one_half_failing_does_not_count() {
    assert_eq!(refused("pair_whose_ed25519_half_fails"), Refusal::KeptSignature);
    assert_eq!(refused("pair_whose_slh_dsa_half_fails"), Refusal::KeptSignature);
}

#[test]
fn an_inception_that_commits_a_kind_not_known_is_held_and_not_behind() {
    let s = valid("inception_of_an_authority_of_a_kind_not_known");
    assert_eq!(s.leaves().len(), 2);
    valid("inception_of_two_authorities");
    assert_eq!(valid("inception_of_255_authorities").leaves().len(), 255);
}

#[test]
fn a_rotation_under_an_authority_of_a_kind_not_known_is_held_behind() {
    assert_eq!(behind("rotation_under_an_authority_of_a_kind_not_known"), Behind::AuthorityKindNotKnown(0xc8));
    // Its kept key not making the leaf, it is refused and puts no holder behind.
    let mut events = events_to("rotation_under_an_authority_of_a_kind_not_known");
    let Signer::Authority { kept, .. } = &mut events.last_mut().unwrap().signatures[0].signer else { unreachable!() };
    *kept = Kept::Key(vec![0x80; 79]);
    assert_eq!(answer(&events), Err(Refusal::KeptKeyMakesNoLeaf));
}

// ── Kinds not known and form events ──────────────────────────────────────────

#[test]
fn an_event_of_a_kind_not_known_with_enough_signers_is_held_behind() {
    assert_eq!(behind("kind_not_known_with_enough_signers"), Behind::KindNotKnown(0x40));
    assert_eq!(behind("kind_not_known_with_enough_signers_after_counts_of_two"), Behind::KindNotKnown(0x40));
    let c = chain("kind_not_known_with_enough_signers");
    assert_eq!(c.taken().len(), 3, "the log is held as far as the event before");
    assert!(c.marked().is_some());
}

#[test]
fn one_with_too_few_is_refused() {
    assert!(matches!(refused("kind_not_known_with_too_few_signers"), Refusal::TooFewSigners { .. }));
}

#[test]
fn a_kind_not_known_weighs_as_a_count_event_at_a_parting() {
    let got = settled("a_kind_not_known_against_a_count_event");
    // Weighed as a count event: both need as many signers, neither is a form event, and the lower
    // digest stands.
    let (u, c) = (event("kind_not_known_with_enough_signers"), event("signed.count"));
    assert_eq!(got, if u.digest() < c.digest() { Settled::First } else { Settled::Second });
    let shared = valid("signed.device_admitted");
    let counts = shared.covered().counts;
    assert_eq!(needed(&counts, u.covered.kind, &u.covered.counts), needed(&counts, Kind::Count, &u.covered.counts));
}

#[test]
fn a_form_event_stands_over_an_equal_event() {
    assert_eq!(settled("a_form_event_against_an_equal_event"), Settled::First);
    // The form event's digest is the higher, so it is not the digest that decides.
    let (f, c) = (event("signed.form"), event("device_event_after_the_rotation"));
    assert!(f.digest() > c.digest());
    assert_eq!(needed(&Counts::TWO, Kind::Form, &Counts::TWO), needed(&Counts::TWO, Kind::Device, &Counts::TWO));
}

#[test]
fn a_form_event_that_names_a_lower_form_is_refused() {
    assert_eq!(refused("form_event_that_names_no_higher_form"), Refusal::Form);
    let mut events = events_to("form_event_that_names_no_higher_form");
    events.last_mut().unwrap().covered.form_after = 0;
    assert_eq!(answer(&events), Err(Refusal::Form));
    // After a form event naming a form not known, the holder is behind at it, whether or not
    // anything follows, and takes nothing after it.
    let to_form = events_to("signed.form");
    let alone = check_chain(&to_form).unwrap();
    let after = check_chain(&after_the_form(event("device_event_after_the_rotation"))).unwrap();
    for c in [&alone, &after] {
        assert_eq!(c.behind(), Some(Behind::FormNotKnown(2)));
        assert!(c.marked().is_none());
        assert_eq!(c.len(), to_form.len());
    }
    let standing = valid("signed.form");
    assert_eq!(check(&standing, &event("device_event_after_the_rotation")), Ok(Verdict::NotRead(2)));
}

/// The chain to the form event with `next` after it, linked to it.
fn after_the_form(mut next: Event) -> Vec<Event> {
    let mut events = events_to("signed.form");
    next.covered.prev = events.last().unwrap().digest();
    next.covered.seq = events.last().unwrap().covered.seq + 1;
    events.push(next);
    events
}

/// Two chains equal up to a form event naming a form not known, with different bytes after it,
/// are one chain, and the bytes after it change no answer `settle` gives.
#[test]
fn bytes_after_a_form_not_known_are_neither_kept_nor_weighed() {
    let to_form = check_chain(&events_to("signed.form")).unwrap();
    let mut unsigned = event("signed.count");
    unsigned.signatures.clear();
    let tails = [after_the_form(event("device_event_after_the_rotation")), after_the_form(unsigned)];
    let tails: Vec<Chain> = tails.iter().map(|t| check_chain(t).unwrap()).collect();
    assert_eq!(tails[0], tails[1], "one chain");
    assert_eq!(tails[0], to_form);
    assert_eq!(settle(&tails[0], &tails[1]), Ok(Settled::Neither));
    let others = [
        "device_event_after_the_rotation",
        "signed.count",
        "signed.device_admitted",
        "signed.recovery_rotation_alone",
        "rotation_straight_after_the_inception",
        "rotation_under_an_authority_added_after_the_parting",
    ];
    let mut weighed = 0;
    for name in others {
        let other = chain(name);
        let answer = settle(&to_form, &other);
        weighed += usize::from(answer.is_ok());
        for t in &tails {
            assert_eq!(settle(t, &other), answer, "against {name}");
            assert_eq!(settle(&other, t), settle(&other, &to_form), "against {name}");
        }
    }
    assert!(weighed > 0);
}

/// An event made by [`Event::new`] that is not form 1 as bytes is refused before anything is
/// read, as an inception and after one.
#[test]
fn an_event_that_is_not_form_1_as_bytes_is_refused_though_never_decoded() {
    let first = event("signed.inception");
    let mut counts = first.covered.clone();
    counts.counts = Counts { device: 1, authorities: 2, count: 1 };
    let unequal = Event::new(counts, first.signatures.clone(), first.committed_authorities().unwrap_or_default().to_vec(), first.devices.clone());
    assert!(unequal.well_formed().is_err());
    assert_eq!(check_inception(&unequal), Err(Refusal::NotThisForm));

    let standing = valid("signed.adds_authorities");
    let next = event("signed.device_admitted");
    let rootless = Event::new(Covered { device_root: None, ..next.covered.clone() }, next.signatures.clone(), vec![], next.devices.clone());
    assert!(rootless.well_formed().is_err());
    assert_eq!(check(&standing, &rootless), Err(Refusal::NotThisForm));
}

// ── The order ────────────────────────────────────────────────────────────────

#[test]
fn a_rotation_that_counts_stands_over_one_that_does_not_whatever_backed_either() {
    // The one that does not count was made beside a device; the one that counts, alone.
    assert_eq!(event("rotation_under_an_authority_added_after_the_parting").covered.made, Made::BesideDevice);
    assert_eq!(event("rotation_straight_after_the_inception").covered.made, Made::Alone);
    assert_eq!(settled("a_rotation_that_counts_against_one_that_does_not"), Settled::Second);
    // And a rotation that does not count stands over a chain with none.
    let mut ordinary = events_to("signed.device_admitted");
    ordinary.truncate(2);
    let with_none = check_chain(&ordinary).unwrap();
    assert_eq!(settle(&chain("rotation_under_an_authority_added_after_the_parting"), &with_none), Ok(Settled::First));
}

/// Two rotations of the same standing are left equal, and a side that took one with a log first
/// taken whole keeps it, keeps the other beside it and tells its person.
#[test]
fn two_rotations_of_the_same_standing_are_left_equal_and_the_side_keeps_what_it_holds() {
    assert_eq!(settled("two_rotations_that_count"), Settled::Neither);
    let (a, b) = (chain("rotation_straight_after_the_inception"), chain("signed.recovery_rotation_alone"));
    for (held, shown) in [(&a, &b), (&b, &a)] {
        let mut side = Holder::new(held.clone(), T0);
        assert_eq!(side.shown(shown.clone(), T0), Ok(Shown::LeftEqual));
        assert_eq!(side.held(), held, "it keeps the chain it holds");
        assert_eq!(side.beside().collect::<Vec<_>>(), vec![shown], "and keeps the other beside it");
        assert_eq!(side.shown(shown.clone(), T0 + DAY), Ok(Shown::LeftEqual), "shown again, it does the same");
        assert_eq!(side.beside().len(), 1);
    }
    // Shown the chain that stands, a rotation made alone, a side holds it seven days, then
    // replaces the one it holds and keeps it beside.
    let (counts, not) = (chain("rotation_straight_after_the_inception"), chain("rotation_under_an_authority_added_after_the_parting"));
    let mut side = Holder::new(not.clone(), T0);
    assert_eq!(side.shown(counts.clone(), T0), Ok(Shown::Holding));
    assert_eq!(side.held(), &not);
    side.at(T0 + HOLD);
    assert_eq!(side.held(), &counts);
    assert_eq!(side.beside().collect::<Vec<_>>(), vec![&not]);
    assert_eq!(side.kept_events(0), vec![event("adds_another_phrase").digest(), event("rotation_under_an_authority_added_after_the_parting").digest()]);
    assert_eq!(side.shown(not, T0 + HOLD), Ok(Shown::KeptBeside));
    assert_eq!(side.held(), &counts);
}

// ── The kept key ─────────────────────────────────────────────────────────────

/// The kept key signs a recovery rotation's tagged bytes and nothing else, and its signature is
/// checked over those bytes alone; [`write_recovery_rotation`] is the one place it signs.
#[test]
fn the_kept_key_signs_only_a_rotations_tagged_bytes() {
    let mut seeds = [0u8; 96];
    seeds.iter_mut().enumerate().for_each(|(i, b)| *b = i as u8);
    let kept = KeptSigningKey::from_seeds(&[0x44; 32], &seeds);
    let key = kept.kept_key();
    let shown = ed25519_dalek::SigningKey::from_bytes(&[0x45; 32]).verifying_key().to_bytes();
    let authority = Authority::phrase(shown, Authority::kept_digest_of(AUTHORITY_PHRASE, &key.to_bytes()));

    // An inception that commits it, on one device.
    let device = ed25519_dalek::SigningKey::from_bytes(&[0x46; 32]);
    let dkey = Key::ed25519(device.verifying_key().to_bytes());
    let mut inc = Event::inception([0x47; 32], dkey.clone(), shown, authority.kept_digest);
    let path = signers_path(&[0x47; 32], std::slice::from_ref(&dkey), &dkey).unwrap();
    let sig = device.sign(&inc.covered.signed_message()).to_bytes().to_vec();
    inc.signatures = vec![Signed { signer: Signer::Device { key: dkey.clone(), blind: signer_blind(&[0x47; 32], &dkey), path }, signature: sig }];
    let prev = check_inception(&inc).unwrap();

    let next = Authority::phrase([0x48; 32], [0x49; 32]);
    let new_key = Key::ed25519(ed25519_dalek::SigningKey::from_bytes(&[0x4a; 32]).verifying_key().to_bytes());
    let draft = |authorities: Vec<Authority>| RotationDraft {
        signers_root: signers_root(&[0x4b; 32], std::slice::from_ref(&new_key)).unwrap(),
        device_root: device_root(&[0x4b; 32], Change::Admitted, std::slice::from_ref(&new_key)).unwrap(),
        devices: Devices::Whole(Whole::new([0x4b; 32], Change::Admitted, vec![new_key.clone()])),
        counts: Counts::TWO,
        authorities,
        made: Made::Alone,
    };
    let rotation = write_recovery_rotation(&prev, draft(vec![next.clone()]), &authority, &kept).unwrap();
    assert!(matches!(check(&prev, &rotation), Ok(Verdict::Valid(_))));
    let sig = KeptSignature::from_bytes(&rotation.signatures[0].signature).unwrap();
    assert_eq!(key.verify_rotation(&rotation.covered, &sig), Ok(()));
    assert_eq!(rotation.covered.authority_leaf, Some(authority.leaf()));
    assert_eq!(rotation.covered.commitment, commitment(&[next.leaf()]).unwrap());

    // Over anything but a rotation's tagged bytes, it neither signs nor checks.
    let mut other = rotation.covered.clone();
    other.kind = Kind::Count;
    other.device_root = None;
    other.authority_leaf = None;
    assert_eq!(kept.sign_rotation(&other).err(), Some(crate::kept_pair::Refused::NotARotation));
    assert_eq!(key.verify_rotation(&other, &sig), Err(crate::kept_pair::Refused::NotARotation));
    let mut moved = rotation.covered.clone();
    moved.seq += 1;
    assert_eq!(key.verify_rotation(&moved, &sig), Err(crate::kept_pair::Refused::Signature));

    // It writes no rotation that commits the leaf it signs under, under a key it does not keep,
    // or under an authority the event before does not commit.
    assert_eq!(write_recovery_rotation(&prev, draft(vec![authority.clone()]), &authority, &kept).err(), Some(Refusal::CommitsASpentLeaf));
    let stranger = Authority::phrase(shown, [0x4c; 32]);
    assert_eq!(write_recovery_rotation(&prev, draft(vec![next.clone()]), &stranger, &kept).err(), Some(Refusal::KeptKeyMakesNoLeaf));
    let s = check(&prev, &rotation).unwrap();
    let Verdict::Valid(after) = s else { panic!("valid") };
    assert_eq!(write_recovery_rotation(&after, draft(vec![next]), &authority, &kept).err(), Some(Refusal::AuthorityNotCommitted));
}

#[test]
fn the_debug_forms_show_no_root_leaf_or_digest() {
    let s = valid("signed.recovery_rotation_alone");
    let shown = format!("{s:?} {:?}", chain("rotation_that_says_255"));
    for secret in [s.digest().to_vec(), s.covered().commitment.to_vec(), s.leaves()[0].to_vec(), s.covered().signers_root.to_vec()] {
        assert!(!shown.contains(&hex::encode(&secret[..8])) && !shown.contains(&format!("{:?}", &secret[..4])), "{shown}");
    }
}

// ── Generated logs ───────────────────────────────────────────────────────────

/// SplitMix64: a generator of the logs below, made again from its seed.
struct Draw(u64);

impl Draw {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn salt(&mut self) -> [u8; 32] {
        let mut s = [0u8; 32];
        s.iter_mut().for_each(|b| *b = self.next() as u8);
        s
    }
}

/// A chain as the generator builds it: each event with the state a writer holds after it.
#[derive(Clone)]
struct Written {
    events: Vec<Event>,
    /// The seeds of the devices that stand, and the salt of the signers' root over them.
    devices: Vec<u8>,
    salt: [u8; 32],
    /// The authorities the last event commits, and every leaf a rotation was signed under.
    authorities: Vec<Authority>,
    spent: Vec<[u8; 32]>,
    /// Whether the chain ends at an event a holder is behind at and that nothing follows. A form
    /// event naming a form not known does not end it: what is written after one is not read.
    ended: bool,
}

fn device_key(n: u8) -> Key {
    Key::ed25519(ed25519_dalek::SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes())
}

/// An authority of kind 1 made from `n`, or of a kind not known.
fn authority(n: u8, not_known: bool) -> Authority {
    let kind = if not_known { 0xc8 } else { AUTHORITY_PHRASE };
    Authority { kind, shown: vec![n; 32], kept_digest: Authority::kept_digest_of(kind, &[n; 96]) }
}

fn sorted_by_leaf(mut a: Vec<Authority>) -> Vec<Authority> {
    a.sort_by_key(Authority::leaf);
    a
}

impl Written {
    fn inception(d: &mut Draw, n: &mut u8) -> Self {
        *n += 1;
        let first = *n;
        let salt = d.salt();
        let a = authority(200, false);
        let mut e = Event::inception(salt, device_key(first), [0; 32], [0; 32]);
        e = Event::new(Covered { commitment: commitment(&[a.leaf()]).unwrap(), ..e.covered }, vec![], vec![a.clone()], e.devices);
        let mut w = Self { events: vec![], devices: vec![first], salt, authorities: vec![a], spent: vec![], ended: false };
        let sig = w.device_signatures(&e.covered, &salt, 1);
        e.signatures = sig;
        w.events.push(e);
        w
    }

    fn last(&self) -> &Covered {
        &self.events.last().unwrap().covered
    }

    fn device_signatures(&self, c: &Covered, salt: &[u8; 32], count: usize) -> Vec<Signed> {
        let keys: Vec<Key> = self.devices.iter().map(|&n| device_key(n)).collect();
        self.devices
            .iter()
            .take(count)
            .map(|&n| {
                let k = device_key(n);
                let path = signers_path(salt, &keys, &k).unwrap();
                let signature = ed25519_dalek::SigningKey::from_bytes(&[n; 32]).sign(&c.signed_message()).to_bytes().to_vec();
                Signed { signer: Signer::Device { key: k.clone(), blind: signer_blind(salt, &k), path }, signature }
            })
            .collect()
    }

    fn next(&self, kind: Kind) -> Covered {
        let p = self.last();
        let identity = if p.kind == Kind::Inception { self.events[0].digest() } else { p.identity };
        Covered {
            identity,
            seq: p.seq + 1,
            prev: self.events.last().unwrap().digest(),
            kind,
            device_root: None,
            authority_leaf: None,
            made: Made::Alone,
            ..p.clone()
        }
    }

    /// The chain with one more event, drawn.
    fn grown(&self, d: &mut Draw, n: &mut u8) -> Self {
        let mut w = self.clone();
        let p = self.last().clone();
        let need = usize::from(p.counts.count);
        let signed = |w: &Written, c: Covered, authorities: Vec<Authority>, devices: Devices| {
            let sigs = w.device_signatures(&c, &self.salt, need);
            Event::new(c, sigs, authorities, devices)
        };
        let choice = d.below(100);
        let event = if choice < 25 && self.devices.len() < 6 {
            *n += 1;
            let new = *n;
            let salt = d.salt();
            w.devices.push(new);
            let keys: Vec<Key> = w.devices.iter().map(|&k| device_key(k)).collect();
            let c = Covered {
                signers_root: signers_root(&salt, &keys).unwrap(),
                device_root: Some(device_root(&salt, Change::Admitted, &[device_key(new)]).unwrap()),
                ..self.next(Kind::Device)
            };
            w.salt = salt;
            signed(self, c, vec![], Devices::Whole(Whole::new(salt, Change::Admitted, vec![device_key(new)])))
        } else if choice < 45 {
            *n += 1;
            let added = authority(*n, d.below(4) == 0);
            w.authorities = sorted_by_leaf([self.authorities.clone(), vec![added]].concat());
            let c = Covered { commitment: commitment(&w.authorities.iter().map(Authority::leaf).collect::<Vec<_>>()).unwrap(), ..self.next(Kind::AddsAuthorities) };
            signed(self, c, w.authorities.clone(), Devices::RootAlone)
        } else if choice < 75 {
            // A recovery rotation under an authority the last event commits.
            let by = self.authorities[d.below(self.authorities.len())].clone();
            *n += 1;
            let new_device = *n;
            *n += 1;
            let next = authority(*n, false);
            let kept_others: Vec<Authority> =
                self.authorities.iter().filter(|a| a.leaf() != by.leaf() && d.below(2) == 0).cloned().collect();
            w.authorities = sorted_by_leaf([kept_others, vec![next]].concat());
            w.spent.push(by.leaf());
            let salt = d.salt();
            let made = match d.below(6) {
                0 => Made::NotKnown(255),
                1 | 2 => Made::BesideDevice,
                _ => Made::Alone,
            };
            let keys = vec![device_key(new_device)];
            let c = Covered {
                signers_root: signers_root(&salt, &keys).unwrap(),
                commitment: commitment(&w.authorities.iter().map(Authority::leaf).collect::<Vec<_>>()).unwrap(),
                device_root: Some(device_root(&salt, Change::Admitted, &keys).unwrap()),
                authority_leaf: Some(by.leaf()),
                made,
                counts: Counts::ONE,
                ..self.next(Kind::RecoveryRotation)
            };
            let leaves: Vec<[u8; 32]> = self.authorities.iter().map(Authority::leaf).collect();
            let mut sigs = vec![Signed {
                signer: Signer::Authority { kind: by.kind, shown: by.shown.clone(), kept: Kept::Key(vec![by.shown[0]; 96]), path: commitment_path(&leaves, &by.leaf()).unwrap() },
                signature: vec![],
            }];
            if made == Made::BesideDevice {
                sigs.extend(self.device_signatures(&c, &self.salt, 1));
            }
            w.devices = vec![new_device];
            w.salt = salt;
            w.ended = by.kind != AUTHORITY_PHRASE || matches!(made, Made::NotKnown(_));
            Event::new(c, sigs, w.authorities.clone(), Devices::Whole(Whole::new(salt, Change::Admitted, keys)))
        } else if choice < 85 && self.devices.len() >= 2 {
            let counts = if p.counts == Counts::ONE { Counts::TWO } else { Counts::ONE };
            let c = Covered { counts, ..self.next(Kind::Count) };
            signed(self, c, vec![], Devices::RootAlone)
        } else if choice < 92 {
            signed(self, Covered { form_after: 2, ..self.next(Kind::Form) }, vec![], Devices::RootAlone)
        } else {
            w.ended = true;
            signed(self, self.next(Kind::NotKnown(0x40 + d.below(4) as u8)), vec![], Devices::RootAlone)
        };
        event.well_formed().unwrap();
        w.events.push(event);
        w
    }
}

/// Several chains of one identity, parting from one another at drawn events: rotations that
/// count and that do not, authorities added after a parting, form events and events after them,
/// kinds not known.
fn generated(seed: u64) -> Vec<Chain> {
    chains_of(seed, &written(seed, 6, 10))
}

/// The writers of [`generated`], grown at least `least` and fewer than `least + more` times.
fn written(seed: u64, least: usize, more: usize) -> Vec<Written> {
    let mut d = Draw(seed);
    let mut n = 0u8;
    let mut written = vec![Written::inception(&mut d, &mut n)];
    for _ in 0..(least + d.below(more)) {
        let from = written[d.below(written.len())].clone();
        if from.ended {
            continue;
        }
        // From a drawn event of it, which takes the state the writer held there.
        let cut = 1 + d.below(from.events.len());
        let mut base = from;
        if cut < base.events.len() {
            base = rebuild(&base.events[..cut]);
        }
        written.push(base.grown(&mut d, &mut n));
    }
    written.retain(|w| w.events.len() > 1);
    written
}

fn chains_of(seed: u64, written: &[Written]) -> Vec<Chain> {
    written
        .iter()
        .map(|w| chain_as(&w.events, Pair::Assume).unwrap_or_else(|e| panic!("seed {seed}: a generated chain: {e}")))
        .collect()
}

/// A writer's state after `events`, read back from them.
fn rebuild(events: &[Event]) -> Written {
    let mut w: Option<Written> = None;
    let mut devices: Vec<u8> = Vec::new();
    for e in events {
        if let Devices::Whole(_) = &e.devices {
            let keys = e.named_keys().unwrap();
            let seeds: Vec<u8> = keys.iter().map(|k| (1..=255u8).find(|&n| device_key(n) == *k).unwrap()).collect();
            if e.covered.kind == Kind::Device {
                devices.extend(seeds);
            } else {
                devices = seeds;
            }
        }
        let salt = match &e.devices {
            Devices::Whole(x) => Some(x.salt),
            Devices::RootAlone => None,
        };
        let mut next = w.take().unwrap_or(Written { events: vec![], devices: vec![], salt: [0; 32], authorities: vec![], spent: vec![], ended: false });
        if let Some(s) = salt {
            next.salt = s;
        }
        if let Some(a) = e.committed_authorities() {
            next.authorities = a.to_vec();
        }
        if let Some(l) = e.covered.authority_leaf {
            next.spent.push(l);
        }
        next.devices = devices.clone();
        next.events.push(e.clone());
        w = Some(next);
    }
    w.unwrap()
}

/// How many generated logs each property runs over.
const CASES: u64 = 200;

fn over(a: &Chain, b: &Chain) -> bool {
    settle(a, b) == Ok(Settled::First)
}

#[test]
fn standing_over_never_runs_in_a_circle() {
    let mut relations = 0;
    for seed in 0..CASES {
        let chains = generated(seed);
        let n = chains.len();
        for i in 0..n {
            for j in 0..n {
                let (a, b) = (settle(&chains[i], &chains[j]).unwrap(), settle(&chains[j], &chains[i]).unwrap());
                let mirrored = match a {
                    Settled::First => Settled::Second,
                    Settled::Second => Settled::First,
                    Settled::Neither => Settled::Neither,
                };
                assert_eq!(b, mirrored, "seed {seed}: {i} and {j}");
                relations += usize::from(a == Settled::First);
            }
        }
        // No chain reaches itself by standing over.
        for start in 0..n {
            let mut seen = vec![false; n];
            let mut stack = vec![start];
            while let Some(x) = stack.pop() {
                for y in 0..n {
                    if over(&chains[x], &chains[y]) {
                        assert_ne!(y, start, "seed {seed}: a circle through {start}");
                        if !seen[y] {
                            seen[y] = true;
                            stack.push(y);
                        }
                    }
                }
            }
        }
    }
    eprintln!("standing_over_never_runs_in_a_circle: {CASES} generated logs, {relations} relations of standing over");
    assert!(relations > 0);
}

#[test]
fn standing_over_is_transitive() {
    let mut triples = 0;
    for seed in 0..CASES {
        let chains = generated(seed);
        let n = chains.len();
        for a in 0..n {
            for b in 0..n {
                if !over(&chains[a], &chains[b]) {
                    continue;
                }
                for c in 0..n {
                    if over(&chains[b], &chains[c]) {
                        assert!(over(&chains[a], &chains[c]), "seed {seed}: {a} over {b} over {c}, and not {a} over {c}");
                        triples += 1;
                    }
                }
            }
        }
    }
    eprintln!("standing_over_is_transitive: {CASES} generated logs, {triples} chains of three");
    assert!(triples > 0);
}

/// Every order a side is shown a log's chains in, it ends on one none of them stands over; where
/// the order leaves two equal, which it ends on may differ with the order.
#[test]
fn every_holder_ends_on_a_chain_none_it_was_shown_stands_over_in_whatever_order_it_was_shown() {
    let (mut orders, mut equal, mut rotations, mut not_counting, mut forms, mut not_known) = (0, 0, 0, 0, 0, 0);
    let mut not_read = 0;
    for seed in 0..CASES {
        let writers = written(seed, 6, 10);
        let chains = chains_of(seed, &writers);
        let n = chains.len();
        for (w, c) in writers.iter().zip(&chains) {
            rotations += (0..c.len()).filter(|&i| c.at(i).0.kind == Kind::RecoveryRotation).count();
            forms += (0..c.len()).filter(|&i| c.at(i).0.kind == Kind::Form).count();
            not_known += usize::from(c.behind().is_some());
            // Every event written after a form event is left unread.
            not_read += w.events.len() - c.len();
            if let Some(f) = w.events.iter().position(|e| e.covered.kind == Kind::Form) {
                assert_eq!(c.len(), f + 1, "seed {seed}: the chain stops at the form event");
                assert_eq!(c.behind(), Some(Behind::FormNotKnown(2)));
            }
        }
        for i in 0..n {
            for j in 0..n {
                let s = settle(&chains[i], &chains[j]).unwrap();
                if s == Settled::Neither && chains[i] != chains[j] {
                    equal += 1;
                }
                if let Some(p) = (0..chains[i].len().min(chains[j].len())).position(|k| chains[i].at(k).1 != chains[j].at(k).1) {
                    let shared = &chains[i].taken[p - 1];
                    not_counting += usize::from(first_rotation(&chains[i], p, shared) == Some(false));
                }
            }
        }
        let mut d = Draw(seed ^ 0x5eed);
        for _ in 0..24 {
            let mut order: Vec<usize> = (0..n).collect();
            for k in (1..n).rev() {
                order.swap(k, d.below(k + 1));
            }
            let mut side = Holder::new(chains[order[0]].clone(), T0);
            for &k in &order[1..] {
                side.shown(chains[k].clone(), T0).unwrap();
            }
            // Once every hold has ended. A rotation a side cannot check it does not act on.
            side.at(T0 + HOLD);
            assert!(side.held().marked().is_none_or(|m| m.covered().kind != Kind::RecoveryRotation));
            for (k, c) in chains.iter().enumerate() {
                assert!(!over(&checked_part(c), side.held()), "seed {seed}, order {order:?}: chain {k} stands over the one held");
            }
            orders += 1;
        }
    }
    eprintln!(
        "every_holder_ends_on_a_chain...: {CASES} generated logs, {orders} orders; {equal} pairs left equal, \
         {rotations} rotations, {not_counting} that do not count at a parting, {forms} form events, \
         {not_read} events after one left unread, {not_known} chains held behind"
    );
    assert!(equal > 0 && not_counting > 0 && forms > 0 && not_read > 0 && not_known > 0);
}

/// The settling of [`Holder::shown`] with no bound on the chains kept and every hold ended: the
/// held chain the order alone gives, or one the order leaves equal to it.
fn held_by_the_order(chains: &[Chain]) -> Chain {
    let mut held = chains[0].clone();
    let mut kept: Vec<Chain> = Vec::new();
    for c in &chains[1..] {
        match settle(c, &held).unwrap() {
            Settled::First if is_prefix(&held, c) => held = c.clone(),
            Settled::First => kept.push(std::mem::replace(&mut held, c.clone())),
            _ if is_prefix(c, &held) => {}
            _ => kept.push(c.clone()),
        }
        while let Some(i) = kept.iter().position(|k| settle(k, &held) == Ok(Settled::First)) {
            let k = kept.remove(i);
            kept.push(std::mem::replace(&mut held, k));
        }
    }
    held
}

/// A side shown more chains than it keeps beside the one it holds keeps no more than the bound,
/// counts each it did not keep, and ends, once every hold has ended, on a chain none it was shown
/// stands over: the chain the order gives, or one it leaves equal to that. A rotation it cannot
/// check it does not act on.
#[test]
fn a_side_shown_more_chains_than_it_keeps_keeps_the_bound_and_ends_where_the_order_gives() {
    let (mut cases, mut most, mut dropped) = (0, 0, 0);
    for seed in 0..CASES {
        let chains = chains_of(seed, &written(seed, 40, 20));
        if chains.len() <= MAX_KEPT_CHAINS + 1 {
            continue;
        }
        cases += 1;
        most = most.max(chains.len());
        let mut side = Holder::new(chains[0].clone(), T0);
        for c in &chains[1..] {
            side.shown(c.clone(), T0).unwrap();
            assert!(side.beside().len() <= MAX_KEPT_CHAINS, "seed {seed}: it keeps at most the bound");
        }
        side.at(T0 + HOLD);
        let checked: Vec<Chain> = chains.iter().map(checked_part).collect();
        let by_the_order = held_by_the_order(&checked);
        assert!(
            side.held() == &by_the_order || same_standing(&by_the_order, side.held()),
            "seed {seed}: the held chain is the one the order gives, or one it leaves equal to it"
        );
        for (k, c) in chains.iter().enumerate() {
            assert!(!over(&checked_part(c), side.held()), "seed {seed}: chain {k} stands over the one held");
        }
        // A chain and its extension are kept as one, and dropped as one; two chains of the same
        // events, one marked where the other is not, are one chain.
        let not_kept: Vec<&Chain> = chains.iter().filter(|c| side.answer(c) == Answer::NotKept).collect();
        let longest = (0..not_kept.len())
            .filter(|&i| !(0..not_kept.len()).any(|o| o != i && is_prefix(not_kept[i], not_kept[o]) && (!is_prefix(not_kept[o], not_kept[i]) || o < i)))
            .count();
        assert!(side.not_kept() >= longest as u64, "seed {seed}: each chain not kept is counted");
        dropped += side.not_kept();
    }
    eprintln!(
        "a_side_shown_more_chains_than_it_keeps...: {cases} logs of more than {} chains, at most {most}; {dropped} not kept",
        MAX_KEPT_CHAINS + 1
    );
    assert!(cases > 0 && dropped > 0);
}

// ── Version 1's rule ─────────────────────────────────────────────────────────

/// An instant on a side's clock, a long way from its start.
const T0: u64 = 1000 * DAY;

impl Written {
    /// The chain with a device admitted or withdrawn, under a signers' root made with `salt`.
    fn changed(&self, change: Change, seed: u8, salt: [u8; 32]) -> Self {
        let mut devices = self.devices.clone();
        match change {
            Change::Admitted => devices.push(seed),
            Change::Withdrawn => devices.retain(|&d| d != seed),
        }
        self.device_event(change, seed, salt, devices)
    }

    /// The chain with a device event naming `seed`, after which `devices` stand under a signers'
    /// root made with `salt`, whether or not that is what the change makes.
    fn device_event(&self, change: Change, seed: u8, salt: [u8; 32], devices: Vec<u8>) -> Self {
        let mut w = self.clone();
        w.devices = devices;
        let keys: Vec<Key> = w.devices.iter().map(|&k| device_key(k)).collect();
        let c = Covered {
            signers_root: signers_root(&salt, &keys).unwrap(),
            device_root: Some(device_root(&salt, change, &[device_key(seed)]).unwrap()),
            ..self.next(Kind::Device)
        };
        let sigs = self.device_signatures(&c, &self.salt, usize::from(self.last().counts.device));
        w.salt = salt;
        let event = Event::new(c, sigs, vec![], Devices::Whole(Whole::new(salt, change, vec![device_key(seed)])));
        event.well_formed().unwrap();
        w.events.push(event);
        w
    }

    /// The chain with a device admitted.
    fn admitted(&self, n: &mut u8) -> Self {
        *n += 1;
        self.changed(Change::Admitted, *n, [*n; 32])
    }

    /// The chain with a recovery rotation by the first authority the last event commits, made
    /// `made`, that names one new device and commits one new authority. One made beside a device
    /// carries the signature of the first device the event before names.
    fn rotated(&self, made: Made, n: &mut u8) -> Self {
        *n += 1;
        let new_device = *n;
        self.rotated_to(made, n, vec![new_device], [new_device; 32])
    }

    /// The same, naming `devices` under a signers' root made with `salt`.
    fn rotated_to(&self, made: Made, n: &mut u8, devices: Vec<u8>, salt: [u8; 32]) -> Self {
        self.rotated_under(made, n, devices, salt, &self.authorities[0])
    }

    /// The same, by the authority `by`.
    fn rotated_under(&self, made: Made, n: &mut u8, devices: Vec<u8>, salt: [u8; 32], by: &Authority) -> Self {
        let mut w = self.clone();
        let by = by.clone();
        *n += 1;
        let next = authority(*n, false);
        w.authorities = vec![next.clone()];
        w.spent.push(by.leaf());
        let keys: Vec<Key> = devices.iter().map(|&k| device_key(k)).collect();
        let c = Covered {
            signers_root: signers_root(&salt, &keys).unwrap(),
            commitment: commitment(&[next.leaf()]).unwrap(),
            device_root: Some(device_root(&salt, Change::Admitted, &keys).unwrap()),
            authority_leaf: Some(by.leaf()),
            made,
            counts: Counts::ONE,
            ..self.next(Kind::RecoveryRotation)
        };
        let leaves: Vec<[u8; 32]> = self.authorities.iter().map(Authority::leaf).collect();
        let mut sigs = vec![Signed {
            signer: Signer::Authority { kind: by.kind, shown: by.shown.clone(), kept: Kept::Key(vec![by.shown[0]; 96]), path: commitment_path(&leaves, &by.leaf()).unwrap() },
            signature: vec![],
        }];
        if made == Made::BesideDevice {
            sigs.extend(self.device_signatures(&c, &self.salt, 1));
        }
        w.devices = devices;
        w.salt = salt;
        let event = Event::new(c, sigs, w.authorities.clone(), Devices::Whole(Whole::new(salt, Change::Admitted, keys)));
        event.well_formed().unwrap();
        w.events.push(event);
        w
    }

    /// The chain with an event that adds one authority, under the root of the event before.
    fn added(&self, n: &mut u8) -> Self {
        let mut w = self.clone();
        *n += 1;
        w.authorities = sorted_by_leaf([self.authorities.clone(), vec![authority(*n, false)]].concat());
        let c = Covered { commitment: commitment(&w.authorities.iter().map(Authority::leaf).collect::<Vec<_>>()).unwrap(), ..self.next(Kind::AddsAuthorities) };
        let sigs = self.device_signatures(&c, &self.salt, usize::from(self.last().counts.count));
        let event = Event::new(c, sigs, w.authorities.clone(), Devices::RootAlone);
        event.well_formed().unwrap();
        w.events.push(event);
        w
    }

    /// The chain as a holder takes it, the kept key's signature taken as checked.
    fn chain(&self) -> Chain {
        chain_as(&self.events, Pair::Assume).unwrap()
    }
}

/// A log whose words were saved: its inception, and the rotation saving the words makes, beside
/// the inception's device. Every rotation after it is under the authority it commits, so any two
/// that part from it count alike and the order leaves them equal.
fn saved() -> (Written, u8) {
    let mut n = 0;
    let inception = Written::inception(&mut Draw(1), &mut n);
    let saved = inception.rotated(Made::BesideDevice, &mut n);
    (saved, n)
}

/// A side that took `w` whole at `at`.
fn side(w: &Written, at: u64) -> Holder {
    Holder::new(w.chain(), at)
}

#[test]
fn a_recovery_made_alone_is_acted_on_after_seven_days_and_not_before() {
    let (saved, mut n) = saved();
    let p = saved.rotated(Made::Alone, &mut n);
    let mut side = side(&saved, T0);
    assert_eq!(side.shown(p.chain(), T0 + DAY), Ok(Shown::Holding));
    assert_eq!(side.answer(&p.chain()), Answer::Held { shown: T0 + DAY, until: T0 + DAY + HOLD });
    side.at(T0 + DAY + HOLD - 1);
    assert_eq!(side.held(), &saved.chain(), "not one second before the seven days end");
    // A clock handed back opens no period again, and shown again it is held from when first shown.
    side.at(T0);
    assert_eq!(side.shown(p.chain(), T0), Ok(Shown::Holding));
    assert_eq!(side.answer(&p.chain()), Answer::Held { shown: T0 + DAY, until: T0 + DAY + HOLD });
    side.at(T0 + DAY + HOLD);
    assert_eq!(side.held(), &p.chain(), "acted on when the days end");
    assert_eq!(side.answer(&p.chain()), Answer::Holds { acted: Some(T0 + DAY + HOLD), answer_until: Some(T0 + DAY + HOLD + ANSWER) });
}

#[test]
fn a_recovery_whose_backing_is_current_is_acted_on_when_shown() {
    let (saved, mut n) = saved();
    // Beside the device that stands.
    let p = saved.rotated(Made::BesideDevice, &mut n);
    let mut at_once = side(&saved, T0);
    assert_eq!(at_once.shown(p.chain(), T0 + DAY), Ok(Shown::Extended));
    assert_eq!(at_once.held(), &p.chain());
    assert_eq!(at_once.answer(&p.chain()), Answer::Holds { acted: Some(T0 + DAY), answer_until: None });
    // Beside a device under a root the side has replaced: honoured, not current, so held.
    let grown = saved.admitted(&mut n);
    let mut held = side(&saved, T0);
    assert_eq!(held.shown(grown.chain(), T0), Ok(Shown::Extended));
    assert_eq!(held.shown(p.chain(), T0 + DAY), Ok(Shown::Holding));
    assert_eq!(held.held(), &grown.chain());
    // And beside a device of the chain it now holds, current again.
    let q = grown.rotated(Made::BesideDevice, &mut n);
    assert_eq!(held.shown(q.chain(), T0 + DAY), Ok(Shown::Extended));
    assert_eq!(held.held(), &q.chain());
}

#[test]
fn a_side_goes_on_with_its_chain_through_a_hold() {
    let (saved, mut n) = saved();
    let t = saved.rotated(Made::Alone, &mut n);
    let grown = saved.admitted(&mut n);
    let further = grown.admitted(&mut n);
    let mut side = side(&saved, T0);
    assert_eq!(side.shown(t.chain(), T0), Ok(Shown::Holding));
    assert_eq!(side.shown(grown.chain(), T0 + DAY), Ok(Shown::Extended), "it takes its chain's further events");
    assert_eq!(side.shown(further.chain(), T0 + 2 * DAY), Ok(Shown::Extended));
    assert_eq!(side.held(), &further.chain());
    assert_eq!(side.answer(&t.chain()), Answer::Held { shown: T0, until: T0 + HOLD }, "the hold runs on");
    side.at(T0 + HOLD);
    assert_eq!(side.held(), &t.chain(), "the order then stands the rotation over what it holds");
    assert_eq!(side.answer(&further.chain()), Answer::Kept);
}

#[test]
fn an_answer_beside_a_device_is_taken_for_thirty_days_after_a_side_acted_and_not_after() {
    let (saved, mut n) = saved();
    let t = saved.rotated(Made::Alone, &mut n);
    // An answer beside the device that stood at the side until it acted on `t`.
    let p = saved.rotated(Made::BesideDevice, &mut n);
    let acted = T0 + HOLD;
    let after_t = |at: u64| {
        let mut side = side(&saved, T0 - 100 * DAY);
        assert_eq!(side.shown(t.chain(), T0), Ok(Shown::Holding));
        side.at(at);
        assert_eq!(side.held(), &t.chain());
        assert_eq!(side.answer(&t.chain()), Answer::Holds { acted: Some(acted), answer_until: Some(acted + ANSWER) });
        side
    };
    let mut inside = after_t(acted + ANSWER - 1);
    assert_eq!(inside.shown(p.chain(), acted + ANSWER - 1), Ok(Shown::Replaced));
    assert_eq!(inside.held(), &p.chain());
    assert_eq!(inside.answer(&p.chain()), Answer::Holds { acted: Some(acted + ANSWER - 1), answer_until: None });
    assert_eq!(inside.answer(&t.chain()), Answer::Kept);
    let mut after = after_t(acted + ANSWER);
    assert_eq!(after.shown(p.chain(), acted + ANSWER), Ok(Shown::LeftEqual));
    assert_eq!(after.held(), &t.chain(), "after the 30 days the side keeps what it has");
}

#[test]
fn a_backing_is_honoured_under_a_root_reached_by_events_that_are_no_rotation() {
    let (saved, mut n) = saved();
    let t = saved.rotated(Made::Alone, &mut n);
    // Beside a device admitted on the answer's own chain, under a root the side never had in
    // force, reached from one it had by that event.
    let p = saved.admitted(&mut n).rotated(Made::BesideDevice, &mut n);
    let mut side = side(&saved, T0);
    assert_eq!(side.shown(t.chain(), T0), Ok(Shown::Holding));
    side.at(T0 + HOLD);
    assert_eq!(side.held(), &t.chain());
    assert_eq!(side.shown(p.chain(), T0 + HOLD + DAY), Ok(Shown::Replaced));
    assert_eq!(side.held(), &p.chain());
}

#[test]
fn a_backing_under_a_root_replaced_thirty_days_ago_is_held_for_none() {
    let (saved, mut n) = saved();
    let grown = saved.admitted(&mut n);
    let beside = saved.rotated(Made::BesideDevice, &mut n);
    let alone = saved.rotated(Made::Alone, &mut n);
    // The side replaced the saved chain's root at T0. Thirty days on, a rotation beside a device
    // under it is held as one made alone is: seven days.
    for p in [&beside, &alone] {
        let mut side = side(&saved, T0);
        side.shown(grown.chain(), T0).unwrap();
        assert_eq!(side.shown(p.chain(), T0 + ANSWER), Ok(Shown::Holding));
        assert_eq!(side.answer(&p.chain()), Answer::Held { shown: T0 + ANSWER, until: T0 + ANSWER + HOLD });
    }
    // And between equals it moves toward it no more than toward one made alone.
    let t = saved.rotated(Made::Alone, &mut n);
    let mut side = side(&saved, T0 - HOLD);
    side.shown(t.chain(), T0 - HOLD).unwrap();
    side.at(T0);
    assert_eq!(side.held(), &t.chain());
    assert_eq!(side.shown(beside.chain(), T0 + ANSWER), Ok(Shown::LeftEqual));
    assert_eq!(side.held(), &t.chain());
}

#[test]
fn a_side_moves_between_equals_once_at_a_parting() {
    let (saved, mut n) = saved();
    let t = saved.rotated(Made::Alone, &mut n);
    let p = saved.rotated(Made::BesideDevice, &mut n);
    let q = saved.rotated(Made::BesideDevice, &mut n);
    let mut side = side(&saved, T0);
    side.shown(t.chain(), T0).unwrap();
    side.at(T0 + HOLD);
    assert_eq!(side.shown(p.chain(), T0 + HOLD + DAY), Ok(Shown::Replaced), "toward a backing it honours");
    assert_eq!(side.shown(q.chain(), T0 + HOLD + 2 * DAY), Ok(Shown::LeftEqual), "and no second move");
    assert_eq!(side.shown(t.chain(), T0 + HOLD + 3 * DAY), Ok(Shown::LeftEqual));
    side.at(T0 + 100 * DAY);
    assert_eq!(side.held(), &p.chain());
}

#[test]
fn a_side_never_leaves_a_recovery_whose_backing_it_honoured() {
    let (saved, mut n) = saved();
    let grown = saved.admitted(&mut n);
    // Beside the saved chain's device, under a root the side replaced a day before: honoured,
    // not current, held seven days.
    let t = saved.rotated(Made::BesideDevice, &mut n);
    // An equal beside a device of the chain the side held until it acted on `t`.
    let p = grown.rotated(Made::BesideDevice, &mut n);
    let mut side = side(&saved, T0);
    side.shown(grown.chain(), T0).unwrap();
    assert_eq!(side.shown(t.chain(), T0 + DAY), Ok(Shown::Holding));
    side.at(T0 + DAY + HOLD);
    assert_eq!(side.held(), &t.chain());
    assert_eq!(side.answer(&t.chain()), Answer::Holds { acted: Some(T0 + DAY + HOLD), answer_until: None });
    assert_eq!(side.shown(p.chain(), T0 + DAY + HOLD + DAY), Ok(Shown::LeftEqual));
    assert_eq!(side.held(), &t.chain());
}

#[test]
fn a_log_first_taken_whole_is_left_for_no_equal() {
    let (saved, mut n) = saved();
    let t = saved.rotated(Made::Alone, &mut n);
    // An equal beside a device of an event that carries the bytes of the root `t` ends under: the
    // device `t` names admitted on its own chain, every other withdrawn. That event sets a root of
    // its own, which this side never had in force.
    let (named, salt) = (t.devices[0], t.salt);
    let first = saved.devices[0];
    let p = saved.changed(Change::Admitted, named, [0x77; 32]).changed(Change::Withdrawn, first, salt).rotated(Made::BesideDevice, &mut n);
    assert_eq!(p.events[p.events.len() - 2].covered.signers_root, t.last().signers_root);
    let mut whole = side(&t, T0);
    assert_eq!(whole.shown(p.chain(), T0 + DAY), Ok(Shown::LeftEqual));
    assert_eq!(whole.held(), &t.chain());
    assert_eq!(whole.answer(&t.chain()), Answer::Holds { acted: None, answer_until: None });
}

#[test]
fn a_backing_under_an_earlier_events_root_is_honoured_only_within_that_events_reach() {
    let (saved, mut n) = saved();
    // A device admitted, then withdrawn under the saved rotation's salt: the later event carries
    // the bytes of the root the saved rotation set, and sets a root of its own.
    let admitted = saved.admitted(&mut n);
    let back = admitted.changed(Change::Withdrawn, n, saved.salt);
    assert_eq!(back.last().signers_root, saved.last().signers_root);
    // Beside the saved rotation's device, written over it.
    let p = saved.rotated(Made::BesideDevice, &mut n);
    for (shown, honoured) in [(T0 + 20 * DAY, true), (T0 + 50 * DAY, false)] {
        let mut side = side(&saved, T0 - DAY);
        assert_eq!(side.shown(admitted.chain(), T0), Ok(Shown::Extended), "the saved rotation's root replaced at T0");
        assert_eq!(side.shown(back.chain(), T0), Ok(Shown::Extended));
        assert_eq!(side.shown(p.chain(), shown), Ok(Shown::Holding), "not current, though the same bytes are in force");
        side.at(shown + HOLD);
        assert_eq!(side.held(), &p.chain());
        let answer_until = (!honoured).then_some(shown + HOLD + ANSWER);
        assert_eq!(side.answer(&p.chain()), Answer::Holds { acted: Some(shown + HOLD), answer_until }, "shown {}", shown - T0);
    }
}

#[test]
fn a_rotation_that_restates_the_root_in_force_replaces_the_earlier_root_at_that_instant() {
    let (saved, mut n) = saved();
    // The root in force set by a recovery rotation, and by a device event.
    for base in [saved.clone(), saved.admitted(&mut n)] {
        let t = base.rotated_to(Made::Alone, &mut n, base.devices.clone(), base.salt);
        assert_eq!(t.last().signers_root, base.last().signers_root);
        // An equal beside the device that stood at the side until it acted on `t`.
        let p = base.rotated(Made::BesideDevice, &mut n);
        let acted = T0 + HOLD;
        let after_t = |at: u64| {
            let mut side = side(&base, T0 - 100 * DAY);
            assert_eq!(side.shown(t.chain(), T0), Ok(Shown::Holding));
            side.at(at);
            assert_eq!(side.held(), &t.chain());
            assert_eq!(side.answer(&t.chain()), Answer::Holds { acted: Some(acted), answer_until: Some(acted + ANSWER) });
            side
        };
        let mut inside = after_t(acted + ANSWER - 1);
        assert_eq!(inside.shown(p.chain(), acted + ANSWER - 1), Ok(Shown::Replaced));
        assert_eq!(inside.held(), &p.chain());
        for at in [acted + ANSWER, acted + 100 * DAY] {
            let mut after = after_t(at);
            assert_eq!(after.shown(p.chain(), at), Ok(Shown::LeftEqual), "{}", at - acted);
            assert_eq!(after.held(), &t.chain());
        }
    }
}

#[test]
fn a_device_event_that_changes_nothing_sets_a_root() {
    let (saved, mut n) = saved();
    // Withdrawing a device that does not stand, under the salt of the root in force: the devices
    // and the bytes are as they were.
    let same = saved.device_event(Change::Withdrawn, 99, saved.salt, saved.devices.clone());
    assert_eq!(same.last().signers_root, saved.last().signers_root);
    // Beside a device of the event before it: honoured, not current, so held seven days.
    let p = saved.rotated(Made::BesideDevice, &mut n);
    let mut side = side(&saved, T0);
    assert_eq!(side.shown(same.chain(), T0), Ok(Shown::Extended));
    assert_eq!(side.shown(p.chain(), T0 + DAY), Ok(Shown::Holding));
    side.at(T0 + DAY + HOLD - 1);
    assert_eq!(side.held(), &same.chain());
    side.at(T0 + DAY + HOLD);
    assert_eq!(side.held(), &p.chain());
    assert_eq!(side.answer(&p.chain()), Answer::Holds { acted: Some(T0 + DAY + HOLD), answer_until: None });
}

#[test]
fn two_chains_that_end_under_one_events_root_replace_nothing() {
    let (saved, mut n) = saved();
    // An event that adds an authority sets no root: it is under the saved rotation's.
    let more = saved.added(&mut n);
    let p = more.rotated(Made::BesideDevice, &mut n);
    let mut side = side(&saved, T0);
    assert_eq!(side.shown(more.chain(), T0), Ok(Shown::Extended));
    // That root is still in force a hundred days on: a backing under it is current.
    assert_eq!(side.shown(p.chain(), T0 + 100 * DAY), Ok(Shown::Extended));
    assert_eq!(side.answer(&p.chain()), Answer::Holds { acted: Some(T0 + 100 * DAY), answer_until: None });
}

#[test]
fn a_root_set_by_a_rotation_the_side_has_not_acted_on_is_not_reached_from_the_root_in_force() {
    let (saved, mut n) = saved();
    let side = side(&saved, T0);
    // A rotation over the chain the side holds, with fresh bytes and with those of the root in
    // force, and one beside its device written over it.
    let fresh = saved.rotated(Made::Alone, &mut n);
    let restated = saved.rotated_to(Made::Alone, &mut n, saved.devices.clone(), saved.salt);
    for r in [fresh, restated] {
        let c = r.rotated(Made::BesideDevice, &mut n).chain();
        let j = c.len() - 1;
        assert!(!side.honours(&c, j), "the walk stops at the rotation the side has not acted on");
        assert!(!side.current(&c, j));
    }
    // Beside a device of the root in force itself: honoured and current.
    let c = saved.rotated(Made::BesideDevice, &mut n).chain();
    assert!(side.honours(&c, c.len() - 1) && side.current(&c, c.len() - 1));
}

#[test]
fn a_side_moves_between_equals_toward_the_answer_beside_the_device_it_last_had_in_force() {
    let (saved, mut n) = saved();
    // A device admitted, then withdrawn.
    let d1 = saved.admitted(&mut n);
    let d2 = d1.changed(Change::Withdrawn, n, [0x55; 32]);
    // A recovery made alone under the admitting event's salt and devices, written over the
    // withdrawing event and over the saved rotation.
    for over in [&d2, &saved] {
        let r1 = over.rotated_to(Made::Alone, &mut n, d1.devices.clone(), d1.salt);
        assert_eq!(r1.last().signers_root, d1.last().signers_root);
        // An equal beside a device of the admitting event, and one beside a device of the
        // withdrawing event, which the side had in force until it acted on `r1`.
        let r2 = d1.rotated(Made::BesideDevice, &mut n);
        let p = d2.rotated(Made::BesideDevice, &mut n);
        let mut side = side(&d1, T0 - 60 * DAY);
        assert_eq!(side.shown(d2.chain(), T0 - 50 * DAY), Ok(Shown::Extended));
        assert_eq!(side.shown(r1.chain(), T0), Ok(Shown::Holding));
        side.at(T0 + HOLD);
        assert_eq!(side.held(), &r1.chain());
        side.shown(r2.chain(), T0 + 8 * DAY).unwrap();
        assert_eq!(side.held(), &r1.chain(), "the admitting event's root was replaced fifty days before");
        side.shown(p.chain(), T0 + 10 * DAY).unwrap();
        side.at(T0 + 100 * DAY);
        assert_eq!(side.held(), &p.chain(), "toward the backing it honours");
    }
}

#[test]
fn of_two_held_rotations_the_first_shown_is_acted_on() {
    let (saved, mut n) = saved();
    let grown = saved.admitted(&mut n);
    // Of a backing honoured by neither, and by both: under the root the side replaced at T0.
    for made in [Made::Alone, Made::BesideDevice] {
        let a = saved.rotated(made, &mut n);
        let b = saved.rotated(made, &mut n);
        for (first, second, apart) in [(&a, &b, DAY), (&b, &a, DAY), (&a, &b, 0), (&b, &a, 0)] {
            let mut side = side(&saved, T0);
            side.shown(grown.chain(), T0).unwrap();
            assert_eq!(side.shown(first.chain(), T0 + DAY), Ok(Shown::Holding));
            assert_eq!(side.shown(second.chain(), T0 + DAY + apart), Ok(Shown::Holding));
            side.at(T0 + 100 * DAY);
            assert_eq!(side.held(), &first.chain(), "{made:?}, {apart}");
        }
    }
}

#[test]
fn a_side_holds_the_rotation_it_checked_over_one_it_could_not() {
    let (saved, mut n) = saved();
    let u = saved.rotated(Made::NotKnown(255), &mut n);
    let p = saved.rotated(Made::Alone, &mut n);
    assert_eq!(u.chain().behind(), Some(Behind::MadeNotKnown(255)));
    for (first, second) in [(&u, &p), (&p, &u)] {
        let mut side = side(&saved, T0);
        side.shown(first.chain(), T0).unwrap();
        side.shown(second.chain(), T0 + 3 * DAY).unwrap();
        assert_eq!(side.answer(&u.chain()), Answer::Behind(Behind::MadeNotKnown(255)));
        side.at(T0 + 100 * DAY);
        assert_eq!(side.held(), &p.chain());
        assert_eq!(side.answer(&u.chain()), Answer::Behind(Behind::MadeNotKnown(255)), "kept beside, marked");
    }
    // Shown alone, it takes nothing from it, and no period runs.
    let mut side = side(&saved, T0);
    assert_eq!(side.shown(u.chain(), T0), Ok(Shown::Behind(Behind::MadeNotKnown(255))));
    side.at(T0 + 100 * DAY);
    assert_eq!(side.held(), &saved.chain());
}

// ── The chains a side keeps ──────────────────────────────────────────────────

/// A log whose words were saved, its inception alone, and a recovery made alone over the saved
/// rotation: three chains of one identity.
fn saved_and_rotated() -> (Written, Written, Written, u8) {
    let (saved, mut n) = saved();
    let inception = rebuild(&saved.events[..1]);
    let t = saved.rotated(Made::Alone, &mut n);
    (saved, inception, t, n)
}

/// A chain the saved rotation stands over that holds no recovery rotation: a device admitted over
/// the inception.
fn under_with_none(inception: &Written, n: &mut u8) -> Chain {
    inception.admitted(n).chain()
}

/// A chain the saved rotation stands over that holds one: over the inception, an authority added
/// and a rotation under it, which does not count where the inception does not commit it.
fn under_with_one(inception: &Written, n: &mut u8) -> Chain {
    let more = inception.added(n);
    let by = more.authorities.iter().find(|a| a.leaf() != inception.authorities[0].leaf()).unwrap().clone();
    *n += 1;
    let device = *n;
    more.rotated_under(Made::Alone, n, vec![device], [device; 32], &by).chain()
}

/// The instant of the `i`-th show, a second apart.
fn shown_at(i: u64) -> u64 {
    T0 + i
}

#[test]
fn a_chain_with_no_rotation_that_the_held_chain_stands_over_is_dropped_first_the_last_shown_first() {
    let (saved, inception, t, mut n) = saved_and_rotated();
    let mut side = side(&t, T0);
    let (u1, u2, r) = (under_with_none(&inception, &mut n), under_with_none(&inception, &mut n), under_with_one(&inception, &mut n));
    let equals: Vec<Chain> = (0..15).map(|_| saved.rotated(Made::Alone, &mut n).chain()).collect();
    let mut i = 0;
    for c in [&u1, &u2, &r].into_iter().chain(&equals[..13]) {
        i += 1;
        assert_ne!(side.shown(c.clone(), shown_at(i)), Ok(Shown::NotKept));
    }
    assert_eq!(side.beside().len(), MAX_KEPT_CHAINS);
    assert_eq!(side.shown(equals[13].clone(), shown_at(i + 1)), Ok(Shown::LeftEqual));
    assert_eq!(side.answer(&u2), Answer::NotKept, "the last shown with no rotation goes first");
    assert_eq!(side.answer(&u1), Answer::Kept);
    assert_eq!(side.shown(equals[14].clone(), shown_at(i + 2)), Ok(Shown::LeftEqual));
    assert_eq!(side.answer(&u1), Answer::NotKept);
    assert_eq!(side.answer(&r), Answer::Kept, "then the first shown with none");
    assert!(equals.iter().all(|e| side.answer(e) == Answer::Kept));
    assert_eq!(side.not_kept(), 2);
}

#[test]
fn then_one_with_a_rotation_that_the_held_chain_stands_over() {
    let (saved, inception, t, mut n) = saved_and_rotated();
    let mut side = side(&t, T0);
    let (r1, r2) = (under_with_one(&inception, &mut n), under_with_one(&inception, &mut n));
    let equals: Vec<Chain> = (0..16).map(|_| saved.rotated(Made::Alone, &mut n).chain()).collect();
    let mut i = 0;
    for c in [&r1, &r2].into_iter().chain(&equals[..14]) {
        i += 1;
        side.shown(c.clone(), shown_at(i)).unwrap();
    }
    assert_eq!(side.shown(equals[14].clone(), shown_at(i + 1)), Ok(Shown::LeftEqual), "an equal shown after it is kept");
    assert_eq!(side.answer(&r2), Answer::NotKept, "the last shown with a rotation the held chain stands over");
    assert_eq!(side.shown(equals[15].clone(), shown_at(i + 2)), Ok(Shown::LeftEqual));
    assert_eq!(side.answer(&r1), Answer::NotKept);
    assert!(equals.iter().all(|e| side.answer(e) == Answer::Kept));
    assert_eq!(side.not_kept(), 2);
}

#[test]
fn then_the_last_shown_among_rotations_of_one_standing() {
    let (saved, _, t, mut n) = saved_and_rotated();
    let mut side = side(&t, T0);
    let equals: Vec<Chain> = (0..18).map(|_| saved.rotated(Made::Alone, &mut n).chain()).collect();
    for (i, e) in equals[..16].iter().enumerate() {
        assert_eq!(side.shown(e.clone(), shown_at(i as u64)), Ok(Shown::LeftEqual));
    }
    // Shown later, though at an instant the side's clock has passed: shown last.
    assert_eq!(side.shown(equals[16].clone(), T0), Ok(Shown::NotKept), "the last shown");
    assert!(equals[..16].iter().all(|e| side.answer(e) == Answer::Kept));
    assert_eq!(side.shown(equals[17].clone(), shown_at(100)), Ok(Shown::NotKept));
    assert_eq!(side.not_kept(), 2);
}

#[test]
fn the_first_held_rotation_of_a_standing_is_never_dropped() {
    let (saved, _, _, mut n) = saved_and_rotated();
    let mut side = side(&saved, T0);
    // Rotations made alone over the chain held, of one standing, held seven days.
    let same: Vec<Chain> = (0..16).map(|_| saved.rotated(Made::Alone, &mut n).chain()).collect();
    for (i, c) in same.iter().enumerate() {
        assert_eq!(side.shown(c.clone(), shown_at(i as u64)), Ok(Shown::Holding));
    }
    // Over the chain held too, by an authority added after it, which the order stands each of
    // those over: the first held of its standing, shown last.
    let more = saved.added(&mut n);
    let by = more.authorities.iter().find(|a| a.leaf() != saved.authorities[0].leaf()).unwrap().clone();
    n += 1;
    let device = n;
    let other = more.rotated_under(Made::Alone, &mut n, vec![device], [device; 32], &by).chain();
    assert!(over(&same[0], &other) && over(&other, &saved.chain()));
    assert_eq!(side.shown(other.clone(), shown_at(16)), Ok(Shown::Extended), "it takes the added authority at once");
    assert!(same.iter().all(|c| over(c, side.held())));
    assert_eq!(side.answer(&other), Answer::Held { shown: shown_at(16), until: shown_at(16) + HOLD });
    assert_eq!(side.answer(&same[15]), Answer::NotKept, "the last shown of the first standing");
    assert_eq!(side.answer(&same[0]), Answer::Held { shown: T0, until: T0 + HOLD });
    // However many more of the first standing it is shown, the first of each is held through.
    for i in 0..20 {
        assert_eq!(side.shown(saved.rotated(Made::Alone, &mut n).chain(), shown_at(17 + i)), Ok(Shown::NotKept));
    }
    assert!(matches!(side.answer(&other), Answer::Held { .. }));
    side.at(T0 + HOLD);
    assert_eq!(side.held(), &same[0], "and acted on when its days end");
}

#[test]
fn the_first_shown_whose_backing_is_honoured_is_never_dropped() {
    let (saved, _, _, mut n) = saved_and_rotated();
    let grown = saved.admitted(&mut n);
    // Beside the saved chain's device, under a root the side replaced at T0: honoured, held seven
    // days, acted on with its backing honoured, so the side moves to no equal.
    let t = saved.rotated(Made::BesideDevice, &mut n);
    let mut side = side(&saved, T0);
    side.shown(grown.chain(), T0).unwrap();
    assert_eq!(side.shown(t.chain(), T0), Ok(Shown::Holding));
    side.at(T0 + HOLD);
    assert_eq!(side.held(), &t.chain());
    // Equals made alone, and one beside the saved chain's device shown last.
    let alone: Vec<Chain> = (0..15).map(|_| saved.rotated(Made::Alone, &mut n).chain()).collect();
    for (i, c) in alone.iter().enumerate() {
        assert_eq!(side.shown(c.clone(), T0 + HOLD + i as u64), Ok(Shown::LeftEqual));
    }
    let p = saved.rotated(Made::BesideDevice, &mut n).chain();
    assert_eq!(side.shown(p.clone(), T0 + HOLD + DAY), Ok(Shown::LeftEqual));
    assert_eq!(side.held(), &t.chain());
    assert_eq!(side.answer(&p), Answer::Kept, "the first whose backing it honours");
    assert_eq!(side.answer(&alone[14]), Answer::NotKept);
    assert_eq!(side.answer(&grown.chain()), Answer::Kept, "and the chain it left");
}

#[test]
fn the_chain_left_less_than_thirty_days_ago_is_never_dropped() {
    let (saved, inception, t, mut n) = saved_and_rotated();
    let mut side = side(&saved, T0);
    let under: Vec<Chain> = (0..15).map(|_| under_with_none(&inception, &mut n)).collect();
    for (i, c) in under.iter().enumerate() {
        assert_eq!(side.shown(c.clone(), shown_at(i as u64)), Ok(Shown::KeptBeside));
    }
    assert_eq!(side.shown(t.chain(), shown_at(15)), Ok(Shown::Holding));
    // The side takes its chain's further events through the hold, shown after the others.
    let grown = saved.admitted(&mut n);
    assert_eq!(side.shown(grown.chain(), T0 + DAY), Ok(Shown::Extended));
    // And a second rotation over the held one, shown a day later: when the first's days end the
    // side acts on it alone, and keeps the chain it left with sixteen others.
    let further = t.rotated(Made::Alone, &mut n);
    assert_eq!(side.shown(further.chain(), T0 + DAY), Ok(Shown::Holding));
    assert_eq!(side.beside().len(), MAX_KEPT_CHAINS);
    side.at(shown_at(15) + HOLD);
    assert_eq!(side.held(), &t.chain());
    assert_eq!(side.answer(&grown.chain()), Answer::Kept, "the chain it left, the last shown it stands over");
    assert_eq!(side.answer(&under[14]), Answer::NotKept);
    assert_eq!(side.not_kept(), 1);
}

#[test]
fn a_side_says_how_many_chains_it_was_shown_and_did_not_keep() {
    let (_, inception, t, mut n) = saved_and_rotated();
    let mut side = side(&t, T0);
    let under: Vec<Written> = (0..20).map(|_| inception.admitted(&mut n)).collect();
    for (i, w) in under.iter().enumerate() {
        let kept = if i < MAX_KEPT_CHAINS { Shown::KeptBeside } else { Shown::NotKept };
        assert_eq!(side.shown(w.chain(), shown_at(i as u64)), Ok(kept));
    }
    assert_eq!(side.not_kept(), 4);
    assert_eq!(side.beside().len(), MAX_KEPT_CHAINS);
    // A chain and its extension are kept as one.
    let longer = under[0].admitted(&mut n).chain();
    assert_eq!(side.shown(longer.clone(), shown_at(20)), Ok(Shown::KeptBeside));
    assert_eq!(side.shown(under[0].chain(), shown_at(21)), Ok(Shown::KeptBeside));
    assert_eq!((side.beside().len(), side.not_kept()), (MAX_KEPT_CHAINS, 4));
    assert!(side.beside().any(|k| k == &longer));
}

/// What reads the time in a crate's code: its clock is always handed to it.
const READS_THE_TIME: [&str; 6] = ["SystemTime", "Instant::", "UNIX_EPOCH", "std::time", "chrono::", "tokio::time"];

#[test]
fn nothing_in_the_crate_reads_the_time() {
    fn files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let path = e.unwrap().path();
            if path.is_dir() {
                files(&path, out);
            } else if path.extension().is_some_and(|x| x == "rs") {
                out.push(path);
            }
        }
    }
    let mut all = Vec::new();
    files(&std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut all);
    assert!(all.len() > 20);
    let mut read = Vec::new();
    for path in all {
        // A crate's own tests time what they run; its code reads no clock.
        if path.file_stem().is_some_and(|s| s == "tests" || s.to_string_lossy().ends_with("_tests")) {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        let code = lines
            .iter()
            .enumerate()
            .take_while(|(i, l)| !(l.trim() == "#[cfg(test)]" && lines.get(i + 1).is_some_and(|n| n.trim_start().starts_with("mod "))))
            .map(|(_, l)| *l);
        for (i, line) in code.enumerate() {
            if READS_THE_TIME.iter().any(|w| line.contains(w)) {
                read.push(format!("{}:{}", path.display(), i + 1));
            }
        }
    }
    assert!(read.is_empty(), "these read the time: {read:?}");
}
