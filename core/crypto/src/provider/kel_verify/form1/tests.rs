// SPDX-License-Identifier: AGPL-3.0-or-later
//! Form 1 checked against its committed vectors, `core/wire/vectors/kel-event-v1.txt`, whole and
//! from the roots alone, and `settle` held to its order over generated logs.

use super::*;
use crate::kept_pair::KeptSigningKey;
use ed25519_dalek::Signer as _;
use kotton_wire::kel::form1::{
    commitment, device_root, signer_blind, signers_path, signers_root, Change, FormError, Key, Whole, MAX_SIGNER_PATH,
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
        assert_eq!(side.shown(shown.clone(), T0, true), Ok(Shown::LeftEqual));
        assert_eq!(side.held(), held, "it keeps the chain it holds");
        assert_eq!(side.beside().collect::<Vec<_>>(), vec![shown], "and keeps the other beside it");
        assert_eq!(side.shown(shown.clone(), T0 + DAY, true), Ok(Shown::LeftEqual), "shown again, it does the same");
        assert_eq!(side.beside().len(), 1);
    }
    // Shown the chain that stands, a rotation made alone, a side holds it seven days, then
    // replaces the one it holds and keeps it beside.
    let (counts, not) = (chain("rotation_straight_after_the_inception"), chain("rotation_under_an_authority_added_after_the_parting"));
    let mut side = Holder::new(not.clone(), T0);
    assert_eq!(side.shown(counts.clone(), T0, true), Ok(Shown::Holding));
    assert_eq!(side.held(), &not);
    side.at(T0 + HOLD);
    assert_eq!(side.held(), &counts);
    assert_eq!(side.beside().collect::<Vec<_>>(), vec![&not]);
    assert_eq!(side.kept_events(0), vec![event("adds_another_phrase").digest(), event("rotation_under_an_authority_added_after_the_parting").digest()]);
    assert_eq!(side.shown(not, T0 + HOLD, true), Ok(Shown::KeptBeside));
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
    static KEYS: std::sync::OnceLock<Vec<Key>> = std::sync::OnceLock::new();
    let key = |n: u8| Key::ed25519(ed25519_dalek::SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes());
    KEYS.get_or_init(|| (0..=255).map(key).collect())[usize::from(n)].clone()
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
                // A device event may name a device that stands, and then admits no other.
                devices.extend(seeds.into_iter().filter(|n| !w.as_ref().is_some_and(|w| w.devices.contains(n))));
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
                side.shown(chains[k].clone(), T0, true).unwrap();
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
            side.shown(c.clone(), T0, true).unwrap();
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
        self.drawn_under(made, n, devices, salt, by, &[]).unwrap()
    }

    /// The same, committing `others` too, or why the form refuses it: `devices` drawn may not be in
    /// the order it names them.
    fn drawn_under(&self, made: Made, n: &mut u8, devices: Vec<u8>, salt: [u8; 32], by: &Authority, others: &[Authority]) -> Result<Self, FormError> {
        let mut w = self.clone();
        let by = by.clone();
        *n += 1;
        let next = authority(*n, false);
        w.authorities = sorted_by_leaf([others, &[next]].concat());
        w.spent.push(by.leaf());
        let keys: Vec<Key> = devices.iter().map(|&k| device_key(k)).collect();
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
        w.devices = devices;
        w.salt = salt;
        w.ended = by.kind != AUTHORITY_PHRASE || matches!(made, Made::NotKnown(_));
        let event = Event::new(c, sigs, w.authorities.clone(), Devices::Whole(Whole::new(salt, Change::Admitted, keys)));
        event.well_formed()?;
        w.events.push(event);
        Ok(w)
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
    assert_eq!(side.shown(p.chain(), T0 + DAY, true), Ok(Shown::Holding));
    assert_eq!(side.answer(&p.chain()), Answer::Held { shown: T0 + DAY, until: T0 + DAY + HOLD });
    side.at(T0 + DAY + HOLD - 1);
    assert_eq!(side.held(), &saved.chain(), "not one second before the seven days end");
    // A clock handed back opens no period again, and shown again it is held from when first shown.
    side.at(T0);
    assert_eq!(side.shown(p.chain(), T0, true), Ok(Shown::Holding));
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
    assert_eq!(at_once.shown(p.chain(), T0 + DAY, true), Ok(Shown::Extended));
    assert_eq!(at_once.held(), &p.chain());
    assert_eq!(at_once.answer(&p.chain()), Answer::Holds { acted: Some(T0 + DAY), answer_until: None });
    // Beside a device under a root the side has replaced: honoured, not current, so held.
    let grown = saved.admitted(&mut n);
    let mut held = side(&saved, T0);
    assert_eq!(held.shown(grown.chain(), T0, true), Ok(Shown::Extended));
    assert_eq!(held.shown(p.chain(), T0 + DAY, true), Ok(Shown::Holding));
    assert_eq!(held.held(), &grown.chain());
    // And beside a device of the chain it now holds, current again.
    let q = grown.rotated(Made::BesideDevice, &mut n);
    assert_eq!(held.shown(q.chain(), T0 + DAY, true), Ok(Shown::Extended));
    assert_eq!(held.held(), &q.chain());
}

#[test]
fn a_side_goes_on_with_its_chain_through_a_hold() {
    let (saved, mut n) = saved();
    let t = saved.rotated(Made::Alone, &mut n);
    let grown = saved.admitted(&mut n);
    let further = grown.admitted(&mut n);
    let mut side = side(&saved, T0);
    assert_eq!(side.shown(t.chain(), T0, true), Ok(Shown::Holding));
    assert_eq!(side.shown(grown.chain(), T0 + DAY, true), Ok(Shown::Extended), "it takes its chain's further events");
    assert_eq!(side.shown(further.chain(), T0 + 2 * DAY, true), Ok(Shown::Extended));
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
        assert_eq!(side.shown(t.chain(), T0, true), Ok(Shown::Holding));
        side.at(at);
        assert_eq!(side.held(), &t.chain());
        assert_eq!(side.answer(&t.chain()), Answer::Holds { acted: Some(acted), answer_until: Some(acted + ANSWER) });
        side
    };
    let mut inside = after_t(acted + ANSWER - 1);
    assert_eq!(inside.shown(p.chain(), acted + ANSWER - 1, true), Ok(Shown::Replaced));
    assert_eq!(inside.held(), &p.chain());
    assert_eq!(inside.answer(&p.chain()), Answer::Holds { acted: Some(acted + ANSWER - 1), answer_until: None });
    assert_eq!(inside.answer(&t.chain()), Answer::Kept);
    let mut after = after_t(acted + ANSWER);
    assert_eq!(after.shown(p.chain(), acted + ANSWER, true), Ok(Shown::LeftEqual));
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
    assert_eq!(side.shown(t.chain(), T0, true), Ok(Shown::Holding));
    side.at(T0 + HOLD);
    assert_eq!(side.held(), &t.chain());
    assert_eq!(side.shown(p.chain(), T0 + HOLD + DAY, true), Ok(Shown::Replaced));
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
        side.shown(grown.chain(), T0, true).unwrap();
        assert_eq!(side.shown(p.chain(), T0 + ANSWER, true), Ok(Shown::Holding));
        assert_eq!(side.answer(&p.chain()), Answer::Held { shown: T0 + ANSWER, until: T0 + ANSWER + HOLD });
    }
    // And between equals it moves toward it no more than toward one made alone.
    let t = saved.rotated(Made::Alone, &mut n);
    let mut side = side(&saved, T0 - HOLD);
    side.shown(t.chain(), T0 - HOLD, true).unwrap();
    side.at(T0);
    assert_eq!(side.held(), &t.chain());
    assert_eq!(side.shown(beside.chain(), T0 + ANSWER, true), Ok(Shown::LeftEqual));
    assert_eq!(side.held(), &t.chain());
}

#[test]
fn a_side_moves_between_equals_once_at_a_parting() {
    let (saved, mut n) = saved();
    let t = saved.rotated(Made::Alone, &mut n);
    let p = saved.rotated(Made::BesideDevice, &mut n);
    let q = saved.rotated(Made::BesideDevice, &mut n);
    let mut side = side(&saved, T0);
    side.shown(t.chain(), T0, true).unwrap();
    side.at(T0 + HOLD);
    assert_eq!(side.shown(p.chain(), T0 + HOLD + DAY, true), Ok(Shown::Replaced), "toward a backing it honours");
    assert_eq!(side.shown(q.chain(), T0 + HOLD + 2 * DAY, true), Ok(Shown::LeftEqual), "and no second move");
    assert_eq!(side.shown(t.chain(), T0 + HOLD + 3 * DAY, true), Ok(Shown::LeftEqual));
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
    side.shown(grown.chain(), T0, true).unwrap();
    assert_eq!(side.shown(t.chain(), T0 + DAY, true), Ok(Shown::Holding));
    side.at(T0 + DAY + HOLD);
    assert_eq!(side.held(), &t.chain());
    assert_eq!(side.answer(&t.chain()), Answer::Holds { acted: Some(T0 + DAY + HOLD), answer_until: None });
    assert_eq!(side.shown(p.chain(), T0 + DAY + HOLD + DAY, true), Ok(Shown::LeftEqual));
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
    assert_eq!(whole.shown(p.chain(), T0 + DAY, true), Ok(Shown::LeftEqual));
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
        assert_eq!(side.shown(admitted.chain(), T0, true), Ok(Shown::Extended), "the saved rotation's root replaced at T0");
        assert_eq!(side.shown(back.chain(), T0, true), Ok(Shown::Extended));
        assert_eq!(side.shown(p.chain(), shown, true), Ok(Shown::Holding), "not current, though the same bytes are in force");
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
            assert_eq!(side.shown(t.chain(), T0, true), Ok(Shown::Holding));
            side.at(at);
            assert_eq!(side.held(), &t.chain());
            assert_eq!(side.answer(&t.chain()), Answer::Holds { acted: Some(acted), answer_until: Some(acted + ANSWER) });
            side
        };
        let mut inside = after_t(acted + ANSWER - 1);
        assert_eq!(inside.shown(p.chain(), acted + ANSWER - 1, true), Ok(Shown::Replaced));
        assert_eq!(inside.held(), &p.chain());
        for at in [acted + ANSWER, acted + 100 * DAY] {
            let mut after = after_t(at);
            assert_eq!(after.shown(p.chain(), at, true), Ok(Shown::LeftEqual), "{}", at - acted);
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
    assert_eq!(side.shown(same.chain(), T0, true), Ok(Shown::Extended));
    assert_eq!(side.shown(p.chain(), T0 + DAY, true), Ok(Shown::Holding));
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
    assert_eq!(side.shown(more.chain(), T0, true), Ok(Shown::Extended));
    // That root is still in force a hundred days on: a backing under it is current.
    assert_eq!(side.shown(p.chain(), T0 + 100 * DAY, true), Ok(Shown::Extended));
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
        assert_eq!(side.shown(d2.chain(), T0 - 50 * DAY, true), Ok(Shown::Extended));
        assert_eq!(side.shown(r1.chain(), T0, true), Ok(Shown::Holding));
        side.at(T0 + HOLD);
        assert_eq!(side.held(), &r1.chain());
        side.shown(r2.chain(), T0 + 8 * DAY, true).unwrap();
        assert_eq!(side.held(), &r1.chain(), "the admitting event's root was replaced fifty days before");
        side.shown(p.chain(), T0 + 10 * DAY, true).unwrap();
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
            side.shown(grown.chain(), T0, true).unwrap();
            assert_eq!(side.shown(first.chain(), T0 + DAY, true), Ok(Shown::Holding));
            assert_eq!(side.shown(second.chain(), T0 + DAY + apart, true), Ok(Shown::Holding));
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
        side.shown(first.chain(), T0, true).unwrap();
        side.shown(second.chain(), T0 + 3 * DAY, true).unwrap();
        assert_eq!(side.answer(&u.chain()), Answer::Behind(Behind::MadeNotKnown(255)));
        side.at(T0 + 100 * DAY);
        assert_eq!(side.held(), &p.chain());
        assert_eq!(side.answer(&u.chain()), Answer::Behind(Behind::MadeNotKnown(255)), "kept beside, marked");
    }
    // Shown alone, it takes nothing from it, and no period runs.
    let mut side = side(&saved, T0);
    assert_eq!(side.shown(u.chain(), T0, true), Ok(Shown::Behind(Behind::MadeNotKnown(255))));
    side.at(T0 + 100 * DAY);
    assert_eq!(side.held(), &saved.chain());
}

// ── A side across a restart ──────────────────────────────────────────────────

/// `side` ended and begun again from what it wrote and the chains its log keeps, its clock then
/// reading `reads`.
fn restarted(side: &Holder, reads: u64) -> Holder {
    Holder::read_back(&side.written(), side.held().clone(), side.beside().cloned().collect(), reads).unwrap()
}

#[test]
fn a_hold_begun_before_a_restart_ends_on_the_same_day_after_it() {
    let (saved, mut n) = saved();
    let p = saved.rotated(Made::Alone, &mut n);
    let mut before = side(&saved, T0);
    assert_eq!(before.shown(p.chain(), T0 + DAY, true), Ok(Shown::Holding));
    before.at(T0 + 3 * DAY);
    // Off for no time, its clock going on from where it was.
    let mut after = restarted(&before, T0 + 3 * DAY);
    assert_eq!(after.answer(&p.chain()), Answer::Held { shown: T0 + DAY, until: T0 + DAY + HOLD });
    after.at(T0 + DAY + HOLD - 1);
    assert_eq!(after.held(), &saved.chain(), "not one second before the seven days end");
    after.at(T0 + DAY + HOLD);
    assert_eq!(after.held(), &p.chain(), "acted on when the days end");
}

#[test]
fn the_thirty_days_after_acting_are_counted_across_a_restart() {
    let (saved, mut n) = saved();
    let t = saved.rotated(Made::Alone, &mut n);
    let p = saved.rotated(Made::BesideDevice, &mut n);
    let acted = T0 + HOLD;
    for (day, answered) in [(ANSWER - 1, Shown::Replaced), (ANSWER, Shown::LeftEqual)] {
        let mut before = side(&saved, T0 - 100 * DAY);
        before.shown(t.chain(), T0, true).unwrap();
        before.at(acted + 10 * DAY);
        let mut after = restarted(&before, acted + 10 * DAY);
        assert_eq!(after.answer(&t.chain()), Answer::Holds { acted: Some(acted), answer_until: Some(acted + ANSWER) });
        assert_eq!(after.answer(&saved.chain()), before.answer(&saved.chain()));
        assert_eq!(after.shown(p.chain(), acted + day, true), Ok(answered), "{day}");
    }
}

#[test]
fn a_clock_set_forward_ends_no_hold_early() {
    let (saved, mut n) = saved();
    let p = saved.rotated(Made::Alone, &mut n);
    let mut before = side(&saved, T0);
    before.shown(p.chain(), T0, true).unwrap();
    before.at(T0 + 2 * DAY);
    // Begun again with its clock a year on: it has seen two days pass, and counts from there.
    let year = T0 + 365 * DAY;
    let mut after = restarted(&before, year);
    after.at(year);
    assert_eq!(after.held(), &saved.chain(), "a year it did not see pass ends no hold");
    after.at(year + 5 * DAY - 1);
    assert_eq!(after.held(), &saved.chain());
    after.at(year + 5 * DAY);
    assert_eq!(after.held(), &p.chain(), "seven days it saw pass, two before and five after");
}

#[test]
fn a_clock_set_back_opens_no_period_again() {
    let (saved, mut n) = saved();
    let t = saved.rotated(Made::Alone, &mut n);
    let p = saved.rotated(Made::BesideDevice, &mut n);
    let mut before = side(&saved, T0 - 100 * DAY);
    before.shown(t.chain(), T0, true).unwrap();
    before.at(T0 + HOLD + ANSWER);
    // Set back within a run, and at a restart, to a day inside the thirty and to its start.
    for back in [T0 + HOLD + DAY, 0] {
        let mut within = before.clone();
        assert_eq!(within.shown(p.chain(), back, true), Ok(Shown::LeftEqual));
        let mut after = restarted(&before, back);
        assert_eq!(after.answer(&t.chain()), Answer::Holds { acted: Some(T0 + HOLD), answer_until: Some(T0 + HOLD + ANSWER) });
        assert_eq!(after.shown(p.chain(), back, true), Ok(Shown::LeftEqual), "the thirty days ended and stay ended");
        assert_eq!(after.held(), &t.chain());
    }
    // One second before the thirty days end, set back to their start: they end a second later.
    let mut inside = side(&saved, T0 - 100 * DAY);
    inside.shown(t.chain(), T0, true).unwrap();
    inside.at(T0 + HOLD + ANSWER - 1);
    let mut after = restarted(&inside, T0 + HOLD);
    assert_eq!(after.shown(p.chain(), T0 + HOLD + 1, true), Ok(Shown::LeftEqual), "no day counted is counted again");
}

#[test]
fn a_side_that_was_off_for_a_week_counts_what_it_can_show_passed() {
    let (saved, mut n) = saved();
    let p = saved.rotated(Made::Alone, &mut n);
    let mut before = side(&saved, T0);
    before.shown(p.chain(), T0, true).unwrap();
    before.at(T0 + 3 * DAY);
    let on = T0 + 3 * DAY + 7 * DAY;
    let mut after = restarted(&before, on);
    after.at(on);
    assert_eq!(after.held(), &saved.chain(), "the week it was off is no day it saw pass");
    assert_eq!(after.answer(&p.chain()), Answer::Held { shown: T0, until: T0 + HOLD });
    after.at(on + 4 * DAY - 1);
    assert_eq!(after.held(), &saved.chain());
    after.at(on + 4 * DAY);
    assert_eq!(after.held(), &p.chain(), "three days before the week and four after");
}

#[test]
fn what_is_written_is_refused_if_it_does_not_read_back_whole() {
    // A side that has acted on one rotation, left a chain and holds another through its days.
    let (saved, mut n) = saved();
    let t = saved.rotated(Made::Alone, &mut n);
    let grown = saved.admitted(&mut n);
    let u = t.rotated(Made::Alone, &mut n);
    let mut side = side(&saved, T0);
    side.shown(grown.chain(), T0, true).unwrap();
    side.shown(t.chain(), T0, true).unwrap();
    side.shown(u.chain(), T0 + HOLD, true).unwrap();
    assert_eq!((side.held(), side.beside().len()), (&t.chain(), 2));
    let (written, held) = (side.written(), side.held().clone());
    let beside: Vec<Chain> = side.beside().cloned().collect();
    let read = |bytes: &[u8]| Holder::read_back(bytes, held.clone(), beside.clone(), T0).map(|s| s.written());
    assert_eq!(read(&written), Ok(written.clone()));
    // Cut short anywhere, gone on after its end, or with any one byte another.
    for end in 0..written.len() {
        assert_eq!(read(&written[..end]), Err(NotReadBack::NotWhole), "cut at {end}");
    }
    assert_eq!(read(&[&written[..], &[0]].concat()), Err(NotReadBack::NotWhole));
    for i in 0..written.len() {
        let mut other = written.clone();
        other[i] ^= 1;
        assert_eq!(read(&other), Err(NotReadBack::NotWhole), "byte {i}");
    }
    // Beside other chains than those it held and kept.
    let with = |held: &Chain, beside: &[Chain]| Holder::read_back(&written, held.clone(), beside.to_vec(), T0).map(|_| ());
    let other = saved.admitted(&mut n).chain();
    assert_eq!(with(&held, &beside), Ok(()));
    assert_eq!(with(&held, &[beside[1].clone(), beside[0].clone()]), Ok(()), "in whatever order they are given");
    for (held, beside) in [
        (&saved.chain(), &beside[..]),
        (&held, &beside[..1]),
        (&held, &[beside[0].clone(), other.clone()][..]),
        (&held, &[beside[0].clone(), beside[0].clone()][..]),
        (&held, &[&beside[..], &[other]].concat()[..]),
    ] {
        assert_eq!(with(held, beside), Err(NotReadBack::OtherChains));
    }
}

#[test]
fn a_count_read_back_at_its_most_does_not_wrap() {
    let (_, inception, t, mut n) = saved_and_rotated();
    let (first, second) = (under_with_none(&inception, &mut n), under_with_none(&inception, &mut n));
    let mut before = side(&t, T0);
    (before.shows, before.now) = (u64::MAX, u64::MAX);
    let mut after = restarted(&before, 0);
    after.at(0);
    after.at(u64::MAX);
    after.shown(first.clone(), u64::MAX, true).unwrap();
    after.shown(second.clone(), u64::MAX, true).unwrap();
    assert!(after.beside().eq([&first, &second]), "the chain shown after is not ordered before the one shown earlier");
}

/// Over generated logs, a side ended and begun again before each show, its clock at a new
/// reading each time, holds, keeps and answers at each what a side that ran on does.
#[test]
fn a_side_read_back_goes_on_as_the_side_that_wrote() {
    let (mut shows, mut moved) = (0, 0);
    for seed in 0..CLOCKED {
        let chains = chains_of(seed, &clocked_log(seed));
        let mut d = Draw(seed ^ 0x4ead);
        let mut ran_on = Holder::new(chains[0].clone(), T0);
        let mut restarts = ran_on.clone();
        for _ in 0..24 {
            let (c, passed) = (&chains[d.below(chains.len())], d.below(12) as u64 * DAY);
            let reads = d.below(1000) as u64 * DAY;
            restarts = restarted(&restarts, reads);
            let was = ran_on.held().clone();
            let on = ran_on.now + passed;
            assert_eq!(restarts.shown(c.clone(), reads + passed, true), ran_on.shown(c.clone(), on, true), "seed {seed}");
            assert_eq!(restarts.held(), ran_on.held(), "seed {seed}");
            assert!(restarts.beside().eq(ran_on.beside()), "seed {seed}");
            assert_eq!(restarts.written(), ran_on.written(), "seed {seed}");
            assert!(chains.iter().all(|c| restarts.answer(c) == ran_on.answer(c)), "seed {seed}");
            shows += 1;
            moved += usize::from(ran_on.held() != &was);
        }
    }
    assert!(shows > 1000 && moved > 100, "{shows} shows, {moved} that moved");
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
        assert_ne!(side.shown(c.clone(), shown_at(i), true), Ok(Shown::NotKept));
    }
    assert_eq!(side.beside().len(), MAX_KEPT_CHAINS);
    assert_eq!(side.shown(equals[13].clone(), shown_at(i + 1), true), Ok(Shown::LeftEqual));
    assert_eq!(side.answer(&u2), Answer::NotKept, "the last shown with no rotation goes first");
    assert_eq!(side.answer(&u1), Answer::Kept);
    assert_eq!(side.shown(equals[14].clone(), shown_at(i + 2), true), Ok(Shown::LeftEqual));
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
        side.shown(c.clone(), shown_at(i), true).unwrap();
    }
    assert_eq!(side.shown(equals[14].clone(), shown_at(i + 1), true), Ok(Shown::LeftEqual), "an equal shown after it is kept");
    assert_eq!(side.answer(&r2), Answer::NotKept, "the last shown with a rotation the held chain stands over");
    assert_eq!(side.shown(equals[15].clone(), shown_at(i + 2), true), Ok(Shown::LeftEqual));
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
        assert_eq!(side.shown(e.clone(), shown_at(i as u64), true), Ok(Shown::LeftEqual));
    }
    // Shown later, though at an instant the side's clock has passed: shown last.
    assert_eq!(side.shown(equals[16].clone(), T0, true), Ok(Shown::NotKept), "the last shown");
    assert!(equals[..16].iter().all(|e| side.answer(e) == Answer::Kept));
    assert_eq!(side.shown(equals[17].clone(), shown_at(100), true), Ok(Shown::NotKept));
    assert_eq!(side.not_kept(), 2);
}

#[test]
fn the_first_held_rotation_of_a_standing_is_never_dropped() {
    let (saved, _, _, mut n) = saved_and_rotated();
    let mut side = side(&saved, T0);
    // Rotations made alone over the chain held, of one standing, held seven days.
    let same: Vec<Chain> = (0..16).map(|_| saved.rotated(Made::Alone, &mut n).chain()).collect();
    for (i, c) in same.iter().enumerate() {
        assert_eq!(side.shown(c.clone(), shown_at(i as u64), true), Ok(Shown::Holding));
    }
    // Over the chain held too, by an authority added after it, which the order stands each of
    // those over: the first held of its standing, shown last.
    let more = saved.added(&mut n);
    let by = more.authorities.iter().find(|a| a.leaf() != saved.authorities[0].leaf()).unwrap().clone();
    n += 1;
    let device = n;
    let other = more.rotated_under(Made::Alone, &mut n, vec![device], [device; 32], &by).chain();
    assert!(over(&same[0], &other) && over(&other, &saved.chain()));
    assert_eq!(side.shown(other.clone(), shown_at(16), true), Ok(Shown::Extended), "it takes the added authority at once");
    assert!(same.iter().all(|c| over(c, side.held())));
    assert_eq!(side.answer(&other), Answer::Held { shown: shown_at(16), until: shown_at(16) + HOLD });
    assert_eq!(side.answer(&same[15]), Answer::NotKept, "the last shown of the first standing");
    assert_eq!(side.answer(&same[0]), Answer::Held { shown: T0, until: T0 + HOLD });
    // However many more of the first standing it is shown, the first of each is held through.
    for i in 0..20 {
        assert_eq!(side.shown(saved.rotated(Made::Alone, &mut n).chain(), shown_at(17 + i), true), Ok(Shown::NotKept));
    }
    assert!(matches!(side.answer(&other), Answer::Held { .. }));
    side.at(T0 + HOLD);
    assert_eq!(side.held(), &same[0], "and acted on when its days end");
}

#[test]
fn a_held_rotation_is_of_one_standing_however_many_kept_chains_hold_it() {
    let (saved, _, _, mut n) = saved_and_rotated();
    let grown = saved.admitted(&mut n);
    let mut side = side(&saved, T0);
    assert_eq!(side.shown(grown.chain(), T0, true), Ok(Shown::Extended));
    // One rotation made alone over the saved chain, held seven days, and more chains than the
    // bound that hold it and differ after it.
    let t = saved.rotated(Made::Alone, &mut n);
    let after: Vec<Chain> = (0..=MAX_KEPT_CHAINS).map(|_| t.admitted(&mut n).chain()).collect();
    for (i, c) in after.iter().enumerate() {
        let kept = if i < MAX_KEPT_CHAINS { Shown::Holding } else { Shown::NotKept };
        assert_eq!(side.shown(c.clone(), shown_at(i as u64), true), Ok(kept));
    }
    // An equal beside the saved chain's device, under a root the side replaced at T0: honoured,
    // not current, held seven days, and shown last.
    let p = saved.rotated(Made::BesideDevice, &mut n).chain();
    assert_eq!(side.shown(p.clone(), shown_at(after.len() as u64), true), Ok(Shown::Holding), "the first whose backing it honours");
    assert_eq!(side.beside().len(), MAX_KEPT_CHAINS);
    assert_eq!(side.not_kept(), 2);
    assert_eq!(side.answer(&after[0]), Answer::Held { shown: T0, until: T0 + HOLD }, "the first shown of the rotation's standing");
    assert_eq!(side.answer(&after[MAX_KEPT_CHAINS - 1]), Answer::NotKept);
    // When the rotation's days end the side acts on it, and moves at once to the equal.
    side.at(T0 + HOLD);
    assert_eq!(side.held(), &p);
}

#[test]
fn where_every_kept_chain_is_one_it_never_drops_it_drops_a_held_rotation_another_stands_over() {
    let (saved, _, _, mut n) = saved_and_rotated();
    let mut side = side(&saved, T0);
    // Over the chain held, authorities added one at a time, and after each a rotation made alone
    // under the one just added: each stands over every one after it, so no two are of one
    // standing, and the side holds each through its days.
    let mut more = saved.clone();
    let mut held: Vec<Chain> = Vec::new();
    for _ in 0..=MAX_KEPT_CHAINS {
        more = more.added(&mut n);
        let by = authority(n, false);
        n += 1;
        let device = n;
        held.push(more.rotated_under(Made::Alone, &mut n, vec![device], [device; 32], &by).chain());
    }
    assert!((0..held.len()).all(|a| (a + 1..held.len()).all(|b| over(&held[a], &held[b]))));
    for (i, c) in held.iter().enumerate() {
        assert_eq!(side.shown(c.clone(), shown_at(i as u64), true), Ok(Shown::Extended), "it takes the added authority at once");
    }
    assert!(held[..MAX_KEPT_CHAINS].iter().all(|c| matches!(side.answer(c), Answer::Held { .. })));
    assert_eq!(side.answer(&held[MAX_KEPT_CHAINS]), Answer::NotKept, "the last shown that another stands over");
    // A rotation made alone over the saved chain by the authority it commits, which stands over
    // every one of them, shown last.
    let top = saved.rotated(Made::Alone, &mut n).chain();
    assert!(held.iter().all(|c| over(&top, c)));
    assert_eq!(side.shown(top.clone(), shown_at(held.len() as u64), true), Ok(Shown::Holding), "one no kept chain stands over");
    assert_eq!(side.beside().len(), MAX_KEPT_CHAINS);
    assert_eq!(side.not_kept(), 2);
    assert_eq!(side.answer(&held[MAX_KEPT_CHAINS - 1]), Answer::NotKept);
    side.at(shown_at(held.len() as u64) + HOLD);
    assert_eq!(side.held(), &top, "and acted on when its days end");
}

#[test]
fn the_first_shown_whose_backing_is_honoured_is_never_dropped() {
    let (saved, _, _, mut n) = saved_and_rotated();
    let grown = saved.admitted(&mut n);
    // Beside the saved chain's device, under a root the side replaced at T0: honoured, held seven
    // days, acted on with its backing honoured, so the side moves to no equal.
    let t = saved.rotated(Made::BesideDevice, &mut n);
    let mut side = side(&saved, T0);
    side.shown(grown.chain(), T0, true).unwrap();
    assert_eq!(side.shown(t.chain(), T0, true), Ok(Shown::Holding));
    side.at(T0 + HOLD);
    assert_eq!(side.held(), &t.chain());
    // Equals made alone, and one beside the saved chain's device shown last.
    let alone: Vec<Chain> = (0..15).map(|_| saved.rotated(Made::Alone, &mut n).chain()).collect();
    for (i, c) in alone.iter().enumerate() {
        assert_eq!(side.shown(c.clone(), T0 + HOLD + i as u64, true), Ok(Shown::LeftEqual));
    }
    let p = saved.rotated(Made::BesideDevice, &mut n).chain();
    assert_eq!(side.shown(p.clone(), T0 + HOLD + DAY, true), Ok(Shown::LeftEqual));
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
        assert_eq!(side.shown(c.clone(), shown_at(i as u64), true), Ok(Shown::KeptBeside));
    }
    assert_eq!(side.shown(t.chain(), shown_at(15), true), Ok(Shown::Holding));
    // The side takes its chain's further events through the hold, shown after the others.
    let grown = saved.admitted(&mut n);
    assert_eq!(side.shown(grown.chain(), T0 + DAY, true), Ok(Shown::Extended));
    // And a second rotation over the held one, shown a day later: when the first's days end the
    // side acts on it alone, and keeps the chain it left with sixteen others.
    let further = t.rotated(Made::Alone, &mut n);
    assert_eq!(side.shown(further.chain(), T0 + DAY, true), Ok(Shown::Holding));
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
        assert_eq!(side.shown(w.chain(), shown_at(i as u64), true), Ok(kept));
    }
    assert_eq!(side.not_kept(), 4);
    assert_eq!(side.beside().len(), MAX_KEPT_CHAINS);
    // A chain and its extension are kept as one.
    let longer = under[0].admitted(&mut n).chain();
    assert_eq!(side.shown(longer.clone(), shown_at(20), true), Ok(Shown::KeptBeside));
    assert_eq!(side.shown(under[0].chain(), shown_at(21), true), Ok(Shown::KeptBeside));
    assert_eq!((side.beside().len(), side.not_kept()), (MAX_KEPT_CHAINS, 4));
    assert!(side.beside().any(|k| k == &longer));
}

// ── The events a side keeps of a chain, and the chains it left at a recovery ──

impl Written {
    /// The chain with `more` device events that change nothing: each names a device that stands
    /// and sets a root of its own, made with a drawn salt.
    fn longer(&self, more: usize, d: &mut Draw) -> Self {
        (0..more).fold(self.clone(), |w, _| w.device_event(Change::Admitted, w.devices[0], d.salt(), w.devices.clone()))
    }

    /// The same, the first of them one the order stands `over` over: of two events that needed as
    /// many signers, the lower digest stands.
    fn longer_under(&self, over: &Chain, more: usize, d: &mut Draw) -> Self {
        let first = std::iter::repeat_with(|| self.longer(1, d)).find(|w| settle(&w.chain(), over) == Ok(Settled::Second)).unwrap();
        first.longer(more - 1, d)
    }
}

/// The digests of the events of `c` from `from` up to `to`.
fn digests(c: &Chain, from: usize, to: usize) -> Vec<[u8; 32]> {
    (from..to).map(|i| c.at(i).1).collect()
}

/// Of what an initiator the side has not admitted shows, it keeps 64 events from the parting,
/// however often it is shown more, and 64 from where the two then part once the side leaves its own
/// chain for one that parts lower and stands over it.
#[test]
fn of_a_chain_an_initiator_not_admitted_shows_64_events_are_kept_and_no_more_after_the_parting_moves_down() {
    let (saved, mut n) = saved();
    let mut d = Draw(64);
    let shared = saved.longer(5, &mut d);
    let own = shared.longer(3, &mut d);
    let theirs = shared.longer_under(&own.chain(), 200, &mut d).chain();
    let mut side = side(&own, T0);
    let parted = shared.events.len();
    let shows = |side: &mut Holder, parting: usize, at: u64| {
        for end in (parting + MAX_KEPT_EVENTS..theirs.len()).step_by(MAX_KEPT_EVENTS).chain([theirs.len()]) {
            assert_eq!(side.shown(beginning(&theirs, end), at, false), Ok(Shown::KeptBeside), "the first {end}");
        }
    };
    shows(&mut side, parted, T0);
    assert_eq!(side.kept_events(0), digests(&theirs, parted, parted + MAX_KEPT_EVENTS));
    // A recovery made alone over an event before the one the two part at.
    let lower = saved.rotated(Made::Alone, &mut n);
    assert_eq!(side.shown(lower.chain(), T0, true), Ok(Shown::Holding));
    side.at(T0 + HOLD);
    assert_eq!(side.held(), &lower.chain());
    assert_eq!(parting(&theirs, side.held()), saved.events.len(), "the parting moved down");
    shows(&mut side, saved.events.len(), T0 + HOLD);
    let kept = side.beside().find(|k| is_prefix(k, &theirs)).unwrap();
    assert_eq!(kept.len(), saved.events.len() + MAX_KEPT_EVENTS, "64 from the parting, of those the side held itself among them");
}

/// A chain that parts from the one held, 100 events and then a recovery made alone, shown by a
/// responder the side checked: every event is kept, the days run from the showing, and the
/// recovery is acted on when they end. An initiator not admitted that shows the same has 64 kept,
/// which hold no rotation.
#[test]
fn a_recovery_beneath_100_events_a_checked_responder_shows_is_held_from_the_first_showing_and_acted_on() {
    let (saved, mut n) = saved();
    let mut d = Draw(100);
    let own = saved.longer(1, &mut d);
    let long = saved.longer_under(&own.chain(), 100, &mut d).rotated(Made::Alone, &mut n).chain();
    let mut side = side(&own, T0);
    let mut not_admitted = side.clone();
    assert_eq!(side.shown(long.clone(), T0 + DAY, true), Ok(Shown::Holding));
    assert_eq!(side.kept_events(0), digests(&long, saved.events.len(), long.len()), "every event, in a row");
    assert_eq!(side.kept_events(0).len(), 101);
    side.at(T0 + DAY + HOLD - 1);
    assert_eq!(side.held(), &own.chain());
    assert_eq!(side.answer(&long), Answer::Held { shown: T0 + DAY, until: T0 + DAY + HOLD });
    side.at(T0 + DAY + HOLD);
    assert_eq!(side.held(), &long);
    assert_eq!(not_admitted.shown(long.clone(), T0 + DAY, false), Ok(Shown::KeptBeside));
    assert_eq!(not_admitted.kept_events(0), digests(&long, saved.events.len(), saved.events.len() + MAX_KEPT_EVENTS));
    assert_eq!(not_admitted.answer(&long), Answer::NotKept);
    // Shown it whole by a device it admits, it holds the rotation from that showing.
    assert_eq!(not_admitted.shown(long.clone(), T0 + 2 * DAY, true), Ok(Shown::Holding));
    assert_eq!(not_admitted.answer(&long), Answer::Held { shown: T0 + 2 * DAY, until: T0 + 2 * DAY + HOLD });
}

/// The same of a device the side admits: of a chain that extends the one held, whose events
/// before the recovery the side takes when shown, and of one that parts from it 100 events before.
#[test]
fn a_recovery_beneath_100_events_an_admitted_device_shows_is_held_from_the_first_showing_and_acted_on() {
    let (saved, mut n) = saved();
    let mut d = Draw(101);
    let mut side = side(&saved, T0);
    let grown = saved.longer(100, &mut d);
    let long = grown.rotated(Made::Alone, &mut n).chain();
    assert_eq!(side.shown(long.clone(), T0 + DAY, true), Ok(Shown::Extended), "the 100 are taken when shown");
    assert_eq!(side.held(), &grown.chain());
    assert_eq!(side.answer(&long), Answer::Held { shown: T0 + DAY, until: T0 + DAY + HOLD });
    // A chain that parts before the 100, shown while that one is held.
    let parted = saved.longer_under(&grown.chain(), 100, &mut d).rotated(Made::Alone, &mut n).chain();
    assert_eq!(side.shown(parted.clone(), T0 + 2 * DAY, true), Ok(Shown::Holding));
    assert_eq!(side.kept_events(1), digests(&parted, saved.events.len(), parted.len()));
    side.at(T0 + DAY + HOLD);
    assert_eq!(side.held(), &long);
}

/// When the side last left `k` at a recovery.
fn left_on(k: &KeptChain) -> Option<u64> {
    k.left.map(|l| l.on)
}

/// `side` shown `count` recoveries made alone over the saved chain at `at`, and those chains: all
/// of one standing.
fn shown_equals(side: &mut Holder, saved: &Written, n: &mut u8, count: usize, at: u64) -> Vec<Chain> {
    let equals: Vec<Chain> = (0..count).map(|_| saved.rotated(Made::Alone, n).chain()).collect();
    for e in &equals {
        side.shown(e.clone(), at, true).unwrap();
    }
    equals
}

#[test]
fn a_chain_left_by_a_move_that_is_not_at_a_recovery_the_side_held_is_counted_as_any() {
    let (saved, mut n) = saved();
    let mut d = Draw(7);
    // Left for a rotation whose backing is current.
    let own = saved.added(&mut n);
    let mut current = side(&own, T0);
    let p = saved.rotated(Made::BesideDevice, &mut n).chain();
    assert_eq!(current.shown(p.clone(), T0, true), Ok(Shown::Replaced));
    assert_eq!(current.answer(&own.chain()), Answer::Kept);
    let equals = shown_equals(&mut current, &saved, &mut n, MAX_KEPT_CHAINS, T0 + DAY);
    assert_eq!(current.answer(&own.chain()), Answer::NotKept, "the one chain the held one stands over");
    assert!(equals.iter().all(|e| current.answer(e) == Answer::Kept));
    // Left by a move that takes no rotation.
    let above = saved.longer(1, &mut d);
    let beneath = saved.longer_under(&above.chain(), 1, &mut d);
    let mut plain = side(&beneath, T0);
    assert_eq!(plain.shown(above.chain(), T0, true), Ok(Shown::Replaced));
    assert_eq!(plain.beside[0].left, None);
    let equals = shown_equals(&mut plain, &saved, &mut n, MAX_KEPT_CHAINS, T0 + DAY);
    assert_eq!(plain.answer(&beneath.chain()), Answer::NotKept);
    assert!(equals.iter().all(|e| matches!(plain.answer(e), Answer::Held { .. })));
}

#[test]
fn a_chain_left_between_two_equals_is_left_at_a_recovery() {
    let (saved, mut n) = saved();
    let mut side = side(&saved, T0);
    let t = saved.rotated(Made::Alone, &mut n).chain();
    side.shown(t.clone(), T0, true).unwrap();
    side.at(T0 + HOLD);
    let p = saved.rotated(Made::BesideDevice, &mut n).chain();
    assert_eq!(side.shown(p, T0 + HOLD + DAY, true), Ok(Shown::Replaced));
    assert_eq!(side.beside().collect::<Vec<_>>(), vec![&t]);
    assert_eq!(left_on(&side.beside[0]), Some(T0 + HOLD + DAY));
}

/// Two chains left at recoveries a day apart are neither of them dropped while their days run,
/// though the chain held stands over both and every other chain kept is its equal; and each is
/// counted as any from its own 30th day.
#[test]
fn every_chain_left_at_a_recovery_is_kept_for_30_days_and_the_30th_ends_it() {
    let (saved, mut n) = saved();
    let mut d = Draw(30);
    let more = saved.added(&mut n);
    let by = authority(n, false);
    n += 1;
    let device = n;
    let second = more.rotated_under(Made::Alone, &mut n, vec![device], [device; 32], &by).chain();
    // A chain the added authority alone does not stand over, so the side goes on with it.
    let first = std::iter::repeat_with(|| saved.longer(1, &mut d)).find(|w| over(&w.chain(), &more.chain())).unwrap();
    let mut side = side(&first, T0);
    let top = saved.rotated(Made::Alone, &mut n).chain();
    assert_eq!(side.shown(second.clone(), T0, true), Ok(Shown::Holding));
    assert_eq!(side.shown(top.clone(), T0 + DAY, true), Ok(Shown::Holding));
    let (left_first, left_second) = (T0 + HOLD, T0 + HOLD + DAY);
    side.at(left_first);
    assert_eq!(side.held(), &second);
    side.at(left_second);
    assert_eq!(side.held(), &top);
    let kept = |side: &Holder| (side.answer(&first.chain()), side.answer(&second));
    // A restart keeps both marks.
    side = restarted(&side, 0);
    side.reading = side.now;
    let equals = shown_equals(&mut side, &saved, &mut n, MAX_KEPT_CHAINS, left_second);
    assert_eq!(kept(&side), (Answer::Kept, Answer::Kept));
    assert_eq!(equals.iter().filter(|e| side.answer(e) == Answer::Kept).count(), MAX_KEPT_CHAINS - 2);
    shown_equals(&mut side, &saved, &mut n, 1, left_first + ANSWER - 1);
    assert_eq!(kept(&side), (Answer::Kept, Answer::Kept));
    shown_equals(&mut side, &saved, &mut n, 1, left_first + ANSWER);
    assert_eq!(kept(&side), (Answer::NotKept, Answer::Kept), "its 30th day ended the first");
    shown_equals(&mut side, &saved, &mut n, 1, left_second + ANSWER - 1);
    assert_eq!(kept(&side), (Answer::NotKept, Answer::Kept));
    shown_equals(&mut side, &saved, &mut n, 1, left_second + ANSWER);
    assert_eq!(kept(&side), (Answer::NotKept, Answer::NotKept));
}

/// A side that left a chain at a recovery, went back to it for the answer written over it, and left
/// it again at another keeps it for 30 days from the second.
#[test]
fn a_chain_left_at_a_recovery_twice_is_kept_for_30_days_from_the_later() {
    let (saved, mut n) = saved();
    let mut d = Draw(31);
    let under = |w: &Written, made: Made, n: &mut u8| {
        let more = w.added(n);
        let by = authority(*n, false);
        *n += 1;
        let device = *n;
        (more.clone(), more.rotated_under(made, n, vec![device], [device; 32], &by))
    };
    // A recovery by an authority added over the saved chain, and over a device event that stands
    // over that addition an answer by another added there: neither counts, and they are equal.
    let (added, t) = under(&saved, Made::Alone, &mut n);
    let first = std::iter::repeat_with(|| saved.longer(1, &mut d)).find(|w| over(&w.chain(), &added.chain())).unwrap();
    let (own, answer) = under(&first, Made::BesideDevice, &mut n);
    let further = answer.rotated(Made::Alone, &mut n).chain();
    let top = saved.rotated(Made::Alone, &mut n).chain();
    let mut side = side(&own, T0);
    assert_eq!(side.shown(t.chain(), T0, true), Ok(Shown::Holding));
    assert_eq!(side.shown(top.clone(), T0 + 2 * DAY, true), Ok(Shown::Holding));
    side.at(T0 + HOLD);
    assert_eq!(side.held(), &t.chain());
    assert_eq!(side.shown(further.clone(), T0 + HOLD + DAY, true), Ok(Shown::Replaced));
    assert_eq!(side.held(), &answer.chain());
    side.at(T0 + HOLD + 2 * DAY);
    assert_eq!(side.held(), &top);
    let kept = side.beside.iter().find(|k| k.chain == further).unwrap();
    assert_eq!(left_on(kept), Some(T0 + HOLD + 2 * DAY));
}

/// Where a side left 16 chains at recoveries inside 30 days and holds one rotation more, every
/// chain kept is one it never drops: it drops the one it left last, and never the one it left
/// first nor the rotation it is holding.
#[test]
fn where_every_kept_chain_is_one_it_never_drops_and_none_is_held_beneath_another_it_drops_the_one_left_last() {
    let (saved, mut n) = saved();
    let mut side = side(&saved, T0);
    // Authorities added one at a time, and after each a rotation under the one just added: each
    // stands over every one after it.
    let mut more = saved.clone();
    let mut rungs: Vec<Chain> = Vec::new();
    for _ in 0..MAX_KEPT_CHAINS + 2 {
        more = more.added(&mut n);
        let by = authority(n, false);
        n += 1;
        let device = n;
        rungs.push(more.rotated_under(Made::Alone, &mut n, vec![device], [device; 32], &by).chain());
    }
    // The lowest first, sixteen a second apart: each is acted on when its days end.
    rungs.reverse();
    for (i, r) in rungs[..MAX_KEPT_CHAINS].iter().enumerate() {
        side.shown(r.clone(), shown_at(i as u64), true).unwrap();
    }
    side.at(T0 + HOLD + DAY);
    assert_eq!(side.held(), &rungs[MAX_KEPT_CHAINS - 1]);
    assert_eq!(side.beside().len(), MAX_KEPT_CHAINS - 1, "each but the last, left at a recovery");
    // One more a week later, the sixteenth left; and one more held.
    assert_eq!(side.shown(rungs[MAX_KEPT_CHAINS].clone(), T0 + HOLD + DAY, true), Ok(Shown::Holding));
    side.at(T0 + 2 * HOLD + DAY);
    assert_eq!(side.held(), &rungs[MAX_KEPT_CHAINS]);
    assert_eq!((side.beside().len(), side.not_kept()), (MAX_KEPT_CHAINS, 0));
    let last = &rungs[MAX_KEPT_CHAINS + 1];
    assert_eq!(side.shown(last.clone(), T0 + 2 * HOLD + DAY, true), Ok(Shown::Holding), "one no kept chain stands over");
    assert_eq!((side.beside().len(), side.not_kept()), (MAX_KEPT_CHAINS, 1));
    assert_eq!(side.answer(&rungs[MAX_KEPT_CHAINS - 1]), Answer::NotKept, "the one left last");
    assert!(rungs[..MAX_KEPT_CHAINS - 1].iter().all(|r| side.answer(r) == Answer::Kept), "every one left before it");
}

// ── Version 1's rule over generated logs with clocks ─────────────────────────

impl Written {
    /// The chain with an event that sets a root carrying the bytes `devices` and `salt` make: a
    /// device event or a recovery rotation, drawn, and drawn again where the form refuses the
    /// rotation.
    fn restating(&self, d: &mut Draw, n: &mut u8, devices: Vec<u8>, salt: [u8; 32]) -> Self {
        loop {
            if d.below(2) == 0 {
                let named = devices[d.below(devices.len())];
                return self.device_event(Change::Admitted, named, salt, devices);
            }
            let made = if d.below(2) == 0 { Made::Alone } else { Made::BesideDevice };
            if let Ok(w) = self.drawn_under(made, n, devices.clone(), salt, &self.authorities[0], &[]) {
                return w;
            }
        }
    }

    /// The devices and salt of the `i`-th event's signers' root, where that event names whole the
    /// devices that stand: an inception or a recovery rotation.
    fn root_of(&self, i: usize) -> Option<(Vec<u8>, [u8; 32])> {
        let kind = self.events[i].covered.kind;
        matches!(kind, Kind::Inception | Kind::RecoveryRotation).then(|| {
            let w = rebuild(&self.events[..=i]);
            (w.devices, w.salt)
        })
    }
}

/// The writers of a log for the rule with clocks: an inception, the words saved beside its
/// device, and chains grown from drawn events of those before as [`written`] grows them, with
/// more rotations made alone, beside a device and in a way not known, more device events, devices
/// two chains both name, and events that set a root another event sets too: restating the root
/// in force, an earlier root of their own chain, or the root of an event on another chain.
fn clocked_log(seed: u64) -> Vec<Written> {
    let mut d = Draw(seed ^ 0xc10c);
    let mut n = 0u8;
    let inception = Written::inception(&mut d, &mut n);
    let saved = inception.rotated(Made::BesideDevice, &mut n);
    let mut written = vec![inception, saved];
    for _ in 0..(6 + d.below(6)) {
        let from = written[d.below(written.len())].clone();
        if from.ended {
            continue;
        }
        let cut = 1 + d.below(from.events.len());
        let base = if cut < from.events.len() { rebuild(&from.events[..cut]) } else { from };
        let last = base.events.len() - 1;
        let next = match d.below(12) {
            0..=3 => base.grown(&mut d, &mut n),
            4 | 5 => base.rotated([Made::Alone, Made::BesideDevice, Made::NotKnown(255)][d.below(3)], &mut n),
            6 => base.restating(&mut d, &mut n, base.devices.clone(), base.salt),
            7 => match (0..last).rev().find_map(|i| base.root_of(i)) {
                Some((devices, salt)) => base.restating(&mut d, &mut n, devices, salt),
                None => base.admitted(&mut n),
            },
            8 => {
                let other = &written[d.below(written.len())];
                let at = (0..other.events.len()).find(|&i| !base.events.iter().any(|e| e.digest() == other.events[i].digest()));
                match at.and_then(|i| other.root_of(i)) {
                    Some((devices, salt)) => base.restating(&mut d, &mut n, devices, salt),
                    None => base.admitted(&mut n),
                }
            }
            9 => {
                let other = &written[d.below(written.len())];
                match other.devices.iter().find(|k| !base.devices.contains(k)) {
                    Some(&named) => {
                        n += 1;
                        base.changed(Change::Admitted, named, [n; 32])
                    }
                    None => base.admitted(&mut n),
                }
            }
            _ => base.admitted(&mut n),
        };
        if chain_as(&next.events, Pair::Assume).is_ok() {
            written.push(next);
        }
    }
    written
}

/// What generated logs hold, counted over their chains.
#[derive(Default, Debug)]
struct Shapes {
    /// Pairs of chains whose first unshared event, on one of them, is a device event.
    beneath_a_device_event: usize,
    /// Pairs of chains that, from their parting on, both name one device.
    a_device_both_name: usize,
    /// Chains that hold a recovery rotation the side cannot check.
    not_checkable: usize,
    /// Events that set a root carrying the bytes of, in turn: the root in force before them; an
    /// earlier root of their own chain, not the one in force; the root of an event on another
    /// chain alone.
    restating: [usize; 3],
}

/// The keys the events of `w` from `from` on, as far as `c` takes them, name.
fn named(c: &Chain, w: &Written, from: usize) -> Vec<Key> {
    w.events.iter().take(c.len()).skip(from).filter_map(|e| e.named_keys()).flatten().cloned().collect()
}

/// For each chain, which of the three ways of restating a root it holds an event of.
fn restated(chains: &[Chain]) -> Vec<[bool; 3]> {
    let roots: Vec<Vec<(usize, [u8; 32])>> = chains
        .iter()
        .map(|c| (0..c.taken.len()).filter(|&i| sets_a_root(c.taken[i].covered.kind)).map(|i| (i, c.taken[i].covered.signers_root)).collect())
        .collect();
    chains
        .iter()
        .enumerate()
        .map(|(a, c)| {
            let mut shape = [false; 3];
            for k in 1..roots[a].len() {
                let bytes = roots[a][k].1;
                if bytes == roots[a][k - 1].1 {
                    shape[0] = true;
                } else if roots[a][..k - 1].iter().any(|r| r.1 == bytes) {
                    shape[1] = true;
                } else if chains.iter().zip(&roots).any(|(o, r)| r.iter().any(|&(j, b)| b == bytes && o.taken.get(j) != c.taken.get(j))) {
                    shape[2] = true;
                }
            }
            shape
        })
        .collect()
}

fn shapes(written: &[Written], chains: &[Chain]) -> Shapes {
    let mut s = Shapes::default();
    for shape in restated(chains) {
        (0..3).for_each(|i| s.restating[i] += usize::from(shape[i]));
    }
    for (a, c) in chains.iter().enumerate() {
        s.not_checkable += usize::from(c.marked().is_some_and(|m| m.covered().kind == Kind::RecoveryRotation));
        for (b, o) in chains.iter().enumerate().skip(a + 1) {
            let p = parting(c, o);
            if p == c.len() || p == o.len() {
                continue;
            }
            s.beneath_a_device_event += usize::from(c.at(p).0.kind == Kind::Device || o.at(p).0.kind == Kind::Device);
            let theirs = named(o, &written[b], p);
            s.a_device_both_name += usize::from(named(c, &written[a], p).iter().any(|k| theirs.contains(k)));
        }
    }
    s
}

/// How many generated logs the rule with clocks runs over, and how many shows of each; and how
/// many logs of more chains than a side keeps it is shown whole, each chain once.
const CLOCKED: u64 = 60;
const TRIALS: usize = 12;
const PAST_THE_BOUND: u64 = 20;

/// The days, from a log's first show, at which its chains are shown.
const SHOWN_ON: [u64; 15] = [0, 1, 3, 6, 7, 8, 20, 29, 30, 31, 36, 37, 38, 45, 90];

/// One side's run: its periods, the chain it first took, what it was shown and when, each move it
/// made, the chain it ended on once every period had run, and which ways of restating a root the
/// chains it was shown hold.
struct Run {
    hold: u64,
    answer: u64,
    whole: bool,
    start: Chain,
    shown: Vec<(u64, Chain)>,
    moves: Vec<(u64, Chain, Chain)>,
    end: Chain,
    restated: [bool; 3],
    not_kept: u64,
}

/// Every run, made once for the properties below: each log's chains shown in drawn orders at
/// drawn instants, to a side that first took the log's inception or the first chain shown whole,
/// with periods of seven days and 30 and of none; and what the logs hold. Logs of more chains
/// than a side keeps are shown too, every chain of each, so the side drops some.
fn clocked_runs() -> &'static (Vec<Run>, Shapes) {
    static RUNS: std::sync::OnceLock<(Vec<Run>, Shapes)> = std::sync::OnceLock::new();
    RUNS.get_or_init(|| {
        let (mut runs, mut all) = (Vec::new(), Shapes::default());
        for seed in 0..CLOCKED {
            let written = clocked_log(seed);
            let chains = chains_of(seed, &written);
            let s = shapes(&written, &chains);
            all.beneath_a_device_event += s.beneath_a_device_event;
            all.a_device_both_name += s.a_device_both_name;
            all.not_checkable += s.not_checkable;
            (0..3).for_each(|i| all.restating[i] += s.restating[i]);
            let each = restated(&chains);
            let mut d = Draw(seed ^ 0x5110);
            for _ in 0..TRIALS {
                let count = 2 + d.below(chains.len().min(8) - 1);
                let picked: Vec<usize> = (0..count).map(|_| 1 + d.below(chains.len() - 1)).collect();
                runs.extend(clocked(&chains, &picked, &each, &mut d));
            }
        }
        for seed in 0..PAST_THE_BOUND {
            let chains = chains_of(seed, &written(seed, 30, 10));
            let each = restated(&chains);
            let mut d = Draw(seed ^ 0xb0d);
            let mut picked: Vec<usize> = (1..chains.len()).collect();
            for k in (1..picked.len()).rev() {
                picked.swap(k, d.below(k + 1));
            }
            runs.extend(clocked(&chains, &picked, &each, &mut d));
        }
        (runs, all)
    })
}

/// The runs of a side shown the `picked` chains of a log at drawn days, in order.
fn clocked(chains: &[Chain], picked: &[usize], each: &[[bool; 3]], d: &mut Draw) -> Vec<Run> {
    let mut days: Vec<u64> = picked.iter().map(|_| SHOWN_ON[d.below(SHOWN_ON.len())]).collect();
    days.sort_unstable();
    let restated = picked.iter().fold([false; 3], |a, &k| [a[0] || each[k][0], a[1] || each[k][1], a[2] || each[k][2]]);
    let shown: Vec<(u64, Chain)> = days.iter().map(|&t| T0 + t * DAY).zip(picked.iter().map(|&k| chains[k].clone())).collect();
    let mut runs = Vec::new();
    for (hold, answer) in [(HOLD, ANSWER), (0, 0)] {
        for whole in [false, true] {
            let (start, at, rest) = if whole { (shown[0].1.clone(), shown[0].0, &shown[1..]) } else { (chains[0].clone(), T0 - 100 * DAY, &shown[..]) };
            let mut side = Holder::with_periods(start.clone(), at, hold, answer);
            for (t, c) in rest {
                side.shown(c.clone(), *t, true).unwrap();
                assert!(at_rest(&side), "a move the rule still gives");
            }
            side.at(T0 + 1000 * DAY);
            assert!(at_rest(&side), "a move the rule still gives");
            let (moves, end, not_kept) = (side.moves.clone(), side.held().clone(), side.not_kept());
            runs.push(Run { hold, answer, whole, start, shown: rest.to_vec(), moves, end, restated, not_kept });
        }
    }
    runs
}

/// What a side had in force, as its moves say: each root by the event that set it, in force or
/// replaced when; and each rotation of the chain it held, whether it honoured its backing when it
/// took it. Kept apart from the side's own record, from its moves alone.
struct Seen {
    answer: u64,
    roots: BTreeMap<[u8; 32], Option<u64>>,
    honoured: BTreeMap<[u8; 32], bool>,
}

impl Seen {
    fn new(run: &Run) -> Self {
        let start = checked_part(&run.start);
        let roots = BTreeMap::from([(set_by(&start, start.taken.len() - 1), None)]);
        // A side that first takes a log whole holds every recovery in it as one it honoured.
        let honoured = rotations(&start, 0).map(|(_, d)| (d, true)).collect();
        Self { answer: run.answer, roots, honoured }
    }

    /// Whether the backing of the rotation at `j` of `c` is honoured at `t`: the root the event
    /// before it is under is in force, was replaced less than the answer's days before, or is
    /// reached from such a root by events that are no recovery rotation.
    fn honours(&self, c: &Chain, j: usize, t: u64) -> bool {
        if c.at(j).0.made != Made::BesideDevice {
            return false;
        }
        for s in c.taken[..j].iter().rev().filter(|s| sets_a_root(s.covered.kind)) {
            match self.roots.get(&s.digest) {
                Some(None) => return true,
                Some(Some(r)) if t.saturating_sub(*r) < self.answer => return true,
                _ if s.covered.kind == Kind::RecoveryRotation => return false,
                _ => {}
            }
        }
        false
    }

    /// Whether it is current: the root the event before it is under is the one in force, the
    /// root the chain held, `from`, ends under.
    fn current(c: &Chain, j: usize, from: &Chain) -> bool {
        c.at(j).0.made == Made::BesideDevice && j > 0 && set_by(c, j - 1) == set_by(from, from.taken.len() - 1)
    }

    /// The move from `from` to `to` at `t`, after it is held to the properties.
    fn moved(&mut self, t: u64, from: &Chain, to: &Chain) {
        for (j, d) in rotations(to, parting(from, to)) {
            let honoured = self.honours(to, j, t);
            self.honoured.insert(d, honoured);
        }
        let (was, is) = (set_by(from, from.taken.len() - 1), set_by(to, to.taken.len() - 1));
        if was != is {
            self.roots.insert(was, Some(t));
            self.roots.insert(is, None);
        }
    }
}

/// When the run first showed the side a chain that holds `rotation`.
fn first_shown_in(run: &Run, rotation: &[u8; 32]) -> Option<u64> {
    run.shown.iter().filter(|(_, c)| c.taken.iter().any(|s| &s.digest == rotation)).map(|&(t, _)| t).min()
}

fn periods(run: &Run) -> &'static str {
    if run.hold == 0 { "0 and 0" } else { "7 and 30" }
}

#[test]
fn a_side_never_ends_on_a_chain_another_it_was_shown_stands_over() {
    let (runs, shapes) = clocked_runs();
    let (mut moves, mut by_the_order, mut whole, mut dropped) = (0, 0, 0, 0);
    for (r, run) in runs.iter().enumerate() {
        dropped += usize::from(run.not_kept > 0);
        for c in std::iter::once(&run.start).chain(run.shown.iter().map(|(_, c)| c)) {
            assert!(!over(&checked_part(c), &run.end), "run {r}, periods {}: a chain it was shown stands over the one it ends on", periods(run));
        }
        if run.hold == 0 {
            // With no periods, the order alone.
            let chains: Vec<Chain> = std::iter::once(&run.start).chain(run.shown.iter().map(|(_, c)| c)).map(checked_part).collect();
            let order = held_by_the_order(&chains);
            assert!(run.end == order || same_standing(&order, &run.end), "run {r}: with no periods it ends where the order gives");
            by_the_order += 1;
        }
        moves += run.moves.len();
        whole += usize::from(run.whole);
    }
    eprintln!(
        "a_side_never_ends_on_a_chain...: {CLOCKED} generated logs and {PAST_THE_BOUND} of more chains than a side keeps, {} runs ({whole} from a log first taken whole, \
         {by_the_order} with periods of 0 and 0, {dropped} that did not keep every chain), {moves} moves; {shapes:?}",
        runs.len()
    );
    assert!(shapes.beneath_a_device_event > 0 && shapes.a_device_both_name > 0 && shapes.not_checkable > 0);
    assert!(whole > 0 && by_the_order > 0 && dropped > 0);
}

#[test]
fn a_side_never_acts_inside_the_seven_days_unless_the_backing_is_current() {
    let (runs, _) = clocked_runs();
    let (mut current, mut waited) = (0, 0);
    for (r, run) in runs.iter().enumerate() {
        for (t, from, to) in &run.moves {
            if !over(to, from) {
                continue;
            }
            for (j, d) in rotations(to, parting(from, to)) {
                let shown = first_shown_in(run, &d).expect("a side acts on a rotation it was shown");
                let now = Seen::current(to, j, from);
                assert!(now || *t >= shown + run.hold, "run {r}, periods {}: acted {}s after it was first shown", periods(run), t - shown);
                current += usize::from(now);
                waited += usize::from(!now && run.hold > 0);
            }
        }
    }
    eprintln!("a_side_never_acts_inside_the_seven_days...: {} runs; {current} rotations acted on as current, {waited} after their days", runs.len());
    assert!(current > 0 && waited > 0);
}

#[test]
fn a_side_moves_between_equals_only_toward_a_backing_it_honours_and_once_at_a_parting() {
    let (runs, _) = clocked_runs();
    let mut between = 0;
    for (r, run) in runs.iter().enumerate() {
        let mut seen = Seen::new(run);
        let mut at_parting: BTreeMap<[u8; 32], usize> = BTreeMap::new();
        for (t, from, to) in &run.moves {
            let s = settle(to, from).unwrap();
            assert_ne!(s, Settled::Second, "run {r}: a move toward a chain the one held stands over");
            if s == Settled::Neither {
                let p = parting(from, to);
                let (j, _) = rotations(to, p).next().expect("an equal holds a rotation");
                let (_, left) = rotations(from, p).next().expect("so does the one it leaves");
                assert!(seen.honours(to, j, *t), "run {r}, periods {}: toward a backing it does not honour", periods(run));
                assert_eq!(seen.honoured.get(&left), Some(&false), "run {r}: it leaves only a rotation it acted on without honouring a backing");
                let once = at_parting.entry(to.at(p - 1).1).or_default();
                *once += 1;
                assert_eq!(*once, 1, "run {r}: twice between equals at one parting");
                between += 1;
            }
            seen.moved(*t, from, to);
        }
    }
    eprintln!("a_side_moves_between_equals_only...: {} runs; {between} moves between equals", runs.len());
    assert!(between > 0);
}

#[test]
fn a_side_never_returns_to_a_chain_it_left() {
    let (runs, shapes) = clocked_runs();
    let mut over_restated = [0; 3];
    for (r, run) in runs.iter().enumerate() {
        let mut left: BTreeSet<[u8; 32]> = BTreeSet::new();
        for (_, from, to) in &run.moves {
            left.insert(from.at(from.len() - 1).1);
            assert!(!left.contains(&to.at(to.len() - 1).1), "run {r}, periods {}: it returned to a chain it left", periods(run));
        }
        if !run.moves.is_empty() {
            (0..3).for_each(|i| over_restated[i] += usize::from(run.restated[i]));
        }
    }
    eprintln!(
        "a_side_never_returns_to_a_chain_it_left: {} runs; runs that moved, shown an event restating the root in force, \
         an earlier root of its chain, another chain's root: {over_restated:?}; in the logs: {:?}",
        runs.len(),
        shapes.restating
    );
    assert!(over_restated.iter().all(|&n| n > 0));
}

#[test]
fn a_side_takes_nothing_from_a_rotation_it_could_not_check() {
    let (runs, _) = clocked_runs();
    let mut marked_runs = 0;
    for (r, run) in runs.iter().enumerate() {
        let marked: BTreeSet<[u8; 32]> = std::iter::once(&run.start)
            .chain(run.shown.iter().map(|(_, c)| c))
            .filter_map(|c| c.marked().filter(|m| m.covered().kind == Kind::RecoveryRotation).map(Marked::digest))
            .collect();
        for c in run.moves.iter().map(|(_, _, to)| to).chain([&run.end]) {
            assert!(c.marked().is_none_or(|m| m.covered().kind != Kind::RecoveryRotation), "run {r}: it holds a rotation it could not check");
            assert!(!c.taken.iter().any(|s| marked.contains(&s.digest)), "run {r}: it took a rotation it could not check");
        }
        marked_runs += usize::from(!marked.is_empty());
    }
    eprintln!("a_side_takes_nothing_from_a_rotation...: {} runs, {marked_runs} shown a rotation it could not check", runs.len());
    assert!(marked_runs > 0);
}

/// Where the 64 of what an initiator not admitted shows of `c` are counted from, read from the moves
/// `side` made and from which kept chains it marks as left in the last 30 days: the parting, or the
/// furthest `c` follows, of any of those, what the side held when it left it.
fn left_past_the_parting(side: &Holder, c: &Chain) -> usize {
    let marked: Vec<&KeptChain> = side.beside.iter().filter(|k| left_on(k).is_some_and(|t| side.now - t < ANSWER)).collect();
    let at_a_recovery = |from: &Chain, to: &Chain| settle(to, from) == Ok(Settled::Neither) || rotations(to, parting(from, to)).any(|(j, _)| !Seen::current(to, j, from));
    let left = side.moves.iter().filter(|(_, from, to)| marked.iter().any(|k| is_prefix(from, &k.chain)) && !is_prefix(from, to) && at_a_recovery(from, to));
    left.map(|(_, from, _)| parting(c, from)).fold(parting(c, side.held()), usize::max)
}

/// How many of something a property runs over: what the environment's `name` says, or `default`.
fn how_many(name: &str, default: u64) -> u64 {
    std::env::var(name).map_or(default, |v| v.parse().unwrap_or_else(|_| panic!("{name} is a number")))
}

/// How many generated logs of long chains a side is shown, where `KOTTON_KEL_LONG_LOGS` does not
/// say, and how many shows of each.
const LONG_LOGS: u64 = 20;
const LONG_SHOWS: usize = 24;

/// The writers of [`clocked_log`], and chains grown from drawn events of them by runs of up to
/// 100 events, with a recovery rotation or an event drawn as [`written`] draws them between two.
fn long_log(seed: u64) -> Vec<Written> {
    let mut written = clocked_log(seed);
    let mut d = Draw(seed ^ 0x10c6);
    let mut n = 150u8;
    for _ in 0..8 {
        let from = written[d.below(written.len())].clone();
        if from.ended {
            continue;
        }
        let cut = 1 + d.below(from.events.len());
        let base = rebuild(&from.events[..cut]).longer(1 + d.below(100), &mut d);
        let next = match d.below(4) {
            0 => base,
            1 => base.rotated(Made::BesideDevice, &mut n),
            2 => base.rotated(Made::Alone, &mut n),
            _ => base.grown(&mut d, &mut n),
        };
        let next = if next.ended { next } else { next.longer(d.below(40), &mut d) };
        if chain_as(&next.events, Pair::Assume).is_ok() {
            written.push(next);
        }
    }
    written
}

/// Over generated histories, each show by a device the side admits or by an initiator it does
/// not, of a chain whole or of a beginning of it: of each chain kept, no more than 64 events are
/// ones that neither an admitted device showed nor the side held; and an initiator not admitted
/// adds none past the 64th from the parting as that stands at its showing, or from where the chain
/// leaves one the side left at a recovery, as the side held it.
#[test]
fn a_side_keeps_no_more_than_64_events_of_a_chain_that_only_initiators_not_admitted_showed() {
    let (mut shows, mut longer, mut most, mut moved_down, mut onto_left) = (0, 0, 0, 0, 0);
    for seed in 0..how_many("KOTTON_KEL_LONG_LOGS", LONG_LOGS) {
        let writers = long_log(seed);
        let chains = chains_of(seed, &writers);
        // The chain last grown past one the side left.
        let mut onto: Option<Written> = None;
        let mut d = Draw(seed ^ 0x40);
        let mut side = Holder::new(chains[0].clone(), T0);
        // The events an admitted device showed the side, or that it held.
        let mut known: BTreeSet<[u8; 32]> = digests(&chains[0], 0, chains[0].len()).into_iter().collect();
        let (mut t, mut moves) = (T0, 0);
        for _ in 0..LONG_SHOWS {
            t += d.below(6) as u64 * DAY;
            let c = &chains[d.below(chains.len())];
            let c = if d.below(3) == 0 { beginning(c, 1 + d.below(c.len())) } else { c.clone() };
            let admitted = d.below(3) == 0;
            let mut before = side.clone();
            before.at(t);
            // Some of what is shown follows a chain the side left at a recovery to its end, or near it,
            // and goes on by 64 events or by more, and some goes on from the last of those.
            let left = before.beside.iter().filter_map(|k| Some(beginning(&k.chain, k.left?.held_to))).next_back();
            let grown = left.filter(|_| !admitted && d.below(2) == 0).and_then(|l| {
                let near = l.taken.len() - d.below(l.taken.len().min(3));
                let from = match onto.take().filter(|_| d.below(2) == 0) {
                    Some(w) => w,
                    None => rebuild(&writers.iter().find(|w| w.events.len() >= near && w.events[near - 1].digest() == l.at(near - 1).1)?.events[..near]),
                };
                (!from.ended).then(|| from.longer([MAX_KEPT_EVENTS, 150][d.below(2)], &mut d))
            });
            let c = grown.as_ref().map_or(c, Written::chain);
            onto = grown.or(onto);
            let p = left_past_the_parting(&before, &c);
            onto_left += usize::from(p > parting(&c, before.held()) && c.len() > p);
            let kept_before: BTreeSet<[u8; 32]> = before.beside().flat_map(|k| digests(k, 0, k.len())).collect();
            side.shown(c.clone(), t, admitted).unwrap();
            if admitted {
                known.extend(digests(&c, 0, c.len()));
            } else if c.len() > p + MAX_KEPT_EVENTS {
                longer += 1;
                let past = digests(&c, p + MAX_KEPT_EVENTS, c.len());
                let new = side.beside().chain([side.held()]).flat_map(|k| digests(k, 0, k.len())).filter(|e| past.contains(e) && !kept_before.contains(e) && !known.contains(e)).count();
                assert_eq!(new, 0, "seed {seed}: events past the 64th from where they are counted");
            }
            for (_, from, to) in &side.moves[moves..] {
                known.extend(digests(from, 0, from.len()));
                known.extend(digests(to, 0, to.len()));
                moved_down += usize::from(parting(from, to) < from.len());
            }
            moves = side.moves.len();
            for k in side.beside() {
                let unknown = digests(k, 0, k.len()).iter().filter(|e| !known.contains(*e)).count();
                most = most.max(unknown);
                assert!(unknown <= MAX_KEPT_EVENTS, "seed {seed}: {unknown} events kept that only initiators not admitted showed");
            }
            shows += 1;
        }
    }
    eprintln!("a_side_keeps_no_more_than_64_events...: {shows} shows, {longer} of more than 64 by an initiator not admitted; at most {most} kept; {moved_down} chains left; {onto_left} went on from one left at a recovery");
    assert!(longer > 0 && moved_down > 0 && onto_left > 0);
    assert_eq!(most, MAX_KEPT_EVENTS);
}

/// Who shows a chain decides only what is kept of it past the 64th event: shown chains no longer
/// than that, a side does, holds, keeps and writes the same whoever shows them.
#[test]
fn a_chain_within_64_events_is_weighed_and_kept_alike_whoever_shows_it() {
    for seed in 0..CLOCKED {
        let chains = chains_of(seed, &clocked_log(seed));
        assert!(chains.iter().all(|c| c.len() <= MAX_KEPT_EVENTS));
        let mut d = Draw(seed ^ 0xa11);
        let mut admitted = Holder::new(chains[0].clone(), T0);
        let mut not = admitted.clone();
        let mut t = T0;
        for _ in 0..24 {
            t += d.below(12) as u64 * DAY;
            let c = &chains[d.below(chains.len())];
            assert_eq!(admitted.shown(c.clone(), t, true), not.shown(c.clone(), t, false), "seed {seed}");
            assert_eq!(admitted.written(), not.written(), "seed {seed}");
        }
    }
}

/// "A device it has not admitted shows it at most 64 events that join the log ... or that join a
/// chain it left at a recovery less than 30 days ago": over logs of long chains, one that goes no
/// further than that from what the side held is weighed and kept alike whoever shows it.
#[test]
fn a_chain_within_64_events_of_a_left_chain_as_the_side_held_it_is_weighed_and_kept_alike_whoever_shows_it() {
    let (mut near, mut far) = (0, 0);
    for seed in 0..how_many("KOTTON_KEL_LONG_LOGS", LONG_LOGS) {
        let chains = chains_of(seed, &long_log(seed));
        let mut d = Draw(seed ^ 0xa12);
        let mut admitted = Holder::new(chains[0].clone(), T0);
        let mut not = admitted.clone();
        let mut t = T0;
        for _ in 0..2 * LONG_SHOWS {
            t += d.below(6) as u64 * DAY;
            let c = &chains[d.below(chains.len())];
            admitted.at(t);
            let from = left_past_the_parting(&admitted, c);
            let within = c.len() <= from + MAX_KEPT_EVENTS;
            near += usize::from(within && c.len() > parting(c, admitted.held()) + MAX_KEPT_EVENTS);
            far += usize::from(!within);
            assert_eq!(admitted.shown(c.clone(), t, true), not.shown(c.clone(), t, !within), "seed {seed}");
            assert_eq!(admitted.written(), not.written(), "seed {seed}");
        }
    }
    eprintln!("a_chain_within_64_events_of_a_left_chain...: {near} within 64 of a left chain and not of the parting, {far} further");
    assert!(near > 0 && far > 0);
}

/// Over generated histories a kept chain is marked left at a recovery when the side's moves say
/// it was, and by no other move: one that took a rotation whose backing was not current, or that
/// was between two equals. Every chain left so in 30 days is kept and marked with its last day.
#[test]
fn a_side_marks_every_chain_it_left_at_a_recovery_and_no_other() {
    let (mut marked, mut others, mut several, mut not_admitted) = (0, 0, 0, 0);
    for (seed, history) in (0..CLOCKED).flat_map(|seed| (0..4).map(move |h| (seed, h))) {
        let chains = chains_of(seed, &clocked_log(seed));
        let mut d = Draw(seed ^ (history << 32) ^ 0x1ef7);
        let mut side = Holder::new(chains[0].clone(), T0);
        let mut t = T0;
        for _ in 0..24 {
            t += d.below(8) as u64 * DAY;
            // One show in three is by an initiator the side has not admitted.
            let admitted = d.below(3) != 0;
            not_admitted += usize::from(!admitted);
            side.shown(chains[d.below(chains.len())].clone(), t, admitted).unwrap();
            let left: Vec<(u64, &Chain, bool)> = side
                .moves
                .iter()
                .filter(|(_, from, to)| !is_prefix(from, to))
                .map(|(t, from, to)| {
                    let equal = settle(to, from) == Ok(Settled::Neither);
                    (*t, from, equal || rotations(to, parting(from, to)).any(|(j, _)| !Seen::current(to, j, from)))
                })
                .collect();
            for k in &side.beside {
                if let Some(at) = left_on(k) {
                    assert!(left.iter().any(|(t, from, recovery)| *recovery && *t == at && is_prefix(from, &k.chain)), "seed {seed}: marked by no such move");
                }
            }
            let mut in_reach = 0;
            for (at, from, recovery) in &left {
                let running = side.now - at < ANSWER && !is_prefix(from, side.held());
                others += usize::from(running && !recovery);
                if running && *recovery {
                    in_reach += 1;
                    assert!(side.beside.iter().any(|k| is_prefix(from, &k.chain) && left_on(k) >= Some(*at)), "seed {seed}: left at a recovery {} days ago", (side.now - at) / DAY);
                }
            }
            marked += in_reach;
            several += usize::from(in_reach > 1);
        }
    }
    eprintln!("a_side_marks_every_chain_it_left...: {marked} left at a recovery, {several} times more than one, {others} left otherwise; {not_admitted} shows by an initiator not admitted");
    assert!(marked > 0 && others > 0 && several > 0 && not_admitted > 0);
}

// ── A chain counted again ────────────────────────────────────────────────────

impl Written {
    /// The chain with an authority added, `more` device events and a recovery rotation by the
    /// authority added, made `made`: one that does not count where the chain parts before it.
    fn by_one_added(&self, more: usize, made: Made, d: &mut Draw, n: &mut u8) -> Self {
        let more = self.added(n).longer(more, d);
        let by = authority(*n, false);
        *n += 1;
        let device = *n;
        more.rotated_under(made, n, vec![device], [device; 32], &by)
    }
}

/// What a side keeps of `c` when it counts it again: 64 events from `parting`, and apart from them
/// the last event of `c`, a rotation.
fn counted_from(c: &Chain, parting: usize) -> (Vec<[u8; 32]>, Option<[u8; 32]>) {
    (digests(c, parting, parting + MAX_KEPT_EVENTS), Some(last(c)))
}

/// What `side` keeps of the `i`-th chain beside the one held: the events in a row, and the rotation
/// above them.
fn row_and_above(side: &Holder, i: usize) -> (Vec<[u8; 32]>, Option<[u8; 32]>) {
    (side.kept_events(i), side.beside[i].above.as_ref().map(|a| a.digest))
}

/// A side that held a chain of 102 events under a recovery made alone, shown at [`T0`], until the
/// person's own recovery beside their device stood over it a day later: the side, the saved chain,
/// the chain it was holding and the one it took.
fn counted_again() -> (Holder, Written, Written, Chain, Draw, u8) {
    let (saved, mut n) = saved();
    let mut d = Draw(1078);
    let long = saved.by_one_added(100, Made::Alone, &mut d, &mut n);
    let mut side = side(&saved, T0);
    // The addition and the 100 events are taken when shown, so a chain that parts beneath them is
    // held first.
    let first = std::iter::repeat_with(|| saved.longer(1, &mut d)).find(|w| over(&w.chain(), &beginning(&long.chain(), 3))).unwrap();
    let beside = first.rotated(Made::BesideDevice, &mut n).chain();
    side.shown(first.chain(), T0, true).unwrap();
    assert_eq!(side.shown(long.chain(), T0, true), Ok(Shown::Holding));
    assert_eq!(side.kept_events(0), digests(&long.chain(), 2, 104), "whole while the chain held does not stand over it");
    assert_eq!(side.shown(beside.clone(), T0 + DAY, true), Ok(Shown::Extended));
    (side, saved, long, beside, d, n)
}

#[test]
fn a_chain_the_held_chain_comes_to_stand_over_is_counted_again_with_its_rotation_and_its_day() {
    let (mut side, _, long, held, _, _) = counted_again();
    let long = long.chain();
    assert_eq!(row_and_above(&side, 0), counted_from(&long, 2), "64 events and the rotation above them");
    assert_eq!(side.first_shown[&last(&long)].0, T0, "with the day it was first shown");
    assert_eq!(side.answer(&long), Answer::Kept);
    // It acts on nothing kept so, and shown the chain again it knows the rotation and its day.
    side.at(T0 + 8 * DAY);
    assert_eq!(side.held(), &held);
    assert_eq!(side.shown(long.clone(), T0 + 9 * DAY, true), Ok(Shown::KeptBeside));
    assert_eq!((side.held(), side.beside().len()), (&held, 1));
    assert_eq!(side.first_shown[&last(&long)].0, T0);
    assert_eq!(row_and_above(&side, 0), counted_from(&long, 2));
}

#[test]
fn a_chain_the_held_chain_does_not_stand_over_is_never_cut() {
    let (mut side, saved, _, held, mut d, mut n) = counted_again();
    // Its rotation counts where the two part, as the held chain's does: the two are equal.
    let equal = saved.longer(200, &mut d).rotated(Made::Alone, &mut n).chain();
    assert_eq!(side.shown(equal.clone(), T0 + 2 * DAY, true), Ok(Shown::LeftEqual));
    side.at(T0 + 400 * DAY);
    assert_eq!(side.held(), &held);
    assert_eq!(side.kept_events(1), digests(&equal, 2, equal.len()));
}

#[test]
fn a_chain_the_held_chain_stands_over_is_whole_while_its_backing_is_honoured_and_not_a_second_more() {
    let (saved, mut n) = saved();
    let mut d = Draw(2);
    let mut side = side(&saved, T0);
    // The saved chain's root is replaced at T0, and honoured for 30 days from then.
    let first = saved.longer(1, &mut d);
    side.shown(first.chain(), T0, true).unwrap();
    side.shown(first.rotated(Made::BesideDevice, &mut n).chain(), T0, true).unwrap();
    let long = saved.by_one_added(100, Made::BesideDevice, &mut d, &mut n).chain();
    assert_eq!(side.shown(long.clone(), T0 + DAY, true), Ok(Shown::KeptBeside));
    side.at(T0 + ANSWER - 1);
    assert_eq!(side.kept_events(0), digests(&long, 2, long.len()));
    side.at(T0 + ANSWER);
    assert_eq!(row_and_above(&side, 0), counted_from(&long, 2));
}

#[test]
fn a_chain_left_at_a_recovery_is_whole_for_30_days_and_not_a_second_more() {
    let (saved, mut n) = saved();
    let own = saved.longer(100, &mut Draw(3)).chain();
    let mut side = Holder::new(own.clone(), T0);
    side.shown(saved.rotated(Made::Alone, &mut n).chain(), T0, true).unwrap();
    side.at(T0 + HOLD + ANSWER - 1);
    assert_eq!(side.kept_events(0), digests(&own, 2, own.len()));
    side.at(T0 + HOLD + ANSWER);
    assert_eq!(side.kept_events(0), digests(&own, 2, 2 + MAX_KEPT_EVENTS), "it holds no rotation");
}

#[test]
fn a_rotation_kept_above_is_kept_when_the_held_chain_comes_to_hold_every_event_kept_beneath_it() {
    let (saved, mut n) = saved();
    let mut d = Draw(7);
    let long = saved.by_one_added(100, Made::Alone, &mut d, &mut n);
    let first = std::iter::repeat_with(|| saved.longer(1, &mut d)).find(|w| over(&w.chain(), &beginning(&long.chain(), 3))).unwrap();
    let mut side = side(&saved, T0);
    side.shown(first.chain(), T0, true).unwrap();
    side.shown(first.rotated(Made::Alone, &mut n).chain(), T0, true).unwrap();
    let words = saved.authorities[0].clone();
    // An answer by the same words beside a device, over an event of the long chain past those kept.
    n += 1;
    let device = n;
    let taken = rebuild(&long.events[..80]).rotated_under(Made::BesideDevice, &mut n, vec![device], [device; 32], &words).chain();
    let long = long.chain();
    side.shown(long.clone(), T0, true).unwrap();
    side.at(T0 + HOLD);
    let i = side.beside().position(|k| is_prefix(k, &long)).unwrap();
    assert_eq!(row_and_above(&side, i), counted_from(&long, 2));
    assert_eq!(side.shown(taken.clone(), T0 + 8 * DAY, true), Ok(Shown::Replaced));
    assert_eq!(side.held(), &taken);
    let i = side.beside().position(|k| is_prefix(k, &long)).expect("still kept");
    assert_eq!(row_and_above(&side, i), (vec![], Some(last(&long))), "of it the held chain holds the rest");
    // Shown again, whole: the two part past the events that were kept, and are equal there.
    assert_eq!(side.shown(long.clone(), T0 + 9 * DAY, true), Ok(Shown::LeftEqual));
    assert!(side.beside().any(|k| k == &long));
    assert_eq!(side.first_shown[&last(&long)].0, T0);
}

#[test]
fn two_chains_that_share_the_events_kept_are_two_where_their_rotations_differ_and_one_where_they_hold_none() {
    let (mut side, _, long, _, mut d, mut n) = counted_again();
    let stem = rebuild(&long.events[..80]);
    let by = stem.authorities.iter().find(|a| !long.events[1].committed_authorities().unwrap().contains(a)).unwrap().clone();
    n += 1;
    let device = n;
    let other = stem.longer(1, &mut d).rotated_under(Made::Alone, &mut n, vec![device], [device; 32], &by).chain();
    assert_eq!(side.shown(other.clone(), T0 + 2 * DAY, true), Ok(Shown::KeptBeside));
    assert_eq!((row_and_above(&side, 0), row_and_above(&side, 1)), (counted_from(&long.chain(), 2), counted_from(&other, 2)));
    // One that holds no rotation is, as kept, a beginning of either.
    assert_eq!(side.shown(stem.longer(9, &mut d).chain(), T0 + 2 * DAY, true), Ok(Shown::KeptBeside));
    assert_eq!((side.beside().len(), side.not_kept()), (2, 0));
    // Both end at one event, and are told apart when read back.
    let after = restarted(&side, 0);
    assert_eq!((row_and_above(&after, 0), row_and_above(&after, 1)), (row_and_above(&side, 0), row_and_above(&side, 1)));
    assert_eq!(after.written(), side.written());
}

/// What `side` would write in form 1: each chain with one instant for when it was left, no rotation
/// above the events kept, no order among those left, no mark on the held.
fn in_form_1(side: &Holder) -> Vec<u8> {
    let mut out = vec![1];
    out.extend(last(&side.held));
    put_pair(&mut out, side.held_shown);
    for n in [side.now, side.shows, side.not_kept, side.beside.len() as u64] {
        put(&mut out, n);
    }
    for k in &side.beside {
        out.extend(last(&k.chain));
        put_pair(&mut out, k.shown);
        put_instant(&mut out, left_on(k));
    }
    ended_as_every_form(out, side)
}

/// What `side` would write in form 2: this form without how much it held of each chain it left.
fn in_form_2(side: &Holder) -> Vec<u8> {
    let mut out = vec![2];
    out.extend(last(&side.held));
    put_pair(&mut out, side.held_shown);
    for n in [side.now, side.shows, side.not_kept, side.lefts, side.beside.len() as u64] {
        put(&mut out, n);
    }
    for k in &side.beside {
        out.extend(last(&k.chain));
        out.push(u8::from(k.above.is_some()));
        if let Some(a) = &k.above {
            out.extend(a.digest);
            put(&mut out, a.at as u64);
            out.extend(a.leaf);
        }
        put_pair(&mut out, k.shown);
        out.push(u8::from(k.left.is_some()));
        if let Some(l) = k.left {
            put_pair(&mut out, l.order());
        }
    }
    put(&mut out, side.held_left.len() as u64);
    for (&len, l) in &side.held_left {
        put(&mut out, len as u64);
        put_pair(&mut out, l.order());
    }
    ended_as_every_form(out, side)
}

/// `out` with what follows the chains in every form: the days, the roots, the rotations held, and
/// the digest of it all.
fn ended_as_every_form(mut out: Vec<u8>, side: &Holder) -> Vec<u8> {
    put(&mut out, side.first_shown.len() as u64);
    for (d, &t) in &side.first_shown {
        out.extend(d);
        put_pair(&mut out, t);
    }
    put(&mut out, side.roots.len() as u64);
    for (d, &t) in &side.roots {
        out.extend(d);
        put_instant(&mut out, t);
    }
    put(&mut out, side.acted.len() as u64);
    for (d, a) in &side.acted {
        out.extend(d);
        put_instant(&mut out, a.on);
        out.push(u8::from(a.honoured));
    }
    let whole = blake3::hash(&out);
    out.extend(whole.as_bytes());
    out
}

/// Whole bytes in another form are told from damage by that form's number, and are read back as no
/// side; those in this form are read back.
#[test]
fn a_whole_record_in_another_form_is_refused_by_its_number_and_one_in_this_form_reads_back() {
    let (saved, mut n) = saved();
    let own = saved.longer(100, &mut Draw(4));
    let mut left = 0;
    for mut side in [side(&saved, T0), side(&own, T0), counted_again().0] {
        side.shown(saved.rotated(Made::Alone, &mut n).chain(), T0 + DAY, true).unwrap();
        for at in [T0 + DAY, T0 + DAY + HOLD, T0 + DAY + HOLD + ANSWER] {
            side.at(at);
            left += side.beside.iter().filter(|k| k.left.is_some()).count();
            assert_eq!(restarted(&side, 0).written(), side.written());
            let read = |bytes: &[u8]| Holder::read_back(bytes, side.held().clone(), side.beside().cloned().collect(), 0).map(|_| ());
            let mut next = side.written();
            next.truncate(next.len() - 32);
            next[0] += 1;
            let whole = blake3::hash(&next);
            next.extend(whole.as_bytes());
            for (form, mut bytes) in [(1, in_form_1(&side)), (2, in_form_2(&side)), (WRITTEN + 1, next)] {
                assert_eq!(read(&bytes), Err(NotReadBack::AnotherForm(form)));
                *bytes.last_mut().unwrap() ^= 1;
                assert_eq!(read(&bytes), Err(NotReadBack::NotWhole), "form {form}, damaged");
            }
        }
    }
    assert!(left > 0);
    let none = blake3::hash(&[]);
    assert_eq!(Holder::read_back(none.as_bytes(), own.chain(), Vec::new(), 0).map(|_| ()), Err(NotReadBack::NotWhole), "no form is named");
}

#[test]
fn the_first_whose_backing_is_honoured_is_read_among_chains_the_held_chain_does_not_stand_over() {
    let (saved, mut n) = saved();
    let grown = saved.admitted(&mut n);
    let t = saved.rotated(Made::BesideDevice, &mut n);
    let mut side = side(&saved, T0);
    side.shown(grown.chain(), T0, true).unwrap();
    side.shown(t.chain(), T0, true).unwrap();
    side.at(T0 + HOLD);
    assert_eq!(side.held(), &t.chain());
    // Honoured, shown before any other and stood over.
    let under = saved.by_one_added(0, Made::BesideDevice, &mut Draw(5), &mut n).chain();
    assert_eq!(side.shown(under.clone(), T0 + HOLD, true), Ok(Shown::KeptBeside));
    shown_equals(&mut side, &saved, &mut n, MAX_KEPT_CHAINS - 2, T0 + HOLD);
    let equal = saved.rotated(Made::BesideDevice, &mut n).chain();
    assert_eq!(side.shown(equal.clone(), T0 + HOLD + DAY, true), Ok(Shown::LeftEqual), "the last shown, and the first honoured");
    assert_eq!(side.answer(&under), Answer::NotKept);
    shown_equals(&mut side, &saved, &mut n, 1, T0 + HOLD + DAY);
    assert_eq!(side.answer(&equal), Answer::Kept);
}

/// The mark follows the chain: back in the chain held, and left again by a move that takes no
/// rotation, a chain left at a recovery is one for its 30 days. The moves are made one by one: what
/// is shown here is what each keeps of the mark.
#[test]
fn a_chain_left_at_a_recovery_stays_so_when_held_again_and_left_by_another_move() {
    let (saved, mut n) = saved();
    let mut d = Draw(6);
    let own = saved.longer(100, &mut d);
    let mut side = side(&own, T0);
    let t = saved.rotated(Made::Alone, &mut n).chain();
    side.shown(t.clone(), T0, true).unwrap();
    side.at(T0 + HOLD);
    assert_eq!(side.beside.iter().map(left_on).collect::<Vec<_>>(), [Some(T0 + HOLD)]);
    // Held again, with a further event, and across a restart.
    side.now += DAY;
    side.act(own.longer(1, &mut d).chain());
    side = restarted(&side, 0);
    // Left for one that parts past its end: it is a beginning of that one too, and no chain left.
    let past = own.longer(1, &mut d).chain();
    side.act(past);
    assert!(side.beside.iter().all(|k| k.chain == t || k.left.is_none()));
    // Left for one that parts within it, by no rotation.
    side.act(rebuild(&own.events[..50]).longer(1, &mut d).chain());
    let kept: Vec<_> = side.beside.iter().filter(|k| is_prefix(&own.chain(), &k.chain)).map(left_on).collect();
    assert_eq!(kept, [None, Some(T0 + HOLD)], "the day it was left at the recovery");
}

#[test]
fn of_two_chains_left_at_one_instant_the_one_left_last_is_dropped_and_not_the_one_shown_last() {
    let (saved, mut n) = saved();
    let mut more = saved.clone();
    let mut rungs: Vec<Chain> = Vec::new();
    for _ in 0..MAX_KEPT_CHAINS + 1 {
        more = more.added(&mut n);
        let by = authority(n, false);
        n += 1;
        let device = n;
        rungs.push(more.rotated_under(Made::Alone, &mut n, vec![device], [device; 32], &by).chain());
    }
    rungs.reverse();
    let top = rungs.pop().unwrap();
    // The side goes on with a chain that stands over their beginnings, and takes a further event of
    // it after they are shown.
    let mut d = Draw(8);
    let own = std::iter::repeat_with(|| saved.longer(1, &mut d)).find(|w| over(&w.chain(), &beginning(&top, 3))).unwrap();
    let further = own.longer(1, &mut d).chain();
    let mut side = side(&own, T0);
    for r in &rungs {
        assert_eq!(side.shown(r.clone(), T0, true), Ok(Shown::Holding));
    }
    assert_eq!(side.shown(further.clone(), T0 + DAY, true), Ok(Shown::Extended));
    // Every hold ends at one instant: the side acts on each in turn and leaves the one before.
    side.at(T0 + HOLD);
    assert_eq!((side.held(), side.beside().len()), (rungs.last().unwrap(), MAX_KEPT_CHAINS));
    assert!(side.beside.iter().all(|k| left_on(k) == Some(T0 + HOLD)));
    side = restarted(&side, side.now);
    assert_eq!(side.shown(top, T0 + HOLD, true), Ok(Shown::Holding));
    assert_eq!(side.not_kept(), 1);
    assert_eq!(side.answer(&rungs[MAX_KEPT_CHAINS - 2]), Answer::NotKept, "the one left last");
    assert_eq!(side.answer(&further), Answer::Kept, "the one left first, though shown last");
}

/// The 64 are counted from the parting as it stands at each showing: once the side holds a chain
/// that parts higher, an initiator not admitted shows it as many more.
#[test]
fn of_a_chain_an_initiator_not_admitted_shows_the_64_are_counted_again_when_the_parting_moves_up() {
    let (saved, mut n) = saved();
    let mut d = Draw(9);
    let own = saved.longer(1, &mut d);
    let long = saved.longer_under(&own.chain(), 200, &mut d);
    let (stem, theirs) = (rebuild(&long.events[..12]), long.chain());
    let mut side = side(&own, T0);
    assert_eq!(side.shown(theirs.clone(), T0, false), Ok(Shown::KeptBeside));
    assert_eq!(side.kept_events(0), digests(&theirs, 2, 2 + MAX_KEPT_EVENTS));
    let higher = stem.rotated(Made::Alone, &mut n).chain();
    assert_eq!(side.shown(higher.clone(), T0, true), Ok(Shown::Holding));
    side.at(T0 + HOLD);
    assert_eq!((side.held(), parting(&theirs, side.held())), (&higher, 12));
    let kept = |side: &Holder| side.beside().find(|k| is_prefix(k, &theirs)).unwrap().len();
    assert_eq!(kept(&side), 2 + MAX_KEPT_EVENTS, "nothing is kept that was not shown");
    for _ in 0..2 {
        assert_eq!(side.shown(theirs.clone(), T0 + HOLD, false), Ok(Shown::KeptBeside));
        assert_eq!(kept(&side), 12 + MAX_KEPT_EVENTS);
    }
}

// ── A chain a side left at a recovery, shown by an initiator it has not admitted ──

/// When [`left_at`] acts on the recovery, and so leaves its chain.
const LEFT: u64 = T0 + HOLD;

/// A side that held the saved chain and `past` events more until it acted, at [`LEFT`], on a
/// recovery made alone over the saved chain: the side, the chain it left, and the one it holds.
fn left_at(past: usize) -> (Holder, Written, Chain, Draw, u8) {
    let (saved, mut n) = saved();
    let mut d = Draw(1080);
    let own = saved.longer(past, &mut d);
    let mut side = side(&own, T0);
    let t = saved.rotated(Made::Alone, &mut n).chain();
    assert_eq!(side.shown(t.clone(), T0, true), Ok(Shown::Holding));
    side.at(LEFT);
    assert_eq!((side.held(), side.beside().eq([&own.chain()])), (&t, true));
    (side, own, t, d, n)
}

/// Where `side` held the one chain it marks as left to when it left it.
fn held_to(side: &Holder) -> usize {
    let mut marked = side.beside.iter().filter_map(|k| k.left);
    let l = marked.next().unwrap();
    assert_eq!(marked.next(), None);
    l.held_to
}

/// An answer "is shown there for those 30 days however far the chain the side left runs past the
/// parting": over the end of the chain left it is taken at once, and across a restart.
#[test]
fn an_answer_over_the_end_of_a_left_chain_is_taken_however_far_that_runs_past_the_parting() {
    for past in [1, 63, 64, 100, 290] {
        let (side, own, _, _, mut n) = left_at(past);
        let answer = own.rotated(Made::BesideDevice, &mut n).chain();
        for mut side in [side.clone(), restarted(&side, LEFT)] {
            assert_eq!(side.shown(answer.clone(), LEFT + DAY, false), Ok(Shown::Replaced), "{past}");
            assert_eq!(side.held(), &answer);
            assert_eq!(side.answer(&answer), Answer::Holds { acted: Some(LEFT + DAY), answer_until: None }, "{past}: its backing honoured");
        }
    }
}

/// "After the 30 days the side keeps what it has": the answer is taken to the second before they
/// end, and at that second and after it is not.
#[test]
fn an_answer_over_the_end_of_a_left_chain_is_taken_until_the_30_days_end_and_not_after() {
    for past in [1, 63, 64, 100, 290] {
        for (after, taken) in [(ANSWER - 1, true), (ANSWER, false), (ANSWER + DAY, false)] {
            let (mut side, own, held, _, mut n) = left_at(past);
            let answer = own.rotated(Made::BesideDevice, &mut n).chain();
            side.shown(answer.clone(), LEFT + after, false).unwrap();
            assert_eq!(side.held(), if taken { &answer } else { &held }, "{past}, {after}");
            let saved = own.events.len() - past;
            assert!(taken || side.beside().all(|c| c.len() <= saved + MAX_KEPT_EVENTS), "{past}, {after}: counted from the parting");
        }
    }
}

/// "The 64 are counted from where it leaves that chain as the side held it when it left it": the
/// events a device wrote that the side was not shown are among them, and its answer.
#[test]
fn an_answer_over_events_the_side_was_not_shown_is_taken_where_it_is_the_64th_and_not_the_65th() {
    for (more, taken) in [(63, true), (64, false)] {
        let (mut side, own, held, mut d, mut n) = left_at(100);
        let answer = own.longer(more, &mut d).rotated(Made::BesideDevice, &mut n).chain();
        side.shown(answer.clone(), LEFT + DAY, false).unwrap();
        assert_eq!(side.held(), if taken { &answer } else { &held }, "{more}");
        assert!(taken || side.beside().eq([&beginning(&answer, own.events.len() + MAX_KEPT_EVENTS)]));
        // Of a device the side admits it is taken wherever it ends.
        side.shown(answer.clone(), LEFT + 2 * DAY, true).unwrap();
        assert_eq!(side.held(), &answer, "{more}");
    }
}

/// Where the 64 are counted from "nothing shown since moves": 64 at a time or whole, an initiator
/// not admitted has 64 events kept past what the side held, across a restart too; a device the side
/// admits has every one kept and moves the count no more; and the answer over the end the side held
/// is then taken.
#[test]
fn nothing_shown_since_moves_where_the_64_of_a_left_chain_are_counted_from() {
    let (mut side, own, held, mut d, mut n) = left_at(100);
    let end = own.events.len();
    let long = own.longer(300, &mut d);
    let theirs = long.chain();
    let other = own.longer(200, &mut d).chain();
    for ends in [&[end + 64, end + 128, end + 192, end + 300][..], &[end + 300, end + 300]] {
        for &e in ends {
            assert_eq!(side.shown(beginning(&theirs, e), LEFT + DAY, false), Ok(Shown::KeptBeside));
            assert!(side.beside().eq([&beginning(&theirs, end + MAX_KEPT_EVENTS)]));
            assert_eq!(held_to(&side), end);
            side = restarted(&side, LEFT + DAY);
        }
    }
    assert_eq!(side.shown(beginning(&theirs, end + 150), LEFT + 2 * DAY, true), Ok(Shown::KeptBeside));
    assert_eq!(side.shown(theirs.clone(), LEFT + 2 * DAY, false), Ok(Shown::KeptBeside));
    assert!(side.beside().eq([&beginning(&theirs, end + 150)]));
    assert_eq!(held_to(&side), end);
    // Another chain past the end the side held is counted from there too. It is weighed as shown, and
    // the chain held stands over it and it is not the one left, so it is then counted again: the 64
    // from the parting are events of the chain left, and the two are one chain kept.
    assert_eq!(side.counted_from(&other), end);
    assert_eq!(side.shown(other, LEFT + 2 * DAY, false), Ok(Shown::KeptBeside));
    assert!(side.beside().eq([&beginning(&theirs, end + 150)]));
    assert_eq!((side.held(), held_to(&side)), (&held, end));
    let answer = own.rotated(Made::BesideDevice, &mut n).chain();
    assert_eq!(side.shown(answer.clone(), LEFT + 3 * DAY, false), Ok(Shown::Replaced));
    assert_eq!(side.held(), &answer);
}

/// "As the side held it when it left it": where the chain a side leaves is a beginning of one it
/// keeps already, with a rotation over its end and events past that an initiator not admitted
/// showed, the one chain then kept is marked with the length of the chain left.
#[test]
fn a_left_chain_that_is_a_beginning_of_a_kept_one_is_marked_with_its_own_length() {
    let (saved, mut n) = saved();
    let mut d = Draw(1081);
    let own = saved.longer(100, &mut d);
    let end = own.events.len();
    let mut side = side(&own, T0);
    let t = saved.rotated(Made::Alone, &mut n).chain();
    side.shown(t.clone(), T0, true).unwrap();
    let past = own.rotated(Made::Alone, &mut n).longer(200, &mut d).chain();
    assert_eq!(side.shown(past.clone(), T0 + DAY, false), Ok(Shown::Holding));
    side.at(LEFT);
    assert_eq!(side.held(), &t);
    for _ in 0..2 {
        assert!(side.beside().eq([&beginning(&past, end + MAX_KEPT_EVENTS)]));
        assert_eq!(held_to(&side), end);
        side.shown(past.clone(), LEFT + DAY, false).unwrap();
    }
    let answer = own.rotated(Made::BesideDevice, &mut n).chain();
    assert_eq!(side.shown(answer.clone(), LEFT + DAY, false), Ok(Shown::Replaced));
    assert_eq!(side.held(), &answer);
}

/// The chain left is one "the side left at a recovery less than 30 days ago and keeps": of one it
/// no longer keeps the 64 are counted from the parting.
#[test]
fn a_left_chain_the_side_no_longer_keeps_is_counted_from_the_parting() {
    let (saved, mut n) = saved();
    let mut d = Draw(1082);
    // Authorities added one at a time, and after each a rotation under the one just added: each
    // stands over every one after it.
    let mut more = saved.clone();
    let mut rungs: Vec<Written> = Vec::new();
    for _ in 0..=MAX_KEPT_CHAINS {
        more = more.added(&mut n);
        let by = authority(n, false);
        n += 1;
        let device = n;
        rungs.push(more.rotated_under(Made::Alone, &mut n, vec![device], [device; 32], &by));
    }
    rungs.reverse();
    let mut side = side(&saved, T0);
    for (i, r) in rungs[..MAX_KEPT_CHAINS].iter().enumerate() {
        side.shown(r.chain(), shown_at(i as u64), true).unwrap();
    }
    side.at(LEFT + DAY);
    // The last of them, 100 events on, is left for a recovery made alone over its rotation.
    let base = &rungs[MAX_KEPT_CHAINS - 1];
    assert_eq!(side.held(), &base.chain());
    let own = base.longer(100, &mut d);
    let end = own.events.len();
    assert_eq!(side.shown(own.chain(), LEFT + DAY, true), Ok(Shown::Extended));
    let t = base.rotated(Made::Alone, &mut n).chain();
    assert_eq!(side.shown(t.clone(), LEFT + DAY, true), Ok(Shown::Holding));
    let left = LEFT + DAY + HOLD;
    side.at(left);
    assert_eq!((side.held(), side.beside().len(), side.not_kept()), (&t, MAX_KEPT_CHAINS, 0));
    let answer = own.rotated(Made::BesideDevice, &mut n).chain();
    assert_eq!(side.counted_from(&answer), end);
    let mut keeps = side.clone();
    assert_eq!(keeps.shown(answer.clone(), left + DAY, false), Ok(Shown::Replaced));
    // One more it never drops: of the chains it left, all in those days, the last left goes.
    assert_eq!(side.shown(rungs[MAX_KEPT_CHAINS].chain(), left, true), Ok(Shown::Holding));
    assert!(!side.beside().any(|c| is_prefix(&own.chain(), c)));
    assert_eq!(side.counted_from(&answer), base.events.len());
    side.shown(answer.clone(), left + DAY, false).unwrap();
    assert_eq!(side.held(), &t);
    assert!(side.beside().all(|c| parting(c, &answer) <= base.events.len() + MAX_KEPT_EVENTS));
}

/// A chain left by a move at no recovery is none the side left at one: it is counted from the
/// parting.
#[test]
fn a_chain_left_at_no_recovery_is_counted_from_the_parting() {
    let (saved, mut n) = saved();
    let mut d = Draw(1083);
    // A count event sets no root, so the root in force is the saved chain's.
    let own = (0..100).fold(saved.admitted(&mut n), |w, _| Grown::count(&w));
    let stem = rebuild(&own.events[..saved.events.len() + 1]);
    let mut side = side(&own, T0);
    assert_eq!(side.shown(stem.rotated(Made::BesideDevice, &mut n).chain(), T0, true), Ok(Shown::Replaced));
    assert_eq!(side.beside.iter().map(|k| k.left).collect::<Vec<_>>(), [None]);
    let past = own.longer(1, &mut d).chain();
    assert_eq!(side.counted_from(&past), stem.events.len());
    side.shown(past, T0 + DAY, false).unwrap();
    assert!(side.beside().eq([&beginning(&own.chain(), stem.events.len() + MAX_KEPT_EVENTS)]));
}

/// The rule names no person's chain: the one a side left for an answer is heard by the same count,
/// and the side stays with the answer, whose backing it honoured.
#[test]
fn a_chain_left_for_an_answer_is_heard_by_the_same_count_and_the_side_stays() {
    let (saved, mut n) = saved();
    let mut d = Draw(1084);
    let mut side = side(&saved, T0);
    let t = saved.rotated(Made::Alone, &mut n);
    side.shown(t.chain(), T0, true).unwrap();
    side.at(LEFT);
    let long = t.longer(100, &mut d);
    assert_eq!(side.shown(long.chain(), LEFT, true), Ok(Shown::Extended));
    let answer = saved.rotated(Made::BesideDevice, &mut n).chain();
    assert_eq!(side.shown(answer.clone(), LEFT + DAY, true), Ok(Shown::Replaced));
    let back = long.longer(40, &mut d).rotated(Made::BesideDevice, &mut n).chain();
    assert_eq!(side.shown(back.clone(), LEFT + 2 * DAY, false), Ok(Shown::LeftEqual));
    assert!(side.beside().eq([&back]));
    side.at(LEFT + 60 * DAY);
    assert_eq!(side.held(), &answer);
}

/// A chain left more than once, or made one with another, is marked with the later leaving and the
/// most the side held of it; and once counted again with no more than the events kept.
#[test]
fn a_mark_keeps_the_later_leaving_and_the_most_held_and_no_more_than_is_kept() {
    let (a, b) = (Left { on: 5, nth: 2, held_to: 90 }, Left { on: 5, nth: 3, held_to: 70 });
    let both = Some(Left { on: 5, nth: 3, held_to: 90 });
    assert_eq!((Left::of_both(Some(a), Some(b)), Left::of_both(Some(b), Some(a))), (both, both));
    assert_eq!((Left::of_both(Some(a), None), Left::of_both(None, Some(a)), Left::of_both(None, None)), (Some(a), Some(a), None));
    let (mut side, own, _, _, _) = left_at(100);
    side.at(LEFT + ANSWER - 1);
    assert_eq!(held_to(&side), own.events.len());
    side.at(LEFT + ANSWER);
    assert_eq!(held_to(&side), own.events.len() - 100 + MAX_KEPT_EVENTS);
}

/// What a side writes carries how much it held of each chain it left, and a number past the end of
/// the chain is not one a side writes.
#[test]
fn what_a_side_held_of_a_chain_it_left_reads_back_and_is_refused_past_the_chains_end() {
    let (side, own, t, mut d, _) = left_at(100);
    let after = restarted(&side, 0);
    assert_eq!((held_to(&after), after.written()), (own.events.len(), side.written()));
    let read = |s: &Holder| Holder::read_back(&s.written(), s.held().clone(), s.beside().cloned().collect(), 0).map(|_| ());
    let mut past = side.clone();
    past.beside[0].left.as_mut().unwrap().held_to += 1;
    assert_eq!(read(&past), Err(NotReadBack::NotWhole));
    // The same of the mark of a chain it holds again.
    let mut again = side.clone();
    again.act(own.longer(1, &mut d).chain());
    assert_eq!(again.held_left.values().map(|l| l.held_to).collect::<Vec<_>>(), [own.events.len()]);
    assert!(again.beside().eq([&t]));
    assert_eq!(read(&again), Ok(()));
    again.held_left.values_mut().for_each(|l| l.held_to += 1);
    assert_eq!(read(&again), Err(NotReadBack::NotWhole));
}

#[test]
fn a_long_log_draws_again_where_a_rotation_is_refused() {
    for seed in [75, 108] {
        assert!(!long_log(seed).is_empty());
    }
}

// ── A side that counts again beside one that keeps every event ───────────────

/// A chain grown an event at a time, each checked once: what is written, the state its writer holds
/// at the last of it, which carries that event alone, and what a holder takes.
#[derive(Clone)]
struct Grown {
    events: Vec<Event>,
    tip: Written,
    c: Chain,
}

impl Grown {
    fn new(w: Written) -> Self {
        let c = w.chain();
        Self { events: w.events.clone(), tip: Self::tip(w), c }
    }

    fn tip(mut w: Written) -> Written {
        w.events.drain(..w.events.len() - 1);
        w
    }

    /// The first `cut` events of it, and the state its writer held there.
    fn cut(&self, cut: usize) -> Self {
        Self { events: self.events[..cut].to_vec(), tip: Self::tip(rebuild(&self.events[..cut])), c: beginning(&self.c, cut) }
    }

    /// It with the event `w` adds, or none where a holder refuses that or reads nothing here.
    fn then(mut self, w: Written) -> Option<Self> {
        if self.c.behind().is_some() {
            return None;
        }
        let e = w.events.last().unwrap();
        match check_as(self.c.taken.last().unwrap(), e, Pair::Assume).ok()? {
            Verdict::Valid(s) => self.c.taken.push(s),
            Verdict::Behind(m) => self.c.marked = Some(m),
            Verdict::NotRead(_) => return None,
        }
        self.events.push(e.clone());
        self.tip = Self::tip(w);
        Some(self)
    }

    /// The writer's chain with a count event: it sets no root.
    fn count(w: &Written) -> Written {
        let mut w = w.clone();
        let counts = if w.last().counts == Counts::ONE { Counts::TWO } else { Counts::ONE };
        let c = Covered { counts, ..w.next(Kind::Count) };
        let sigs = w.device_signatures(&c, &w.salt, usize::from(w.last().counts.count));
        w.events.push(Event::new(c, sigs, vec![], Devices::RootAlone));
        w
    }

    /// It with a run of `len` events that are no recovery rotation: each sets a root, none does, or
    /// a mixture, as `kind` says, with an authority added now and then.
    fn run(self, len: usize, kind: usize, d: &mut Draw, n: &mut u8) -> Option<Self> {
        let mut g = self;
        for _ in 0..len {
            let w = match (kind, d.below(12)) {
                (_, 0) if *n < 200 => g.tip.added(n),
                (0, _) | (2, 1..=5) => g.tip.longer(1, d),
                _ if g.tip.devices.len() > 1 => Self::count(&g.tip),
                _ => g.tip.longer(1, d),
            };
            g = g.then(w)?;
        }
        Some(g)
    }

    /// It with a recovery rotation by a drawn authority of those it commits, naming two devices and
    /// committing a drawn half of the others.
    fn recovered(self, d: &mut Draw, n: &mut u8) -> Option<Self> {
        let by = self.tip.authorities[d.below(self.tip.authorities.len())].clone();
        let made = [Made::Alone, Made::BesideDevice, Made::BesideDevice, Made::Alone, Made::Alone, Made::NotKnown(255)][d.below(6)];
        // The 200th is the authority every inception commits.
        let new = n.checked_add(3 + u8::from(*n == 197))?;
        *n = new - 1;
        let mut devices = vec![new - 2, new - 1];
        devices.sort_by_key(|&k| device_key(k));
        let others: Vec<Authority> = self.tip.authorities.iter().filter(|a| a.leaf() != by.leaf() && d.below(2) == 0).cloned().collect();
        let w = self.tip.drawn_under(made, n, devices, [new; 32], &by, &others).ok()?;
        self.then(w)
    }
}

/// How far past where it parts a chain of [`twin_log`] goes on before its rotation: short, long,
/// and about the 64th event.
const RUNS: [usize; 12] = [0, 0, 1, 2, 5, 30, 62, 63, 64, 65, 80, 100];

/// The chains of a log for the twin: a stem, and chains that part from those before them early,
/// late, anywhere and about the 64th event past an earlier parting, each a run of events, most with
/// a recovery rotation after it and some with a second. One log in four is of more chains than a
/// side keeps, most of them short.
fn twin_log(seed: u64) -> Vec<Chain> {
    let mut d = Draw(seed ^ 0x7e19);
    let mut n = 0u8;
    let saved = Written::inception(&mut d, &mut n).rotated(Made::BesideDevice, &mut n).added(&mut n).admitted(&mut n);
    let (len, kind) = ([0, 3, 70][d.below(3)], d.below(3));
    let stem = Grown::new(saved).run(len, kind, &mut d, &mut n).expect("a stem is taken");
    let mut all = vec![stem];
    // Where each parts from the one it grew from.
    let mut parted = vec![4];
    let many = seed % 4 == 3;
    while all.len() < if many { 40 } else { 14 } && n < 240 {
        let i = d.below(all.len());
        let from = &all[i];
        let len = from.c.taken.len();
        let cut = match d.below(6) {
            0 => 1 + d.below(len.min(6)),
            1 | 2 => len - d.below(len.min(4)),
            3 => (parted[i] + 62 + d.below(6)).min(len),
            4 => (parted[i] + 1 + d.below(3)).min(len),
            _ => 1 + d.below(len),
        };
        let next = (|| {
            let runs = if many && d.below(4) != 0 { 5 } else { RUNS.len() };
            let g = from.cut(cut).run(RUNS[d.below(runs)], d.below(3), &mut d, &mut n)?;
            let g = match d.below(8) {
                0 => g,
                1 => {
                    let w = g.tip.grown(&mut d, &mut n);
                    g.then(w)?
                }
                _ => g.recovered(&mut d, &mut n)?,
            };
            if g.c.behind().is_some() {
                return Some(g);
            }
            let g = g.run([0, 0, 3, 70][d.below(if many { 3 } else { 4 })], d.below(3), &mut d, &mut n)?;
            if d.below(4) == 0 { g.recovered(&mut d, &mut n) } else { Some(g) }
        })();
        if let Some(g) = next.filter(|g| g.c.len() > cut) {
            all.push(g);
            parted.push(cut);
        }
    }
    all.into_iter().map(|g| g.c).collect()
}

/// The chains of a log for the twin of sides that keep `most` events where one of [`twin_log`]
/// keeps 64: as many partings and rotations within reach of the last event kept, in short chains.
/// Each grows from a drawn event of one before it by as many as four times `most` events, drawn
/// with the log's or the chain's own share of rotations and of authorities added.
fn short_log(seed: u64, most: usize) -> Vec<Chain> {
    let mut d = Draw(seed ^ 0x5407);
    let mut n = 0u8;
    let saved = Written::inception(&mut d, &mut n).added(&mut n).added(&mut n).admitted(&mut n);
    let stem = 1 + d.below(3 * most);
    let mut all = vec![Grown::new(saved).run(stem, 2, &mut d, &mut n).expect("a stem is taken")];
    while all.len() < 30 && n < 235 {
        let from = &all[d.below(all.len())];
        let cut = 1 + d.below(from.c.taken.len());
        let (rotations, additions) = ([0, 5, 15, 30][d.below(4)], [0, 10, 30][d.below(3)]);
        let mut g = from.cut(cut);
        for _ in 0..(1 + d.below(4 * most)) {
            // As in a rotation, the 200th is made already.
            n += u8::from(n == 199);
            let drawn = d.below(100);
            let next = if n >= 235 {
                None
            } else if drawn < rotations {
                g.clone().recovered(&mut d, &mut n)
            } else if drawn < rotations + additions {
                let w = g.tip.added(&mut n);
                g.clone().then(w)
            } else {
                g.clone().run(1, 1 + d.below(2), &mut d, &mut n)
            };
            match next {
                Some(next) => g = next,
                None => break,
            }
        }
        if g.c.len() > cut {
            all.push(g);
        }
    }
    all.into_iter().map(|g| g.c).collect()
}

/// One thing that happens to both sides, at an instant.
#[derive(Clone, Copy, Debug)]
enum Step {
    /// The first events of a chain of the log are shown, by an admitted device or not.
    Shown { chain: usize, events: usize, admitted: bool },
    /// The clock is read.
    Read,
    /// The side ends and begins again from what it wrote.
    Restarted,
}

/// The steps of a history over `chains`: the instants of shows, those seven and 30 days after them
/// and after one another, each a second early, on it and a second late, and drawn days.
fn history(chains: &[Chain], d: &mut Draw) -> Vec<(u64, Step)> {
    let mut steps = Vec::new();
    let (mut t, mut ends) = (T0, BTreeSet::from([T0 + ANSWER]));
    for _ in 0..(12 + d.below(24) + if chains.len() > MAX_KEPT_CHAINS { 24 } else { 0 }) {
        t = match d.below(8) {
            0..=2 => t,
            3 => t + d.below(4) as u64 * DAY,
            4 => t + d.below(30) as u64 * DAY + d.below(3) as u64,
            _ => {
                let next: Vec<u64> = ends.iter().copied().filter(|&e| e > t + 1).take(4).collect();
                next.get(d.below(4)).map_or(t + DAY, |e| e - 1 + d.below(3) as u64)
            }
        };
        let step = match d.below(10) {
            0 => Step::Restarted,
            1 | 2 => Step::Read,
            _ => {
                let chain = d.below(chains.len());
                let whole = chains[chain].len();
                let events = if d.below(4) == 0 { 1 + d.below(whole) } else { whole };
                ends.extend([t + HOLD, t + ANSWER, t + HOLD + ANSWER]);
                Step::Shown { chain, events, admitted: d.below(4) != 0 }
            }
        };
        steps.push((t, step));
    }
    steps.push((t + HOLD, Step::Read));
    steps.push((t + HOLD + ANSWER, Step::Read));
    steps
}

/// What the histories of a twin held.
#[derive(Default, Debug)]
struct Tally {
    shows: usize,
    not_admitted: usize,
    restarts: usize,
    moves: usize,
    holding: usize,
    counted: usize,
    above: usize,
    at_the_bound: usize,
    /// Answers compared, and those of them that differ in what is kept and in nothing held.
    answers: usize,
    kept_apart: usize,
    /// Shows answered apart in what is kept, and in nothing taken or held.
    shown_apart: usize,
    /// Shows by an initiator not admitted of a chain that follows one the side left at a recovery past
    /// the last event it would keep from the parting, and goes on from there.
    past_the_parting: usize,
}

/// Each rotation `side` is holding through its days, and when it was first shown.
fn holds(side: &Holder) -> BTreeMap<[u8; 32], u64> {
    let first = |c: &Chain| rotations(c, parting(c, side.held())).next().map(|(_, d)| d);
    side.beside().filter_map(|c| Some((first(c)?, side.holding(c)?))).collect()
}

/// `steps` taken by a side that counts chains again and by one that keeps every event: none where
/// they decide alike at every step and the first keeps no more than the rule says, or the step and
/// what differs.
fn differs(chains: &[Chain], most: usize, steps: &[(u64, Step)], tally: &mut Tally) -> Option<(usize, String)> {
    let mut side = Holder::new(chains[0].clone(), T0);
    side.most_events = most;
    let mut every = side.clone();
    every.keeps_every_event = true;
    // Each chain as it was shown.
    let mut shown: Vec<Chain> = vec![chains[0].clone()];
    let mut moved = 0;
    for (i, &(t, step)) in steps.iter().enumerate() {
        let not = |what: String| Some((i, what));
        match step {
            Step::Read => {
                side.at(t);
                every.at(t);
            }
            Step::Restarted => {
                for s in [&mut side, &mut every] {
                    s.at(t);
                    let mut after = restarted(s, t);
                    (after.moves, after.keeps_every_event, after.most_events) = (s.moves.clone(), s.keeps_every_event, most);
                    *s = after;
                }
                tally.restarts += 1;
            }
            Step::Shown { chain, events, admitted } => {
                let c = if events == chains[chain].len() { chains[chain].clone() } else { beginning(&chains[chain], events) };
                side.at(t);
                every.at(t);
                let (from, p) = (left_past_the_parting(&side, &c), parting(&c, side.held()));
                if side.counted_from(&c) != from || every.counted_from(&c) != left_past_the_parting(&every, &c) {
                    return not(format!("where the events of the chain shown are counted from: {} and not {from}, or at the other side", side.counted_from(&c)));
                }
                let was = if admitted { c.clone() } else { beginning(&c, from + most) };
                tally.past_the_parting += usize::from(!admitted && from >= p + most && c.len() > from);
                if !shown.iter().any(|s| s.len() == was.len() && last(s) == last(&was)) {
                    shown.push(was);
                }
                let (a, b) = (side.shown(c.clone(), t, admitted), every.shown(c, t, admitted));
                // Two chains of which one side keeps the same are one chain there and two at the
                // other, which so reaches the bound first and may say it dropped what the first keeps.
                let kept = |s: &Result<Shown, Unsettled>| matches!(s, Ok(Shown::KeptBeside | Shown::LeftEqual | Shown::Behind(_)));
                let not = |s: &Result<Shown, Unsettled>| *s == Ok(Shown::NotKept);
                if a != b && !(kept(&a) && not(&b) || not(&a) && kept(&b)) {
                    return Some((i, format!("shown: {a:?} and {b:?}")));
                }
                tally.shown_apart += usize::from(a != b);
                tally.shows += 1;
                tally.not_admitted += usize::from(!admitted);
            }
        }
        if last(side.held()) != last(every.held()) {
            return not("the chain held".into());
        }
        if !at_rest(&side) || !at_rest(&every) {
            return not("a move the rule still gives".into());
        }
        // Each instant a side moved at, from what and to what.
        let moves = |s: &Holder| s.moves[moved..].iter().map(|(t, from, to)| (*t, last(from), last(to))).collect::<Vec<_>>();
        if moves(&side) != moves(&every) {
            return not("the moves".into());
        }
        moved = side.moves.len();
        if side.roots != every.roots {
            return not("the roots in reach".into());
        }
        let holding = holds(&side);
        if holding != holds(&every) {
            return not("the rotations held and their days".into());
        }
        for (k, c) in shown.iter().enumerate() {
            let (a, b) = (side.answer(c), every.answer(c));
            // Of a chain it neither holds nor is holding, an answer says whether it is kept, which is
            // what the two sides are to differ in.
            let kept = |a: &Answer| matches!(a, Answer::Kept | Answer::Behind(_));
            if a != b && !(kept(&a) && b == Answer::NotKept || a == Answer::NotKept && kept(&b)) {
                return not(format!("the answer for the chain shown {k}th: {a:?} and {b:?}"));
            }
            tally.answers += 1;
            tally.kept_apart += usize::from(a != b);
        }
        // What is kept, read from the chain it was kept of.
        if side.beside().len() > MAX_KEPT_CHAINS {
            return not("more chains than the bound".into());
        }
        for k in &side.beside {
            // After two are made one the first found may be another than the one counted: what is read
            // of it then can pass over a chain here, and never fails one that is counted right.
            let of = shown.iter().find(|c| k.is_in(c)).unwrap_or(&k.chain);
            let p = parting(of, side.held());
            let under = settle(of, side.held()) == Ok(Settled::Second);
            let honoured = rotations(of, p).next().is_some_and(|(j, _)| side.honours(of, j));
            let left = left_on(k).is_some_and(|t| side.now - t < ANSWER);
            let row = k.chain.len() - parting(&k.chain, side.held());
            if under && !honoured && !left && row > most {
                return not(format!("{row} events kept of a chain stood over"));
            }
            tally.above += usize::from(k.above.is_some());
            tally.counted += usize::from(under && !honoured && !left);
        }
        tally.holding += holding.len();
        tally.at_the_bound += usize::from(every.beside().len() == MAX_KEPT_CHAINS);
    }
    tally.moves += side.moves.len();
    None
}

/// The same, a panic in either side among what differs.
fn differs_or_panics(chains: &[Chain], most: usize, steps: &[(u64, Step)], tally: &mut Tally) -> Option<(usize, String)> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| differs(chains, most, steps, tally))).unwrap_or_else(|p| {
        let what = p.downcast_ref::<String>().cloned().or_else(|| p.downcast_ref::<&str>().map(|s| (*s).to_string()));
        Some((steps.len(), format!("a panic: {}", what.unwrap_or_default())))
    })
}

/// `steps` with every step taken out that the difference does not need.
fn least(chains: &[Chain], most: usize, mut steps: Vec<(u64, Step)>) -> Vec<(u64, Step)> {
    let mut i = 0;
    while i < steps.len() {
        let mut fewer = steps.clone();
        fewer.remove(i);
        if differs_or_panics(chains, most, &fewer, &mut Tally::default()).is_some() {
            steps = fewer;
            i = 0;
        } else {
            i += 1;
        }
    }
    steps
}

/// How many histories the twin runs over, where `KOTTON_KEL_TWINS` does not say, and how many of
/// one log.
const TWINS: u64 = 500;
const OF_ONE_LOG: u64 = 25;

/// Every history of a twin over the logs `log_of` gives, each with how many events its sides keep.
fn twins(name: &str, log_of: impl Fn(u64) -> (Vec<Chain>, usize) + Sync) {
    let logs = how_many("KOTTON_KEL_TWINS", TWINS).div_ceil(OF_ONE_LOG);
    let next = std::sync::atomic::AtomicU64::new(0);
    let found = std::sync::Mutex::new((Tally::default(), Vec::new()));
    std::thread::scope(|s| {
        for _ in 0..std::thread::available_parallelism().map_or(1, usize::from) {
            s.spawn(|| loop {
                let log = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if log >= logs {
                    break;
                }
                let (chains, most) = log_of(log);
                let (mut tally, mut different) = (Tally::default(), Vec::new());
                for h in 0..OF_ONE_LOG {
                    let steps = history(&chains, &mut Draw((log << 8) ^ h ^ 0x4157));
                    if let Some((at, what)) = differs_or_panics(&chains, most, &steps, &mut tally) {
                        different.push((log, h, at, what, steps));
                    }
                }
                let mut all = found.lock().unwrap();
                let t = &mut all.0;
                t.shows += tally.shows;
                t.not_admitted += tally.not_admitted;
                t.restarts += tally.restarts;
                t.moves += tally.moves;
                t.holding += tally.holding;
                t.counted += tally.counted;
                t.above += tally.above;
                t.at_the_bound += tally.at_the_bound;
                t.answers += tally.answers;
                t.kept_apart += tally.kept_apart;
                t.shown_apart += tally.shown_apart;
                t.past_the_parting += tally.past_the_parting;
                all.1.extend(different);
            });
        }
    });
    let (tally, mut different) = found.into_inner().unwrap();
    eprintln!("{name}: {} histories over {logs} logs; {tally:?}; {} differ", logs * OF_ONE_LOG, different.len());
    different.sort_by_key(|d| (d.0, d.1));
    for (log, h, at, what, _) in &different {
        eprintln!("log {log}, history {h}, step {at}: {what}");
    }
    if let Some((log, h, _, _, steps)) = different.into_iter().next() {
        let (chains, most) = log_of(log);
        let steps = least(&chains, most, steps);
        panic!("log {log}, history {h}: {:?} at {steps:#?}", differs_or_panics(&chains, most, &steps, &mut Tally::default()));
    }
    assert!(tally.moves > 0 && tally.holding > 0 && tally.counted > 0 && tally.above > 0 && tally.restarts > 0 && tally.not_admitted > 0 && tally.past_the_parting > 0);
}

/// Over generated histories, a side that counts chains again and one that keeps every event it is
/// shown hold the same chain, make the same moves at the same instants, have the same roots in
/// reach, hold the same rotations to the same days and answer the same of what they hold; they
/// differ in whether they keep a chain beside, which is counted. After every step the rule gives
/// neither a move. The first keeps no more than 16 chains, and 64 events of each it counts again.
/// Each counts the 64 of what is shown it from where the moves it made say it should.
#[test]
fn a_side_that_counts_again_decides_as_one_that_keeps_every_event() {
    twins("a_side_that_counts_again...", |log| (twin_log(log), MAX_KEPT_EVENTS));
}

/// The same of sides that keep three events or five where the rule keeps 64, over short chains of
/// many rotations.
#[test]
fn a_side_that_counts_again_by_a_smaller_number_decides_as_one_that_keeps_every_event() {
    twins("a_side_that_counts_again_by_a_smaller_number...", |log| {
        let most = [3, 5][(log % 2) as usize];
        (short_log(log, most), most)
    });
}

// ── Where a side's moves end ─────────────────────────────────────────────────

/// Whether the rule gives the side no move from the chain it holds.
fn at_rest(side: &Holder) -> bool {
    side.by_the_order().or_else(|| side.between_equals()).is_none()
}

/// Four chains over one beginning, of which the order stands the first over the second and the
/// fourth over the third and leaves each other pair equal.
struct Four {
    /// The beginning: it commits the words, then adds one authority, then a second.
    base: Written,
    /// A recovery made alone with the words, over the end of the beginning.
    words: Chain,
    /// One made beside a device by an authority added where it parts, 100 events on.
    long: Chain,
    /// One made beside a device by the second authority the beginning adds.
    beside: Chain,
    /// One made alone by the first, that parts before the second is added.
    first: Chain,
    /// The beginning to where it has added both.
    both: Written,
    /// The words, and the second authority the beginning adds.
    by_words: Authority,
    by_both: Authority,
    n: u8,
}

fn four() -> Four {
    let (mut n, mut d) = (0u8, Draw(12));
    let start = Written::inception(&mut Draw(1), &mut n).admitted(&mut n);
    let by_words = start.authorities[0].clone();
    let one = start.added(&mut n);
    let of_one = authority(n, false);
    let both = one.added(&mut n);
    let by_both = authority(n, false);
    let base = Grown::count(&both);
    let words = recovery(&base, Made::Alone, &by_words, &mut n);
    let long = start.by_one_added(100, Made::BesideDevice, &mut d, &mut n).chain();
    let beside = recovery(&both.longer(1, &mut d), Made::BesideDevice, &by_both, &mut n);
    let first = recovery(&one.longer(1, &mut d), Made::Alone, &of_one, &mut n);
    let order = |a: &Chain, b: &Chain| settle(a, b).unwrap();
    assert_eq!((order(&words, &long), order(&first, &beside)), (Settled::First, Settled::First));
    for (a, b) in [(&words, &beside), (&words, &first), (&long, &beside), (&long, &first)] {
        assert_eq!(order(a, b), Settled::Neither);
    }
    Four { base, words, long, beside, first, both, by_words, by_both, n }
}

/// `w` with a recovery rotation by `by` that names one new device.
fn recovery(w: &Written, made: Made, by: &Authority, n: &mut u8) -> Chain {
    *n += 1;
    let device = *n;
    w.rotated_under(made, n, vec![device], [device; 32], by).chain()
}

/// The side by the rule and one that keeps every event, each having taken `w` whole at [`T0`].
fn both_sides(c: &Chain) -> [Holder; 2] {
    let side = Holder::new(c.clone(), T0);
    let mut every = side.clone();
    every.keeps_every_event = true;
    [side, every]
}

/// "When a side is shown a chain, and when a period of its own ends, it makes the moves this rule
/// gives, one after another, and stops where the rule gives none": the side takes the answer made
/// beside a device, and when the days of the rotation that stands over it end it acts on that one
/// and rests there, though it keeps an equal of it whose backing it honours, since it keeps the
/// rotation that stands over that equal.
#[test]
fn a_side_stops_where_the_rule_gives_no_move() {
    let f = four();
    for shows in [[&f.long, &f.beside, &f.first], [&f.long, &f.first, &f.beside]] {
        for mut side in both_sides(&f.base.chain()) {
            assert_eq!(side.shown(f.words.clone(), T0, true), Ok(Shown::Holding));
            for c in shows {
                side.shown(c.clone(), T0 + 8 * DAY, true).unwrap();
                assert!(at_rest(&side));
            }
            assert_eq!(side.held(), &f.beside, "the answer, while the rotation over it is held through its days");
            side.at(T0 + 15 * DAY - 1);
            assert_eq!(side.held(), &f.beside);
            side.at(T0 + 15 * DAY);
            assert_eq!(side.held(), &f.first, "the rotation that stands over it");
            assert!(at_rest(&side));
            side.at(T0 + 400 * DAY);
            assert_eq!(side.held(), &f.first);
        }
    }
    let chains = [f.base.chain(), f.words, f.long, f.beside, f.first];
    let shown = |chain: usize| Step::Shown { chain, events: chains[chain].len(), admitted: true };
    let day = |d: u64| T0 + d * DAY;
    let steps = [(day(0), shown(1)), (day(8), shown(2)), (day(8), shown(3)), (day(8), shown(4)), (day(15), Step::Read)];
    assert_eq!(differs_or_panics(&chains, MAX_KEPT_EVENTS, &steps, &mut Tally::default()), None);
}

/// A chain the held one stands over is kept whole while its backing is honoured, through a move to
/// a chain the order leaves equal to it. The side makes no move to it: it keeps, with every event
/// beneath it, a rotation shown it seven days before that stands over it.
#[test]
fn a_chain_stood_over_and_honoured_is_whole_when_the_side_moves_to_an_equal_of_it() {
    let f = four();
    for mut side in both_sides(&f.base.chain()) {
        side.shown(f.words.clone(), T0, true).unwrap();
        assert_eq!(side.shown(f.long.clone(), T0 + 8 * DAY, true), Ok(Shown::KeptBeside), "the held chain stands over it");
        assert_eq!(side.shown(f.beside.clone(), T0 + 8 * DAY, true), Ok(Shown::Replaced));
        assert_eq!(side.shown(f.first.clone(), T0 + 8 * DAY, true), Ok(Shown::Holding));
        side.at(T0 + 15 * DAY);
        assert_eq!(side.moves.last().map(|(t, from, to)| (*t, from, to)), Some((T0 + 15 * DAY, &f.beside, &f.first)));
        assert_eq!(side.held(), &f.first);
        assert!(side.beside().any(|c| c == &f.long), "whole");
        let k = side.beside.iter().find(|k| k.chain == f.long).unwrap();
        assert!(side.honours_kept(k) && side.stands(k) == Settled::Neither);
        assert!(at_rest(&side));
    }
}

/// A side leaves a rotation it acted on for an equal whose backing it honours where it "keeps,
/// with every event beneath it, no rotation first shown it seven days ago or more that stands over
/// that equal".
#[test]
fn an_equal_another_rotation_stands_over_is_not_taken() {
    let mut f = four();
    // An answer by an authority the event where it parts from each had committed.
    let answer = recovery(&f.both.longer(1, &mut Draw(13)), Made::BesideDevice, &f.by_words, &mut f.n);
    assert_eq!(settle(&answer, &f.first), Ok(Settled::Neither));
    for mut side in both_sides(&f.base.chain()) {
        side.shown(f.words.clone(), T0, true).unwrap();
        side.shown(f.first.clone(), T0 + 2 * DAY, true).unwrap();
        side.at(T0 + 9 * DAY - 1);
        assert_eq!(side.held(), &f.words, "the one it was first shown");
        // A second before the seven days of the rotation over it end, the equal is taken.
        let mut before = side.clone();
        assert_eq!(before.shown(f.beside.clone(), T0 + 9 * DAY - 1, true), Ok(Shown::Replaced));
        assert_eq!(before.held(), &f.beside);
        // From then on the side keeps the rotation it holds.
        let moved = side.moves.len();
        assert_eq!(side.shown(f.beside.clone(), T0 + 9 * DAY, true), Ok(Shown::LeftEqual));
        assert_eq!((side.held(), side.moves.len()), (&f.words, moved));
        assert!(at_rest(&side));
        assert_eq!(side.shown(answer.clone(), T0 + 9 * DAY + 60, true), Ok(Shown::Replaced));
        assert_eq!(side.held(), &answer);
        assert!(at_rest(&side));
    }
}

/// What a side drops "is to it not shown": where the bound drops the rotation that stood over an
/// equal whose backing it honours, the rule then gives the move, and the side makes it at that
/// showing.
#[test]
fn a_move_the_rule_gives_once_a_chain_is_dropped_is_made_at_that_showing() {
    let mut f = four();
    let mut d = Draw(14);
    // Equals of every chain here, made alone, over which no rotation the side is shown stands.
    let equals: Vec<Chain> = (1..MAX_KEPT_CHAINS).map(|_| recovery(&f.both.longer(1, &mut d), Made::Alone, &f.by_both, &mut f.n)).collect();
    for mut side in both_sides(&f.base.chain()) {
        side.shown(f.words.clone(), T0, true).unwrap();
        for c in &equals {
            side.shown(c.clone(), T0, true).unwrap();
        }
        side.at(T0 + 7 * DAY);
        assert_eq!(side.held(), &f.words);
        assert_eq!(side.shown(f.first.clone(), T0 + 7 * DAY, true), Ok(Shown::LeftEqual));
        side.at(T0 + 14 * DAY);
        assert_eq!((side.beside().len(), side.not_kept(), side.held()), (MAX_KEPT_CHAINS, 0, &f.words));
        let moved = side.moves.len();
        // The one more it keeps is the first whose backing it honours, so the last shown of the
        // rest goes: the rotation that stands over it.
        assert_eq!(side.shown(f.beside.clone(), T0 + 14 * DAY, true), Ok(Shown::Replaced));
        assert_eq!(side.held(), &f.beside);
        assert_eq!((side.answer(&f.first), side.not_kept(), side.moves.len()), (Answer::NotKept, 1, moved + 1));
        assert_eq!(side.beside().len(), MAX_KEPT_CHAINS);
        assert!(at_rest(&side));
    }
}

/// The same over a generated log: a side that acted on a recovery made alone is shown, by an
/// initiator it has not admitted, an answer made beside a device that a rotation it keeps, seven
/// days shown, stands over. It keeps the recovery it acted on and rests there, by the steps that
/// matter alone and by the whole history they are of.
#[test]
fn a_side_shown_at_the_door_an_answer_a_rotation_stands_over_keeps_the_rotation_it_holds() {
    let chains = twin_log(134);
    let [five, seven, ten, three] = [5, 7, 10, 3].map(|i| &chains[i]);
    let order = |a: &Chain, b: &Chain| settle(a, b).unwrap();
    assert_eq!((order(ten, five), order(seven, three)), (Settled::First, Settled::First));
    for (a, b) in [(five, seven), (five, three), (seven, ten), (ten, three)] {
        assert_eq!(order(a, b), Settled::Neither);
    }
    let (acts, answered) = (T0 + 38 * DAY - 1, T0 + 51 * DAY + 1);
    for mut side in both_sides(&chains[0]) {
        for c in [five, seven, ten] {
            side.shown(c.clone(), acts, true).unwrap();
        }
        side.at(answered);
        let held = side.held().clone();
        assert!(at_rest(&side));
        side.shown(three.clone(), answered, false).unwrap();
        assert_eq!(side.held(), &held, "it keeps the rotation it holds");
        assert_eq!(side.held(), ten);
        assert!(at_rest(&side));
    }
    let shown = |chain: usize, admitted| Step::Shown { chain, events: chains[chain].len(), admitted };
    let steps = [(acts, shown(5, true)), (acts, shown(7, true)), (acts, shown(10, true)), (answered, shown(3, false))];
    let whole = history(&chains, &mut Draw((134 << 8) ^ 7 ^ 0x4157));
    for steps in [&steps[..], &whole] {
        assert_eq!(differs_or_panics(&chains, MAX_KEPT_EVENTS, steps, &mut Tally::default()), None);
    }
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
