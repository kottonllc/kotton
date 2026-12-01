// SPDX-License-Identifier: AGPL-3.0-or-later
//! Who stands at which door, the circuits opened to them, and the bridge that carries a
//! circuit once its holder has come (kotton-protocol's *A device connects to the relay it
//! stands at, and to nothing else beyond its own network*: "A reservation is made in the
//! channel, and a holder comes in one").
//!
//! A holder **stands** at a door, its label, in a channel (`crate::channel`); the channel stays
//! for as long as it stands. An open to that label, made in a channel of its own, draws, for
//! each holder told, a **circuit's value**: 32 bytes fresh from the OS, sent sealed on that
//! holder's channel and to no other connection. The holder comes on a new channel whose one ask
//! is that value; the relay answers each that it joined, and then **bridges** the coming
//! connection with the open's, byte for byte. The end-to-end handshake runs inside the bridge,
//! so the relay reads nothing of it.
//!
//! **A value is good for one coming and for [`COME_WAIT`].** It ends when a holder comes with
//! it, when another holder told of the same circuit came first, or when the open's wait runs
//! out. A value is compared in constant time: the registry is keyed by the value's SHA-256,
//! which says nothing of the value to whoever times a lookup, and the value itself is compared
//! by `subtle`.
//!
//! **A value is drawn from the OS** (`OsRng`), fresh for each holder told of each circuit.
//!
//! **Places.** A stand says how many circuits its holder takes at once, at most
//! [`MAX_PLACES`], which is the wire's one constant a device stands with too; [`Circuits::reserve`]
//! itself refuses more. A holder already told of as many values as its places, none of them come
//! or ended, is not told of another. A place is checked and taken in one step, so opens that race
//! never tell a holder of more.
//!
//! **A door for strangers.** A stand says whether its door admits an open that carries no tag
//! ([`Strangers`]), and the reservation keeps that and nothing more: no count of who opened, no
//! label of a caller. An open the rule admitted as a stranger's ([`Opener::Stranger`]) is told
//! only to the holders of that label whose door is for strangers; where there is none, whether
//! the label is held by others or by nobody, it is [`NotTold::NotForStrangers`], which the
//! channel answers as it answers a tag the rule does not read, not admitted, so an open with no
//! tag learns nothing of which doors stand. An open the rule admitted as a member's is told to
//! every holder, of whatever door. Of the two kinds:
//!
//! - *A ceremony's door* admits one open and ends: the first open that reads it, of a member or a
//!   stranger, takes its holder out of the reservation in the same step, under the label's one
//!   lock, before any value is drawn ([`Circuits::try_open`]). An open that raced it reads the
//!   label after and finds the door gone, so it is answered as at no door, never full. That is
//!   held by `a_ceremonys_door_admits_one_open_and_ends`, whose race asserts both; no window is
//!   left between taking the door and ending it. The holder is sent that one value and its
//!   channel then closes.
//! - *A door for the hour* admits any number, within its reservation's places, as any door does.
//!
//! **A holder is not shut out by its own ended channels.** A label holds at most
//! [`MAX_HOLDERS_PER_ADDRESS`] reservations. A holder sends nothing on its standing channel, so a
//! channel that ended without a close (a network that changed, a machine that slept) is not seen
//! to end and keeps its place. A stand by a label already at that bound therefore ends the
//! label's oldest reservation and takes its place: only the label's own key could have made the
//! stand, so what it ends is one of that key's own. This is the default taken where
//! kotton-protocol leaves open how a holder shows it still stands; a live holder whose channel
//! was ended so stands again, and the channels that are gone are the oldest.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use dashmap::DashMap;
use sha2::{Digest, Sha256};
use rand::RngCore as _;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};
use tracing::debug;

use crate::admission::Opener;
pub use kotton_wire::relay::Strangers;

/// Cap on concurrent reservations — simple metering. Counts *holders*, not
/// labels, because a label may have more than one (see [`Circuits`]).
const MAX_RESERVATIONS: usize = 10_000;

/// Cap on holders of one label. Two is the case that exists — a device and the
/// vault it handed its doors to — and the bound is here so a node that reconnects
/// without releasing cannot grow the list without limit.
const MAX_HOLDERS_PER_ADDRESS: usize = 8;

/// The most places one reservation holds: the wire's one bound, which a device's door stands
/// with. A stand that asks for more is answered not admitted, and [`Circuits::reserve`] refuses
/// it.
pub use kotton_wire::relay::MAX_PLACES;

/// How long a circuit's value is good for, from when it is drawn: the open waits this long for
/// a holder to come, and the value ends with the wait.
pub const COME_WAIT: Duration = Duration::from_secs(20);

/// A door's label: the Ed25519 public key its holder signs with.
pub type Label = [u8; 32];

/// A circuit's value, which admits one coming.
pub type Value = [u8; 32];

/// One end of a circuit, as the relay carries it: bytes each way.
pub trait Leg: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Leg for T {}

/// A coming connection, handed to the open that waits for it.
pub type Coming = Box<dyn Leg>;

/// What a holder presented when it stood: the channel's hash and the tag it carried, if any.
/// Kept for the reservation's life so that a rule set after it can ask the same door again,
/// and drop a holder the new rule no longer admits. Nothing the door did not already read,
/// bound to the one channel it came in, and it goes with the reservation. A tag is a MAC
/// under a key every member shares, so it says *a member*, never which.
#[derive(Clone, Debug, Default)]
pub struct Presented {
    pub hash: [u8; 32],
    pub tag: Option<[u8; 32]>,
}

/// One node holding a label.
struct Holder {
    generation: u64,
    tx: mpsc::Sender<Value>,
    presented: Presented,
    places: usize,
    /// How many values this holder was told of that have not been come with or ended.
    told: Arc<AtomicUsize>,
    /// Whether its door admits an open with no tag, and of which kind.
    strangers: Strangers,
}

/// One holder's value for one circuit, kept under the value's SHA-256.
struct Drawn {
    value: Value,
    circuit: u64,
    told: Arc<AtomicUsize>,
}

/// An open waiting for a holder to come: where to hand the coming connection, and the digests
/// of every value drawn for it.
struct Waiting {
    tx: oneshot::Sender<Coming>,
    drawn: Vec<[u8; 32]>,
}

/// One label's holders. Named because the type it is a field of is what clippy's
/// `type_complexity` reads.
type Holders = Vec<Holder>;

#[derive(Clone, Default)]
pub struct Circuits {
    /// Label → **every** node holding it, each with the generation that names its
    /// reservation and the channel that sends it values.
    ///
    /// A list rather than one holder, because one label legitimately has two: a person's
    /// device stands at its own pair door, and the vault they rent stands at the same door,
    /// since that is what a door is for — the vault answers it while every device of theirs is
    /// asleep. Each holder proves the label's key in its own channel. The generation is what
    /// makes `release` safe: a holder removes its own entry and never another's.
    reservations: Arc<DashMap<Label, Holders>>,
    /// Total holders across every label, kept alongside the map so the capacity check and the
    /// readout do not have to walk it.
    holders: Arc<AtomicUsize>,
    /// Hands each reservation an identity of its own.
    next_generation: Arc<AtomicU64>,
    /// SHA-256 of a value → the value and its circuit.
    drawn: Arc<DashMap<[u8; 32], Drawn>>,
    /// Circuit → the open waiting for its holder. A circuit's number never leaves this process.
    waiting: Arc<Mutex<std::collections::HashMap<u64, Waiting>>>,
    next_circuit: Arc<AtomicU64>,
    /// How many circuits have been bridged since start — a count and nothing about whose, so
    /// two readings compose into nobody's history.
    bridged: Arc<AtomicU64>,
    /// The wait for a holder, in milliseconds, where a test has set one; 0 is [`COME_WAIT`].
    #[cfg(test)]
    come_wait_ms: Arc<AtomicU64>,
}

fn digest(value: &Value) -> [u8; 32] {
    Sha256::digest(value).into()
}

impl Circuits {
    pub fn new() -> Self {
        Self::default()
    }

    /// How many holders are live across every label.
    pub fn reservation_count(&self) -> usize {
        self.holders.load(Ordering::Relaxed)
    }

    /// How many circuits have been bridged since this relay started.
    pub fn bridged_count(&self) -> u64 {
        self.bridged.load(Ordering::Relaxed)
    }

    /// How many nodes hold `label` — 0 when nothing answers there.
    #[cfg(test)]
    pub fn holders_of(&self, label: &Label) -> usize {
        self.reservations.get(label).map(|r| r.value().len()).unwrap_or(0)
    }

    /// Every label a reservation is held under, for a test that reads what the relay holds.
    #[cfg(test)]
    pub fn labels(&self) -> Vec<Label> {
        self.reservations.iter().map(|e| *e.key()).collect()
    }

    /// How many values are drawn and not yet come with or ended, for a test.
    #[cfg(test)]
    pub fn drawn_count(&self) -> usize {
        self.drawn.len()
    }

    #[cfg(test)]
    pub fn has_reservation(&self, label: &Label) -> bool {
        self.holders_of(label) > 0
    }

    /// Add a holder for `label`, taking `places` circuits at once, at a door `strangers` says the
    /// kind of. Returns **which** reservation this is and the receiver of the values the holder
    /// is told of, or `None` if the relay is at capacity or `places` is 0 or above
    /// [`MAX_PLACES`], or other than 1 for a ceremony's door. Where the label
    /// already has as many holders as it may, its oldest reservation ends and this one takes its
    /// place (the module's *A holder is not shut out by its own ended channels*).
    pub fn reserve(
        &self,
        label: Label,
        presented: Presented,
        places: u16,
        strangers: Strangers,
    ) -> Option<(u64, mpsc::Receiver<Value>)> {
        if places == 0 || places > MAX_PLACES || (strangers == Strangers::Ceremony && places != 1) {
            return None;
        }
        let places = usize::from(places);
        // The queue holds as many as any reservation may take; a holder's own places are
        // counted by `told`.
        let (tx, rx) = mpsc::channel(usize::from(MAX_PLACES));
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
        let mut entry = self.reservations.entry(label).or_default();
        if entry.len() >= MAX_HOLDERS_PER_ADDRESS {
            // The label's own oldest: ending it drops the only sender of its values, so its
            // channel's loop ends and that connection closes.
            entry.remove(0);
        } else if self.holders.load(Ordering::Relaxed) >= MAX_RESERVATIONS {
            return None;
        } else {
            self.holders.fetch_add(1, Ordering::Relaxed);
        }
        entry.push(Holder {
            generation,
            tx,
            presented,
            places,
            told: Arc::default(),
            strangers,
        });
        drop(entry);
        Some((generation, rx))
    }

    /// Drop one holder (its channel closed). Removes this generation and nothing else.
    pub fn release(&self, label: &Label, generation: u64) {
        let mut emptied = false;
        if let Some(mut entry) = self.reservations.get_mut(label) {
            let before = entry.len();
            entry.retain(|h| h.generation != generation);
            let removed = before - entry.len();
            if removed > 0 {
                self.holders.fetch_sub(removed, Ordering::Relaxed);
            }
            emptied = entry.is_empty();
        }
        if emptied {
            // Only when nothing is left, and only if it is still empty — a holder may have
            // joined between the two locks.
            self.reservations.remove_if(label, |_, hs| hs.is_empty());
        }
    }

    /// Drop every holder `admits` no longer lets stand, and say how many went. Called when the
    /// rule changes, with the rule as it now stands. Removing a holder drops the only sender of
    /// its values, so its channel's loop ends and the connection closes; the holder's next
    /// stand meets the rule at the door.
    pub fn drop_unadmitted(&self, admits: impl Fn(&Label, &Presented) -> bool) -> usize {
        let mut dropped = 0usize;
        self.reservations.retain(|label, holders| {
            let before = holders.len();
            holders.retain(|h| admits(label, &h.presented));
            dropped += before - holders.len();
            !holders.is_empty()
        });
        if dropped > 0 {
            self.holders.fetch_sub(dropped, Ordering::Relaxed);
        }
        dropped
    }

    /// [`Self::try_open`] by a member, with why it was not opened set aside, for a test.
    #[cfg(test)]
    pub fn open(&self, target: &Label) -> Option<(u64, oneshot::Receiver<Coming>)> {
        self.try_open(target, Opener::Member).ok()
    }

    /// Open a circuit to `target`, for an open the rule admitted as `opener`: draw a value for
    /// **every** holder of that label it may reach with a place free, tell each its own, and
    /// return the circuit and a receiver that resolves with the first holder to come. A
    /// stranger reaches only holders whose door is for strangers, and a ceremony's door is taken
    /// out of its reservation by the open that reads it, so no other reaches it. Where none may
    /// be reached:
    /// [`NotTold::NotForStrangers`] to a stranger, whether the label is held by others or by
    /// nobody; [`NotTold::NobodyHolds`] to a member, as where every holder it had is gone (a
    /// channel that has just ended, its reservation not yet released). [`NotTold::Full`] where
    /// those holders are there and have no place free.
    ///
    /// Every holder is told rather than one chosen, and the race settles itself: the first to
    /// come takes the circuit, and every other value drawn for it ends. A ceremony's door read
    /// here has admitted its one open and ends here, whether or not its holder could be told.
    pub fn try_open(&self, target: &Label, opener: Opener) -> Result<(u64, oneshot::Receiver<Coming>), NotTold> {
        type Reached = (u64, mpsc::Sender<Value>, usize, Arc<AtomicUsize>);
        let reaches = |h: &Holder| opener == Opener::Member || h.strangers.admits_strangers();
        let reached = |h: &Holder| (h.generation, h.tx.clone(), h.places, Arc::clone(&h.told));
        // A ceremony's door this open reaches is taken out of its reservation here, under the
        // label's one lock, in the step that reads the door: an open that races it reads the
        // label after and finds that door gone, as if it had never stood. No flag, no window.
        let mut ceremonies: Vec<Holder> = Vec::new();
        let holders: Vec<Reached> = match self.reservations.get_mut(target) {
            None => Vec::new(),
            Some(mut entry) => {
                let (taken, stay): (Vec<Holder>, Vec<Holder>) = std::mem::take(entry.value_mut())
                    .into_iter()
                    .partition(|h| h.strangers == Strangers::Ceremony && reaches(h));
                *entry.value_mut() = stay;
                ceremonies = taken;
                entry.iter().filter(|h| reaches(h)).chain(ceremonies.iter()).map(reached).collect()
            }
        };
        if !ceremonies.is_empty() {
            self.holders.fetch_sub(ceremonies.len(), Ordering::Relaxed);
            self.reservations.remove_if(target, |_, hs| hs.is_empty());
        }
        let none_reached = match opener {
            Opener::Member => NotTold::NobodyHolds,
            Opener::Stranger => NotTold::NotForStrangers,
        };
        if holders.is_empty() {
            return Err(none_reached);
        }
        let circuit = self.next_circuit.fetch_add(1, Ordering::Relaxed);
        // Each holder with a place free takes one, checked and raised in one step, and is drawn
        // a value of its own. A ceremony's door taken above has its one place free.
        let mut drawn = Vec::new();
        for (generation, sender, places, told) in holders {
            if told
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |t| (t < places).then_some(t + 1))
                .is_err()
            {
                continue;
            }
            let mut value: Value = [0; 32];
            rand::rngs::OsRng.fill_bytes(&mut value);
            let key = digest(&value);
            self.drawn.insert(
                key,
                Drawn {
                    value,
                    circuit,
                    told: Arc::clone(&told),
                },
            );
            drawn.push((key, value, generation, sender));
        }
        // Every holder reached is there and has no place free. A ceremony's door taken above is
        // never among them: it is told below, or its channel is gone.
        if drawn.is_empty() {
            return Err(NotTold::Full);
        }
        // The open waits before any holder is told, so a holder that comes at once finds it.
        let (tx, rx) = oneshot::channel();
        self.waiting.lock().unwrap().insert(
            circuit,
            Waiting {
                tx,
                drawn: drawn.iter().map(|(k, ..)| *k).collect(),
            },
        );
        let (mut told_any, mut full) = (false, false);
        let mut gone = Vec::new();
        for (key, value, generation, sender) in drawn {
            match sender.try_send(value) {
                Ok(()) => told_any = true,
                Err(e) => {
                    self.end(&key);
                    match e {
                        // That holder's channel is gone; reap it rather than leave a label
                        // that looks held and is not.
                        mpsc::error::TrySendError::Closed(_) => gone.push(generation),
                        mpsc::error::TrySendError::Full(_) => full = true,
                    }
                }
            }
        }
        for generation in gone {
            self.release(target, generation);
        }
        // The ceremonies' doors this open took have admitted their one open: they ended above,
        // and their holders, the only senders of their values left, go with this step.
        drop(ceremonies);
        if !told_any {
            self.cancel(circuit);
            return Err(if full { NotTold::Full } else { none_reached });
        }
        Ok((circuit, rx))
    }

    /// End one drawn value, giving its holder's place back.
    fn end(&self, key: &[u8; 32]) {
        if let Some((_, d)) = self.drawn.remove(key) {
            d.told.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// A holder comes with `value`. Returns where to hand the coming connection, once: every
    /// value drawn for that circuit ends here. `None` where the value is not one drawn, has
    /// ended, or was drawn for a circuit already taken. The value is compared in constant
    /// time.
    pub fn come(&self, value: &Value) -> Option<oneshot::Sender<Coming>> {
        let key = digest(value);
        let (_, d) = self
            .drawn
            .remove_if(&key, |_, d| bool::from(d.value.ct_eq(value)))?;
        d.told.fetch_sub(1, Ordering::Relaxed);
        let waiting = self.waiting.lock().unwrap().remove(&d.circuit)?;
        waiting.drawn.iter().for_each(|k| self.end(k));
        Some(waiting.tx)
    }

    /// How long an open waits for a holder to come: [`COME_WAIT`], or what a test has set.
    pub fn come_wait(&self) -> Duration {
        #[cfg(test)]
        {
            let ms = self.come_wait_ms.load(Ordering::Relaxed);
            if ms > 0 {
                return Duration::from_millis(ms);
            }
        }
        COME_WAIT
    }

    /// Set the wait for a holder, for a test.
    #[cfg(test)]
    pub fn set_come_wait(&self, wait: Duration) {
        self.come_wait_ms
            .store(u64::try_from(wait.as_millis()).unwrap_or(u64::MAX).max(1), Ordering::Relaxed);
    }

    /// Count one circuit bridged.
    pub fn joined(&self) {
        self.bridged.fetch_add(1, Ordering::Relaxed);
    }

    /// End a circuit no holder came to in time: every value drawn for it ends.
    pub fn cancel(&self, circuit: u64) {
        let waiting = self.waiting.lock().unwrap().remove(&circuit);
        if let Some(w) = waiting {
            w.drawn.iter().for_each(|k| self.end(k));
        }
    }
}

/// Why an open told no holder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotTold {
    /// Nobody holds the door: no reservation, or every holder it had is gone.
    NobodyHolds,
    /// Its holders are there, and none has a place free.
    Full,
    /// The open carried no tag at a relay whose rule reads one, and no holder of the label
    /// stands at a door for strangers: answered as the rule's refusal is, not admitted.
    NotForStrangers,
}

/// Carry bytes between two legs until either side ends, then end the other. The relay
/// forwards what crosses as it is; it never reads it.
pub async fn bridge(a: Coming, b: Coming) {
    let (mut a_r, mut a_w) = tokio::io::split(a);
    let (mut b_r, mut b_w) = tokio::io::split(b);
    let a_to_b = pump(&mut a_r, &mut b_w);
    let b_to_a = pump(&mut b_r, &mut a_w);
    tokio::select! {
        _ = a_to_b => {}
        _ = b_to_a => {}
    }
    let _ = a_w.shutdown().await;
    let _ = b_w.shutdown().await;
    debug!("circuit bridge closed");
}

async fn pump<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(r: &mut R, w: &mut W) {
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        match r.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                if w.write_all(&buf[..n]).await.is_err() || w.flush().await.is_err() {
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two holders, one label — and the label answers while any of them is there. The device
    /// stands, the vault joins, and then the *vault* goes: the holder a replacing registry would
    /// have treated as the current one.
    #[test]
    fn a_door_answers_while_any_of_its_holders_is_there() {
        let circuits = Circuits::new();
        let door = [7u8; 32];

        let (device, _device_rx) = circuits.reserve(door, Presented::default(), 16, Strangers::No).expect("the device stands");
        let (vault, _vault_rx) = circuits.reserve(door, Presented::default(), 16, Strangers::No).expect("the vault stands too");
        assert_ne!(device, vault, "each holder is told which one it is");
        assert_eq!(circuits.holders_of(&door), 2, "the second holder joined the label rather than taking it");

        circuits.release(&door, vault);
        assert!(
            circuits.has_reservation(&door),
            "one holder left and took the other's reservation with it"
        );
        assert_eq!(circuits.holders_of(&door), 1);
        circuits.release(&door, vault);
        assert_eq!(circuits.holders_of(&door), 1, "a holder that tears down twice takes no other away");
        circuits.release(&door, device);
        assert!(!circuits.has_reservation(&door));
        assert_eq!(circuits.reservation_count(), 0, "no holder is left counted");
    }

    /// Each holder told of a circuit is told a value of its own, and the first to come takes
    /// the circuit: the other's value ends with it.
    #[tokio::test]
    async fn each_holder_is_told_its_own_value_and_one_coming_takes_the_circuit() {
        let circuits = Circuits::new();
        let door = [7u8; 32];
        let (_, mut a) = circuits.reserve(door, Presented::default(), 4, Strangers::No).unwrap();
        let (_, mut b) = circuits.reserve(door, Presented::default(), 4, Strangers::No).unwrap();
        let (_, _rx) = circuits.open(&door).expect("an open is told to its holders");
        let (va, vb) = (a.recv().await.unwrap(), b.recv().await.unwrap());
        assert_ne!(va, vb, "a value is drawn for each holder told");
        assert_eq!(circuits.drawn_count(), 2);
        assert!(circuits.come(&vb).is_some(), "the first to come takes the circuit");
        assert_eq!(circuits.drawn_count(), 0, "every value drawn for the circuit ended with the coming");
        assert!(circuits.come(&va).is_none(), "the other's value ended with it");
        assert!(circuits.come(&vb).is_none(), "a value is good for one coming");
        assert_eq!(circuits.drawn_count(), 0);
    }

    /// A value the relay did not draw is no coming, nor is one a bit off, nor one whose wait
    /// ran out.
    #[tokio::test]
    async fn a_value_not_drawn_or_ended_admits_nothing() {
        let circuits = Circuits::new();
        let door = [7u8; 32];
        let (_, mut rx) = circuits.reserve(door, Presented::default(), 4, Strangers::No).unwrap();
        let (circuit, _w) = circuits.open(&door).unwrap();
        let value = rx.recv().await.unwrap();
        assert!(circuits.come(&rand::random()).is_none());
        let mut near = value;
        near[31] ^= 1;
        assert!(circuits.come(&near).is_none(), "one bit off");
        circuits.cancel(circuit);
        assert!(circuits.come(&value).is_none(), "a value ends with its circuit's wait");
    }

    /// An open that finds a door whose last holder has just gone, its channel ended and its
    /// reservation not yet released, is told nobody holds that door, and that reservation is
    /// reaped; one whose holder is there with no place free is told full.
    #[test]
    fn an_open_to_a_door_whose_last_holder_has_just_gone_finds_nobody_holding_it() {
        let circuits = Circuits::new();
        let door = [7u8; 32];
        let (_, gone) = circuits.reserve(door, Presented::default(), 1, Strangers::No).unwrap();
        drop(gone);
        assert!(circuits.has_reservation(&door), "not yet released");
        assert_eq!(circuits.try_open(&door, Opener::Member).err(), Some(NotTold::NobodyHolds));
        assert!(!circuits.has_reservation(&door), "the gone holder is reaped");
        assert_eq!(circuits.try_open(&door, Opener::Member).err(), Some(NotTold::NobodyHolds), "and no reservation at all");
        let (_, _rx) = circuits.reserve(door, Presented::default(), 1, Strangers::No).unwrap();
        let _first = circuits.try_open(&door, Opener::Member).expect("told");
        assert_eq!(circuits.try_open(&door, Opener::Member).err(), Some(NotTold::Full), "there, with no place free");
    }

    /// `reserve` itself refuses no places and places above the relay's bound.
    #[test]
    fn reserve_refuses_places_above_the_relays_bound() {
        let circuits = Circuits::new();
        let door = [7u8; 32];
        assert!(circuits.reserve(door, Presented::default(), 0, Strangers::No).is_none(), "no places");
        assert!(circuits.reserve(door, Presented::default(), MAX_PLACES + 1, Strangers::No).is_none(), "one above");
        assert!(circuits.reserve(door, Presented::default(), u16::MAX, Strangers::No).is_none());
        assert_eq!(circuits.reservation_count(), 0);
        assert!(circuits.reserve(door, Presented::default(), MAX_PLACES, Strangers::No).is_some(), "the bound itself");
    }

    /// A label at its bound of holders, whose channels ended without a close and so still hold
    /// their places, is not shut out: its next stand ends its own oldest reservation and takes
    /// the place. No other label's reservation is touched, and the count stays true.
    #[tokio::test]
    async fn a_holder_is_not_shut_out_of_its_own_door_by_its_own_ended_channels() {
        let circuits = Circuits::new();
        let (door, other) = ([7u8; 32], [8u8; 32]);
        let (_, _other_rx) = circuits.reserve(other, Presented::default(), 1, Strangers::No).unwrap();
        // Channels that ended without a close: their receivers are held, as a channel whose end
        // the relay has not seen holds its own.
        let mut stale = Vec::new();
        for _ in 0..MAX_HOLDERS_PER_ADDRESS {
            stale.push(circuits.reserve(door, Presented::default(), 1, Strangers::No).expect("within the bound"));
        }
        assert_eq!(circuits.holders_of(&door), MAX_HOLDERS_PER_ADDRESS);
        let (fresh, mut fresh_rx) = circuits.reserve(door, Presented::default(), 1, Strangers::No).expect("not shut out");
        assert_eq!(circuits.holders_of(&door), MAX_HOLDERS_PER_ADDRESS, "it took a place, not one more");
        assert_eq!(circuits.reservation_count(), MAX_HOLDERS_PER_ADDRESS + 1, "the count is true");
        assert_eq!(circuits.holders_of(&other), 1, "another label's reservation is untouched");
        // The oldest was the one ended: its values' sender is gone.
        let (oldest, mut oldest_rx) = stale.remove(0);
        assert!(oldest_rx.recv().await.is_none(), "the oldest reservation's channel ends");
        circuits.release(&door, oldest);
        assert_eq!(circuits.holders_of(&door), MAX_HOLDERS_PER_ADDRESS, "its release takes no other");
        // The new holder is told of an open.
        let (_, _w) = circuits.open(&door).expect("told");
        assert!(fresh_rx.try_recv().is_ok());
        let _ = fresh;
    }

    /// Opens that race to one label never tell its holder of more circuits than its places.
    #[test]
    fn concurrent_opens_never_tell_a_holder_of_more_than_its_places() {
        for _ in 0..200 {
            let circuits = Circuits::new();
            let door = [7u8; 32];
            let (_, _rx) = circuits.reserve(door, Presented::default(), 3, Strangers::No).unwrap();
            let opened = std::sync::atomic::AtomicUsize::new(0);
            let together = std::sync::Barrier::new(16);
            std::thread::scope(|s| {
                for _ in 0..16 {
                    s.spawn(|| {
                        together.wait();
                        if circuits.open(&door).is_some() {
                            opened.fetch_add(1, Ordering::SeqCst);
                        }
                    });
                }
            });
            assert_eq!(opened.load(Ordering::SeqCst), 3, "exactly its places were told");
            assert_eq!(circuits.drawn_count(), 3);
        }
    }

    /// A holder is told of no more circuits at once than its places, and a place comes back
    /// when a value is come with or ends.
    #[tokio::test]
    async fn a_holder_is_told_of_no_more_circuits_at_once_than_its_places() {
        let circuits = Circuits::new();
        let door = [7u8; 32];
        let (_, mut rx) = circuits.reserve(door, Presented::default(), 2, Strangers::No).unwrap();
        let (c1, _w1) = circuits.open(&door).expect("one place");
        let (_c2, _w2) = circuits.open(&door).expect("two places");
        assert!(circuits.open(&door).is_none(), "no third place");
        let (v1, v2) = (rx.recv().await.unwrap(), rx.recv().await.unwrap());
        circuits.cancel(c1);
        assert!(circuits.open(&door).is_some(), "a place came back");
        assert!(circuits.come(&v1).is_none(), "the first circuit's value ended with it");
        assert!(circuits.come(&v2).is_some());
        let v3 = rx.recv().await.unwrap();
        assert!(circuits.come(&v3).is_some());
        assert_eq!(circuits.drawn_count(), 0, "a value is ended by its coming");
        assert!(circuits.open(&door).is_some(), "a coming gives its place back");
        assert!(circuits.open(&door).is_some(), "both places are free again");
        assert!(circuits.open(&door).is_none());
    }
}
