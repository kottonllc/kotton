// SPDX-License-Identifier: AGPL-3.0-or-later
//! The admission tag a device presents at a relay, and what a relay's operator says to it
//! (kotton-protocol, "What an operator says to a relay is an ask, and the relay's answer is the
//! channel's").
//!
//! **The tag** is HMAC-SHA256, under a relay's admission key, over what an ask
//! in the relay's channel is made over ([`AdmissionKey::stand_tag`],
//! [`AdmissionKey::open_tag`]): the channel's hash, so it is good for one
//! channel, and it is made under a key every member of the set holds alike, so a
//! relay reading two tags learns that both callers hold the key and nothing that
//! joins the two: no tag is a durable name for anyone.
//!
//! **What an operator says** ([`say_as_operator`]) is an ask in a channel this device makes to the
//! relay it operates, under the key it holds for that relay and under no other, and the answer is
//! that channel's one answer: the relay's own word, not admitted included. Its signature is over
//! the channel's hash, so it carries no time, and nothing here keeps a time or a count for a
//! relay. A channel carries one ask, so a read and a set are two channels.
//!
//! **One thing at a time.** A relay reads an ask within ten seconds of its second message or not
//! at all, so this process says one thing at a time to the relays it operates, and nothing more
//! until the answer has come or [`OPERATOR_ANSWER_WAIT`] has passed since it read that message.
//! The default taken where the page leaves it open: the one-at-a-time is this process's, across
//! every relay it operates, rather than one for each relay, so it keeps no row for each relay
//! spoken to.
//!
//! **A read owed outlasts the process that owed it.** Where a set was said and no answer came, the
//! set may have been kept: before a set is said to that relay again, the rule is read there first,
//! in a channel of its own. Which relays a read is owed at is the caller's to keep ([`OwedReads`]):
//! marked, by the relay's key and nothing else, before anything is said for a set, so a process
//! that ends while a set is in the air leaves the mark behind it; a set whose mark cannot be kept
//! is not said, and no read is said for it ([`RendezvousError::NotRecorded`]). The mark is cleared
//! by every end of the set but no answer (a channel never completed included), and by the rule
//! answered to a read said on its own.
//! A device holds it in its person's own store, and a caller with none in this process's memory
//! ([`HeldInProcess`]).
//!
//! **A process just begun says nothing as an operator.** What a process that ended said last may
//! still be in the air, and nothing here keeps when: so nothing is said as an operator, to any
//! relay, until [`OPERATOR_ANSWER_WAIT`] has passed since this process began
//! ([`this_process_began`], [`OwedReads::began`]). What is kept holds no time.
//!
//! **No other route.** Not admitted, a relay that did not answer, and a machine that completed no
//! channel under the key held are each said as they are, and the request is said by no other
//! route, to that relay or to any.

use std::collections::BTreeSet;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ed25519_dalek::{Signer, SigningKey};
use hmac::{Hmac, Mac};
use kotton_wire::relay::{operator_signing_input, Answer, OperatorAnswer, OperatorAsk, OperatorSays};
use sha2::Sha256;

use super::error::RendezvousError;

/// One relay admission key: 32 bytes a set of people hold alike. Prints as
/// `<redacted>`; the bytes leave only as a tag, as the base64url a sealed
/// channel hands on ([`Self::to_text`]), or — the *invited* key alone — inside
/// the invite an operator hands a person ([`Self::to_bytes`]).
#[derive(Clone, PartialEq, Eq)]
pub struct AdmissionKey([u8; 32]);

impl std::fmt::Debug for AdmissionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AdmissionKey(<redacted>)")
    }
}

impl AdmissionKey {
    /// A fresh key from the OS's randomness.
    pub fn generate() -> Self {
        use rand::RngCore as _;
        let mut k = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut k);
        Self(k)
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Read a key as the wire carries it: 32 bytes, base64url without padding.
    pub fn parse(text: &str) -> Option<Self> {
        let bytes = URL_SAFE_NO_PAD.decode(text.trim()).ok()?;
        Some(Self(bytes.try_into().ok()?))
    }

    /// The key as the wire carries it, for the sealed channels that hand it on
    /// and nothing else.
    pub fn to_text(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0)
    }

    /// The key's 32 bytes, for the one code that carries it to a person: a
    /// relay's invite (`kotton_wire::line::InviteCode::Relay`), which its
    /// operator mints from the *invited* key they keep and nothing else.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0
    }

    /// The tag a stand carries in the relay's channel of `hash`, for the door `label`:
    /// HMAC-SHA256 over [`kotton_wire::relay::stand_tag_input`].
    pub fn stand_tag(&self, hash: &[u8; 32], label: &[u8; 32]) -> [u8; 32] {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.0).expect("HMAC takes any key length");
        mac.update(&kotton_wire::relay::stand_tag_input(hash, label));
        mac.finalize().into_bytes().into()
    }

    /// The tag an ask to be carried carries in the relay's channel of `hash`, naming the far relay
    /// `far` (its Ed25519 key, or none) and its addresses `list` as written: HMAC-SHA256 over
    /// [`kotton_wire::relay::carry_tag_input`], under a key that lets this device stand there.
    pub fn carry_tag(&self, hash: &[u8; 32], far: Option<&[u8; 32]>, list: &[u8]) -> [u8; 32] {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.0).expect("HMAC takes any key length");
        mac.update(&kotton_wire::relay::carry_tag_input(hash, far, list));
        mac.finalize().into_bytes().into()
    }

    /// The tag an open carries in the relay's channel of `hash`, by `caller` to the door `door`:
    /// HMAC-SHA256 over [`kotton_wire::relay::open_tag_input`].
    pub fn open_tag(&self, hash: &[u8; 32], caller: &[u8; 32], door: &[u8; 32]) -> [u8; 32] {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.0).expect("HMAC takes any key length");
        mac.update(&kotton_wire::relay::open_tag_input(hash, caller, door));
        mac.finalize().into_bytes().into()
    }
}

/// How long, from reading the relay's second message, a device waits for the answer to what it
/// said as the relay's operator, and says nothing more to that relay as its operator: the relay
/// reads an ask within ten seconds of that message or not at all.
pub const OPERATOR_ANSWER_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// The one lock this process says anything to a relay as its operator under, in the order asked.
static SPEAKING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// When this process began, as near as it is known: the first call, which a daemon makes as it
/// starts. A process that never makes it is held from its first ask as an operator instead, which
/// is later and holds no less.
pub fn this_process_began() -> std::time::Instant {
    static BEGAN: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    *BEGAN.get_or_init(std::time::Instant::now)
}

/// Which relays, by their key, a read of the rule is owed at before the next set is said there:
/// what a device keeps of what it said as an operator, and nothing else. Every call is made under
/// the one lock this process speaks as an operator under, and from the task that speaks, so a
/// caller that stops waiting leaves the mark kept or cleared as the answer says.
pub trait OwedReads: Send + Sync {
    /// Whether a read is owed at `relay`. A record that cannot be read is said to owe one.
    fn owed(&self, relay: &[u8; 32]) -> bool;
    /// Mark a read owed at `relay`, before a set is said there, and say whether it is kept. One
    /// not kept is a set not said.
    fn owe(&self, relay: &[u8; 32]) -> bool;
    /// Clear the mark at `relay`: the relay answered. A mark that cannot be cleared stays, and
    /// costs one read more.
    fn answered(&self, relay: &[u8; 32]);
    /// When the process these are kept for began: nothing is said as an operator until
    /// [`OPERATOR_ANSWER_WAIT`] has passed since.
    fn began(&self) -> std::time::Instant {
        this_process_began()
    }
}

/// Reads owed, held in this process's memory only: for a caller that keeps no store.
pub struct HeldInProcess;

static HELD_IN_PROCESS: std::sync::Mutex<BTreeSet<[u8; 32]>> = std::sync::Mutex::new(BTreeSet::new());

impl OwedReads for HeldInProcess {
    fn owed(&self, relay: &[u8; 32]) -> bool {
        HELD_IN_PROCESS.lock().unwrap_or_else(|e| e.into_inner()).contains(relay)
    }
    fn owe(&self, relay: &[u8; 32]) -> bool {
        HELD_IN_PROCESS.lock().unwrap_or_else(|e| e.into_inner()).insert(*relay);
        true
    }
    fn answered(&self, relay: &[u8; 32]) {
        HELD_IN_PROCESS.lock().unwrap_or_else(|e| e.into_inner()).remove(relay);
    }
}

/// Say `says` to the relay at `relay_url` as its operator `key`, in a channel completed under
/// `relay`, the relay's key (Ed25519) the operator's credential holds, and read the channel's one
/// answer. A machine that completes no channel under that key is [`RendezvousError::NotTheRelay`],
/// and nothing is said to it. Not admitted is [`RendezvousError::NotAdmitted`], the relay's own
/// word; a channel that ends with no answer is [`RendezvousError::NoAnswer`], returned once
/// [`OPERATOR_ANSWER_WAIT`] has passed since the second message was read. One thing at a time, and
/// a set where one is owed (`owed`, [`OwedReads`]) is said after a read there. Nothing is said
/// until [`OPERATOR_ANSWER_WAIT`] has passed since the process began ([`OwedReads::began`]).
///
/// The lock, the ask and its wait run in a task of their own, which the caller awaits and cannot
/// end: a caller that stops waiting leaves the ask to finish, so nothing more is said to that relay
/// as its operator until its answer has come or its wait has passed, and a set it left unanswered
/// is still owed a read.
pub async fn say_as_operator(
    relay_url: &str,
    relay: &[u8; 32],
    key: &SigningKey,
    says: &OperatorSays,
    owed: std::sync::Arc<dyn OwedReads>,
) -> Result<OperatorAnswer, RendezvousError> {
    let set = matches!(says, OperatorSays::Set { .. });
    let (relay_url, relay, key, says) = (relay_url.to_string(), *relay, key.clone(), says.clone());
    match tokio::spawn(async move { speak(&relay_url, &relay, &key, &says, &*owed).await }).await {
        Ok(said) => said,
        Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
        // The runtime ended the task: whether the ask was said is not known.
        Err(_) => Err(RendezvousError::NoAnswer { set }),
    }
}

/// [`say_as_operator`]'s own work, under the one lock, in the task it spawned.
async fn speak(
    relay_url: &str,
    relay: &[u8; 32],
    key: &SigningKey,
    says: &OperatorSays,
    owed: &dyn OwedReads,
) -> Result<OperatorAnswer, RendezvousError> {
    let _one = SPEAKING.lock().await;
    // A process just begun: what one that ended said may still be in the air.
    tokio::time::sleep_until(tokio::time::Instant::from_std(owed.began() + OPERATOR_ANSWER_WAIT)).await;
    let set = matches!(says, OperatorSays::Set { .. });
    if set {
        let was = owed.owed(relay);
        // Marked before anything is said for the set, so a process that ends with the set in the
        // air leaves it, and a set whose mark cannot be kept spends no ask.
        if !owed.owe(relay) {
            return Err(RendezvousError::NotRecorded);
        }
        if was {
            // The mark stands across the read: the set is said next, and its end clears it.
            match ask_once(relay_url, relay, key, &OperatorSays::Read).await? {
                OperatorAnswer::Rule(_) => {}
                // A read answered as a set is answered is no answer to a read.
                _ => return Err(RendezvousError::NoAnswer { set: false }),
            }
        }
    }
    let said = ask_once(relay_url, relay, key, says).await;
    match &said {
        // The set may have been kept: the mark stands.
        Err(RendezvousError::NoAnswer { set: true }) => {}
        // Any other end of a set says what became of it, or that nothing was said.
        _ if set => owed.answered(relay),
        Ok(OperatorAnswer::Rule(_)) => owed.answered(relay),
        _ => {}
    }
    said
}

/// One channel, one ask, one answer.
async fn ask_once(
    relay_url: &str,
    relay: &[u8; 32],
    key: &SigningKey,
    says: &OperatorSays,
) -> Result<OperatorAnswer, RendezvousError> {
    use crate::transport::relay_channel;
    let set = matches!(says, OperatorSays::Set { .. });
    let held = relay_channel::held_key(relay).map_err(|e| RendezvousError::NotTheRelay(e.to_string()))?;
    let ws_base = crate::transport::relayed::ws_base_of(relay_url.trim());
    let mut opened = tokio::time::timeout(relay_channel::PROVE_WAIT, relay_channel::open(&ws_base, Some(&held)))
        .await
        .map_err(|_| RendezvousError::NotTheRelay("no channel completed in time".into()))?
        .map_err(|e| RendezvousError::NotTheRelay(e.to_string()))?;
    // The second message is read: the relay reads an ask within ten seconds of it or not at all.
    let read_at = tokio::time::Instant::now();
    let by = read_at + OPERATOR_ANSWER_WAIT;
    let operator = key.verifying_key().to_bytes();
    let signed = OperatorAsk::signed_part(&operator, says);
    let ask = OperatorAsk {
        key: operator,
        says: says.clone(),
        signature: key.sign(&operator_signing_input(opened.hash(), &signed)).to_bytes(),
    }
    .encode();
    match opened.ask_by(&ask, by).await {
        Ok(Answer::Operator(answer)) => Ok(answer),
        Ok(Answer::NotAdmitted) => Err(RendezvousError::NotAdmitted),
        // Any other answer, or none: nothing more is said to that relay until its wait has passed.
        _ => {
            tokio::time::sleep_until(by).await;
            Err(RendezvousError::NoAnswer { set })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    /// Held for its whole run by every case here that says something as an operator, so that no
    /// other case's turn under the process-wide lock stands in for a wait a case holds the device
    /// to.
    static ONE_CASE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// How a machine at a loopback address answers.
    #[derive(Clone, Copy)]
    enum Machine {
        /// It takes the connection and closes it: no channel.
        NoChannel,
        /// It completes the relay's channel under its key and answers the one ask with this.
        Answers(fn(&[u8]) -> Answer),
        /// It completes the channel, reads the ask, and closes without an answer.
        Silent,
    }

    /// What a machine was handed.
    #[derive(Default)]
    struct Handed {
        /// Each ask it read inside a channel, as it read it.
        asks: Mutex<Vec<Vec<u8>>>,
        /// Requests on any other route than the channel's.
        elsewhere: AtomicUsize,
        /// Channels open at once, and the most there ever were.
        open: AtomicUsize,
        most: AtomicUsize,
        /// When it read each ask.
        at: Mutex<Vec<std::time::Instant>>,
        /// When it wrote each second message, just before writing it.
        second: Mutex<Vec<std::time::Instant>>,
    }

    /// A machine at one loopback address that answers as `how`, under the channel key `key`.
    async fn machine(how: Machine, key: x25519_dalek::StaticSecret) -> (String, Arc<Handed>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let handed = Arc::new(Handed::default());
        let h = Arc::clone(&handed);
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let (key, h) = (key.clone(), Arc::clone(&h));
                tokio::spawn(async move {
                    let mut head = [0u8; 16];
                    let Ok(n) = tcp.peek(&mut head).await else { return };
                    if !head[..n].starts_with(b"GET /relay") {
                        h.elsewhere.fetch_add(1, SeqCst);
                        return;
                    }
                    if matches!(how, Machine::NoChannel) {
                        return;
                    }
                    let Ok(ws) = tokio_tungstenite::accept_async(tcp).await else { return };
                    let mut s = crate::transport::relayed::WsByteStream::new(ws);
                    let mut first = [0u8; 3];
                    if s.read_exact(&mut first).await.is_err() {
                        return;
                    }
                    let mut body = vec![0u8; usize::from(u16::from_be_bytes([first[1], first[2]]))];
                    if s.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    let Ok((mut rc, second)) = kotton_handshake::relay::RelayChannel::answer(&key, first[0], &body) else { return };
                    let now = h.open.fetch_add(1, SeqCst) + 1;
                    h.most.fetch_max(now, SeqCst);
                    h.second.lock().unwrap().push(std::time::Instant::now());
                    let _ = s.write_all(&second).await;
                    let _ = s.flush().await;
                    let mut len = [0u8; 2];
                    if s.read_exact(&mut len).await.is_ok() {
                        let mut frame = vec![0u8; usize::from(u16::from_be_bytes(len))];
                        if s.read_exact(&mut frame).await.is_ok() {
                            if let Ok(ask) = rc.channel().open(&frame) {
                                h.asks.lock().unwrap().push(ask.clone());
                                h.at.lock().unwrap().push(std::time::Instant::now());
                                if let Machine::Answers(answer) = how {
                                    if let Ok(sealed) = rc.channel().seal(&answer(&ask).encode()) {
                                        let _ = s.write_all(&sealed).await;
                                        let _ = s.flush().await;
                                    }
                                }
                            }
                        }
                    }
                    h.open.fetch_sub(1, SeqCst);
                });
            }
        });
        (url, handed)
    }

    fn in_process() -> Arc<dyn OwedReads> {
        Arc::new(HeldInProcess)
    }

    /// Reads owed as a device keeps them, in a record that outlives the process: `began` is when
    /// the process keeping them began, and `keeps` whether a mark is kept when asked.
    struct Kept {
        owed: Arc<Mutex<BTreeSet<[u8; 32]>>>,
        began: std::time::Instant,
        keeps: bool,
    }

    impl OwedReads for Kept {
        fn owed(&self, relay: &[u8; 32]) -> bool {
            self.owed.lock().unwrap().contains(relay)
        }
        fn owe(&self, relay: &[u8; 32]) -> bool {
            if self.keeps {
                self.owed.lock().unwrap().insert(*relay);
            }
            self.keeps
        }
        fn answered(&self, relay: &[u8; 32]) {
            self.owed.lock().unwrap().remove(relay);
        }
        fn began(&self) -> std::time::Instant {
            self.began
        }
    }

    fn montgomery(k: &SigningKey) -> x25519_dalek::StaticSecret {
        kotton_crypto::x25519::ed25519_priv_to_x25519(k)
    }

    fn the_rule(_: &[u8]) -> Answer {
        Answer::Operator(OperatorAnswer::Rule(kotton_wire::relay::RuleHeld {
            rule: kotton_wire::rendezvous::AdmissionRule::Anyone,
            mine: 0,
            invited: 0,
            opens: 0,
        }))
    }

    /// **A `host relay` verb's request and answer cross only inside a channel completed under the
    /// held key** (kotton-protocol, "What an operator says to a relay is an ask, and the relay's
    /// answer is the channel's"). At a machine that completes no channel, and one that completes
    /// one under another key than the relay's the credential holds, nothing is said; at the relay
    /// itself the ask is read inside the channel, signed by the operator over that channel, and the
    /// answer is the channel's. No machine is asked on any other route.
    #[tokio::test]
    async fn a_host_relay_verbs_request_and_answer_cross_only_inside_a_channel_completed_under_the_held_key() {
        let _one = ONE_CASE_AT_A_TIME.lock().await;
        let relay = SigningKey::from_bytes(&[0x61; 32]);
        let other = SigningKey::from_bytes(&[0x62; 32]);
        let operator = SigningKey::from_bytes(&[0x63; 32]);
        let held = relay.verifying_key().to_bytes();
        for (how, key) in [(Machine::NoChannel, &relay), (Machine::Answers(the_rule), &other)] {
            let (url, handed) = machine(how, montgomery(key)).await;
            let got = say_as_operator(&url, &held, &operator, &OperatorSays::Read, in_process()).await;
            assert!(matches!(got, Err(RendezvousError::NotTheRelay(_))), "not the relay: {got:?}");
            assert!(handed.asks.lock().unwrap().is_empty(), "the machine was said something");
            assert_eq!(handed.elsewhere.load(SeqCst), 0, "another route was tried");
        }
        let (url, handed) = machine(Machine::Answers(the_rule), montgomery(&relay)).await;
        let got = say_as_operator(&url, &held, &operator, &OperatorSays::Read, in_process()).await;
        assert!(matches!(got, Ok(OperatorAnswer::Rule(_))), "the relay's answer: {got:?}");
        let asks = handed.asks.lock().unwrap().clone();
        assert_eq!(asks.len(), 1, "one ask, in the channel");
        let ask = OperatorAsk::decode(&asks[0]).expect("an operator's ask");
        assert_eq!(ask.key, operator.verifying_key().to_bytes());
        assert!(ask.says == OperatorSays::Read);
        assert_eq!(handed.elsewhere.load(SeqCst), 0, "another route was tried");
    }

    /// **A device at a relay that does not know the kind says both meanings and tries no other
    /// route.** A relay of a build before an operator's ask answers it as any kind it does not
    /// know, not admitted: the device says the relay's own word with both things it may mean, and
    /// says the request on no other route, to that relay or to any.
    #[tokio::test]
    async fn a_device_at_a_relay_that_does_not_know_the_kind_says_both_meanings_and_tries_no_other_route() {
        let _one = ONE_CASE_AT_A_TIME.lock().await;
        let relay = SigningKey::from_bytes(&[0x64; 32]);
        let operator = SigningKey::from_bytes(&[0x65; 32]);
        let (url, handed) = machine(Machine::Answers(|_| Answer::NotAdmitted), montgomery(&relay)).await;
        let got = say_as_operator(&url, &relay.verifying_key().to_bytes(), &operator, &OperatorSays::Read, in_process()).await;
        let Err(e @ RendezvousError::NotAdmitted) = got else { panic!("not admitted: {got:?}") };
        let said = e.to_string();
        assert!(said.contains("by its own word"), "{said}");
        assert!(said.contains("not one of its operators") && said.contains("a build before an operator's ask"), "both meanings: {said}");
        assert_eq!(handed.asks.lock().unwrap().len(), 1, "said once, in the channel");
        assert_eq!(handed.elsewhere.load(SeqCst), 0, "another route was tried");
    }

    /// **One thing at a time, and nothing more until the answer or ten seconds; then a read
    /// before the set is said again.** A relay that reads a set and closes without an answer:
    /// the device says it did not answer, and that the set may have been kept, no sooner than
    /// ten seconds after it read the relay's second message. Two things said at once to it are
    /// said one after the other, never two channels at a time; and the set said again is said
    /// after a read, in a channel of its own.
    #[tokio::test]
    async fn one_thing_at_a_time_to_a_relay_and_a_read_before_a_set_is_said_again() {
        let _one = ONE_CASE_AT_A_TIME.lock().await;
        let relay = SigningKey::from_bytes(&[0x66; 32]);
        let operator = SigningKey::from_bytes(&[0x67; 32]);
        let held = relay.verifying_key().to_bytes();
        let set = OperatorSays::Set { rule: kotton_wire::rendezvous::AdmissionRule::Anyone, mine: None, invited: None, opens: None };
        let (silent, heard) = machine(Machine::Silent, montgomery(&relay)).await;
        let got = say_as_operator(&silent, &held, &operator, &set, in_process()).await;
        assert!(matches!(got, Err(RendezvousError::NoAnswer { set: true })), "{got:?}");
        assert!(got.unwrap_err().to_string().contains("the set may have been kept"));
        // From when the relay wrote its second message: the device read it no sooner.
        let written = heard.second.lock().unwrap()[0];
        assert!(written.elapsed() >= OPERATOR_ANSWER_WAIT, "said again before ten seconds: {:?}", written.elapsed());
        assert_eq!(heard.asks.lock().unwrap().len(), 1);

        // The relay answers again, at the same key: the set is said after a read.
        let (url, handed) = machine(Machine::Answers(the_rule), montgomery(&relay)).await;
        let (a, b) = tokio::join!(
            say_as_operator(&url, &held, &operator, &set, in_process()),
            say_as_operator(&url, &held, &operator, &OperatorSays::Read, in_process()),
        );
        assert!(a.is_ok() && b.is_ok(), "{a:?} {b:?}");
        let kinds: Vec<bool> = handed
            .asks
            .lock()
            .unwrap()
            .iter()
            .map(|ask| matches!(OperatorAsk::decode(ask).map(|a| a.says), Ok(OperatorSays::Set { .. })))
            .collect();
        let first_set = kinds.iter().position(|&set| set).expect("the set was said");
        assert!(first_set > 0 && !kinds[first_set - 1], "the set was said again before a read: {kinds:?}");
        assert_eq!(handed.most.load(SeqCst), 1, "two channels at once to the relay as its operator");
    }

    /// **A caller that stops waiting does not end what it said.** A set is said to a relay that
    /// reads it and closes without an answer, and the caller is dropped once the ask is written,
    /// as a verb's bound drops it. Nothing more is said to that relay as its operator until ten
    /// seconds have passed since the device read its second message, and the next set there is
    /// said after a read, in a channel of its own.
    #[tokio::test]
    async fn a_caller_dropped_after_the_ask_is_written_leaves_the_wait_and_the_read_owed() {
        let _one = ONE_CASE_AT_A_TIME.lock().await;
        let relay = SigningKey::from_bytes(&[0x68; 32]);
        let operator = SigningKey::from_bytes(&[0x69; 32]);
        let held = relay.verifying_key().to_bytes();
        let set = OperatorSays::Set { rule: kotton_wire::rendezvous::AdmissionRule::Anyone, mine: None, invited: None, opens: None };
        let (silent, heard) = machine(Machine::Silent, montgomery(&relay)).await;
        let written = async {
            while heard.asks.lock().unwrap().is_empty() {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        };
        tokio::select! {
            got = say_as_operator(&silent, &held, &operator, &set, in_process()) => panic!("answered before it was dropped: {got:?}"),
            () = written => {}
        }
        // The caller is gone. The relay answers again, at the same key.
        let (url, handed) = machine(Machine::Answers(the_rule), montgomery(&relay)).await;
        let got = say_as_operator(&url, &held, &operator, &set, in_process()).await;
        assert!(matches!(got, Ok(OperatorAnswer::Rule(_))), "{got:?}");
        assert_eq!(heard.asks.lock().unwrap().len(), 1, "the silent relay was said more");
        // From when the silent relay wrote its second message: the device read it no sooner, so
        // this holds however long the ask waited for its turn.
        let second = heard.second.lock().unwrap()[0];
        let first = handed.at.lock().unwrap()[0];
        assert!(
            first.duration_since(second) >= OPERATOR_ANSWER_WAIT,
            "said to the relay before ten seconds: {:?}",
            first.duration_since(second)
        );
        let kinds: Vec<bool> = handed
            .asks
            .lock()
            .unwrap()
            .iter()
            .map(|ask| matches!(OperatorAsk::decode(ask).map(|a| a.says), Ok(OperatorSays::Set { .. })))
            .collect();
        assert_eq!(kinds, [false, true], "the next set was not said after a read");
    }

    /// **A process just begun says nothing as an operator for ten seconds.** What a process that
    /// ended said may still be in the air, and no time of it is kept: a device whose process began
    /// just now says its first ask no sooner than ten seconds after it began, a read included.
    #[tokio::test]
    async fn a_process_just_begun_says_nothing_as_an_operator_for_ten_seconds() {
        let _one = ONE_CASE_AT_A_TIME.lock().await;
        let relay = SigningKey::from_bytes(&[0x6a; 32]);
        let operator = SigningKey::from_bytes(&[0x6b; 32]);
        let (url, handed) = machine(Machine::Answers(the_rule), montgomery(&relay)).await;
        let began = std::time::Instant::now();
        let kept = Arc::new(Kept { owed: Arc::default(), began, keeps: true });
        let got = say_as_operator(&url, &relay.verifying_key().to_bytes(), &operator, &OperatorSays::Read, kept).await;
        assert!(matches!(got, Ok(OperatorAnswer::Rule(_))), "{got:?}");
        let first = handed.second.lock().unwrap()[0];
        assert!(first.duration_since(began) >= OPERATOR_ANSWER_WAIT, "said as an operator before ten seconds: {:?}", first.duration_since(began));
    }

    /// **A set whose mark cannot be kept is not said.** The mark that a read is owed is written
    /// before every set, so a process that ends with the set in the air leaves it; where it cannot
    /// be written the set is refused as such, and the relay is said nothing.
    #[tokio::test]
    async fn a_set_whose_owed_read_cannot_be_marked_is_not_said() {
        let _one = ONE_CASE_AT_A_TIME.lock().await;
        let relay = SigningKey::from_bytes(&[0x6c; 32]);
        let operator = SigningKey::from_bytes(&[0x6d; 32]);
        let set = OperatorSays::Set { rule: kotton_wire::rendezvous::AdmissionRule::Anyone, mine: None, invited: None, opens: None };
        let (url, handed) = machine(Machine::Answers(the_rule), montgomery(&relay)).await;
        let long_ago = std::time::Instant::now().checked_sub(OPERATOR_ANSWER_WAIT).unwrap_or_else(std::time::Instant::now);
        let unkept = Arc::new(Kept { owed: Arc::default(), began: long_ago, keeps: false });
        let got = say_as_operator(&url, &relay.verifying_key().to_bytes(), &operator, &set, unkept).await;
        assert!(matches!(got, Err(RendezvousError::NotRecorded)), "{got:?}");
        assert!(handed.asks.lock().unwrap().is_empty(), "a set was said with no mark kept");
    }

    /// **A read owed outlasts the process: the mark is written before the set and cleared by the
    /// answer.** On a runtime that ends while a set is in the air, the mark stands; on a fresh one,
    /// whose process began just now, the next set at that relay is said after a read, no sooner
    /// than ten seconds after it began, and the read's answer and the set's clear the mark.
    #[test]
    fn a_read_owed_is_kept_across_a_runtime_that_ended_and_made_before_the_next_set() {
        let runtime = || tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let relay = SigningKey::from_bytes(&[0x6e; 32]);
        let operator = SigningKey::from_bytes(&[0x6f; 32]);
        let held = relay.verifying_key().to_bytes();
        let set = OperatorSays::Set { rule: kotton_wire::rendezvous::AdmissionRule::Anyone, mine: None, invited: None, opens: None };
        let record: Arc<Mutex<BTreeSet<[u8; 32]>>> = Arc::default();
        let long_ago = std::time::Instant::now().checked_sub(OPERATOR_ANSWER_WAIT).unwrap_or_else(std::time::Instant::now);

        let first = runtime();
        first.block_on(async {
            let _one = ONE_CASE_AT_A_TIME.lock().await;
            let (silent, heard) = machine(Machine::Silent, montgomery(&relay)).await;
            let kept = Arc::new(Kept { owed: Arc::clone(&record), began: long_ago, keeps: true });
            let (operator, set) = (operator.clone(), set.clone());
            let said = tokio::spawn(async move { say_as_operator(&silent, &held, &operator, &set, kept).await });
            while heard.asks.lock().unwrap().is_empty() {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            assert!(!said.is_finished(), "the set was answered");
        });
        // The process ends with the set in the air.
        first.shutdown_background();
        assert!(record.lock().unwrap().contains(&held), "no read is owed after a set left in the air");

        runtime().block_on(async {
            let _one = ONE_CASE_AT_A_TIME.lock().await;
            let (url, handed) = machine(Machine::Answers(the_rule), montgomery(&relay)).await;
            let began = std::time::Instant::now();
            let kept = Arc::new(Kept { owed: Arc::clone(&record), began, keeps: true });
            let got = say_as_operator(&url, &held, &operator, &set, kept).await;
            assert!(matches!(got, Ok(OperatorAnswer::Rule(_))), "{got:?}");
            let kinds: Vec<bool> = handed
                .asks
                .lock()
                .unwrap()
                .iter()
                .map(|ask| matches!(OperatorAsk::decode(ask).map(|a| a.says), Ok(OperatorSays::Set { .. })))
                .collect();
            assert_eq!(kinds, [false, true], "the next set after a restart was not said after a read");
            let first = handed.second.lock().unwrap()[0];
            assert!(first.duration_since(began) >= OPERATOR_ANSWER_WAIT, "said as an operator before ten seconds");
        });
        assert!(record.lock().unwrap().is_empty(), "the mark stands after the relay answered");
    }

    /// A stand's tag is the relay's own computation: HMAC-SHA256 under the key over
    /// `stand_tag_input`. Two channels' tags differ, and the key never prints.
    #[test]
    fn a_tag_is_the_mac_the_relay_checks_and_changes_every_channel() {
        let key = AdmissionKey::from_bytes([9u8; 32]);
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&[9u8; 32]).unwrap();
        mac.update(&kotton_wire::relay::stand_tag_input(&[1; 32], &[2; 32]));
        assert_eq!(key.stand_tag(&[1; 32], &[2; 32]), <[u8; 32]>::from(mac.finalize().into_bytes()));
        assert_ne!(key.stand_tag(&[1; 32], &[2; 32]), key.stand_tag(&[3; 32], &[2; 32]));
        assert_eq!(AdmissionKey::parse(&key.to_text()), Some(key.clone()));
        assert!(!format!("{key:?}").contains(&key.to_text()));
        assert_eq!(AdmissionKey::parse("short"), None);
    }
}
