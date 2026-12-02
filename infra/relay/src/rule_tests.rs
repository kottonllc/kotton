// SPDX-License-Identifier: AGPL-3.0-or-later
//! The relay's one rule, at its real doors
//! (`TASK-a-relays-admission-rule-is-set-by-its-operator-over-the-wire`).
//!
//! Every test here runs the relay's own router on a real socket and speaks to it
//! as a device does: a stand, an open and what an operator says, each in the
//! relay's channel. A refusal is the channel's one answer, not admitted.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::{Signer, SigningKey};
use kotton_wire::relay::{operator_signing_input, OperatorAnswer, OperatorAsk, OperatorSays, RuleHeld};
use kotton_wire::rendezvous::AdmissionRule;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

use crate::admission::{self, Admission, RuleState, Tier};
use crate::channel::tests::{stand, Holder};
use crate::circuit::Circuits;
use kotton_wire::relay::Answer;
use crate::server::{build_router, AppState};

// ---------------------------------------------------------------------------
// A device, an operator, and a relay to meet them
// ---------------------------------------------------------------------------

pub(crate) fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// A handle: a key that signs, under a `did:key` that names nobody. What a
/// device presents at a relay.
struct Handle {
    sk: SigningKey,
    did: String,
}

impl Handle {
    fn new() -> Self {
        let sk = SigningKey::from_bytes(&rand::random::<[u8; 32]>());
        let mut prefixed = vec![0xed_u8, 0x01];
        prefixed.extend_from_slice(sk.verifying_key().as_bytes());
        let did = format!("did:key:z{}", bs58::encode(&prefixed).into_string());
        Self { sk, did }
    }

    /// The handle's label: the key it signs with, which it stands under.
    fn label(&self) -> [u8; 32] {
        self.sk.verifying_key().to_bytes()
    }

    /// Stand under this handle, with a tag under `key` if given.
    async fn stand(&self, addr: &str, key: Option<&[u8; 32]>) -> Result<Holder, Option<Answer>> {
        stand(addr, &self.sk, key).await
    }

    /// Open the door `target` stands at, in a channel, with a tag under `key` if given: the
    /// answer, read within a second. An admitted open to a door its holder does not come to is
    /// answered only when the relay's wait for the holder runs out, so `None` here is an open
    /// the relay admitted and is waiting on.
    async fn open(&self, addr: &str, target: &Handle, key: Option<&[u8; 32]>) -> Option<Answer> {
        let (mut conn, mut ch) = crate::channel::tests::channel(addr).await;
        let open = crate::channel::tests::open_over(&ch, &self.sk, &target.label(), key);
        let ask = crate::channel::tests::sealed_ask(&ch, &open);
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            crate::channel::tests::ask(&mut conn, &mut ch, &ask),
        )
        .await
        .ok()
        .flatten()
    }

    /// A header in the `Ed25519` scheme: the handle's `did:key`, a time and a signature over the
    /// two. No route reads it; a case shows it admits nothing.
    fn header(&self) -> String {
        let ts = now();
        let sig = URL_SAFE_NO_PAD.encode(self.sk.sign(format!("{}\n{ts}", self.did).as_bytes()).to_bytes());
        format!("Ed25519 fingerprint={} ts={ts} sig={sig}", self.did)
    }
}

fn key() -> [u8; 32] {
    rand::random()
}

/// An operator: an Ed25519 key, enrolled at the relay by its hex.
pub(crate) struct Operator {
    sk: SigningKey,
}

impl Operator {
    pub(crate) fn new() -> Self {
        Self {
            sk: SigningKey::from_bytes(&rand::random::<[u8; 32]>()),
        }
    }

    pub(crate) fn hex(&self) -> String {
        self.sk
            .verifying_key()
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// The operator's key, as the ask names it.
    pub(crate) fn key(&self) -> [u8; 32] {
        self.sk.verifying_key().to_bytes()
    }

    /// What this operator says in the channel of `hash`: the ask, signed over the hash.
    pub(crate) fn ask(&self, hash: &[u8; 32], says: &OperatorSays) -> Vec<u8> {
        let signed = OperatorAsk::signed_part(&self.key(), says);
        let signature = self.sk.sign(&operator_signing_input(hash, &signed)).to_bytes();
        OperatorAsk { key: self.key(), says: says.clone(), signature }.encode().to_vec()
    }

    /// `signed`, as written, under this operator's signature over the channel of `hash`: an ask
    /// whose signature holds whatever its places say.
    pub(crate) fn sign_as_written(&self, hash: &[u8; 32], signed: &[u8]) -> Vec<u8> {
        let signature = self.sk.sign(&operator_signing_input(hash, signed)).to_bytes();
        [signed, &signature[..]].concat()
    }
}

pub(crate) fn state_dir() -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "kotton-relay-rule-{}",
        hex_of(&rand::random::<[u8; 8]>())
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A created relay whose operator's first set was *anyone* — what the tests
/// that narrow a rule start from. Written as the set leaves it.
fn set_to_anyone_first(dir: &std::path::Path) {
    let state = RuleState { rule: AdmissionRule::Anyone, ..RuleState::default() };
    std::fs::write(dir.join("rule.json"), serde_json::to_vec_pretty(&state).unwrap()).unwrap();
}

fn hex_of(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn rule_state(rule: AdmissionRule, mine: Option<[u8; 32]>, invited: Option<[u8; 32]>) -> RuleState {
    RuleState {
        rule,
        mine: Tier {
            epoch: mine.is_some() as u64,
            current: mine,
            previous: None,
        },
        invited: Tier {
            epoch: invited.is_some() as u64,
            current: invited,
            previous: None,
        },
        opens: Tier::default(),
    }
}

async fn serve(admission: Admission) -> (String, Arc<AppState>) {
    serve_carrying_to(admission, Vec::new()).await
}

/// [`serve`], carrying to `named` outside the class as its operator named them.
async fn serve_carrying_to(admission: Admission, named: Vec<std::net::SocketAddr>) -> (String, Arc<AppState>) {
    let state = Arc::new(AppState {
        admission,
        circuits: Circuits::new(),
        identity: crate::identity::RelayKey::in_memory(),
        operator_asks: Default::default(),
        unasked: Default::default(),
        outward: crate::carry::Outward::new(named, crate::carry::AT_ONCE, Default::default()),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let router = build_router(state.clone());
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    (addr, state)
}

/// Upgrade to a WebSocket at `path` with an `Authorization` header. `Ok` holds the open socket;
/// `Err` is the status the upgrade was refused with.
async fn upgrade(addr: &str, path: &str, auth: &str) -> Result<Ws, u16> {
    let mut req = format!("ws://{addr}{path}").into_client_request().unwrap();
    req.headers_mut()
        .insert("Authorization", auth.parse().unwrap());
    match tokio_tungstenite::connect_async(req).await {
        Ok((ws, _)) => Ok(ws),
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => Err(resp.status().as_u16()),
        Err(e) => panic!("the upgrade failed for a reason that is not a refusal: {e}"),
    }
}

/// One HTTP/1.1 request, `Connection: close`; the status and the body.
pub(crate) async fn http(
    addr: &str,
    method: &str,
    path: &str,
    auth: Option<&str>,
    body: &[u8],
) -> (u16, String) {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(a) = auth {
        req.push_str(&format!("Authorization: {a}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    s.write_all(body).await.unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    let text = String::from_utf8_lossy(&out).to_string();
    let status = text.split_whitespace().nth(1).unwrap().parse().unwrap();
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body)
}

/// Say `says` to the relay at `addr` as `op`, in a channel of its own, and read the one answer.
pub(crate) async fn operator_says(addr: &str, op: &Operator, says: &OperatorSays) -> Option<Answer> {
    let (mut conn, mut ch) = crate::channel::tests::channel(addr).await;
    let ask = op.ask(ch.hash(), says);
    crate::channel::tests::ask(&mut conn, &mut ch, &ask).await
}

/// A set of `rule`, naming each key given.
pub(crate) fn set_of(rule: AdmissionRule, mine: Option<&[u8; 32]>, invited: Option<&[u8; 32]>, opens: Option<&[u8; 32]>) -> OperatorSays {
    OperatorSays::Set { rule, mine: mine.copied(), invited: invited.copied(), opens: opens.copied() }
}

/// The rule an answer gives, where it is the rule; a panic naming the answer where it is not.
fn the_rule(answer: Option<Answer>) -> RuleHeld {
    match answer {
        Some(Answer::Operator(OperatorAnswer::Rule(held))) => held,
        other => panic!("the answer was not the rule: {other:?}"),
    }
}

/// Whether an answer says a set was not kept, of any of the three.
fn not_kept(answer: &Option<Answer>) -> bool {
    matches!(
        answer,
        Some(Answer::Operator(OperatorAnswer::NoKeyTheRuleReads(_) | OperatorAnswer::OpensStands(_) | OperatorAnswer::CouldNotKeep(_)))
    )
}

/// Each door a device passes, asked as `handle` with a tag under `key`.
/// A reservation to open a circuit to is held by `target` first.
struct Doors {
    reserve: Result<(), Option<Answer>>,
    open: Option<Answer>,
    /// Whether the target's holder was told of the open, where the case holds it.
    told: Option<bool>,
}

async fn doors(
    addr: &str,
    handle: &Handle,
    key: Option<&[u8; 32]>,
    target: &Handle,
    holder: Option<&mut Holder>,
) -> Doors {
    let reserve = handle.stand(addr, key).await.map(|_| ());
    let open = handle.open(addr, target, key).await;
    let told = match holder {
        Some(h) => Some(
            tokio::time::timeout(std::time::Duration::from_secs(2), h.value())
                .await
                .ok()
                .flatten()
                .is_some(),
        ),
        None => None,
    };
    Doors {
        reserve,
        open,
        told,
    }
}

fn refused_everywhere(d: &Doors, who: &str) {
    assert_eq!(
        d.reserve.as_ref().err(),
        Some(&Some(Answer::NotAdmitted)),
        "{who} was not refused a reservation in the channel"
    );
    assert_eq!(
        d.open,
        Some(Answer::NotAdmitted),
        "{who} was not refused a circuit in the channel"
    );
    assert_ne!(d.told, Some(true), "{who}'s open was told to the door's holder");
}

fn admitted_everywhere(d: &Doors, who: &str) {
    assert!(
        d.reserve.is_ok(),
        "{who} was refused a reservation: {:?}",
        d.reserve.as_ref().err()
    );
    assert_ne!(d.open, Some(Answer::NotAdmitted), "{who} was refused a circuit");
    assert_eq!(d.told, Some(true), "{who}'s open was not told to the door's holder");
}

type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// A reservation held by one of the operator's own devices, for a circuit to be
/// opened to. The holder is returned so the reservation lasts the test.
async fn target(addr: &str, mine: &[u8; 32]) -> (Handle, Holder) {
    let t = Handle::new();
    let holder = t.stand(addr, Some(mine)).await.expect("the target stands");
    (t, holder)
}

// ---------------------------------------------------------------------------
// The doors, under each rule
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_stranger_is_refused_at_the_upgrade_under_only_my_devices() {
    let (mine, invited) = (key(), key());
    let (addr, state) = serve(Admission::in_memory(&Operator::new().hex(), rule_state(
        AdmissionRule::OnlyMyDevices,
        Some(mine),
        Some(invited),
    )))
    .await;
    let (t, mut hold) = target(&addr, &mine).await;

    let stranger = Handle::new();
    refused_everywhere(
        &doors(&addr, &stranger, None, &t, Some(&mut hold)).await,
        "a handle with no tag",
    );
    refused_everywhere(
        &doors(&addr, &Handle::new(), Some(&key()), &t, Some(&mut hold)).await,
        "a tag under a key nobody set",
    );
    assert_eq!(
        state.circuits.holders_of(&stranger.label()),
        0,
        "a refused handle holds a reservation anyway"
    );

    // And the operator's own device, under the key it was given, passes every one.
    admitted_everywhere(
        &doors(&addr, &Handle::new(), Some(&mine), &t, Some(&mut hold)).await,
        "the operator's own device",
    );
}

#[tokio::test]
async fn a_contacts_device_is_admitted_under_the_people_i_invite_and_refused_under_only_my_devices()
{
    let (mine, invited) = (key(), key());
    let dir = state_dir();
    let op = Operator::new();
    crate::instance::create(&dir, &op.hex(), "").unwrap();
    let (addr, _state) = serve(Admission::open(&dir).unwrap()).await;

    the_rule(operator_says(&addr, &op, &set_of(AdmissionRule::PeopleIInvite, Some(&mine), Some(&invited), None)).await);
    let (t, mut hold) = target(&addr, &mine).await;

    // A contact holds the key the people the operator invites are handed.
    let contact = Handle::new();
    admitted_everywhere(
        &doors(&addr, &contact, Some(&invited), &t, Some(&mut hold)).await,
        "a contact's device",
    );
    admitted_everywhere(
        &doors(&addr, &Handle::new(), Some(&mine), &t, Some(&mut hold)).await,
        "the operator's own device",
    );
    refused_everywhere(
        &doors(&addr, &Handle::new(), None, &t, Some(&mut hold)).await,
        "a stranger",
    );

    // The rule narrows; the same contact, the same key, is refused at once.
    the_rule(operator_says(&addr, &op, &set_of(AdmissionRule::OnlyMyDevices, None, None, None)).await);
    refused_everywhere(
        &doors(&addr, &contact, Some(&invited), &t, Some(&mut hold)).await,
        "a contact under only my devices",
    );
    admitted_everywhere(
        &doors(&addr, &Handle::new(), Some(&mine), &t, Some(&mut hold)).await,
        "the operator's own device",
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn anyone_admits_every_signed_handle() {
    let mine = key();
    let (addr, _state) = serve(Admission::in_memory(&Operator::new().hex(), rule_state(
        AdmissionRule::Anyone,
        Some(mine),
        None,
    )))
    .await;
    let (t, mut hold) = target(&addr, &mine).await;

    admitted_everywhere(
        &doors(&addr, &Handle::new(), None, &t, Some(&mut hold)).await,
        "a signed handle with no tag",
    );
    admitted_everywhere(
        &doors(&addr, &Handle::new(), Some(&key()), &t, Some(&mut hold)).await,
        "a signed handle with any tag",
    );

    // What *anyone* still refuses is a handle that did not sign: the one key it
    // does not admit is one the caller cannot prove it holds.
    let forger = Handle::new();
    let (mut conn, mut ch) = crate::channel::tests::channel(&addr).await;
    let mut stand = crate::channel::tests::stand_by(ch.hash(), &forger.sk, None);
    stand.label = Handle::new().label();
    assert_eq!(
        crate::channel::tests::ask(&mut conn, &mut ch, &stand.encode().unwrap()).await,
        Some(Answer::NotAdmitted),
        "a stand its label did not sign"
    );
    let (mut conn, mut ch) = crate::channel::tests::channel(&addr).await;
    let mut open = crate::channel::tests::open_over(&ch, &forger.sk, &t.label(), None);
    open.caller = Handle::new().label();
    let made = crate::channel::tests::sealed_ask(&ch, &open);
    assert_eq!(
        crate::channel::tests::ask(&mut conn, &mut ch, &made).await,
        Some(Answer::NotAdmitted),
        "an open its caller's label did not sign"
    );
}

#[tokio::test]
async fn a_tag_under_the_previous_epochs_key_is_admitted_and_one_older_is_refused() {
    let dir = state_dir();
    let op = Operator::new();
    crate::instance::create(&dir, &op.hex(), "").unwrap();
    let (addr, _state) = serve(Admission::open(&dir).unwrap()).await;

    let (k0, k1, k2) = (key(), key(), key());
    for (i, k) in [k0, k1, k2].iter().enumerate() {
        assert_eq!(
            the_rule(operator_says(&addr, &op, &set_of(AdmissionRule::OnlyMyDevices, Some(k), None, None)).await),
            RuleHeld { rule: AdmissionRule::OnlyMyDevices, mine: i as u64 + 1, invited: 0, opens: 0 }
        );
    }
    let reserve = |k: [u8; 32]| {
        let addr = addr.clone();
        async move { Handle::new().stand(&addr, Some(&k)).await.map(|_| ()) }
    };
    assert!(reserve(k2).await.is_ok(), "the current key is refused");
    assert!(reserve(k1).await.is_ok(), "the previous epoch's key is refused, so a device that has not learned the new one is locked out in between");
    assert_eq!(
        reserve(k0).await.err(),
        Some(Some(Answer::NotAdmitted)),
        "a key two rotations old is still admitted"
    );
    let _ = std::fs::remove_dir_all(dir);
}

// ---------------------------------------------------------------------------
// The operator
// ---------------------------------------------------------------------------

/// **An operator's ask is admitted by the operators the relay's state names and its signature,
/// and by nothing else** (kotton-protocol, "What an operator says to a relay is an ask, and the
/// relay's answer is the channel's"). A key that signs well and is no operator's is not admitted,
/// read and set alike; the operator's key over another channel's hash, or over an ask it did not
/// sign, is not admitted; a key removed at the relay's machine is not admitted at its next ask,
/// with no restart. The operator reads, then sets, and the set holds.
#[tokio::test]
async fn only_the_operator_key_reads_or_sets_the_rule() {
    let dir = state_dir();
    let op = Operator::new();
    crate::instance::create(&dir, &op.hex(), "").unwrap();
    set_to_anyone_first(&dir);
    let (addr, state) = serve(Admission::open(&dir).unwrap()).await;
    let mine = key();
    let set = set_of(AdmissionRule::OnlyMyDevices, Some(&mine), None, None);

    // A key that signs well and is not enrolled: not admitted, read and set alike.
    let stranger = Operator::new();
    assert_eq!(operator_says(&addr, &stranger, &OperatorSays::Read).await, Some(Answer::NotAdmitted));
    assert_eq!(operator_says(&addr, &stranger, &set).await, Some(Answer::NotAdmitted));

    // The operator's key over an ask it did not sign: not admitted.
    let (mut conn, mut ch) = crate::channel::tests::channel(&addr).await;
    let mut ask = op.ask(ch.hash(), &OperatorSays::Read);
    let read_signature = ask[kotton_wire::relay::OPERATOR_SIGNED_LEN..].to_vec();
    ask = op.ask(ch.hash(), &set);
    ask[kotton_wire::relay::OPERATOR_SIGNED_LEN..].copy_from_slice(&read_signature);
    assert_eq!(crate::channel::tests::ask(&mut conn, &mut ch, &ask).await, Some(Answer::NotAdmitted));
    assert_eq!(state.admission.rule(), AdmissionRule::Anyone, "a set not admitted changed the rule");

    // The operator: reads, then sets.
    assert_eq!(
        the_rule(operator_says(&addr, &op, &OperatorSays::Read).await),
        RuleHeld { rule: AdmissionRule::Anyone, mine: 0, invited: 0, opens: 0 }
    );
    the_rule(operator_says(&addr, &op, &set).await);
    assert_eq!(state.admission.rule(), AdmissionRule::OnlyMyDevices);

    // Removed at the relay's machine: the next ask is not admitted, with no restart.
    // Another operator is enrolled first, because the last is never revoked.
    admission::enrol_operator(&dir, &Operator::new().hex()).unwrap();
    assert_eq!(
        admission::revoke_operator(&dir, admission::Revoke::One(&op.hex())).unwrap(),
        1
    );
    assert_eq!(operator_says(&addr, &op, &OperatorSays::Read).await, Some(Answer::NotAdmitted));
    assert_eq!(
        operator_says(&addr, &op, &set_of(AdmissionRule::Anyone, None, None, None)).await,
        Some(Answer::NotAdmitted)
    );
    assert_eq!(
        state.admission.rule(),
        AdmissionRule::OnlyMyDevices,
        "a revoked operator set the rule"
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// **The same ask under another channel's hash is not admitted.** An operator's ask made over one
/// channel's hash, said in another channel, is not admitted, and the rule is as it was: what an
/// operator says is good for one channel.
#[tokio::test]
async fn the_same_ask_under_another_channels_hash_is_not_admitted() {
    let dir = state_dir();
    let op = Operator::new();
    crate::instance::create(&dir, &op.hex(), "").unwrap();
    set_to_anyone_first(&dir);
    let (addr, state) = serve(Admission::open(&dir).unwrap()).await;
    let set = set_of(AdmissionRule::OnlyMyDevices, Some(&key()), None, None);
    let (mut first, mut first_ch) = crate::channel::tests::channel(&addr).await;
    let ask = op.ask(first_ch.hash(), &set);
    let (mut second, mut second_ch) = crate::channel::tests::channel(&addr).await;
    assert_ne!(first_ch.hash(), second_ch.hash());
    assert_eq!(crate::channel::tests::ask(&mut second, &mut second_ch, &ask).await, Some(Answer::NotAdmitted));
    assert_eq!(state.admission.rule(), AdmissionRule::Anyone, "an ask made over another channel set the rule");
    // Said in the channel it was made over, it is the operator's.
    the_rule(crate::channel::tests::ask(&mut first, &mut first_ch, &ask).await);
    assert_eq!(state.admission.rule(), AdmissionRule::OnlyMyDevices);
    let _ = std::fs::remove_dir_all(dir);
}

/// **Two sets inside one second are both kept, and many more than thirty.** No time is in an
/// operator's ask and none is kept of a set, so sets said one after another, each in its own
/// channel and each naming a new key for *invited*, are each kept, in the order they were read:
/// the count of *invited* is the number said, within whatever second they fall.
#[tokio::test]
async fn two_sets_inside_one_second_are_both_kept_and_many_more_than_thirty() {
    let dir = state_dir();
    let op = Operator::new();
    crate::instance::create(&dir, &op.hex(), "").unwrap();
    let (addr, state) = serve(Admission::open(&dir).unwrap()).await;
    let mine = key();
    let started = std::time::Instant::now();
    let a = the_rule(operator_says(&addr, &op, &set_of(AdmissionRule::PeopleIInvite, Some(&mine), Some(&key()), None)).await);
    let b = the_rule(operator_says(&addr, &op, &set_of(AdmissionRule::PeopleIInvite, None, Some(&key()), None)).await);
    assert!(started.elapsed() < std::time::Duration::from_secs(1), "the two sets took a second or more");
    assert_eq!((a.invited, b.invited), (1, 2), "the second set in one second was not kept");
    let mut last = key();
    for n in 3..=64u64 {
        last = key();
        assert_eq!(the_rule(operator_says(&addr, &op, &set_of(AdmissionRule::PeopleIInvite, None, Some(&last), None)).await).invited, n);
    }
    assert_eq!(state.admission.snapshot().invited.current, Some(last), "the last set read stands");
    let _ = std::fs::remove_dir_all(dir);
}

/// **The operator's standing reaches the rule and nothing else.** The operator's key presented as
/// a handle is a stranger's; an ask of the operator's kind that says neither of the two is not
/// admitted and enrols nobody; and a read answers counts, never a key a device could admit with.
#[tokio::test]
async fn the_operator_standing_reaches_the_rule_and_nothing_else() {
    let dir = state_dir();
    let op = Operator::new();
    crate::instance::create(&dir, &op.hex(), "").unwrap();
    let mine = key();
    std::fs::write(
        dir.join("rule.json"),
        serde_json::to_vec(&rule_state(AdmissionRule::OnlyMyDevices, Some(mine), None)).unwrap(),
    )
    .unwrap();
    let (addr, _state) = serve(Admission::open(&dir).unwrap()).await;
    let (t, mut hold) = target(&addr, &mine).await;

    // The open's header route is no route, whatever header it carries.
    assert_eq!(
        upgrade(&addr, &format!("/relay/open?to={}", t.did), &t.header())
            .await
            .err(),
        Some(404),
        "no route reads an open from a header"
    );

    // The operator's key presented as a handle is a stranger's: being an operator
    // admits nothing at the door the rule keeps.
    let as_handle = {
        let mut prefixed = vec![0xed_u8, 0x01];
        prefixed.extend_from_slice(op.sk.verifying_key().as_bytes());
        Handle {
            sk: op.sk.clone(),
            did: format!("did:key:z{}", bs58::encode(&prefixed).into_string()),
        }
    };
    refused_everywhere(
        &doors(&addr, &as_handle, None, &t, Some(&mut hold)).await,
        "the operator's key as a handle",
    );

    // Two things and no third: an ask that says neither enrols nobody.
    let (mut conn, mut ch) = crate::channel::tests::channel(&addr).await;
    let mut third = op.ask(ch.hash(), &OperatorSays::Read);
    third[33] = 3;
    let signed = third[..kotton_wire::relay::OPERATOR_SIGNED_LEN].to_vec();
    let signature = op.sk.sign(&operator_signing_input(ch.hash(), &signed)).to_bytes();
    third[kotton_wire::relay::OPERATOR_SIGNED_LEN..].copy_from_slice(&signature);
    assert_eq!(crate::channel::tests::ask(&mut conn, &mut ch, &third).await, Some(Answer::NotAdmitted));
    assert_eq!(
        std::fs::read_to_string(dir.join("operators"))
            .unwrap()
            .lines()
            .count(),
        1
    );

    // And a read answers counts, never a key a device could admit with.
    let read = operator_says(&addr, &op, &OperatorSays::Read).await.expect("an answer");
    assert!(
        !read.encode().windows(32).any(|w| w == mine),
        "the rule's read handed out the key"
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// **A set the relay could not keep says which of the three, and nothing changed.** A rule whose
/// key nobody was given is answered that the rule named reads a key for which the relay would
/// then hold none, and the rule is as it was.
#[tokio::test]
async fn a_rule_whose_key_nobody_was_given_is_refused_rather_than_set() {
    let dir = state_dir();
    let op = Operator::new();
    crate::instance::create(&dir, &op.hex(), "").unwrap();
    set_to_anyone_first(&dir);
    let (addr, state) = serve(Admission::open(&dir).unwrap()).await;
    let before = std::fs::read(dir.join("rule.json")).unwrap();
    for rule in [AdmissionRule::OnlyMyDevices, AdmissionRule::PeopleIInvite] {
        let answer = operator_says(&addr, &op, &set_of(rule, None, None, None)).await;
        assert!(
            matches!(answer, Some(Answer::Operator(OperatorAnswer::NoKeyTheRuleReads(held))) if held.rule == AdmissionRule::Anyone),
            "{rule:?} with no key: {answer:?}"
        );
    }
    let answer = operator_says(&addr, &op, &set_of(AdmissionRule::PeopleIInvite, Some(&key()), None, None)).await;
    assert!(
        matches!(answer, Some(Answer::Operator(OperatorAnswer::NoKeyTheRuleReads(_)))),
        "the people I invite with no key for them: {answer:?}"
    );
    assert_eq!(state.admission.rule(), AdmissionRule::Anyone);
    assert_eq!(state.admission.snapshot().mine.epoch, 0, "a set not kept moved a count");
    assert_eq!(std::fs::read(dir.join("rule.json")).unwrap(), before, "a set not kept wrote the rule");
    let _ = std::fs::remove_dir_all(dir);
}

/// **A set that changes nothing is answered the rule**, and writes nothing: the rule held named
/// with no key, and the keys already read first in each place named again, each answer the rule
/// and its counts as they were, and the rule's file is as it was.
#[tokio::test]
async fn a_set_that_changes_nothing_is_answered_the_rule() {
    let dir = state_dir();
    let op = Operator::new();
    crate::instance::create(&dir, &op.hex(), "").unwrap();
    let (addr, _state) = serve(Admission::open(&dir).unwrap()).await;
    // A created relay holds *only my devices* with no key, and a set of that, naming none, is the rule.
    assert_eq!(
        the_rule(operator_says(&addr, &op, &set_of(AdmissionRule::OnlyMyDevices, None, None, None)).await),
        RuleHeld { rule: AdmissionRule::OnlyMyDevices, mine: 0, invited: 0, opens: 0 }
    );
    assert!(!dir.join("rule.json").exists(), "a set that changed nothing wrote the rule");
    let keys = Keys::new();
    let set = set_of(AdmissionRule::PeopleIInvite, Some(&keys.mine), Some(&keys.invited), Some(&keys.opens));
    let held = the_rule(operator_says(&addr, &op, &set).await);
    let kept = std::fs::read(dir.join("rule.json")).unwrap();
    assert_eq!(the_rule(operator_says(&addr, &op, &set).await), held, "a set said twice is a set said once");
    assert_eq!(the_rule(operator_says(&addr, &op, &set_of(AdmissionRule::PeopleIInvite, None, None, None)).await), held);
    assert_eq!(std::fs::read(dir.join("rule.json")).unwrap(), kept, "a set that changed nothing wrote the rule");
    let _ = std::fs::remove_dir_all(dir);
}

/// **A set the relay could not keep is answered so, and nothing changed.** With the rule's file
/// a directory, the disk does not take the set: it is answered that the relay could not keep it,
/// with the rule it holds, and the rule and the reservations held are as they were.
#[tokio::test]
async fn a_set_the_relay_could_not_keep_is_answered_so_and_nothing_changed() {
    let dir = state_dir();
    let op = Operator::new();
    crate::instance::create(&dir, &op.hex(), "").unwrap();
    set_to_anyone_first(&dir);
    let (addr, state) = serve(Admission::open(&dir).unwrap()).await;
    let _held = Handle::new().stand(&addr, None).await.expect("anyone stands");
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    std::fs::remove_file(dir.join("rule.json")).unwrap();
    std::fs::create_dir(dir.join("rule.json")).unwrap();
    let answer = operator_says(&addr, &op, &set_of(AdmissionRule::OnlyMyDevices, Some(&key()), None, None)).await;
    assert!(
        matches!(answer, Some(Answer::Operator(OperatorAnswer::CouldNotKeep(held))) if held == RuleHeld { rule: AdmissionRule::Anyone, mine: 0, invited: 0, opens: 0 }),
        "{answer:?}"
    );
    assert_eq!(state.admission.rule(), AdmissionRule::Anyone, "a set not kept changed the rule");
    assert_eq!(state.circuits.reservation_count(), 1, "a set not kept ended a reservation");
    let _ = std::fs::remove_dir_all(dir);
}

// ---------------------------------------------------------------------------
// What the relay keeps
// ---------------------------------------------------------------------------

/// Everything the relay writes to its log while the run below runs, at the most verbose level.
#[derive(Clone, Default)]
struct Written(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Written {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The relay's log, every line any test of this binary makes it write, under the relay's own
/// filter ([`crate::log_filter`]) at its most verbose (`trace`): the relay's lines and its
/// libraries', those written through the `log` facade included, since the subscriber is set as
/// the process's default with the `log` bridge (`try_init`), so no line is missed for being
/// written on another thread or through `log`. The run below reads it for what it must not hold,
/// so the lines of other tests only widen what is read. Being the process's default, it turns
/// the callsites of every test that runs after it on at `TRACE` and holds their lines in memory.
fn everything_the_relay_logs() -> Written {
    static LOG: std::sync::OnceLock<Written> = std::sync::OnceLock::new();
    LOG.get_or_init(|| {
        use tracing_subscriber::layer::SubscriberExt as _;
        use tracing_subscriber::util::SubscriberInitExt as _;
        use tracing_subscriber::Layer as _;
        let written = Written::default();
        let log = written.clone();
        tracing_subscriber::registry()
            .with(
                tracing_subscriber::fmt::layer()
                    .with_ansi(false)
                    .with_writer(move || log.clone())
                    .with_filter(crate::log_filter(tracing_subscriber::EnvFilter::new("trace"))),
            )
            .try_init()
            .expect("no other test sets the default, and the log bridge is installed");
        written
    })
    .clone()
}

/// **What the relay keeps after a run, over a relay that carried.** Holders stand, contacts open,
/// the rule is set and rotated, and the relay carries one open to a far relay, which joins. Then:
/// what it holds in memory is keyed by the labels that stood here and by no other; its state
/// directory holds its four files and nothing of anyone; and everything it wrote to its log under
/// its own filter at `trace` (every test's lines, from the process's own subscriber, its
/// WebSocket library's through the `log` bridge among them, which the run checks it read) holds
/// no label of any handle, of the carried open's door or of its caller, nor the far relay's key
/// or address, in any spelling. It counts the circuit carried outward as one number.
#[tokio::test]
async fn the_relays_state_holds_no_durable_key_after_a_run() {
    let written = everything_the_relay_logs();

    let (far_addr, far_state) = crate::channel::tests::serve_under(RuleState { rule: AdmissionRule::Anyone, ..RuleState::default() }).await;
    let far: std::net::SocketAddr = far_addr.parse().unwrap();
    let dir = state_dir();
    let op = Operator::new();
    crate::instance::create(&dir, &op.hex(), "").unwrap();
    set_to_anyone_first(&dir);
    let (addr, state) = serve_carrying_to(Admission::open(&dir).unwrap(), vec![far]).await;
    let (mine, invited, opens) = (key(), key(), key());
    // The operator reads the rule, then sets it: two asks answered, each in its channel.
    the_rule(operator_says(&addr, &op, &OperatorSays::Read).await);
    the_rule(operator_says(&addr, &op, &set_of(AdmissionRule::PeopleIInvite, Some(&mine), Some(&invited), Some(&opens))).await);

    // A device speaks under two handles, one per pair, and admits each with the
    // network's key; a contact speaks under a handle of its own, and a contact's
    // contact opens with the key that opens. None of them shows the relay anything
    // but a handle and a tag.
    let (h1, h2) = (Handle::new(), Handle::new());
    let _r1 = h1.stand(&addr, Some(&mine)).await.expect("stands");
    let _r2 = h2.stand(&addr, Some(&mine)).await.expect("stands");
    let contact = Handle::new();
    assert_ne!(contact.open(&addr, &h1, Some(&invited)).await, Some(Answer::NotAdmitted), "opens");
    let opener = Handle::new();
    assert_ne!(opener.open(&addr, &h2, Some(&opens)).await, Some(Answer::NotAdmitted), "opens");

    // One open carried outward, to a door stood at the far relay, and joined.
    let (far_door, carried_caller) = (Handle::new(), Handle::new());
    let mut far_holder = crate::channel::tests::stand(&far_addr, &far_door.sk, None).await.expect("stands at the far relay");
    let device = tokio::spawn({
        let (addr, door, caller) = (addr.clone(), far_door.label(), carried_caller.sk.clone());
        async move { crate::channel::tests::carry_one_open(&addr, far, &mine, door, &caller).await }
    });
    let v = far_holder.value().await.expect("the far relay admitted the carried open");
    let _came = crate::channel::tests::come(&far_addr, v).await.expect("the holder comes");
    let (answer, _carried) = device.await.unwrap();
    assert_eq!(answer, Some(Answer::FarRelays(kotton_wire::relay::FarAnswer::Joined)), "the carried open joined");
    assert_eq!(state.outward.carried(), 1, "one circuit carried outward, counted");

    // The operator rotates the invited key and the key that opens after all of that,
    // so whatever the run left in the rule's state is written to disk with it.
    let (invited_next, opens_next) = (key(), key());
    the_rule(operator_says(&addr, &op, &set_of(AdmissionRule::PeopleIInvite, None, Some(&invited_next), Some(&opens_next))).await);
    assert_eq!(
        state.operator_asks.load(std::sync::atomic::Ordering::Relaxed),
        3,
        "the operator's asks are counted as one number"
    );

    // A device whose key the relay no longer reads is refused, and stands once more under a key
    // another of its person's devices handed it: one the relay reads, and under another handle
    // keys it reads none of. A stand under a handed key is a stand, with a tag: what the relay
    // keeps of it is what it keeps of any stand, and of a refused one nothing.
    let (stale, handed_read, handed_unread) = (key(), invited_next, key());
    let (h3, h4) = (Handle::new(), Handle::new());
    assert!(matches!(h3.stand(&addr, Some(&stale)).await, Err(Some(Answer::NotAdmitted))), "a key the relay does not read stood");
    let _r3 = h3.stand(&addr, Some(&handed_read)).await.expect("stands under the handed key");
    for k in [&stale, &handed_unread] {
        assert!(matches!(h4.stand(&addr, Some(k)).await, Err(Some(Answer::NotAdmitted))), "a key the relay does not read stood");
    }

    // Everything the relay holds in memory is keyed by labels, and only by the labels that
    // stood: it keeps no address for a label, and nothing of a handle it refused.
    for label in state.circuits.labels() {
        assert!(
            [h1.label(), h2.label(), h3.label()].contains(&label),
            "the relay holds a label no device stood under"
        );
    }
    assert_eq!(state.circuits.holders_of(&h4.label()), 0, "the relay holds a handle it refused");

    // On disk, exactly the relay's own: its key, its lock, its operators and
    // its rule — nothing of any device. The rule's has exactly its four fields and
    // each of its three keys exactly its three: a rule, keys and counts, and no
    // time. A field that kept whom it admitted would be a fifth, and a join key.
    let mut files: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    files.sort();
    assert_eq!(files, ["identity.key", "instance.lock", "operators", "rule.json"]);
    let kept: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("rule.json")).unwrap()).unwrap();
    let fields = |v: &serde_json::Value| {
        let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
        k.sort();
        k
    };
    assert_eq!(fields(&kept), ["invited", "mine", "opens", "rule"]);
    for tier in ["mine", "invited", "opens"] {
        assert_eq!(fields(&kept[tier]), ["current", "epoch", "previous"]);
    }
    // The operators' file holds the one credential the terminal enrolled — the
    // relay's operator key, which the operator never presents as a handle — and
    // nothing a device or a contact showed the relay.
    assert_eq!(
        std::fs::read_to_string(dir.join("operators")).unwrap(),
        format!("{}\n", op.hex())
    );
    let on_disk = std::fs::read_to_string(dir.join("rule.json")).unwrap();
    assert!(!on_disk.contains("did:"), "the relay's rule names someone: {on_disk}");
    for h in [&h1, &h2, &h3, &h4, &contact, &opener] {
        assert!(!on_disk.contains(&hex_of(h.sk.verifying_key().as_bytes())));
    }
    for k in [&stale, &handed_unread] {
        assert!(!on_disk.contains(&hex_of(k)), "the relay kept a key it does not read");
    }

    // Everything it wrote: no label, nothing of the far relay, and no operator's key.
    let wrote = String::from_utf8_lossy(&written.0.lock().unwrap()).into_owned();
    assert!(wrote.contains("a holder stands"), "the run's log was read: {} bytes:\n{wrote}", wrote.len());
    assert!(wrote.contains("an operator's ask was answered"), "the run's operator's asks were written of: {} bytes", wrote.len());
    assert!(
        wrote.lines().any(|l| l.contains("DEBUG") && l.contains("tungstenite")),
        "the run read no line of the WebSocket library's: {} bytes",
        wrote.len()
    );
    let spellings = |k: &[u8; 32]| {
        use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
        let mut prefixed = vec![0xed_u8, 0x01];
        prefixed.extend_from_slice(k);
        vec![
            hex_of(k),
            hex_of(k).to_uppercase(),
            URL_SAFE_NO_PAD.encode(k),
            STANDARD_NO_PAD.encode(k),
            bs58::encode(&prefixed).into_string(),
            format!("{k:?}"),
        ]
    };
    let montgomery = |k: &[u8; 32]| {
        ed25519_dalek::VerifyingKey::from_bytes(k).expect("a key on the curve").to_montgomery().to_bytes()
    };
    for (what, k) in [
        ("a handle that stood", h1.label()),
        ("a handle that stood", h2.label()),
        ("a handle that stood again under a handed key", h3.label()),
        ("a handle refused under each key it presented", h4.label()),
        ("a contact", contact.label()),
        ("an opener", opener.label()),
        ("the carried open's door", far_door.label()),
        ("the carried open's caller", carried_caller.label()),
        ("the far relay's key", far_state.identity.public()),
        ("the operator's key", op.key()),
    ] {
        for (form, k) in [("", k), (", Montgomery form", montgomery(&k))] {
            for spelled in spellings(&k) {
                assert!(!wrote.contains(&spelled), "the relay's log holds {what}{form}, as {spelled}");
            }
        }
    }
    // Nor a key presented to it, read or not: a tag is shown, never a key.
    for (what, k) in [("a key it refused", stale), ("a handed key it refused", handed_unread), ("a handed key it read", handed_read)] {
        for spelled in spellings(&k) {
            assert!(!wrote.contains(&spelled), "the relay's log holds {what}, as {spelled}");
        }
    }
    let p = far.port();
    for spelled in [far_addr.clone(), format!(":{p}"), format!("port: {p}"), format!("={p}")] {
        assert!(!wrote.contains(&spelled), "the relay's log holds the far relay's address, as {spelled}");
    }

    let rule = state.admission.snapshot();
    assert_eq!(rule.rule, AdmissionRule::PeopleIInvite);
    assert_eq!(
        (rule.mine.current, rule.invited.current, rule.invited.previous),
        (Some(mine), Some(invited_next), Some(invited))
    );
    assert_eq!((rule.opens.current, rule.opens.previous), (Some(opens_next), Some(opens)));
    assert_eq!((rule.mine.epoch, rule.invited.epoch, rule.opens.epoch), (1, 2, 2));
    // No operator's key in any spelling outside the file its operator wrote: the state
    // directory's other files are read whole for it.
    for file in ["identity.key", "instance.lock", "rule.json"] {
        let bytes = std::fs::read(dir.join(file)).unwrap_or_default();
        let text = String::from_utf8_lossy(&bytes);
        assert!(!bytes.windows(32).any(|w| w == op.key()), "{file} holds the operator's key");
        for spelled in spellings(&op.key()) {
            assert!(!text.contains(&spelled), "{file} holds the operator's key, as {spelled}");
        }
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn the_rule_and_its_keys_survive_a_restart() {
    let dir = state_dir();
    let op = Operator::new();
    crate::instance::create(&dir, &op.hex(), "").unwrap();
    let (mine, invited) = (key(), key());
    {
        let (addr, _state) = serve(Admission::open(&dir).unwrap()).await;
        the_rule(operator_says(&addr, &op, &set_of(AdmissionRule::PeopleIInvite, Some(&mine), Some(&invited), None)).await);
    }

    // A second process on the same directory, and no operator anywhere near it:
    // the last rule the relay was given is the rule it keeps.
    let again = Admission::open(&dir).unwrap();
    assert_eq!(again.rule(), AdmissionRule::PeopleIInvite);
    let (addr, _state) = serve(again).await;
    let (t, mut hold) = target(&addr, &mine).await;
    admitted_everywhere(
        &doors(&addr, &Handle::new(), Some(&invited), &t, Some(&mut hold)).await,
        "a contact after the restart",
    );
    refused_everywhere(
        &doors(&addr, &Handle::new(), None, &t, Some(&mut hold)).await,
        "a stranger after the restart",
    );

    // A rule file gone bad does not become *anyone*: the relay does not start.
    std::fs::write(dir.join("rule.json"), b"{ not a rule").unwrap();
    assert!(
        Admission::open(&dir).is_err(),
        "a corrupt rule was read as a relay that admits anyone"
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// **A rule kept by a build that kept the time of the last set still reads.** A `rule.json` with
/// its `last_set` field, as that build wrote it, opens as the rule and keys it holds; the operator
/// reads it, the next set is kept whatever that time was, and is written with no time.
#[tokio::test]
async fn a_rule_kept_with_the_time_of_its_last_set_still_reads() {
    let dir = state_dir();
    let op = Operator::new();
    crate::instance::create(&dir, &op.hex(), "").unwrap();
    let mine = key();
    let mut earlier = serde_json::to_value(rule_state(AdmissionRule::OnlyMyDevices, Some(mine), None)).unwrap();
    earlier["last_set"] = serde_json::json!(4_102_444_800i64);
    std::fs::write(dir.join("rule.json"), serde_json::to_vec_pretty(&earlier).unwrap()).unwrap();
    let (addr, state) = serve(Admission::open(&dir).expect("a rule with the time of its last set reads")).await;
    assert_eq!(state.admission.snapshot().mine.current, Some(mine));
    assert_eq!(
        the_rule(operator_says(&addr, &op, &OperatorSays::Read).await),
        RuleHeld { rule: AdmissionRule::OnlyMyDevices, mine: 1, invited: 0, opens: 0 }
    );
    the_rule(operator_says(&addr, &op, &set_of(AdmissionRule::PeopleIInvite, None, Some(&key()), None)).await);
    let kept: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.join("rule.json")).unwrap()).unwrap();
    assert!(kept.get("last_set").is_none(), "the set was written with a time: {kept}");
    assert_eq!(kept["rule"], "people_i_invite");
    let _ = std::fs::remove_dir_all(dir);
}

/// Whether a holder's channel was closed by the relay within a few seconds, having been
/// sent nothing more.
async fn closed_by_the_relay(holder: &mut Holder) -> bool {
    holder.conn().rest(std::time::Duration::from_secs(5)).await == Some(Vec::new())
}

/// Whether a holder's channel is still open: nothing arrives on it for a moment.
async fn still_open(holder: &mut Holder) -> bool {
    holder.conn().rest(std::time::Duration::from_millis(300)).await.is_none()
}

async fn set(addr: &str, op: &Operator, rule: AdmissionRule, mine: Option<&[u8; 32]>, invited: Option<&[u8; 32]>) {
    the_rule(operator_says(addr, op, &set_of(rule, mine, invited, None)).await);
}

/// **What a narrowed rule no longer admits is dropped, and what it admits is
/// kept** (`TASK-a-tenant-with-no-key-reads-as-held-under-a-loaded-suite`).
///
/// Three reservations are taken under *anyone*: a handle presenting no tag, one
/// presenting a tag under the key the people I invite hold, and one under the
/// key the operator's devices hold. The rule narrows to *only my devices*. The
/// relay asks each held reservation the new rule: the first two are dropped and
/// their sockets closed by the relay, the operator's is kept and still open, and
/// the count says one. Nobody reconnected; the relay acted on the tag each
/// presented at its door and nothing else.
#[tokio::test]
async fn a_reservation_the_narrowed_rule_no_longer_admits_is_dropped() {
    let dir = state_dir();
    let op = Operator::new();
    crate::instance::create(&dir, &op.hex(), "").unwrap();
    set_to_anyone_first(&dir);
    let (addr, state) = serve(Admission::open(&dir).unwrap()).await;
    let (mine, invited) = (key(), key());

    let (stranger, contact, own) = (Handle::new(), Handle::new(), Handle::new());
    let mut stranger_ws = stranger.stand(&addr, None).await
        .expect("anyone stands under the rule of anyone");
    let mut contact_ws = contact.stand(&addr, Some(&invited)).await
        .expect("a contact stands under anyone");
    let mut own_ws = own.stand(&addr, Some(&mine)).await
        .expect("the operator's device stands under anyone");
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(state.circuits.reservation_count(), 3);

    set(&addr, &op, AdmissionRule::OnlyMyDevices, Some(&mine), Some(&invited)).await;

    assert_eq!(
        state.circuits.holders_of(&stranger.label()),
        0,
        "a handle presenting no tag was still carried after the rule narrowed"
    );
    assert_eq!(
        state.circuits.holders_of(&contact.label()),
        0,
        "a contact was still carried under only my devices"
    );
    assert_eq!(state.circuits.holders_of(&own.label()), 1, "the operator's own device was dropped");
    assert_eq!(state.circuits.reservation_count(), 1, "the count kept what was dropped");
    assert!(closed_by_the_relay(&mut stranger_ws).await, "the stranger's socket was left open");
    assert!(closed_by_the_relay(&mut contact_ws).await, "the contact's socket was left open");
    assert!(still_open(&mut own_ws).await, "the operator's device's socket was closed");

    // Its next stand meets the rule at the door, as before.
    assert_eq!(
        stranger.stand(&addr, None).await.err(),
        Some(Some(Answer::NotAdmitted)),
        "the same handle's next stand did not meet the new rule"
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// **A reservation under a key two rotations old is dropped at the second
/// rotation** (`TASK-a-tenant-with-no-key-reads-as-held-under-a-loaded-suite`;
/// revocation is rotation).
///
/// A contact reserves under *the people I invite* with the invited key. The key
/// rotates once: the one before the current is still read, so the reservation
/// is kept — the grace the door already gives. It rotates again: the contact's
/// key is two back, the door would refuse it, and the relay drops the
/// reservation it is holding under it.
#[tokio::test]
async fn a_reservation_under_a_key_two_rotations_old_is_dropped() {
    let dir = state_dir();
    let op = Operator::new();
    crate::instance::create(&dir, &op.hex(), "").unwrap();
    let (addr, state) = serve(Admission::open(&dir).unwrap()).await;
    let (mine, first, second, third) = (key(), key(), key(), key());
    set(&addr, &op, AdmissionRule::PeopleIInvite, Some(&mine), Some(&first)).await;

    let contact = Handle::new();
    let mut ws = contact.stand(&addr, Some(&first)).await
        .expect("a contact stands with the invited key");
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    set(&addr, &op, AdmissionRule::PeopleIInvite, None, Some(&second)).await;
    assert_eq!(state.circuits.holders_of(&contact.label()), 1, "the previous key's grace was not kept");
    assert!(still_open(&mut ws).await);

    set(&addr, &op, AdmissionRule::PeopleIInvite, None, Some(&third)).await;
    assert_eq!(
        state.circuits.holders_of(&contact.label()),
        0,
        "a reservation under a key two rotations old was still carried"
    );
    assert!(closed_by_the_relay(&mut ws).await, "its socket was left open");
    let _ = std::fs::remove_dir_all(dir);
}

/// **A created relay admits nobody before its operator's first rule**
/// (RFC-0084, fork 2, the owner's ruling of 2026-10-01). Creation records an
/// operator and no rule, because the rule's keys are minted at the desktop and
/// handed over the operator wire; until that first set, no handle — with no
/// tag, or a tag under any key — reserves, opens a circuit or has an address
/// kept. Once the operator sets a rule, the doors are that rule's.
#[tokio::test]
async fn a_created_relay_admits_nobody_before_its_operators_first_rule() {
    let dir = state_dir();
    let op = Operator::new();
    crate::instance::create(&dir, &op.hex(), "").unwrap();
    assert!(!dir.join("rule.json").exists(), "creation sets no rule");
    let (addr, state) = serve(Admission::open(&dir).unwrap()).await;
    assert_eq!(state.admission.rule(), AdmissionRule::OnlyMyDevices);

    let target = Handle::new();
    for (who, key) in [("a handle with no tag", None), ("a handle with a tag", Some(key()))] {
        let handle = Handle::new();
        refused_everywhere(&doors(&addr, &handle, key.as_ref(), &target, None).await, who);
        assert_eq!(state.circuits.holders_of(&handle.label()), 0, "{who} holds a reservation");
    }
    assert_eq!(state.circuits.reservation_count(), 0, "nothing reserved before the first rule");

    // The operator's first set, and the doors are its rule's.
    set(&addr, &op, AdmissionRule::Anyone, None, None).await;
    let (t, mut hold) = target
        .stand(&addr, None)
        .await
        .map(|holder| (target, holder))
        
        .expect("a reservation under the rule the operator set");
    admitted_everywhere(&doors(&addr, &Handle::new(), None, &t, Some(&mut hold)).await, "a handle under anyone");
    let _ = std::fs::remove_dir_all(dir);
}

// ---------------------------------------------------------------------------
// The rule tells one who stands from one who opens
// ---------------------------------------------------------------------------

/// The three keys of a narrowed rule: *mine*, *invited*, and the key that opens.
struct Keys {
    mine: [u8; 32],
    invited: [u8; 32],
    opens: [u8; 32],
}

impl Keys {
    fn new() -> Self {
        Self { mine: key(), invited: key(), opens: key() }
    }
}

/// Set `rule` naming each key given, and see it taken.
async fn set_three(addr: &str, op: &Operator, rule: AdmissionRule, keys: [Option<&[u8; 32]>; 3]) {
    let [mine, invited, opens] = keys;
    the_rule(operator_says(addr, op, &set_of(rule, mine, invited, opens)).await);
}

/// A created relay, kept in a state directory, whose operator set `rule` with all three keys.
async fn narrowed(rule: AdmissionRule, keys: &Keys) -> (String, Arc<AppState>, Operator, PathBuf) {
    let dir = state_dir();
    let op = Operator::new();
    crate::instance::create(&dir, &op.hex(), "").unwrap();
    let (addr, state) = serve(Admission::open(&dir).unwrap()).await;
    set_three(&addr, &op, rule, [Some(&keys.mine), Some(&keys.invited), Some(&keys.opens)]).await;
    (addr, state, op, dir)
}

/// **A key that opens does not let its holder stand.** Under *the people I invite*, a holder
/// of the key that opens, and of it alone, opens a door one of the operator's devices stands
/// at, and the door's holder is told; its stand is answered not admitted, and it holds no
/// reservation. Under *only my devices*, which reads *mine* alone as it did before there
/// was a key that opens, the same key is refused at every door, the open's among them.
#[tokio::test]
async fn a_key_that_opens_does_not_let_its_holder_stand() {
    let keys = Keys::new();
    let (addr, state, op, dir) = narrowed(AdmissionRule::PeopleIInvite, &keys).await;
    let (t, mut hold) = target(&addr, &keys.mine).await;
    let contact = Handle::new();
    let d = doors(&addr, &contact, Some(&keys.opens), &t, Some(&mut hold)).await;
    assert_eq!(d.reserve.err(), Some(Some(Answer::NotAdmitted)), "the key that opens stood");
    assert_eq!(state.circuits.holders_of(&contact.label()), 0, "the key that opens holds a reservation");
    assert_ne!(d.open, Some(Answer::NotAdmitted), "the key that opens was refused an open");
    assert_eq!(d.told, Some(true), "the door's holder was not told of the open");

    set_three(&addr, &op, AdmissionRule::OnlyMyDevices, [None, None, None]).await;
    refused_everywhere(
        &doors(&addr, &Handle::new(), Some(&keys.opens), &t, Some(&mut hold)).await,
        "the key that opens under only my devices",
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// **The operator's key and the invited's each stand and open**, under *the people I
/// invite*: at every door, each is admitted, and an open by each is told to the door's
/// holder. Under *only my devices* the operator's still is, and the invited's stands
/// nowhere and opens nothing: that rule does not read it.
#[tokio::test]
async fn the_operators_key_and_the_inviteds_each_stand_and_open() {
    let keys = Keys::new();
    let (addr, _state, op, dir) = narrowed(AdmissionRule::PeopleIInvite, &keys).await;
    let (t, mut hold) = target(&addr, &keys.mine).await;
    for (who, k) in [("the operator's device", &keys.mine), ("an invited person's device", &keys.invited)] {
        admitted_everywhere(&doors(&addr, &Handle::new(), Some(k), &t, Some(&mut hold)).await, who);
    }
    set_three(&addr, &op, AdmissionRule::OnlyMyDevices, [None, None, None]).await;
    admitted_everywhere(
        &doors(&addr, &Handle::new(), Some(&keys.mine), &t, Some(&mut hold)).await,
        "the operator's device under only my devices",
    );
    refused_everywhere(
        &doors(&addr, &Handle::new(), Some(&keys.invited), &t, Some(&mut hold)).await,
        "an invited person's device under only my devices",
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// **A relay whose rule is anyone reads no tag**: with all three keys set, a handle with no
/// tag, one with a tag under a key nobody set, and one under the key that opens are each
/// admitted at every door, a stand among them, so the relay cannot tell one who stands from
/// a stranger.
#[tokio::test]
async fn a_relay_whose_rule_is_anyone_reads_no_tag() {
    let keys = Keys::new();
    let (addr, _state, _op, dir) = narrowed(AdmissionRule::Anyone, &keys).await;
    let (t, mut hold) = target(&addr, &keys.mine).await;
    for (who, k) in [("no tag", None), ("a key nobody set", Some(key())), ("the key that opens", Some(keys.opens))] {
        admitted_everywhere(&doors(&addr, &Handle::new(), k.as_ref(), &t, Some(&mut hold)).await, who);
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// **A key rotated out is read until the next rotation and not after**, for each of the
/// three. One key is rotated twice under *the people I invite*, the other two left: after
/// the first rotation the key before it is still read — a stand under it for a key that
/// stands, an open for the key that opens — and after the second it is not; the current key
/// is read throughout.
#[tokio::test]
async fn a_key_rotated_out_is_read_until_the_next_rotation_and_not_after() {
    for which in 0..3 {
        let keys = Keys::new();
        let (addr, _state, op, dir) = narrowed(AdmissionRule::PeopleIInvite, &keys).await;
        // The door is held under a key this run does not rotate.
        let (t, _hold) = target(&addr, if which == 0 { &keys.invited } else { &keys.mine }).await;
        let read = |k: [u8; 32]| {
            let (addr, t) = (addr.clone(), &t);
            async move {
                if which == 2 {
                    Handle::new().open(&addr, t, Some(&k)).await != Some(Answer::NotAdmitted)
                } else {
                    Handle::new().stand(&addr, Some(&k)).await.is_ok()
                }
            }
        };
        let first = [keys.mine, keys.invited, keys.opens][which];
        let (second, third) = (key(), key());
        let named = |k: &[u8; 32]| {
            let mut three = [None, None, None];
            three[which] = Some(*k);
            three
        };
        let rotate = |k: [u8; 32]| {
            let (addr, op, [a, b, c]) = (addr.clone(), &op, named(&k));
            async move {
                set_three(&addr, op, AdmissionRule::PeopleIInvite, [a.as_ref(), b.as_ref(), c.as_ref()]).await
            }
        };
        rotate(second).await;
        assert!(read(second).await, "key {which}: the current key was not read");
        assert!(read(first).await, "key {which}: the key before the current was not read until the next rotation");
        rotate(third).await;
        assert!(read(third).await, "key {which}: the current key was not read");
        assert!(!read(first).await, "key {which}: a key two rotations old was still read");
        assert!(read(second).await, "key {which}: the key before the current was not read");
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// **The key that opens is never a key that stands here.** A set naming, as the key that
/// opens, the current or the previous *mine* or *invited* is refused, and the rule is as it
/// was.
#[tokio::test]
async fn a_key_that_opens_is_never_set_to_a_key_that_stands() {
    let keys = Keys::new();
    let (addr, state, op, dir) = narrowed(AdmissionRule::PeopleIInvite, &keys).await;
    let before = state.admission.snapshot();
    for k in [keys.mine, keys.invited] {
        let answer = operator_says(&addr, &op, &set_of(AdmissionRule::PeopleIInvite, None, None, Some(&k))).await;
        assert!(matches!(answer, Some(Answer::Operator(OperatorAnswer::OpensStands(_)))), "a key that stands was set to open: {answer:?}");
    }
    // Rotated out, *invited* and *mine* are each still read for one rotation: neither can be
    // set as the key that opens either.
    set_three(&addr, &op, AdmissionRule::PeopleIInvite, [Some(&key()), Some(&key()), None]).await;
    for (i, k) in [keys.invited, keys.mine].iter().enumerate() {
        assert!(
            refused_to_set(&addr, &op, [None, None, Some(k)]).await,
            "a key still read to stand ({i}) was set to open"
        );
    }
    assert_eq!(state.admission.snapshot().opens, before.opens, "a refused set changed the key that opens");
    let _ = std::fs::remove_dir_all(dir);
}

/// Whether a set naming `keys` as *mine*, *invited* and the key that opens is answered not kept.
async fn refused_to_set(addr: &str, op: &Operator, keys: [Option<&[u8; 32]>; 3]) -> bool {
    let [mine, invited, opens] = keys;
    not_kept(&operator_says(addr, op, &set_of(AdmissionRule::PeopleIInvite, mine, invited, opens)).await)
}

/// **A key that stands is never a key that opens here**, the other direction of the same
/// check: a set naming, as *mine* or as *invited*, the current key that opens or the one
/// before it is refused, and the keys are as they were.
#[tokio::test]
async fn a_key_that_stands_is_never_set_to_a_key_that_opens() {
    let keys = Keys::new();
    let (addr, state, op, dir) = narrowed(AdmissionRule::PeopleIInvite, &keys).await;
    let before = state.admission.snapshot();
    assert!(refused_to_set(&addr, &op, [Some(&keys.opens), None, None]).await, "the key that opens was set as mine");
    assert!(refused_to_set(&addr, &op, [None, Some(&keys.opens), None]).await, "the key that opens was set as invited");
    // Rotated out, the key that opens is still read for one rotation.
    set_three(&addr, &op, AdmissionRule::PeopleIInvite, [None, None, Some(&key())]).await;
    let after_rotation = state.admission.snapshot();
    assert!(refused_to_set(&addr, &op, [Some(&keys.opens), None, None]).await, "the key that opened before was set as mine");
    assert!(refused_to_set(&addr, &op, [None, Some(&keys.opens), None]).await, "the key that opened before was set as invited");
    let now_held = state.admission.snapshot();
    assert_eq!((&now_held.mine, &now_held.invited), (&before.mine, &before.invited), "a refused set changed a key that stands");
    assert_eq!(now_held.opens, after_rotation.opens);
    let _ = std::fs::remove_dir_all(dir);
}
