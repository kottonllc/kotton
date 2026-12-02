// SPDX-License-Identifier: AGPL-3.0-or-later
//! The seal of an open, at the one relay that admits it, through a **real** `kotton-relay`
//! process (kotton-protocol's *A device connects to the relay it stands at, and to nothing else
//! beyond its own network*: "An open is sealed to the relay that admits it" and "An open is good
//! for one channel").
//!
//! The first cases are the ones one relay holds. An open is made at the device's one site,
//! `kotton_net`'s `relay_channel::seal_open` (through `open_ask`), which seals it; a case reads the
//! ask as the relay opens it in its channel, before the seal, and then gives it to the relay.
//!
//! Then a relay that carries one open (kotton-protocol's "A device asks a relay it stands at to
//! carry one open" and "What a relay carries outward, and what it cannot"): the reference's relay
//! started with its carrying configuration (`--carry-to`, `--carry-at-once`), far machines written
//! for each case, and the seal's cases that need two relays, through a tapping relay that carries
//! (`tapping_carrier`), as the dialer's `tapping_relay` taps a circuit.
//!
//! # Running
//!
//! ```sh
//! KOTTON_PAIR_LOCAL_ONLY=1 cargo test -p kotton-integration-tests --test suite -- relay_carry::
//! ```

use std::time::Duration;

use ed25519_dalek::SigningKey;
use kotton_handshake::relay::{Caller, CallerChannel};
use kotton_net::transport::relay_channel::open_ask;
use kotton_net::transport::relayed::WsByteStream;
use kotton_wire::relay::{Answer, Come, Coming, Stand, KIND_OPEN, OPEN_ASK_LEN};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

type Bytes = WsByteStream<tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>>;

fn random_key() -> SigningKey {
    SigningKey::generate(&mut rand::rngs::OsRng)
}

async fn frame<R: AsyncRead + Unpin>(r: &mut R) -> Option<Vec<u8>> {
    let mut len = [0u8; 2];
    r.read_exact(&mut len).await.ok()?;
    let mut body = vec![0u8; usize::from(u16::from_be_bytes(len))];
    r.read_exact(&mut body).await.ok()?;
    Some(body)
}

async fn channel(addr: &str) -> (Bytes, CallerChannel) {
    let (ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/relay")).await.expect("the route");
    let mut s = WsByteStream::new(ws);
    let (caller, opening) = Caller::open(None).unwrap();
    s.write_all(&opening).await.unwrap();
    s.flush().await.unwrap();
    let second = frame(&mut s).await.expect("the second message");
    (s, caller.read_second(&second).expect("the channel"))
}

async fn send_ask(s: &mut Bytes, ch: &mut CallerChannel, ask: &[u8]) {
    s.write_all(&ch.channel().seal(ask).unwrap()).await.unwrap();
    s.flush().await.unwrap();
}

async fn answer(s: &mut Bytes, ch: &mut CallerChannel) -> Option<Answer> {
    let body = frame(s).await?;
    Answer::decode(&ch.channel().open(&body).ok()?).ok()
}

/// Everything the relay writes until it ends the connection, within `wait`.
async fn rest(s: &mut Bytes, wait: Duration) -> Option<Vec<u8>> {
    let mut all = Vec::new();
    tokio::time::timeout(wait, s.read_to_end(&mut all)).await.ok()?.ok()?;
    Some(all)
}

/// A holder standing at `addr` as `label`.
async fn stand(addr: &str, label: &SigningKey) -> (Bytes, CallerChannel) {
    use ed25519_dalek::Signer as _;
    let (mut s, mut ch) = channel(addr).await;
    let l = label.verifying_key().to_bytes();
    let ask = Stand {
        label: l,
        for_strangers: kotton_wire::relay::Strangers::No,
        places: 16,
        signature: label.sign(&kotton_wire::relay::stand_signing_input(ch.hash(), &l)).to_bytes(),
        tag: None,
    }
    .encode()
    .unwrap();
    send_ask(&mut s, &mut ch, &ask).await;
    assert_eq!(answer(&mut s, &mut ch).await, Some(Answer::Stands));
    (s, ch)
}

async fn value(holder: &mut (Bytes, CallerChannel)) -> Option<[u8; 32]> {
    // Bounded, so a case whose open was not admitted fails rather than waits forever.
    let body = tokio::time::timeout(Duration::from_secs(10), frame(&mut holder.0)).await.ok()??;
    Coming::decode(&holder.1.channel().open(&body).ok()?).ok().map(|c| c.value)
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// A sealed open is good for one channel. The ask the device makes, as the relay it stands at
/// opens it in its channel, holds no window of the door's label or of the caller's label in
/// either form: they are inside the seal. That ask, given in its own channel,
/// is admitted and joins; the same bytes given again in a second channel are refused, not
/// admitted, and the door's holder is told of nothing more.
#[tokio::test]
async fn a_sealed_open_is_good_for_one_channel() {
    let (_relay, relay_addr) = crate::common::relay::spawn().await;
    let (door, caller) = (random_key(), random_key());
    let door_label = door.verifying_key().to_bytes();
    let mut holder = stand(&relay_addr, &door).await;

    let (mut s, mut ch) = channel(&relay_addr).await;
    let ask = open_ask(&ch, &door_label, &caller, None).expect("the device makes its open");
    // The plaintext the relay opens in its channel: the kind, and the seal's message.
    assert_eq!(ask.len(), OPEN_ASK_LEN);
    assert_eq!(ask[0], KIND_OPEN);
    let caller_mont =
        kotton_crypto::x25519::ed25519_pub_to_x25519(&kotton_crypto::ed25519::verifying_key(&caller)).to_bytes();
    for (what, needle) in [
        ("the door's label", door_label.to_vec()),
        ("the caller's label", caller.verifying_key().to_bytes().to_vec()),
        ("the caller's label, Montgomery form", caller_mont.to_vec()),
    ] {
        for window in needle.windows(8) {
            assert!(!contains(&ask, window), "the relay read a window of {what} in its channel");
        }
    }

    send_ask(&mut s, &mut ch, &ask).await;
    let v = value(&mut holder).await.expect("the open was admitted: its holder is told");
    let (mut c, mut cch) = channel(&relay_addr).await;
    send_ask(&mut c, &mut cch, &Come { value: v }.encode()).await;
    assert_eq!(answer(&mut c, &mut cch).await, Some(Answer::Joined));
    assert_eq!(answer(&mut s, &mut ch).await, Some(Answer::Joined), "the open joins in its own channel");

    let (mut again, mut ach) = channel(&relay_addr).await;
    send_ask(&mut again, &mut ach, &ask).await;
    assert_eq!(answer(&mut again, &mut ach).await, Some(Answer::NotAdmitted), "the same seal in another channel");
    assert_eq!(rest(&mut again, Duration::from_secs(5)).await, Some(Vec::new()), "then closed");
    assert!(
        tokio::time::timeout(Duration::from_millis(500), value(&mut holder)).await.is_err(),
        "the holder was told of the replay"
    );
}

/// The relay keeps the private half of its fresh value for one channel until it has read that
/// channel's one ask, or its wait for the ask has run out, and no longer. Read from outside: an
/// open sealed to a channel's fresh value is answered in that channel when it is the ask; sent
/// after the ask's wait has run out, it is answered nothing at all, since the connection was
/// closed having been written nothing; and after another ask has been read, no second ask is
/// read, so no open made to that value is opened. That the value itself is taken and dropped on
/// every ask and when the wait runs out is held in-process by the relay's own
/// `channel::tests::the_route_takes_and_drops_the_kept_fresh_value_on_any_ask_and_when_its_wait_runs_out`.
#[tokio::test]
async fn the_relay_drops_its_fresh_value_when_the_ask_is_read_or_its_wait_runs_out() {
    let (_relay, relay_addr) = crate::common::relay::spawn().await;
    let (door, caller) = (random_key(), random_key());
    let door_label = door.verifying_key().to_bytes();
    let mut holder = stand(&relay_addr, &door).await;

    // The wait runs out: the open made to that channel is answered nothing.
    let (mut late, mut lch) = channel(&relay_addr).await;
    let ask = open_ask(&lch, &door_label, &caller, None).unwrap();
    tokio::time::sleep(Duration::from_secs(11)).await;
    let frame_bytes = lch.channel().seal(&ask).unwrap();
    let _ = late.write_all(&frame_bytes).await;
    let _ = late.flush().await;
    assert_eq!(rest(&mut late, Duration::from_secs(5)).await, Some(Vec::new()), "nothing is written after the wait");
    assert!(tokio::time::timeout(Duration::from_millis(300), value(&mut holder)).await.is_err());

    // Another ask is read first: the open behind it, made to the same value, is never read.
    let (mut s, mut ch) = channel(&relay_addr).await;
    let open = open_ask(&ch, &door_label, &caller, None).unwrap();
    let first = ch.channel().seal(&[kotton_wire::relay::KIND_NOT_KNOWN, 0]).unwrap();
    let behind = ch.channel().seal(&open).unwrap();
    s.write_all(&[first, behind].concat()).await.unwrap();
    s.flush().await.unwrap();
    assert_eq!(answer(&mut s, &mut ch).await, Some(Answer::NotAdmitted));
    assert_eq!(rest(&mut s, Duration::from_secs(5)).await, Some(Vec::new()), "one answer, then closed");
    assert!(tokio::time::timeout(Duration::from_millis(300), value(&mut holder)).await.is_err());

    // The control: the open as the channel's ask is admitted.
    let (mut s, mut ch) = channel(&relay_addr).await;
    let open = open_ask(&ch, &door_label, &caller, None).unwrap();
    send_ask(&mut s, &mut ch, &open).await;
    assert!(value(&mut holder).await.is_some(), "the open as the ask is admitted");
}

// ---------------------------------------------------------------------------
// A relay that carries one open (kotton-protocol, "A device asks a relay it stands at to carry
// one open" and "What a relay carries outward, and what it cannot").
// ---------------------------------------------------------------------------

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use kotton_handshake::relay::RelayChannel;
use kotton_net::rendezvous::AdmissionKey;
use kotton_wire::address::{Address, AddressList, Host};
use kotton_wire::relay::{Carry, FarAnswer, Reached, REACHED_LEN};
use kotton_wire::rendezvous::AdmissionRule;

/// A list of the relay addresses `addrs`, plain.
fn list_of(addrs: &[SocketAddr]) -> AddressList {
    AddressList::write(
        &addrs
            .iter()
            .map(|a| Address::Relay {
                tls: false,
                host: match a.ip() {
                    std::net::IpAddr::V4(v) => Host::V4(v),
                    std::net::IpAddr::V6(v) => Host::V6(v),
                },
                port: a.port(),
            })
            .collect::<Vec<_>>(),
    )
    .expect("a list")
}

fn addr_of(s: &str) -> SocketAddr {
    s.parse().expect("an address")
}

/// A carrying relay narrowed to *the people I invite* under `keys`, carrying to `named` outside
/// the class, `at_once` at once.
async fn carrier(keys: &crate::common::relay::RuleKeys, named: &[SocketAddr], at_once: Option<usize>) -> (crate::common::relay::Relay, String) {
    let mut args: Vec<String> = Vec::new();
    for n in named {
        args.push("--carry-to".into());
        args.push(n.to_string());
    }
    if let Some(n) = at_once {
        args.push("--carry-at-once".into());
        args.push(n.to_string());
    }
    crate::common::relay::spawn_ruled(&args, AdmissionRule::PeopleIInvite, keys).await
}

/// An ask to be carried made on a channel at `carrier`, naming `far` (or none) at `list`, with a
/// tag under `key` (or one under a key the relay holds not): the channel, the answer's plaintext
/// as the channel opened it, and how long after the ask it came. The channel stays open.
async fn ask_carry(
    carrier: &str,
    far: Option<[u8; 32]>,
    list: &AddressList,
    key: Option<&[u8; 32]>,
) -> (Bytes, CallerChannel, Option<Vec<u8>>, Duration) {
    let (mut s, mut ch) = channel(carrier).await;
    let k = key.copied().unwrap_or_else(rand::random);
    let tag = AdmissionKey::from_bytes(k).carry_tag(ch.hash(), far.as_ref(), list.as_bytes());
    let ask = Carry { far, tag, list: list.clone() }.encode().expect("an ask");
    send_ask(&mut s, &mut ch, &ask).await;
    let asked = std::time::Instant::now();
    let plain = match tokio::time::timeout(Duration::from_secs(20), frame(&mut s)).await {
        Ok(Some(body)) => ch.channel().open(&body).ok(),
        _ => None,
    };
    (s, ch, plain, asked.elapsed())
}

/// A listener that takes connections and says nothing: how many it took.
async fn silent_listener(at: &str) -> (SocketAddr, Arc<AtomicUsize>) {
    let l = tokio::net::TcpListener::bind(at).await.expect("bind");
    let addr = l.local_addr().unwrap();
    let took = Arc::new(AtomicUsize::new(0));
    let t = Arc::clone(&took);
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = l.accept().await {
            t.fetch_add(1, Ordering::SeqCst);
            held.push(s);
        }
    });
    (addr, took)
}

/// A machine that is no relay: it takes the upgrade and records every byte it is sent after it,
/// and the upgrade's request as text, answering nothing.
async fn recording_listener() -> (SocketAddr, Arc<Mutex<Vec<u8>>>, Arc<Mutex<String>>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let (bytes, head) = (Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(String::new())));
    let (b, h) = (Arc::clone(&bytes), Arc::clone(&head));
    tokio::spawn(async move {
        while let Ok((tcp, _)) = l.accept().await {
            let (b, h) = (Arc::clone(&b), Arc::clone(&h));
            tokio::spawn(async move {
                #[allow(clippy::result_large_err)]
                let cb = |req: &tokio_tungstenite::tungstenite::handshake::server::Request,
                          resp: tokio_tungstenite::tungstenite::handshake::server::Response| {
                    *h.lock().unwrap() = format!("{} {:?} {:?}", req.uri(), req.headers(), req.method());
                    Ok(resp)
                };
                let Ok(ws) = tokio_tungstenite::accept_hdr_async(tcp, cb).await else { return };
                let mut s = WsByteStream::new(ws);
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    b.lock().unwrap().extend_from_slice(&buf[..n]);
                }
            });
        }
    });
    (addr, bytes, head)
}

/// A machine that takes the upgrade and ends the connection at once: it completes no channel.
async fn closing_listener() -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = l.accept().await {
            tokio::spawn(async move {
                // The upgrade taken, the connection is dropped: no channel is made.
                let _ = tokio_tungstenite::accept_async(tcp).await;
            });
        }
    });
    addr
}

/// What a far relay written for these cases saw: whether its connection has ended, and the asks
/// it read.
#[derive(Default)]
struct FarSaw {
    ended: Mutex<Option<std::time::Instant>>,
    asks: Mutex<Vec<Vec<u8>>>,
}

/// A far relay written for these cases: it completes the channel under a key of its own, reads the
/// one ask and, where `answer` names one, answers it after its delay; otherwise it holds the
/// connection, answering nothing, until it ends.
async fn far_double(answer: Option<(Duration, Answer)>) -> (SocketAddr, Arc<FarSaw>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let saw = Arc::new(FarSaw::default());
    let key = x25519_dalek::StaticSecret::random_from_rng(rand::rngs::OsRng);
    let s2 = Arc::clone(&saw);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = l.accept().await {
            let (saw, key) = (Arc::clone(&s2), key.clone());
            tokio::spawn(async move {
                let Ok(ws) = tokio_tungstenite::accept_async(tcp).await else { return };
                let mut s = WsByteStream::new(ws);
                let mut version = [0u8; 1];
                if s.read_exact(&mut version).await.is_err() {
                    return;
                }
                let Some(first) = frame(&mut s).await else { return };
                let Ok((mut rc, second)) = RelayChannel::answer(&key, version[0], &first) else { return };
                if s.write_all(&second).await.is_err() || s.flush().await.is_err() {
                    return;
                }
                if let Some(body) = frame(&mut s).await {
                    if let Ok(ask) = rc.channel().open(&body) {
                        saw.asks.lock().unwrap().push(ask);
                    }
                    if let Some((after, given)) = answer {
                        tokio::time::sleep(after).await;
                        if let Ok(sealed) = rc.channel().seal(&given.encode()) {
                            let _ = s.write_all(&sealed).await;
                            let _ = s.flush().await;
                        }
                    }
                }
                let mut rest = Vec::new();
                let _ = s.read_to_end(&mut rest).await;
                *saw.ended.lock().unwrap() = Some(std::time::Instant::now());
            });
        }
    });
    (addr, saw)
}

/// **A relay carries for one whose tag lets it stand, and for no other.** Under *the people I
/// invite*, an ask whose tag is under the key that opens, or under a key the relay does not hold,
/// is answered not admitted and nothing is connected to; one whose tag is under *mine* or
/// *invited* is carried, and the machine named is connected to.
#[tokio::test]
async fn a_relay_carries_for_one_whose_tag_lets_it_stand_and_for_no_other() {
    let (far, took) = silent_listener("127.0.0.1:0").await;
    let keys = crate::common::relay::RuleKeys::new();
    let (_relay, at) = carrier(&keys, &[far], None).await;
    let list = list_of(&[far]);
    for (who, key) in [("the key that opens", Some(keys.opens)), ("a key the relay holds not", None)] {
        let (_, _, plain, _) = ask_carry(&at, None, &list, key.as_ref()).await;
        assert_eq!(plain, Some(Answer::NotAdmitted.encode()), "{who}");
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(took.load(Ordering::SeqCst), 0, "a refused ask connected to something");
    let (mine, invited) = tokio::join!(
        ask_carry(&at, None, &list, Some(&keys.mine)),
        ask_carry(&at, None, &list, Some(&keys.invited)),
    );
    for (who, (_, _, plain, _)) in [("mine", mine), ("invited", invited)] {
        assert_ne!(plain, Some(Answer::NotAdmitted.encode()), "{who} was not admitted");
    }
    assert_eq!(took.load(Ordering::SeqCst), 2, "each admitted ask connected to the address named");
}

/// **A relay whose rule is anyone carries for nobody**: it reads no tag, so whatever the ask
/// carries it is answered not admitted, and nothing is connected to.
#[tokio::test]
async fn a_relay_whose_rule_is_anyone_carries_for_nobody() {
    let (far, took) = silent_listener("127.0.0.1:0").await;
    let keys = crate::common::relay::RuleKeys::new();
    let args = vec!["--carry-to".to_string(), far.to_string()];
    let (_relay, at) = crate::common::relay::spawn_ruled(&args, AdmissionRule::Anyone, &keys).await;
    for key in [Some(keys.mine), Some(keys.invited), None] {
        let (_, _, plain, _) = ask_carry(&at, None, &list_of(&[far]), key.as_ref()).await;
        assert_eq!(plain, Some(Answer::NotAdmitted.encode()));
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(took.load(Ordering::SeqCst), 0);
}

/// **A machine that has not proved the key named is sent only what the relay made.** A listener
/// that is no relay records everything it is sent after the upgrade: the version byte and the
/// channel's first frame, 35 bytes, and nothing the device chose (its tag, the key it named in
/// either form); and the upgrade's request holds neither.
#[tokio::test]
async fn a_machine_that_has_not_proved_the_key_named_is_sent_only_what_the_relay_made() {
    let (far, bytes, head) = recording_listener().await;
    let keys = crate::common::relay::RuleKeys::new();
    let (_relay, at) = carrier(&keys, &[far], None).await;
    let named = random_key().verifying_key();
    let list = list_of(&[far]);
    let (_s, ch, plain, _) = ask_carry(&at, Some(named.to_bytes()), &list, Some(&keys.mine)).await;
    assert_eq!(plain, Some(Answer::NotReached.encode()), "a machine that completes nothing is not reached");
    let sent = bytes.lock().unwrap().clone();
    assert_eq!(sent.len(), 1 + 2 + 32, "the version byte and the first frame, and nothing more: {sent:?}");
    assert_eq!(sent[0], kotton_handshake::relay::VERSION);
    assert_eq!(sent[1..3], [0, 32]);
    let tag = AdmissionKey::from_bytes(keys.mine).carry_tag(ch.hash(), Some(&named.to_bytes()), list.as_bytes());
    let mont = kotton_crypto::x25519::ed25519_pub_to_x25519(&kotton_crypto::ed25519::VerifyingKey::from_bytes(&named.to_bytes()).unwrap()).to_bytes();
    let head = head.lock().unwrap().clone();
    for (what, needle) in [("the tag", tag.to_vec()), ("the key named", named.to_bytes().to_vec()), ("its Montgomery form", mont.to_vec())] {
        for w in needle.windows(8) {
            assert!(!contains(&sent, w), "the machine was sent a window of {what}");
        }
        assert!(!head.contains(&hex::encode(&needle)), "the upgrade named {what}");
    }
}

/// **A relay opens nothing to an address that is not reached from anywhere**: one row each for
/// loopback, link-local, a private range, the shared range (IPv4 only: IPv6 has none), the
/// unspecified address, a multicast address and an address of the relay itself, in IPv4 and
/// IPv6, and for a name the row is read on the address it resolves to: where a listener is there
/// it accepts nothing, and every answer is not reached. The relay itself is a relay whose own
/// listening address, a port chosen ahead, is also named in its own `--carry-to`, so only being
/// its own address refuses it; in IPv4, and in IPv6 where the machine has `::1`. The name is
/// `localhost`, listened on at one port at every address it resolves to.
#[tokio::test]
async fn a_relay_opens_nothing_to_an_address_that_is_not_reached_from_anywhere() {
    let keys = crate::common::relay::RuleKeys::new();
    let (_relay, at) = carrier(&keys, &[], None).await;
    let (v4, v4_took) = silent_listener("127.0.0.1:0").await;
    // A machine with no IPv6 keeps the row, with nothing listening there.
    let v6 = match tokio::net::TcpListener::bind("[::1]:0").await {
        Ok(probe) => {
            drop(probe);
            silent_listener("[::1]:0").await
        }
        Err(_) => {
            eprintln!("this machine has no ::1: the IPv6 loopback row runs with nothing listening there");
            (addr_of("[::1]:7700"), Arc::new(AtomicUsize::new(0)))
        }
    };
    // `localhost` at one port, on every address it resolves to.
    let (named, named_took) = silent_listener("127.0.0.1:0").await;
    let named_v6 = match tokio::net::TcpListener::bind(SocketAddr::new("::1".parse().unwrap(), named.port())).await {
        Ok(probe) => {
            drop(probe);
            Some(silent_listener(&format!("[::1]:{}", named.port())).await.1)
        }
        Err(_) => {
            eprintln!("this machine has no ::1: the name is listened on at 127.0.0.1 alone");
            None
        }
    };
    let resolved: Vec<SocketAddr> = tokio::net::lookup_host(("localhost", named.port())).await.unwrap().collect();
    for a in &resolved {
        assert!(
            *a == named || (a.is_ipv6() && named_v6.is_some()),
            "localhost resolves to {a}, where nothing listens for this row"
        );
    }
    let mut rows: Vec<(&str, AddressList)> = vec![
        ("loopback", list_of(&[v4])),
        ("link-local", list_of(&[addr_of("169.254.7.7:7700")])),
        ("private", list_of(&[addr_of("10.7.7.7:7700")])),
        ("shared", list_of(&[addr_of("100.64.7.7:7700")])),
        ("unspecified", list_of(&[addr_of("0.0.0.0:7700")])),
        ("multicast", list_of(&[addr_of("224.0.0.7:7700")])),
        ("IPv6 loopback", list_of(&[v6.0])),
        ("IPv6 link-local", list_of(&[addr_of("[fe80::7]:7700")])),
        ("IPv6 private", list_of(&[addr_of("[fd00::7]:7700")])),
        ("IPv6 unspecified", list_of(&[addr_of("[::]:7700")])),
        ("IPv6 multicast", list_of(&[addr_of("[ff02::7]:7700")])),
    ];
    rows.push((
        "a name, read on the address it resolves to",
        AddressList::write(&[Address::Relay { tls: false, host: Host::Name("localhost".into()), port: named.port() }]).unwrap(),
    ));
    let asks: Vec<_> = rows
        .iter()
        .map(|(_, list)| {
            let (at, list, mine) = (at.clone(), list.clone(), keys.mine);
            tokio::spawn(async move { ask_carry(&at, None, &list, Some(&mine)).await.2 })
        })
        .collect();
    let mut answers = Vec::new();
    for ask in asks {
        answers.push(ask.await.unwrap());
    }
    for ((row, _), plain) in rows.iter().zip(answers) {
        assert_eq!(plain, Some(Answer::NotReached.encode()), "{row}");
    }
    assert_eq!(v4_took.load(Ordering::SeqCst), 0, "loopback was connected to");
    assert_eq!(v6.1.load(Ordering::SeqCst), 0, "IPv6 loopback was connected to");
    let name_took = named_took.load(Ordering::SeqCst) + named_v6.map_or(0, |t| t.load(Ordering::SeqCst));
    assert_eq!(name_took, 0, "a name was connected to at an address it resolves to");

    // The relay itself, named in its own configuration.
    let mut own = vec![("IPv4", "127.0.0.1")];
    if tokio::net::TcpListener::bind("[::1]:0").await.is_ok() {
        own.push(("IPv6", "::1"));
    } else {
        eprintln!("this machine has no ::1: the IPv6 row of the relay itself is skipped");
    }
    for (family, ip) in own {
        let port = tokio::net::TcpListener::bind(SocketAddr::new(ip.parse().unwrap(), 0)).await.unwrap().local_addr().unwrap().port();
        let itself = SocketAddr::new(ip.parse().unwrap(), port);
        let args = vec!["--carry-to".to_string(), itself.to_string()];
        let (_relay, at) =
            crate::common::relay::spawn_ruled_at(&args, AdmissionRule::PeopleIInvite, &keys, &itself.to_string()).await;
        assert_eq!(addr_of(&at), itself, "{family}: the relay listens at the port chosen");
        let key = crate::common::relay::key_in_its_line(&at).await;
        let (_, _, plain, _) = ask_carry(&at, Some(key), &list_of(&[itself]), Some(&keys.mine)).await;
        assert_eq!(plain, Some(Answer::NotReached.encode()), "{family}: the relay itself, named in its configuration");
    }
}

/// **An address outside the class is carried to only where the operator named it**, by address
/// and port in the relay's own configuration: of two relays at loopback addresses, the one named
/// is reached and the other is not reached.
#[tokio::test]
async fn an_address_outside_the_class_is_carried_to_only_where_the_operator_named_it() {
    let (_a, a_at) = crate::common::relay::spawn().await;
    let (_b, b_at) = crate::common::relay::spawn().await;
    let keys = crate::common::relay::RuleKeys::new();
    let (_relay, at) = carrier(&keys, &[addr_of(&a_at)], None).await;
    let (a_key, b_key) = (crate::common::relay::key_in_its_line(&a_at).await, crate::common::relay::key_in_its_line(&b_at).await);
    let (a_list, b_list) = (list_of(&[addr_of(&a_at)]), list_of(&[addr_of(&b_at)]));
    let (named, not_named) = tokio::join!(
        ask_carry(&at, Some(a_key), &a_list, Some(&keys.mine)),
        ask_carry(&at, Some(b_key), &b_list, Some(&keys.mine)),
    );
    assert_eq!(named.2.as_ref().map(|p| p[0]), Some(kotton_wire::relay::ANSWER_REACHED), "the relay named");
    assert_eq!(not_named.2, Some(Answer::NotReached.encode()), "a relay not named");
}

/// **No outward connection outlives the connection that asked**: after reached, the device's
/// connection ends, and the far machine's ends with it.
#[tokio::test]
async fn no_outward_connection_outlives_the_connection_that_asked() {
    let (far, saw) = far_double(None).await;
    let keys = crate::common::relay::RuleKeys::new();
    let (_relay, at) = carrier(&keys, &[far], None).await;
    let (s, _ch, plain, _) = ask_carry(&at, None, &list_of(&[far]), Some(&keys.mine)).await;
    assert_eq!(plain.as_ref().map(|p| p[0]), Some(kotton_wire::relay::ANSWER_REACHED));
    assert!(saw.ended.lock().unwrap().is_none(), "the far connection ended before the device's");
    drop(s);
    let ended = async {
        while saw.ended.lock().unwrap().is_none() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    assert!(tokio::time::timeout(Duration::from_secs(5), ended).await.is_ok(), "the far connection outlived the device's");
}

/// **A relay carries as many at once as its operator set**, and the ask beyond that number is
/// answered full; a place given back is taken again.
#[tokio::test]
async fn a_relay_carries_as_many_at_once_as_its_operator_set() {
    let (far, _saw) = far_double(None).await;
    let keys = crate::common::relay::RuleKeys::new();
    let (_relay, at) = carrier(&keys, &[far], Some(1)).await;
    let list = list_of(&[far]);
    let (first, _ch, plain, _) = ask_carry(&at, None, &list, Some(&keys.mine)).await;
    assert_eq!(plain.as_ref().map(|p| p[0]), Some(kotton_wire::relay::ANSWER_REACHED));
    let (_, _, plain, _) = ask_carry(&at, None, &list, Some(&keys.mine)).await;
    assert_eq!(plain, Some(Answer::Full.encode()), "the ask beyond the operator's one");
    drop(first);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (_, _, plain, _) = ask_carry(&at, None, &list, Some(&keys.mine)).await;
    assert_eq!(plain.as_ref().map(|p| p[0]), Some(kotton_wire::relay::ANSWER_REACHED), "the place given back");
}

/// **After reached, the relay passes on one open and nothing else.** It checks two things of the
/// device's next frame, that its first byte is an open's kind and that it is a sealed open's one
/// length: an ask to be carried in its one form, an open's kind at another length, and another kind
/// at an open's length are each answered not admitted, unmarked, and the far machine reads no ask;
/// a frame of an open's kind and length is passed on byte for byte.
#[tokio::test]
async fn after_reached_the_relay_passes_on_an_open_and_nothing_else() {
    let (far, saw) = far_double(None).await;
    let keys = crate::common::relay::RuleKeys::new();
    let (_relay, at) = carrier(&keys, &[far], None).await;
    let list = list_of(&[far]);
    let a_carry = Carry { far: None, tag: [0x99; 32], list: list.clone() }.encode().unwrap();
    let mut short = an_open_shaped_ask();
    short.pop();
    let mut another_kind = an_open_shaped_ask();
    another_kind[0] = kotton_wire::relay::KIND_STAND;
    for (what, frame_sent) in [("an ask to be carried", a_carry), ("an open's kind at another length", short), ("another kind at an open's length", another_kind)] {
        let (mut s, mut ch, plain, _) = ask_carry(&at, None, &list, Some(&keys.mine)).await;
        assert_eq!(plain.as_ref().map(|p| p[0]), Some(kotton_wire::relay::ANSWER_REACHED), "{what}");
        send_ask(&mut s, &mut ch, &frame_sent).await;
        let body = tokio::time::timeout(Duration::from_secs(10), frame(&mut s)).await.ok().flatten().expect("an answer");
        assert_eq!(ch.channel().open(&body).unwrap(), Answer::NotAdmitted.encode(), "{what}: not admitted, unmarked");
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(saw.asks.lock().unwrap().is_empty(), "the far machine read an ask the relay should not have passed");
    let (mut s, mut ch, plain, _) = ask_carry(&at, None, &list, Some(&keys.mine)).await;
    assert_eq!(plain.as_ref().map(|p| p[0]), Some(kotton_wire::relay::ANSWER_REACHED));
    let open = an_open_shaped_ask();
    send_ask(&mut s, &mut ch, &open).await;
    let passed = async {
        loop {
            if let Some(ask) = saw.asks.lock().unwrap().first().cloned() {
                return ask;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    let passed = tokio::time::timeout(Duration::from_secs(5), passed).await.expect("the open was passed on");
    assert_eq!(passed, open, "the open is passed on byte for byte");
}

/// An ask shaped as an open: its kind, then bytes of a sealed open's one length.
fn an_open_shaped_ask() -> Vec<u8> {
    let mut ask = vec![KIND_OPEN];
    ask.extend((0..OPEN_ASK_LEN - 1).map(|_| rand::random::<u8>()));
    ask
}

/// **A relay waits 30 seconds for the far relay's answer to an open**: a far answer at 25 seconds
/// is passed back, marked as the far relay's; a far relay that never answers is waited for 30
/// seconds and then the relay closes, having written nothing more.
#[tokio::test]
async fn a_relay_waits_30_seconds_for_the_far_relays_answer_to_an_open() {
    let (late, _) = far_double(Some((Duration::from_secs(25), Answer::NobodyHolds))).await;
    let (never, _) = far_double(None).await;
    let keys = crate::common::relay::RuleKeys::new();
    let (_relay, at) = carrier(&keys, &[late, never], None).await;
    let run = |far: SocketAddr| {
        let at = at.clone();
        async move {
            let (mut s, mut ch, plain, _) = ask_carry(&at, None, &list_of(&[far]), Some(&keys.mine)).await;
            assert_eq!(plain.as_ref().map(|p| p[0]), Some(kotton_wire::relay::ANSWER_REACHED));
            send_ask(&mut s, &mut ch, &an_open_shaped_ask()).await;
            let sent = std::time::Instant::now();
            let body = tokio::time::timeout(Duration::from_secs(40), frame(&mut s)).await.ok().flatten();
            (body.and_then(|b| ch.channel().open(&b).ok()), sent.elapsed())
        }
    };
    let ((answered, a_took), (nothing, n_took)) = tokio::join!(run(late), run(never));
    assert_eq!(answered, Some(Answer::FarRelays(FarAnswer::NobodyHolds).encode()), "the far answer at 25 seconds");
    assert!(a_took >= Duration::from_secs(24), "{a_took:?}");
    assert_eq!(nothing, None, "a far relay that never answers is answered nothing");
    assert!(n_took >= Duration::from_secs(29) && n_took < Duration::from_secs(38), "waited {n_took:?}");
}

/// **Not reached is one answer** whether the far machine did not answer, did not complete the
/// channel, or proved another key: the three answers are the same bytes, and each is given ten
/// seconds after the ask (their one time is #774's line; this holds what this step builds).
#[tokio::test]
async fn not_reached_is_one_answer_whether_the_far_machine_did_not_answer_did_not_complete_or_proved_another_key() {
    let (silent, _) = silent_listener("127.0.0.1:0").await;
    let closing = closing_listener().await;
    let (_other, other_at) = crate::common::relay::spawn().await;
    let other = addr_of(&other_at);
    let keys = crate::common::relay::RuleKeys::new();
    let (_relay, at) = carrier(&keys, &[silent, closing, other], None).await;
    let named = random_key().verifying_key().to_bytes();
    let lists = [list_of(&[silent]), list_of(&[closing]), list_of(&[other])];
    let (a, b, c) = tokio::join!(
        ask_carry(&at, Some(named), &lists[0], Some(&keys.mine)),
        ask_carry(&at, Some(named), &lists[1], Some(&keys.mine)),
        ask_carry(&at, Some(named), &lists[2], Some(&keys.mine)),
    );
    for (why, (_, _, plain, took)) in [("did not answer", a), ("did not complete", b), ("proved another key", c)] {
        assert_eq!(plain, Some(vec![kotton_wire::relay::ANSWER_NOT_REACHED]), "{why}");
        assert!(took >= Duration::from_millis(9_500) && took < Duration::from_secs(13), "{why}: {took:?}");
    }
}

/// A far relay narrowed to *only my devices* under `mine`, at a loopback address.
async fn narrowed_far(mine: [u8; 32]) -> (crate::common::relay::Relay, String) {
    let keys = crate::common::relay::RuleKeys { mine, invited: rand::random(), opens: rand::random() };
    crate::common::relay::spawn_ruled(&[], AdmissionRule::OnlyMyDevices, &keys).await
}

/// **The far relay's answer is marked as the far relay's, and no answer carries a reason**: an
/// open the far relay's rule refuses is passed back as `08 04`, and one to a door nobody holds
/// there as `08 03`; every answer is its kind and, after `08`, one byte, and nothing more.
#[tokio::test]
async fn the_far_relays_answer_is_marked_as_the_far_relays_and_no_answer_carries_a_reason() {
    let far_mine: [u8; 32] = rand::random();
    let (_far, far_at) = narrowed_far(far_mine).await;
    let far_key = crate::common::relay::key_in_its_line(&far_at).await;
    let keys = crate::common::relay::RuleKeys::new();
    let (_relay, at) = carrier(&keys, &[addr_of(&far_at)], None).await;
    let carried = |tag_key: Option<[u8; 32]>| {
        let (at, far_at) = (at.clone(), far_at.clone());
        async move {
            let (mut s, mut ch, plain, _) = ask_carry(&at, Some(far_key), &list_of(&[addr_of(&far_at)]), Some(&keys.mine)).await;
            let reached = Answer::decode(&plain.expect("an answer")).expect("an answer");
            let Answer::Reached(Reached { hash, fresh, .. }) = reached else { panic!("not reached: {reached:?}") };
            let held = kotton_net::transport::relay_channel::held_key(&far_key).unwrap();
            let door: [u8; 32] = random_key().verifying_key().to_bytes();
            let admission = tag_key.map(AdmissionKey::from_bytes);
            let open = kotton_net::transport::relay_channel::seal_open(
                &held,
                &x25519_dalek::PublicKey::from(fresh),
                &hash,
                &door,
                &random_key(),
                admission.as_ref(),
            )
            .unwrap();
            send_ask(&mut s, &mut ch, &open).await;
            let body = tokio::time::timeout(Duration::from_secs(40), frame(&mut s)).await.ok().flatten().expect("an answer");
            ch.channel().open(&body).expect("sealed")
        }
    };
    let (refused, nobody) = tokio::join!(carried(None), carried(Some(far_mine)));
    assert_eq!(refused, vec![kotton_wire::relay::ANSWER_FAR_RELAYS, kotton_wire::relay::ANSWER_NOT_ADMITTED]);
    assert_eq!(nobody, vec![kotton_wire::relay::ANSWER_FAR_RELAYS, kotton_wire::relay::ANSWER_NOBODY_HOLDS]);
    const { assert!(REACHED_LEN == 97, "reached is its kind, a key, a hash and a fresh value, and no reason") };
}

/// A holder standing at the far relay `far_at` as `door`, with a tag under `mine`.
async fn stand_tagged(far_at: &str, door: &SigningKey, mine: &[u8; 32]) -> (Bytes, CallerChannel) {
    use ed25519_dalek::Signer as _;
    let (mut s, mut ch) = channel(far_at).await;
    let l = door.verifying_key().to_bytes();
    let ask = Stand {
        label: l,
        for_strangers: kotton_wire::relay::Strangers::No,
        places: 16,
        signature: door.sign(&kotton_wire::relay::stand_signing_input(ch.hash(), &l)).to_bytes(),
        tag: Some(AdmissionKey::from_bytes(*mine).stand_tag(ch.hash(), &l)),
    }
    .encode()
    .unwrap();
    send_ask(&mut s, &mut ch, &ask).await;
    assert_eq!(answer(&mut s, &mut ch).await, Some(Answer::Stands));
    (s, ch)
}

/// The device's half, as `kotton_net` makes it: a channel at `carrier`, held to its line's key,
/// then one carried open of `door` at the far relay `far_at` (`held` the far relay's key, or none).
async fn device_carries(
    carrier_at: &str,
    carry_key: &[u8; 32],
    far_at: &str,
    held: Option<[u8; 32]>,
    door: [u8; 32],
    far_admission: Option<[u8; 32]>,
) -> Result<kotton_net::transport::relayed::RelayedByteStream, kotton_sys::net::TransportError> {
    let carrier_key = crate::common::relay::key_in_its_line(carrier_at).await;
    let held_carrier = kotton_net::transport::relay_channel::held_key(&carrier_key).unwrap();
    let opened = kotton_net::transport::relay_channel::open(&format!("ws://{carrier_at}"), Some(&held_carrier)).await?;
    opened
        .carry(
            held.as_ref(),
            &list_of(&[addr_of(far_at)]),
            &AdmissionKey::from_bytes(*carry_key),
            &door,
            &random_key(),
            far_admission.map(AdmissionKey::from_bytes).as_ref(),
        )
        .await
}

/// **After an answer that joins, the relay carries the circuit until either side closes, and then
/// closes the other.** The holder at the far relay comes; bytes cross both ways as they are; the
/// holder's end closing ends the device's, and in a second circuit the device's end closing ends
/// the holder's.
#[tokio::test]
async fn after_an_answer_that_joins_the_relay_carries_the_circuit_until_either_side_closes_and_then_closes_the_other() {
    let far_mine: [u8; 32] = rand::random();
    let (_far, far_at) = narrowed_far(far_mine).await;
    let far_key = crate::common::relay::key_in_its_line(&far_at).await;
    let keys = crate::common::relay::RuleKeys::new();
    let (_relay, at) = carrier(&keys, &[addr_of(&far_at)], None).await;
    for holder_closes in [true, false] {
        let door = random_key();
        let mut holder = stand_tagged(&far_at, &door, &far_mine).await;
        let device = tokio::spawn({
            let (at, far_at, d) = (at.clone(), far_at.clone(), door.verifying_key().to_bytes());
            async move { device_carries(&at, &keys.mine, &far_at, Some(far_key), d, Some(far_mine)).await }
        });
        let v = value(&mut holder).await.expect("the far relay admitted the carried open");
        let (mut came, mut cch) = channel(&far_at).await;
        send_ask(&mut came, &mut cch, &Come { value: v }.encode()).await;
        assert_eq!(answer(&mut came, &mut cch).await, Some(Answer::Joined));
        let mut device = device.await.unwrap().expect("the device's carried open joined");
        device.write_all(b"to the holder").await.unwrap();
        device.flush().await.unwrap();
        let mut got = [0u8; 13];
        tokio::time::timeout(Duration::from_secs(5), came.read_exact(&mut got)).await.unwrap().unwrap();
        assert_eq!(&got, b"to the holder");
        came.write_all(b"to the device").await.unwrap();
        came.flush().await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), device.read_exact(&mut got)).await.unwrap().unwrap();
        assert_eq!(&got, b"to the device");
        let mut rest = Vec::new();
        let ended = if holder_closes {
            came.shutdown().await.unwrap();
            drop(came);
            tokio::time::timeout(Duration::from_secs(5), device.read_to_end(&mut rest)).await
        } else {
            device.shutdown().await.unwrap();
            drop(device);
            tokio::time::timeout(Duration::from_secs(5), came.read_to_end(&mut rest)).await
        };
        assert!(ended.is_ok(), "the other side was not closed (holder closed: {holder_closes})");
    }
}

/// **A device makes one open from what its relay reports, and keeps none of it.** Through the
/// reference's relay, holding the far relay's key and holding none: each open is made over the far
/// channel's hash its relay reported and sealed to the far relay's fresh value as reported, which
/// the far relay alone admits, and joins. The device's half answers the circuit's stream and
/// nothing else (`Opened::carry` returns the stream alone), so nothing reported outlives the open;
/// a second carry is made from a second report.
#[tokio::test]
async fn a_device_makes_one_open_from_what_its_relay_reports_and_keeps_none_of_it() {
    let far_mine: [u8; 32] = rand::random();
    let (_far, far_at) = narrowed_far(far_mine).await;
    let far_key = crate::common::relay::key_in_its_line(&far_at).await;
    let keys = crate::common::relay::RuleKeys::new();
    let (_relay, at) = carrier(&keys, &[addr_of(&far_at)], None).await;
    for held in [Some(far_key), None, Some(far_key)] {
        let door = random_key();
        let mut holder = stand_tagged(&far_at, &door, &far_mine).await;
        let device = tokio::spawn({
            let (at, far_at, d) = (at.clone(), far_at.clone(), door.verifying_key().to_bytes());
            async move { device_carries(&at, &keys.mine, &far_at, held, d, Some(far_mine)).await }
        });
        let v = value(&mut holder).await.expect("the far relay admitted the open made from the report");
        let (mut came, mut cch) = channel(&far_at).await;
        send_ask(&mut came, &mut cch, &Come { value: v }.encode()).await;
        assert_eq!(answer(&mut came, &mut cch).await, Some(Answer::Joined));
        assert!(device.await.unwrap().is_ok(), "held {:?}: the open did not join", held.is_some());
    }
}

// ---------------------------------------------------------------------------
// A tapping relay that carries (the rest of the seal's Part 2, which needs two relays).
// ---------------------------------------------------------------------------

/// What the tapping relay that carries reports in reached, where the case changes it.
#[derive(Clone, Copy, PartialEq)]
enum Reports {
    /// The far relay's key and fresh value, as they were.
    Truly,
    /// Its own key in place of the far relay's.
    ItsOwnKey,
    /// The fresh value of its own channel with the device in place of the far relay's.
    ItsOwnFresh,
}

/// Everything the tapping relay read, on both connections, and the plaintext of every frame it
/// opened in the two channels it is an end of; the open it passed on; and what it held.
#[derive(Default)]
struct Tap {
    read: Mutex<Vec<u8>>,
    opened: Mutex<Vec<Vec<u8>>>,
    passed: Mutex<Option<Vec<u8>>>,
    far_hash: Mutex<Option<[u8; 32]>>,
    far_answer: Mutex<Option<Vec<u8>>>,
}

/// A stream that writes everything read from it into `tap`.
struct Tapped<S> {
    inner: S,
    tap: Arc<Tap>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Tapped<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let polled = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        let new = buf.filled()[before..].to_vec();
        self.tap.read.lock().unwrap().extend(new);
        polled
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Tapped<S> {
    fn poll_write(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, b: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, b)
    }
    fn poll_flush(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A relay that carries, written for these cases: it answers its channel under an Ed25519 key of
/// its own, carries one open to the one address its ask names, reports in reached what `reports`
/// says, and records everything it reads and opens ([`Tap`]). It reads the ask to be carried's
/// fields, as a relay does, and opens nothing of the open but what its own channel opens. Its URL,
/// its key, and the tap.
async fn tapping_carrier(reports: Reports) -> (String, [u8; 32], Arc<Tap>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("{}", l.local_addr().unwrap());
    let sk = random_key();
    let key = sk.verifying_key().to_bytes();
    let tap = Arc::new(Tap::default());
    let t = Arc::clone(&tap);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = l.accept().await {
            let (tap, sk) = (Arc::clone(&t), sk.clone());
            tokio::spawn(async move {
                let static_key = kotton_crypto::x25519::ed25519_priv_to_x25519(&sk);
                let Ok(ws) = tokio_tungstenite::accept_async(tcp).await else { return };
                let mut s = Tapped { inner: WsByteStream::new(ws), tap: Arc::clone(&tap) };
                let mut version = [0u8; 1];
                if s.read_exact(&mut version).await.is_err() {
                    return;
                }
                let Some(first) = frame(&mut s).await else { return };
                let Ok((mut rc, second)) = RelayChannel::answer(&static_key, version[0], &first) else { return };
                if s.write_all(&second).await.is_err() || s.flush().await.is_err() {
                    return;
                }
                let own_fresh = rc.take_fresh();
                let Some(body) = frame(&mut s).await else { return };
                let Ok(ask) = rc.channel().open(&body) else { return };
                tap.opened.lock().unwrap().push(ask.clone());
                let Ok(carry) = Carry::decode(&ask) else { return };
                let Some(Address::Relay { host: Host::V4(ip), port, .. }) =
                    carry.list.read().ok().and_then(|l| l.into_iter().next())
                else {
                    return;
                };
                let held = carry.far.map(|k| kotton_net::transport::relay_channel::held_key(&k).unwrap());
                let Ok((fws, _)) = tokio_tungstenite::connect_async(format!("ws://{ip}:{port}/relay")).await else { return };
                let mut far = Tapped { inner: WsByteStream::new(fws), tap: Arc::clone(&tap) };
                let (caller, opening) = Caller::open(held.as_ref()).unwrap();
                far.write_all(&opening).await.unwrap();
                far.flush().await.unwrap();
                let Some(second) = frame(&mut far).await else { return };
                let Ok(mut fch) = caller.read_second(&second) else { return };
                *tap.far_hash.lock().unwrap() = Some(*fch.hash());
                let own_public = own_fresh.as_ref().map(|f| f.public().to_bytes()).unwrap_or([0; 32]);
                let reached = Reached {
                    key: match reports {
                        Reports::ItsOwnKey => x25519_dalek::PublicKey::from(&static_key).to_bytes(),
                        _ => fch.relay_key().to_bytes(),
                    },
                    hash: *fch.hash(),
                    fresh: match reports {
                        Reports::ItsOwnFresh => own_public,
                        _ => fch.relay_fresh().to_bytes(),
                    },
                };
                let Ok(frame_out) = rc.channel().seal(&Answer::Reached(reached).encode()) else { return };
                s.write_all(&frame_out).await.unwrap();
                s.flush().await.unwrap();
                let Some(body) = frame(&mut s).await else { return };
                let Ok(open) = rc.channel().open(&body) else { return };
                tap.opened.lock().unwrap().push(open.clone());
                *tap.passed.lock().unwrap() = Some(open.clone());
                if reports == Reports::ItsOwnFresh {
                    // Nothing it holds opens the frame: its own key and its own fresh value.
                    if let Some(fresh) = own_fresh {
                        let opened = kotton_handshake::seal::unseal(&static_key, fresh, fch.hash(), &open[1..]);
                        assert!(opened.is_err(), "the carrying relay opened the seal with what it holds");
                    }
                }
                far.write_all(&fch.channel().seal(&open).unwrap()).await.unwrap();
                far.flush().await.unwrap();
                let Some(body) = frame(&mut far).await else { return };
                let Ok(given) = fch.channel().open(&body) else { return };
                tap.opened.lock().unwrap().push(given.clone());
                *tap.far_answer.lock().unwrap() = Some(given.clone());
                let marked = [&[kotton_wire::relay::ANSWER_FAR_RELAYS][..], &given].concat();
                s.write_all(&rc.channel().seal(&marked).unwrap()).await.unwrap();
                s.flush().await.unwrap();
                if given == Answer::Joined.encode() {
                    let _ = tokio::io::copy_bidirectional(&mut s, &mut far).await;
                }
            });
        }
    });
    (url, key, tap)
}

/// A device carried by the tapping relay at `carrier_at` (key `carrier_key`) to a door of the far
/// relay at `far_at` stood at by `door`, holding `held` for the far relay.
async fn carried_by_the_tap(
    carrier_at: &str,
    carrier_key: [u8; 32],
    far_at: &str,
    held: Option<[u8; 32]>,
    door: [u8; 32],
    far_mine: [u8; 32],
    caller: &SigningKey,
) -> Result<kotton_net::transport::relayed::RelayedByteStream, kotton_sys::net::TransportError> {
    let held_carrier = kotton_net::transport::relay_channel::held_key(&carrier_key).unwrap();
    let opened = kotton_net::transport::relay_channel::open(&format!("ws://{carrier_at}"), Some(&held_carrier)).await?;
    opened
        .carry(
            held.as_ref(),
            &list_of(&[addr_of(far_at)]),
            &AdmissionKey::from_bytes(rand::random()),
            &door,
            caller,
            Some(&AdmissionKey::from_bytes(far_mine)),
        )
        .await
}

/// **A relay that carries is handed no label of the door.** Two relays; a device stands at the
/// first, a tapping one, and opens a door at the second through it. Over everything the tapping
/// relay read on both connections, and the plaintext of every frame it opened in the two channels
/// it is an end of, no window holds the door's label, the caller's label in either form, the
/// open's signature or its tag; and the far relay admitted that door and the circuit joined, so
/// the case cannot pass by carrying nothing. The device's open is made at its one site,
/// `kotton_net`'s `relay_channel::seal_open`.
#[tokio::test]
async fn a_relay_that_carries_is_handed_no_label_of_the_door() {
    let far_mine: [u8; 32] = rand::random();
    let (_far, far_at) = narrowed_far(far_mine).await;
    let far_key = crate::common::relay::key_in_its_line(&far_at).await;
    let (tap_at, tap_key, tap) = tapping_carrier(Reports::Truly).await;
    let (door, caller) = (random_key(), random_key());
    let door_label = door.verifying_key().to_bytes();
    let mut holder = stand_tagged(&far_at, &door, &far_mine).await;
    let device = tokio::spawn({
        let (far_at, caller) = (far_at.clone(), caller.clone());
        async move { carried_by_the_tap(&tap_at, tap_key, &far_at, Some(far_key), door_label, far_mine, &caller).await }
    });
    let v = value(&mut holder).await;
    let mut device_stream = None;
    if let Some(v) = v {
        let (mut came, mut cch) = channel(&far_at).await;
        send_ask(&mut came, &mut cch, &Come { value: v }.encode()).await;
        assert_eq!(answer(&mut came, &mut cch).await, Some(Answer::Joined));
        device_stream = Some((device.await.unwrap(), came));
    }

    let far_hash = tap.far_hash.lock().unwrap().expect("the tap made the far channel");
    let caller_label = caller.verifying_key().to_bytes();
    let caller_mont =
        kotton_crypto::x25519::ed25519_pub_to_x25519(&kotton_crypto::ed25519::verifying_key(&caller)).to_bytes();
    let signature = {
        use ed25519_dalek::Signer as _;
        caller.sign(&kotton_wire::relay::open_signing_input(&far_hash, &door_label)).to_bytes()
    };
    let tag = AdmissionKey::from_bytes(far_mine).open_tag(&far_hash, &caller_label, &door_label);
    let read = tap.read.lock().unwrap().clone();
    let opened = tap.opened.lock().unwrap().clone();
    for (what, needle) in [
        ("the door's label", door_label.to_vec()),
        ("the caller's label", caller_label.to_vec()),
        ("the caller's label, Montgomery form", caller_mont.to_vec()),
        ("the open's signature", signature.to_vec()),
        ("the open's tag", tag.to_vec()),
    ] {
        for (i, plain) in opened.iter().enumerate() {
            for w in needle.windows(8) {
                assert!(!contains(plain, w), "the frame the carrying relay opened ({i}) holds a window of {what}");
            }
        }
        for w in needle.windows(8) {
            assert!(!contains(&read, w), "the carrying relay read a window of {what}");
        }
    }
    let (joined, _came) = device_stream.expect("the far relay admitted that door: its holder was told");
    assert!(joined.is_ok(), "the circuit joined: {:?}", joined.err());
}

/// **An open made at a relay and one carried there are one form**: the far relay's ask is the same
/// length and kind in both.
#[tokio::test]
async fn an_open_made_at_a_relay_and_one_carried_there_are_one_form() {
    let far_mine: [u8; 32] = rand::random();
    let (_far, far_at) = narrowed_far(far_mine).await;
    let far_key = crate::common::relay::key_in_its_line(&far_at).await;
    let (tap_at, tap_key, tap) = tapping_carrier(Reports::Truly).await;
    let door = random_key();
    let _holder = stand_tagged(&far_at, &door, &far_mine).await;
    let caller = random_key();
    let _ = tokio::time::timeout(
        Duration::from_secs(5),
        carried_by_the_tap(&tap_at, tap_key, &far_at, Some(far_key), door.verifying_key().to_bytes(), far_mine, &caller),
    )
    .await;
    let carried = tap.passed.lock().unwrap().clone().expect("an open was passed on");
    let (_s, ch) = channel(&far_at).await;
    let direct = open_ask(&ch, &door.verifying_key().to_bytes(), &caller, Some(&AdmissionKey::from_bytes(far_mine))).unwrap();
    assert_eq!(carried.len(), direct.len(), "one length");
    assert_eq!(carried[0], direct[0], "one kind");
    assert_eq!(carried.len(), OPEN_ASK_LEN);
}

/// **A fresh value the far relay did not send makes an open it refuses.** A carrying relay built to
/// report another value, its own channel's: the far relay answers not admitted, the device says
/// the far relay refused the open by that relay's word, and nothing the carrying relay holds opens
/// the frame (held in the tap: its own key and the private half of the value it reported).
#[tokio::test]
async fn a_fresh_value_the_far_relay_did_not_send_makes_an_open_it_refuses() {
    let far_mine: [u8; 32] = rand::random();
    let (_far, far_at) = narrowed_far(far_mine).await;
    let far_key = crate::common::relay::key_in_its_line(&far_at).await;
    let (tap_at, tap_key, tap) = tapping_carrier(Reports::ItsOwnFresh).await;
    let door = random_key();
    let _holder = stand_tagged(&far_at, &door, &far_mine).await;
    let said = carried_by_the_tap(&tap_at, tap_key, &far_at, Some(far_key), door.verifying_key().to_bytes(), far_mine, &random_key()).await;
    assert_eq!(*tap.far_answer.lock().unwrap(), Some(Answer::NotAdmitted.encode()), "the far relay refused it");
    match said {
        Err(kotton_sys::net::TransportError::AuthenticationFailed(why)) => assert!(why.contains("far relay"), "{why}"),
        other => panic!("the device did not say the far relay refused: {:?}", other.map(|_| ())),
    }
}

/// **A device seals to the key it holds and not the one it is told.** A carrying relay built to
/// report its own key in the far relay's place: the device holding the far relay's key seals to
/// it, and the far relay admits the open; a device holding none seals to the key it was told, and
/// the far relay refuses it.
#[tokio::test]
async fn a_device_seals_to_the_key_it_holds_and_not_the_one_it_is_told() {
    let far_mine: [u8; 32] = rand::random();
    let (_far, far_at) = narrowed_far(far_mine).await;
    let far_key = crate::common::relay::key_in_its_line(&far_at).await;
    for (held, admitted) in [(Some(far_key), true), (None, false)] {
        let (tap_at, tap_key, tap) = tapping_carrier(Reports::ItsOwnKey).await;
        let door = random_key();
        let mut holder = stand_tagged(&far_at, &door, &far_mine).await;
        let device = tokio::spawn({
            let far_at = far_at.clone();
            let d = door.verifying_key().to_bytes();
            async move { carried_by_the_tap(&tap_at, tap_key, &far_at, held, d, far_mine, &random_key()).await }
        });
        let told = value(&mut holder).await;
        assert_eq!(told.is_some(), admitted, "held {}: the far relay's word", held.is_some());
        if let Some(v) = told {
            let (mut came, mut cch) = channel(&far_at).await;
            send_ask(&mut came, &mut cch, &Come { value: v }.encode()).await;
            assert_eq!(answer(&mut came, &mut cch).await, Some(Answer::Joined));
            assert!(device.await.unwrap().is_ok());
        } else {
            assert!(device.await.unwrap().is_err());
            assert_eq!(*tap.far_answer.lock().unwrap(), Some(Answer::NotAdmitted.encode()));
        }
    }
}

// ---------------------------------------------------------------------------
// A relay keeps nothing of what it carries outward (kotton-protocol, "A relay keeps nothing of
// what it carries outward").
// ---------------------------------------------------------------------------

/// Every spelling a key or a label is written in: hex in either case, base64 in either alphabet
/// with or without padding, as a `did:key`, and as the decimal byte list a `?field` writes.
fn spellings(bytes: &[u8; 32]) -> Vec<String> {
    use base64::Engine as _;
    let mut out = vec![
        hex::encode(bytes),
        hex::encode_upper(bytes),
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes),
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(bytes),
        format!("{bytes:?}"),
    ];
    if let Ok(did) = kotton_crypto::DidKeyMethod::from_public_key_bytes(bytes) {
        out.push(did.to_string());
    }
    out
}

/// The Montgomery form of an Ed25519 key's bytes.
fn montgomery(key: &[u8; 32]) -> [u8; 32] {
    kotton_crypto::x25519::ed25519_pub_to_x25519(&kotton_crypto::ed25519::VerifyingKey::from_bytes(key).unwrap()).to_bytes()
}

/// Every file under `dir`, read whole.
fn every_file(dir: &std::path::Path) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut dirs = vec![dir.to_path_buf()];
    while let Some(d) = dirs.pop() {
        for entry in std::fs::read_dir(&d).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
            } else {
                out.push((path.display().to_string(), std::fs::read(&path).unwrap_or_default()));
            }
        }
    }
    out
}

/// A device's carry of one open of `door`, as `caller`, through the relay at `carrier_at` to the far
/// relay at `far_at`, its connection to the carrying relay made by `connect`.
#[allow(clippy::too_many_arguments)]
async fn device_carries_as<S, F, Fut>(
    connect: F,
    carrier_at: &str,
    carry_key: &[u8; 32],
    far_at: &str,
    far_key: [u8; 32],
    door: [u8; 32],
    caller: &SigningKey,
    far_admission: [u8; 32],
) -> Result<S, kotton_sys::net::TransportError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<S, kotton_sys::net::TransportError>>,
{
    let carrier_key = crate::common::relay::key_in_its_line(carrier_at).await;
    let held_carrier = kotton_net::transport::relay_channel::held_key(&carrier_key).unwrap();
    let opened = kotton_net::transport::relay_channel::open_with(connect, Some(&held_carrier)).await?;
    opened
        .carry(
            Some(&far_key),
            &list_of(&[addr_of(far_at)]),
            &AdmissionKey::from_bytes(*carry_key),
            &door,
            caller,
            Some(&AdmissionKey::from_bytes(far_admission)),
        )
        .await
}

/// A WebSocket to the relay route at `to`, from the address `from`.
async fn ws_from(from: &str, to: SocketAddr) -> Result<Bytes2, kotton_sys::net::TransportError> {
    let fail = |e: String| kotton_sys::net::TransportError::ConnectionFailed(e);
    let socket = tokio::net::TcpSocket::new_v4().map_err(|e| fail(e.to_string()))?;
    socket.bind(addr_of(&format!("{from}:0"))).map_err(|e| fail(e.to_string()))?;
    let tcp = socket.connect(to).await.map_err(|e| fail(e.to_string()))?;
    let (ws, _) = tokio_tungstenite::client_async(format!("ws://{to}/relay"), tcp).await.map_err(|e| fail(e.to_string()))?;
    Ok(WsByteStream::new(ws))
}

type Bytes2 = WsByteStream<tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>>;

/// The `RUST_LOG` each row of the conformance run starts the relay under: its most verbose filter,
/// every target at `trace`, with the WebSocket library named as itself and by the modules under
/// it, each of which the relay's filter holds to `debug` all the same.
const MOST_VERBOSE: &[&str] = &[
    "trace,tungstenite=trace",
    "trace,tungstenite::handshake=trace,tungstenite::handshake::client=trace,tungstenite::protocol=trace",
];

/// **The conformance run: a relay that carried wrote nothing of where it carried.** For each row
/// of [`MOST_VERBOSE`], the reference's relay, its log filter at that row, carries one open that joins and
/// whose circuit carries bytes both ways, is asked to carry to a machine that never answers, and
/// is asked by a tag that does not stand, and answers its operator's read and set. Then its state
/// directory and everything it wrote, its standard output and its standard error, are read whole:
/// they hold no far relay's address or key in any spelling, no label of the open (the door's or
/// the caller's, in any spelling), and no operator's key in any spelling outside the file its
/// operator wrote, so no line sets a far relay beside the address that asked or the time it asked;
/// and it counts circuits carried outward as one number, and its operator's asks as one number,
/// with nothing beside either.
#[tokio::test]
async fn a_relay_that_carried_wrote_nothing_of_where_it_carried() {
    for rust_log in MOST_VERBOSE {
        carried_and_read(rust_log).await;
    }
}

/// One row of [`a_relay_that_carried_wrote_nothing_of_where_it_carried`]: a relay under
/// `rust_log` that carries to a far relay of the row's own and to a machine of its own that never
/// answers.
async fn carried_and_read(rust_log: &str) {
    let far_mine: [u8; 32] = rand::random();
    let (_far, far_at) = narrowed_far(far_mine).await;
    let far_key = crate::common::relay::key_in_its_line(&far_at).await;
    let (silent, _) = silent_listener("127.0.0.1:0").await;
    let keys = crate::common::relay::RuleKeys::new();
    let args = vec!["--carry-to".to_string(), far_at.clone(), "--carry-to".to_string(), silent.to_string()];
    let (mut relay, at, wrote) =
        crate::common::relay::spawn_ruled_recorded(&args, AdmissionRule::PeopleIInvite, &keys, "127.0.0.1:0", rust_log).await;

    // One open carried and joined, its circuit carrying bytes both ways.
    let (door, caller) = (random_key(), random_key());
    let door_label = door.verifying_key().to_bytes();
    let mut holder = stand_tagged(&far_at, &door, &far_mine).await;
    let device = tokio::spawn({
        let (at, far_at, caller) = (at.clone(), far_at.clone(), caller.clone());
        let to = addr_of(&at);
        async move {
            device_carries_as(move || ws_from("127.0.0.1", to), &at, &keys.mine, &far_at, far_key, door_label, &caller, far_mine).await
        }
    });
    let v = value(&mut holder).await.expect("the far relay admitted the carried open");
    let (mut came, mut cch) = channel(&far_at).await;
    send_ask(&mut came, &mut cch, &Come { value: v }.encode()).await;
    assert_eq!(answer(&mut came, &mut cch).await, Some(Answer::Joined));
    let mut device = device.await.unwrap().expect("the carried open joined");
    device.write_all(b"carried").await.unwrap();
    device.flush().await.unwrap();
    let mut got = [0u8; 7];
    tokio::time::timeout(Duration::from_secs(5), came.read_exact(&mut got)).await.unwrap().unwrap();
    drop((device, came));

    // One not reached, and one refused.
    let (_, _, plain, _) = ask_carry(&at, Some(far_key), &list_of(&[silent]), Some(&keys.mine)).await;
    assert_eq!(plain, Some(Answer::NotReached.encode()));
    let (_, _, plain, _) = ask_carry(&at, Some(far_key), &list_of(&[addr_of(&far_at)]), Some(&keys.opens)).await;
    assert_eq!(plain, Some(Answer::NotAdmitted.encode()));

    // Its operator reads the rule and sets it, each answered in a channel of its own.
    let operator = relay.operator().expect("the suite's operator").clone();
    let read = crate::common::relay::say_as_operator_at(&at, &operator, &kotton_wire::relay::OperatorSays::Read).await;
    assert!(matches!(read, Ok(kotton_wire::relay::OperatorAnswer::Rule(_))), "the read was answered: {read:?}");
    let set = kotton_wire::relay::OperatorSays::Set {
        rule: AdmissionRule::PeopleIInvite,
        mine: None,
        invited: Some(rand::random()),
        opens: Some(rand::random()),
    };
    let set = crate::common::relay::say_as_operator_at(&at, &operator, &set).await;
    assert!(matches!(set, Ok(kotton_wire::relay::OperatorAnswer::Rule(_))), "the set was answered: {set:?}");

    // One number for what it carried, and one for its operator's asks: the two the suite said
    // when it started the relay, and the read and the set.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let metrics = reqwest::get(format!("http://{at}/metrics")).await.unwrap().text().await.unwrap();
    let carried: Vec<&str> = metrics.lines().filter(|l| l.contains("carried_outward") && !l.starts_with('#')).collect();
    assert_eq!(carried, ["kotton_relay_circuits_carried_outward_total 1"], "{metrics}");
    let asks: Vec<&str> = metrics.lines().filter(|l| l.contains("operator_asks") && !l.starts_with('#')).collect();
    assert_eq!(asks, ["kotton_relay_operator_asks_total 4"], "{metrics}");

    let state = relay.state_dir().expect("a state directory").to_path_buf();
    let (stdout, stderr) = wrote.stop(&mut relay);
    assert!(stdout.len() > 1_000, "under RUST_LOG={rust_log}, the run wrote at trace: {} bytes", stdout.len());
    // Everything it wrote but the file its operator wrote: the operators' file holds the
    // operator's key, and only it.
    let operators = state.join("operators");
    assert_eq!(
        std::fs::read_to_string(&operators).expect("the operators' file"),
        format!("{}\n", hex::encode(operator.verifying_key().to_bytes()))
    );
    let mut written: Vec<(String, Vec<u8>)> =
        every_file(&state).into_iter().filter(|(path, _)| std::path::Path::new(path) != operators).collect();
    written.push(("its standard output".into(), stdout));
    written.push(("its standard error".into(), stderr));
    written.push(("its metrics".into(), metrics.clone().into_bytes()));

    let mut needles: Vec<(String, Vec<u8>)> = Vec::new();
    for (what, key) in [
        ("the far relay's key", far_key),
        ("the far relay's key, Montgomery form", montgomery(&far_key)),
        ("the door's label", door_label),
        ("the door's label, Montgomery form", montgomery(&door_label)),
        ("the caller's label", caller.verifying_key().to_bytes()),
        ("the caller's label, Montgomery form", montgomery(&caller.verifying_key().to_bytes())),
        ("the operator's key", operator.verifying_key().to_bytes()),
        ("the operator's key, Montgomery form", montgomery(&operator.verifying_key().to_bytes())),
    ] {
        needles.push((what.to_string(), key.to_vec()));
        for spelled in spellings(&key) {
            needles.push((format!("{what}, as {spelled}"), spelled.into_bytes()));
        }
    }
    for (what, addr) in [("the far relay's address", addr_of(&far_at)), ("the machine that never answered", silent)] {
        let (ip, p) = (addr.ip(), addr.port());
        let ip_debug = match ip {
            std::net::IpAddr::V4(ip) => format!("V4({ip})"),
            std::net::IpAddr::V6(ip) => format!("V6({ip})"),
        };
        for spelled in [addr.to_string(), format!(":{p}"), format!("port: {p}"), format!("={p}"), ip_debug] {
            needles.push((format!("{what}, as {spelled}"), spelled.into_bytes()));
        }
    }
    for (place, bytes) in &written {
        for (what, needle) in &needles {
            let line = String::from_utf8_lossy(bytes)
                .lines()
                .find(|l| contains(l.as_bytes(), needle))
                .map(str::to_owned);
            assert!(!contains(bytes, needle), "under RUST_LOG={rust_log}, {place} holds {what}: {line:?}");
        }
    }
}

/// The remote addresses of the connections the process `pid` holds established on its port
/// `port`, read from the system's own tables (Linux's `/proc`).
#[cfg(target_os = "linux")]
fn accepted_peers(pid: u32, port: u16) -> Vec<std::net::IpAddr> {
    let mut inodes = std::collections::HashSet::new();
    if let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) {
        for fd in fds.flatten() {
            if let Ok(link) = std::fs::read_link(fd.path()) {
                let link = link.display().to_string();
                if let Some(inode) = link.strip_prefix("socket:[").and_then(|l| l.strip_suffix(']')) {
                    inodes.insert(inode.to_string());
                }
            }
        }
    }
    let table = std::fs::read_to_string("/proc/net/tcp").unwrap_or_default();
    let mut peers = Vec::new();
    for row in table.lines().skip(1) {
        let f: Vec<&str> = row.split_whitespace().collect();
        if f.len() < 10 || f[3] != "01" || !inodes.contains(f[9]) {
            continue;
        }
        let read = |hexed: &str| -> Option<(std::net::IpAddr, u16)> {
            let (ip, p) = hexed.split_once(':')?;
            let ip = u32::from_str_radix(ip, 16).ok()?;
            Some((std::net::IpAddr::V4(std::net::Ipv4Addr::from(ip.to_le_bytes())), u16::from_str_radix(p, 16).ok()?))
        };
        if let (Some((_, local)), Some((remote, _))) = (read(f[1]), read(f[2])) {
            if local == port {
                peers.push(remote);
            }
        }
    }
    peers
}

/// **The far relay records the carrying relay's address and no device's.** Two relays on one
/// machine, each named in the other's configuration; a device connects to the carrying relay from
/// an address of its own (`127.0.0.2`), and the door's holder stands at the far relay from another
/// (`127.0.0.3`). Throughout the carry, every remote address the far relay held a connection from,
/// read from the system's own tables, is the carrying relay's (`127.0.0.1`) or the holder's, and
/// never the device's. Linux only: it reads `/proc`, and binds `127.0.0.2` and `127.0.0.3`, which
/// other systems do not give a test by default.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn the_far_relay_records_the_carrying_relays_address_and_no_devices() {
    let port = || async {
        tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port()
    };
    let (pc, pf) = (port().await, port().await);
    let (carrier_at, far_at) = (format!("127.0.0.1:{pc}"), format!("127.0.0.1:{pf}"));
    let far_mine: [u8; 32] = rand::random();
    let far_keys = crate::common::relay::RuleKeys { mine: far_mine, invited: rand::random(), opens: rand::random() };
    let keys = crate::common::relay::RuleKeys::new();
    let (far, _) = crate::common::relay::spawn_ruled_at(
        &["--carry-to".to_string(), carrier_at.clone()],
        AdmissionRule::OnlyMyDevices,
        &far_keys,
        &far_at,
    )
    .await;
    let (_carrier, _) = crate::common::relay::spawn_ruled_at(
        &["--carry-to".to_string(), far_at.clone()],
        AdmissionRule::PeopleIInvite,
        &keys,
        &carrier_at,
    )
    .await;
    let far_pid = far.pid().expect("the suite started the far relay");
    let far_key = crate::common::relay::key_in_its_line(&far_at).await;

    let seen = Arc::new(Mutex::new(std::collections::HashSet::new()));
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let sampler = std::thread::spawn({
        let (seen, done) = (Arc::clone(&seen), Arc::clone(&done));
        move || {
            while !done.load(Ordering::SeqCst) {
                seen.lock().unwrap().extend(accepted_peers(far_pid, pf));
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    });

    // The holder stands at the far relay from 127.0.0.3.
    let door = random_key();
    let door_label = door.verifying_key().to_bytes();
    let held_far = kotton_net::transport::relay_channel::held_key(&far_key).unwrap();
    let standing = kotton_net::transport::relay_channel::open_with(move || ws_from("127.0.0.3", addr_of(&format!("127.0.0.1:{pf}"))), Some(&held_far))
        .await
        .expect("the holder's channel")
        .stand(&door, Some(&AdmissionKey::from_bytes(far_mine)), 16, kotton_wire::relay::Strangers::No)
        .await;
    let mut standing = standing.expect("the holder stands");
    let device = tokio::spawn({
        let (carrier_at, far_at) = (carrier_at.clone(), far_at.clone());
        async move {
            let to = addr_of(&carrier_at);
            device_carries_as(move || ws_from("127.0.0.2", to), &carrier_at, &keys.mine, &far_at, far_key, door_label, &random_key(), far_mine).await
        }
    });
    let v = tokio::time::timeout(Duration::from_secs(15), standing.next()).await.unwrap().unwrap().expect("a circuit's value");
    let relay_key = *standing.relay_key();
    let mut came = kotton_net::transport::relay_channel::open_with(move || ws_from("127.0.0.3", addr_of(&format!("127.0.0.1:{pf}"))), Some(&relay_key))
        .await
        .expect("the holder's second channel")
        .come(v)
        .await
        .expect("the holder came");
    let mut device = device.await.unwrap().expect("the carried open joined");
    device.write_all(b"carried").await.unwrap();
    device.flush().await.unwrap();
    let mut got = [0u8; 7];
    tokio::time::timeout(Duration::from_secs(5), came.read_exact(&mut got)).await.unwrap().unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    done.store(true, Ordering::SeqCst);
    sampler.join().unwrap();

    let seen = seen.lock().unwrap().clone();
    let carrying: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let holder: std::net::IpAddr = "127.0.0.3".parse().unwrap();
    let device_at: std::net::IpAddr = "127.0.0.2".parse().unwrap();
    assert!(seen.contains(&carrying), "the far relay held no connection from the carrying relay: {seen:?}");
    assert!(!seen.contains(&device_at), "the far relay held a connection from the device's address: {seen:?}");
    for peer in &seen {
        assert!(*peer == carrying || *peer == holder, "the far relay held a connection from {peer}");
    }
}
