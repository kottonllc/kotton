// SPDX-License-Identifier: AGPL-3.0-or-later
//! A person's door on the local network, as their contacts reach it: one socket,
//! and behind it one door per contact pair, each chosen by a knock that pair alone
//! derives (`TASK-a-contacts-message-can-reach-their-device-over-the-local-network-while-its-door-is-open`).
//!
//! The door is on a network the person does not control, so what it must not do is
//! parse a stranger's packet — the rule [`super::introduced`] set for an introduced
//! listener, and the same framing: sixteen bytes on the front of every datagram,
//! stripped on the way in. What differs is who the sixteen bytes are for. An
//! introduction names one peer and one address in advance; a contact on the same
//! network is not known in advance, so the front hears **any** address, and routes a
//! datagram only by its knock. A knock is derived from the two people's identity keys
//! and the door's nonce (`kotton_crypto::contact_knock_to_open`), so a datagram
//! whose knock the front does not hold is dropped before quinn sees a byte of it,
//! with no reply.
//!
//! Behind the knock is the pair door exactly as a relay serves it: the one handshake,
//! answered under the key the pair derives for the responder this hour, admitting the one
//! key the pair derives for the initiator and nothing else, with no identity in its
//! payload; and whatever handler the caller hands it, which is the one-verb contact door.
//! Neither end shows the other a device's key. One door listener per pair
//! ([`QuicDoorListener`]), each fed only its own knock's datagrams: nothing on one pair's
//! door can be reached with another pair's knock, so there is no check here of *which*
//! contact arrived — the knock already chose the only door they can reach. Each holds a
//! reservation's places ([`Openings::default`]).
//!
//! What the knock is not: a secret against someone on the path. It travels in the
//! clear on every datagram of the session, as an introduction's token does; a
//! machine that copies it reaches quinn's parse and no further, since the one-key
//! handshake still holds. It is also not a name: the door's nonce is new each time
//! the door opens, so a knock heard in one session is noise in the next.

use super::connection::{QuicChannel, QuicDoorListener};
use super::introduced::{admitting_one, FilterCounts, IntroducedPeer, Writable};
use crate::transport::{DialEnded, Door, Openings};
use kotton_sys::net::{TransportError, TransportResult};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use std::collections::HashMap;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

/// How long a knock is — the introduction token's length, since both are the same
/// framing on the same kind of socket.
pub const KNOCK_LEN: usize = super::introduced::INTRODUCTION_TOKEN_LEN;

/// One pair's knock for one session and hour.
pub type Knock = [u8; KNOCK_LEN];

/// How many datagrams a pair door may have queued before the front drops the next.
/// A LAN handshake is a handful; this bounds what one contact can make the front
/// hold, and a dropped datagram is one QUIC retransmits.
const DOOR_QUEUE: usize = 256;

type Datagram = (SocketAddr, Vec<u8>);

/// The one socket a person's contacts knock on.
pub struct KnockFront {
    socket: Arc<UdpSocket>,
    doors: Arc<RwLock<HashMap<Knock, mpsc::Sender<Datagram>>>>,
    counts: Arc<FilterCounts>,
    pump: tokio::task::JoinHandle<()>,
    local: SocketAddr,
}

impl fmt::Debug for KnockFront {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KnockFront")
            .field("local", &self.local)
            .field("doors", &self.doors.read().unwrap().len())
            .finish_non_exhaustive()
    }
}

impl KnockFront {
    /// Bind the front on `bind` with no door behind it: until a door is opened, every
    /// datagram is dropped.
    pub fn bind(bind: SocketAddr) -> TransportResult<Self> {
        let std_socket = std::net::UdpSocket::bind(bind)
            .map_err(|e| TransportError::ConnectionFailed(format!("bind {bind}: {e}")))?;
        std_socket
            .set_nonblocking(true)
            .map_err(|e| TransportError::ConnectionFailed(e.to_string()))?;
        let socket = Arc::new(
            UdpSocket::from_std(std_socket)
                .map_err(|e| TransportError::ConnectionFailed(e.to_string()))?,
        );
        let local = socket
            .local_addr()
            .map_err(|e| TransportError::ConnectionFailed(e.to_string()))?;
        let doors: Arc<RwLock<HashMap<Knock, mpsc::Sender<Datagram>>>> = Arc::default();
        let counts = Arc::new(FilterCounts::default());
        let pump = tokio::spawn(pump(
            Arc::clone(&socket),
            Arc::clone(&doors),
            Arc::clone(&counts),
        ));
        Ok(Self { socket, doors, counts, pump, local })
    }

    /// Where the front is bound — the address and port the door announces.
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// What the front routed and what it dropped before any parse.
    pub fn counts(&self) -> Arc<FilterCounts> {
        Arc::clone(&self.counts)
    }

    /// The knocks a door is open for right now.
    pub fn knocks(&self) -> Vec<Knock> {
        self.doors.read().unwrap().keys().copied().collect()
    }

    /// Open one pair's door behind the front: datagrams carrying `knock` reach a door that
    /// answers the handshake under `responder` and admits `admit` alone. A knock already open
    /// is refused rather than replaced: the door behind it would go deaf and stay open, which
    /// is a leak, not a door.
    pub fn open_door(
        &self,
        knock: Knock,
        responder: &ed25519_dalek::SigningKey,
        admit: [u8; 32],
    ) -> TransportResult<QuicDoorListener> {
        if self.doors.read().unwrap().contains_key(&knock) {
            return Err(TransportError::ConnectionFailed("a door is already open for this knock".into()));
        }
        let door = Door::new(std::slice::from_ref(responder), admitting_one(admit))?;
        let (tx, rx) = mpsc::channel(DOOR_QUEUE);
        let socket = DoorSocket {
            socket: Arc::clone(&self.socket),
            knock,
            rx: std::sync::Mutex::new(rx),
        };
        let listener = QuicDoorListener::on_socket(Arc::new(socket), door, Openings::default())?;
        self.doors.write().unwrap().insert(knock, tx);
        Ok(listener)
    }

    /// Shut the door behind `knock`: its datagrams are dropped from now on.
    pub fn shut_door(&self, knock: &Knock) {
        self.doors.write().unwrap().remove(knock);
    }
}

impl Drop for KnockFront {
    fn drop(&mut self) {
        self.pump.abort();
        self.doors.write().unwrap().clear();
    }
}

/// Read the front's socket for as long as the front lives, handing each datagram
/// whose knock is held to that door and dropping every other before any parse.
async fn pump(
    socket: Arc<UdpSocket>,
    doors: Arc<RwLock<HashMap<Knock, mpsc::Sender<Datagram>>>>,
    counts: Arc<FilterCounts>,
) {
    let mut buf = vec![0u8; 65_535];
    loop {
        let (n, from) = match socket.recv_from(&mut buf).await {
            Ok(got) => got,
            Err(e) => {
                tracing::debug!(error = %e, "the knock front's socket reported an error");
                continue;
            }
        };
        let door = (n > KNOCK_LEN)
            .then(|| <Knock>::try_from(&buf[..KNOCK_LEN]).ok())
            .flatten()
            .and_then(|knock| doors.read().unwrap().get(&knock).cloned());
        let routed = door.is_some_and(|tx| tx.try_send((from, buf[KNOCK_LEN..n].to_vec())).is_ok());
        let count = if routed { &counts.admitted } else { &counts.dropped };
        count.fetch_add(1, Ordering::Relaxed);
    }
}

/// One pair door's view of the front: it hears only its own knock's datagrams and
/// puts its knock on everything it sends.
struct DoorSocket {
    socket: Arc<UdpSocket>,
    knock: Knock,
    rx: std::sync::Mutex<mpsc::Receiver<Datagram>>,
}

impl fmt::Debug for DoorSocket {
    // The knock is a capability for the door's parse; it does not go in logs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DoorSocket").finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for DoorSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable(Arc::clone(&self.socket)))
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let mut datagram = Vec::with_capacity(KNOCK_LEN + transmit.contents.len());
        datagram.extend_from_slice(&self.knock);
        datagram.extend_from_slice(transmit.contents);
        self.socket
            .try_send_to(&datagram, transmit.destination)
            .map(|_| ())
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let Some(buf) = bufs.first_mut() else {
            return Poll::Ready(Ok(0));
        };
        match self.rx.lock().unwrap().poll_recv(cx) {
            Poll::Ready(Some((from, datagram))) => {
                let len = datagram.len().min(buf.len());
                buf[..len].copy_from_slice(&datagram[..len]);
                meta[0] = RecvMeta {
                    addr: from,
                    len,
                    stride: len,
                    ecn: None,
                    dst_ip: None,
                };
                Poll::Ready(Ok(1))
            }
            // The front shut this door: nothing will arrive again, and the endpoint
            // is closed by whoever held it.
            Poll::Ready(None) | Poll::Pending => Poll::Pending,
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    fn may_fragment(&self) -> bool {
        false
    }
}

/// Dial a contact's door at `front` with `knock` on every datagram, from `socket`, as
/// `auth_key`, to the door that answers under `target_pub` — the pair's two keys for the hour,
/// as a relayed dial holds them — offering nothing: the QUIC connection within `within`, then
/// the handshake.
pub async fn dial_knocked(
    auth_key: &ed25519_dalek::SigningKey,
    target_pub: [u8; 32],
    socket: std::net::UdpSocket,
    front: SocketAddr,
    knock: Knock,
    within: Duration,
) -> Result<QuicChannel, DialEnded> {
    // The introduced dial is this dial: a socket that hears one address and puts
    // sixteen bytes on the front of everything, and the one handshake.
    super::introduced::dial_introduced(auth_key, target_pub, socket, IntroducedPeer { addr: front, token: knock }, within)
        .await
        .map(|(conn, _)| conn)
}

/// Send one request on `conn` and read its answer, in the peer framing every door
/// serves: a four-byte big-endian length, then the bytes, each way.
pub async fn request_once(conn: &quinn::Connection, body: &[u8]) -> TransportResult<Vec<u8>> {
    let io = |e: &dyn fmt::Display| TransportError::ConnectionFailed(e.to_string());
    let len = u32::try_from(body.len()).map_err(|e| io(&e))?;
    if len > super::connection::MAX_MESSAGE_SIZE {
        return Err(TransportError::ConnectionFailed("request too large".into()));
    }
    let (mut send, mut recv) = conn.open_bi().await.map_err(|e| io(&e))?;
    send.write_u32(len).await.map_err(|e| io(&e))?;
    send.write_all(body).await.map_err(|e| io(&e))?;
    send.finish().map_err(|e| io(&e))?;
    let n = recv.read_u32().await.map_err(|e| io(&e))?;
    if n > super::connection::MAX_MESSAGE_SIZE {
        return Err(TransportError::ConnectionFailed("answer too large".into()));
    }
    let mut answer = vec![0u8; n as usize];
    recv.read_exact(&mut answer).await.map_err(|e| io(&e))?;
    Ok(answer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::relayed::MAX_OPENING;
    use kotton_crypto::DidKeyMethod;

    const WITHIN: Duration = Duration::from_secs(2);

    fn key(n: u8) -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[n; 32])
    }

    fn pub_of(n: u8) -> [u8; 32] {
        key(n).verifying_key().to_bytes()
    }

    fn loopback() -> std::net::UdpSocket {
        std::net::UdpSocket::bind("127.0.0.1:0").unwrap()
    }

    fn front() -> KnockFront {
        KnockFront::bind("127.0.0.1:0".parse().unwrap()).unwrap()
    }

    /// Serve `door` with an echo until it closes, each request answered with the admitted
    /// key's `did:key`, then `:`, then the request.
    fn echo(door: QuicDoorListener) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            while let Some(conn) = door.accept().await {
                tokio::spawn(async move {
                    let named = conn.peer().did().unwrap_or_default().to_owned();
                    while let Ok(true) = conn
                        .serve_one_request(|req: Vec<u8>| {
                            let named = named.clone();
                            async move { [named.as_bytes(), b":", &req].concat() }
                        })
                        .await
                    {}
                });
            }
        })
    }

    fn answer(n: u8, said: &[u8]) -> Vec<u8> {
        let did = DidKeyMethod::from_public_key_bytes(&pub_of(n)).unwrap().to_string();
        [did.as_bytes(), b":", said].concat()
    }

    /// Nothing comes back to `socket` within half a second.
    fn hears_nothing(socket: &std::net::UdpSocket) -> bool {
        socket.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
        let mut buf = [0u8; 2048];
        socket.recv_from(&mut buf).is_err()
    }

    /// A stranger on the network gets no reply and no parse: no knock, a knock the
    /// front does not hold, a knock alone with nothing after it, and a whole dial
    /// under a wrong knock carrying the contact's own key — not one of their
    /// datagrams reaches quinn.
    #[tokio::test]
    async fn a_strangers_packet_to_a_contacts_door_gets_no_reply_and_no_parse() {
        let front = front();
        let at = front.local_addr();
        let knock = [7u8; KNOCK_LEN];
        let door = front.open_door(knock, &key(1), pub_of(2)).unwrap();
        let _serve = echo(door);
        let counts = front.counts();

        let stranger = loopback();
        stranger.send_to(&[0xc0; 1200], at).unwrap();
        let mut wrong = [9u8; KNOCK_LEN].to_vec();
        wrong.extend_from_slice(&[0xc0; 1200]);
        stranger.send_to(&wrong, at).unwrap();
        stranger.send_to(&knock, at).unwrap();
        assert!(hears_nothing(&stranger), "a stranger was answered");

        let two = key(2);
        let wrong_knock = dial_knocked(&two, pub_of(1), loopback(), at, [9u8; KNOCK_LEN], WITHIN);
        let wrong_knock = tokio::time::timeout(WITHIN + Duration::from_secs(1), wrong_knock).await;
        assert!(!matches!(wrong_knock, Ok(Ok(_))), "a dial under a knock the front does not hold was admitted");
        assert_eq!(counts.admitted(), 0, "a stranger's datagram reached quinn");
        assert!(counts.dropped() >= 4, "dropped {}", counts.dropped());
    }

    /// **Two contacts' doors behind one front each admit their own pair's key and not the
    /// other's.** Each contact, with the pair's knock and key, is admitted, named by that
    /// key, and a request round-trips. Carol's key at Bob's door, under Bob's knock and to
    /// the key Bob's door answers under, completes the handshake and is asked: it ends in the
    /// typed refusal. Carol's knock with Bob's door's key reaches her door, which answers
    /// under its own key, so her dial is not answered.
    #[tokio::test]
    async fn two_contacts_doors_behind_one_front_each_admit_their_own_pairs_key() {
        let front = front();
        let at = front.local_addr();
        let (k_bob, k_carol) = ([2u8; KNOCK_LEN], [3u8; KNOCK_LEN]);
        let _a = echo(front.open_door(k_bob, &key(10), pub_of(2)).unwrap());
        let _b = echo(front.open_door(k_carol, &key(11), pub_of(3)).unwrap());

        let bob = dial_knocked(&key(2), pub_of(10), loopback(), at, k_bob, WITHIN)
            .await
            .expect("bob reaches his door");
        assert_eq!(bob.request(b"hi").await.unwrap(), answer(2, b"hi"));

        let carol_at_bobs = dial_knocked(&key(3), pub_of(10), loopback(), at, k_bob, WITHIN).await;
        assert!(
            matches!(carol_at_bobs, Err(DialEnded::Answered(TransportError::NotAdmitted))),
            "carol's key at bob's door: {:?}",
            carol_at_bobs.err()
        );
        let crossed = dial_knocked(&key(3), pub_of(10), loopback(), at, k_carol, WITHIN).await;
        assert!(matches!(crossed, Err(DialEnded::Unanswered(_))), "a knock reached another pair's door: {:?}", crossed.err());

        let carol = dial_knocked(&key(3), pub_of(11), loopback(), at, k_carol, WITHIN)
            .await
            .expect("carol reaches hers");
        assert_eq!(carol.request(b"yo").await.unwrap(), answer(3, b"yo"));
    }

    /// A door shut behind the front hears nothing more, and a dropped front
    /// releases its port.
    #[tokio::test]
    async fn a_shut_door_hears_nothing_and_a_dropped_front_releases_its_port() {
        let front = front();
        let at = front.local_addr();
        let knock = [4u8; KNOCK_LEN];
        let door = front.open_door(knock, &key(1), pub_of(2)).unwrap();
        assert!(
            front.open_door(knock, &key(1), pub_of(2)).is_err(),
            "a second door for one knock replaced the first"
        );
        front.shut_door(&knock);
        assert!(front.knocks().is_empty());
        let two = key(2);
        let dial = dial_knocked(&two, pub_of(1), loopback(), at, knock, WITHIN);
        let dial = tokio::time::timeout(WITHIN + Duration::from_secs(1), dial).await;
        assert!(!matches!(dial, Ok(Ok(_))), "a shut door admitted a dial");
        // The door's endpoint shares the front's socket, so the port goes when both
        // have: the door closed, then the front dropped.
        door.close_and_wait().await;
        drop(door);
        drop(front);
        let mut freed = false;
        for _ in 0..50 {
            if std::net::UdpSocket::bind(at).is_ok() {
                freed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(freed, "the front's port is released");
    }

    /// What the front sends back within a second to `datagram`, sent from a socket of its own.
    async fn sent_back_for(front: SocketAddr, datagram: &[u8]) -> Vec<Vec<u8>> {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.send_to(datagram, front).await.unwrap();
        let mut back = Vec::new();
        let mut buf = vec![0u8; 65536];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        while let Ok(Ok((n, _))) = tokio::time::timeout_at(deadline, socket.recv_from(&mut buf)).await {
            back.push(buf[..n].to_vec());
        }
        back
    }

    /// **A connection past a door's bound is sent nothing.** With every opening place of a
    /// contact's door held by a connection that completed QUIC under the knock and has sent no
    /// first frame, one more connection's first packet, under the knock, is answered with no
    /// packet at all. The control, the same packet while a place is free, is answered with a
    /// Retry behind the knock.
    #[tokio::test]
    async fn a_connection_past_a_doors_bound_is_sent_nothing() {
        let front = front();
        let at = front.local_addr();
        let knock = [5u8; KNOCK_LEN];
        let _door = front.open_door(knock, &key(1), pub_of(2)).unwrap();

        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = silent.local_addr().unwrap();
        let dialling = tokio::spawn(async move {
            let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            let config = super::super::beneath::prefixed_dial_config().unwrap();
            let _ = endpoint.connect_with(config, to, super::super::beneath::UNSENT_NAME).unwrap().await;
        });
        let mut buf = vec![0u8; 65536];
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), silent.recv_from(&mut buf)).await.unwrap().unwrap();
        dialling.abort();
        let opening = [knock.as_slice(), &buf[..n]].concat();

        let control = sent_back_for(at, &opening).await;
        assert_eq!(control.len(), 1, "the control: one packet back");
        assert_eq!(control[0][..KNOCK_LEN], knock, "the control: behind the knock");
        assert_eq!(control[0][KNOCK_LEN] & 0xb0, 0xb0, "the control: a Retry");

        let mut held = Vec::new();
        for _ in 0..MAX_OPENING {
            let socket = super::super::introduced::IntroducedSocket::new(loopback(), IntroducedPeer { addr: at, token: knock }).unwrap();
            let endpoint = quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                None,
                Arc::new(socket),
                Arc::new(quinn::TokioRuntime),
            )
            .unwrap();
            let conn = endpoint
                .connect_with(super::super::beneath::prefixed_dial_config().unwrap(), at, super::super::beneath::UNSENT_NAME)
                .unwrap()
                .await
                .expect("a place is free");
            held.push((endpoint, conn));
        }
        let past = sent_back_for(at, &opening).await;
        assert!(past.is_empty(), "a connection past the bound was sent {} packets", past.len());
        drop(held);
    }
}
