// SPDX-License-Identifier: AGPL-3.0-or-later
//! Answering an introduction: a listener for one of the person's devices, at the
//! address it gave, with the token it carried, for one session.
//!
//! The filter and the handshake are the transport's
//! (`kotton_net::transport::quic::introduced`); the timings and the ask are
//! [`kotton_peer::introduction`]'s. A listener is opened for one standing, by `core/peer`, under
//! that standing's key ([`kotton_peer::Reachability::listen_introduced_for`]), and its session is
//! served by the handler the table holds for that standing. What is here is the device's part —
//! holding the listener, serving its one session, and closing it when the session ends, the
//! token dies unused, or its standing leaves — because the device owns the accept loops
//! (`peer_listener.rs` says why). This holds no key and no handler of its own.
//!
//! A relay introduces your devices.

use crate::runtime::DeviceRuntime;
use kotton_net::transport::quic::introduced::IntroducedPeer;
use kotton_net::transport::quic::{QuicChannel, QuicDoorListener};
use kotton_peer::reachability::{IntroducedFor, Whom};
use kotton_peer::{PeerHandler, Reachability};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

/// How many introductions may wait at once. A person has a handful of devices, and
/// each introduction is one short-lived socket; the cap is so a device of theirs that
/// misbehaves cannot hold ports open without end.
pub const MAX_OPEN: usize = 8;

/// One listener an introduction opened, while it is open.
struct Open {
    addr: SocketAddr,
    listener: Arc<QuicDoorListener>,
    task: tokio::task::JoinHandle<()>,
}

/// The device's introductions: the listeners open now, each for one standing. Empty on a fresh
/// device — nothing is bound until one of the person's devices asks.
///
/// Held behind its own `Arc`, apart from the runtime, so the one verb that opens a
/// listener can be lent without the machine ([`Introducer`]), for one standing.
pub(crate) struct Introductions {
    /// The table whose standings the listeners are opened for. Not held: a standing's handler
    /// holds an [`Introducer`], and the table holds the handler.
    reachability: Weak<Reachability>,
    /// Set at shutdown: no introduction is opened after it.
    closed: AtomicBool,
    open: std::sync::Mutex<HashMap<u64, Open>>,
    next: AtomicU64,
    /// Sessions that completed a handshake, and requests served over them — for a
    /// reader asking whether the pair went direct.
    sessions: AtomicU64,
    requests: Arc<AtomicU64>,
}

impl Introductions {
    pub(crate) fn new(reachability: &Arc<Reachability>) -> Self {
        Self {
            reachability: Arc::downgrade(reachability),
            closed: AtomicBool::new(false),
            open: Default::default(),
            next: Default::default(),
            sessions: Default::default(),
            requests: Default::default(),
        }
    }

    /// [`DeviceRuntime::open_introduction_on`]'s work, on the introductions alone, for the
    /// standing `whom` names.
    #[allow(clippy::too_many_arguments)]
    async fn open_on(
        self: &Arc<Self>,
        whom: &Whom,
        peer_key: [u8; 32],
        expect: IntroducedPeer,
        their_router: Option<kotton_peer::local_door::RouterKey>,
        here: Option<kotton_peer::local_door::RouterKey>,
        local_only: bool,
        token_lifetime: Duration,
    ) -> anyhow::Result<SocketAddr> {
        if !kotton_peer::introduction::on_one_network(their_router, here, local_only) {
            anyhow::bail!("not on the network the asking device is on");
        }
        // One critical section from the count to the insert, so two asks served at once
        // cannot both find room: nothing between here and the insert awaits, and the
        // task that removes an entry waits on this lock.
        let mut open = self.open.lock().unwrap();
        if self.closed.load(Ordering::Acquire) {
            anyhow::bail!("this device answers no introductions");
        }
        if open.len() >= MAX_OPEN {
            anyhow::bail!("{MAX_OPEN} introductions already wait");
        }
        let reachability = self
            .reachability
            .upgrade()
            .ok_or_else(|| anyhow::anyhow!("this device answers no introductions"))?;
        let ip = kotton_peer::introduction::introduced_bind_ip()
            .ok_or_else(|| anyhow::anyhow!("this device is on no local network it can name"))?;
        let (listener, standing) = reachability.listen_introduced_for(whom, peer_key, SocketAddr::new(ip, 0), expect)?;
        drop(reachability);
        let listener = Arc::new(listener);
        let addr = listener.local_addr();
        let id = self.next.fetch_add(1, Ordering::Relaxed);

        let this = Arc::clone(self);
        let held = Arc::clone(&listener);
        // Registered before the task can finish and remove it: the task waits for
        // the map's lock, which is held across the insert.
        let task = tokio::spawn(async move {
            answer(&this, &held, standing, addr, token_lifetime).await;
            held.close_and_wait().await;
            this.open.lock().unwrap().remove(&id);
        });
        open.insert(id, Open { addr, listener, task });
        Ok(addr)
    }
}

/// Wait for the one session at `listener`, for `token_lifetime`, and serve it by the handler
/// the table holds for its standing; return when the session ends, the token dies unused, or
/// the standing leaves — whichever comes first.
async fn answer(
    this: &Introductions,
    listener: &QuicDoorListener,
    mut standing: IntroducedFor,
    addr: SocketAddr,
    token_lifetime: Duration,
) {
    let conn = tokio::select! {
        accepted = tokio::time::timeout(token_lifetime, listener.accept()) => match accepted {
            Ok(Some(conn)) => conn,
            Ok(None) => return tracing::debug!(%addr, "introduction not taken"),
            Err(_) => return tracing::debug!(%addr, "introduction token expired unused"),
        },
        _ = standing.left() => return tracing::debug!(%addr, "the standing an introduction was opened for left"),
    };
    let Some(handler) = standing.handler() else {
        return tracing::debug!(%addr, "the standing an introduction was opened for left");
    };
    this.sessions.fetch_add(1, Ordering::Relaxed);
    tracing::info!(%addr, "introduced session open");
    tokio::select! {
        _ = serve(conn, handler, &this.requests) => tracing::info!(%addr, "introduced session ended"),
        _ = standing.left() => tracing::info!(%addr, "introduced session ended: its standing left"),
    }
}

/// The one verb of introductions a peer request may ask: open a listener for one of
/// the person's devices, for the one standing it was lent for ([`DeviceRuntime::introducer`]).
/// Lent so a peer's path is handed this and not the machine: it holds the introductions and the
/// standing their listeners are opened for, and nothing else of the runtime's.
#[derive(Clone)]
pub struct Introducer {
    introductions: Arc<Introductions>,
    whom: Whom,
}

impl Introducer {
    /// The standing this introducer opens listeners for, for a test.
    #[cfg(test)]
    pub(crate) fn whom(&self) -> &Whom {
        &self.whom
    }

    /// Open a listener for `peer_key`, hearing only `expect`, for this introducer's standing,
    /// and serve its one session ([`DeviceRuntime::open_introduction`]).
    pub async fn open(
        &self,
        peer_key: [u8; 32],
        expect: IntroducedPeer,
        their_router: Option<kotton_peer::local_door::RouterKey>,
        token_lifetime: Duration,
    ) -> anyhow::Result<SocketAddr> {
        self.introductions
            .open_on(
                &self.whom,
                peer_key,
                expect,
                their_router,
                kotton_peer::local_door::network_here().router,
                kotton_peer::local_only(),
                token_lifetime,
            )
            .await
    }
}

impl DeviceRuntime {
    /// Lend the one verb that opens an introduced listener ([`Introducer`]), for the node's own
    /// standing: a listener it opens answers under this machine's key, and its session is
    /// served by the handler [`Self::stand_node`] gave.
    pub fn introducer(&self) -> Introducer {
        Introducer {
            introductions: Arc::clone(&self.introductions),
            whom: Whom::Node(self.machine_key.verifying_key().to_bytes()),
        }
    }

    /// Lend the verb that opens an introduced listener for `user_id`'s standing, as
    /// [`Self::set_for`] answers their set: at a node told it holds people, for their standing,
    /// registered or served, and `None` where they do not stand; at a node not told, the node's
    /// own ([`Self::introducer`]). A listener it opens is opened only while that standing is
    /// served.
    pub fn introducer_for(&self, user_id: &str) -> Option<Introducer> {
        if !self.reachability.is_told_it_holds_people() {
            return Some(self.introducer());
        }
        self.reachability.person_standing(user_id)?;
        Some(Introducer { introductions: Arc::clone(&self.introductions), whom: Whom::Person(user_id.to_string()) })
    }

    /// Open a listener for `peer_key`, hearing only `expect`, for the node's own standing, and
    /// serve its one session. Returns where it is bound — the answer that goes back over the
    /// sealed channel.
    ///
    /// The listener binds this device's own address on the local network, never the
    /// wildcard, and closes when its session ends, when its standing leaves or, with no
    /// session, `token_lifetime` after it opened. It opens only while its standing is served,
    /// only when `their_router` is the network this device is on
    /// ([`kotton_peer::introduction::on_one_network`]), and only while fewer than [`MAX_OPEN`]
    /// wait.
    pub async fn open_introduction(
        self: &Arc<Self>,
        peer_key: [u8; 32],
        expect: IntroducedPeer,
        their_router: Option<kotton_peer::local_door::RouterKey>,
        token_lifetime: Duration,
    ) -> anyhow::Result<SocketAddr> {
        self.introducer().open(peer_key, expect, their_router, token_lifetime).await
    }

    /// [`Self::open_introduction`] with the standing, the network and the scope as arguments,
    /// so a test can put the two devices on two networks or ask under a person's standing.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn open_introduction_on(
        &self,
        whom: &Whom,
        peer_key: [u8; 32],
        expect: IntroducedPeer,
        their_router: Option<kotton_peer::local_door::RouterKey>,
        here: Option<kotton_peer::local_door::RouterKey>,
        local_only: bool,
        token_lifetime: Duration,
    ) -> anyhow::Result<SocketAddr> {
        self.introductions
            .open_on(whom, peer_key, expect, their_router, here, local_only, token_lifetime)
            .await
    }

    /// Where the introduced listeners open now are bound. Empty is the property a
    /// fresh device holds, and the state after every session has ended.
    pub fn introductions_open(&self) -> Vec<SocketAddr> {
        self.introductions.open.lock().unwrap().values().map(|o| o.addr).collect()
    }

    /// How many introduced sessions have completed a handshake on this device.
    pub fn introduced_sessions(&self) -> u64 {
        self.introductions.sessions.load(Ordering::Relaxed)
    }

    /// How many requests introduced sessions have served on this device.
    pub fn introduced_requests(&self) -> u64 {
        self.introductions.requests.load(Ordering::Relaxed)
    }

    /// Close every introduced listener and open no more: the runtime's shutdown calls this, so
    /// no introduction outlives the device.
    pub(crate) async fn close_introductions(&self) {
        let open: Vec<Open> = {
            let mut open = self.introductions.open.lock().unwrap();
            self.introductions.closed.store(true, Ordering::Release);
            open.drain().map(|(_, o)| o).collect()
        };
        for o in open {
            o.task.abort();
            let _ = o.task.await;
            o.listener.close_and_wait().await;
        }
    }
}

/// Serve requests on the one session until the peer closes it, each as from the peer the
/// handshake named.
async fn serve(conn: QuicChannel, handler: PeerHandler, served: &AtomicU64) {
    let peer = conn.peer().clone();
    loop {
        let (h, who) = (handler.clone(), peer.clone());
        match conn.serve_one_request(move |req: Vec<u8>| async move { h.serve(who, req).await }).await {
            Ok(true) => {
                served.fetch_add(1, Ordering::Relaxed);
            }
            Ok(false) => break,
            Err(e) => {
                tracing::warn!(error = %e, "introduced session: request error; closing");
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RuntimeConfig;
    use kotton_net::transport::quic::introduced::dial_introduced;

    async fn runtime(temp: &tempfile::TempDir) -> Arc<DeviceRuntime> {
        Arc::new(
            DeviceRuntime::new_with_secrets(
                temp.path().to_path_buf(),
                RuntimeConfig::default(),
                Arc::new(kotton_secret::MemorySecrets::new()),
            )
            .await
            .unwrap(),
        )
    }

    /// A door that answers a string with the string after `echo:`.
    fn echo() -> PeerHandler {
        kotton_peer::door::PeerDoor::<String, String>::serving(
            |_, said| async move { format!("echo:{said}") },
            |e| e,
        )
    }

    /// A door that answers with the `did:key` of the peer it is served as.
    fn naming() -> PeerHandler {
        kotton_peer::door::PeerDoor::<String, String>::serving(
            |peer, _| async move { peer.did().unwrap_or("no key").to_owned() },
            |e| e,
        )
    }

    /// The node's own standing, as an introduction is asked under it.
    fn node(rt: &DeviceRuntime) -> Whom {
        Whom::Node(rt.machine_key().verifying_key().to_bytes())
    }

    /// A door that answers every request with `said`.
    fn answering(said: &'static str) -> PeerHandler {
        kotton_peer::door::PeerDoor::<String, String>::serving(move |_, _| async move { said.to_owned() }, |e| e)
    }

    fn device_key() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[9; 32])
    }

    /// Where the introduced device will dial from: a socket on the address an
    /// introduction binds, and the introduction that names it.
    fn dialler() -> (std::net::UdpSocket, IntroducedPeer) {
        let ip = kotton_peer::introduction::introduced_bind_ip().expect("an address to bind");
        let socket = std::net::UdpSocket::bind(SocketAddr::new(ip, 0)).unwrap();
        let expect = IntroducedPeer {
            addr: socket.local_addr().unwrap(),
            token: kotton_peer::introduction::new_token(),
        };
        (socket, expect)
    }

    /// Something else can bind exactly where the listener was, within a second.
    async fn released(addr: SocketAddr) -> bool {
        for _ in 0..50 {
            if std::net::UdpSocket::bind(addr).is_ok() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        false
    }

    async fn none_open(rt: &DeviceRuntime) -> bool {
        for _ in 0..100 {
            if rt.introductions_open().is_empty() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        false
    }

    /// A fresh device holds no introduced listener, and until its standing is given a handler
    /// an ask binds nothing.
    #[tokio::test]
    async fn a_fresh_device_has_no_introduced_listener_and_opens_none_unasked() {
        let temp = tempfile::tempdir().unwrap();
        let rt = runtime(&temp).await;
        assert!(rt.introductions_open().is_empty());
        let (_socket, expect) = dialler();
        let refused = rt
            .open_introduction(device_key().verifying_key().to_bytes(), expect, None, Duration::from_secs(5))
            .await;
        assert!(refused.is_err(), "an introduction opened with no handler to serve it");
        assert!(rt.introductions_open().is_empty());
    }

    /// An introduction nobody takes closes when its token expires, and its port is
    /// free.
    #[tokio::test]
    async fn an_unused_introduction_closes_when_its_token_expires() {
        let temp = tempfile::tempdir().unwrap();
        let rt = runtime(&temp).await;
        rt.stand_node(echo());
        let (_socket, expect) = dialler();
        let at = rt
            .open_introduction(device_key().verifying_key().to_bytes(), expect, None, Duration::from_millis(300))
            .await
            .unwrap();
        assert_eq!(rt.introductions_open(), vec![at]);
        assert!(std::net::UdpSocket::bind(at).is_err(), "the port is held while it waits");
        assert!(none_open(&rt).await, "the listener outlived its token");
        assert!(released(at).await, "the port is still held after the token expired");
        assert_eq!(rt.introduced_sessions(), 0);
    }

    /// **An introduced session is served as the peer the handshake named, and its listener
    /// is gone when it ends.** The daemon's handler is handed the `did:key` of the key the
    /// dial proved, and when the dialler drops its channel the listener is gone and its
    /// port free.
    #[tokio::test]
    async fn an_introduced_session_is_served_and_its_listener_closes_when_it_ends() {
        let temp = tempfile::tempdir().unwrap();
        let rt = runtime(&temp).await;
        rt.stand_node(naming());
        let (socket, expect) = dialler();
        let at = rt
            .open_introduction(device_key().verifying_key().to_bytes(), expect, None, Duration::from_secs(10))
            .await
            .unwrap();

        let (conn, _) = dial_introduced(
            &device_key(),
            rt.machine_key().verifying_key().to_bytes(),
            socket,
            IntroducedPeer { addr: at, token: expect.token },
            Duration::from_secs(5),
        )
        .await
        .expect("the introduced device dials the listener");
        // A door decodes what it is sent, so the request is a JSON string and the answer
        // is the `did:key` the session was served as, the same way.
        let reply = conn.request(br#""who""#).await.unwrap();
        let named = kotton_crypto::DidKeyMethod::from_public_key_bytes(&device_key().verifying_key().to_bytes())
            .unwrap()
            .to_string();
        assert_eq!(reply, serde_json::to_vec(&named).unwrap(), "served as the peer the handshake named");
        assert_eq!(rt.introduced_sessions(), 1);
        assert_eq!(rt.introduced_requests(), 1);
        assert_eq!(rt.introductions_open(), vec![at], "open while the session is");

        drop(conn);
        assert!(none_open(&rt).await, "the listener outlived its session");
        assert!(released(at).await, "the port is still held after the session ended");
    }

    /// A device on another network, or one that cannot name its own, is declined and
    /// nothing is bound; the same router on both sides opens.
    #[tokio::test]
    async fn an_introduction_from_another_network_opens_nothing() {
        use kotton_peer::local_door::RouterKey;
        let temp = tempfile::tempdir().unwrap();
        let rt = runtime(&temp).await;
        rt.stand_node(echo());
        let home = RouterKey::of_gateway_mac([0x3c, 0x22, 0xfb, 0, 0, 1]);
        let cafe = RouterKey::of_gateway_mac([0x3c, 0x22, 0xfb, 0, 0, 9]);
        let peer = device_key().verifying_key().to_bytes();
        for (theirs, here) in [(Some(cafe), Some(home)), (None, Some(home)), (Some(home), None)] {
            let (_socket, expect) = dialler();
            let declined = rt
                .open_introduction_on(&node(&rt), peer, expect, theirs, here, false, Duration::from_secs(5))
                .await;
            assert!(declined.is_err(), "opened for {theirs:?} on {here:?}");
            assert!(rt.introductions_open().is_empty());
        }
        let (_socket, expect) = dialler();
        rt.open_introduction_on(&node(&rt), peer, expect, Some(home), Some(home), false, Duration::from_millis(200))
            .await
            .expect("one network opens");
    }

    /// No more than `MAX_OPEN` introductions wait at once.
    #[tokio::test]
    async fn introductions_waiting_at_once_are_capped() {
        let temp = tempfile::tempdir().unwrap();
        let rt = runtime(&temp).await;
        rt.stand_node(echo());
        let peer = device_key().verifying_key().to_bytes();
        let mut held = Vec::new();
        for _ in 0..MAX_OPEN {
            let (socket, expect) = dialler();
            held.push(socket);
            rt.open_introduction(peer, expect, None, Duration::from_secs(30)).await.unwrap();
        }
        let (_socket, expect) = dialler();
        assert!(rt.open_introduction(peer, expect, None, Duration::from_secs(30)).await.is_err());
        assert_eq!(rt.introductions_open().len(), MAX_OPEN);
        rt.close_introductions().await;
    }

    /// Asks served at once cannot overshoot the cap: forty at a time, on a
    /// multi-threaded runtime, open exactly `MAX_OPEN`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn introductions_asked_at_once_are_capped_too() {
        let temp = tempfile::tempdir().unwrap();
        let rt = runtime(&temp).await;
        rt.stand_node(echo());
        let peer = device_key().verifying_key().to_bytes();
        let barrier = Arc::new(tokio::sync::Barrier::new(40));
        let asks: Vec<_> = (0..40)
            .map(|_| {
                let (rt, barrier) = (Arc::clone(&rt), Arc::clone(&barrier));
                tokio::spawn(async move {
                    let (socket, expect) = dialler();
                    barrier.wait().await;
                    let opened = rt.open_introduction(peer, expect, None, Duration::from_secs(30)).await;
                    (opened.is_ok(), socket)
                })
            })
            .collect();
        let mut opened = 0;
        for ask in asks {
            opened += usize::from(ask.await.unwrap().0);
        }
        assert_eq!(opened, MAX_OPEN);
        assert_eq!(rt.introductions_open().len(), MAX_OPEN);
        rt.close_introductions().await;
    }

    /// Shutting the runtime down closes an introduction still waiting.
    #[tokio::test]
    async fn shutting_down_the_runtime_closes_every_introduction() {
        let temp = tempfile::tempdir().unwrap();
        let rt = runtime(&temp).await;
        rt.start().await.unwrap();
        rt.stand_node(echo());
        let (_socket, expect) = dialler();
        let at = rt
            .open_introduction(device_key().verifying_key().to_bytes(), expect, None, Duration::from_secs(60))
            .await
            .unwrap();
        rt.shutdown().await.unwrap();
        assert!(rt.introductions_open().is_empty());
        assert!(released(at).await, "an introduction outlived the device");
        let (_socket, expect) = dialler();
        assert!(
            rt.open_introduction(device_key().verifying_key().to_bytes(), expect, None, Duration::from_secs(5))
                .await
                .is_err(),
            "a shut-down device still answers introductions"
        );
    }

    /// **An introduction is its standing's.** With the node's standing and a person's present,
    /// an introduction asked under one answers under that one's key and is served by that one's
    /// handler.
    #[tokio::test]
    async fn an_introduction_is_served_by_the_handler_of_the_standing_it_was_asked_under() {
        let temp = tempfile::tempdir().unwrap();
        let rt = runtime(&temp).await;
        rt.stand_node(answering("the node's"));
        assert!(rt.person_stands_under_a_new_key("alice", None, answering("alice's")).await.unwrap());
        let alice = rt.reachability.person_standing("alice").unwrap().public;
        let peer = device_key().verifying_key().to_bytes();

        for (whom, under, said) in [
            (Whom::Person("alice".into()), alice, "alice's"),
            (node(&rt), rt.machine_key().verifying_key().to_bytes(), "the node's"),
        ] {
            let (socket, expect) = dialler();
            let at = rt
                .open_introduction_on(&whom, peer, expect, None, None, true, Duration::from_secs(10))
                .await
                .unwrap();
            let (conn, _) = dial_introduced(
                &device_key(),
                under,
                socket,
                IntroducedPeer { addr: at, token: expect.token },
                Duration::from_secs(5),
            )
            .await
            .unwrap_or_else(|e| panic!("the introduced device dials the listener asked under {whom:?}: {e:?}"));
            let reply = conn.request(br#""who""#).await.unwrap();
            assert_eq!(reply, serde_json::to_vec(said).unwrap(), "asked under {whom:?}");
            drop(conn);
            assert!(none_open(&rt).await);
        }
        let (_socket, expect) = dialler();
        assert!(
            rt.open_introduction_on(&Whom::Person("bob".into()), peer, expect, None, None, true, Duration::from_secs(5))
                .await
                .is_err(),
            "an introduction under a person who does not stand"
        );
        assert!(rt.introductions_open().is_empty());
    }

    /// **An introduction opened before its standing leaves is not answered after it.** Its
    /// listener closes when the standing leaves, long before its token would expire, and its
    /// port is free; a dial to it then is not answered.
    #[tokio::test]
    async fn an_introduction_closes_when_its_standing_leaves() {
        let temp = tempfile::tempdir().unwrap();
        let rt = runtime(&temp).await;
        rt.stand_node(answering("the node's"));
        assert!(rt.person_stands_under_a_new_key("alice", None, answering("alice's")).await.unwrap());
        let alice = rt.reachability.person_standing("alice").unwrap().public;
        let peer = device_key().verifying_key().to_bytes();
        let (socket, expect) = dialler();
        let at = rt
            .open_introduction_on(&Whom::Person("alice".into()), peer, expect, None, None, true, Duration::from_secs(600))
            .await
            .unwrap();
        assert_eq!(rt.introductions_open(), vec![at]);

        assert!(rt.person_leaves("alice"));
        assert!(none_open(&rt).await, "the listener outlived its standing");
        assert!(released(at).await, "the port is still held after its standing left");
        let dialled = dial_introduced(
            &device_key(),
            alice,
            socket,
            IntroducedPeer { addr: at, token: expect.token },
            Duration::from_millis(500),
        )
        .await;
        assert!(dialled.is_err(), "an introduction answered after its standing left");
        assert_eq!(rt.introduced_sessions(), 0);
    }

}
