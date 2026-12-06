// SPDX-License-Identifier: AGPL-3.0-or-later
//! A carrier's links to the peer listener's door.
//!
//! **The gateway is one more carrier to the peer listener's door, and nothing
//! else.** `kquicd` carries what one QUIC stream at the gateway's port carries,
//! byte for byte, to this daemon, which answers it at the peer listener's own
//! door ([`kotton_peer::Reachability::answer_link`]): the same keys, the same
//! admission. The handshake's static, its ephemerals' secrets and the
//! channel's keys are made and kept here; what the daemon writes to a link is
//! what it writes to a QUIC stream of its own. A link is bytes: neither verb
//! names a person, and the daemon is told nothing of the far side.
//!
//! - `GatewayOpen` opens a link and is read as a stream: `GatewayOpened`
//!   first, naming the link, then `GatewayBytes`, each what the daemon wrote.
//!   The stream's end is the link's end.
//! - `GatewayBytes` hands the daemon what the QUIC stream gave, and is answered
//!   `Ok` once the link's reader has read all of it: a rendezvous, so the
//!   carrier reads no further from QUIC than the daemon has taken. A link that
//!   has ended or was never opened, or that another session opened, is
//!   answered `GatewayEnded`, the same for each.
//!
//! **A link ends when the connection that reads its stream closes**, for any
//! reason: the carrier dropped its reader, its QUIC connection ended, or the
//! carrier exited. The door reads its client while it answers a stream, so the
//! daemon learns of it with no frame passing, and the link's task waits on that
//! end beside the handshake and the channel. The end is told to the link, not
//! made for its answering: its reader reads the end of the stream and its writes
//! fail, so the handshake or the channel on it ends at its next read or write,
//! as it does when a QUIC stream of the daemon's own ends; a request being
//! served runs to its end first. A later `GatewayBytes` for it is answered
//! `GatewayEnded` at once, and the link keeps its entry until its answering
//! returns, and its place only while it is still opening (an admitted link's
//! place was given back at admission). The carrier's session ending ends it
//! too: the stream is driven through `streamed::while_live`.
//!
//! **The daemon takes no carrier's word for it.** Before admission a link is
//! held for the first frame's wait and the admitting wait whatever the carrier
//! does, under the places the peer listener's door keeps for links. Once
//! admitted it is a channel whose keys the carrier does not hold. What a
//! carrier can hold is a count of quiet links, and the count is bounded: a
//! carrier's session holds at most [`MAX_CARRIER_LINKS`] at once, opening,
//! admitting and admitted together, and a link whose answering is still
//! finishing is counted until it returns. The most the daemon counts and the
//! most the gateway carries are one number, kept in `core/net` (`MAX_CARRIED`);
//! each keeps its own count. Each link holds one stream and one handoff of bytes
//! not yet read; a write to it waits while one frame is queued, so at most three
//! of its frames are in flight: the one queued, the one on its way to the
//! carrier and the one the carrier is writing to QUIC.
//!
//! **The bounds on what a carrier hands in.** Bytes of no length, or past one
//! channel frame's length ([`MAX_MESSAGE`]), end the link; so does a second
//! `GatewayBytes` while one is not yet taken. Each is answered `GatewayEnded`,
//! and the waiting one with it. A link with no place, past the session's bound
//! or the door's, is sent no frame: its stream ends with none, so a carrier is
//! not told which bound was met.

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use kotton_net::transport::relayed::{MAX_CARRIED, MAX_MESSAGE};
use kotton_wire::ipc::UserResponse;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot, watch};

/// The most links one carrier's session holds at once, opening, admitting and
/// admitted together. One past it has no place. The number is kept in `core/net`
/// ([`MAX_CARRIED`]), and the gateway carries at most as many connections.
pub(crate) const MAX_CARRIER_LINKS: usize = MAX_CARRIED;

/// Every link open now, by its name.
pub(crate) type CarrierLinks = Arc<Mutex<HashMap<String, Arc<Link>>>>;

/// One link: whose it is, and where its bytes go.
pub(crate) struct Link {
    /// The token of the carrier session that opened it: the only session it is
    /// found under.
    carrier: String,
    /// Where `GatewayBytes` hands the link's reader its bytes; `None` once the
    /// link has ended.
    inbox: Mutex<Option<mpsc::Sender<Handoff>>>,
    /// Whether a handoff is waiting to be read whole.
    untaken: AtomicBool,
    /// Set once the link has ended.
    ended: watch::Sender<bool>,
}

impl Link {
    /// Tell the link it has ended: its inbox is closed, so its reader reads the end of the
    /// stream, and its writes fail. Its entry is kept until its answering returns, and its
    /// place only while it is still opening (an admitted link's place was given back at
    /// admission).
    fn end(&self) {
        self.inbox.lock().unwrap().take();
        self.ended.send_replace(true);
    }

    fn has_ended(&self) -> bool {
        *self.ended.borrow()
    }
}

/// Bytes handed to a link's reader, and who waits on their being read whole.
struct Handoff {
    bytes: Vec<u8>,
    read: usize,
    taken: Option<oneshot::Sender<()>>,
}

/// Open a link for the carrier session `carrier`: the stream `GatewayOpen` is
/// answered with. An admitted link is served by the handler of the standing that
/// answered it, as the peer listener's connections are; with no standing served,
/// or with no place, the stream ends with no frame.
pub(super) async fn open(
    links: &CarrierLinks,
    reach: Arc<kotton_peer::Reachability>,
    carrier: String,
) -> io::Result<mpsc::Receiver<UserResponse>> {
    // One frame queued on the link's outbound stream: a write to the link waits
    // on the frame before it being taken, as a write to a QUIC stream waits on
    // its window.
    let (out, frames) = mpsc::channel::<UserResponse>(1);
    if !reach.serves() {
        return Ok(frames);
    }
    let (name, link, received, place) = {
        let mut open = links.lock().unwrap();
        if open.values().filter(|l| l.carrier == carrier).count() >= MAX_CARRIER_LINKS {
            return Ok(frames);
        }
        let Some(place) = reach.link_place() else { return Ok(frames) };
        let name = {
            use rand::RngCore;
            let mut bytes = [0u8; 16];
            rand::rngs::OsRng.fill_bytes(&mut bytes);
            hex::encode(bytes)
        };
        let (inbox, received) = mpsc::channel::<Handoff>(1);
        let link = Arc::new(Link {
            carrier,
            inbox: Mutex::new(Some(inbox)),
            untaken: AtomicBool::new(false),
            ended: watch::channel(false).0,
        });
        open.insert(name.clone(), Arc::clone(&link));
        (name, link, received, place)
    };
    if out.send(UserResponse::GatewayOpened { link: name.clone() }).await.is_err() {
        link.end();
        links.lock().unwrap().remove(&name);
        return Ok(frames);
    }
    let stream = LinkStream {
        received,
        reading: None,
        link: Arc::clone(&link),
        out: Some(out.clone()),
        reserving: None,
    };
    let links = Arc::clone(links);
    tokio::spawn(async move {
        let answering = reach.answer_link(stream, place);
        tokio::pin!(answering);
        tokio::select! {
            () = &mut answering => {}
            // The connection that reads the link's stream closed, with or
            // without a frame passing: the link is told, and its answering
            // returns by itself.
            () = out.closed() => {
                link.end();
                drop(out);
                answering.await;
            }
        }
        // The answering has returned and its place with it; only now is the
        // entry let go.
        link.end();
        links.lock().unwrap().remove(&name);
    });
    Ok(frames)
}

/// Hand the link named `link` the bytes its QUIC stream gave, for the carrier
/// session `carrier`: `Ok` once they are read whole, `GatewayEnded` otherwise.
pub(super) async fn hand_in(links: &CarrierLinks, carrier: &str, link: &str, bytes: Vec<u8>) -> UserResponse {
    let found = links.lock().unwrap().get(link).filter(|l| l.carrier == carrier).cloned();
    let Some(found) = found else { return UserResponse::GatewayEnded };
    if bytes.is_empty() || bytes.len() > MAX_MESSAGE || found.untaken.swap(true, Ordering::SeqCst) {
        found.end();
        return UserResponse::GatewayEnded;
    }
    let Some(inbox) = found.inbox.lock().unwrap().clone() else { return UserResponse::GatewayEnded };
    let (taken, read_whole) = oneshot::channel();
    let mut ended = found.ended.subscribe();
    if inbox.send(Handoff { bytes, read: 0, taken: Some(taken) }).await.is_err() {
        return UserResponse::GatewayEnded;
    }
    drop(inbox);
    tokio::select! {
        read = read_whole => match read {
            Ok(()) => UserResponse::Ok,
            Err(_) => UserResponse::GatewayEnded,
        },
        _ = ended.wait_for(|ended| *ended) => UserResponse::GatewayEnded,
    }
}

type Reserving = Pin<Box<dyn std::future::Future<Output = Result<mpsc::OwnedPermit<UserResponse>, ()>> + Send>>;

/// A link as the door reads it: bytes handed in by `GatewayBytes`, and bytes
/// written out as the stream's `GatewayBytes` frames.
struct LinkStream {
    received: mpsc::Receiver<Handoff>,
    reading: Option<Handoff>,
    link: Arc<Link>,
    out: Option<mpsc::Sender<UserResponse>>,
    reserving: Option<Reserving>,
}

impl AsyncRead for LinkStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            if let Some(handoff) = self.reading.as_mut() {
                let n = buf.remaining().min(handoff.bytes.len() - handoff.read);
                buf.put_slice(&handoff.bytes[handoff.read..handoff.read + n]);
                handoff.read += n;
                if handoff.read == handoff.bytes.len() {
                    let taken = handoff.taken.take();
                    self.reading = None;
                    self.link.untaken.store(false, Ordering::SeqCst);
                    if let Some(taken) = taken {
                        let _ = taken.send(());
                    }
                }
                return Poll::Ready(Ok(()));
            }
            // An ended link reads as the end of the stream, whatever is queued.
            if self.link.has_ended() {
                return Poll::Ready(Ok(()));
            }
            match self.received.poll_recv(cx) {
                Poll::Ready(Some(handoff)) => self.reading = Some(handoff),
                // The link ended: the end of the stream.
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for LinkStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if self.link.has_ended() {
            self.out = None;
            self.reserving = None;
        }
        if self.reserving.is_none() {
            let Some(out) = self.out.clone() else {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            };
            // A write waiting on its frame's room fails when the link ends.
            let mut ended = self.link.ended.subscribe();
            self.reserving = Some(Box::pin(async move {
                tokio::select! {
                    reserved = out.reserve_owned() => reserved.map_err(|_| ()),
                    _ = ended.wait_for(|ended| *ended) => Err(()),
                }
            }));
        }
        let reserved = match self.reserving.as_mut().map(|r| r.as_mut().poll(cx)) {
            Some(Poll::Ready(reserved)) => reserved,
            _ => return Poll::Pending,
        };
        self.reserving = None;
        match reserved {
            Ok(permit) => {
                permit.send(UserResponse::GatewayBytes { bytes: buf.to_vec() });
                Poll::Ready(Ok(buf.len()))
            }
            Err(_) => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.out = None;
        self.reserving = None;
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kotton_peer::PeerHandler;
    use std::time::Duration;
    use tokio::io::AsyncReadExt;

    /// A node of one standing, served by `handler`.
    fn a_reach_serving(key: ed25519_dalek::SigningKey, handler: PeerHandler) -> Arc<kotton_peer::Reachability> {
        let reach = kotton_peer::Reachability::new(kotton_peer::nat::NatNetworkConfig::default());
        let door = key.verifying_key().to_bytes();
        reach.stand("this device", key).unwrap();
        reach.serve_standing(&door, handler);
        Arc::new(reach)
    }

    fn a_reach() -> Arc<kotton_peer::Reachability> {
        a_reach_serving(ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng), a_handler())
    }

    fn a_handler() -> PeerHandler {
        kotton_peer::door::PeerDoor::<serde_json::Value, serde_json::Value>::serving(|_, r| async move { r }, serde_json::Value::String)
    }

    /// A link registered for `carrier` and its reader, with no door reading it:
    /// what is handed in is read only when the test reads it.
    fn a_link(links: &CarrierLinks, carrier: &str) -> (String, LinkStream) {
        let name = format!("{carrier}-{}", links.lock().unwrap().len());
        let (inbox, received) = mpsc::channel(1);
        let link = Arc::new(Link {
            carrier: carrier.to_string(),
            inbox: Mutex::new(Some(inbox)),
            untaken: AtomicBool::new(false),
            ended: watch::channel(false).0,
        });
        links.lock().unwrap().insert(name.clone(), Arc::clone(&link));
        let (out, _) = mpsc::channel(1);
        (name, LinkStream { received, reading: None, link, out: Some(out), reserving: None })
    }

    fn links() -> CarrierLinks {
        Arc::new(Mutex::new(HashMap::new()))
    }

    async fn within<T>(what: &str, f: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(5), f).await.unwrap_or_else(|_| panic!("{what}"))
    }

    /// **Bytes are answered `Ok` once the link's reader has read them whole**, and not
    /// before: half read, the carrier is still waiting.
    #[tokio::test]
    async fn bytes_are_answered_once_they_are_read_whole() {
        let links = links();
        let (name, mut stream) = a_link(&links, "c");
        let handing = tokio::spawn({
            let links = Arc::clone(&links);
            async move { hand_in(&links, "c", &name, vec![7; 10]).await }
        });
        let mut half = [0u8; 5];
        within("the first half was read", stream.read_exact(&mut half)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!handing.is_finished(), "answered before the bytes were read whole");
        within("the second half was read", stream.read_exact(&mut half)).await.unwrap();
        assert!(matches!(within("answered", handing).await.unwrap(), UserResponse::Ok));
    }

    /// **Bytes of no length, or past one channel frame's length, end the link**, and are
    /// answered `GatewayEnded`; the link's reader reads its end, and bytes handed in after are
    /// answered `GatewayEnded` with the entry still kept for its answering.
    #[tokio::test]
    async fn bytes_of_no_length_or_past_the_bound_end_the_link() {
        for bytes in [Vec::new(), vec![0u8; MAX_MESSAGE + 1]] {
            let links = links();
            let (name, mut stream) = a_link(&links, "c");
            let len = bytes.len();
            assert!(
                matches!(within("answered", hand_in(&links, "c", &name, bytes)).await, UserResponse::GatewayEnded),
                "{len} bytes were not answered GatewayEnded"
            );
            assert!(links.lock().unwrap()[&name].has_ended(), "{len} bytes: the link was not ended");
            let mut rest = Vec::new();
            within("the reader read the end", stream.read_to_end(&mut rest)).await.unwrap();
            assert!(rest.is_empty());
            assert!(
                matches!(within("answered", hand_in(&links, "c", &name, vec![1])).await, UserResponse::GatewayEnded),
                "{len} bytes: the ended link took bytes after"
            );
        }
        // One frame's length exactly is taken.
        let links = links();
        let (name, mut stream) = a_link(&links, "c");
        let handing = tokio::spawn({
            let links = Arc::clone(&links);
            async move { hand_in(&links, "c", &name, vec![1; MAX_MESSAGE]).await }
        });
        let mut whole = vec![0u8; MAX_MESSAGE];
        within("read", stream.read_exact(&mut whole)).await.unwrap();
        assert!(matches!(within("answered", handing).await.unwrap(), UserResponse::Ok));
    }

    /// **A second `GatewayBytes` while one is not yet taken ends the link**, and both are
    /// answered `GatewayEnded`.
    #[tokio::test]
    async fn a_second_handoff_while_one_is_untaken_ends_the_link() {
        let links = links();
        let (name, _unread) = a_link(&links, "c");
        let first = tokio::spawn({
            let (links, name) = (Arc::clone(&links), name.clone());
            async move { hand_in(&links, "c", &name, vec![1; 4]).await }
        });
        within("the first was handed in", async {
            while !links.lock().unwrap()[&name].untaken.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert!(matches!(within("the second was answered", hand_in(&links, "c", &name, vec![2; 4])).await, UserResponse::GatewayEnded));
        assert!(matches!(within("the first was answered", first).await.unwrap(), UserResponse::GatewayEnded));
        assert!(links.lock().unwrap()[&name].has_ended(), "the link was not ended");
    }

    /// **A link is found only under the carrier session that opened it**; named by any other,
    /// or never opened, it is answered `GatewayEnded`, the same for each, and is not ended.
    #[tokio::test]
    async fn a_link_is_found_only_under_the_session_that_opened_it() {
        let links = links();
        let (name, _stream) = a_link(&links, "c");
        assert!(matches!(within("answered", hand_in(&links, "d", &name, vec![1])).await, UserResponse::GatewayEnded));
        assert!(matches!(within("answered", hand_in(&links, "c", "never-opened", vec![1])).await, UserResponse::GatewayEnded));
        assert!(links.lock().unwrap().contains_key(&name), "another session's bytes ended the link");
    }

    /// **The link past a session's bound is given no place**: with 256 of one carrier
    /// session's links held, its next is sent no frame, and another session's is opened.
    #[tokio::test]
    async fn the_link_past_a_sessions_bound_is_given_no_place() {
        let links = links();
        let reach = a_reach();
        let held: Vec<_> = (0..MAX_CARRIER_LINKS).map(|_| a_link(&links, "c")).collect();
        let mut past = open(&links, Arc::clone(&reach), "c".into()).await.unwrap();
        assert!(within("the stream ended", past.recv()).await.is_none(), "the link past the bound was sent a frame");
        assert_eq!(links.lock().unwrap().len(), MAX_CARRIER_LINKS);
        let mut other = open(&links, reach, "d".into()).await.unwrap();
        assert!(matches!(within("opened", other.recv()).await, Some(UserResponse::GatewayOpened { .. })));
        drop(held);
    }

    /// **A link whose stream's reader goes, with nothing passing, is ended**: it is gone
    /// from the registry, its place is given back, and its bytes are answered
    /// `GatewayEnded`.
    #[tokio::test]
    async fn a_quiet_link_ends_when_its_reader_goes() {
        let links = links();
        let reach = a_reach();
        // Every place but one held, so the link's place is the last.
        let mut held: Vec<_> = std::iter::from_fn(|| reach.link_place()).collect();
        held.pop();
        let mut frames = open(&links, Arc::clone(&reach), "c".into()).await.unwrap();
        let Some(UserResponse::GatewayOpened { link }) = within("opened", frames.recv()).await else {
            panic!("no GatewayOpened");
        };
        assert!(reach.link_place().is_none(), "the link holds no place");
        drop(frames);
        within("the link ended with nothing passing", async {
            while links.lock().unwrap().contains_key(&link) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(reach.link_place().is_some(), "the ended link's place was not given back");
        assert!(matches!(hand_in(&links, "c", &link, vec![1]).await, UserResponse::GatewayEnded));
        drop(held);
    }

    /// **An ended link's writes fail, a write waiting on room among them**, while the
    /// carrier's reader is still there: the frame queued is not taken, a second write waits,
    /// and the link's end fails it; a write after fails at once.
    #[tokio::test]
    async fn an_ended_links_writes_fail() {
        use tokio::io::AsyncWriteExt;
        let links = links();
        let (name, mut stream) = a_link(&links, "c");
        let (out, _frames) = mpsc::channel(1);
        stream.out = Some(out);
        within("the first write is queued", stream.write_all(b"one")).await.unwrap();
        let link = Arc::clone(&links.lock().unwrap()[&name]);
        let waiting = tokio::spawn(async move {
            let written = stream.write_all(b"two").await;
            (written, stream)
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!waiting.is_finished(), "the second write did not wait on room");
        link.end();
        let (written, mut stream) = within("the waiting write ended", waiting).await.unwrap();
        assert_eq!(written.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(within("the write after ended", stream.write_all(b"three")).await.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    }

    /// The far side of a link, as `kquicd` carries it: what `stream` is written is handed in to
    /// the link named `name`, and the link's frames are written to `stream`. Ends the link's
    /// stream by aborting the returned task, as a carrier that drops its reader does.
    fn a_carrier_for(
        links: &CarrierLinks,
        name: String,
        mut frames: mpsc::Receiver<UserResponse>,
        stream: tokio::io::DuplexStream,
    ) -> tokio::task::JoinHandle<()> {
        use tokio::io::AsyncWriteExt;
        let (mut reading, mut writing) = tokio::io::split(stream);
        let links = Arc::clone(links);
        tokio::spawn(async move {
            let up = async {
                let mut buf = vec![0u8; MAX_MESSAGE];
                while let Ok(n @ 1..) = reading.read(&mut buf).await {
                    if !matches!(hand_in(&links, "c", &name, buf[..n].to_vec()).await, UserResponse::Ok) {
                        return;
                    }
                }
            };
            let down = async {
                while let Some(UserResponse::GatewayBytes { bytes }) = frames.recv().await {
                    if writing.write_all(&bytes).await.is_err() {
                        return;
                    }
                }
            };
            tokio::join!(up, down);
        })
    }

    /// **A link's end is told to its answering, not made for it.** An admitted link whose
    /// carrier drops its reader while a request is being served: the request runs to its end;
    /// until it has, the link keeps its entry, takes no bytes, and counts toward its session's
    /// bound, so the link past the bound gets no place; once it has, the entry is let go. (An
    /// admitted link holds no opening place: the door gives it back at admission.)
    #[tokio::test]
    async fn a_links_end_lets_a_request_being_served_run_to_its_end() {
        use kotton_net::transport::{CircuitOffer, DialEnded, RelayedConnection};
        use std::sync::atomic::AtomicUsize;
        let key = ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng);
        let door = key.verifying_key().to_bytes();
        let admitted = ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng);

        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let finished = Arc::new(AtomicUsize::new(0));
        let handler = {
            let (entered, release, finished) = (Arc::clone(&entered), Arc::clone(&release), Arc::clone(&finished));
            kotton_peer::door::PeerDoor::<serde_json::Value, serde_json::Value>::serving(
                move |_, r| {
                    let (entered, release, finished) = (Arc::clone(&entered), Arc::clone(&release), Arc::clone(&finished));
                    async move {
                        entered.notify_one();
                        release.notified().await;
                        finished.fetch_add(1, Ordering::SeqCst);
                        r
                    }
                },
                serde_json::Value::String,
            )
        };

        let reach = a_reach_serving(key, handler);
        reach.paired_keys().write().unwrap().insert(kotton_crypto::ed25519::VerifyingKey::from_bytes(&admitted.verifying_key().to_bytes()).unwrap());
        let links = links();
        let mut frames = open(&links, Arc::clone(&reach), "c".into()).await.unwrap();
        let Some(UserResponse::GatewayOpened { link: name }) = within("opened", frames.recv()).await else {
            panic!("no GatewayOpened");
        };
        let (theirs, ours) = tokio::io::duplex(1 << 18);
        let carrying = a_carrier_for(&links, name.clone(), frames, ours);
        let dialled = within("admitted", RelayedConnection::dial(theirs, &admitted, &door, &CircuitOffer::default()))
            .await
            .map_err(DialEnded::into_error)
            .expect("the held key is admitted on the link");
        let asking = tokio::spawn(async move { dialled.request(br#"{"asked":1}"#).await });
        within("the request is being served", entered.notified()).await;

        // The carrier drops the link's reader.
        carrying.abort();
        within("the link was told its end", async {
            while !links.lock().unwrap()[&name].has_ended() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(links.lock().unwrap().contains_key(&name), "the entry was let go while a request was being served");
        assert!(matches!(within("answered", hand_in(&links, "c", &name, vec![1])).await, UserResponse::GatewayEnded));
        let others: Vec<_> = (1..MAX_CARRIER_LINKS).map(|_| a_link(&links, "c")).collect();
        let mut past = open(&links, Arc::clone(&reach), "c".into()).await.unwrap();
        assert!(within("the stream ended", past.recv()).await.is_none(), "the link past the bound was given a place");
        drop(others);

        release.notify_one();
        within("the ended link's answering returned", async {
            while links.lock().unwrap().contains_key(&name) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert_eq!(finished.load(Ordering::SeqCst), 1, "the request being served did not run to its end");
        let _ = within("the dialer's request ended", asking).await;
    }

    /// **A carrier is answered the four verbs of its list and no other**, over every verb
    /// the request wire records; and **the two link verbs are refused every other
    /// principal**, and a connection with none.
    #[test]
    fn a_carrier_is_answered_its_four_verbs_and_the_link_verbs_are_its_alone() {
        use super::super::dispatch::answered_by_list;
        use kotton_wire::ipc::Principal;
        let surface = include_str!("../../../wire/wire-surface.txt");
        let recorded: Vec<&str> = surface
            .lines()
            .filter(|l| !l.starts_with('#') && !l.starts_with(' ') && !l.is_empty())
            .collect();
        let header: usize = surface
            .lines()
            .find_map(|l| l.strip_prefix("# variants: "))
            .expect("the surface's variants header")
            .parse()
            .unwrap();
        assert_eq!(recorded.len(), header, "the recording was read whole");
        let answered: Vec<&str> = recorded
            .iter()
            .copied()
            .filter(|v| answered_by_list(Some(&Principal::Carrier), v))
            .collect();
        assert_eq!(answered, ["Authenticate", "CallerInfo", "GatewayBytes", "GatewayOpen"]);
        let others = [
            None,
            Some(Principal::LocalOperator),
            Some(Principal::Gateway),
            Some(Principal::Browser { credential_id: "b".into() }),
        ];
        for principal in &others {
            for verb in ["GatewayOpen", "GatewayBytes"] {
                assert!(!answered_by_list(principal.as_ref(), verb), "{verb} answered for {principal:?}");
            }
        }
    }
}
