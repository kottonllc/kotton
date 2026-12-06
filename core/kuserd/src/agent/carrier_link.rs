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
//! end beside the handshake and the channel. Its reader then reads the end of
//! the stream, the handshake or the channel on it ends as it does when a QUIC
//! stream of the daemon's own ends, its place is given back, and a later
//! `GatewayBytes` for it is answered `GatewayEnded`. The carrier's session
//! ending ends it too: the stream is driven through `streamed::while_live`.
//!
//! **The daemon takes no carrier's word for it.** Before admission a link is
//! held for the first frame's wait and the admitting wait whatever the carrier
//! does, under the places the peer listener's door keeps for links. Once
//! admitted it is a channel whose keys the carrier does not hold. What a
//! carrier can hold is a count of quiet links, and the count is bounded: a
//! carrier's session holds at most [`MAX_CARRIER_LINKS`] at once, opening,
//! admitting and admitted together. Each link holds one stream, one handoff of
//! bytes not yet read and one frame not yet written.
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

use kotton_net::transport::relayed::MAX_MESSAGE;
use kotton_peer::PeerHandler;
use kotton_wire::ipc::UserResponse;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot, watch};

/// The most links one carrier's session holds at once, opening, admitting and
/// admitted together. One past it has no place.
pub(crate) const MAX_CARRIER_LINKS: usize = 256;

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
    fn end(&self) {
        self.inbox.lock().unwrap().take();
        self.ended.send_replace(true);
    }
}

/// Bytes handed to a link's reader, and who waits on their being read whole.
struct Handoff {
    bytes: Vec<u8>,
    read: usize,
    taken: Option<oneshot::Sender<()>>,
}

/// Open a link for the carrier session `carrier`: the stream `GatewayOpen` is
/// answered with. `handler` serves what an admitted link asks, as the peer
/// listener's handler does; with none, or with no place, the stream ends with
/// no frame.
pub(super) async fn open(
    links: &CarrierLinks,
    reach: Arc<kotton_peer::Reachability>,
    handler: Option<PeerHandler>,
    carrier: String,
) -> io::Result<mpsc::Receiver<UserResponse>> {
    // One frame queued on the link's outbound stream: a write to the link waits
    // on the frame before it being taken, as a write to a QUIC stream waits on
    // its window.
    let (out, frames) = mpsc::channel::<UserResponse>(1);
    let Some(handler) = handler else { return Ok(frames) };
    let name = {
        use rand::RngCore;
        let mut bytes = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        hex::encode(bytes)
    };
    let (inbox, received) = mpsc::channel::<Handoff>(1);
    let link = Arc::new(Link {
        carrier: carrier.clone(),
        inbox: Mutex::new(Some(inbox)),
        untaken: AtomicBool::new(false),
        ended: watch::channel(false).0,
    });
    let place = {
        let mut open = links.lock().unwrap();
        if open.values().filter(|l| l.carrier == carrier).count() >= MAX_CARRIER_LINKS {
            return Ok(frames);
        }
        let Some(place) = reach.link_place() else { return Ok(frames) };
        open.insert(name.clone(), Arc::clone(&link));
        place
    };
    if out.send(UserResponse::GatewayOpened { link: name.clone() }).await.is_err() {
        end(links, &name, &link);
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
        let mut ended = link.ended.subscribe();
        tokio::select! {
            () = reach.answer_link(stream, place, handler) => {}
            // The connection that reads the link's stream closed, with or
            // without a frame passing.
            () = out.closed() => {}
            _ = ended.wait_for(|ended| *ended) => {}
        }
        end(&links, &name, &link);
    });
    Ok(frames)
}

fn end(links: &CarrierLinks, name: &str, link: &Link) {
    links.lock().unwrap().remove(name);
    link.end();
}

/// Hand the link named `link` the bytes its QUIC stream gave, for the carrier
/// session `carrier`: `Ok` once they are read whole, `GatewayEnded` otherwise.
pub(super) async fn hand_in(links: &CarrierLinks, carrier: &str, link: &str, bytes: Vec<u8>) -> UserResponse {
    let found = links.lock().unwrap().get(link).filter(|l| l.carrier == carrier).cloned();
    let Some(found) = found else { return UserResponse::GatewayEnded };
    if bytes.is_empty() || bytes.len() > MAX_MESSAGE || found.untaken.swap(true, Ordering::SeqCst) {
        end(links, link, &found);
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

type Reserving = Pin<Box<dyn std::future::Future<Output = Result<mpsc::OwnedPermit<UserResponse>, mpsc::error::SendError<()>>> + Send>>;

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
        if self.reserving.is_none() {
            let Some(out) = self.out.clone() else {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            };
            self.reserving = Some(Box::pin(out.reserve_owned()));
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
    use std::time::Duration;
    use tokio::io::AsyncReadExt;

    fn a_reach() -> Arc<kotton_peer::Reachability> {
        Arc::new(kotton_peer::Reachability::new(
            kotton_peer::nat::NatNetworkConfig::default(),
            ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng),
        ))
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
    /// answered `GatewayEnded`; the link's reader reads its end, and the link is gone.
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
            assert!(links.lock().unwrap().is_empty(), "{len} bytes: the link stayed");
            let mut rest = Vec::new();
            within("the reader read the end", stream.read_to_end(&mut rest)).await.unwrap();
            assert!(rest.is_empty());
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
        assert!(links.lock().unwrap().is_empty(), "the link stayed");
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
        let mut past = open(&links, Arc::clone(&reach), Some(a_handler()), "c".into()).await.unwrap();
        assert!(within("the stream ended", past.recv()).await.is_none(), "the link past the bound was sent a frame");
        assert_eq!(links.lock().unwrap().len(), MAX_CARRIER_LINKS);
        let mut other = open(&links, reach, Some(a_handler()), "d".into()).await.unwrap();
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
        let mut frames = open(&links, Arc::clone(&reach), Some(a_handler()), "c".into()).await.unwrap();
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

    /// **A carrier is answered the four verbs of its list and no other**, over every verb
    /// the request wire records; and **the two link verbs are refused every other
    /// principal**, and a connection with none.
    #[test]
    fn a_carrier_is_answered_its_four_verbs_and_the_link_verbs_are_its_alone() {
        use super::super::dispatch::answered_by_list;
        use kotton_wire::ipc::Principal;
        let recorded: Vec<&str> = include_str!("../../../wire/wire-surface.txt")
            .lines()
            .filter(|l| !l.starts_with('#') && !l.starts_with(' ') && !l.is_empty())
            .collect();
        assert!(recorded.len() > 200, "the recording was read: {} variants", recorded.len());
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
