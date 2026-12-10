// SPDX-License-Identifier: AGPL-3.0-or-later
//! A tapping relay that carries: a relay written for the seal's cases that need two relays
//! (`relay_carry`), which answers its channel under a key of its own, carries one open, and
//! records everything it reads and opens.

use std::sync::{Arc, Mutex};

use ed25519_dalek::SigningKey;
use kotton_handshake::relay::{Caller, RelayChannel};
use kotton_net::transport::relayed::WsByteStream;
use kotton_wire::address::{Address, Host};
use kotton_wire::relay::{Answer, Carry, Reached};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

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

/// What the tapping relay that carries reports in reached, where the case changes it.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Reports {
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
pub(crate) struct Tap {
    pub(crate) read: Mutex<Vec<u8>>,
    pub(crate) opened: Mutex<Vec<Vec<u8>>>,
    pub(crate) passed: Mutex<Option<Vec<u8>>>,
    pub(crate) far_hash: Mutex<Option<[u8; 32]>>,
    pub(crate) far_answer: Mutex<Option<Vec<u8>>>,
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
pub(crate) async fn tapping_carrier(reports: Reports) -> (String, [u8; 32], Arc<Tap>) {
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

/// What a tapping relay that holds read on one connection: every byte, and the plaintext of the
/// one ask it opened, a stand's.
#[derive(Default, Clone)]
pub(crate) struct Held {
    pub(crate) read: Vec<u8>,
    pub(crate) opened: Vec<u8>,
}

/// A relay that holds, written for the cases that read what a relay is told by a device standing
/// there: it answers its channel under an Ed25519 key of its own, as a relay does, opens the one
/// ask, answers a stand that it stands, and holds the channel until the device ends it, sending
/// nothing more. It records, per connection, everything it read and the ask it opened ([`Held`]);
/// it checks no signature or tag, so a stand is recorded whatever it carries. Its URL, its key,
/// and the record.
pub(crate) async fn tapping_holder() -> (String, [u8; 32], Arc<Mutex<Vec<Arc<Mutex<Held>>>>>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let sk = random_key();
    let key = sk.verifying_key().to_bytes();
    let record: Arc<Mutex<Vec<Arc<Mutex<Held>>>>> = Arc::default();
    let r = Arc::clone(&record);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = l.accept().await {
            let (record, sk) = (Arc::clone(&r), sk.clone());
            tokio::spawn(async move {
                let static_key = kotton_crypto::x25519::ed25519_priv_to_x25519(&sk);
                let Ok(ws) = tokio_tungstenite::accept_async(tcp).await else { return };
                let tap = Arc::new(Tap::default());
                let held = Arc::new(Mutex::new(Held::default()));
                record.lock().unwrap().push(Arc::clone(&held));
                let mut s = Tapped { inner: WsByteStream::new(ws), tap: Arc::clone(&tap) };
                let keep = |held: &Mutex<Held>| held.lock().unwrap().read = tap.read.lock().unwrap().clone();
                let mut version = [0u8; 1];
                if s.read_exact(&mut version).await.is_err() {
                    return keep(&held);
                }
                let Some(first) = frame(&mut s).await else { return keep(&held) };
                let Ok((mut rc, second)) = RelayChannel::answer(&static_key, version[0], &first) else { return keep(&held) };
                if s.write_all(&second).await.is_err() || s.flush().await.is_err() {
                    return keep(&held);
                }
                let Some(body) = frame(&mut s).await else { return keep(&held) };
                let Ok(ask) = rc.channel().open(&body) else { return keep(&held) };
                held.lock().unwrap().opened = ask.clone();
                keep(&held);
                if kotton_wire::relay::Stand::decode(&ask).is_err() {
                    return;
                }
                let Ok(out) = rc.channel().seal(&Answer::Stands.encode()) else { return };
                if s.write_all(&out).await.is_err() || s.flush().await.is_err() {
                    return;
                }
                let mut rest = [0u8; 1024];
                while matches!(s.read(&mut rest).await, Ok(n) if n > 0) {
                    keep(&held);
                }
                keep(&held);
            });
        }
    });
    (url, key, record)
}
