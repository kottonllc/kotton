// SPDX-License-Identifier: AGPL-3.0-or-later
//! A relay written for this crate's tests: it answers the relay's channel on its one route, as
//! `kotton-relay` does, and gives each channel's one ask the answer a case names, inside the
//! channel and under its key. A refusal is given there, not at the upgrade, which reads no
//! header and refuses nothing.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use kotton_handshake::relay::RelayChannel;
use kotton_net::transport::relayed::WsByteStream;
use kotton_wire::relay::Answer;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

async fn frame<R: AsyncRead + Unpin>(r: &mut R) -> Option<Vec<u8>> {
    let mut len = [0u8; 2];
    r.read_exact(&mut len).await.ok()?;
    let mut body = vec![0u8; usize::from(u16::from_be_bytes(len))];
    r.read_exact(&mut body).await.ok()?;
    Some(body)
}

/// A relay at a loopback port under a key of its own, answering the `n`th ask it reads (from 0),
/// whose kind is `kind`, with `answer(n, kind)`, and then closing. Returns its URL, its key
/// (Montgomery form), and how many asks it has read.
pub(crate) async fn answering(
    answer: impl Fn(usize, u8) -> Answer + Send + Sync + 'static,
) -> (String, x25519_dalek::PublicKey, Arc<AtomicUsize>) {
    answering_with(x25519_dalek::StaticSecret::random_from_rng(rand::rngs::OsRng), answer).await
}

/// [`answering`], under the Montgomery form of the Ed25519 key `sk`: the relay a line naming
/// `sk`'s public key names.
pub(crate) async fn answering_under(
    sk: &ed25519_dalek::SigningKey,
    answer: impl Fn(usize, u8) -> Answer + Send + Sync + 'static,
) -> (String, x25519_dalek::PublicKey, Arc<AtomicUsize>) {
    answering_with(kotton_crypto::x25519::ed25519_priv_to_x25519(sk), answer).await
}

async fn answering_with(
    key: x25519_dalek::StaticSecret,
    answer: impl Fn(usize, u8) -> Answer + Send + Sync + 'static,
) -> (String, x25519_dalek::PublicKey, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let public = x25519_dalek::PublicKey::from(&key);
    let asked = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&asked);
    let answer = Arc::new(answer);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (key, counted, answer) = (key.clone(), Arc::clone(&counted), Arc::clone(&answer));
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
                let Some(body) = frame(&mut s).await else { return };
                drop(rc.take_fresh());
                let Ok(ask) = rc.channel().open(&body) else { return };
                let n = counted.fetch_add(1, Ordering::SeqCst);
                let given = answer(n, ask.first().copied().unwrap_or(0));
                let Ok(sealed) = rc.channel().seal(&given.encode()) else { return };
                let _ = s.write_all(&sealed).await;
                let _ = s.flush().await;
                let _ = s.shutdown().await;
            });
        }
    });
    (url, public, asked)
}

/// A relay at one loopback address that completes its channel under whichever key `who` holds
/// (its Montgomery form), so a stand-in can take the address, and, holding none, completes no
/// channel: it takes the connection and closes it, as a machine that is no relay does. It reads
/// no ask.
pub(crate) async fn channel_under(who: Arc<std::sync::Mutex<Option<ed25519_dalek::SigningKey>>>) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let Some(sk) = who.lock().unwrap().clone() else { continue };
            tokio::spawn(async move {
                let key = kotton_crypto::x25519::ed25519_priv_to_x25519(&sk);
                let Ok(ws) = tokio_tungstenite::accept_async(tcp).await else { return };
                let mut s = WsByteStream::new(ws);
                let mut version = [0u8; 1];
                if s.read_exact(&mut version).await.is_err() {
                    return;
                }
                let Some(first) = frame(&mut s).await else { return };
                let Ok((_rc, second)) = RelayChannel::answer(&key, version[0], &first) else { return };
                if s.write_all(&second).await.is_err() || s.flush().await.is_err() {
                    return;
                }
                let _ = frame(&mut s).await;
            });
        }
    });
    url
}
