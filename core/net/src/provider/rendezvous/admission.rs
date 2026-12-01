// SPDX-License-Identifier: AGPL-3.0-or-later
//! The admission tag a device presents at a relay, and the operator's two
//! requests to it
//! (`TASK-a-device-presents-its-relays-admission-tag-and-the-reach-row-sets-the-rule`).
//!
//! **The tag** is HMAC-SHA256, under a relay's admission key, over what an ask
//! in the relay's channel is made over ([`AdmissionKey::stand_tag`],
//! [`AdmissionKey::open_tag`]): the channel's hash, so it is good for one
//! channel, and it is made under a key every member of the set holds alike, so a
//! relay reading two tags learns that both callers hold the key and nothing that
//! joins the two: no tag is a durable name for anyone.
//!
//! **The operator's requests** go to `POST /operator`, signed by the relay's
//! operator credential over [`operator_signing_input`] of the body's exact
//! bytes. The key is the credential's own; this file holds it only for the
//! length of a call. Before one is said, the relay is proved by its channel
//! ([`crate::transport::relay_channel::prove`]): a machine at the address that
//! completes no channel under the relay's key is said nothing, and the relay
//! signs no answer (the default taken for where an operator's requests go).

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ed25519_dalek::{Signer, SigningKey};
use hmac::{Hmac, Mac};
use kotton_wire::rendezvous::{
    operator_signing_input, RelayOperatorRequest, RelayOperatorResponse,
    RendezvousErrorResponse,
};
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

/// The times operator requests from this process were signed at, kept for each relay by the
/// relay's key: the key its channel completed under, which is the one the relay keeps beside the
/// rule its guard reads. A relay refuses a set no newer than the last one it took (its guard
/// against a repeated request, which is its own), and its clock counts whole seconds, so each
/// request to a relay is signed at least one second after the one before it to that relay, and
/// never earlier. A request to one relay moves no other relay's time: a relay takes a request
/// within thirty seconds of its clock, and requests to many relays each stay at the clock.
static SIGNED: std::sync::Mutex<Signed> = std::sync::Mutex::new(Signed::new());

/// The clock as the sequence reads it, and the last time signed for each relay that is still at
/// or ahead of it.
struct Signed {
    /// The latest of the clock's readings: the sequence never reads a time earlier than one it
    /// read before, so a clock set back does not undo what it kept.
    seen: i64,
    /// The last time signed for each relay, by its key, one entry each. A relay's time is let go
    /// once the clock has passed it, since the next request to that relay is then signed at the
    /// clock either way. Entries are let go only inside [`Signed::next`], so the map holds the
    /// relays signed for at or ahead of the clock as of the last call: a process that goes quiet
    /// keeps the entries of its last second of requests, in memory, until its next operator
    /// request.
    last: BTreeMap<[u8; 32], i64>,
}

impl Signed {
    const fn new() -> Self {
        Self { seen: 0, last: BTreeMap::new() }
    }

    /// The time to sign the next request to the relay whose channel proved `proved` at, when the
    /// clock reads `clock`.
    fn next(&mut self, proved: &[u8; 32], clock: i64) -> i64 {
        self.seen = self.seen.max(clock);
        let now = self.seen;
        self.last.retain(|_, t| *t >= now);
        let ts = self.last.get(proved).map_or(now, |t| now.max(t + 1));
        self.last.insert(*proved, ts);
        ts
    }
}

/// The time to sign the next operator request at, to the relay whose channel completed under
/// `proved` (the key it delivered, Montgomery form).
fn next_ts(proved: &[u8; 32]) -> Result<i64, RendezvousError> {
    let clock = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .map_err(|e| RendezvousError::Clock(e.to_string()))?;
    Ok(SIGNED.lock().unwrap_or_else(|p| p.into_inner()).next(proved, clock))
}

/// Say `request` to the relay at `relay_url` as its operator `key`, and read
/// its answer, once the relay is proved by its channel: under `relay`, the
/// relay's key the operator's credential holds, or, where it holds none, by
/// whatever completes a channel there. Either way the key the channel delivered is
/// the entry this request's time is kept under, in this process's memory only, and
/// let go once the clock has passed it. A machine that completes no channel, or one under another key, is
/// [`RendezvousError::NotTheRelay`], and nothing is said to it. A relay that
/// refuses the key, or does not answer, is an error; a request it read and
/// could not do is its `Refused` answer.
pub async fn say_as_operator(
    relay_url: &str,
    relay: Option<&[u8; 32]>,
    key: &SigningKey,
    request: &RelayOperatorRequest,
) -> Result<RelayOperatorResponse, RendezvousError> {
    // The relay first, by its channel: under `relay` where the credential holds its key, and
    // otherwise whatever completes one. The key it delivered is the entry this request's time is
    // kept under, in this process's memory only, and let go once the clock has passed it.
    let proved = crate::transport::relay_channel::prove(relay_url, relay)
        .await
        .map_err(|e| RendezvousError::NotTheRelay(e.to_string()))?;
    let body = serde_json::to_vec(request).expect("an operator request serialises");
    let key_hex = hex::encode(key.verifying_key().to_bytes());
    let ts = next_ts(proved.as_bytes())?;
    let sig = URL_SAFE_NO_PAD.encode(key.sign(&operator_signing_input(&key_hex, ts, &body)).to_bytes());
    let resp = reqwest::Client::new()
        .post(format!("{}/operator", relay_url.trim_end_matches('/')))
        .header("Authorization", format!("KottonOperator key={key_hex} ts={ts} sig={sig}"))
        .header("Content-Type", "application/json")
        .body(body)
        .send()
        .await?;
    let status = resp.status();
    if !status.is_success() {
        let err: RendezvousErrorResponse = resp.json().await.unwrap_or(RendezvousErrorResponse {
            error: "(no body)".to_owned(),
        });
        return Err(RendezvousError::HttpError {
            status: status.as_u16(),
            body: err.error,
        });
    }
    Ok(resp.json().await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A machine at one loopback address: it answers `POST /operator` with a rule, counting each
    /// request it was said, and answers the relay's channel on its route under `channel`, or
    /// completes none where that is `None`: it takes the connection and closes it.
    async fn machine(channel: Option<x25519_dalek::StaticSecret>) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let said = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = std::sync::Arc::clone(&said);
        tokio::spawn(async move {
            while let Ok((mut tcp, _)) = listener.accept().await {
                let (channel, counted) = (channel.clone(), std::sync::Arc::clone(&counted));
                tokio::spawn(async move {
                    let mut head = [0u8; 16];
                    let Ok(n) = tcp.peek(&mut head).await else { return };
                    if head[..n].starts_with(b"GET /relay") {
                        // A machine that is no relay takes the connection and closes it.
                        let Some(key) = channel else { return };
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
                        let Ok((_rc, second)) = kotton_handshake::relay::RelayChannel::answer(&key, first[0], &body) else { return };
                        let _ = s.write_all(&second).await;
                        let _ = s.flush().await;
                        let mut rest = [0u8; 1];
                        let _ = s.read(&mut rest).await;
                    } else {
                        counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let mut buf = [0u8; 8192];
                        let _ = tcp.read(&mut buf).await;
                        let body = r#"{"Rule":{"rule":"anyone","mine_epoch":0,"invited_epoch":0,"opens_epoch":0}}"#;
                        let _ = tcp
                            .write_all(format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).as_bytes())
                            .await;
                    }
                });
            }
        });
        (url, said)
    }

    /// **A host verb that names a relay refuses a machine that completes no channel under its
    /// key** (kotton-protocol, "A relay's key has one use, and a channel is not continued": every
    /// verb that names a relay proves it so, the `host` verbs and an operator's check among
    /// them). Every operator request a `host relay` verb or an operator's check makes is said
    /// here. At an address where a machine answers the operator's door but completes no channel,
    /// or completes one under another key than the relay's the credential holds, the request is
    /// refused and the machine is said nothing; where the channel completes under the key held,
    /// the request is said once and answered. A credential that holds no key is said to whatever
    /// completes a channel, and to nothing that completes none.
    #[tokio::test]
    async fn a_host_verb_that_names_a_relay_refuses_a_machine_that_completes_no_channel_under_its_key() {
        let relay = SigningKey::from_bytes(&[0x61; 32]);
        let other = SigningKey::from_bytes(&[0x62; 32]);
        let operator = SigningKey::from_bytes(&[0x63; 32]);
        let held = relay.verifying_key().to_bytes();
        let read = RelayOperatorRequest::ReadRule;
        let montgomery = |k: &SigningKey| kotton_crypto::x25519::ed25519_priv_to_x25519(k);

        for (machine_key, named) in [(None, Some(&held)), (Some(montgomery(&other)), Some(&held)), (None, None)] {
            let (url, said) = machine(machine_key).await;
            let got = say_as_operator(&url, named, &operator, &read).await;
            assert!(matches!(got, Err(RendezvousError::NotTheRelay(_))), "refused: {got:?}");
            assert_eq!(said.load(std::sync::atomic::Ordering::SeqCst), 0, "the machine was said nothing");
        }
        for named in [Some(&held), None] {
            let (url, said) = machine(Some(montgomery(&relay))).await;
            let got = say_as_operator(&url, named, &operator, &read).await;
            assert!(matches!(got, Ok(RelayOperatorResponse::Rule { .. })), "the relay itself is said the request: {got:?}");
            assert_eq!(said.load(std::sync::atomic::Ordering::SeqCst), 1);
        }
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

    /// **Requests to one relay are signed a second apart, and never earlier than the last**: the
    /// relay's guard refuses a set no newer than the last one it took, and its clock counts whole
    /// seconds. Under a clock that stands still or is set back, each request to one relay is
    /// signed one second after the one before it to that relay.
    #[test]
    fn each_operator_request_to_a_relay_is_signed_after_the_last_to_it() {
        let mut s = Signed::new();
        let relay = [1u8; 32];
        assert_eq!([s.next(&relay, 100), s.next(&relay, 100), s.next(&relay, 100)], [100, 101, 102]);
        assert_eq!(s.next(&relay, 90), 103, "a clock set back moves no relay's time back");
        assert_eq!(s.next(&relay, 200), 200, "a relay's time is the clock once the clock has passed it");
        assert_eq!(s.next(&relay, 200), 201);
        // The process's own sequence: two requests to one relay, through the clock.
        let a = next_ts(&[0xa5; 32]).unwrap();
        let b = next_ts(&[0xa5; 32]).unwrap();
        assert!(b > a);
    }

    /// **A request to one relay moves no other relay's time**: requests to many relays in one
    /// second are each signed at the clock, where one sequence for the process would have run the
    /// last of them as many seconds ahead of it as there were requests.
    #[test]
    fn requests_to_many_relays_each_stay_at_the_clock() {
        let mut s = Signed::new();
        for n in 0..64u8 {
            assert_eq!(s.next(&[n; 32], 100), 100, "relay {n}");
        }
        assert_eq!(s.next(&[0; 32], 100), 101, "within one relay the sequence still holds");
    }

    /// **The sequence holds only relays at or ahead of the clock**: once the clock passes a
    /// relay's time it is let go, so a process that speaks to a relay and then to others for
    /// years keeps no row for each one it spoke to.
    #[test]
    fn the_sequence_lets_a_relay_go_once_the_clock_has_passed_it() {
        let mut s = Signed::new();
        for n in 0..64u8 {
            s.next(&[n; 32], 100);
        }
        s.next(&[0; 32], 100);
        s.next(&[0; 32], 100);
        assert_eq!(s.last.len(), 64);
        s.next(&[0xff; 32], 101);
        assert_eq!(s.last.len(), 2, "only the relay still ahead of the clock, and the one just signed for");
        s.next(&[0xff; 32], 103);
        assert_eq!(s.last.len(), 1);
    }
}
