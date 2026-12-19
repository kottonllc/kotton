// SPDX-License-Identifier: AGPL-3.0-or-later
//! Contact pairing: two strangers, a spoken code, a relay that learns nothing
//! (`docs/design/conversations.md`).
//!
//! ## The ceremony
//!
//! ```text
//! Alice (issuer)                relay                    Bob (joiner)
//! code = three words
//! handle, sid = HKDF(code)                               handle, sid = HKDF(code)
//! stand as handle, in the relay's channel ─▶
//!                     ◀─ open the handle's door, sealed, in the relay's channel, as a one-time key
//! come with the circuit's value, in a new channel ─▶
//!            ◀═════════ raw bridged bytes, no TLS ═════════▶
//! J: PairHello{sid} · PAKE keyed by the code · key confirmation
//! I: commit  J: reveal  I: reveal  · both derive keys and six digits
//! each human compares the digits and confirms · confirm MACs
//! I ─ signed identity record ─▶        ◀─ signed identity record ─ J
//! both: verify the signature against the transcript, the key log against the key
//! both: write a `contact` member, keep the key log, admit the key
//! ```
//!
//! ## What each party learns, and what the relay does not
//!
//! The relay bridges one circuit between two labels it has never seen and will
//! never see again: a handle derived from the code, and a key the joiner made
//! for this dial. Neither is a durable identity, and the two do not compose
//! with anything (Article VII). Inside the circuit, the PAKE is what a party
//! without the code cannot pass — the relay may deny but never forge — and the
//! six digits are what a human checks against a party that *did* hear the code.
//! Nothing crosses before both confirm, and the identity record each side sends
//! is signed over this ceremony's transcript, so a record captured once cannot
//! enter a later ceremony. Out of it comes exactly one thing on each side: an
//! authenticated public key and the key log it resolves from, written as a
//! `contact` member that grants nothing.
//!
//! ## What is reused, and what is new
//!
//! The committed handshake, the six digits, the confirmation MACs and the AEAD
//! channel are the device ceremony's, unchanged ([`crate::pair_channel`]); this
//! module adds
//! the code as a PAKE password and as the rendezvous, and an identity record
//! instead of an enrollment payload. Two ceremonies that differ in what the
//! other end can do — everything, or message-you — stay two ceremonies (E1);
//! what they share is the mechanism, because a second handshake is a second
//! chance to get the transcript order wrong.
//!
//! ## The ceremony's door is a door for strangers
//!
//! The issuer stands under the code's handle at a ceremony's door for strangers
//! (`kotton_net::transport::rendezvous_reserve`): the relay admits one open to
//! it, with a tag or without, whatever its rule, and the door ends. The issuer
//! is still one the relay's rule let stand, and presents the key it stands
//! there with ([`run_issuer`]). The joiner presents no key of the relay's, and
//! its open carries no tag ([`run_joiner`]): a joiner who holds no key of a
//! relay whose rule is narrowed opens the door all the same, so a spoken code is
//! all a person needs to be met.
//!
//! **Not admitted, to a joiner, is a door not yet standing.** At a narrowed
//! relay an open with no tag is answered not admitted at a label where no door
//! for strangers stands, as at one where no door stands at all, so the answer
//! does not say whether a door stands. To the joiner that is the issuer not yet
//! standing, or already met, and it is waited out for [`JOIN_DIAL_WINDOW`] as
//! nobody holding the door is: it refuses nothing the joiner presented, since
//! it presented nothing.

use crate::pair_channel::{issuer_establish_with, joiner_establish_with, PeerName, SasConfirmer};
use crate::relay_keys::{FirstContact, Presenting, RefusedAtTheRelay};
use crate::rendezvous::unix_now;
use anyhow::{anyhow, bail, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use kotton_crypto::kel_verify::{resolve_current_key, LocalArbiter};
use kotton_crypto::provider::daily_credential::spoken_word_list;
use kotton_crypto::reach_note::{self, ReachNote};
use kotton_crypto::DidKeyMethod;
use kotton_net::transport::{rendezvous_dial, rendezvous_reserve, RelayedByteStream};
use kotton_wire::kel::KelEvent;
use rand::rngs::OsRng;
use rand::{Rng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};

/// Words in a spoken code. Three from the 2048-word list is 33 bits: enough
/// that a rendezvous is not stumbled into, and short enough to read aloud once.
/// The PAKE, not the length, is what stops guessing.
pub const CODE_WORDS: usize = 3;

/// How long a joiner keeps trying to reach a code whose issuer is still setting
/// up its reservation — the two humans are not perfectly synchronised.
const JOIN_DIAL_WINDOW: Duration = Duration::from_secs(20);

const RENDEZVOUS_INFO: &[u8] = b"kotton:contact-rendezvous:v1";
const SID_INFO: &[u8] = b"kotton:contact-sid:v1";
const IDENTITY_SIG_DOMAIN: &[u8] = b"kotton:contact-identity:v1";

/// A fresh spoken code: `word-word-word`.
pub fn generate_code() -> String {
    let list = spoken_word_list();
    let mut rng = OsRng;
    (0..CODE_WORDS)
        .map(|_| list[rng.gen_range(0..list.len())])
        .collect::<Vec<_>>()
        .join("-")
}

/// The code as both sides must see it: lowercase, trimmed, with any run of
/// spaces or dashes as one dash — so what one person reads aloud and the
/// other types is the same password whether it was heard as "ripple canyon
/// ember" or "ripple-canyon-ember".
pub fn normalize_code(code: &str) -> String {
    code.trim()
        .to_lowercase()
        .split(|c: char| c == '-' || c.is_whitespace())
        .filter(|w| !w.is_empty())
        .collect::<Vec<_>>()
        .join("-")
}

/// Where a code meets: the handle the issuer reserves under (and the key that
/// proves it), and the session id the handshake binds to. Both derived from the
/// code by both sides, so nothing about the rendezvous has to be sent.
pub struct Rendezvous {
    /// The `did:key` label the relay routes by.
    pub handle: String,
    /// Proves the handle to the relay.
    pub handle_key: SigningKey,
    /// The handshake's session id.
    pub sid: [u8; 16],
}

/// The labels a code's rendezvous is derived under. Two ceremonies that use
/// the same words must not meet at the same handle — a contact code and a
/// vault invite that happened to share three words would otherwise reserve
/// under one label and pair the wrong pair — so each ceremony derives in its
/// own domain, and the domain is fixed at the call site rather than sent.
pub struct RendezvousDomain {
    /// Salts the stretch and labels the handle seed.
    pub rendezvous: &'static [u8],
    /// Labels the session id.
    pub sid: &'static [u8],
}

/// Contact pairing's domain.
pub const CONTACT_DOMAIN: RendezvousDomain = RendezvousDomain {
    rendezvous: RENDEZVOUS_INFO,
    sid: SID_INFO,
};

/// Derive the rendezvous for a (normalised) contact code.
pub fn rendezvous_for(code: &str) -> Result<Rendezvous> {
    rendezvous_in(code, &CONTACT_DOMAIN)
}

/// Derive the rendezvous for a (normalised) code, in `domain`.
///
/// **Slow on purpose.** The relay sees the handle on the wire, and a handle
/// that was a fast hash of a 33-bit code would let anyone watching the relay
/// grind the code back out of it within the ceremony's window — and with the
/// code, pass the PAKE. Argon2id at these parameters costs each honest side
/// about a tenth of a second once and costs a grinder that much per guess,
/// which turns eight billion guesses into decades. The PAKE is still what
/// stops an online guess; this is what stops the handle from being the leak.
pub fn rendezvous_in(code: &str, domain: &RendezvousDomain) -> Result<Rendezvous> {
    use argon2::{Algorithm, Argon2, Params, Version};
    // Memory in KiB; a per-guess cost that does not parallelise well on a GPU.
    let params = Params::new(64 * 1024, 3, 1, Some(32)).map_err(|e| anyhow!("argon2 params: {e}"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut stretched = [0u8; 32];
    argon
        .hash_password_into(code.as_bytes(), domain.rendezvous, &mut stretched)
        .map_err(|e| anyhow!("argon2: {e}"))?;
    let hk = Hkdf::<Sha256>::new(None, &stretched);
    let mut seed = [0u8; 32];
    hk.expand(domain.rendezvous, &mut seed).expect("32-byte expand");
    let mut sid = [0u8; 16];
    hk.expand(domain.sid, &mut sid).expect("16-byte expand");
    let handle_key = SigningKey::from_bytes(&seed);
    let handle = DidKeyMethod::from_public_key_bytes(&handle_key.verifying_key().to_bytes())
        .map_err(|e| anyhow!("rendezvous handle: {e}"))?
        .to_string();
    Ok(Rendezvous { handle, handle_key, sid })
}

/// What a party presents about itself once the channel is authenticated.
#[derive(Debug, Clone)]
pub struct ContactIdentity {
    /// The identity's AID (`did:kel:…`), the name its key log's inception gives it.
    pub aid: String,
    /// The current identity key — what `kel` resolves to, and what signs.
    pub public_key: [u8; 32],
    /// What the other side's screen will call this person.
    pub display_name: String,
    /// This identity's reach note, signed by `public_key`: every relay it is
    /// admitted to and its device keys. The first one the other side's card
    /// holds; later ones arrive sealed over the relationship this makes.
    pub reach: ReachNote,
    /// The key log the AID resolves from. Never empty: every identity has an
    /// inception, and a contact is handed it.
    pub kel: Vec<KelEvent>,
}

/// The other party, as the ceremony authenticated them.
#[derive(Debug, Clone)]
pub struct PairedContact {
    pub did: String,
    pub public_key: [u8; 32],
    pub label: String,
    /// Their reach note, already held to their key, their name and its expiry.
    pub reach: ReachNote,
    pub kel: Vec<KelEvent>,
}

/// The identity record on the wire, signed over the ceremony transcript.
#[derive(Debug, Serialize, Deserialize)]
struct ContactIdentityRecord {
    aid: String,
    public_key: [u8; 32],
    display_name: String,
    reach: ReachNote,
    kel: Vec<KelEvent>,
    #[serde(with = "sig_bytes")]
    sig: Vec<u8>,
}

mod sig_bytes {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    pub fn serialize<S: Serializer>(v: &Vec<u8>, s: S) -> Result<S::Ok, S::Error> {
        hex::encode(v).serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        hex::decode(s).map_err(serde::de::Error::custom)
    }
}

/// The bytes an identity record's signature covers: the domain, this
/// ceremony's whole transcript, and every field — length-framed where a field
/// is variable-length, and the key log and the reach note by digest. The note
/// carries its own signature as well; this one binds it to *this* ceremony.
fn identity_signed_bytes(transcript: &[u8], r: &ContactIdentityRecord) -> Result<Vec<u8>> {
    let kel_json = serde_json::to_vec(&r.kel).context("serialize key log")?;
    let reach_json = serde_json::to_vec(&r.reach).context("serialize reach note")?;
    let mut out = Vec::with_capacity(256 + transcript.len());
    out.extend_from_slice(IDENTITY_SIG_DOMAIN);
    out.extend_from_slice(transcript);
    for field in [r.aid.as_bytes(), r.display_name.as_bytes()] {
        out.extend_from_slice(&(field.len() as u32).to_be_bytes());
        out.extend_from_slice(field);
    }
    out.extend_from_slice(&r.public_key);
    out.extend_from_slice(&Sha256::digest(&kel_json));
    out.extend_from_slice(&Sha256::digest(&reach_json));
    Ok(out)
}

/// Sign `ours` over this ceremony's transcript. An identity with no key log is
/// refused here, whoever built it: every identity has an inception, a contact
/// is handed it, and the other side keeps nothing without it
/// ([`verify_identity`]), so a record without one is never signed or sent.
fn sign_identity(transcript: &[u8], ours: &ContactIdentity, key: &SigningKey) -> Result<ContactIdentityRecord> {
    if key.verifying_key().to_bytes() != ours.public_key {
        bail!("the identity key does not match the public key being presented");
    }
    if ours.kel.is_empty() {
        bail!("this identity has no key log to hand, so it is not signed for a contact");
    }
    let mut r = ContactIdentityRecord {
        aid: ours.aid.clone(),
        public_key: ours.public_key,
        display_name: ours.display_name.clone(),
        reach: ours.reach.clone(),
        kel: ours.kel.clone(),
        sig: Vec::new(),
    };
    r.sig = key.sign(&identity_signed_bytes(transcript, &r)?).to_bytes().to_vec();
    Ok(r)
}

/// Check the other side's record: the signature is by the key it presents,
/// over *this* transcript; it carries a key log, since every identity has an
/// inception and a card is kept with the log beside it; and the key is the one
/// its name resolves to, by replaying that log. A record refused here returns
/// no contact, so nothing of it is kept.
fn verify_identity(transcript: &[u8], r: &ContactIdentityRecord) -> Result<PairedContact> {
    let vk = VerifyingKey::from_bytes(&r.public_key).context("contact public key")?;
    let sig = Signature::from_slice(&r.sig).context("contact signature")?;
    kotton_crypto::ed25519::verify(&vk, &identity_signed_bytes(transcript, r)?, &sig)
        .map_err(|_| anyhow!("the contact's identity record is not signed by the key it presents, over this ceremony"))?;
    let Some(inception) = r.kel.first() else {
        bail!("the contact handed no key log, so nothing was kept");
    };
    let first_aid = inception.aid.to_string();
    if first_aid != r.aid {
        bail!("the contact named {} but its key log belongs to {first_aid}", r.aid);
    }
    let resolved = resolve_current_key(&r.kel, &LocalArbiter, false)
        .map_err(|e| anyhow!("the contact's key log does not replay: {e}"))?;
    if *resolved.as_bytes() != r.public_key {
        bail!("the contact's key log resolves to a different key than the one it presented");
    }
    if r.display_name.trim().is_empty() {
        bail!("the contact sent no name");
    }
    // Their note, held to the key the ceremony just authenticated: the card
    // starts from something they signed, never from something asserted.
    reach_note::verify(&r.reach, &r.public_key, &r.aid, unix_now())
        .map_err(|e| anyhow!("the contact's reach note: {e}"))?;
    Ok(PairedContact {
        did: r.aid.clone(),
        public_key: r.public_key,
        label: r.display_name.clone(),
        reach: r.reach.clone(),
        kel: r.kel.clone(),
    })
}

/// The issuer's half: reserve under the code's handle at `relay_url`, wait up
/// to `ttl` for the joiner, run the ceremony, and return who arrived.
///
/// `held` is the key this device holds for that relay (Ed25519, from its line), or none where
/// it holds the relay by its address alone: the door's channel is held to it, and a machine at
/// the address that completes no channel under it reads no stand.
///
/// `admission` is what this device presents at the relay it stands at, with
/// what it is: a relay that refuses the reservation at its door is said as
/// [`RefusedAtTheRelay`], what was presented and which invite admits it.
#[allow(clippy::too_many_arguments)]
pub async fn run_issuer(
    relay_url: &str,
    held: Option<&[u8; 32]>,
    code: &str,
    ours: &ContactIdentity,
    identity_key: &SigningKey,
    confirmer: &dyn SasConfirmer,
    ttl: Duration,
    admission: &Presenting,
) -> Result<PairedContact> {
    let code = normalize_code(code);
    let rv = rendezvous_for(&code)?;
    let reservation = rendezvous_reserve(relay_url, held, &rv.handle_key, admission.key())
        .await
        .map_err(|e| match RefusedAtTheRelay::of(&e, relay_url, admission, FirstContact::SpokenCode) {
            Some(refused) => anyhow::Error::new(refused),
            None => anyhow!("relay reservation for the code: {e}"),
        })?;
    let stream = tokio::time::timeout(ttl, reservation.accept_one())
        .await
        .map_err(|_| anyhow!("nobody joined with the code within {}s", ttl.as_secs()))?
        .map_err(|e| anyhow!("relay circuit: {e}"))?;
    let (read, write) = tokio::io::split(stream);
    issuer_half(write, read, rv.sid, &code, ISSUER_FRAME_LABEL, ours, identity_key, confirmer).await
}

/// The label a contact ceremony's issuer puts in the channel's first frame:
/// none. A contact join's prompt carries no label ([`PeerName::NotShown`]), so
/// the issuer's name is sent once, in its signed identity record, and that is
/// the name the joiner records it under (kottonllc/kotton#668).
const ISSUER_FRAME_LABEL: &str = "";

/// The issuer's ceremony over an open circuit: the handshake, with `frame_label`
/// in its first frame, then each side's signed identity record, ours first.
/// [`run_issuer`] passes [`ISSUER_FRAME_LABEL`]; the tests pass others, as an
/// issuer of another build would.
#[allow(clippy::too_many_arguments)]
async fn issuer_half<W, R>(
    write: W,
    read: R,
    sid: [u8; 16],
    code: &str,
    frame_label: &str,
    ours: &ContactIdentity,
    identity_key: &SigningKey,
    confirmer: &dyn SasConfirmer,
) -> Result<PairedContact>
where
    W: AsyncWrite + Unpin + Send,
    R: AsyncRead + Unpin + Send,
{
    let mut channel = issuer_establish_with(write, read, sid, frame_label, confirmer, Some(code.as_bytes())).await?;
    let transcript = channel.transcript().to_bytes();
    let mine = sign_identity(&transcript, ours, identity_key)?;
    channel
        .send_encrypted(&serde_json::to_vec(&mine).context("serialize identity")?)
        .await?;
    let theirs: ContactIdentityRecord =
        serde_json::from_slice(&channel.recv_encrypted().await?).context("contact identity record")?;
    let contact = verify_identity(&transcript, &theirs)?;
    let _ = channel.finish().await;
    Ok(contact)
}

/// The joiner's half: open the ceremony's door, the code's handle, at
/// `relay_url` as a one-time key, presenting no key of the relay's, run the
/// ceremony, and return who was waiting. `held` is the key this device holds for that relay, or
/// none, as [`run_issuer`] takes it: the open is sealed to it, and the channel closes on any
/// other.
///
/// A dial that finds no door is tried again for [`JOIN_DIAL_WINDOW`], since the
/// issuer may still be reserving: nobody holds that door, and not admitted,
/// which a narrowed relay answers an open with no tag where no door for
/// strangers stands (the module's *Not admitted, to a joiner, is a door not yet
/// standing*), alike.
pub async fn run_joiner(
    relay_url: &str,
    held: Option<&[u8; 32]>,
    code: &str,
    ours: &ContactIdentity,
    identity_key: &SigningKey,
    confirmer: &dyn SasConfirmer,
) -> Result<PairedContact> {
    let code = normalize_code(code);
    let rv = rendezvous_for(&code)?;
    let stream = open_the_ceremonys_door(relay_url, held, &rv.handle, JOIN_DIAL_WINDOW).await?;
    let (read, write) = tokio::io::split(stream);
    joiner_half(write, read, rv.sid, &code, ours, identity_key, confirmer).await
}

/// Open the ceremony's door `handle` at `relay_url` as a key made for this dial
/// alone, with no tag, holding `held` for the relay where the device holds its key, trying
/// again within `window` while no door stands there.
async fn open_the_ceremonys_door(
    relay_url: &str,
    held: Option<&[u8; 32]>,
    handle: &str,
    window: Duration,
) -> Result<RelayedByteStream> {
    // A key for this dial only: the relay learns a label that names nobody.
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let dial_key = SigningKey::from_bytes(&seed);
    let deadline = tokio::time::Instant::now() + window;
    loop {
        let e = match rendezvous_dial(relay_url, held, &dial_key, handle).await {
            Ok(s) => return Ok(s),
            Err(e) => e,
        };
        if tokio::time::Instant::now() < deadline {
            tracing::debug!(error = %e, "contact join: no door for the code yet; retrying");
            tokio::time::sleep(Duration::from_millis(500)).await;
            continue;
        }
        return Err(anyhow!(
            "nobody is waiting on that code at this relay ({e}) — check the words, and that they started first"
        ));
    }
}

/// The joiner's ceremony over an open circuit: the handshake, then each side's
/// signed identity record, theirs first. [`run_joiner`] runs it over a relay's
/// circuit and the tests over a duplex, so both are the one joiner.
///
/// Its confirmer is given no label, whatever the issuer's first frame holds
/// ([`PeerName::NotShown`]): the person compares the digits with the person who
/// read them the code, as the issuer's side does. The contact is recorded under
/// the name in the issuer's signed identity record ([`verify_identity`]), read
/// after both have answered and first printed on completion
/// (kottonllc/kotton#668).
async fn joiner_half<W, R>(
    write: W,
    read: R,
    sid: [u8; 16],
    code: &str,
    ours: &ContactIdentity,
    identity_key: &SigningKey,
    confirmer: &dyn SasConfirmer,
) -> Result<PairedContact>
where
    W: AsyncWrite + Unpin + Send,
    R: AsyncRead + Unpin + Send,
{
    let mut channel = joiner_establish_with(write, read, sid, confirmer, PeerName::NotShown, Some(code.as_bytes())).await?;
    let transcript = channel.transcript().to_bytes();
    let theirs: ContactIdentityRecord =
        serde_json::from_slice(&channel.recv_encrypted().await?).context("contact identity record")?;
    let contact = verify_identity(&transcript, &theirs)?;
    let mine = sign_identity(&transcript, ours, identity_key)?;
    channel
        .send_encrypted(&serde_json::to_vec(&mine).context("serialize identity")?)
        .await?;
    let _ = channel.finish().await;
    Ok(contact)
}

/// Run both halves over an in-memory duplex — the whole ceremony minus the
/// relay, for tests of the ceremony itself — with this build's issuer.
#[cfg(test)]
async fn run_in_memory(
    code_issuer: &str,
    code_joiner: &str,
    issuer: (&ContactIdentity, &SigningKey, &dyn SasConfirmer),
    joiner: (&ContactIdentity, &SigningKey, &dyn SasConfirmer),
) -> (Result<PairedContact>, Result<PairedContact>) {
    run_in_memory_framed(code_issuer, code_joiner, ISSUER_FRAME_LABEL, issuer, joiner).await
}

/// [`run_in_memory`] with an issuer that puts `frame_label` in the channel's
/// first frame, as an issuer of another build may.
#[cfg(test)]
async fn run_in_memory_framed(
    code_issuer: &str,
    code_joiner: &str,
    frame_label: &str,
    issuer: (&ContactIdentity, &SigningKey, &dyn SasConfirmer),
    joiner: (&ContactIdentity, &SigningKey, &dyn SasConfirmer),
) -> (Result<PairedContact>, Result<PairedContact>) {
    let (a, b) = tokio::io::duplex(1 << 16);
    let code_i = normalize_code(code_issuer);
    let code_j = normalize_code(code_joiner);
    let rv_i = rendezvous_for(&code_i).unwrap();
    let rv_j = rendezvous_for(&code_j).unwrap();
    let (ours_i, key_i, conf_i) = issuer;
    let (ours_j, key_j, conf_j) = joiner;
    let issuer_side = async {
        let (read, write) = tokio::io::split(a);
        issuer_half(write, read, rv_i.sid, &code_i, frame_label, ours_i, key_i, conf_i).await
    };
    let joiner_side = async {
        let (read, write) = tokio::io::split(b);
        joiner_half(write, read, rv_j.sid, &code_j, ours_j, key_j, conf_j).await
    };
    tokio::join!(issuer_side, joiner_side)
}

#[allow(dead_code)]
fn _assert_stream_bounds<S: AsyncRead + AsyncWrite + Unpin + Send>(_: &S) {}
#[allow(dead_code)]
fn _relayed_is_a_stream(s: &RelayedByteStream) {
    _assert_stream_bounds(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use std::sync::Mutex;

    struct Yes(Mutex<Option<u32>>);
    #[async_trait]
    impl SasConfirmer for Yes {
        async fn confirm(&self, sas: u32, _label: Option<&str>) -> bool {
            *self.0.lock().unwrap() = Some(sas);
            true
        }
    }
    /// Says yes, holding the label it was shown beside the digits.
    struct Shown(Mutex<Option<String>>);
    #[async_trait]
    impl SasConfirmer for Shown {
        async fn confirm(&self, _sas: u32, label: Option<&str>) -> bool {
            *self.0.lock().unwrap() = label.map(str::to_owned);
            true
        }
    }

    /// The shell's labels a join's lines and prompts are held over
    /// (`client/shell/src/commands/device.rs`, `LABELS`), copied here because this
    /// crate does not link the shell (one shared set is kottonllc/kotton#661).
    const LABELS: [&str; 13] = [
        "bell\u{7}",
        "two\nlines",
        "\u{202e}enohp",
        "ph\u{200d}one",
        "ph\u{e000}one",
        "ph\u{378}one",
        "ph\u{2029}one",
        "ph\u{115f}one",
        "ph\u{2800}one",
        "\u{301}phone",
        "a\\b",
        "a`b",
        "\u{5c4b}\u{6839}'s",
    ];

    /// **A contact join's prompt carries no label, and the contact is recorded
    /// under the name its key signed** (kottonllc/kotton#668): for an issuer
    /// whose first frame holds each of [`LABELS`], a name with whitespace around
    /// it, and one longer than 64 characters — signing that same string as its
    /// name, or another — the joiner's confirmer is shown no label, and the
    /// contact it returns holds the signed record's name as it was signed.
    #[tokio::test]
    async fn a_contact_joiner_is_shown_no_label_and_records_the_signed_name() {
        let long = "n".repeat(70);
        let framed = LABELS.into_iter().chain(["  alice\t", long.as_str()]);
        for frame in framed {
            for signed in [frame, "alice"] {
                let (mut alice, ka) = identity("alice");
                alice.display_name = signed.into();
                let (bob, kb) = identity("bob");
                let (ya, shown) = (Yes(Mutex::new(None)), Shown(Mutex::new(Some("unasked".into()))));
                let (ra, rb) = run_in_memory_framed(
                    "ripple canyon ember",
                    "ripple canyon ember",
                    frame,
                    (&alice, &ka, &ya),
                    (&bob, &kb, &shown),
                )
                .await;
                ra.expect("the issuer pairs");
                let got_alice = rb.expect("the joiner pairs");
                assert_eq!(shown.0.lock().unwrap().as_deref(), None, "{frame:?}: the joiner was shown a label");
                assert_eq!(got_alice.label, signed, "{frame:?}: the contact is not recorded under the name it signed");
            }
        }
    }

    /// **This build's issuer sends its name once, in the signed record**
    /// (kottonllc/kotton#668): the label in its first frame is empty, which a
    /// joiner that read the frame would see.
    #[tokio::test]
    async fn a_contact_issuer_puts_no_label_in_the_first_frame() {
        let code = normalize_code("ripple canyon ember");
        let rv = rendezvous_for(&code).unwrap();
        let (alice, ka) = identity("alice");
        let (ya, yb) = (Yes(Mutex::new(None)), Yes(Mutex::new(None)));
        let (a, b) = tokio::io::duplex(1 << 16);
        let issuer = async {
            let (r, w) = tokio::io::split(a);
            issuer_half(w, r, rv.sid, &code, ISSUER_FRAME_LABEL, &alice, &ka, &ya).await
        };
        let joiner = async {
            let (r, w) = tokio::io::split(b);
            let ch = joiner_establish_with(w, r, rv.sid, &yb, PeerName::Shown(str::to_owned), Some(code.as_bytes()))
                .await
                .expect("the handshake completes");
            ch.peer_label().map(str::to_owned)
        };
        let (_, framed) = tokio::join!(issuer, joiner);
        assert_eq!(framed.as_deref(), Some(""), "the issuer's first frame carries a label");
    }

    struct No;
    #[async_trait]
    impl SasConfirmer for No {
        async fn confirm(&self, _sas: u32, _label: Option<&str>) -> bool {
            false
        }
    }

    /// A person named `name`: a key of their own, the log its inception
    /// begins, and a reach note it signs.
    fn identity(name: &str) -> (ContactIdentity, SigningKey) {
        let key = SigningKey::generate(&mut OsRng);
        let pk = key.verifying_key().to_bytes();
        let kel = vec![kotton_crypto::kel_verify::build_fresh_inception(&key)];
        let aid = kel[0].aid.to_string();
        let reach = reach_note::next(
            None,
            &aid,
            &[reach_note::RelayRef { key: None, addresses: kotton_crypto::reach_note::AddressList::of_relay_url(&format!("http://relay.{name}.test")).unwrap(), admit: None }],
            &[],
            &key,
            unix_now(),
        )
        .unwrap();
        (
            ContactIdentity {
                aid,
                public_key: pk,
                display_name: name.into(),
                reach,
                kel,
            },
            key,
        )
    }

    #[test]
    fn a_code_is_three_words_and_normalises_to_itself() {
        let c = generate_code();
        assert_eq!(c.split('-').count(), CODE_WORDS);
        assert_eq!(normalize_code(&c), c);
        assert_eq!(normalize_code("  Ripple Canyon  ember "), "ripple-canyon-ember");
        assert_eq!(normalize_code("ripple - canyon-ember"), "ripple-canyon-ember");
    }

    #[test]
    fn the_rendezvous_is_a_function_of_the_code_alone() {
        let a = rendezvous_for("ripple-canyon-ember").unwrap();
        let b = rendezvous_for("ripple-canyon-ember").unwrap();
        let c = rendezvous_for("ripple-canyon-amber").unwrap();
        assert_eq!(a.handle, b.handle);
        assert_eq!(a.sid, b.sid);
        assert_ne!(a.handle, c.handle);
        assert!(a.handle.starts_with("did:key:z6Mk"));
    }

    #[tokio::test]
    async fn the_same_code_pairs_and_each_learns_the_others_key() {
        let (alice, ka) = identity("alice");
        let (bob, kb) = identity("bob");
        let (ya, yb) = (Yes(Mutex::new(None)), Yes(Mutex::new(None)));
        let (ra, rb) = run_in_memory("ripple canyon ember", "Ripple-Canyon-Ember", (&alice, &ka, &ya), (&bob, &kb, &yb)).await;
        let (got_bob, got_alice) = (ra.unwrap(), rb.unwrap());
        assert_eq!(got_bob.did, bob.aid);
        assert_eq!(got_bob.public_key, bob.public_key);
        assert_eq!(got_bob.label, "bob");
        assert_eq!(got_bob.reach, bob.reach, "the first reach note travels in the ceremony");
        assert_eq!(got_bob.reach.relays_at(unix_now()), vec!["http://relay.bob.test:80"]);
        assert_eq!(got_alice.did, alice.aid);
        assert_eq!(got_alice.public_key, alice.public_key);
        assert_eq!(*ya.0.lock().unwrap(), *yb.0.lock().unwrap(), "both screens show the same digits");
    }

    /// The first note a card holds is one the person signed. A joiner that
    /// presents a note under any key but its own is not paired: the card would
    /// otherwise start from a relay somebody else chose.
    #[tokio::test]
    async fn a_reach_note_signed_by_another_key_pairs_nobody() {
        let (alice, ka) = identity("alice");
        let (mut bob, kb) = identity("bob");
        let stranger = SigningKey::generate(&mut OsRng);
        bob.reach = reach_note::sign(
            &bob.aid,
            vec![reach_note::RelayRef { key: None, addresses: kotton_crypto::reach_note::AddressList::of_relay_url("http://relay.chosen-for-bob.test").unwrap(), admit: None }],
            vec![],
            bob.reach.version,
            bob.reach.expires_at,
            &stranger,
        );
        let (ya, yb) = (Yes(Mutex::new(None)), Yes(Mutex::new(None)));
        let (ra, _rb) = run_in_memory("ripple canyon ember", "ripple canyon ember", (&alice, &ka, &ya), (&bob, &kb, &yb)).await;
        let err = ra.expect_err("alice must not hold a card started from a forged note");
        assert!(format!("{err:#}").contains("reach note"), "{err:#}");
    }

    /// A wrong code never reaches the digits: over a relay it reaches nothing (the
    /// handle differs), and even handed the right stream it answers a different
    /// session id. Either way no SAS is shown.
    #[tokio::test]
    async fn a_different_code_fails_before_any_digits_are_shown() {
        let (alice, ka) = identity("alice");
        let (bob, kb) = identity("bob");
        let (ya, yb) = (Yes(Mutex::new(None)), Yes(Mutex::new(None)));
        let (ra, rb) = run_in_memory("ripple-canyon-ember", "ripple-canyon-amber", (&alice, &ka, &ya), (&bob, &kb, &yb)).await;
        assert!(ra.is_err() && rb.is_err());
        assert!(ya.0.lock().unwrap().is_none() && yb.0.lock().unwrap().is_none(), "no SAS was ever shown");
    }

    /// The case the PAKE exists for: a party that reached the right handle and
    /// session (it watched the relay) but never heard the code. It fails as
    /// "the codes differ", before either side is shown digits.
    #[tokio::test]
    async fn the_right_handle_without_the_code_fails_the_pake() {
        let (alice, _ka) = identity("alice");
        let ya = Yes(Mutex::new(None));
        let yb = Yes(Mutex::new(None));
        let sid = rendezvous_for("ripple-canyon-ember").unwrap().sid;
        let (a, b) = tokio::io::duplex(1 << 16);
        let issuer = async {
            let (r, w) = tokio::io::split(a);
            issuer_establish_with(w, r, sid, &alice.display_name, &ya, Some(b"ripple-canyon-ember")).await.map(|_| ())
        };
        let joiner = async {
            let (r, w) = tokio::io::split(b);
            joiner_establish_with(w, r, sid, &yb, PeerName::NotShown, Some(b"a-guess-that-is-wrong")).await.map(|_| ())
        };
        let (ri, rj) = tokio::join!(issuer, joiner);
        assert!(ri.unwrap_err().to_string().contains("codes differ"), "issuer");
        assert!(rj.is_err(), "joiner");
        assert!(ya.0.lock().unwrap().is_none() && yb.0.lock().unwrap().is_none(), "no SAS was ever shown");
    }

    /// One side declining the digits means nothing was exchanged.
    #[tokio::test]
    async fn a_declined_comparison_exchanges_nothing() {
        let (alice, ka) = identity("alice");
        let (bob, kb) = identity("bob");
        let ya = Yes(Mutex::new(None));
        let (ra, rb) = run_in_memory("ripple-canyon-ember", "ripple-canyon-ember", (&alice, &ka, &ya), (&bob, &kb, &No)).await;
        assert!(ra.is_err() && rb.is_err());
    }

    /// **A contact handed no key log is refused, and keeps nothing**: bob's
    /// record, signed by his own key over this ceremony but carrying no log
    /// (made here by hand, since [`sign_identity`] signs none), is refused by
    /// alice in one sentence, and no contact comes back to be kept. The same
    /// ceremony with bob's log pairs both, each keeping the other's log.
    #[tokio::test]
    async fn a_contact_handed_no_log_is_refused_and_keeps_nothing() {
        let (alice, ka) = identity("alice");
        let (bob, kb) = identity("bob");
        let mut logless = sign_identity(b"t", &bob, &kb).unwrap();
        logless.kel.clear();
        logless.sig = kb.sign(&identity_signed_bytes(b"t", &logless).unwrap()).to_bytes().to_vec();
        let refused = verify_identity(b"t", &logless).expect_err("alice kept a contact that handed no log");
        assert_eq!(format!("{refused:#}"), "the contact handed no key log, so nothing was kept");

        let (ya, yb) = (Yes(Mutex::new(None)), Yes(Mutex::new(None)));
        let (ra, rb) = run_in_memory("ripple canyon ember", "ripple canyon ember", (&alice, &ka, &ya), (&bob, &kb, &yb)).await;
        let (got_bob, got_alice) = (ra.expect("bob's own log is kept"), rb.expect("alice's own log is kept"));
        assert_eq!((got_bob.kel, got_alice.kel), (bob.kel, alice.kel));
    }

    /// **An identity with no key log is not signed, so no ceremony hands one**
    /// (`sign_identity`), whoever built the [`ContactIdentity`]: bob with no log
    /// is refused at his own signing in one sentence, issuing or joining, before
    /// his record is sent, and neither side keeps the other.
    #[tokio::test]
    async fn an_identity_with_no_log_is_not_signed_and_neither_side_keeps_the_other() {
        let (alice, ka) = identity("alice");
        let (mut bob, kb) = identity("bob");
        let log = std::mem::take(&mut bob.kel);
        const REFUSED: &str = "this identity has no key log to hand, so it is not signed for a contact";
        let refused = sign_identity(b"t", &bob, &kb).expect_err("an identity with no log was signed");
        assert_eq!(format!("{refused:#}"), REFUSED);

        let (ya, yb) = (Yes(Mutex::new(None)), Yes(Mutex::new(None)));
        // Bob joining: he reads alice's record, refuses to sign his own, and keeps
        // nothing; alice is sent no record.
        let (ra, rb) = run_in_memory("ripple canyon ember", "ripple canyon ember", (&alice, &ka, &ya), (&bob, &kb, &yb)).await;
        assert_eq!(format!("{:#}", rb.expect_err("bob kept alice without handing his log")), REFUSED);
        assert!(ra.is_err(), "alice kept bob, who sent no record");
        // Bob issuing: he refuses before he sends anything.
        let (ri, rj) = run_in_memory("ripple canyon ember", "ripple canyon ember", (&bob, &kb, &yb), (&alice, &ka, &ya)).await;
        assert_eq!(format!("{:#}", ri.expect_err("bob kept alice without handing his log")), REFUSED);
        assert!(rj.is_err(), "alice kept bob, who sent no record");

        bob.kel = log;
        assert!(sign_identity(b"t", &bob, &kb).is_ok(), "an identity with its log is signed");
    }

    /// A record signed for one ceremony does not verify in another.
    #[tokio::test]
    async fn an_identity_record_is_bound_to_its_ceremony() {
        let (alice, ka) = identity("alice");
        let r = sign_identity(b"transcript-one", &alice, &ka).unwrap();
        assert!(verify_identity(b"transcript-one", &r).is_ok());
        assert!(verify_identity(b"transcript-two", &r).is_err());
        // A name that is not the one its key log gives.
        let mut forged = sign_identity(b"t", &alice, &ka).unwrap();
        forged.aid = "did:key:z6MkSomebodyElse".into();
        forged.sig = ka.sign(&identity_signed_bytes(b"t", &forged).unwrap()).to_bytes().to_vec();
        assert!(verify_identity(b"t", &forged).is_err());
    }

    /// A record under a key of small order is refused at its signature.
    #[tokio::test]
    async fn an_identity_record_under_a_small_order_key_is_refused() {
        use kotton_crypto::ed25519::refused;
        let (alice, ka) = identity("alice");
        let mut r = sign_identity(b"t", &alice, &ka).unwrap();
        r.public_key = refused::SMALL_ORDER_KEY;
        r.aid = DidKeyMethod::spelled_over(&r.public_key).to_string();
        r.sig = refused::under_small_order_key_bytes().to_vec();
        let refused = verify_identity(b"t", &r).unwrap_err().to_string();
        assert!(refused.contains("not signed by the key it presents"), "{refused}");
    }

    /// A non-canonical signature by the contact's own key is refused.
    #[tokio::test]
    async fn an_identity_record_with_a_non_canonical_signature_is_refused() {
        use kotton_crypto::ed25519::refused;
        let (alice, ka) = identity("alice");
        let r = sign_identity(b"t", &alice, &ka).unwrap();
        for sig in refused::non_canonical(&ka, &identity_signed_bytes(b"t", &r).unwrap()) {
            let mut forged = sign_identity(b"t", &alice, &ka).unwrap();
            forged.sig = sig.to_bytes().to_vec();
            let refused = verify_identity(b"t", &forged).unwrap_err().to_string();
            assert!(refused.contains("not signed by the key it presents"), "{refused}");
        }
    }

    /// A relay at a loopback port that answers its first `answered` asks nobody holds that
    /// door, as a relay with nobody reserved there yet does, and every one after not admitted,
    /// its rule's one refusal; each inside its channel. Returns its URL and how many asks it has
    /// read.
    async fn a_relay_that_refuses_after(answered: usize) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use kotton_wire::relay::Answer;
        let (url, _, asked) = crate::relay_answering_tests::answering(move |n, _| {
            if n < answered {
                Answer::NobodyHolds
            } else {
                Answer::NotAdmitted
            }
        })
        .await;
        (url, asked)
    }

    /// **A joiner waits out not admitted as a door not yet standing** (`run_joiner`).
    /// A joiner presents no key, so not admitted is the answer a narrowed relay gives an
    /// open with no tag where no door for strangers stands, and says nothing of what it
    /// presented: it is tried again within the window as nobody holding the door is, and
    /// is said in the end as nobody waiting on the code, not as a refusal.
    #[tokio::test]
    async fn a_joiner_waits_out_not_admitted_as_a_ceremonys_door_not_yet_standing() {
        let (relay, asked) = a_relay_that_refuses_after(2).await;
        let rv = rendezvous_for("ripple canyon ember").unwrap();
        let Err(err) = open_the_ceremonys_door(&relay, None, &rv.handle, Duration::from_secs(3)).await else {
            panic!("a door that never stood was opened")
        };
        assert!(err.downcast_ref::<RefusedAtTheRelay>().is_none(), "not admitted was said as a refusal of what was presented");
        assert!(err.to_string().contains("nobody is waiting on that code"), "{err}");
        assert!(
            asked.load(std::sync::atomic::Ordering::SeqCst) > 3,
            "not admitted, after nobody holds that door, was not waited out"
        );
    }

    /// **A relay's refusal of the issuer's reservation is said as one too**
    /// (`run_issuer`), with what the issuer presented.
    #[tokio::test]
    async fn a_code_the_relay_refuses_to_reserve_says_what_was_presented() {
        let (relay, _) = a_relay_that_refuses_after(0).await;
        let (alice, ka) = identity("alice");
        let presenting = Presenting::held(Some((kotton_net::rendezvous::AdmissionKey::generate(), crate::relay_keys::Tier::Invited)));
        let err = run_issuer(&relay, None, "ripple canyon ember", &alice, &ka, &No, Duration::from_secs(5), &presenting)
            .await
            .expect_err("a reservation the relay refused was held");
        let refused = err.downcast_ref::<RefusedAtTheRelay>().expect("the refusal is typed");
        assert_eq!(refused.presented, crate::relay_keys::Presented::Held(crate::relay_keys::Tier::Invited));
        assert_eq!(refused.meeting, FirstContact::SpokenCode);
    }

    /// **A contact ceremony's door stands in a channel held to the key the device holds for its
    /// relay.** With the relay's key held and another key completing the channel at the address,
    /// the issuer's reservation is refused, as not the relay's refusal, and that machine read no
    /// stand; the joiner's open is not sent there either. With the relay itself, the stand is
    /// read and the issuer waits for its joiner.
    #[tokio::test]
    async fn a_ceremonys_door_stands_only_in_a_channel_under_the_key_held_for_the_relay() {
        let relay = SigningKey::from_bytes(&[0x5d; 32]);
        let held = relay.verifying_key().to_bytes();
        let (alice, ka) = identity("alice");
        let presenting = Presenting::handed(None);

        let (elsewhere, _, asked) =
            crate::relay_answering_tests::answering(|_, _| kotton_wire::relay::Answer::Stands).await;
        let err = run_issuer(&elsewhere, Some(&held), "ripple canyon ember", &alice, &ka, &No, Duration::from_secs(2), &presenting)
            .await
            .expect_err("a reservation was held at a machine under another key");
        assert!(err.downcast_ref::<RefusedAtTheRelay>().is_none(), "another key was said as the relay's refusal: {err}");
        let rv = rendezvous_for("ripple canyon ember").unwrap();
        assert!(open_the_ceremonys_door(&elsewhere, Some(&held), &rv.handle, Duration::from_millis(500)).await.is_err());
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 0, "that machine read a stand or an open");

        let (itself, _, asked) =
            crate::relay_answering_tests::answering_under(&relay, |_, _| kotton_wire::relay::Answer::Stands).await;
        let err = run_issuer(&itself, Some(&held), "ripple canyon ember", &alice, &ka, &No, Duration::from_secs(1), &presenting)
            .await
            .expect_err("nobody joined");
        assert!(!err.to_string().contains("relay reservation for the code"), "the relay itself did not take the stand: {err}");
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1, "the relay read the one stand");
    }
}
