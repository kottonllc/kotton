// SPDX-License-Identifier: AGPL-3.0-or-later
//! The relay's channel, as pure mechanism (kotton-protocol's *A device connects to the relay it
//! stands at, and to nothing else beyond its own network*: "A relay answers every ask under its
//! key").
//!
//! A caller makes each ask of a relay on a connection of its own, inside a channel the relay
//! keys: `Noise_NX_25519_ChaChaPoly_SHA256`. The caller is the initiator and has no static key;
//! the relay's static key is the Montgomery form of its Ed25519 key.
//!
//! ```text
//! caller                                      relay
//! 0. -> the version, one byte
//! 1. -> e
//! 2.                                          <- e, ee, s, es
//!                                                payload: the highest version the relay speaks
//! 3. -> what is asked, one sealed frame
//! 4.                                          <- the answer, one sealed frame
//! ```
//!
//! The prologue is the ASCII bytes `kotton-relay-` followed by the version byte. Each message is
//! one frame, its length first as two bytes, most significant first. The first message is the
//! caller's fresh value alone, 32 bytes; the second, under version 1, is 97: the relay's fresh
//! value, its key sealed with a tag, and the one payload byte sealed with a tag. After the second
//! message the channel is Noise's transport ([`crate::Channel`]), which carries the ask and the
//! answer (`kotton_wire::relay`).
//!
//! **The caller's half** ([`Caller`]) takes the key it holds for the relay, in Montgomery form,
//! or none, which is first contact. It returns the key the second message delivered, the
//! channel's hash, the relay's fresh value and the highest version the relay says it speaks
//! ([`CallerChannel`]). Where it held a key and another was delivered it closes
//! ([`Closed::AnotherKey`]); where it held none it takes the key delivered.
//!
//! **The relay's half** ([`RelayChannel::answer`]) takes the relay's static private key, and
//! returns the channel's hash. It keeps the private half of its fresh value for one read
//! ([`RelayChannel::take_fresh`]), which the seal of an open takes: a second read finds nothing,
//! and the value is zeroed when whoever took it drops it.
//!
//! **The channel's hash** is the 32 bytes Noise calls `h` once the second message is read. It
//! covers the prologue, so the version; both fresh values; and the relay's key as that message
//! sealed it. So no two channels share one, and every ask is made over it.
//!
//! **What this half does not do yet**, and where it is done: a relay that reads a version byte it
//! does not speak refuses here ([`Closed::Refused`]), and the one byte it writes in answer, and
//! what a caller does with a later version the relay's payload names, land with the route that
//! answers the channel. The waits are the caller's of this crate to time, as
//! [`crate::FIRST_FRAME_WAIT`] is.
//!
//! **No socket, no clock, no authority**, as the crate is. Either side closes if an exchange
//! yields all zeros: the exchange is this crate's own (`dh.rs`). No static key is written in any
//! frame in the clear, and nothing is signed.

use snow::{Builder, HandshakeState};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::handshake::{MAX_FRAME_LEN, TAG_LEN};
use crate::{dh, kept_ephemeral, write, Channel, Closed};

/// The Noise protocol name of the relay's channel.
pub const PROTOCOL_NAME: &str = "Noise_NX_25519_ChaChaPoly_SHA256";

/// What the prologue begins with; the version byte follows.
pub const PROLOGUE_PREFIX: &[u8] = b"kotton-relay-";

/// The version of the relay's channel this crate speaks, and the highest.
pub const VERSION: u8 = 1;

/// The first message: the caller's fresh value, and nothing sealed, since nothing is keyed yet.
pub const FIRST_LEN: usize = 32;

/// The payload of the second message: one byte, the highest version the relay speaks.
pub const SECOND_PAYLOAD_LEN: usize = 1;

/// The second message under version 1: the relay's fresh value, its key with a tag, and the
/// payload with a tag. 97 bytes, so its frame's length begins with a zero byte.
pub const SECOND_LEN: usize = 32 + (32 + TAG_LEN) + (SECOND_PAYLOAD_LEN + TAG_LEN);

/// The prologue for `version`.
pub fn prologue(version: u8) -> Vec<u8> {
    let mut p = PROLOGUE_PREFIX.to_vec();
    p.push(version);
    p
}

/// What one side's run is made with besides its keys. Outside this crate's tests it is always
/// the default: version 1, which is the highest, and a fresh value drawn for the run.
pub(crate) struct Run {
    pub(crate) version: u8,
    pub(crate) highest: u8,
    #[cfg(test)]
    pub(crate) ephemeral: Option<Zeroizing<[u8; 32]>>,
}

impl Default for Run {
    fn default() -> Self {
        Self {
            version: VERSION,
            highest: VERSION,
            #[cfg(test)]
            ephemeral: None,
        }
    }
}

fn builder<'a>(run: &'a Run, prologue: &'a [u8], keep: Option<dh::EphemeralSlot>) -> Builder<'a> {
    let params = PROTOCOL_NAME.parse().expect("the protocol name parses");
    let resolver = match keep {
        Some(slot) => dh::responder_resolver(slot),
        None => dh::resolver(),
    };
    let b = Builder::with_resolver(params, resolver).prologue(prologue);
    #[cfg(test)]
    let b = match &run.ephemeral {
        Some(e) => b.fixed_ephemeral_key_for_testing_only(&e[..]),
        None => b,
    };
    #[cfg(not(test))]
    let _ = run;
    b
}

fn channel_hash(hs: &HandshakeState) -> Result<[u8; 32], Closed> {
    hs.get_handshake_hash()
        .try_into()
        .map_err(|_| Closed::Malformed)
}

// ── The caller ────────────────────────────────────────────────────────────────

/// A caller that has sent the version byte and the first message.
pub struct Caller {
    hs: HandshakeState,
    held: Option<PublicKey>,
}

impl Caller {
    /// Open a channel to a relay, holding `held` for it, the Montgomery form of the key a note
    /// or a line gave, or none. Returns the bytes to send: the version byte and the first frame.
    pub fn open(held: Option<&PublicKey>) -> Result<(Self, Vec<u8>), Closed> {
        Self::open_with(Run::default(), held)
    }

    pub(crate) fn open_with(run: Run, held: Option<&PublicKey>) -> Result<(Self, Vec<u8>), Closed> {
        let prologue = prologue(run.version);
        let mut hs = builder(&run, &prologue, None).build_initiator()?;
        let mut out = vec![run.version];
        out.extend(write(&mut hs, &[])?);
        Ok((
            Self {
                hs,
                held: held.copied(),
            },
            out,
        ))
    }

    /// Read the second message's frame body. Closes where it is not of the one length, does
    /// not open, carries no version, or delivers a key other than the one held.
    pub fn read_second(mut self, second: &[u8]) -> Result<CallerChannel, Closed> {
        if second.len() != SECOND_LEN {
            return Err(Closed::Malformed);
        }
        let mut payload = vec![0u8; MAX_FRAME_LEN];
        let n = self.hs.read_message(second, &mut payload)?;
        let highest = match payload.get(..n) {
            Some(&[v]) if v != 0 => v,
            _ => return Err(Closed::Malformed),
        };
        let delivered: [u8; 32] = self
            .hs
            .get_remote_static()
            .and_then(|s| s.try_into().ok())
            .ok_or(Closed::Malformed)?;
        let delivered = PublicKey::from(delivered);
        if self.held.is_some_and(|held| held != delivered) {
            return Err(Closed::AnotherKey);
        }
        let relay_fresh: [u8; 32] = second
            .get(..32)
            .and_then(|e| e.try_into().ok())
            .ok_or(Closed::Malformed)?;
        let hash = channel_hash(&self.hs)?;
        let transport = self.hs.into_transport_mode()?;
        Ok(CallerChannel {
            channel: Channel { transport },
            relay_key: delivered,
            hash,
            relay_fresh: PublicKey::from(relay_fresh),
            highest,
        })
    }
}

/// A caller's channel once the second message is read.
pub struct CallerChannel {
    channel: Channel,
    relay_key: PublicKey,
    hash: [u8; 32],
    relay_fresh: PublicKey,
    highest: u8,
}

impl CallerChannel {
    /// The key the second message delivered, Montgomery form: the one held, where one was.
    pub fn relay_key(&self) -> &PublicKey {
        &self.relay_key
    }

    /// The channel's hash, which every ask is made over.
    pub fn hash(&self) -> &[u8; 32] {
        &self.hash
    }

    /// The relay's fresh value in this channel, which an open is sealed to.
    pub fn relay_fresh(&self) -> &PublicKey {
        &self.relay_fresh
    }

    /// The highest version the relay says it speaks, sealed in its second message.
    pub fn highest_version(&self) -> u8 {
        self.highest
    }

    /// The transport, for the one ask and its answer.
    pub fn channel(&mut self) -> &mut Channel {
        &mut self.channel
    }
}

// ── The relay ─────────────────────────────────────────────────────────────────

/// The private half of the relay's fresh value in one channel, with its public half. Taken by
/// value, never cloned, shown nowhere; the private half is held in `Zeroizing`, so it is zeroed
/// when dropped, and is read by this crate alone.
pub struct FreshPrivate {
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "the seal of an open reads it, and the seal is not built yet")
    )]
    private: Zeroizing<[u8; 32]>,
    public: PublicKey,
}

impl FreshPrivate {
    /// Its public half: the value the second message carried, kept from when it was made.
    pub fn public(&self) -> PublicKey {
        self.public
    }
}

/// A relay's channel once it has written the second message.
pub struct RelayChannel {
    channel: Channel,
    hash: [u8; 32],
    fresh: Option<FreshPrivate>,
}

impl RelayChannel {
    /// Answer an opening `crate::read_opening` found whole, under the relay's static private
    /// key, Montgomery form. Returns the channel and the second message's frame to send. A
    /// version this relay does not speak, or a first message not of the one length, is
    /// [`Closed::Refused`] with nothing to send; a fresh value of low order is
    /// [`Closed::LowOrder`]. A route reads the version byte before it waits for the first frame,
    /// since a version it does not speak is answered on that byte alone.
    pub fn answer(key: &StaticSecret, version: u8, first: &[u8]) -> Result<(Self, Vec<u8>), Closed> {
        Self::answer_with(
            Run {
                version,
                ..Run::default()
            },
            key,
            first,
        )
    }

    pub(crate) fn answer_with(run: Run, key: &StaticSecret, first: &[u8]) -> Result<(Self, Vec<u8>), Closed> {
        if first.len() != FIRST_LEN || run.version == 0 || run.version > run.highest {
            return Err(Closed::Refused);
        }
        let own = Zeroizing::new(key.to_bytes());
        let prologue = prologue(run.version);
        let slot = dh::EphemeralSlot::default();
        let mut hs = builder(&run, &prologue, Some(slot.clone()))
            .local_private_key(&own[..])
            .build_responder()?;
        let mut scratch = vec![0u8; MAX_FRAME_LEN];
        if hs.read_message(first, &mut scratch)? != 0 {
            return Err(Closed::Malformed);
        }
        let second = write(&mut hs, &[run.highest])?;
        let private = kept_ephemeral(&slot, &second)?;
        // `kept_ephemeral` has held the private half to the value the frame carries.
        let public: [u8; 32] = second
            .get(2..34)
            .and_then(|e| e.try_into().ok())
            .ok_or(Closed::Malformed)?;
        let hash = channel_hash(&hs)?;
        let transport = hs.into_transport_mode()?;
        Ok((
            Self {
                channel: Channel { transport },
                hash,
                fresh: Some(FreshPrivate {
                    private,
                    public: PublicKey::from(public),
                }),
            },
            second,
        ))
    }

    /// The channel's hash, which every ask is made over.
    pub fn hash(&self) -> &[u8; 32] {
        &self.hash
    }

    /// The private half of this channel's fresh value, for its one read. A second read finds
    /// nothing.
    pub fn take_fresh(&mut self) -> Option<FreshPrivate> {
        self.fresh.take()
    }

    /// The transport, for the one ask and its answer.
    pub fn channel(&mut self) -> &mut Channel {
        &mut self.channel
    }
}

#[cfg(test)]
mod tests;
