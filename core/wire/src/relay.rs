// SPDX-License-Identifier: AGPL-3.0-or-later
//! The bytes asked and answered inside a relay's channel (kotton-protocol's *A device connects
//! to the relay it stands at, and to nothing else beyond its own network*: "A relay answers every
//! ask under its key" and "A reservation is made in the channel, and a holder comes in one").
//!
//! The channel itself, its version byte, its prologue and its two Noise messages, is
//! `core/handshake`'s (`kotton_handshake::relay`). What is here is what crosses sealed once the
//! channel is keyed, each with one fixed binary encoding, and the bytes a signature and a tag
//! are made over:
//!
//! - [`Stand`], the ask to stand: its kind byte, the door's label, whether the door is for
//!   strangers, the reservation's places, the label's signature over [`stand_signing_input`],
//!   and the tag's place, a byte saying whether it holds one, then 32 bytes (all zero where
//!   none) under [`stand_tag_input`]. It is [`STAND_LEN`] bytes with a tag or without, and it
//!   has no field for a time: what it is made over is the channel's hash.
//! - [`Come`], the ask to come: its kind byte and the circuit's value, and nothing more.
//! - [`Open`], what an open names and carries before it is sealed: the door's label, the
//!   caller's label, the caller's signature over [`open_signing_input`], and the tag's place
//!   under [`open_tag_input`]. It is [`OPEN_LEN`] bytes with a tag or without, so a sealed open
//!   is one length whatever it carries. The ask an open is made in ([`OpenAsk`]) is its kind
//!   byte and then the seal's message, [`SEALED_OPEN_LEN`] bytes: the kind is inside the channel
//!   and outside the seal, which is `kotton_handshake::seal`'s.
//! - [`Coming`], the frame a relay sends a holder that stands, one for each open it admits to
//!   that door: the circuit's value, 32 bytes the relay draws for that circuit. It is not an
//!   ask, so it has no kind byte: nothing arrives on that channel that the holder did not ask
//!   for by standing.
//! - [`Answer`], the relay's one answer to an ask: one byte, its kind, and no reason beyond it.
//!
//! - [`Carry`], the ask to be carried (kotton-protocol's "A device asks a relay it stands at to
//!   carry one open"): its kind byte, the far relay's key or 32 zero bytes where the device
//!   holds none, the tag under a key that lets the device stand over [`carry_tag_input`], the
//!   far relay's list of addresses as written, then zero bytes to its one length,
//!   [`CARRY_LEN`], whatever the list holds.
//! - [`Reached`], the answer a relay that carries gives once the far relay's channel is made:
//!   the key the far relay proved, that channel's hash and the far relay's fresh value in it.
//!
//! The kinds of ask are one numbering ([`KIND_STAND`], [`KIND_COME`], [`KIND_OPEN`],
//! [`KIND_CARRY`]); no kind is 0, and 0xFF is never given ([`KIND_NOT_KNOWN`]), so the golden
//! encodings have a kind no build knows. An ask begins with its kind, written by whoever makes
//! it. An ask of a kind a relay does not know, whatever follows that byte, is answered not
//! admitted, in the one form, and the relay closes as after any such answer.
//!
//! **Choices this module makes, with the default taken.** kotton-protocol hands these to the golden
//! encodings (`vectors/relay-ask-v1.txt`), which hold each:
//!
//! - *The places of a reservation.* The ask to stand carries the number of places, in two
//!   bytes, most significant first, never 0. The width is this encoding's own choice; what
//!   bound a relay puts on them is the relay's.
//! - *The tag's place.* Always present, with a byte before it that is 1 where it holds a tag
//!   and 0 where it holds none, and then 32 zero bytes; any other byte, or a place marked empty
//!   that is not zeros, is no ask. So the ask to stand is one length whether it carries a tag or
//!   none, as an open is.
//! - *Whether a door is for strangers, and of which kind* ([`Strangers`]). One byte: 0 a door
//!   not for strangers; 1 a ceremony's door for strangers, which admits one open and ends; 2 a
//!   door for strangers for the hour, which admits any number within its places. Any other is
//!   no ask. A ceremony's door asks one place, and a stand of that kind that asks any other
//!   number is no ask. The kind is said in the byte that says whether the door is for strangers,
//!   rather than read from the places, so a door for the hour of one place and a ceremony's door
//!   are two asks and not one; 1, which the first encoding gave a door for strangers, is the
//!   ceremony's, the narrower of the two.
//! - *The answers' numbering.* [`ANSWER_STANDS`] lets a holder stand, then joined, nobody
//!   holds that door, not admitted, full, reached and not reached, 1 to 7, and
//!   [`ANSWER_FAR_RELAYS`] (8) before a far relay's answer, which is one of joined, nobody holds
//!   that door, not admitted or full. No answer is 0. A relay that carries holds to that
//!   marking: what the far relay answers is passed back behind 8, and never as the carrying
//!   relay's own word.
//! - *Reached's bytes.* Its kind (6), then the key the far relay proved in its Montgomery form,
//!   as the channel delivered it, then that channel's hash, then the far relay's fresh value:
//!   [`REACHED_LEN`] bytes.
//! - *The ask to be carried's fields, and so its one length.* Its kind, the far relay's key (32
//!   zero bytes where the device names none, as the tag has it, and no byte of presence), the
//!   tag, the list as written, then zero bytes: 1 + 32 + 32 + 4,121 = [`CARRY_LEN`], the list at
//!   its longest being 1 + 8 x (1 + 2 + 512). The key named is the Ed25519 key a note or a line
//!   gives.
//! - *Its padding.* Zero bytes, from the end of the list to the ask's one length. A reader
//!   checks every one of them: an ask with a padding byte that is not zero is no ask, so a relay
//!   answers it not admitted and opens no outward connection for it. The tag does not cover the
//!   padding; kotton-protocol fixes what the tag covers. A list that is no list is no ask.
//! - *The frame a relay sends a holder* is the circuit's value alone, 32 bytes.
//! - *An open's bytes.* Fixed binary, in the order the open's page names them: the door's
//!   label, the caller's label, the signature, then the tag's place as a stand has it (a byte,
//!   1 and the tag or 0 and 32 zero bytes, which are checked). Its one length is that layout's,
//!   161 bytes, so it is padded to one length by its own form and needs no padding after it.
//! - *The most places a stand asks for* is [`MAX_PLACES`], one constant the relay bounds a
//!   stand by and a device stands with.

/// The ask to stand at a door.
pub const KIND_STAND: u8 = 1;
/// The ask to come, on a circuit a holder was told of.
pub const KIND_COME: u8 = 2;
/// An open: its kind byte stands before its seal.
pub const KIND_OPEN: u8 = 3;
/// The ask to be carried.
pub const KIND_CARRY: u8 = 4;
/// Never given: the kind of ask no build knows, which the golden encodings use.
pub const KIND_NOT_KNOWN: u8 = 0xFF;

/// What a stand's signature is made over begins with these ASCII bytes; the channel's hash and
/// the door's label follow.
pub const STAND_SIG_DOMAIN: &[u8] = b"kotton-relay-stand";
/// What a stand's tag is made over begins with these ASCII bytes; the channel's hash and the
/// door's label follow.
pub const STAND_TAG_DOMAIN: &[u8] = b"kotton-relay-stand-tag";

/// What an open's signature is made over begins with these ASCII bytes; the channel's hash and
/// the door's label follow.
pub const OPEN_SIG_DOMAIN: &[u8] = b"kotton-relay-open";
/// What an open's tag is made over begins with these ASCII bytes; the channel's hash, the
/// caller's label and the door's label follow.
pub const OPEN_TAG_DOMAIN: &[u8] = b"kotton-relay-open-tag";

/// What an ask to be carried's tag is made over begins with these ASCII bytes; the channel's
/// hash, the far relay's key (or 32 zero bytes) and the list as written follow.
pub const CARRY_TAG_DOMAIN: &[u8] = b"kotton-relay-carry-tag";

/// A channel's hash: Noise's `h` once the second message is read.
pub const CHANNEL_HASH_LEN: usize = 32;
/// A door's label: an Ed25519 public key.
pub const LABEL_LEN: usize = 32;
/// An Ed25519 signature.
pub const SIGNATURE_LEN: usize = 64;
/// An admission tag: HMAC-SHA256.
pub const ADMISSION_TAG_LEN: usize = 32;
/// A circuit's value: 32 bytes a relay draws for one circuit.
pub const CIRCUIT_VALUE_LEN: usize = 32;

/// The ask to stand, with a tag or without.
pub const STAND_LEN: usize = 1 + LABEL_LEN + 1 + 2 + SIGNATURE_LEN + 1 + ADMISSION_TAG_LEN;
/// The ask to come.
pub const COME_LEN: usize = 1 + CIRCUIT_VALUE_LEN;
/// The frame a relay sends a holder that stands.
pub const COMING_LEN: usize = CIRCUIT_VALUE_LEN;
/// An open before it is sealed, with a tag or without.
pub const OPEN_LEN: usize = LABEL_LEN + LABEL_LEN + SIGNATURE_LEN + 1 + ADMISSION_TAG_LEN;
/// What the seal adds to what it seals: the opener's fresh value and the tag.
pub const SEAL_OVERHEAD: usize = 32 + 16;
/// A sealed open: the seal's one message.
pub const SEALED_OPEN_LEN: usize = OPEN_LEN + SEAL_OVERHEAD;
/// The ask an open is made in: its kind byte, then the sealed open.
pub const OPEN_ASK_LEN: usize = 1 + SEALED_OPEN_LEN;

/// The ask to be carried, whatever its list holds: kind, key, tag, the longest list, padding.
pub const CARRY_LEN: usize = 1 + LABEL_LEN + ADMISSION_TAG_LEN + crate::address::MAX_LIST_BYTES;
/// The answer reached: kind, the key the far relay proved, that channel's hash, its fresh value.
pub const REACHED_LEN: usize = 1 + 32 + CHANNEL_HASH_LEN + 32;

/// The most places a stand asks for: the relay admits no stand that asks for more, and a
/// device's door stands with this many.
pub const MAX_PLACES: u16 = 16;

/// An answer that lets a holder stand: the channel stays.
pub const ANSWER_STANDS: u8 = 1;
/// The circuit is joined: the channel ends and the connection carries the circuit's bytes.
pub const ANSWER_JOINED: u8 = 2;
/// Nobody holds that door.
pub const ANSWER_NOBODY_HOLDS: u8 = 3;
/// Not admitted, in one form whatever the caller lacked.
pub const ANSWER_NOT_ADMITTED: u8 = 4;
/// Full, which says to try again.
pub const ANSWER_FULL: u8 = 5;
/// Reached, from a relay that carries. Its bytes are the carry's.
pub const ANSWER_REACHED: u8 = 6;
/// Not reached, from a relay that carries, in one form whatever happened at the far machine.
pub const ANSWER_NOT_REACHED: u8 = 7;
/// A far relay's answer follows, as a relay that carries passes it back.
pub const ANSWER_FAR_RELAYS: u8 = 8;

/// Bytes that are not the one form of what they were read as. Nothing of why: a reader that
/// refuses an ask answers not admitted, in the one form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Malformed;

/// `domain`, the channel's hash and then each part, in order.
fn made_over(domain: &[u8], hash: &[u8; CHANNEL_HASH_LEN], parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        domain.len() + CHANNEL_HASH_LEN + parts.iter().map(|p| p.len()).sum::<usize>(),
    );
    out.extend_from_slice(domain);
    out.extend_from_slice(hash);
    parts.iter().for_each(|p| out.extend_from_slice(p));
    out
}

/// What the door's label signs to stand in the channel of `hash`: [`STAND_SIG_DOMAIN`], the
/// hash, the label.
pub fn stand_signing_input(hash: &[u8; CHANNEL_HASH_LEN], label: &[u8; LABEL_LEN]) -> Vec<u8> {
    made_over(STAND_SIG_DOMAIN, hash, &[label])
}

/// What a stand's tag is HMAC-SHA256 over, under a key that lets its holder stand:
/// [`STAND_TAG_DOMAIN`], the hash, the label.
pub fn stand_tag_input(hash: &[u8; CHANNEL_HASH_LEN], label: &[u8; LABEL_LEN]) -> Vec<u8> {
    made_over(STAND_TAG_DOMAIN, hash, &[label])
}

/// What the caller's label signs to open the door `door` in the channel of `hash`:
/// [`OPEN_SIG_DOMAIN`], the hash, the door's label.
pub fn open_signing_input(hash: &[u8; CHANNEL_HASH_LEN], door: &[u8; LABEL_LEN]) -> Vec<u8> {
    made_over(OPEN_SIG_DOMAIN, hash, &[door])
}

/// What an open's tag is HMAC-SHA256 over, under a key that lets its holder open:
/// [`OPEN_TAG_DOMAIN`], the hash, the caller's label, the door's label.
pub fn open_tag_input(
    hash: &[u8; CHANNEL_HASH_LEN],
    caller: &[u8; LABEL_LEN],
    door: &[u8; LABEL_LEN],
) -> Vec<u8> {
    made_over(OPEN_TAG_DOMAIN, hash, &[caller, door])
}

/// What an ask to be carried's tag is HMAC-SHA256 over, under a key that lets its holder stand
/// at the relay asked: [`CARRY_TAG_DOMAIN`], the hash of the channel between the device and that
/// relay, the far relay's key or 32 zero bytes where the device names none, and the list as
/// written: its count and each address with its kind and its length.
pub fn carry_tag_input(hash: &[u8; CHANNEL_HASH_LEN], far: Option<&[u8; LABEL_LEN]>, list: &[u8]) -> Vec<u8> {
    made_over(CARRY_TAG_DOMAIN, hash, &[far.unwrap_or(&[0; LABEL_LEN]), list])
}

/// The tag's place, as a stand and an open write it: a byte that says whether it holds a tag,
/// then 32 bytes, all zero where it holds none.
fn tag_place(tag: Option<&[u8; ADMISSION_TAG_LEN]>) -> [u8; 1 + ADMISSION_TAG_LEN] {
    let mut out = [0u8; 1 + ADMISSION_TAG_LEN];
    if let Some(tag) = tag {
        out[0] = 1;
        out[1..].copy_from_slice(tag);
    }
    out
}

/// Read the tag's place: 1 and a tag, or 0 and 32 zero bytes; any other is no form.
fn read_tag_place(bytes: &[u8]) -> Result<Option<[u8; ADMISSION_TAG_LEN]>, Malformed> {
    let (&flag, place) = bytes.split_first().ok_or(Malformed)?;
    let place: [u8; ADMISSION_TAG_LEN] = place.try_into().map_err(|_| Malformed)?;
    match flag {
        0 if place == [0; ADMISSION_TAG_LEN] => Ok(None),
        1 => Ok(Some(place)),
        _ => Err(Malformed),
    }
}

/// Whether a door admits an open that carries no tag, and for how many: the stand's one byte
/// for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Strangers {
    /// Not a door for strangers: an open needs what the relay's rule reads. 0.
    No,
    /// A ceremony's door: under a label a spoken code derives, it admits one open, with a tag or
    /// without, and ends. It asks one place. 1.
    Ceremony,
    /// A door for the hour: it admits any number of opens, within its places. 2.
    Hour,
}

impl Strangers {
    /// Its byte in the ask to stand.
    pub fn byte(self) -> u8 {
        match self {
            Self::No => 0,
            Self::Ceremony => 1,
            Self::Hour => 2,
        }
    }

    fn from_byte(b: u8) -> Result<Self, Malformed> {
        Ok(match b {
            0 => Self::No,
            1 => Self::Ceremony,
            2 => Self::Hour,
            _ => return Err(Malformed),
        })
    }

    /// Whether this is a door for strangers, of either kind.
    pub fn admits_strangers(self) -> bool {
        self != Self::No
    }
}

/// The ask to stand at one door. It names one label. It has no `Debug`: it holds a label, a
/// signature and a tag, none of which belongs in a line.
#[derive(Clone, PartialEq, Eq)]
pub struct Stand {
    /// The door's label: the Ed25519 public key the signature is under.
    pub label: [u8; LABEL_LEN],
    /// Whether the door admits an open that carries no tag, and of which kind. The byte is not in
    /// what the label signs ([`stand_signing_input`] is the hash and the label); it is in the
    /// channel whose hash the label signs, sealed in that channel's one ask.
    pub for_strangers: Strangers,
    /// How many circuits the reservation holds at once. Never 0, and 1 for a ceremony's door.
    pub places: u16,
    /// The label's signature over [`stand_signing_input`].
    pub signature: [u8; SIGNATURE_LEN],
    /// The tag over [`stand_tag_input`], where the relay's rule is narrowed.
    pub tag: Option<[u8; ADMISSION_TAG_LEN]>,
}

impl Stand {
    /// The ask's one form. A stand of no places, or a ceremony's of other than one, is refused,
    /// as a reader refuses it.
    pub fn encode(&self) -> Result<[u8; STAND_LEN], Malformed> {
        if !places_fit(self.for_strangers, self.places) {
            return Err(Malformed);
        }
        let mut out = [0u8; STAND_LEN];
        out[0] = KIND_STAND;
        out[1..33].copy_from_slice(&self.label);
        out[33] = self.for_strangers.byte();
        out[34..36].copy_from_slice(&self.places.to_be_bytes());
        out[36..100].copy_from_slice(&self.signature);
        out[100..133].copy_from_slice(&tag_place(self.tag.as_ref()));
        Ok(out)
    }

    /// Read the ask's one form, its kind byte first.
    pub fn decode(bytes: &[u8]) -> Result<Self, Malformed> {
        let bytes: &[u8; STAND_LEN] = bytes.try_into().map_err(|_| Malformed)?;
        if bytes[0] != KIND_STAND {
            return Err(Malformed);
        }
        let for_strangers = Strangers::from_byte(bytes[33])?;
        let places = u16::from_be_bytes([bytes[34], bytes[35]]);
        if !places_fit(for_strangers, places) {
            return Err(Malformed);
        }
        let tag = read_tag_place(&bytes[100..133])?;
        Ok(Self {
            label: bytes[1..33].try_into().map_err(|_| Malformed)?,
            for_strangers,
            places,
            signature: bytes[36..100].try_into().map_err(|_| Malformed)?,
            tag,
        })
    }
}

/// Whether `places` is a number a stand of this kind may ask: never 0, and one for a ceremony's
/// door, which admits one open.
fn places_fit(strangers: Strangers, places: u16) -> bool {
    match strangers {
        Strangers::Ceremony => places == 1,
        Strangers::No | Strangers::Hour => places != 0,
    }
}

/// What an open names and carries, before it is sealed: the door's label, the caller's label,
/// the caller's signature over [`open_signing_input`], and a tag over [`open_tag_input`] where
/// the relay's rule is narrowed. No `Debug`: it holds two labels, a signature and a tag.
#[derive(Clone, PartialEq, Eq)]
pub struct Open {
    /// The door's label: the Ed25519 public key its holder stands under.
    pub door: [u8; LABEL_LEN],
    /// The caller's label: the Ed25519 public key the signature is under.
    pub caller: [u8; LABEL_LEN],
    /// The caller's signature over [`open_signing_input`].
    pub signature: [u8; SIGNATURE_LEN],
    /// The tag over [`open_tag_input`], where the relay's rule is narrowed.
    pub tag: Option<[u8; ADMISSION_TAG_LEN]>,
}

impl Open {
    /// The open's one form, [`OPEN_LEN`] bytes with a tag or without: what is sealed.
    pub fn encode(&self) -> [u8; OPEN_LEN] {
        let mut out = [0u8; OPEN_LEN];
        out[0..32].copy_from_slice(&self.door);
        out[32..64].copy_from_slice(&self.caller);
        out[64..128].copy_from_slice(&self.signature);
        out[128..161].copy_from_slice(&tag_place(self.tag.as_ref()));
        out
    }

    /// Read the open's one form, as its seal yields it.
    pub fn decode(bytes: &[u8]) -> Result<Self, Malformed> {
        let bytes: &[u8; OPEN_LEN] = bytes.try_into().map_err(|_| Malformed)?;
        Ok(Self {
            door: bytes[0..32].try_into().map_err(|_| Malformed)?,
            caller: bytes[32..64].try_into().map_err(|_| Malformed)?,
            signature: bytes[64..128].try_into().map_err(|_| Malformed)?,
            tag: read_tag_place(&bytes[128..161])?,
        })
    }
}

/// The ask an open is made in: its kind byte, then the seal's message. What is sealed is an
/// [`Open`]; a relay that reads this ask reads no label until it has opened the seal.
#[derive(Clone, PartialEq, Eq)]
pub struct OpenAsk {
    pub sealed: [u8; SEALED_OPEN_LEN],
}

impl OpenAsk {
    pub fn encode(&self) -> [u8; OPEN_ASK_LEN] {
        let mut out = [0u8; OPEN_ASK_LEN];
        out[0] = KIND_OPEN;
        out[1..].copy_from_slice(&self.sealed);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Malformed> {
        match bytes.split_first() {
            Some((&KIND_OPEN, sealed)) => Ok(Self {
                sealed: sealed.try_into().map_err(|_| Malformed)?,
            }),
            _ => Err(Malformed),
        }
    }
}

/// The ask to come: the circuit's value and nothing more. It is neither signed nor tagged; what
/// admits it is the value, which crossed sealed on the channel the holder stands on. No `Debug`:
/// the value admits a coming.
#[derive(Clone, PartialEq, Eq)]
pub struct Come {
    pub value: [u8; CIRCUIT_VALUE_LEN],
}

impl Come {
    pub fn encode(&self) -> [u8; COME_LEN] {
        let mut out = [0u8; COME_LEN];
        out[0] = KIND_COME;
        out[1..].copy_from_slice(&self.value);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Malformed> {
        match bytes.split_first() {
            Some((&KIND_COME, value)) => Ok(Self {
                value: value.try_into().map_err(|_| Malformed)?,
            }),
            _ => Err(Malformed),
        }
    }
}

/// The frame a relay sends a holder that stands, one for each open it admits to that door,
/// naming the circuit by its value. No `Debug`, as [`Come`].
#[derive(Clone, PartialEq, Eq)]
pub struct Coming {
    pub value: [u8; CIRCUIT_VALUE_LEN],
}

impl Coming {
    pub fn encode(&self) -> [u8; COMING_LEN] {
        self.value
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Malformed> {
        Ok(Self {
            value: bytes.try_into().map_err(|_| Malformed)?,
        })
    }
}

/// The ask to be carried: the far relay named by its key and its addresses, under a tag. No
/// `Debug`: it holds a tag, and a far relay's key and addresses, none of which belongs in a line.
#[derive(Clone, PartialEq, Eq)]
pub struct Carry {
    /// The far relay's key, Ed25519, as a note or a line gives it; `None` where the device
    /// holds none, which is first contact.
    pub far: Option<[u8; LABEL_LEN]>,
    /// HMAC-SHA256 over [`carry_tag_input`], under a key that lets the device stand.
    pub tag: [u8; ADMISSION_TAG_LEN],
    /// The far relay's addresses, as the note or the line gave them under that key.
    pub list: crate::address::AddressList,
}

impl Carry {
    /// The ask's one form, [`CARRY_LEN`] bytes whatever its list holds. A list that is no list,
    /// or a key named that is all zeros (which is how none is written), is refused.
    pub fn encode(&self) -> Result<Vec<u8>, Malformed> {
        self.list.read().map_err(|_| Malformed)?;
        if self.far == Some([0; LABEL_LEN]) {
            return Err(Malformed);
        }
        let list = self.list.as_bytes();
        let mut out = Vec::with_capacity(CARRY_LEN);
        out.push(KIND_CARRY);
        out.extend_from_slice(self.far.as_ref().unwrap_or(&[0; LABEL_LEN]));
        out.extend_from_slice(&self.tag);
        out.extend_from_slice(list);
        out.resize(CARRY_LEN, 0);
        Ok(out)
    }

    /// Read the ask's one form: its kind, its one length, a list that is a list, and every byte
    /// after the list zero. Whether a key named is an Ed25519 key is the relay's to read.
    pub fn decode(bytes: &[u8]) -> Result<Self, Malformed> {
        if bytes.len() != CARRY_LEN || bytes[0] != KIND_CARRY {
            return Err(Malformed);
        }
        let far: [u8; LABEL_LEN] = bytes[1..33].try_into().map_err(|_| Malformed)?;
        let tag: [u8; ADMISSION_TAG_LEN] = bytes[33..65].try_into().map_err(|_| Malformed)?;
        let rest = &bytes[65..];
        let end = list_extent(rest).ok_or(Malformed)?;
        let list = crate::address::AddressList::written(rest[..end].to_vec());
        list.read().map_err(|_| Malformed)?;
        if rest[end..].iter().any(|&b| b != 0) {
            return Err(Malformed);
        }
        let far = (far != [0; LABEL_LEN]).then_some(far);
        Ok(Self { far, tag, list })
    }
}

/// How many bytes of `bytes` the list at its start runs to, by its count and each address's
/// length; `None` where a length runs past the end. Whether those bytes are a list is
/// [`crate::address::AddressList::read`]'s to say.
fn list_extent(bytes: &[u8]) -> Option<usize> {
    let (&count, _) = bytes.split_first()?;
    let mut at = 1usize;
    for _ in 0..count {
        let len = bytes.get(at + 1..at + 3)?;
        at += 3 + usize::from(u16::from_be_bytes([len[0], len[1]]));
        if at > bytes.len() {
            return None;
        }
    }
    Some(at)
}

/// What a relay that carries tells the device once the far relay's channel is made: what the
/// device makes its one open from, and keeps none of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reached {
    /// The key the far relay proved, in its Montgomery form, as the channel delivered it.
    pub key: [u8; 32],
    /// That channel's hash.
    pub hash: [u8; CHANNEL_HASH_LEN],
    /// The fresh value the far relay sent in that channel's second message.
    pub fresh: [u8; 32],
}

/// A far relay's answer to an open, as a relay that carries passes it back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FarAnswer {
    Joined,
    NobodyHolds,
    NotAdmitted,
    Full,
}

impl FarAnswer {
    fn byte(self) -> u8 {
        match self {
            Self::Joined => ANSWER_JOINED,
            Self::NobodyHolds => ANSWER_NOBODY_HOLDS,
            Self::NotAdmitted => ANSWER_NOT_ADMITTED,
            Self::Full => ANSWER_FULL,
        }
    }

    fn from_byte(b: u8) -> Result<Self, Malformed> {
        Ok(match b {
            ANSWER_JOINED => Self::Joined,
            ANSWER_NOBODY_HOLDS => Self::NobodyHolds,
            ANSWER_NOT_ADMITTED => Self::NotAdmitted,
            ANSWER_FULL => Self::Full,
            _ => return Err(Malformed),
        })
    }
}

/// A relay's one answer to an ask. No answer carries a reason beyond its kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// The holder stands: the channel stays, and on it the relay sends a [`Coming`] for each
    /// open it admits to that door.
    Stands,
    Joined,
    NobodyHolds,
    NotAdmitted,
    Full,
    /// The far relay's channel is made: what the device makes its open from.
    Reached(Reached),
    NotReached,
    /// The far relay's answer, marked as the far relay's.
    FarRelays(FarAnswer),
}

impl Answer {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Stands => vec![ANSWER_STANDS],
            Self::Joined => vec![ANSWER_JOINED],
            Self::NobodyHolds => vec![ANSWER_NOBODY_HOLDS],
            Self::NotAdmitted => vec![ANSWER_NOT_ADMITTED],
            Self::Full => vec![ANSWER_FULL],
            Self::Reached(r) => [&[ANSWER_REACHED][..], &r.key, &r.hash, &r.fresh].concat(),
            Self::NotReached => vec![ANSWER_NOT_REACHED],
            Self::FarRelays(far) => vec![ANSWER_FAR_RELAYS, far.byte()],
        }
    }

    /// Read an answer.
    pub fn decode(bytes: &[u8]) -> Result<Self, Malformed> {
        Ok(match bytes {
            [ANSWER_REACHED, rest @ ..] if rest.len() == REACHED_LEN - 1 => Self::Reached(Reached {
                key: rest[0..32].try_into().map_err(|_| Malformed)?,
                hash: rest[32..64].try_into().map_err(|_| Malformed)?,
                fresh: rest[64..96].try_into().map_err(|_| Malformed)?,
            }),
            [ANSWER_STANDS] => Self::Stands,
            [ANSWER_JOINED] => Self::Joined,
            [ANSWER_NOBODY_HOLDS] => Self::NobodyHolds,
            [ANSWER_NOT_ADMITTED] => Self::NotAdmitted,
            [ANSWER_FULL] => Self::Full,
            [ANSWER_NOT_REACHED] => Self::NotReached,
            [ANSWER_FAR_RELAYS, far] => Self::FarRelays(FarAnswer::from_byte(*far)?),
            _ => return Err(Malformed),
        })
    }
}
