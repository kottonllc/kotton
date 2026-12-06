// SPDX-License-Identifier: AGPL-3.0-or-later
//! Device-network membership set (RFC-0024 §"Device-network membership").
//!
//! A user's **membership set** records every node, device, and contact admitted to
//! their network. The enrollment (RFC-0025), pairing (RFC-0022), and relay-invite
//! (RFC-0024) ceremonies *write* to it; the paired-key allowlist (RFC-0004), the
//! relay allowlist, and the device list are **computed views** over it — never
//! independently edited. Revoke once (remove a member) and every derived gate
//! closes on the next handshake.
//!
//! Records live in the user's VFS at [`member_path`] (`/network/members/<did>`), so
//! they sync across the user's own nodes (RFC-0008) like any other record.
//!
//! **What a member's DID is** depends on what the member is. An own device's is
//! a name for its key: the key's derivation, its `did:key`. A contact's is the
//! person's identifier, and the key beside it is what their key log resolves to
//! today, so it changes under the same DID when they rotate ([`Member`]).

use serde::{Deserialize, Serialize};

// ── Role / provenance / posture ───────────────────────────────────────────────

/// What kind of principal a member is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Role {
    /// Another node/device the user owns (admitted by RFC-0025 enrollment).
    OwnDevice,
    /// Another person's node, paired for messaging (RFC-0022). Grants no data access.
    Contact,
    /// A relay admitted to carry the user's traffic.
    Relay,
}

/// The ceremony that admitted a member — its provenance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Ceremony {
    /// Device/node enrollment (RFC-0025 / RFC-0007).
    DeviceEnroll,
    /// Contact pairing (RFC-0022).
    Pairing,
    /// Relay invite redemption (RFC-0024).
    RelayInvite,
}

/// For an [`Role::OwnDevice`] member, whether it holds identity or is a blind
/// replica (RFC-0025).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum Posture {
    /// Holds the user's identity (a FROST share, or `seed32` for the first device);
    /// can decrypt and sync all data.
    #[default]
    Full,
    /// Holds a FROST **share** (can co-sign with the quorum) but **no** data keys —
    /// no CEK, so it cannot decrypt (RFC-0036). Strengthens identity
    /// availability/recovery using untrusted hardware (e.g. a hosted node) without
    /// expanding the data-trust boundary: identity authority and data access are
    /// separable material.
    Cosigner,
    /// Ciphertext-only sync target — holds no key material and can decrypt nothing.
    ///
    /// Named `BlindStorage` and not `BlindReplica`, which it was until 2026-08-28.
    /// "Replica" claims a mirror of the device, and that is wrong twice over: it is
    /// not the product model — a person chooses what to keep off-device, the way
    /// every consumer cloud works — and a drive is where a person's things live,
    /// which each device syncs with, not a copy of any one device. It holds files
    /// and records alike as sealed packs it cannot open.
    ///
    /// *Replica* is worth keeping for what it should mean: a second copy of a blind
    /// storage in another geography, for the operator's own continuity. That is
    /// infrastructure behind one of these, not a posture a user enrols.
    BlindStorage,
    /// The browser-facing gateway (RFC-0078 GW3): a device that relays sealed
    /// browser frames to this node and holds nothing — no share, no key, no
    /// data. For the person who pairs it as one, it may speak exactly one verb,
    /// `BrowserFrame`, naming that person, and the peer path refuses it every
    /// other one; a posture is a person's row, so what the same key is to
    /// another person is read from theirs. Paired so the relay carries it and
    /// the node admits it; postured so pairing gives it no reach.
    Gateway,
}

impl Posture {
    /// Every posture, in declaration order. Written by hand, beside the enum and not emitted
    /// with it, so the enum is an ordinary item that rustfmt reads and `rg 'pub enum Posture'`
    /// finds. What keeps the list whole is `ordinal`, an exhaustive match beside it, and a
    /// constant after that: a posture listed twice or out of order fails the build, and so does
    /// one left out of it, whenever its `ordinal` arm's constant is `place` of its own variant
    /// (see `ordinal` for the one case that is left to discipline).
    pub const ALL: &'static [Posture] = &[
        Posture::Full,
        Posture::Cosigner,
        Posture::BlindStorage,
        Posture::Gateway,
    ];
}

/// Where `posture` stands in [`Posture::ALL`]: its place in declaration order, at which `ALL`
/// must hold it, or a build error when read in a constant.
const fn place(posture: Posture) -> usize {
    let at = posture as usize;
    assert!(
        at < Posture::ALL.len() && Posture::ALL[at] as usize == at,
        "a posture is not in `Posture::ALL` at its place in declaration order"
    );
    at
}

/// A posture's place in [`Posture::ALL`]. An exhaustive match, so a new posture does not
/// compile until it has an arm here, and each arm is a constant the build evaluates: a posture
/// whose arm is `place` of its own variant and that has no place in `ALL` fails the build at
/// its arm. With the constant below, which holds that `ALL` has nothing else, `ALL.len()`
/// equals this match's arm count whenever every arm's constant is `place` of its own variant.
///
/// That is the one thing left to discipline, and it is inherent on stable Rust, which cannot
/// enumerate an enum's variants without a macro or a derive: an arm whose constant is not
/// `place(<that arm's own variant>)` (a bare number, or `place` of another variant copied from
/// a neighbouring arm), for a variant that is also left out of `ALL`, compiles, and that
/// posture is silently missing from `ALL`. For a variant that is in `ALL`, a wrong arm fails
/// the constant below.
const fn ordinal(posture: Posture) -> usize {
    match posture {
        Posture::Full => {
            const AT: usize = place(Posture::Full);
            AT
        }
        Posture::Cosigner => {
            const AT: usize = place(Posture::Cosigner);
            AT
        }
        Posture::BlindStorage => {
            const AT: usize = place(Posture::BlindStorage);
            AT
        }
        Posture::Gateway => {
            const AT: usize = place(Posture::Gateway);
            AT
        }
    }
}

/// `ALL` holds nothing but each posture once, at its place: entry `i` is the posture whose
/// [`ordinal`] is `i`, so no posture is in it twice or out of order, and an entry whose arm is
/// wrong fails here. `ALL.len()` is the arm count whenever every arm's constant is `place` of
/// its own variant.
const _: () = {
    let mut i = 0;
    while i < Posture::ALL.len() {
        assert!(
            ordinal(Posture::ALL[i]) == i,
            "`Posture::ALL` lists a posture twice or out of order"
        );
        i += 1;
    }
};

/// What a `device add` line says to ask for a posture: the words after `device add`. Every
/// posture has one, because [`device_add_word`] is an exhaustive match: a new posture fails to
/// compile there until it is given a word, and no reader has a `None` to fall into.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceAddWord {
    /// No word: the posture a line that names none asks for, [`DEVICE_ADD_DEFAULT_POSTURE`].
    Bare,
    /// A flag alone, as `--blind`.
    Flag(&'static str),
    /// A flag followed by a value, as a gateway's `--gateway <code>`: the line names nothing
    /// else, and `value` is what kind of value it is, which says what the line starts and
    /// prints as the placeholder the usage line and the hints show.
    FlagWithValue {
        /// The flag, as typed.
        flag: &'static str,
        /// What the person types after it.
        value: DeviceAddValue,
    },
}

/// The kind of value a [`DeviceAddWord::FlagWithValue`] takes. A reader matches on the kind,
/// not on the posture that has the word, to know what the value is and what it starts: a new
/// kind fails to compile in each reader until it is given a path, rather than reaching one
/// that refuses it as usage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceAddValue {
    /// A gateway's enrol code: the line dials the gateway that printed it.
    GatewayCode,
}

impl DeviceAddValue {
    /// The placeholder the grammar prints for the value.
    pub const fn placeholder(self) -> &'static str {
        match self {
            DeviceAddValue::GatewayCode => "<code>",
        }
    }
}

/// The one vocabulary of `device add`: the words that ask for `posture`. A total map over
/// [`Posture`], walked over [`Posture::ALL`] by every reader: the shell's `parse_add` and
/// usage line (`client/shell/src/commands/device.rs`), and the daemon's hints that name a
/// `device add` line (`adds_instead` in `kotton-device`). What holds the rest: `cargo xtask
/// device-add-check` finds no `device add --` in code under `core/` outside tests and comments
/// (its module doc says what a text check cannot see). Prose outside `core/` is not held.
///
/// `drive enrol` has a table of its own in the shell, since its default (blind) and its set
/// (it has `--full`) differ. Neither is a judgement: the daemon remains the only guard on
/// posture, and these are grammar.
pub const fn device_add_word(posture: Posture) -> DeviceAddWord {
    match posture {
        Posture::Full => DeviceAddWord::Bare,
        Posture::Cosigner => DeviceAddWord::Flag("--cosigner"),
        Posture::BlindStorage => DeviceAddWord::Flag("--blind"),
        Posture::Gateway => DeviceAddWord::FlagWithValue {
            flag: "--gateway",
            value: DeviceAddValue::GatewayCode,
        },
    }
}

/// `device`'s own words, which ask for no posture: the name a device announces for the
/// ceremony (`device add` and `device join`), and the browser `device add` admits and `device
/// revoke` revokes. Spelled here once, beside [`device_add_word`], so every reader of `device
/// add`'s words reads one vocabulary: the shell's `parse_add`, `join_args` and `revoke`, its
/// usage line and help page (`client/shell/src/commands/device.rs`), and the daemon's tests of
/// the hints it prints (`kotton-device`), which cannot reach the shell. Neither is a posture's
/// word; a test in the shell holds that.
pub const DEVICE_AS_WORD: &str = "--as";
/// The browser's word: see [`DEVICE_AS_WORD`].
pub const DEVICE_BROWSER_WORD: &str = "--browser";

/// The posture `device add` asks for when the line names none: the one posture whose word is
/// [`DeviceAddWord::Bare`], read off [`device_add_word`] at compile time. None, or two, is a
/// build error, not a line that means two things.
pub const DEVICE_ADD_DEFAULT_POSTURE: Posture = {
    let mut bare = None;
    let mut i = 0;
    while i < Posture::ALL.len() {
        if matches!(device_add_word(Posture::ALL[i]), DeviceAddWord::Bare) {
            assert!(bare.is_none(), "two postures are `device add` with no word");
            bare = Some(Posture::ALL[i]);
        }
        i += 1;
    }
    match bare {
        Some(posture) => posture,
        None => panic!("no posture is `device add` with no word"),
    }
};

impl std::fmt::Display for DeviceAddWord {
    /// The words as a person types them after `device add`: nothing, the flag, or the flag and
    /// its value's placeholder.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DeviceAddWord::Bare => Ok(()),
            DeviceAddWord::Flag(flag) => f.write_str(flag),
            DeviceAddWord::FlagWithValue { flag, value } => {
                write!(f, "{flag} {}", value.placeholder())
            }
        }
    }
}

impl Posture {
    /// The kebab-case name this serialises as, for the one column that stores it as text.
    pub fn as_str(&self) -> &'static str {
        match self {
            Posture::Full => "full",
            Posture::Cosigner => "cosigner",
            Posture::BlindStorage => "blind-storage",
            Posture::Gateway => "gateway",
        }
    }

    /// The inverse of [`Posture::as_str`].
    pub fn parse(s: &str) -> Option<Posture> {
        match s {
            "full" => Some(Posture::Full),
            "cosigner" => Some(Posture::Cosigner),
            "blind-storage" => Some(Posture::BlindStorage),
            "gateway" => Some(Posture::Gateway),
            _ => None,
        }
    }
}

// ── Member ────────────────────────────────────────────────────────────────────

/// One member of a user's device-network membership set (RFC-0024).
///
/// The canonical fields (`did`, `public_key`, `role`, `admitted_by`, `added_at`)
/// are from RFC-0024; `posture` and `label` carry the RFC-0025 own-device details.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    /// The member's DID. For an own device, the derivation of `public_key`,
    /// its `did:key`, which names that key and nothing else: the set's writer
    /// writes no own-device member under another string. For a contact, the
    /// person's identifier, which may name no key at all (a `did:kel`), and
    /// under which their key changes when they rotate.
    pub did: String,
    /// The member's raw Ed25519 public key: for an own device, the key its DID
    /// names; for a contact, the key their key log resolves to today. A member
    /// is admitted by these bytes, whatever is spelled beside them.
    pub public_key: [u8; 32],
    /// What kind of principal this is.
    pub role: Role,
    /// Which ceremony admitted this member.
    pub admitted_by: Ceremony,
    /// When the member was admitted (ISO-8601 / RFC-3339).
    pub added_at: String,
    /// Identity posture — `Some` only for [`Role::OwnDevice`] members.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub posture: Option<Posture>,
    /// Optional human label (e.g. `"home-vps"`, `"alice's phone"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// For a [`Role::Contact`]: the latest [`ReachNote`] they signed — every
    /// relay they are admitted to and their device keys. Handed over at pairing
    /// and replaced whenever a newer one arrives sealed from them; where a
    /// delivery to them is dialled (DEC-0055). Absent on own devices, and on a
    /// contact whose note has not arrived yet.
    ///
    /// It replaced a single `relay_url` the card was handed once and never
    /// refreshed. A card stored before that still carries the old key on disk,
    /// and it is ignored: the note is the only thing a card is dialled from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reach: Option<ReachNote>,
}

// ── ReachNote ────────────────────────────────────────────────────────────────

/// Where a person can be reached, in their own words and under their own
/// signature (`IDEA-reachability-service-endpoints`, ruled 2026-09-24).
///
/// The identity key is the anchor a contact keeps forever; this is a mutable,
/// expiring hint that hangs off it. A person's daemon re-signs it whenever the
/// relays it holds at change, and sends it **sealed to each contact** over the
/// relationship that already exists — never to a relay in the clear and never
/// through a directory, so the join key *this identity is found at this relay*
/// exists only on the cards of people who already know them (RFC-0083 R4).
///
/// The shape only. Signing and the rules for believing one — the contact's
/// key, newer wins, an expired note fails closed — are
/// `kotton_crypto::reach_note`, because this crate holds no cryptography.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReachNote {
    /// Whose note this is: the identity's AID. Signed, so a note cannot be
    /// replayed onto somebody else's card.
    pub did: String,
    /// Every relay the person is admitted to, most-preferred first.
    pub relays: Vec<RelayRef>,
    /// The person's device keys, hex Ed25519 public keys, so a direct
    /// connection from one of them can be recognised.
    pub devices: Vec<String>,
    /// Monotonic: a card replaces its note only with a higher version.
    pub version: u64,
    /// Unix seconds after which the note is not believed. Inside the
    /// signature, so a stale note cannot be made to look fresh.
    pub expires_at: u64,
    /// Hex Ed25519 signature by the identity key over every field above.
    pub sig: String,
}

/// One relay in a [`ReachNote`]: the relay's key where it has one, and where
/// it was last found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayRef {
    /// The relay's own key, hex: the key its line names, which every channel to
    /// it is held to. A device names a relay in its note only once it holds this
    /// key; `None` is read from a note that names a relay by its address alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// Where the relay is reached: its list of addresses, **as written** (kotton-protocol, "An
    /// address says its kind, and a key may have more than one"). A locator, not a trust
    /// anchor. Kept and handed on as these bytes, the bytes of kinds this build cannot read
    /// included; an entry whose list is no list is passed over by every reader and kept
    /// ([`ReachNote::relays_at`]), and the note that holds it still verifies.
    #[serde(default)]
    pub addresses: crate::address::AddressList,
    /// The relay's key that opens, carried where the person holds it to hand on:
    /// as the relay's operator, or as one the operator invited
    /// (`TASK-a-device-presents-its-relays-admission-tag-and-the-reach-row-sets-the-rule`;
    /// kotton-protocol, "A relay's rule tells one who stands from one who opens"). A
    /// contact presents a tag under it to open a door at this relay, under *the
    /// people I invite*; it lets its holder open and never stand there, so no key
    /// that stands is ever on a note. Every holder presents the same key, so the tag
    /// says *one of them* and never *which*. A secret: the note is sealed to each
    /// contact and this prints as `<redacted>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admit: Option<AdmitKey>,
}

/// An admission key as a reach note carries it: base64url, 32 bytes. On the
/// wire it is the plain string; in a `{:?}` it is `<redacted>`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AdmitKey(pub String);

impl std::fmt::Debug for AdmitKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

impl ReachNote {
    /// Every relay a delivery to this person is dialled at, in the order they
    /// prefer, while the note is unexpired at `now`. An expired note names
    /// nowhere — it fails closed rather than routing to a relay the person may
    /// have left, and the caller falls back to its own.
    ///
    /// Each relay is dialled at the first of its addresses of kind 1 (kotton-protocol, "An address
    /// says its kind, and a key may have more than one"): a relay is
    /// reached at an address of kind 1, and every other address of its list is passed over
    /// and kept. An entry whose list is no list is refused whole and names nowhere; the rest
    /// of the note's entries stand. Where two entries name one relay by its key, the one
    /// written later in the note is the one used ([`ReachNote::entries_at`]).
    pub fn relays_at(&self, now: u64) -> Vec<String> {
        self.entries_at(now).into_iter().filter_map(|r| r.relay_urls().into_iter().next()).collect()
    }

    /// Every entry of the note a reader takes at `now`, in the note's order: none once it has
    /// expired; never one whose list is no list; and of two or more under one relay's key,
    /// only the one written last. The entries themselves are kept as written.
    pub fn entries_at(&self, now: u64) -> Vec<&RelayRef> {
        if now >= self.expires_at {
            return Vec::new();
        }
        let later_under_its_key = |i: usize, r: &RelayRef| {
            r.key.as_deref().is_some_and(|k| {
                self.relays[i + 1..]
                    .iter()
                    .any(|o| o.key.as_deref().is_some_and(|ok| same_relay_key(ok, k)) && o.addresses.read().is_ok())
            })
        };
        self.relays
            .iter()
            .enumerate()
            .filter(|(i, r)| r.addresses.read().is_ok() && !later_under_its_key(*i, r))
            .map(|(_, r)| r)
            .collect()
    }

    /// The admission key this note hands for the relay at `addr`, when it is
    /// unexpired at `now` and names that relay with one: the key this person,
    /// as that relay's operator, invited whoever holds the note with.
    pub fn admit_at(&self, addr: &str, now: u64) -> Option<&str> {
        if now >= self.expires_at {
            return None;
        }
        self.entries_at(now)
            .into_iter()
            .find(|r| r.relay_urls().iter().any(|u| same_relay_address(u, addr)))
            .and_then(|r| r.admit.as_ref())
            .map(|k| k.0.as_str())
    }
}

/// Whether two relay keys, as a note writes them, are one relay: the 32 bytes each spells in
/// hexadecimal, in either case (kotton-protocol: "A relay is one relay by its key"). Text that
/// spells no 32 bytes is one key only with the same text.
fn same_relay_key(a: &str, b: &str) -> bool {
    let bytes = |k: &str| {
        let list = crate::address::AddressList::from_hex(k.trim())?;
        <[u8; 32]>::try_from(list.as_bytes()).ok()
    };
    match (bytes(a), bytes(b)) {
        (Some(x), Some(y)) => x == y,
        _ => a == b,
    }
}

impl RelayRef {
    /// The URL each of this relay's addresses of kind 1 is dialled at, in its list's order;
    /// none where the list is no list.
    pub fn relay_urls(&self) -> Vec<String> {
        self.addresses.relay_urls().unwrap_or_default()
    }
}

impl Member {
    /// The VFS path where this member record is stored: `/network/members/<did>`.
    pub fn vfs_path(&self) -> String {
        member_path(&self.did)
    }

    /// Whether this member belongs in the **paired-key allowlist** that gates
    /// the RFC-0004 peer handshake: this device's fleet, and nobody else.
    ///
    /// A contact was here once, so that a message from them could reach a door.
    /// They have their own door now — a per-pair mailbox whose verifier admits
    /// one key and whose vocabulary is one verb (`DEC-0055`) — so putting their
    /// key in the *device* allowlist would admit them to the peer listener and
    /// to every device reservation as well, and leave a standing check as the
    /// only thing between them and a storage verb. The narrower predicate is
    /// what makes that check unnecessary rather than merely correct.
    pub fn in_paired_key_allowlist(&self) -> bool {
        matches!(self.role, Role::OwnDevice)
    }

    /// Whether this member is one of the user's own devices (the device-list view).
    pub fn is_own_device(&self) -> bool {
        matches!(self.role, Role::OwnDevice)
    }

    /// Where a delivery to this contact is dialled at `now`: every relay their
    /// held note names, and nothing else on the card. Empty when no note has
    /// arrived or the one held has expired.
    pub fn reach_relays(&self, now: u64) -> Vec<String> {
        self.reach.as_ref().map(|n| n.relays_at(now)).unwrap_or_default()
    }

    /// The admission key the held note hands for the relay at `addr`, when
    /// the note is unexpired at `now` and names that relay with one: the key
    /// this contact, as that relay's operator, invited this person with.
    pub fn reach_admit(&self, addr: &str, now: u64) -> Option<&str> {
        self.reach.as_ref().and_then(|n| n.admit_at(addr, now))
    }
}

/// Whether two spellings of a relay's address are one address: the one
/// comparison of an address a device makes, here for a contact's note
/// ([`Member::reach_admit`]) and in `kotton_peer::relay_keys` for whether an
/// address is this device's own relay. Space around either and a trailing `/`
/// are not part of it; anything else is — a relay's address is a locator,
/// compared exactly, so a spelling this does not match is refused rather than
/// guessed at. An empty address is no relay's.
///
/// Not a relay's name: a relay is named by its key (RFC-0084 V9). An address
/// is compared only where the question is *where*, not *who* — a forwarder in
/// front of a relay proves that relay's key at an address that is not its own.
///
/// Two spellings that each read as a relay's address of kind 1 are one address where they
/// are the one address of kind 1 ([`crate::address::Address::relay_from_url`]): `http://relay`
/// and `http://relay:80` are the one address a list writes.
pub fn same_relay_address(a: &str, b: &str) -> bool {
    use crate::address::Address;
    if let (Ok(x), Ok(y)) = (Address::relay_from_url(a), Address::relay_from_url(b)) {
        return x == y;
    }
    let bare = |s: &str| s.trim().trim_end_matches('/').to_string();
    let a = bare(a);
    !a.is_empty() && a == bare(b)
}

/// The VFS path for a member record by DID: `/network/members/<did>`.
pub fn member_path(did: &str) -> String {
    format!("/network/members/{did}")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No two postures share a `device add` word, so a line the shell reads names one posture;
    /// the bare word is the default's alone, which the constant's own evaluation holds.
    #[test]
    fn no_two_postures_share_a_device_add_word() {
        // The first word is what the shell matches on; a value after it does not tell two apart.
        let words: Vec<String> = Posture::ALL
            .iter()
            .map(|p| device_add_word(*p).to_string().split(' ').next().unwrap_or_default().to_owned())
            .collect();
        for (i, w) in words.iter().enumerate() {
            assert!(!words[i + 1..].contains(w), "{w:?} names two postures");
        }
        assert_eq!(device_add_word(DEVICE_ADD_DEFAULT_POSTURE), DeviceAddWord::Bare);
    }

    fn sample(role: Role, posture: Option<Posture>) -> Member {
        Member {
            did: "did:key:z6MkExample".to_string(),
            public_key: [7u8; 32],
            role,
            admitted_by: Ceremony::DeviceEnroll,
            added_at: "2026-06-24T00:00:00Z".to_string(),
            posture,
            label: Some("home-vps".to_string()),
            reach: None,
        }
    }

    #[test]
    fn member_json_round_trips() {
        let m = sample(Role::OwnDevice, Some(Posture::Full));
        let json = serde_json::to_string(&m).unwrap();
        let back: Member = serde_json::from_str(&json).unwrap();
        assert_eq!(m, back);
        // Enums serialise as kebab-case strings.
        assert!(json.contains("\"own-device\""));
        assert!(json.contains("\"device-enroll\""));
        assert!(json.contains("\"full\""));
    }

    #[test]
    fn optional_fields_are_omitted_when_absent() {
        let m = Member {
            label: None,
            reach: None,
            posture: None,
            ..sample(Role::Contact, None)
        };
        let json = serde_json::to_string(&m).unwrap();
        assert!(!json.contains("posture"));
        assert!(!json.contains("label"));
    }

    /// The **paired-key allowlist is this device's fleet and nobody else**.
    ///
    /// It read *own-device + contact* until the narrowing this test was not
    /// updated for. A contact was in it so that a message from them could reach
    /// a door; they have their own door now — a per-pair mailbox whose verifier
    /// admits one key and whose vocabulary is one verb (`DEC-0055`) — and the
    /// device allowlist gates the RFC-0004 peer handshake, which serves `ReadFile`,
    /// `ReadSealed`, `ListSealed` and `RecoveryFetch`.
    /// Admitting a contact there to deliver a message hands them all of that and
    /// leaves a runtime check as the only thing in the way.
    ///
    /// That contacts reach doors without it is not an argument, it is measured:
    /// `contact_pairing::a_message_reaches_the_other_person_and_they_read_it` and
    /// `three_people_on_three_daemons_read_one_channel_message` both run over a
    /// real relay between separate daemons, with every peer a `Role::Contact`.
    #[test]
    fn computed_views_follow_role() {
        // paired-key allowlist = own-device, and nothing else.
        assert!(sample(Role::OwnDevice, Some(Posture::Full)).in_paired_key_allowlist());
        assert!(
            !sample(Role::Contact, None).in_paired_key_allowlist(),
            "a contact has their own door; the device allowlist gates the peer handshake"
        );
        assert!(!sample(Role::Relay, None).in_paired_key_allowlist());
        // device list = own-device only.
        assert!(sample(Role::OwnDevice, None).is_own_device());
        assert!(!sample(Role::Contact, None).is_own_device());
    }

    #[test]
    fn vfs_path_is_under_network_members() {
        let m = sample(Role::OwnDevice, None);
        assert_eq!(m.vfs_path(), "/network/members/did:key:z6MkExample");
        assert_eq!(member_path("did:key:zABC"), "/network/members/did:key:zABC");
    }

    fn entry(url: &str) -> RelayRef {
        RelayRef { key: None, addresses: crate::address::AddressList::of_relay_url(url).unwrap(), admit: None }
    }

    fn note(addr: &str, expires_at: u64) -> ReachNote {
        ReachNote {
            did: "did:key:z6MkExample".to_string(),
            relays: vec![entry(addr)],
            devices: vec![],
            version: 1,
            expires_at,
            sig: String::new(),
        }
    }

    /// A contact's card is dialled from their note and from nothing else on
    /// it. A card stored before the note replaced `relay_url` still carries
    /// that key on disk; it must not route anything, or a relay the person
    /// has since left would keep receiving their messages.
    #[test]
    fn a_card_reads_its_relay_from_the_note_and_not_from_relay_url() {
        let stored = serde_json::json!({
            "did": "did:key:z6MkExample",
            "public_key": vec![7u8; 32],
            "role": "contact",
            "admitted_by": "pairing",
            "added_at": "2026-06-24T00:00:00Z",
            "relay_url": "http://relay.they.left",
        });
        let old: Member = serde_json::from_value(stored.clone()).unwrap();
        assert!(old.reach_relays(100).is_empty(), "a bare relay_url routes nothing");
        assert!(!serde_json::to_string(&old).unwrap().contains("relay_url"));

        let mut with_note = stored;
        with_note["reach"] = serde_json::to_value(note("http://relay.they.use", 200)).unwrap();
        let card: Member = serde_json::from_value(with_note).unwrap();
        assert_eq!(card.reach_relays(100), vec!["http://relay.they.use:80"]);
    }

    /// An expired note names nowhere: the signed expiry is what bounds how long
    /// a stale note can route anyone, so a card past it fails closed.
    #[test]
    fn an_expired_note_names_no_relay() {
        let card = Member { reach: Some(note("http://relay.they.use", 200)), ..sample(Role::Contact, None) };
        assert_eq!(card.reach_relays(199), vec!["http://relay.they.use:80"]);
        assert!(card.reach_relays(200).is_empty());
        assert!(card.reach_relays(10_000).is_empty());
    }

    /// Every relay the note names is a way to reach them, in the order they
    /// prefer; an entry whose list is no list names nowhere, and the entries beside it stand.
    #[test]
    fn a_card_names_every_relay_in_the_note_in_order() {
        let mut n = note("http://relay.first:7700", 200);
        n.relays.push(RelayRef { key: None, addresses: crate::address::AddressList::written(vec![0]), admit: None });
        n.relays.push(entry("http://relay.second:7700"));
        let card = Member { reach: Some(n), ..sample(Role::Contact, None) };
        assert_eq!(card.reach_relays(100), vec!["http://relay.first:7700", "http://relay.second:7700"]);
    }

    /// A relay is reached at an address of kind 1: the first of its list, as written, is the
    /// one dialled, and an address of kind 2 or of a kind not known is passed over and kept.
    #[test]
    fn a_relay_is_dialled_at_its_first_address_of_kind_1_and_the_others_are_kept() {
        use crate::address::{Address, AddressList, Host};
        let list = AddressList::write(&[
            Address::Vault { host: Host::Name("vault.example".into()), port: 7710 },
            Address::relay_from_url("http://relay.b:7700").unwrap(),
            Address::relay_from_url("http://relay.a:7700").unwrap(),
            Address::Unknown { kind: 9, body: vec![1] },
        ])
        .unwrap();
        let mut n = note("http://unused:1", 200);
        n.relays = vec![RelayRef { key: None, addresses: list.clone(), admit: None }];
        assert_eq!(n.relays_at(100), vec!["http://relay.a:7700"]);
        assert_eq!(n.relays[0].relay_urls(), ["http://relay.a:7700", "http://relay.b:7700"]);
        assert_eq!(n.relays[0].addresses, list, "kept as written");
    }

    /// Of two entries under one relay's key, the one written later in the note is the one
    /// used, and the other is not an error.
    #[test]
    fn of_two_lists_under_one_relays_key_the_one_written_last_is_used() {
        let key = Some("ab".repeat(32));
        let mut n = note("http://relay.old:7700", 200);
        n.relays[0].key = key.clone();
        n.relays.push(entry("http://relay.other:7700"));
        n.relays.push(RelayRef { key: key.clone(), ..entry("http://relay.new:7700") });
        assert_eq!(n.relays_at(100), vec!["http://relay.other:7700", "http://relay.new:7700"]);
        // An entry under that key written later whose list is no list is refused whole, and
        // the list taken before it is still the one used.
        n.relays.push(RelayRef { key, addresses: crate::address::AddressList::written(vec![0]), admit: None });
        assert_eq!(n.relays_at(100), vec!["http://relay.other:7700", "http://relay.new:7700"]);
        assert_eq!(n.entries_at(100).len(), 2);
        // One relay's key in either case is one key: the 32 bytes it spells.
        let mut mixed = note("http://relay.old:7700", 200);
        mixed.relays[0].key = Some("AB".repeat(32));
        mixed.relays.push(RelayRef { key: Some("ab".repeat(32)), ..entry("http://relay.new:7700") });
        assert_eq!(mixed.relays_at(100), vec!["http://relay.new:7700"], "the later list under the one key");
    }
}
