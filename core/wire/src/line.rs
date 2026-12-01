// SPDX-License-Identifier: AGPL-3.0-or-later
//! The one code grammar (RFC-0084 V15, V20): the instance's line, and beside it
//! the invite.
//!
//! ```text
//! kotton-instance:relay:<its public key, 64 hex>@<its addresses>
//! kotton-instance:vault:<its public key, 64 hex>[:<the relay it stands at's key>:<that relay's addresses>]@<its own addresses>
//! kotton-invite:relay:<the relay's key>:<its invited admission key>:<its key that opens>@<the relay's addresses>
//! kotton-invite:vault:<the vault's key>:<three-spoken-words>:<its meeting relay's key>[:<that relay's key that opens>]@<that relay's addresses>
//! ```
//!
//! Every code says, in its first word, what its holder becomes: nothing (an
//! instance's *line*) or a member (an *invite*). Then the kind, the whole key,
//! what the holder becomes there, and last where it is reached — last, and never
//! compared to decide what anything is: the key is.
//!
//! **Where is a list of addresses in the one writing** (kotton-protocol, "An address says
//! its kind, and a key may have more than one"; `kotton_wire::address`), written in a
//! code as the list's bytes in hexadecimal: a relay's own addresses, of kind 1; a
//! vault's own, of kind 2; and the relay a vault's line names, by its key and its
//! list. A code whose list is no list is refused whole. A code is read and printed
//! with its list as written: nothing here sorts it, drops an address from it, or
//! writes one another way, and an address of a kind not known is kept. A line may
//! name no address (an instance that announces none); an invite always names one.
//!
//! **The line confers nothing, so it is no secret.** An instance is created for
//! its operator's public key (V18), and the key that operates it was the
//! person's before the instance existed. The line says which kind of instance
//! it is, which key to expect there, and where it says it is reached. It can be
//! printed to a journal, a log, a provider's answer, anywhere.
//!
//! **An invite is a bearer at member level** (RFC-0084, *The invite is not
//! changed here*). A relay's carries the *invited* admission key its operator's
//! rule reads, which lets the invited stand and open there, and with it the
//! relay's key that opens, which lets its holder open and nothing else, for the
//! invited to pass on (kotton-protocol, "A relay's rule tells one who stands from
//! one who opens"). A vault's carries the three words its ceremony meets under
//! (DEC-0068), the vault's key the admitting device pins, and its meeting
//! relay's key, which the admitting device holds the relay to before it dials;
//! and, when the vault holds one, that relay's key that opens, and no key that
//! stands, which the admitting device presents on the ceremony's one dial — so
//! the invite that admits a person to the vault also admits their first contact
//! at a relay whose rule is narrowed
//! (`TASK-a-first-contact-ceremony-meets-at-a-relay-whose-rule-refuses-a-stranger`).
//! The six digits stay the standing check on a vault's ceremony.
//!
//! One printer ([`Code::to_text`]) and one parser ([`Code::parse`]), held to
//! each other by the golden codes below; [`InstanceLine`] and [`InviteCode`]
//! read and print through them. The module exports the codes, their printer,
//! their parser and their prefixes, and nothing else
//! (`the_code_module_exports_the_codes_and_nothing_else`).

use crate::address::{Address, AddressList, KIND_RELAY, KIND_VAULT};
use crate::ipc::OperatedService;

/// A line's first word: the holder becomes nothing.
pub const LINE_PREFIX: &str = "kotton-instance";

/// An invite's first word: the holder becomes a member.
pub const INVITE_PREFIX: &str = "kotton-invite";

/// How many spoken words a vault's invite carries (DEC-0068, RFC-0022's code).
const WORDS: usize = 3;

/// An instance's line: its kind, where it is reached, its key, and for a vault the relay
/// it stands at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstanceLine {
    pub kind: OperatedService,
    /// Where the instance is reached, as written: a relay's addresses of kind 1, a vault's
    /// own of kind 2. `None` when the instance announces none.
    pub addresses: Option<AddressList>,
    /// The instance's public key.
    pub key: [u8; 32],
    /// The relay a vault's line names it stands at: that relay's key and its list, as
    /// written. A relay's line names none.
    pub relay: Option<([u8; 32], AddressList)>,
}

/// An invite: what an operator hands a person to make them a member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InviteCode {
    /// A relay's: stand there holding the key its rule reads for the people
    /// its operator invites, and hand on the key that opens.
    Relay {
        /// The relay's key.
        key: [u8; 32],
        /// Where the relay is reached: its list of addresses, as written.
        addresses: AddressList,
        /// The *invited* admission key, 32 bytes: it lets the invited stand and open.
        invited: [u8; 32],
        /// The relay's key that opens, 32 bytes: it lets its holder open and nothing
        /// else, and is what the invited hand on in their reach note.
        opens: [u8; 32],
    },
    /// A vault's: meet it at its relay under three words, and keep your things
    /// there.
    Vault {
        /// The vault's key, which the admitting device pins.
        key: [u8; 32],
        /// The three spoken words, lowercase, joined by `-`.
        words: String,
        /// The key of the relay the vault meets its tenant at.
        relay_key: [u8; 32],
        /// Where that relay is reached: its list of addresses, as written.
        relay_addresses: AddressList,
        /// That relay's key that opens, 32 bytes, when the vault minting the
        /// invite holds one to hand on: what the admitting device presents on the
        /// ceremony's dial. Never a key that stands. Absent when the vault holds
        /// none — a relay that reads no key, or a vault told none.
        opens: Option<[u8; 32]>,
    },
}

/// A code: a line or an invite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Code {
    Line(InstanceLine),
    Invite(InviteCode),
}

impl Code {
    /// The code as it is printed.
    pub fn to_text(&self) -> String {
        let (prefix, kind, fields, at) = match self {
            Code::Line(l) => (
                LINE_PREFIX,
                l.kind,
                std::iter::once(hex::encode(l.key))
                    .chain(l.relay.iter().flat_map(|(k, list)| [hex::encode(k), list.to_hex()]))
                    .collect(),
                l.addresses.as_ref().map(AddressList::to_hex).unwrap_or_default(),
            ),
            Code::Invite(InviteCode::Relay { key, addresses, invited, opens }) => (
                INVITE_PREFIX,
                OperatedService::Relay,
                vec![hex::encode(key), hex::encode(invited), hex::encode(opens)],
                addresses.to_hex(),
            ),
            Code::Invite(InviteCode::Vault { key, words, relay_key, relay_addresses, opens }) => (
                INVITE_PREFIX,
                OperatedService::Vault,
                [hex::encode(key), words.clone(), hex::encode(relay_key)]
                    .into_iter()
                    .chain(opens.map(hex::encode))
                    .collect::<Vec<_>>(),
                relay_addresses.to_hex(),
            ),
        };
        format!("{prefix}:{}:{}@{at}", kind.word(), fields.join(":"))
    }

    /// Read a pasted code. Whitespace around it is a paste's and is dropped.
    pub fn parse(text: &str) -> Result<Self, String> {
        let not = || {
            format!(
                "this is not a code Kotton reads — a line reads `{LINE_PREFIX}:<relay|vault>:<key>@<addresses>`, \
                 an invite `{INVITE_PREFIX}:<relay|vault>:<key>:…@<addresses>`, as it was given"
            )
        };
        let cut = |what: &str| format!("{what} is 64 hex characters — was the code cut short?");
        let text = text.trim();
        let (head, at) = text.split_once('@').ok_or_else(not)?;
        if at.chars().any(char::is_whitespace) {
            return Err(not());
        }
        let mut parts = head.split(':');
        let prefix = parts.next();
        let kind = match parts.next() {
            Some("relay") => OperatedService::Relay,
            Some("vault") => OperatedService::Vault,
            _ => return Err(not()),
        };
        let fields: Vec<&str> = parts.collect();
        match (prefix, kind, fields.as_slice()) {
            (Some(LINE_PREFIX), kind, [key, relay @ ..]) if relay.is_empty() || (kind == OperatedService::Vault && relay.len() == 2) => {
                let key = key32(key).ok_or_else(|| cut("an instance's key"))?;
                let addresses = if at.is_empty() { None } else { Some(list(at, "the instance's addresses")?) };
                let relay = match relay {
                    [relay_key, relay_list] => Some((
                        key32(relay_key).ok_or_else(|| cut("the key of the relay the vault stands at"))?,
                        list(relay_list, "the addresses of the relay the vault stands at")?,
                    )),
                    _ => None,
                };
                Ok(Code::Line(InstanceLine { kind, addresses, key, relay }))
            }
            (Some(LINE_PREFIX), ..) => Err(not()),
            (Some(INVITE_PREFIX), OperatedService::Relay, [key, invited, opens]) => {
                let key = key32(key).ok_or_else(|| cut("a relay's key"))?;
                let addresses = list(at, "the relay's addresses")?;
                let invited = key32(invited).ok_or_else(|| cut("an invite's admission key"))?;
                let opens = key32(opens).ok_or_else(|| cut("an invite's key that opens"))?;
                // The key that opens lets its holder open and never stand, so it is never the
                // invited key, which stands.
                if opens == invited {
                    return Err("this invite's key that opens is its invited key, which stands — it is not an invite \
                                Kotton reads; ask for it again"
                        .to_string());
                }
                Ok(Code::Invite(InviteCode::Relay { key, addresses, invited, opens }))
            }
            (Some(INVITE_PREFIX), OperatedService::Vault, [key, words, relay_key, opens @ ..]) if opens.len() <= 1 => {
                let key = key32(key).ok_or_else(|| cut("a vault's key"))?;
                if !spoken(words) {
                    return Err(format!(
                        "an invite's words are {WORDS} spoken words joined by `-` — was the code cut short?"
                    ));
                }
                Ok(Code::Invite(InviteCode::Vault {
                    key,
                    words: (*words).to_string(),
                    relay_key: key32(relay_key).ok_or_else(|| cut("the meeting relay's key"))?,
                    relay_addresses: list(at, "the meeting relay's addresses")?,
                    opens: match opens {
                        [opens] => Some(key32(opens).ok_or_else(|| cut("an invite's key that opens"))?),
                        _ => None,
                    },
                }))
            }
            _ => Err(not()),
        }
    }
}

/// 32 bytes as 64 hex, or `None`.
fn key32(text: &str) -> Option<[u8; 32]> {
    (text.len() == 64).then(|| hex::decode(text).ok()).flatten()?.try_into().ok()
}

/// A list of addresses as a code carries it, read and checked, and kept as written; `what`
/// names it in the refusal. A code whose list is no list is refused whole.
fn list(text: &str, what: &str) -> Result<AddressList, String> {
    let list = AddressList::from_hex(text)
        .ok_or_else(|| {
            format!(
                "{what} are written in hexadecimal of at most {} bytes, and these are not — was the code cut short?",
                crate::address::MAX_LIST_BYTES
            )
        })?;
    list.read().map_err(|e| format!("this code is refused, whole: {e}"))?;
    Ok(list)
}

/// Whether `words` is the spoken words as a code carries them: lowercase,
/// joined by `-`, and [`WORDS`] of them.
fn spoken(words: &str) -> bool {
    let parts: Vec<&str> = words.split('-').collect();
    parts.len() == WORDS && parts.iter().all(|w| !w.is_empty() && w.chars().all(|c| c.is_ascii_lowercase()))
}

/// The text of the first address of `kind` in `list`, as a line prints it; empty where it
/// holds none.
fn first_of(list: Option<&AddressList>, kind: u8) -> String {
    list.and_then(|l| l.read().ok())
        .and_then(|all| all.into_iter().find(|a| a.kind() == kind))
        .map(|a| a.text())
        .unwrap_or_default()
}

/// The kind of address an instance of `kind` is reached at: a relay at kind 1, a vault at
/// kind 2.
fn reached_at(kind: OperatedService) -> u8 {
    match kind {
        OperatedService::Relay => KIND_RELAY,
        OperatedService::Vault => KIND_VAULT,
    }
}

impl InstanceLine {
    /// The line of an instance of `kind` with key `key`, reached at the one address `at`
    /// says, as a person or a setting gives it: a relay's URL, a vault's `<host>:<port>`.
    /// Empty `at` is an instance that announces no address.
    pub fn new(kind: OperatedService, at: &str, key: [u8; 32]) -> Result<Self, String> {
        let addresses = match (at.trim(), kind) {
            ("", _) => None,
            (url, OperatedService::Relay) => Some(AddressList::of_relay_url(url)?),
            (text, OperatedService::Vault) => Some(AddressList::of_vault_text(text)?),
        };
        Ok(Self { kind, addresses, key, relay: None })
    }

    /// The text of the first address of the line of the kind its instance is reached at
    /// (kind 1 for a relay, kind 2 for a vault), as a line prints it: for a relay the URL it
    /// is dialled at. Empty where the line names none.
    pub fn hint(&self) -> String {
        first_of(self.addresses.as_ref(), reached_at(self.kind))
    }

    /// The text of every address of the line, in its order, an address of a kind not known
    /// as its kind and its length.
    pub fn texts(&self) -> Vec<String> {
        self.addresses.as_ref().and_then(|l| l.texts().ok()).unwrap_or_default()
    }

    /// The line an instance prints.
    pub fn to_text(&self) -> String {
        Code::Line(self.clone()).to_text()
    }

    /// Read a pasted line. An invite is a code, and not a line.
    pub fn parse(text: &str) -> Result<Self, String> {
        match Code::parse(text)? {
            Code::Line(line) => Ok(line),
            Code::Invite(_) => Err("this is an invite, not an instance's line: it is admitted, not enrolled".into()),
        }
    }

    /// Read a vault's line as the vault a recovery dials: its key, and the first of its
    /// addresses of kind 2 whose host is an IP address, `<ip>:<port>`. The one reading of
    /// the line the recovery card prints, for the daemon that adds and records the vault
    /// (`kotton_device::users::recover`) and for the doors that ask for it before they send
    /// anything. Refused, with what is wrong, for anything that is not a line, a relay's
    /// line, and a line that names no address a device can dial.
    pub fn vault(text: &str) -> Result<([u8; 32], std::net::SocketAddr), String> {
        let line = Self::parse(text)?;
        if line.kind != OperatedService::Vault {
            return Err("this is a relay's line; recovery asks for the line of the vault that keeps your things".into());
        }
        let all = line.addresses.as_ref().and_then(|l| l.read().ok()).unwrap_or_default();
        if all.is_empty() {
            return Err("the line names no address to reach the vault at".to_string());
        }
        let addr = all.iter().find_map(Address::vault_socket).ok_or_else(|| {
            format!(
                "the line's addresses, {}, are none of them one a device can dial: a vault is dialled at `<ip>:<port>`",
                line.texts().join(", ")
            )
        })?;
        Ok((line.key, addr))
    }

    /// Read pasted lines, each on its own, in the order given — the one parser
    /// for `enrol <line> <line>…` at the terminal and for a block pasted one
    /// line per row (`TASK-enrol-takes-the-lines-an-instance-printed-and-a-vaults-ends-on-an-offer`).
    /// A line holds no whitespace, so any run of it — a space, a row's end —
    /// is between two lines, and either way of giving them reads the same.
    /// Each is what was given and what it reads as: one that is no line is
    /// said, and the rest are read all the same.
    pub fn block(text: &str) -> Vec<(String, Result<Self, String>)> {
        text.split_whitespace().map(|given| (given.to_string(), Self::parse(given))).collect()
    }
}

impl InviteCode {
    /// The invite as it is printed and handed over.
    pub fn to_text(&self) -> String {
        Code::Invite(self.clone()).to_text()
    }

    /// Read a pasted invite. A line is a code, and not an invite.
    pub fn parse(text: &str) -> Result<Self, String> {
        match Code::parse(text)? {
            Code::Invite(invite) => Ok(invite),
            Code::Line(_) => Err("this is an instance's line, not an invite: it is enrolled, not admitted".into()),
        }
    }

    /// The URL of the first address of kind 1 of the relay the invite names, as a line
    /// prints it: where a device dials that relay. Empty where its list holds none.
    pub fn relay_hint(&self) -> String {
        match self {
            InviteCode::Relay { addresses, .. } | InviteCode::Vault { relay_addresses: addresses, .. } => {
                first_of(Some(addresses), KIND_RELAY)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RELAY: &str = "http://relay.example:7700";

    fn relay_line(at: &str, key: [u8; 32]) -> InstanceLine {
        InstanceLine::new(OperatedService::Relay, at, key).unwrap()
    }

    fn vault_line(at: &str, key: [u8; 32]) -> InstanceLine {
        InstanceLine::new(OperatedService::Vault, at, key).unwrap()
    }

    fn list(url: &str) -> AddressList {
        AddressList::of_relay_url(url).unwrap()
    }

    /// The golden line: the printer writes it, and the parser reads it back
    /// field for field, its list of addresses as hexadecimal after the `@`.
    #[test]
    fn an_instances_line_is_one_line_and_reads_back() {
        let line = relay_line(RELAY, [0xab; 32]);
        let text = line.to_text();
        assert_eq!(
            text,
            format!("kotton-instance:relay:{}@0101001100031e1472656c61792e6578616d706c65", "ab".repeat(32))
        );
        assert_eq!(InstanceLine::parse(&format!("  {text}\n")).unwrap(), line);
        assert_eq!(line.hint(), RELAY);
        let bare = InstanceLine { addresses: None, ..line };
        assert_eq!(InstanceLine::parse(&bare.to_text()).unwrap(), bare, "a line with no address");
        assert_eq!(bare.hint(), "");
    }

    /// **A vault's line names the relay it stands at by key and addresses, and its own
    /// addresses in kind 2** (kotton-protocol, "An address says its kind, and a key may have more
    /// than one"), each list as written.
    #[test]
    fn a_vaults_line_names_the_relay_it_stands_at_and_its_own_addresses_of_kind_2() {
        let line = InstanceLine { relay: Some(([0xab; 32], list(RELAY))), ..vault_line("203.0.113.9:7710", [7; 32]) };
        let text = line.to_text();
        assert_eq!(
            text,
            format!(
                "kotton-instance:vault:{}:{}:{}@{}",
                "07".repeat(32),
                "ab".repeat(32),
                list(RELAY).to_hex(),
                AddressList::of_vault_text("203.0.113.9:7710").unwrap().to_hex()
            )
        );
        assert_eq!(InstanceLine::parse(&text).unwrap(), line);
        assert_eq!(line.hint(), "203.0.113.9:7710");
        assert!(AddressList::of_vault_text("203.0.113.9:7710").unwrap().to_hex().starts_with("0102"), "kind 2");
        let relays = relay_line(RELAY, [0xab; 32]);
        let named = InstanceLine { relay: Some(([1; 32], list(RELAY))), ..relays };
        assert!(InstanceLine::parse(&named.to_text()).is_err(), "a relay's line names no relay");
    }

    /// **A code whose list is no list is refused whole**, and a code's list of an address of
    /// a kind not known is read, kept, and printed back as the same bytes.
    #[test]
    fn a_code_whose_list_is_no_list_is_refused_and_one_of_a_kind_not_known_is_kept() {
        let key = "ab".repeat(32);
        for bad in ["00", "0201000800011e14cb00710901000800011e14cb007109", "0101000800010000cb007109", "zz", "010"] {
            let text = format!("kotton-instance:relay:{key}@{bad}");
            assert!(InstanceLine::parse(&text).is_err(), "{text}");
            let invite = format!("kotton-invite:relay:{key}:{}:{}@{bad}", "01".repeat(32), "02".repeat(32));
            assert!(InviteCode::parse(&invite).is_err(), "{invite}");
        }
        let kept = "0201000800011e14cb007109090003010203";
        let line = InstanceLine::parse(&format!("kotton-instance:relay:{key}@{kept}")).unwrap();
        assert_eq!(line.to_text(), format!("kotton-instance:relay:{key}@{kept}"), "printed back as written");
        assert_eq!(line.texts(), ["http://203.0.113.9:7700", "kind 9, 3 bytes"]);
        assert_eq!(line.hint(), "http://203.0.113.9:7700");
        let upper = format!("kotton-instance:relay:{key}@{}", kept.to_ascii_uppercase());
        assert_eq!(InstanceLine::parse(&upper).unwrap(), line, "hexadecimal in either case, as a key is");
    }

    /// **One parser for lines given space-separated and one per row**
    /// (`TASK-enrol-takes-the-lines-an-instance-printed-and-a-vaults-ends-on-an-offer`,
    /// Done-when (1)): the terminal's `enrol a b` and a block pasted as `a⏎b`
    /// read as the same lines, in the same order; a word that is no line is
    /// said beside them and does not stop them; nothing given is nothing read.
    #[test]
    fn lines_given_on_one_row_or_one_per_row_read_the_same() {
        let relay = relay_line("http://203.0.113.9:7700", [5; 32]);
        let vault = vault_line("203.0.113.9:7710", [7; 32]);
        let (r, v) = (relay.to_text(), vault.to_text());
        let read = |text: &str| -> Vec<(String, Result<InstanceLine, String>)> { InstanceLine::block(text) };
        let spaced = read(&format!("{v} {r}"));
        assert_eq!(spaced, vec![(v.clone(), Ok(vault.clone())), (r.clone(), Ok(relay.clone()))]);
        assert_eq!(read(&format!("{v}\n{r}\n")), spaced, "one per row");
        assert_eq!(read(&format!("  {v}\r\n\t{r}  ")), spaced, "a paste's own whitespace");
        let with_a_word = read(&format!("kotton {v}"));
        assert_eq!(with_a_word.len(), 2);
        assert!(with_a_word[0].1.is_err() && with_a_word[0].0 == "kotton", "{with_a_word:?}");
        assert_eq!(with_a_word[1], (v.clone(), Ok(vault)));
        assert!(read(" \n ").is_empty());
    }

    /// **The golden invites, one of each kind, beside the line** — the same
    /// printer writes them and the same parser reads them back field for field
    /// (`TASK-an-invite-is-the-codes-other-clause-and-its-relay-is-offered`,
    /// Done-when (1)). A relay's carries its key, its addresses, its *invited*
    /// admission key and its key that opens; a vault's its key, its words, and its
    /// meeting relay's key and addresses.
    ///
    /// The relay's invite is held to a literal written out by hand from the grammar
    /// in the module doc, not by this printer: its key (`ab`…), the invited key (`01`…),
    /// the key that opens (`02`…), each 64 hex and `:`-joined, then `@` and the list.
    #[test]
    fn an_invite_is_the_codes_other_clause_and_reads_back() {
        let at = list(RELAY).to_hex();
        let relay = InviteCode::Relay { key: [0xab; 32], addresses: list(RELAY), invited: [0x01; 32], opens: [0x02; 32] };
        let text = relay.to_text();
        assert_eq!(
            text,
            "kotton-invite:relay:\
             abababababababababababababababababababababababababababababababab:\
             0101010101010101010101010101010101010101010101010101010101010101:\
             0202020202020202020202020202020202020202020202020202020202020202\
             @0101001100031e1472656c61792e6578616d706c65"
        );
        assert_eq!(text, format!("kotton-invite:relay:{}:{}:{}@{at}", "ab".repeat(32), "01".repeat(32), "02".repeat(32)));
        // An invite whose key that opens is its invited key is not read: that key would stand.
        let same = format!("kotton-invite:relay:{}:{}:{}@{at}", "ab".repeat(32), "01".repeat(32), "01".repeat(32));
        assert!(InviteCode::parse(&same).unwrap_err().contains("key that opens is its invited key"), "{same}");
        // An invite of the earlier form, which carried no key that opens, is not read.
        let earlier = format!("kotton-invite:relay:{}:{}@{at}", "ab".repeat(32), "01".repeat(32));
        assert!(InviteCode::parse(&earlier).is_err(), "an invite with no key that opens was read");
        assert_eq!(InviteCode::parse(&format!("  {text}\n")).unwrap(), relay);
        assert_eq!(Code::parse(&text).unwrap(), Code::Invite(relay.clone()));
        assert_eq!(relay.relay_hint(), RELAY);

        let vault = InviteCode::Vault {
            key: [0xcd; 32],
            words: "fame-cheap-unfold".into(),
            relay_key: [0xab; 32],
            relay_addresses: list(RELAY),
            opens: None,
        };
        let text = vault.to_text();
        assert_eq!(
            text,
            format!("kotton-invite:vault:{}:fame-cheap-unfold:{}@{at}", "cd".repeat(32), "ab".repeat(32))
        );
        assert_eq!(InviteCode::parse(&text).unwrap(), vault);
        assert_eq!(Code::parse(&text).unwrap(), Code::Invite(vault.clone()));

        // A vault's invite carrying its meeting relay's key that opens, after that
        // relay's key and before its addresses
        // (`TASK-a-first-contact-ceremony-meets-at-a-relay-whose-rule-refuses-a-stranger`).
        let InviteCode::Vault { key, words, relay_key, relay_addresses, .. } = vault else { unreachable!() };
        let carrying = InviteCode::Vault { key, words, relay_key, relay_addresses, opens: Some([0x01; 32]) };
        let text = carrying.to_text();
        assert_eq!(
            text,
            format!(
                "kotton-invite:vault:{}:fame-cheap-unfold:{}:{}@{at}",
                "cd".repeat(32),
                "ab".repeat(32),
                "01".repeat(32)
            )
        );
        assert_eq!(InviteCode::parse(&text).unwrap(), carrying);
        assert_eq!(Code::parse(&text).unwrap(), Code::Invite(carrying));

        // The two clauses are told apart by their first word, and each refuses
        // the other's.
        let line = relay_line(RELAY, [0xab; 32]);
        assert!(InviteCode::parse(&line.to_text()).unwrap_err().contains("enrolled, not admitted"));
        assert!(InstanceLine::parse(&text).unwrap_err().contains("admitted, not enrolled"));
    }

    #[test]
    fn a_text_that_is_not_a_line_is_refused() {
        let good = vault_line("203.0.113.9:7710", [7; 32]).to_text();
        for bad in [
            "",
            "kotton-instance:vault",
            &good.replace("kotton-instance", "kotton-invite"),
            &good.replace(":vault:", ":box:"),
            &good.replacen(&"07".repeat(32), &"07".repeat(31), 1),
            &good.replacen('@', &format!(":{}@", "01".repeat(16)), 1),
            &format!("{good} and more"),
        ] {
            assert!(InstanceLine::parse(bad).is_err(), "read {bad:?}");
        }
    }

    /// An invite cut short, with a word too few, a key too short (the invited
    /// key's and the key that opens' too), a field too many, an address with a space in it, an invite that
    /// names no address, or the old `relay#words` is no invite.
    #[test]
    fn a_text_that_is_not_an_invite_is_refused() {
        let vault = InviteCode::Vault {
            key: [7; 32],
            words: "fame-cheap-unfold".into(),
            relay_key: [8; 32],
            relay_addresses: list(RELAY),
            opens: Some([6; 32]),
        }
        .to_text();
        let relay = InviteCode::Relay { key: [7; 32], addresses: list(RELAY), invited: [9; 32], opens: [4; 32] }.to_text();
        let (head, _) = relay.split_once('@').unwrap();
        for bad in [
            "http://relay.example:7700#fame-cheap-unfold",
            &vault.replace("fame-cheap-unfold", "fame-cheap"),
            &vault.replace("fame-cheap-unfold", "Fame-Cheap-Unfold"),
            &vault.replacen(&"08".repeat(32), &"08".repeat(31), 1),
            &vault.replacen(&"06".repeat(32), &"06".repeat(31), 1),
            &vault.replacen('@', &format!(":{}@", "05".repeat(32)), 1),
            &vault.replace(":vault:", ":relay:"),
            &relay.replacen(&"09".repeat(32), &"09".repeat(31), 1),
            &relay.replacen(&"04".repeat(32), &"04".repeat(31), 1),
            &relay.replacen(&format!(":{}", "04".repeat(32)), "", 1),
            &relay.replacen('@', &format!(":{}@", "05".repeat(32)), 1),
            &relay.replace(":relay:", ":vault:"),
            &format!("{relay} and more"),
            &format!("{head}@"),
        ] {
            assert!(InviteCode::parse(bad).is_err(), "read {bad:?}");
        }
    }

    /// **A vault's line reads as the vault a recovery dials**: its key and the first of
    /// its addresses of kind 2 that is `<ip>:<port>`. A relay's line, a line with no
    /// address or only a name for one, and a line cut short are refused, each saying what
    /// is wrong.
    #[test]
    fn a_vaults_line_reads_as_the_key_and_the_address_a_recovery_dials() {
        let key = [7u8; 32];
        let (k, addr) = InstanceLine::vault(&format!("  {}\n", vault_line("203.0.113.9:7710", key).to_text()))
            .expect("a vault's line");
        assert_eq!((k, addr), (key, "203.0.113.9:7710".parse().unwrap()));
        for (bad, says) in [
            (relay_line("http://203.0.113.9:7700", key).to_text(), "relay's line"),
            (vault_line("vault.example:7710", key).to_text(), "<ip>:<port>"),
            (vault_line("", key).to_text(), "names no address"),
            (format!("kotton-instance:vault:abcd@{}", AddressList::of_vault_text("203.0.113.9:7710").unwrap().to_hex()), "cut short"),
        ] {
            let why = InstanceLine::vault(&bad).expect_err(&bad);
            assert!(why.contains(says), "`{bad}`: {why}");
        }
    }

    /// **The module exports the codes, their printer, their parser and their
    /// prefixes, and nothing else `pub`** — no secret, no seal, no lifetime, no
    /// refusal (unit 1's Done-when (1)(g), with the invite beside the line).
    /// Read from this file's own source, so an item added `pub` here fails this
    /// test until the list says it.
    #[test]
    fn the_code_module_exports_the_codes_and_nothing_else() {
        let source = include_str!("line.rs");
        let body = source.split("#[cfg(test)]").next().unwrap();
        let public: Vec<&str> = body
            .lines()
            .map(str::trim_start)
            .filter(|l| l.starts_with("pub ") || l.starts_with("pub("))
            .map(|l| {
                let mut words = l.trim_start_matches("pub ").split_whitespace();
                let first = words.next().unwrap_or("");
                let name = match first {
                    "const" | "static" | "struct" | "enum" | "fn" | "mod" | "use" | "type" | "trait" => {
                        words.next().unwrap_or("")
                    }
                    field => field,
                };
                name.split(|c: char| !(c.is_alphanumeric() || c == '_')).next().unwrap()
            })
            .collect();
        assert_eq!(
            public,
            [
                "LINE_PREFIX", "INVITE_PREFIX", "InstanceLine", "kind", "addresses", "key", "relay", "InviteCode", "Code",
                "to_text", "parse", "new", "hint", "texts", "to_text", "parse", "vault", "block", "to_text", "parse",
                "relay_hint"
            ]
        );
    }
}
