// SPDX-License-Identifier: AGPL-3.0-or-later
//! An address says its kind, and a key's addresses are a list (kotton-protocol, *A device connects
//! to
//! the relay it stands at, and to nothing else beyond its own network*: "An address says its
//! kind, and a key may have more than one").
//!
//! Every address this protocol writes for a machine to read is written one way: one byte of
//! kind, two bytes of length, most significant first, then that many bytes, which the kind
//! defines. No kind is 0. Version 1 defines two:
//!
//! - **Kind 1, a relay's, reached by a stream**: one byte, 0 where the stream is plain and 1
//!   where it is TLS; one byte for the form of the host, 1 an IPv4 address, 2 an IPv6
//!   address, 3 a name; the port, two bytes, never 0; and the host. An IPv6 address is never
//!   an IPv4-mapped one. A name is 1 to 253 bytes of labels of 1 to 63 bytes, each of `a` to
//!   `z`, the digits and `-`, neither beginning nor ending with `-`, joined by single dots,
//!   and its last label does not read as a number, so no name is the text of an IP address
//!   ([`is_name`]).
//! - **Kind 2, a vault's own, reached by QUIC**: the form of the host, the port and the host,
//!   as kind 1 has them, and no byte before them.
//!
//! An address of a kind this build does not know is passed over by its length and kept as
//! its bytes; it may have a length of zero, which kind 1 and kind 2 never have.
//!
//! A **list** is one byte, the number of addresses, 1 to 8, and then each address; each
//! address's bytes after its kind and length are at most 512; the addresses are in ascending
//! order of their bytes, kind and length included, and none is there twice. Anything else is
//! no list ([`NoList`]), and every reader checks ([`AddressList::read`]). The order says
//! nothing: it is no preference.
//!
//! **A list is kept as written.** [`AddressList`] holds the bytes it was given and nothing
//! else; reading it checks them and never changes them. Nothing here sorts a list it was
//! handed, drops an address from it, or writes an address another way: the one place a list
//! is put in order is [`AddressList::write`], which makes a list from addresses this build
//! itself is writing.
//!
//! ## Choices this module makes, with the default taken
//!
//! kotton-protocol leaves these to the reference, and each is kept here until kotton-protocol holds
//! golden encodings of its own. The committed vectors are `core/wire/vectors/address-v1.txt`,
//! held by `kotton_wire`'s tests.
//!
//! - **Where the encoding lives.** Here, in `kotton-schemas`, because a reach note's entry is
//!   a schema of this crate and holds a list; `kotton_wire::address` is this module, and the
//!   vectors are `core/wire`'s.
//! - **A list inside a text code** (a relay's line, a vault's line, an invite): its bytes as
//!   hexadecimal ([`AddressList::to_hex`], lower case; read in either case, as a code's keys
//!   are). Inside a reach note kept as JSON, the same hexadecimal, under `addresses`.
//! - **The text a line prints for a person** (the CLI's to fix): kind 1 as `http://<host>:<port>`
//!   or `https://<host>:<port>`, kind 2 as `<host>:<port>`, an IPv6 host in brackets, and an
//!   address of a kind not known as `kind <k>, <n> bytes` ([`Address::text`]). The text of a
//!   kind-1 address is also the URL a device dials it at.
//! - **An address typed by a person** ([`Address::relay_from_url`], [`Address::vault_from_text`])
//!   is written in the one writing: a name in lower case, an IPv4-mapped IPv6 address as the
//!   IPv4 address it spells, and a URL with no port at 80 for `http` and 443 for `https`. A URL
//!   with a path other than `/`, a query, a fragment or a user is refused: a kind-1 address has
//!   none of them.
//! - **A list this build writes** is sorted and an address given twice is written once
//!   ([`AddressList::write`]).
//! - **An IPv6 address with a zone** is no address: a zone is the recording machine's own.
//!   Where a vault's line is written from addresses a device recorded, one with a zone is
//!   passed over for the next.
//! - **Two lists under one relay's key in one reach note**: the entry written later in the
//!   note is the one used, and an entry that is no list shadows none
//!   (`ReachNote::entries_at`).
//! - **Which address `contact pair` shows**: the first of kind 1 in the list, the first a
//!   device reaches a relay at, or the one `--relay <address>` names, which must be one of
//!   those; a list with none of kind 1 is said by name. The flag is `contact pair --relay
//!   <address>`, the same flag and the same value as `contact join --relay`, as kotton-protocol's
//!   command line names it.
//! - **A note's entry holds at most [`MAX_LIST_BYTES`]**, the longest bytes a list can be. A
//!   longer one makes the note no note: it does not verify, and is neither kept nor handed on;
//!   its text is not decoded. Within that length an entry that is no list is refused on its
//!   own, and the note verifies and is handed on as written. A code whose list is longer is
//!   refused whole, as one that is no list is.
//! - **A name's last label does not read as a number**, so no name is the text of an IP
//!   address: neither all digits nor `0x` followed by hexadecimal digits or by nothing.
//! - **A port typed by a person is digits only.**
//! - **A reach note held from an earlier build**, whose entries carry no list, reads as one
//!   whose entries are no list: it routes nowhere until the person's next note arrives.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

/// The kind of a relay's address, reached by a stream.
pub const KIND_RELAY: u8 = 1;
/// The kind of a vault's own address, reached by QUIC.
pub const KIND_VAULT: u8 = 2;
/// The most addresses a list holds.
pub const MAX_ADDRESSES: usize = 8;
/// The most bytes an address holds after its kind and its length.
pub const MAX_BODY: usize = 512;
/// The longest a list can be: its count, then eight addresses at their longest.
pub const MAX_LIST_BYTES: usize = 1 + MAX_ADDRESSES * (3 + MAX_BODY);

const FORM_V4: u8 = 1;
const FORM_V6: u8 = 2;
const FORM_NAME: u8 = 3;

/// The host of a kind-1 or kind-2 address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Host {
    V4(Ipv4Addr),
    V6(Ipv6Addr),
    /// A name, as [`is_name`] holds it.
    Name(String),
}

impl Host {
    fn form(&self) -> u8 {
        match self {
            Host::V4(_) => FORM_V4,
            Host::V6(_) => FORM_V6,
            Host::Name(_) => FORM_NAME,
        }
    }

    fn bytes(&self) -> Vec<u8> {
        match self {
            Host::V4(a) => a.octets().to_vec(),
            Host::V6(a) => a.octets().to_vec(),
            Host::Name(n) => n.as_bytes().to_vec(),
        }
    }

    /// The host as a URL or a `host:port` writes it: an IPv6 address in brackets.
    fn text(&self) -> String {
        match self {
            Host::V4(a) => a.to_string(),
            Host::V6(a) => format!("[{a}]"),
            Host::Name(n) => n.clone(),
        }
    }

    /// A host as a person typed it, in the one writing: an IPv4 or bracketed IPv6 address, or
    /// a name, in lower case. An IPv4-mapped IPv6 address is the IPv4 address it spells.
    fn typed(text: &str) -> Result<Self, String> {
        if let Some(inner) = text.strip_prefix('[').and_then(|t| t.strip_suffix(']')) {
            let v6: Ipv6Addr = inner.parse().map_err(|_| format!("`{text}` is not an IPv6 address"))?;
            return Ok(match v6.to_ipv4_mapped() {
                Some(v4) => Host::V4(v4),
                None => Host::V6(v6),
            });
        }
        if let Ok(v4) = text.parse::<Ipv4Addr>() {
            return Ok(Host::V4(v4));
        }
        let name = text.to_ascii_lowercase();
        if is_name(&name) {
            Ok(Host::Name(name))
        } else {
            Err(format!(
                "`{text}` is not a host an address can name: an IPv4 address, an IPv6 address in brackets, or a \
                 name of the letters a to z, the digits, `-` and `.`, whose last label does not read as a number"
            ))
        }
    }
}

/// Whether `name` is a name a kind-1 or kind-2 address may hold, as kotton-protocol fixes it: 1 to
/// 253 bytes; labels of 1 to 63 bytes, each of `a` to `z`, the digits and `-`, neither
/// beginning nor ending with `-`, joined by single dots, with no dot first or last; and the
/// last label does not read as a number, so no name is the text of an IP address: it is not
/// all digits, and not `0x` followed by hexadecimal digits or by nothing.
pub fn is_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = name.split('.').collect();
    let label_ok = |l: &&str| {
        !l.is_empty()
            && l.len() <= 63
            && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !l.starts_with('-')
            && !l.ends_with('-')
    };
    let reads_as_a_number = |l: &str| {
        l.bytes().all(|b| b.is_ascii_digit())
            || l.strip_prefix("0x").or_else(|| l.strip_prefix("0X")).is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
    };
    labels.iter().all(label_ok) && !labels.last().is_some_and(|l| reads_as_a_number(l))
}

/// One address, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Address {
    /// Kind 1: a relay's, reached by a stream, plain or under TLS.
    Relay { tls: bool, host: Host, port: u16 },
    /// Kind 2: a vault's own, reached by QUIC.
    Vault { host: Host, port: u16 },
    /// A kind this build does not know: passed over by its length, and kept as its bytes.
    Unknown { kind: u8, body: Vec<u8> },
}

impl Address {
    /// The address's kind byte.
    pub fn kind(&self) -> u8 {
        match self {
            Address::Relay { .. } => KIND_RELAY,
            Address::Vault { .. } => KIND_VAULT,
            Address::Unknown { kind, .. } => *kind,
        }
    }

    fn body(&self) -> Vec<u8> {
        match self {
            Address::Relay { tls, host, port } => {
                let mut b = vec![u8::from(*tls), host.form()];
                b.extend_from_slice(&port.to_be_bytes());
                b.extend(host.bytes());
                b
            }
            Address::Vault { host, port } => {
                let mut b = vec![host.form()];
                b.extend_from_slice(&port.to_be_bytes());
                b.extend(host.bytes());
                b
            }
            Address::Unknown { body, .. } => body.clone(),
        }
    }

    /// The address as it is written: its kind, its length, its bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let body = self.body();
        let mut out = vec![self.kind()];
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        out.extend(body);
        out
    }

    /// The text a line prints for a person: `http://<host>:<port>` or `https://<host>:<port>`
    /// for kind 1, `<host>:<port>` for kind 2, and `kind <k>, <n> bytes` for a kind not known.
    pub fn text(&self) -> String {
        match self {
            Address::Relay { tls, host, port } => {
                format!("{}://{}:{port}", if *tls { "https" } else { "http" }, host.text())
            }
            Address::Vault { host, port } => format!("{}:{port}", host.text()),
            Address::Unknown { kind, body } => format!("kind {kind}, {} bytes", body.len()),
        }
    }

    /// A relay's address from the URL a person typed, `http://<host>[:<port>][/]` or
    /// `https://…`, in the one writing (this module's doc says how).
    pub fn relay_from_url(url: &str) -> Result<Self, String> {
        let url = url.trim();
        let (tls, rest) = if let Some(rest) = url.strip_prefix("https://") {
            (true, rest)
        } else if let Some(rest) = url.strip_prefix("http://") {
            (false, rest)
        } else {
            return Err(format!("`{url}` is not a relay's address: it reads `http://<host>:<port>` or `https://…`"));
        };
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        if rest.contains(['/', '?', '#', '@']) {
            return Err(format!(
                "`{url}` is not a relay's address: a relay is reached at a host and a port, with no path, query or user"
            ));
        }
        let (host, port) = split_port(rest, if tls { 443 } else { 80 }).map_err(|why| format!("`{url}`: {why}"))?;
        Ok(Address::Relay { tls, host: Host::typed(host).map_err(|why| format!("`{url}`: {why}"))?, port })
    }

    /// A vault's own address from the `<host>:<port>` a person typed, in the one writing.
    pub fn vault_from_text(text: &str) -> Result<Self, String> {
        let text = text.trim();
        let (host, port) = split_port_required(text).map_err(|why| format!("`{text}`: {why}"))?;
        Ok(Address::Vault { host: Host::typed(host).map_err(|why| format!("`{text}`: {why}"))?, port })
    }

    /// The `<ip>:<port>` a kind-2 address with an IP host is dialled at; `None` for any other
    /// address, a kind-2 address that names its host included.
    pub fn vault_socket(&self) -> Option<std::net::SocketAddr> {
        match self {
            Address::Vault { host: Host::V4(a), port } => Some(std::net::SocketAddr::from((*a, *port))),
            Address::Vault { host: Host::V6(a), port } => Some(std::net::SocketAddr::from((*a, *port))),
            _ => None,
        }
    }
}

fn split_port(rest: &str, default: u16) -> Result<(&str, u16), String> {
    let bracketed = "an IPv6 host is written in brackets, `[<address>]:<port>`";
    if rest.starts_with('[') {
        match rest.find(']') {
            Some(i) if i + 1 == rest.len() => Ok((rest, default)),
            Some(i) if rest[i + 1..].starts_with(':') => split_port_required(rest),
            _ => Err(bracketed.into()),
        }
    } else {
        match rest.matches(':').count() {
            0 => Ok((rest, default)),
            1 => split_port_required(rest),
            _ => Err(bracketed.into()),
        }
    }
}

fn split_port_required(text: &str) -> Result<(&str, u16), String> {
    let i = text.rfind(':').ok_or("an address reads `<host>:<port>`")?;
    let (host, port) = (&text[..i], &text[i + 1..]);
    if host.contains(':') && !(host.starts_with('[') && host.ends_with(']')) {
        return Err("an IPv6 host is written in brackets, `[<address>]:<port>`".into());
    }
    // Digits only: a sign or a space is no part of a port.
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("`{port}` is not a port"));
    }
    let port: u16 = port.parse().map_err(|_| format!("`{port}` is not a port"))?;
    if port == 0 {
        return Err("a port is never 0".into());
    }
    Ok((host, port))
}

/// Why bytes are no list. Each reader refuses the entry or the line that holds one, whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoList {
    /// No bytes at all: not even a count.
    Nothing,
    /// A count of no address.
    NoAddress,
    /// A count above [`MAX_ADDRESSES`].
    TooMany(u8),
    /// An address whose kind is 0.
    KindZero,
    /// An address whose bytes after its kind and length are more than [`MAX_BODY`].
    TooLong(usize),
    /// A length that runs past the end of the bytes.
    PastTheEnd,
    /// Bytes after the last address the count names.
    Trailing,
    /// Addresses not in ascending order of their bytes.
    OutOfOrder,
    /// An address written twice.
    Repeat,
    /// An address of kind 1 or kind 2 not written as its kind has it, saying how.
    NotWritten { kind: u8, why: &'static str },
}

impl fmt::Display for NoList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NoList::Nothing => f.write_str("the list of addresses is empty, with not even a count"),
            NoList::NoAddress => f.write_str("the list holds no address"),
            NoList::TooMany(n) => write!(f, "the list holds {n} addresses, and a list holds at most {MAX_ADDRESSES}"),
            NoList::KindZero => f.write_str("the list holds an address of kind 0, which no address is"),
            NoList::TooLong(n) => write!(f, "the list holds an address of {n} bytes, and an address is at most {MAX_BODY}"),
            NoList::PastTheEnd => f.write_str("a length in the list runs past its end"),
            NoList::Trailing => f.write_str("the list has bytes after the last address it counts"),
            NoList::OutOfOrder => f.write_str("the list's addresses are not in ascending order of their bytes"),
            NoList::Repeat => f.write_str("the list holds one address twice"),
            NoList::NotWritten { kind, why } => write!(f, "the list holds an address of kind {kind} that {why}"),
        }
    }
}

impl std::error::Error for NoList {}

/// Read one address of kind 1 or 2 from its body; any other kind is kept as its bytes.
fn read_address(kind: u8, body: &[u8]) -> Result<Address, NoList> {
    let not = |why| NoList::NotWritten { kind, why };
    let (tls, rest) = match kind {
        KIND_RELAY => match body.split_first() {
            Some((0, rest)) => (false, rest),
            Some((1, rest)) => (true, rest),
            Some(_) => return Err(not("says neither plain nor TLS")),
            None => return Err(not("has no bytes")),
        },
        KIND_VAULT => (false, body),
        _ => return Ok(Address::Unknown { kind, body: body.to_vec() }),
    };
    let [form, p0, p1, host @ ..] = rest else {
        return Err(not("is too short for its form and its port"));
    };
    let port = u16::from_be_bytes([*p0, *p1]);
    if port == 0 {
        return Err(not("has a port of 0"));
    }
    let host = match *form {
        FORM_V4 => Host::V4(<[u8; 4]>::try_from(host).map_err(|_| not("says IPv4 and is not 4 bytes of host"))?.into()),
        FORM_V6 => {
            let a: Ipv6Addr =
                <[u8; 16]>::try_from(host).map_err(|_| not("says IPv6 and is not 16 bytes of host"))?.into();
            if a.to_ipv4_mapped().is_some() {
                return Err(not("is an IPv4-mapped IPv6 address, a second spelling of an IPv4 address"));
            }
            Host::V6(a)
        }
        FORM_NAME => {
            let name = std::str::from_utf8(host).ok().filter(|n| is_name(n)).ok_or(not("names a host outside the alphabet"))?;
            Host::Name(name.to_string())
        }
        _ => return Err(not("says a form of host that is none")),
    };
    Ok(match kind {
        KIND_RELAY => Address::Relay { tls, host, port },
        _ => Address::Vault { host, port },
    })
}

/// A list of addresses, **as written**: the bytes it was given, and nothing else. Reading it
/// checks them ([`AddressList::read`]) and never changes them; the bytes go on as they came.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct AddressList(Vec<u8>);

impl AddressList {
    /// A list as it was written, unchecked: kept and handed on as these bytes.
    pub fn written(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Write a list of `addresses` in the one writing: in ascending order of their bytes,
    /// each once. Refused where there are none or more than [`MAX_ADDRESSES`], or where one
    /// is not an address a list may hold.
    pub fn write(addresses: &[Address]) -> Result<Self, NoList> {
        let mut each: Vec<Vec<u8>> = addresses.iter().map(Address::to_bytes).collect();
        each.sort();
        each.dedup();
        let count = u8::try_from(each.len()).map_err(|_| NoList::TooMany(u8::MAX))?;
        let mut out = vec![count];
        each.into_iter().for_each(|a| out.extend(a));
        let list = Self(out);
        list.read()?;
        Ok(list)
    }

    /// The list as it was written.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Whether nothing was written at all.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Read the list, checking it as kotton-protocol says every reader checks: a count of 1 to 8,
    /// each address within its bound and of a kind that is not 0, no length past the end and
    /// nothing after the last, in ascending order with no repeat, and each address of kind 1
    /// or 2 written as its kind has it. An address of a kind not known is passed over by its
    /// length and given back as its bytes.
    pub fn read(&self) -> Result<Vec<Address>, NoList> {
        let (&count, mut rest) = self.0.split_first().ok_or(NoList::Nothing)?;
        if count == 0 {
            return Err(NoList::NoAddress);
        }
        if usize::from(count) > MAX_ADDRESSES {
            return Err(NoList::TooMany(count));
        }
        let mut raw: Vec<&[u8]> = Vec::with_capacity(count.into());
        for _ in 0..count {
            let [kind, l0, l1, after @ ..] = rest else {
                return Err(NoList::PastTheEnd);
            };
            if *kind == 0 {
                return Err(NoList::KindZero);
            }
            let len = usize::from(u16::from_be_bytes([*l0, *l1]));
            if len > MAX_BODY {
                return Err(NoList::TooLong(len));
            }
            if after.len() < len {
                return Err(NoList::PastTheEnd);
            }
            let whole = &rest[..3 + len];
            if let Some(before) = raw.last() {
                match (*before).cmp(whole) {
                    std::cmp::Ordering::Less => {}
                    std::cmp::Ordering::Equal => return Err(NoList::Repeat),
                    std::cmp::Ordering::Greater => return Err(NoList::OutOfOrder),
                }
            }
            raw.push(whole);
            rest = &after[len..];
        }
        if !rest.is_empty() {
            return Err(NoList::Trailing);
        }
        raw.into_iter().map(|a| read_address(a[0], &a[3..])).collect()
    }

    /// The URL each relay's address of the list is dialled at, in the list's order: each
    /// address of kind 1. Every other address is passed over and kept.
    pub fn relay_urls(&self) -> Result<Vec<String>, NoList> {
        Ok(self.read()?.iter().filter(|a| a.kind() == KIND_RELAY).map(Address::text).collect())
    }

    /// The text a line prints for each address of the list, in its order ([`Address::text`]).
    pub fn texts(&self) -> Result<Vec<String>, NoList> {
        Ok(self.read()?.iter().map(Address::text).collect())
    }

    /// A list of the one relay's address `url` is, as a person typed it.
    pub fn of_relay_url(url: &str) -> Result<Self, String> {
        Self::write(&[Address::relay_from_url(url)?]).map_err(|e| e.to_string())
    }

    /// A list of the one vault's address `text` is, `<host>:<port>` as a person typed it.
    pub fn of_vault_text(text: &str) -> Result<Self, String> {
        Self::write(&[Address::vault_from_text(text)?]).map_err(|e| e.to_string())
    }

    /// The list's bytes as hexadecimal, in lower case: how a text code carries it.
    pub fn to_hex(&self) -> String {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        self.0.iter().flat_map(|b| [DIGITS[usize::from(b >> 4)] as char, DIGITS[usize::from(b & 15)] as char]).collect()
    }

    /// The bytes `text` spells in hexadecimal, either case, as written and unchecked; `None`
    /// where it is not hexadecimal, or where it spells more than [`MAX_LIST_BYTES`], the
    /// longest a list can be. The length is read before anything is decoded.
    pub fn from_hex(text: &str) -> Option<Self> {
        let digit = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
        let t = text.as_bytes();
        if !t.len().is_multiple_of(2) || t.len() > 2 * MAX_LIST_BYTES {
            return None;
        }
        t.chunks(2).map(|p| Some(digit(p[0])? << 4 | digit(p[1])?)).collect::<Option<Vec<u8>>>().map(Self)
    }
}

impl fmt::Debug for AddressList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AddressList({})", self.to_hex())
    }
}

/// As its hexadecimal: written as it is held, and read as it was written, unchecked, so a note
/// that carries a list another build wrote is kept and handed on as those bytes. Bytes longer
/// than [`MAX_LIST_BYTES`] are not read: what holds them is refused whole.
impl Serialize for AddressList {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for AddressList {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        Self::from_hex(&text).ok_or_else(|| {
            serde::de::Error::custom(format!(
                "a list of addresses is hexadecimal of at most {MAX_LIST_BYTES} bytes, the longest a list can be"
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn relay(name: &str, port: u16) -> Address {
        Address::Relay { tls: false, host: Host::Name(name.into()), port }
    }

    #[test]
    fn a_list_is_read_back_as_the_addresses_it_was_written_from_and_its_bytes_are_kept() {
        let a = relay("relay.example", 7700);
        let b = Address::Vault { host: Host::V4(Ipv4Addr::new(203, 0, 113, 9)), port: 7710 };
        let list = AddressList::write(&[b.clone(), a.clone()]).unwrap();
        assert_eq!(list.read().unwrap(), vec![a, b], "in ascending order of their bytes");
        let again = AddressList::written(list.as_bytes().to_vec());
        assert_eq!(again, list);
        assert_eq!(AddressList::from_hex(&list.to_hex()).unwrap(), list);
        assert_eq!(AddressList::from_hex(&list.to_hex().to_ascii_uppercase()).unwrap(), list);
    }

    #[test]
    fn a_list_written_by_this_build_writes_an_address_given_twice_once() {
        let a = relay("relay.example", 7700);
        let list = AddressList::write(&[a.clone(), a.clone()]).unwrap();
        assert_eq!(list.read().unwrap(), vec![a]);
        assert_eq!(AddressList::write(&[]), Err(NoList::NoAddress));
        let nine: Vec<Address> = (1..=9).map(|p| relay("relay.example", p)).collect();
        assert_eq!(AddressList::write(&nine), Err(NoList::TooMany(9)));
    }

    #[test]
    fn a_relays_url_as_typed_is_written_in_the_one_writing() {
        let read = |u: &str| Address::relay_from_url(u).map(|a| a.text());
        assert_eq!(read("http://Relay.Example:7700/").unwrap(), "http://relay.example:7700");
        assert_eq!(read("https://relay.example").unwrap(), "https://relay.example:443");
        assert_eq!(read("http://relay.example").unwrap(), "http://relay.example:80");
        assert_eq!(read("http://127.0.0.1:7700").unwrap(), "http://127.0.0.1:7700");
        assert_eq!(read("http://[2001:db8::1]:7700").unwrap(), "http://[2001:db8::1]:7700");
        assert_eq!(read("http://[2001:db8::1]").unwrap(), "http://[2001:db8::1]:80");
        assert_eq!(read("http://[::ffff:192.0.2.1]:7700").unwrap(), "http://192.0.2.1:7700", "mapped is IPv4");
        for bad in [
            "relay.example:7700",
            "ftp://relay.example",
            "http://relay.example:0",
            "http://relay.example:7700/path",
            "http://relay.example:7700?q",
            "http://user@relay.example",
            "http://relay_example:7700",
            "http://relay.123:7700",
            "http://2001:db8::1:7700",
            "http://relay.example:+80",
            "http://relay.example: 80",
            "http://relay.example:",
            "http://",
        ] {
            assert!(Address::relay_from_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_vaults_address_as_typed_is_written_in_the_one_writing() {
        assert_eq!(Address::vault_from_text("203.0.113.9:7710").unwrap().text(), "203.0.113.9:7710");
        assert_eq!(Address::vault_from_text("[2001:db8::2]:7710").unwrap().text(), "[2001:db8::2]:7710");
        assert_eq!(Address::vault_from_text("Vault.Example:7710").unwrap().text(), "vault.example:7710");
        for bad in ["203.0.113.9", "203.0.113.9:0", "2001:db8::2:7710", ":7710", "vault.example:port", "203.0.113.9:+7710"] {
            assert!(Address::vault_from_text(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_name_is_held_to_the_alphabet_the_rfc_fixes() {
        for good in ["a", "relay.example", "a-b.c0", "xn--bcher-kva.example", "relay.0xg", "relay.x0", &"a".repeat(63)] {
            assert!(is_name(good), "{good}");
        }
        let long = ["a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(61)].join(".");
        assert_eq!(long.len(), 253);
        assert!(is_name(&long));
        for bad in [
            "",
            "Relay.example",
            "relay_example",
            "-relay.example",
            "relay-.example",
            "relay..example",
            ".relay",
            "relay.",
            "192.0.2.1",
            "relay.42",
            "relay.0x1f",
            "relay.0x",
            "0x7f000001",
            "1.2.3.0x4",
            "bücher.example",
            &"a".repeat(64),
            &format!("{long}a"),
        ] {
            assert!(!is_name(bad), "{bad}");
        }
    }
}
