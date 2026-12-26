// SPDX-License-Identifier: AGPL-3.0-or-later
//! The device's store: one file of Kotton's that keeps what is the device's and
//! no person's, in format 1.
//!
//! Two decisions shape it. *Kotton keeps no secret in an operating system's store*: the
//! device's own keys are kept in a file of Kotton's under the base directory,
//! on every install and every platform, and nothing of the device's waits in a
//! store a platform's account opens. *A device's store can be released by its
//! keeper's other device*: so the first format is an envelope with room, a
//! header in the clear and a body sealed under a key made from every part the
//! header lists, with the whole header bound to the body and one opaque field,
//! `ask`, for what reads before the store opens.
//!
//! # Format 1
//!
//! The file is `system/device-store` under the base directory, beside a lock,
//! `system/device-store.lock`, that is empty and means nothing but its lock.
//! In order:
//!
//! | Bytes | What |
//! | --- | --- |
//! | 20 | the ASCII text `kotton-device-store` and a newline |
//! | 4 | the header's length, unsigned, big-endian; at most 262 144 |
//! | that many | the header: one JSON object, UTF-8 |
//! | 24 | a nonce, from the system's randomness, new at every write |
//! | the rest | the body, sealed with XChaCha20-Poly1305 |
//!
//! **The header** has exactly three fields, and a field it does not name is
//! refused:
//!
//! - `format`: the number `1`. A number above it is *newer*, said with the
//!   number found; any other number, or none, is refused saying what was found
//!   and that this build reads format 1. The file is left as it is.
//! - `parts`: a list of at least one `{kind, id, data}`. `kind` is 1 to 32
//!   lowercase ASCII letters (`a` to `z`), and a kind outside that rule is
//!   *unreadable*, not *closed*; `id` is 16 bytes from the system's randomness
//!   as lowercase hex, unique in the list, and never leaves the device; `data`
//!   is base64url without padding and may be empty, except that a `file`
//!   part's is exactly 32 bytes, and any other length is *unreadable*.
//! - `ask`: base64url without padding, at most 65 536 bytes decoded. Always
//!   present, and written empty: no call of this build fills it, a non-empty one
//!   is carried byte for byte, and nothing is taken from it.
//!
//! **The parts.** Each part yields 32 secret bytes. A `file` part's `data` is
//! those bytes; it is the only kind this build opens and the only kind it
//! makes. `tpm`, `passphrase` and `release` are named and not opened here, and
//! a store that lists one, or a kind never named, is *closed*, said by the
//! kind's name. A part is never skipped and never read as empty, and a closed
//! store is never written or made over.
//!
//! **The store key** is HKDF-SHA256 with no salt and the info
//! `kotton:device-store:key:v1`, over the parts in the header's order, each as
//! one byte of the kind's length, the kind, the 16 bytes of `id` and the 32
//! secret bytes. Nothing of the machine is an input: no name, no identifier, no
//! serial. Where the only part is `file`, the file alone opens the store.
//!
//! **The seal.** The associated data is every byte of the file before the
//! nonce, exactly as it is in the file. A write writes those bytes back as it
//! read them, so the header, `ask` included, is carried byte for byte and never
//! encoded again; the part list is written once, by the making.
//!
//! **The body**, opened, is four bytes of length, unsigned, big-endian, then
//! that many bytes of one JSON object of name to string value. Bytes after it
//! are ignored by a reader of format 1 and written by nobody yet; a write does
//! not carry them. No entry is in the clear.
//!
//! # The store
//!
//! [`DeviceStore`] holds only its path, as [`super::FileSecrets`] does, so
//! several processes may hold it at once: a read reads the file and takes no
//! lock; a write takes the lock, reads the file again, applies one change,
//! writes beside and renames over, and syncs the directory. It reads and
//! writes only a name on the device's list
//! ([`kdf_labels::is_the_devices`]), and a write carries every entry it found,
//! on the list or not, so a store a later Kotton wrote to is not thinned by an
//! earlier one.
//!
//! [`DeviceStore::open`] answers one of five: *open*; *absent*, where no file is
//! and nothing is made, not the directory and not the lock; *closed*, with the
//! kinds it could not open; *newer*, with the number; *unreadable*, with where
//! and what kind of break and nothing of what is there. A seal that does not
//! open under the key its parts make is unreadable. None of them is ever
//! answered by making a key: [`DeviceStore::make`] is a call of its own, and it
//! refuses where any file is at the path.
//!
//! [`super::how_it_is_kept`] reads, with no key, how a store is kept: the kinds of its
//! parts, whether something reads before it opens, and on Unix whether anyone
//! but its owner may read it. It derives nothing and opens nothing.
//!
//! A process of the device reaches the store by one call, [`the_devices_store`],
//! which opens it, or makes it where the install holds nothing a store was
//! made for, and refuses otherwise; custody is built over it
//! (`doors.rs`). The file is made
//! owner-only at creation, each write's file new: `0600` on Unix; on Windows
//! an access list of one entry, for the account the process runs as, and that
//! account as owner. The lock is made so too.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use kotton_common::crypto::kdf_labels;
use kotton_sys::secret::{SecretsError, SecretsResult, SecretsStore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

/// The format this build reads and writes.
pub const FORMAT: u64 = 1;

/// The kind of part this build opens and makes.
pub const FILE_KIND: &str = "file";

/// Kinds that are named and not opened by this build: a store that lists one is
/// closed, said by the kind's name.
pub const NAMED_NOT_OPENED: [&str; 3] = ["tpm", "passphrase", "release"];

const TEXT_LINE: &[u8; 20] = b"kotton-device-store\n";
const HEADER_MAX: usize = 262_144;
const ASK_MAX: usize = 65_536;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const ID_LEN: usize = 16;
const SECRET_LEN: usize = 32;
const KIND_MAX: usize = 32;
const KEY_INFO: &[u8] = b"kotton:device-store:key:v1";

/// Where in the file a store that does not read broke.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum At {
    /// The file itself could not be read.
    File,
    /// The 20 bytes of text it begins with.
    TextLine,
    /// The four bytes of the header's length.
    HeaderLength,
    /// The header.
    Header,
    /// The nonce and the sealed body after the header.
    Nonce,
    /// The seal: the body does not open under the key the parts make.
    Seal,
    /// The opened body.
    Body,
}

impl std::fmt::Display for At {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::File => "the file",
            Self::TextLine => "the text line it begins with",
            Self::HeaderLength => "the header's length",
            Self::Header => "the header",
            Self::Nonce => "the nonce",
            Self::Seal => "the seal",
            Self::Body => "the opened body",
        })
    }
}

/// Why the device's store answered something other than an entry or a write.
///
/// Its text names the file, where and what kind of break; never a byte of a
/// part's `data`, an entry or `ask`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceStoreError {
    /// No file is at the path. Nothing was made.
    Absent { path: PathBuf },
    /// The store lists parts of kinds this build does not open, in order.
    Closed { path: PathBuf, kinds: Vec<String> },
    /// A later Kotton wrote it: its format number is above this build's.
    Newer { path: PathBuf, found: u64 },
    /// The file does not read as a store: where it broke and what kind of break.
    Unreadable { path: PathBuf, at: At, what: String },
    /// The name is not on the device's list.
    NotTheDevices,
    /// The making found a file at the path, and left it as it was.
    AlreadyThere { path: PathBuf },
    /// A write could not be made: it failed before the rename, and the store is
    /// as it was, or after it, where the directory could not be synced, and
    /// the store may hold the write.
    Write { path: PathBuf, what: String },
    /// No store is at the path and the install holds what a store was made
    /// for (`held`): it was made before the device's store, or its store is
    /// gone. Nothing was moved and nothing was made ([`the_devices_store`]).
    MadeBeforeThis { path: PathBuf, held: Held },
    /// No store is at the path, and what the install holds could not be read,
    /// so nothing was made: what does not read is never nothing
    /// ([`the_devices_store`]). `what` names the file relatively.
    WhoIsHereUnread { path: PathBuf, what: String },
}

impl std::fmt::Display for DeviceStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Absent { path } => write!(f, "the device's store {} is not there; nothing was made", path.display()),
            Self::Closed { path, kinds } => {
                let said: Vec<String> = kinds
                    .iter()
                    .map(|kind| {
                        if NAMED_NOT_OPENED.contains(&kind.as_str()) {
                            format!("{kind} (named, and not opened by this build)")
                        } else {
                            format!("{kind} (a kind this build does not know)")
                        }
                    })
                    .collect();
                write!(
                    f,
                    "the device's store {} is closed: it is kept by {}, which this build does not open; it was \
                     left as it is",
                    path.display(),
                    said.join(", ")
                )
            }
            Self::Newer { path, found } => write!(
                f,
                "the device's store {} is format {found}, written by a later Kotton; this build reads format {FORMAT}, \
                 and the file was left as it is",
                path.display()
            ),
            Self::Unreadable { path, at, what } => write!(
                f,
                "the device's store {} does not read: at {at}, {what}; nothing was taken from it and nothing was \
                 written over it",
                path.display()
            ),
            Self::NotTheDevices => {
                f.write_str("not a name on the device's list; the device's store keeps the device's own entries alone")
            }
            Self::AlreadyThere { path } => write!(
                f,
                "a file is already at {}, so no store was made; it was left as it is",
                path.display()
            ),
            Self::Write { path, what } => write!(f, "the device's store {} was not written: {what}", path.display()),
            Self::MadeBeforeThis { path, held } => write!(
                f,
                "this install holds {held} and no device's store at {}: it was made before the device's store, \
                 or its store is gone. Nothing was moved and nothing was made. {AN_EARLIER_INSTALLS_WAYS_ON}",
                path.display()
            ),
            Self::WhoIsHereUnread { path, what } => write!(
                f,
                "the device's store {} is not there, and what this install holds could not be read ({what}), so \
                 nothing was made. {UNREAD_WAYS_ON}",
                path.display()
            ),
        }
    }
}

impl std::error::Error for DeviceStoreError {}

impl From<DeviceStoreError> for SecretsError {
    fn from(e: DeviceStoreError) -> Self {
        SecretsError::Storage(e.to_string())
    }
}

/// How a device's store is kept, read with no key ([`DeviceStore::how_it_is_kept`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HowKept {
    /// No file is at the path.
    Absent,
    /// The file does not read as a store: where and what kind of break.
    Unreadable { at: At, what: String },
    /// A later Kotton wrote it.
    Newer { found: u64 },
    /// A store of format 1.
    Kept {
        /// The kinds of its parts, in order; `file` alone is the file alone.
        kinds: Vec<String>,
        /// Whether something reads before the store opens: whether `ask` is not
        /// empty. Nothing else of `ask` is said.
        reads_before_it_opens: bool,
        /// On Unix, whether anyone but the file's owner may read it; `None`
        /// where the file system keeps no such mode.
        others_may_read: Option<bool>,
    },
}

/// A store over one file of format 1, which several processes may hold at once.
/// It holds only its path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceStore {
    path: PathBuf,
}

/// The header as format 1 writes it, and as a reader takes it once the format
/// number and the field names have been read.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHeader {
    format: u64,
    parts: Vec<RawPart>,
    ask: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPart {
    kind: String,
    id: String,
    data: String,
}

/// One part, read.
struct Part {
    kind: String,
    id: [u8; ID_LEN],
    data: Zeroizing<Vec<u8>>,
}

/// The front of a file of format 1: everything before the nonce, read.
struct Front {
    /// How many bytes of the file come before the nonce: the associated data.
    before_nonce: usize,
    parts: Vec<Part>,
    ask_is_empty: bool,
}

/// Why the front did not read: the store's answer, without its path.
enum NotRead {
    Newer(u64),
    Unreadable(At, String),
}

/// The system's randomness, as every write and the making take it.
fn system_randomness(out: &mut [u8]) {
    use rand::RngCore as _;
    rand::rngs::OsRng.fill_bytes(out);
}

fn unreadable(at: At, what: impl Into<String>) -> NotRead {
    NotRead::Unreadable(at, what.into())
}

/// The kind of a JSON break and where, never the parser's own message, which
/// may quote what it could not take.
fn json_break(e: &serde_json::Error) -> String {
    format!("{:?} error at line {}, column {}", e.classify(), e.line(), e.column())
}

/// Whether `kind` is 1 to 32 lowercase ASCII letters: format 1's rule for a
/// kind.
fn is_a_kind(kind: &str) -> bool {
    !kind.is_empty() && kind.len() <= KIND_MAX && kind.bytes().all(|b| b.is_ascii_lowercase())
}

/// Read the front of `bytes`: the text line, the header's length, the header,
/// and that a nonce and a sealed body follow. Derives nothing.
fn read_front(bytes: &[u8]) -> Result<Front, NotRead> {
    if bytes.len() < TEXT_LINE.len() || &bytes[..TEXT_LINE.len()] != TEXT_LINE {
        return Err(unreadable(At::TextLine, "it does not begin with the text a device's store begins with"));
    }
    let length_at = TEXT_LINE.len();
    let Some(length) = bytes.get(length_at..length_at + 4) else {
        return Err(unreadable(At::HeaderLength, "the file ends before the header's length"));
    };
    let length = u32::from_be_bytes(length.try_into().expect("four bytes")) as usize;
    if length > HEADER_MAX {
        return Err(unreadable(At::HeaderLength, format!("the header's length is {length}, over {HEADER_MAX}")));
    }
    let header_at = length_at + 4;
    let Some(header) = bytes.get(header_at..header_at + length) else {
        return Err(unreadable(At::Header, "the file ends inside the header"));
    };
    let before_nonce = header_at + length;

    let fields: serde_json::Map<String, serde_json::Value> =
        serde_json::from_slice(header).map_err(|e| unreadable(At::Header, json_break(&e)))?;
    // The format number first: a later format may name other fields, and its
    // answer is that it is newer.
    match fields.get("format") {
        Some(serde_json::Value::Number(n)) if n.as_u64() == Some(FORMAT) => {}
        Some(serde_json::Value::Number(n)) if n.as_u64().is_some_and(|found| found > FORMAT) => {
            return Err(NotRead::Newer(n.as_u64().expect("a whole number")));
        }
        Some(serde_json::Value::Number(n)) if n.as_u64().is_some() => {
            return Err(unreadable(
                At::Header,
                format!("format {}, where this build reads format {FORMAT}", n.as_u64().expect("a whole number")),
            ));
        }
        Some(_) => {
            return Err(unreadable(
                At::Header,
                format!("a format that is not a whole number, where this build reads format {FORMAT}"),
            ))
        }
        None => {
            return Err(unreadable(At::Header, format!("no format number, where this build reads format {FORMAT}")))
        }
    }
    if fields.keys().any(|name| !matches!(name.as_str(), "format" | "parts" | "ask")) {
        return Err(unreadable(At::Header, "a field other than format, parts and ask"));
    }
    for name in ["parts", "ask"] {
        if !fields.contains_key(name) {
            return Err(unreadable(At::Header, format!("no {name} field")));
        }
    }
    // Strictly, once more: a field named twice and a value of the wrong type are
    // refused here.
    let raw: RawHeader = serde_json::from_slice(header).map_err(|e| unreadable(At::Header, json_break(&e)))?;
    if raw.parts.is_empty() {
        return Err(unreadable(At::Header, "no parts"));
    }
    let mut parts = Vec::with_capacity(raw.parts.len());
    let mut ids = BTreeSet::new();
    for (i, part) in raw.parts.into_iter().enumerate() {
        if !is_a_kind(&part.kind) {
            return Err(unreadable(At::Header, format!("part {i}'s kind is not 1 to 32 lowercase ASCII letters")));
        }
        let id_is_hex = part.id.len() == 2 * ID_LEN && part.id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        let id: [u8; ID_LEN] = match id_is_hex.then(|| hex::decode(&part.id)) {
            Some(Ok(id)) => id.try_into().expect("sixteen bytes"),
            _ => return Err(unreadable(At::Header, format!("part {i}'s id is not 16 bytes of lowercase hex"))),
        };
        if !ids.insert(id) {
            return Err(unreadable(At::Header, format!("part {i}'s id is also an earlier part's")));
        }
        let data = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(part.data.as_bytes())
                .map_err(|_| unreadable(At::Header, format!("part {i}'s data is not base64url without padding")))?,
        );
        if part.kind == FILE_KIND && data.len() != SECRET_LEN {
            return Err(unreadable(At::Header, format!("part {i} is a file part whose data is not 32 bytes")));
        }
        parts.push(Part { kind: part.kind, id, data });
    }
    let ask = URL_SAFE_NO_PAD
        .decode(raw.ask.as_bytes())
        .map_err(|_| unreadable(At::Header, "ask is not base64url without padding"))?;
    if ask.len() > ASK_MAX {
        return Err(unreadable(At::Header, format!("ask is over {ASK_MAX} bytes")));
    }
    if bytes.len() < before_nonce + NONCE_LEN + TAG_LEN {
        return Err(unreadable(At::Nonce, "the file ends before a nonce and a sealed body"));
    }
    Ok(Front { before_nonce, parts, ask_is_empty: ask.is_empty() })
}

/// The store's key, from every part in order.
fn store_key(parts: &[Part]) -> Zeroizing<[u8; 32]> {
    let mut input = Zeroizing::new(Vec::new());
    for part in parts {
        input.push(part.kind.len() as u8);
        input.extend_from_slice(part.kind.as_bytes());
        input.extend_from_slice(&part.id);
        input.extend_from_slice(&part.data);
    }
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, &input)
        .expand(KEY_INFO, key.as_mut())
        .expect("32 bytes is a length HKDF-SHA256 gives");
    key
}

/// The body, sealed under `key` with `before_nonce` as associated data.
fn seal(key: &[u8; 32], nonce: &[u8; NONCE_LEN], before_nonce: &[u8], body: &[u8]) -> Vec<u8> {
    XChaCha20Poly1305::new(key.into())
        .encrypt(XNonce::from_slice(nonce), Payload { msg: body, aad: before_nonce })
        .expect("a body under 4 GiB seals")
}

/// The opened body of format 1, for `entries`.
fn body_of(entries: &BTreeMap<String, String>) -> Zeroizing<Vec<u8>> {
    let object = Zeroizing::new(serde_json::to_vec(entries).expect("a map of strings encodes"));
    let mut body = Zeroizing::new(Vec::with_capacity(4 + object.len()));
    body.extend_from_slice(&(object.len() as u32).to_be_bytes());
    body.extend_from_slice(&object);
    body
}

/// The file's bytes: the front exactly as given, a nonce, and `entries` sealed.
fn file_of(before_nonce: &[u8], key: &[u8; 32], nonce: [u8; NONCE_LEN], entries: &BTreeMap<String, String>) -> Vec<u8> {
    let sealed = seal(key, &nonce, before_nonce, &body_of(entries));
    let mut file = Vec::with_capacity(before_nonce.len() + NONCE_LEN + sealed.len());
    file.extend_from_slice(before_nonce);
    file.extend_from_slice(&nonce);
    file.extend_from_slice(&sealed);
    file
}

/// A store's entries, where it opens.
type Entries = BTreeMap<String, String>;

/// The bytes the file holds now, or the store's answer where none can be read.
enum Read {
    Absent,
    Bytes(Zeroizing<Vec<u8>>),
}

impl DeviceStore {
    /// The store at `base_dir/system/device-store`: see [`Self::at`].
    pub fn for_base_dir(base_dir: &Path) -> Self {
        Self::at(base_dir.join("system").join("device-store"))
    }

    /// The store at `path`. Reads nothing and makes nothing: what is there is
    /// answered at each read, by [`Self::open`]'s rule.
    pub fn at(path: PathBuf) -> Self {
        Self { path }
    }

    /// Where the file is.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The lock every write and the making take: the store's name and `.lock`,
    /// beside it, `0600` and empty.
    fn lock_path(&self) -> PathBuf {
        let mut name = self.path.as_os_str().to_owned();
        name.push(".lock");
        PathBuf::from(name)
    }

    /// Where a write is made before it is renamed over the store.
    fn beside_path(&self) -> PathBuf {
        let mut name = self.path.as_os_str().to_owned();
        name.push(".tmp");
        PathBuf::from(name)
    }

    /// Whether the store is open: `Ok` where it is, and otherwise which of the
    /// four it is (absent, closed, newer, unreadable). Makes nothing, whatever
    /// the answer.
    pub fn open(&self) -> Result<(), DeviceStoreError> {
        self.entries().map(drop)
    }

    /// How this store is kept, with no key: [`how_a_store_is_kept`].
    pub fn how_it_is_kept(&self) -> HowKept {
        how_a_store_is_kept(&self.path)
    }

    fn read(&self) -> Result<Read, DeviceStoreError> {
        match std::fs::read(&self.path) {
            Ok(bytes) => Ok(Read::Bytes(Zeroizing::new(bytes))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Read::Absent),
            Err(e) => Err(DeviceStoreError::Unreadable {
                path: self.path.clone(),
                at: At::File,
                what: format!("it could not be read ({e})"),
            }),
        }
    }

    fn not_read(&self, why: NotRead) -> DeviceStoreError {
        match why {
            NotRead::Newer(found) => DeviceStoreError::Newer { path: self.path.clone(), found },
            NotRead::Unreadable(at, what) => DeviceStoreError::Unreadable { path: self.path.clone(), at, what },
        }
    }

    /// Open `bytes`: the front, then the parts, the key and the seal.
    fn open_bytes(&self, bytes: &[u8]) -> Result<(Front, Zeroizing<[u8; 32]>, Entries), DeviceStoreError> {
        let front = read_front(bytes).map_err(|why| self.not_read(why))?;
        let closed: Vec<String> =
            front.parts.iter().filter(|part| part.kind != FILE_KIND).map(|part| part.kind.clone()).collect();
        if !closed.is_empty() {
            return Err(DeviceStoreError::Closed { path: self.path.clone(), kinds: closed });
        }
        let key = store_key(&front.parts);
        let nonce = &bytes[front.before_nonce..front.before_nonce + NONCE_LEN];
        let sealed = &bytes[front.before_nonce + NONCE_LEN..];
        let body = XChaCha20Poly1305::new(key.as_ref().into())
            .decrypt(XNonce::from_slice(nonce), Payload { msg: sealed, aad: &bytes[..front.before_nonce] })
            .map(Zeroizing::new)
            .map_err(|_| self.not_read(unreadable(At::Seal, "the body does not open under the key its parts make")))?;
        let short = || self.not_read(unreadable(At::Body, "it is shorter than its length says"));
        let length = u32::from_be_bytes(body.get(..4).ok_or_else(short)?.try_into().expect("four bytes")) as usize;
        let object = body.get(4..4 + length).ok_or_else(short)?;
        let entries: BTreeMap<String, String> =
            serde_json::from_slice(object).map_err(|e| self.not_read(unreadable(At::Body, json_break(&e))))?;
        Ok((front, key, entries))
    }

    /// The names of the entries the store holds now, and none of their values.
    /// Every answer but *open* is an error, never "holds none". Takes no lock.
    pub(crate) fn names(&self) -> Result<Vec<String>, DeviceStoreError> {
        Ok(self.entries()?.into_keys().collect())
    }

    /// The store's entries as the file holds them now. Takes no lock.
    fn entries(&self) -> Result<Entries, DeviceStoreError> {
        match self.read()? {
            Read::Absent => Err(DeviceStoreError::Absent { path: self.path.clone() }),
            Read::Bytes(bytes) => self.open_bytes(&bytes).map(|(_, _, entries)| entries),
        }
    }

    /// Make a new store at the path: one `file` part, an empty `ask` and an
    /// empty body, owner-only. Refused where any file is at the path, whatever
    /// it holds, and that file is left as it was.
    pub fn make(&self) -> Result<(), DeviceStoreError> {
        self.make_with(&mut system_randomness)
    }

    fn make_with(&self, randomness: &mut dyn FnMut(&mut [u8])) -> Result<(), DeviceStoreError> {
        let there = || std::fs::symlink_metadata(&self.path).is_ok();
        if there() {
            return Err(DeviceStoreError::AlreadyThere { path: self.path.clone() });
        }
        if let Some(parent) = self.path.parent() {
            kotton_common::fs::create_dir_all_owner_only(parent).map_err(|e| self.write_error("its directory", e))?;
        }
        let lock = self.open_lock()?;
        lock.lock().map_err(|e| self.write_error("the lock", e))?;
        // Again under the lock: another maker may have been first.
        if there() {
            return Err(DeviceStoreError::AlreadyThere { path: self.path.clone() });
        }
        let mut id = [0u8; ID_LEN];
        randomness(&mut id);
        let mut secret = Zeroizing::new([0u8; SECRET_LEN]);
        randomness(secret.as_mut());
        let header = Zeroizing::new(
            serde_json::to_vec(&RawHeader {
                format: FORMAT,
                parts: vec![RawPart {
                    kind: FILE_KIND.to_string(),
                    id: hex::encode(id),
                    data: URL_SAFE_NO_PAD.encode(secret.as_ref()),
                }],
                ask: String::new(),
            })
            .expect("a header encodes"),
        );
        let mut before_nonce = Zeroizing::new(Vec::with_capacity(TEXT_LINE.len() + 4 + header.len()));
        before_nonce.extend_from_slice(TEXT_LINE);
        before_nonce.extend_from_slice(&(header.len() as u32).to_be_bytes());
        before_nonce.extend_from_slice(&header);
        let key = store_key(&[Part { kind: FILE_KIND.to_string(), id, data: Zeroizing::new(secret.to_vec()) }]);
        let mut nonce = [0u8; NONCE_LEN];
        randomness(&mut nonce);
        self.persist(&file_of(&before_nonce, &key, nonce, &BTreeMap::new()))
    }

    /// Apply `change` to the store as the file holds it now, under the lock,
    /// and write the result: every entry it found is carried, the front is
    /// written back byte for byte, and the nonce is new.
    fn update_with(
        &self,
        randomness: &mut dyn FnMut(&mut [u8]),
        change: impl FnOnce(&mut BTreeMap<String, String>),
    ) -> Result<(), DeviceStoreError> {
        // A store that is not open is not written, and the write makes
        // nothing: not the directory and not the lock. So it is opened once
        // before the lock is taken, and refused there.
        self.entries()?;
        let lock = self.open_lock()?;
        lock.lock().map_err(|e| self.write_error("the lock", e))?;
        let bytes = match self.read()? {
            Read::Absent => return Err(DeviceStoreError::Absent { path: self.path.clone() }),
            Read::Bytes(bytes) => bytes,
        };
        let (front, key, mut entries) = self.open_bytes(&bytes)?;
        change(&mut entries);
        let mut nonce = [0u8; NONCE_LEN];
        randomness(&mut nonce);
        self.persist(&file_of(&bytes[..front.before_nonce], &key, nonce, &entries))
    }

    fn write_error(&self, what: &str, e: std::io::Error) -> DeviceStoreError {
        DeviceStoreError::Write { path: self.path.clone(), what: format!("{what}: {e}") }
    }

    /// A file made new at `path`, the account's alone at its creation: `0600`
    /// on Unix; on Windows an access list of the account alone and the account
    /// as owner, given as it is made, and opened to no other handle. Refused
    /// where any file is at `path`.
    fn made_owner_only(path: &Path) -> std::io::Result<std::fs::File> {
        #[cfg(windows)]
        {
            owner_only::create_new(path)
        }
        #[cfg(not(windows))]
        {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                opts.mode(0o600);
            }
            opts.open(path)
        }
    }

    /// Open the lock file, making it the account's alone if it is not there
    /// (`0600` on Unix; on Windows its access list and owner set as it is made,
    /// and one that is there is refused unless it is the account's). Called
    /// only where the store is there or is being made.
    fn open_lock(&self) -> Result<std::fs::File, DeviceStoreError> {
        #[cfg(windows)]
        {
            owner_only::open_lock(&self.lock_path()).map_err(|e| self.write_error("the lock file could not be opened", e))
        }
        #[cfg(not(windows))]
        {
            let mut opts = std::fs::OpenOptions::new();
            opts.read(true).write(true).create(true).truncate(false);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                opts.mode(0o600);
            }
            opts.open(self.lock_path()).map_err(|e| self.write_error("the lock file could not be opened", e))
        }
    }

    /// Write `bytes` to a file made new beside the store, owner-only at its
    /// creation, rename it over the store, and sync the directory. Called under
    /// the lock.
    fn persist(&self, bytes: &[u8]) -> Result<(), DeviceStoreError> {
        let beside = self.beside_path();
        {
            use std::io::Write as _;
            // A file left beside by a write that did not finish is removed, and
            // this write's file is made new: nothing written here goes into a
            // file this write did not make.
            match std::fs::remove_file(&beside) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    return Err(self.write_error("the file left beside it", e))
                }
                _ => {}
            }
            let mut f = Self::made_owner_only(&beside).map_err(|e| self.write_error("the file beside it", e))?;
            f.write_all(bytes).map_err(|e| self.write_error("the file beside it", e))?;
            f.sync_all().map_err(|e| self.write_error("the file beside it", e))?;
        }
        std::fs::rename(&beside, &self.path).map_err(|e| self.write_error("the rename", e))?;
        #[cfg(test)]
        tests::landed(&self.path);
        // As `FileSecrets` does: two errors from a directory's sync mean the file
        // system cannot sync one, and the rename has landed.
        #[cfg(unix)]
        if let Some(parent) = self.path.parent() {
            match std::fs::File::open(parent).and_then(|d| d.sync_all()) {
                Err(e) if matches!(e.raw_os_error(), Some(libc::EINVAL) | Some(libc::ENOTSUP)) => {}
                other => other.map_err(|e| self.write_error("the directory's sync", e))?,
            }
        }
        Ok(())
    }
}

/// The ways on from an install made before the device's store, or whose store
/// is gone, as a refusal and `status` say them. What is read cannot tell the
/// two apart, so the first is said as a condition: if an earlier Kotton made
/// the install, it still runs it, since nothing was moved. The second is a
/// reset, which ends what the device keeps.
pub const AN_EARLIER_INSTALLS_WAYS_ON: &str = "Two ways on: if an earlier Kotton made this install, it still \
     runs it, since nothing was moved; or `kotton device reset`, which ends every identity on this device and this \
     device's own keys, after listing which identities come back (only one with a recovery phrase set up does). \
     Carrying an earlier install over is not built yet";

/// The ways on where what an install holds does not read.
pub const UNREAD_WAYS_ON: &str = "The way on: make that file readable by the account Kotton runs as, or put it \
     back from a copy of the Kotton directory, and start again; or `kotton device reset`, which ends every \
     identity on this device and this device's own keys, after listing which identities come back";

/// The device's store under `base_dir`, open, or made where it may be: the one
/// call by which a process of the device reaches it.
///
/// - A store that opens is answered.
/// - Where no file is, and the install holds nothing a store was made for
///   ([`what_this_install_holds`]), one is made ([`DeviceStore::make`]) and
///   answered. Another process making it first is the same answer.
/// - Where no file is and the install holds what a store was made for, it was
///   made before the device's store, or its store is gone:
///   [`DeviceStoreError::MadeBeforeThis`],
///   with nothing moved, nothing made and no earlier store read. Where what it
///   holds cannot be read, [`DeviceStoreError::WhoIsHereUnread`], and nothing
///   is made.
/// - A store that is closed, newer or unreadable is that error. None of the
///   four is ever answered by making a store or a key.
pub(crate) fn the_devices_store(base_dir: &Path) -> Result<DeviceStore, DeviceStoreError> {
    let store = DeviceStore::for_base_dir(base_dir);
    match store.open() {
        Ok(()) => return Ok(store),
        Err(DeviceStoreError::Absent { .. }) => {}
        Err(e) => return Err(e),
    }
    let path = store.path().to_path_buf();
    match what_this_install_holds(base_dir) {
        Ok(None) => {}
        Ok(Some(held)) => return Err(DeviceStoreError::MadeBeforeThis { path, held }),
        Err(what) => return Err(DeviceStoreError::WhoIsHereUnread { path, what }),
    }
    match store.make() {
        Ok(()) | Err(DeviceStoreError::AlreadyThere { .. }) => {}
        Err(e) => return Err(e),
    }
    store.open()?;
    Ok(store)
}

/// What an install holds that a device's store was made for: where one of
/// these is and no store is, the install was made before the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Held {
    /// People: a person on the device's list, or a person's directory
    /// ([`is_a_persons_directory`]).
    People,
    /// The device's identity, `device/identity.json`, which a runtime writes
    /// only once the device's store has opened.
    TheDevicesIdentity,
}

impl std::fmt::Display for Held {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::People => "people (on the device's list, system/users.json, or with a directory under users/)",
            Self::TheDevicesIdentity => "the device's identity (device/identity.json)",
        })
    }
}

/// What the install under `base_dir` holds that a device's store was made
/// for, or `None` where it holds nothing: a person on the device's list
/// (`system/users.json`, its `users`), a person's directory under `users/`,
/// or the device's identity. Each not being there is nothing; each being there
/// and not reading is an error, never nothing, naming the file relatively.
/// Answered without a key and without a daemon.
pub fn what_this_install_holds(base_dir: &Path) -> Result<Option<Held>, String> {
    let list = "system/users.json";
    match std::fs::read(base_dir.join("system").join("users.json")) {
        Ok(bytes) => {
            let users = serde_json::from_slice::<serde_json::Value>(&bytes)
                .map_err(|e| format!("{list}: {}", json_break(&e)))?;
            match users.get("users").and_then(serde_json::Value::as_array) {
                Some(users) if !users.is_empty() => return Ok(Some(Held::People)),
                Some(_) => {}
                None => return Err(format!("{list}: no list of users")),
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("{list}: {e}")),
    }
    match std::fs::read_dir(base_dir.join("users")) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry.map_err(|e| format!("users/: {e}"))?;
                let named = || format!("users/{}", entry.file_name().to_string_lossy());
                if is_a_persons_directory(&entry.path()).map_err(|e| format!("{}: {e}", named()))? {
                    return Ok(Some(Held::People));
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("users/: {e}")),
    }
    match std::fs::symlink_metadata(base_dir.join("device").join("identity.json")) {
        Ok(_) => Ok(Some(Held::TheDevicesIdentity)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("device/identity.json: {e}")),
    }
}

/// Whether the entry at `path`, under a Kotton directory's `users/`, is a
/// person's directory: a directory, or a link to one. A link that leads
/// nowhere is not; one that cannot be followed is an error. The one rule by
/// which the making and a reset's listing count people.
pub fn is_a_persons_directory(path: &Path) -> std::io::Result<bool> {
    match std::fs::metadata(path) {
        Ok(found) => Ok(found.is_dir()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// How the device's store at `path` is kept, read with no key: absent,
/// unreadable, newer, or the kinds of its parts in order, whether something
/// reads before it opens, and on Unix whether anyone but its owner may read
/// the file. It derives nothing and opens nothing.
fn how_a_store_is_kept(path: &Path) -> HowKept {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => Zeroizing::new(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return HowKept::Absent,
        Err(e) => return HowKept::Unreadable { at: At::File, what: format!("it could not be read ({e})") },
    };
    match read_front(&bytes) {
        Err(NotRead::Newer(found)) => HowKept::Newer { found },
        Err(NotRead::Unreadable(at, what)) => HowKept::Unreadable { at, what },
        Ok(front) => HowKept::Kept {
            kinds: front.parts.into_iter().map(|part| part.kind).collect(),
            reads_before_it_opens: !front.ask_is_empty,
            others_may_read: others_may_read(path),
        },
    }
}

#[cfg(unix)]
fn others_may_read(path: &Path) -> Option<bool> {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::metadata(path).ok().map(|m| m.permissions().mode() & 0o044 != 0)
}

#[cfg(not(unix))]
fn others_may_read(_path: &Path) -> Option<bool> {
    None
}

/// On Windows, a file the account running this process alone may reach: an
/// access list of one entry, for that account, protected from what the
/// directory would pass down, and that account as its owner, each given as the
/// file is made. The mode `0600` is this on Unix.
#[cfg(windows)]
pub(crate) mod owner_only {
    use std::fs::File;
    use std::io;
    use std::os::windows::ffi::OsStrExt as _;
    use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _};
    use std::path::Path;
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{
        CloseHandle, LocalFree, ERROR_FILE_EXISTS, ERROR_SUCCESS, GENERIC_READ, GENERIC_WRITE, HANDLE, HLOCAL,
        INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::Authorization::{
        GetSecurityInfo, SetEntriesInAclW, EXPLICIT_ACCESS_W, NO_MULTIPLE_TRUSTEE, SET_ACCESS, SE_FILE_OBJECT,
        TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_W,
    };
    use windows_sys::Win32::Security::{
        EqualSid, GetTokenInformation, InitializeSecurityDescriptor, SetSecurityDescriptorControl,
        SetSecurityDescriptorDacl, SetSecurityDescriptorOwner, TokenUser, ACL, NO_INHERITANCE,
        OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR,
        SE_DACL_PROTECTED, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, CREATE_NEW, FILE_ALL_ACCESS, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE, FILE_SHARE_MODE,
        FILE_SHARE_READ, FILE_SHARE_WRITE,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    /// The revision `InitializeSecurityDescriptor` takes: its one value.
    const SECURITY_DESCRIPTOR_REVISION: u32 = 1;

    /// Memory the security calls allocate, freed with `LocalFree`.
    struct Local(*mut core::ffi::c_void);

    impl Drop for Local {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: allocated by the call that returned it, freed once.
                unsafe { LocalFree(self.0 as HLOCAL) };
            }
        }
    }

    struct Token(HANDLE);

    impl Drop for Token {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            // SAFETY: a handle `OpenProcessToken` returned, closed once.
            unsafe { CloseHandle(self.0) };
        }
    }

    /// The account this process runs as, as its token's user: a buffer that
    /// holds a `TOKEN_USER` and the SID it points into.
    #[allow(unsafe_code)]
    pub(crate) fn this_account() -> io::Result<Vec<u64>> {
        let mut token: HANDLE = null_mut();
        // SAFETY: the pseudo-handle of this process; `token` is an out-pointer.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = Token(token);
        let mut length = 0u32;
        // SAFETY: asks the length only; the call is expected to fail with it set.
        unsafe { GetTokenInformation(token.0, TokenUser, null_mut(), 0, &mut length) };
        // Of u64, so the `TOKEN_USER` at its front is aligned.
        let mut buffer = vec![0u64; (length as usize).div_ceil(8).max(1)];
        // SAFETY: `buffer` holds at least `length` bytes.
        if unsafe { GetTokenInformation(token.0, TokenUser, buffer.as_mut_ptr().cast(), length, &mut length) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(buffer)
    }

    /// The SID in a buffer [`this_account`] filled.
    #[allow(unsafe_code)]
    fn sid_of(account: &[u64]) -> PSID {
        // SAFETY: `this_account` filled the buffer with a `TOKEN_USER` at its front.
        unsafe { &*(account.as_ptr() as *const TOKEN_USER) }.User.Sid
    }

    /// Make a file at `path` with this account as its owner and an access
    /// list of this account alone, protected, given in the call that makes it,
    /// opened for reading and writing and shared as `share` says. Refused where
    /// any file is at `path`.
    #[allow(unsafe_code)]
    fn made(path: &Path, share: FILE_SHARE_MODE) -> io::Result<File> {
        let account = this_account()?;
        let me = sid_of(&account);
        let entry = EXPLICIT_ACCESS_W {
            grfAccessPermissions: FILE_ALL_ACCESS,
            grfAccessMode: SET_ACCESS,
            grfInheritance: NO_INHERITANCE,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: null_mut(),
                MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_USER,
                ptstrName: me.cast(),
            },
        };
        let mut acl: *mut ACL = null_mut();
        // SAFETY: one entry, read from `entry`; no list to add to; `acl` is an
        // out-pointer freed when `_acl` drops.
        let rc = unsafe { SetEntriesInAclW(1, &entry, null(), &mut acl) };
        if rc != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        let _acl = Local(acl.cast());
        // SAFETY: a plain struct of integers and pointers, all zero before
        // `InitializeSecurityDescriptor` sets it.
        let mut descriptor: SECURITY_DESCRIPTOR = unsafe { core::mem::zeroed() };
        let sd: PSECURITY_DESCRIPTOR = (&mut descriptor as *mut SECURITY_DESCRIPTOR).cast();
        // SAFETY: `sd` is the descriptor above, which outlives each call; the
        // owner and the list it points to (`account`, `acl`) outlive the
        // `CreateFileW` below.
        let ok = unsafe {
            InitializeSecurityDescriptor(sd, SECURITY_DESCRIPTOR_REVISION) != 0
                && SetSecurityDescriptorOwner(sd, me, 0) != 0
                && SetSecurityDescriptorDacl(sd, 1, acl, 0) != 0
                && SetSecurityDescriptorControl(sd, SE_DACL_PROTECTED, SE_DACL_PROTECTED) != 0
        };
        if !ok {
            return Err(io::Error::last_os_error());
        }
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let name: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        // SAFETY: `name` ends in NUL; `attributes` and what it points to are
        // live for the call; no template.
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                share,
                &attributes,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a handle `CreateFileW` just returned, owned from here by the
        // `File`, which closes it.
        Ok(unsafe { File::from_raw_handle(handle as _) })
    }

    /// A file made new at `path`, the account's alone from its creation, and
    /// opened to no other handle while this one is open.
    pub(crate) fn create_new(path: &Path) -> io::Result<File> {
        made(path, 0)
    }

    /// The lock at `path`: made the account's alone where it is not there,
    /// shared so that the store's other processes can open it to wait on it;
    /// where it is there, opened, and refused unless the account owns it.
    pub(crate) fn open_lock(path: &Path) -> io::Result<File> {
        match made(path, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE) {
            Err(e) if e.raw_os_error() == Some(ERROR_FILE_EXISTS as i32) => {}
            other => return other,
        }
        let lock = std::fs::OpenOptions::new().read(true).write(true).open(path)?;
        if !owned_by_this_account(&lock)? {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "it is not owned by the account Kotton runs as, so it was not used; the lock holds nothing, and \
                 removing system/device-store.lock in the Kotton directory is the way on",
            ));
        }
        Ok(lock)
    }

    /// Whether the account this process runs as owns the open `file`.
    #[allow(unsafe_code)]
    fn owned_by_this_account(file: &File) -> io::Result<bool> {
        let account = this_account()?;
        let mut owner: PSID = null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: a live handle opened for reading, which reads its owner; the
        // out-pointers are live; the descriptor is freed when `_descriptor`
        // drops, and `owner` points into it.
        let rc = unsafe {
            GetSecurityInfo(
                file.as_raw_handle() as HANDLE,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut descriptor,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        let _descriptor = Local(descriptor);
        // SAFETY: two SIDs, each live.
        Ok(unsafe { EqualSid(owner, sid_of(&account)) } != 0)
    }

    /// What a file's access list is, read back for this crate's tests.
    #[cfg(test)]
    pub(crate) struct ReadBack {
        /// Whether the list takes nothing the directory passes down.
        pub protected: bool,
        /// How many entries it has.
        pub entries: u32,
        /// Whether its first entry is for the account this process runs as.
        pub first_is_this_account: bool,
        /// Whether its owner is the account this process runs as.
        pub owner_is_this_account: bool,
    }

    /// `path`'s access list, read back.
    #[cfg(test)]
    #[allow(unsafe_code)]
    pub(crate) fn read_back(path: &Path) -> io::Result<ReadBack> {
        use windows_sys::Win32::Security::Authorization::GetNamedSecurityInfoW;
        use windows_sys::Win32::Security::{
            AclSizeInformation, GetAce, GetAclInformation, GetSecurityDescriptorControl, ACCESS_ALLOWED_ACE,
            ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION,
        };
        let account = this_account()?;
        let me = sid_of(&account);
        let name: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut owner: PSID = null_mut();
        let mut dacl: *mut ACL = null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: `name` ends in NUL; the out-pointers are live; the descriptor
        // is freed when `_descriptor` drops.
        let rc = unsafe {
            GetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut descriptor,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        let _descriptor = Local(descriptor);
        let (mut control, mut revision) = (0u16, 0u32);
        // SAFETY: the descriptor just read.
        if unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut size = ACL_SIZE_INFORMATION { AceCount: 0, AclBytesInUse: 0, AclBytesFree: 0 };
        // SAFETY: `dacl` points into the descriptor; `size` is the class's struct.
        let ok = unsafe {
            GetAclInformation(
                dacl,
                (&mut size as *mut ACL_SIZE_INFORMATION).cast(),
                std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut first_is_this_account = false;
        if size.AceCount > 0 {
            let mut ace: *mut core::ffi::c_void = null_mut();
            // SAFETY: entry 0 of a list that has one.
            if unsafe { GetAce(dacl, 0, &mut ace) } == 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: the entries `SetEntriesInAclW` makes for `SET_ACCESS` are
            // allow entries, whose SID starts at `SidStart`.
            let sid = unsafe { std::ptr::addr_of!((*(ace as *const ACCESS_ALLOWED_ACE)).SidStart) };
            // SAFETY: two SIDs.
            first_is_this_account = unsafe { EqualSid(sid as PSID, me) } != 0;
        }
        // SAFETY: two SIDs; `owner` points into the descriptor still held.
        let owner_is_this_account = unsafe { EqualSid(owner, me) } != 0;
        Ok(ReadBack {
            protected: control & SE_DACL_PROTECTED != 0,
            entries: size.AceCount,
            first_is_this_account,
            owner_is_this_account,
        })
    }
}

/// The refusal of a name not on the device's list.
fn on_the_list(key: &str) -> Result<(), DeviceStoreError> {
    if kdf_labels::is_the_devices(key) {
        Ok(())
    } else {
        Err(DeviceStoreError::NotTheDevices)
    }
}

impl SecretsStore for DeviceStore {
    /// The entry the store holds under `key`, a name on the device's list.
    /// Every answer but *open* is an error, never "holds none".
    fn get_secret(&self, key: &str) -> SecretsResult<Option<String>> {
        on_the_list(key)?;
        Ok(self.entries()?.get(key).cloned())
    }

    /// Set `key`, a name on the device's list, in a store that is open.
    fn set_secret(&self, key: &str, value: &str) -> SecretsResult<()> {
        on_the_list(key)?;
        Ok(self.update_with(&mut system_randomness, |entries| {
            entries.insert(key.to_string(), value.to_string());
        })?)
    }

    /// Remove `key`, a name on the device's list, writing only where the store
    /// holds it. A store that is not open is an error.
    fn delete_secret(&self, key: &str) -> SecretsResult<()> {
        on_the_list(key)?;
        if !self.entries()?.contains_key(key) {
            return Ok(());
        }
        Ok(self.update_with(&mut system_randomness, |entries| {
            entries.remove(key);
        })?)
    }
}

/// Files of every state, for this crate's tests.
#[cfg(test)]
pub(crate) mod test_files {
    use super::*;

    /// A part as a test writes it.
    pub struct TestPart {
        pub kind: &'static str,
        pub id: [u8; ID_LEN],
        pub data: Vec<u8>,
    }

    pub fn file_part(id_byte: u8, secret_byte: u8) -> TestPart {
        TestPart { kind: FILE_KIND, id: [id_byte; ID_LEN], data: vec![secret_byte; SECRET_LEN] }
    }

    /// A header's JSON, as format 1 writes it, for `parts` and `ask`.
    pub fn header(parts: &[TestPart], ask: &[u8]) -> Vec<u8> {
        serde_json::to_vec(&RawHeader {
            format: FORMAT,
            parts: parts
                .iter()
                .map(|p| RawPart { kind: p.kind.into(), id: hex::encode(p.id), data: URL_SAFE_NO_PAD.encode(&p.data) })
                .collect(),
            ask: URL_SAFE_NO_PAD.encode(ask),
        })
        .unwrap()
    }

    /// The bytes before the nonce, for a header's JSON.
    pub fn front(header: &[u8]) -> Vec<u8> {
        let mut out = TEXT_LINE.to_vec();
        out.extend_from_slice(&(header.len() as u32).to_be_bytes());
        out.extend_from_slice(header);
        out
    }

    /// The key a reader of format 1 makes from `parts`, written out here from
    /// the format's text rather than through the module's own function.
    pub fn key_from_the_text(parts: &[TestPart], with_ids: bool) -> [u8; 32] {
        let mut input = Vec::new();
        for p in parts {
            input.push(p.kind.len() as u8);
            input.extend_from_slice(p.kind.as_bytes());
            if with_ids {
                input.extend_from_slice(&p.id);
            }
            input.extend_from_slice(&p.data);
        }
        let mut key = [0u8; 32];
        Hkdf::<Sha256>::new(None, &input).expand(b"kotton:device-store:key:v1", &mut key).unwrap();
        key
    }

    /// A whole file: `front`, a nonce of `nonce_byte`, and `body` (the opened
    /// body, length included) sealed under `key` with `front` as associated data.
    pub fn sealed(front: &[u8], key: &[u8; 32], nonce_byte: u8, body: &[u8]) -> Vec<u8> {
        let nonce = [nonce_byte; NONCE_LEN];
        let mut out = front.to_vec();
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&seal(key, &nonce, front, body));
        out
    }

    /// The opened body of format 1 for `entries`.
    pub fn body(entries: &[(&str, &str)]) -> Vec<u8> {
        body_of(&entries.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()).to_vec()
    }

    /// A store of format 1 at `path` with `parts`, `ask` and `entries`, sealed
    /// as the format says.
    pub fn a_store(path: &Path, parts: &[TestPart], ask: &[u8], entries: &[(&str, &str)]) -> Vec<u8> {
        let front = front(&header(parts, ask));
        let bytes = sealed(&front, &key_from_the_text(parts, true), 7, &body(entries));
        write(path, &bytes);
        bytes
    }

    pub fn write(path: &Path, bytes: &[u8]) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }

    /// The bytes of the file before its nonce, read by the front's own length.
    pub fn before_nonce(bytes: &[u8]) -> Vec<u8> {
        let length = u32::from_be_bytes(bytes[20..24].try_into().unwrap()) as usize;
        bytes[..24 + length].to_vec()
    }

    /// The nonce of a file.
    pub fn nonce(bytes: &[u8]) -> Vec<u8> {
        let at = before_nonce(bytes).len();
        bytes[at..at + NONCE_LEN].to_vec()
    }

    /// The store's entries, every name it holds, through the module's open.
    pub fn entries(store: &DeviceStore) -> BTreeMap<String, String> {
        let answer = store.entries();
        assert!(answer.is_ok(), "the store does not open: {answer:?}");
        answer.unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::test_files::*;
    use super::*;
    use std::cell::RefCell;

    type Landed = Box<dyn FnMut(&Path)>;

    thread_local! {
        /// What a test asks of the file at the moment a write's rename lands,
        /// before anything else is done to it.
        static LANDED: RefCell<Option<Landed>> = const { RefCell::new(None) };
    }

    pub(super) fn landed(path: &Path) {
        LANDED.with(|hook| {
            if let Some(hook) = hook.borrow_mut().as_mut() {
                hook(path);
            }
        });
    }

    const MACHINE: &str = "kotton:device_operational_key";
    const OPERATOR: &str = "kotton:device_operator_key";

    fn store_in(dir: &Path) -> DeviceStore {
        DeviceStore::for_base_dir(dir)
    }

    /// Randomness that counts up from `from`, one byte at a time.
    fn counting(from: u8) -> impl FnMut(&mut [u8]) {
        let mut next = from;
        move |out: &mut [u8]| {
            for b in out {
                *b = next;
                next = next.wrapping_add(1);
            }
        }
    }

    /// The store's answer where it must not open; a store that opens fails
    /// the case here.
    fn not_open(store: &DeviceStore, case: &str) -> DeviceStoreError {
        let answer = store.open();
        assert!(answer.is_err(), "{case}: the store opened");
        answer.unwrap_err()
    }

    fn unreadable_at(e: &DeviceStoreError) -> Option<At> {
        match e {
            DeviceStoreError::Unreadable { at, .. } => Some(*at),
            _ => None,
        }
    }

    /// A store made from counting randomness, its machine key then its operator
    /// key set from the same randomness, as committed below.
    fn the_committed_store(dir: &Path) -> DeviceStore {
        let store = store_in(dir);
        let mut randomness = counting(1);
        store.make_with(&mut randomness).unwrap();
        store
            .update_with(&mut randomness, |e| {
                e.insert(MACHINE.into(), "machine".into());
            })
            .unwrap();
        store
            .update_with(&mut randomness, |e| {
                e.insert(OPERATOR.into(), "operator".into());
            })
            .unwrap();
        store
    }

    /// A store of format 1, as bytes: made from counting randomness (id bytes
    /// 1 to 16, the `file` part's secret bytes 17 to 48, then a nonce at each of
    /// three writes), holding the machine's key as `machine` and the operator
    /// key as `operator`. Checked once, when it was committed, against an
    /// implementation of the format's text outside this crate.
    const FORMAT_1_FILE: &str = concat!(
        "6b6f74746f6e2d6465766963652d73746f72650a0000008c7b22666f726d6174223a312c227061727473223a5b7b226b",
        "696e64223a2266696c65222c226964223a22303130323033303430353036303730383039306130623063306430653066",
        "3130222c2264617461223a2245524954464255574678675a4768736348523466494345694979516c4a69636f4b536f72",
        "4c4330754c7a41227d5d2c2261736b223a22227d6162636465666768696a6b6c6d6e6f7071727374757677787be1fb62",
        "6d78447d589fc57ff92a787bb3188cca5438d4966263b48377783ca739cd67895198b684cc0dec813e13ff738e4c21e6",
        "491feea80812bb8f8f25788f7baeb5acaff70dc22e0ba50da35c180f8e822c36ffbf7fcc70a97271a7dc1c41f1b00a08",
        "96390e",
    );

    #[test]
    fn a_format_1_file_committed_as_bytes_opens_to_its_entries() {
        let committed = hex::decode(FORMAT_1_FILE).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let store = store_in(dir.path());
        write(store.path(), &committed);
        assert_eq!(store.get_secret(MACHINE).map_err(|e| e.to_string()), Ok(Some("machine".to_string())));
        assert_eq!(store.get_secret(OPERATOR).map_err(|e| e.to_string()), Ok(Some("operator".to_string())));
        assert_eq!(entries(&store).len(), 2);

        let other = tempfile::tempdir().unwrap();
        let written = std::fs::read(the_committed_store(other.path()).path()).unwrap();
        assert_eq!(hex::encode(&written), hex::encode(&committed), "the writer no longer writes format 1's bytes");
    }

    /// The process the two-process cases spawn: this test binary again, running
    /// only [`the_other_process`], with what to do and the store's path in the
    /// environment. Run by the suite with no such variable, it does nothing.
    const CHILD: &str = "KOTTON_DEVICE_STORE_TEST_CHILD";
    const WRITES_EACH: usize = 200;

    fn in_another_process(what: &str, path: &Path) -> std::process::Child {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "provider::device_store::tests::the_other_process", "--test-threads=1"])
            .env(CHILD, format!("{what}:{}", path.display()))
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap()
    }

    /// A barrier between two processes, as `file.rs` has it: say `me` is ready
    /// by a file beside the store, then wait for `other`'s.
    fn ready_then_wait(store: &Path, me: &str, other: &str) {
        let dir = store.parent().unwrap();
        std::fs::write(dir.join(format!("ready-{me}")), b"").unwrap();
        let started = std::time::Instant::now();
        while !dir.join(format!("ready-{other}")).exists() {
            assert!(started.elapsed() < std::time::Duration::from_secs(60), "{other} was never ready");
            std::thread::yield_now();
        }
    }

    #[test]
    fn the_other_process() {
        let Some(what) = std::env::var_os(CHILD) else { return };
        let what = what.into_string().unwrap();
        let (what, path) = what.split_once(':').unwrap();
        let store = DeviceStore::at(PathBuf::from(path));
        match what {
            "writes" => {
                ready_then_wait(store.path(), "child", "parent");
                for i in 0..WRITES_EACH {
                    store
                        .update_with(&mut system_randomness, |e| {
                            e.insert(format!("child-{i}"), "c".into());
                        })
                        .unwrap();
                }
            }
            "set" => store.set_secret(OPERATOR, "from another process").unwrap(),
            other => panic!("no such child: {other}"),
        }
    }

    /// The header of a file, parsed as JSON.
    fn header_of(bytes: &[u8]) -> serde_json::Value {
        serde_json::from_slice(&before_nonce(bytes)[24..]).unwrap()
    }

    /// A header of format 1 with `parts`, spelled as written here rather than as
    /// this crate encodes one, sealed over `entries`.
    fn a_store_spelled(path: &Path, header: &str, parts: &[TestPart], entries: &[(&str, &str)]) -> Vec<u8> {
        let bytes = sealed(&front(header.as_bytes()), &key_from_the_text(parts, true), 9, &body(entries));
        write(path, &bytes);
        bytes
    }

    fn file_part_json(p: &TestPart) -> String {
        format!(
            r#"{{"kind":"{}","id":"{}","data":"{}"}}"#,
            p.kind,
            hex::encode(p.id),
            URL_SAFE_NO_PAD.encode(&p.data)
        )
    }

    #[test]
    fn a_later_format_is_refused_by_number_and_the_file_is_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let store = store_in(dir.path());
        let part = file_part(1, 2);
        let p = file_part_json(&part);
        for (header, expect) in [
            (format!(r#"{{"format":0,"parts":[{p}],"ask":""}}"#), "0"),
            (format!(r#"{{"format":2,"parts":[{p}],"ask":""}}"#), "2"),
            (format!(r#"{{"parts":[{p}],"ask":""}}"#), "none"),
        ] {
            let original = a_store_spelled(store.path(), &header, &[file_part(1, 2)], &[(MACHINE, "m")]);
            let e = not_open(&store, "");
            let text = e.to_string();
            match expect {
                "2" => assert_eq!(e, DeviceStoreError::Newer { path: store.path().into(), found: 2 }),
                "0" => assert!(text.contains("format 0") && unreadable_at(&e) == Some(At::Header), "{text}"),
                _ => assert!(text.contains("no format number") && unreadable_at(&e) == Some(At::Header), "{text}"),
            }
            assert!(text.contains("format 1"), "the refusal says the number read: {text}");
            assert!(store.get_secret(MACHINE).is_err());
            assert!(store.set_secret(MACHINE, "x").is_err());
            assert!(store.delete_secret(MACHINE).is_err());
            assert_eq!(std::fs::read(store.path()).unwrap(), original, "the file was written");
        }
    }

    #[test]
    fn a_header_field_it_does_not_name_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let store = store_in(dir.path());
        let part = file_part(1, 2);
        let p = file_part_json(&part);
        let in_part = p.replacen('{', r#"{"note":"x","#, 1);
        for header in [
            format!(r#"{{"format":1,"parts":[{p}],"ask":"","note":"x"}}"#),
            format!(r#"{{"note":"x","format":1,"parts":[{p}],"ask":""}}"#),
            format!(r#"{{"format":1,"parts":[{in_part}],"ask":""}}"#),
        ] {
            let original = a_store_spelled(store.path(), &header, &[file_part(1, 2)], &[(MACHINE, "m")]);
            let e = not_open(&store, "");
            assert_eq!(unreadable_at(&e), Some(At::Header), "{header}: {e}");
            assert!(store.set_secret(MACHINE, "x").is_err());
            assert_eq!(std::fs::read(store.path()).unwrap(), original);
        }
    }

    #[test]
    fn a_part_of_an_unknown_kind_is_closed_by_name_and_nothing_is_written_or_made() {
        for kind in ["tpm", "passphrase", "release", "zeta"] {
            let other = TestPart { kind, id: [9; ID_LEN], data: vec![3; 40] };
            for alone in [true, false] {
                let dir = tempfile::tempdir().unwrap();
                let store = store_in(dir.path());
                let parts = if alone {
                    vec![TestPart { kind, id: other.id, data: other.data.clone() }]
                } else {
                    vec![file_part(1, 2), TestPart { kind, id: other.id, data: other.data.clone() }]
                };
                let original = a_store(store.path(), &parts, b"", &[(MACHINE, "m")]);
                let e = not_open(&store, "");
                assert_eq!(e, DeviceStoreError::Closed { path: store.path().into(), kinds: vec![kind.to_string()] });
                assert!(e.to_string().contains(kind), "the answer names the kind: {e}");
                assert!(store.get_secret(MACHINE).unwrap_err().to_string().contains(kind));
                assert!(store.set_secret(MACHINE, "x").unwrap_err().to_string().contains(kind));
                assert!(store.delete_secret(MACHINE).is_err());
                assert_eq!(
                    store.make(),
                    Err(DeviceStoreError::AlreadyThere { path: store.path().into() }),
                    "a closed store was made over"
                );
                assert_eq!(std::fs::read(store.path()).unwrap(), original, "{kind}: the file was written");
                assert!(!store.lock_path().exists(), "{kind}: a refused write took the lock");
            }
        }
    }

    #[test]
    fn every_part_and_their_order_make_the_key() {
        let dir = tempfile::tempdir().unwrap();
        let store = store_in(dir.path());
        let both = || vec![file_part(1, 2), file_part(3, 4)];
        let front_of_both = front(&header(&both(), b""));
        let entries = body(&[(MACHINE, "m")]);

        write(store.path(), &sealed(&front_of_both, &key_from_the_text(&both(), true), 5, &entries));
        assert_eq!(store.get_secret(MACHINE).map_err(|e| e.to_string()), Ok(Some("m".to_string())), "the format's own key opens it");

        let mut changed_id = both();
        changed_id[1].id[0] ^= 1;
        for (case, key) in [
            ("the second part dropped", key_from_the_text(&both()[..1], true)),
            ("the first part dropped", key_from_the_text(&both()[1..], true)),
            ("the two swapped", key_from_the_text(&[file_part(3, 4), file_part(1, 2)], true)),
            ("one id changed", key_from_the_text(&changed_id, true)),
            ("no id in the input", key_from_the_text(&both(), false)),
        ] {
            write(store.path(), &sealed(&front_of_both, &key, 5, &entries));
            assert_eq!(unreadable_at(&not_open(&store, case)), Some(At::Seal), "{case}: the body opened");
        }
        // And the header changed under a seal of both: one dropped, the two swapped.
        for parts in [vec![file_part(1, 2)], vec![file_part(3, 4), file_part(1, 2)]] {
            let f = front(&header(&parts, b""));
            write(store.path(), &sealed(&f, &key_from_the_text(&both(), true), 5, &entries));
            assert_eq!(unreadable_at(&not_open(&store, "the header changed")), Some(At::Seal));
        }
    }

    #[test]
    fn one_byte_changed_before_the_nonce_refuses_the_open() {
        let dir = tempfile::tempdir().unwrap();
        let store = store_in(dir.path());
        let part = file_part(1, 2);
        let ask = URL_SAFE_NO_PAD.encode(b"something asked");
        // A space after the first comma: a byte a re-encoding would not keep.
        let header = format!(r#"{{"format":1, "parts":[{}],"ask":"{ask}"}}"#, file_part_json(&part));
        let original = a_store_spelled(store.path(), &header, &[file_part(1, 2)], &[(MACHINE, "m")]);
        assert_eq!(store.get_secret(MACHINE).map_err(|e| e.to_string()), Ok(Some("m".to_string())));
        let at = |needle: &str| {
            let h = 24 + header.find(needle).unwrap_or_else(|| panic!("{needle}"));
            h + needle.len()
        };
        let data = URL_SAFE_NO_PAD.encode(&part.data);
        for (case, i, to) in [
            ("the text line", 0, b'K'),
            ("the length", 23, original[23] ^ 1),
            ("format", at(r#""format":"#), b'7'),
            ("a part's data", at(r#""data":""#), if data.as_bytes()[0] == b'B' { b'C' } else { b'B' }),
            ("a part's id", at(r#""id":""#), b'f'),
            ("ask", at(r#""ask":""#), if ask.as_bytes()[0] == b'A' { b'B' } else { b'A' }),
            ("a space in the header", at(r#""format":1,"#), b'\t'),
        ] {
            let mut bytes = original.clone();
            assert_ne!(bytes[i], to, "{case}");
            bytes[i] = to;
            write(store.path(), &bytes);
            let e = not_open(&store, case);
            if matches!(case, "ask" | "a space in the header" | "a part's data" | "a part's id") {
                assert_eq!(unreadable_at(&e), Some(At::Seal), "{case}: {e}");
            }
        }
    }

    /// An `ask` of 64 KiB is carried byte for byte by every write: a set, a
    /// delete, and a set from a second process. One is arbitrary bytes, one
    /// reads as a part list, and the header is spelled as no encoder here would.
    #[test]
    fn a_non_empty_ask_survives_every_write_byte_for_byte() {
        let part = file_part(1, 2);
        let arbitrary: Vec<u8> = (0..ASK_MAX).map(|i| (i * 7 + i / 251) as u8).collect();
        let a_part_list = format!(r#"[{},{{"kind":"tpm","id":"{}","data":""}}]"#, file_part_json(&file_part(5, 6)), "ab".repeat(16))
            .into_bytes();
        for ask in [arbitrary, a_part_list] {
            let dir = tempfile::tempdir().unwrap();
            let store = store_in(dir.path());
            let header = format!(
                r#"{{ "ask" : "{}", "parts" : [ {} ], "format" : 1 }}"#,
                URL_SAFE_NO_PAD.encode(&ask),
                file_part_json(&part)
            );
            let original = a_store_spelled(store.path(), &header, &[file_part(1, 2)], &[(MACHINE, "m")]);
            let front_before = before_nonce(&original);
            assert_eq!(entries(&store), [(MACHINE.to_string(), "m".to_string())].into());

            store.set_secret(MACHINE, "m2").unwrap();
            store.delete_secret(MACHINE).unwrap();
            store.set_secret(MACHINE, "m3").unwrap();
            assert!(in_another_process("set", store.path()).wait().unwrap().success(), "the other process failed");

            let now = std::fs::read(store.path()).unwrap();
            assert_eq!(before_nonce(&now), front_before, "a byte before the nonce changed");
            assert_eq!(store.get_secret(MACHINE).map_err(|e| e.to_string()), Ok(Some("m3".to_string())));
            assert_eq!(store.get_secret(OPERATOR).map_err(|e| e.to_string()), Ok(Some("from another process".to_string())));
            assert!(matches!(store.how_it_is_kept(), HowKept::Kept { reads_before_it_opens: true, .. }));
        }
    }

    #[test]
    fn an_ask_over_64_kib_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let store = store_in(dir.path());
        a_store(store.path(), &[file_part(1, 2)], &vec![1u8; ASK_MAX], &[(MACHINE, "m")]);
        assert_eq!(store.get_secret(MACHINE).map_err(|e| e.to_string()), Ok(Some("m".to_string())), "64 KiB is within the ceiling");
        let original = a_store(store.path(), &[file_part(1, 2)], &vec![1u8; ASK_MAX + 1], &[(MACHINE, "m")]);
        let e = not_open(&store, "");
        assert_eq!(unreadable_at(&e), Some(At::Header), "{e}");
        assert!(e.to_string().contains("ask is over 65536 bytes"), "{e}");
        assert!(store.set_secret(MACHINE, "x").is_err());
        assert!(matches!(store.how_it_is_kept(), HowKept::Unreadable { at: At::Header, .. }));
        assert_eq!(std::fs::read(store.path()).unwrap(), original);
    }

    #[test]
    fn the_making_writes_an_empty_ask_and_no_call_fills_one() {
        let dir = tempfile::tempdir().unwrap();
        let store = store_in(dir.path());
        store.make().unwrap();
        let made = std::fs::read(store.path()).unwrap();
        assert_eq!(header_of(&made)["ask"], serde_json::json!(""), "the making filled ask");
        assert!(matches!(store.how_it_is_kept(), HowKept::Kept { reads_before_it_opens: false, .. }));
        store.set_secret(MACHINE, "m").unwrap();
        store.set_secret(OPERATOR, "o").unwrap();
        store.delete_secret(MACHINE).unwrap();
        let now = std::fs::read(store.path()).unwrap();
        assert_eq!(before_nonce(&now), before_nonce(&made));
        assert_eq!(header_of(&now)["ask"], serde_json::json!(""));
        assert_eq!(header_of(&now)["parts"].as_array().unwrap().len(), 1);
        assert_eq!(header_of(&now)["parts"][0]["kind"], serde_json::json!("file"));
    }

    #[test]
    fn a_name_not_on_the_devices_list_is_refused_at_a_read_and_a_write() {
        let dir = tempfile::tempdir().unwrap();
        let store = store_in(dir.path());
        store.make().unwrap();
        store.set_secret(MACHINE, "m").unwrap();
        let original = std::fs::read(store.path()).unwrap();
        let refused = DeviceStoreError::NotTheDevices.to_string();
        for name in [
            kdf_labels::master_secret_keychain_key("avery"),
            kdf_labels::identity_signing_key("avery"),
            format!("{}:{}:{}", "kotton", "device_key", "avery"),
            "kotton:device_operational_key:avery".to_string(),
            "Kotton:device_operational_key".to_string(),
            " kotton:device_operator_key".to_string(),
            kdf_labels::org_signing_key("did:kel:org"),
            String::new(),
        ] {
            for (call, answer) in [
                ("read", store.get_secret(&name).map(drop)),
                ("write", store.set_secret(&name, "x")),
                ("delete", store.delete_secret(&name)),
            ] {
                assert!(
                    matches!(&answer, Err(e) if e.to_string().contains(&refused)),
                    "a {call} of {name:?} answered {answer:?}"
                );
            }
        }
        assert_eq!(std::fs::read(store.path()).unwrap(), original, "a refused name was written");
    }

    #[test]
    fn a_write_carries_an_entry_it_does_not_know() {
        let dir = tempfile::tempdir().unwrap();
        let store = store_in(dir.path());
        a_store(store.path(), &[file_part(1, 2)], b"", &[("kotton:a_later_entry", "later"), (MACHINE, "m")]);
        store.set_secret(OPERATOR, "o").unwrap();
        store.delete_secret(MACHINE).unwrap();
        assert_eq!(
            entries(&store),
            [("kotton:a_later_entry".to_string(), "later".to_string()), (OPERATOR.to_string(), "o".to_string())].into()
        );
    }

    #[test]
    fn the_open_tells_its_five_answers_apart() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("base");
        let store = store_in(&base);
        let absent = store.open().unwrap_err();
        assert_eq!(absent, DeviceStoreError::Absent { path: store.path().into() });
        assert!(store.get_secret(MACHINE).is_err());
        assert!(store.set_secret(MACHINE, "m").is_err());
        assert!(store.delete_secret(MACHINE).is_err());
        assert!(!base.exists(), "an absent store made its directory");

        let mut answers = vec![std::mem::discriminant(&absent)];
        let made = || {
            let d = tempfile::tempdir().unwrap();
            store_in(d.path()).make().unwrap();
            std::fs::read(store_in(d.path()).path()).unwrap()
        };
        let made_bytes = made();
        let mut broken_seal = made_bytes.clone();
        *broken_seal.last_mut().unwrap() ^= 1;
        let mut newer = Vec::new();
        {
            let p = file_part_json(&file_part(1, 2));
            newer.extend(sealed(
                &front(format!(r#"{{"format":2,"parts":[{p}],"ask":""}}"#).as_bytes()),
                &key_from_the_text(&[file_part(1, 2)], true),
                1,
                &body(&[]),
            ));
        }
        let mut release = Vec::new();
        {
            let parts = [TestPart { kind: "release", id: [4; ID_LEN], data: vec![] }];
            release.extend(sealed(&front(&header(&parts, b"")), &[0; 32], 1, &body(&[])));
        }
        for (case, bytes, expect) in [
            ("a flat JSON map", br#"{"kotton:device_operational_key":"hex"}"#.to_vec(), "unreadable"),
            ("a truncated file", made_bytes[..made_bytes.len() / 2].to_vec(), "unreadable"),
            ("a body that does not open", broken_seal, "unreadable"),
            ("a release part", release, "closed"),
            ("format 2", newer, "newer"),
        ] {
            write(store.path(), &bytes);
            let e = not_open(&store, "");
            let ok = match expect {
                "unreadable" => matches!(e, DeviceStoreError::Unreadable { .. }),
                "closed" => matches!(&e, DeviceStoreError::Closed { kinds, .. } if kinds == &["release"]),
                _ => matches!(e, DeviceStoreError::Newer { found: 2, .. }),
            };
            assert!(ok, "{case}: {e:?}");
            if expect != "unreadable" || case == "a flat JSON map" {
                answers.push(std::mem::discriminant(&e));
            }
            assert_eq!(std::fs::read(store.path()).unwrap(), bytes, "{case}: the file was written");
        }
        assert_eq!(answers.iter().collect::<std::collections::HashSet<_>>().len(), 4, "four answers that are not open, told apart");
        std::fs::write(store.path(), &made_bytes).unwrap();
        assert_eq!(store.open(), Ok(()), "and the fifth, open");
    }

    #[test]
    fn the_making_refuses_where_a_file_is() {
        let dir = tempfile::tempdir().unwrap();
        let store = store_in(dir.path());
        store.make().unwrap();
        store.set_secret(MACHINE, "m").unwrap();
        let a_store_bytes = std::fs::read(store.path()).unwrap();
        let closed = {
            let parts = [file_part(1, 2), TestPart { kind: "tpm", id: [4; ID_LEN], data: vec![1] }];
            sealed(&front(&header(&parts, b"")), &[0; 32], 1, &body(&[]))
        };
        for (case, bytes) in [
            ("a store", a_store_bytes),
            ("a flat map", br#"{"kotton:device_operational_key":"hex"}"#.to_vec()),
            ("an empty file", Vec::new()),
            ("a closed store", closed),
        ] {
            write(store.path(), &bytes);
            assert_eq!(store.make(), Err(DeviceStoreError::AlreadyThere { path: store.path().into() }), "{case}");
            assert_eq!(std::fs::read(store.path()).unwrap(), bytes, "{case}: the making wrote over it");
        }
    }

    #[test]
    fn a_nonce_is_never_used_twice() {
        let dir = tempfile::tempdir().unwrap();
        let store = store_in(dir.path());
        store.make().unwrap();
        let mut seen = BTreeSet::new();
        seen.insert(nonce(&std::fs::read(store.path()).unwrap()));
        for i in 0..1000 {
            store.set_secret(MACHINE, &i.to_string()).unwrap();
            let now = nonce(&std::fs::read(store.path()).unwrap());
            assert!(seen.insert(now), "write {i} used a nonce again");
        }
        assert_eq!(store.get_secret(MACHINE).map_err(|e| e.to_string()), Ok(Some("999".to_string())));
    }

    /// Two processes, each with its own store over one file, writing at once:
    /// every entry either wrote is there at the end. Names off the list are
    /// written through the store's own change, below the list's check, so each
    /// write is told from every other.
    #[test]
    fn writes_from_two_processes_over_one_store_all_survive() {
        let dir = tempfile::tempdir().unwrap();
        let store = store_in(dir.path());
        store.make().unwrap();
        let mut child = in_another_process("writes", store.path());
        ready_then_wait(store.path(), "parent", "child");
        for i in 0..WRITES_EACH {
            store
                .update_with(&mut system_randomness, |e| {
                    e.insert(format!("parent-{i}"), "p".into());
                })
                .unwrap();
        }
        assert!(child.wait().unwrap().success(), "the child process failed");
        let all = entries(&store);
        let lost: Vec<_> = (0..WRITES_EACH)
            .flat_map(|i| [format!("child-{i}"), format!("parent-{i}")])
            .filter(|k| !all.contains_key(k))
            .collect();
        assert!(lost.is_empty(), "{} of {} entries lost: {:?}", lost.len(), 2 * WRITES_EACH, &lost[..lost.len().min(8)]);
    }

    /// The file is the owner's at the moment each write lands, not only after:
    /// the mode is read when the rename has landed, before anything else is done.
    #[cfg(unix)]
    #[test]
    fn the_store_and_its_lock_are_made_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let seen = std::rc::Rc::new(RefCell::new(Vec::new()));
        let record = std::rc::Rc::clone(&seen);
        LANDED.with(|hook| *hook.borrow_mut() = Some(Box::new(move |p: &Path| record.borrow_mut().push(mode(p)))));
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("base");
        let store = store_in(&base);
        store.make().unwrap();
        store.set_secret(MACHINE, "m").unwrap();
        LANDED.with(|hook| *hook.borrow_mut() = None);
        assert_eq!(*seen.borrow(), vec![0o600, 0o600], "a write landed wider than the owner's");
        assert_eq!(mode(store.path()), 0o600);
        assert_eq!(mode(&store.lock_path()), 0o600);
        assert_eq!(mode(&base.join("system")), 0o700);
        assert!(!store.beside_path().exists());
    }

    #[test]
    fn how_the_store_is_kept_is_read_with_no_key() {
        let dir = tempfile::tempdir().unwrap();
        let store = store_in(dir.path());
        assert_eq!(how_a_store_is_kept(store.path()), HowKept::Absent);
        assert!(!dir.path().join("system").exists());

        store.make().unwrap();
        store.set_secret(MACHINE, "m").unwrap();
        // The body replaced with noise of its length: nothing opens, and the
        // keyless read answers all the same.
        let mut bytes = std::fs::read(store.path()).unwrap();
        let at = before_nonce(&bytes).len() + NONCE_LEN;
        for (i, b) in bytes[at..].iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(31).wrapping_add(17);
        }
        std::fs::write(store.path(), &bytes).unwrap();
        assert!(store.open().is_err(), "precondition: the body does not open");
        let owner_only = if cfg!(unix) { Some(false) } else { None };
        assert_eq!(
            how_a_store_is_kept(store.path()),
            HowKept::Kept { kinds: vec!["file".into()], reads_before_it_opens: false, others_may_read: owner_only }
        );

        let parts = [file_part(1, 2), TestPart { kind: "tpm", id: [3; ID_LEN], data: vec![] }];
        let mut noisy = front(&header(&parts, b"asked"));
        noisy.extend((0..80u8).map(|i| i.wrapping_mul(13)));
        write(store.path(), &noisy);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(store.path(), std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        assert_eq!(
            how_a_store_is_kept(store.path()),
            HowKept::Kept {
                kinds: vec!["file".into(), "tpm".into()],
                reads_before_it_opens: true,
                others_may_read: if cfg!(unix) { Some(true) } else { None },
            }
        );

        // A `file` part whose data is not 32 bytes: the header does not read,
        // and the keyless read says so as the open does.
        let mut short = front(&header(&[TestPart { kind: FILE_KIND, id: [5; ID_LEN], data: vec![1; 31] }], b""));
        short.extend([0u8; 40]);
        write(store.path(), &short);
        assert!(
            matches!(how_a_store_is_kept(store.path()), HowKept::Unreadable { at: At::Header, .. }),
            "a file part of 31 bytes answered {:?}",
            how_a_store_is_kept(store.path())
        );
        assert_eq!(unreadable_at(&not_open(&store, "a file part of 31 bytes")), Some(At::Header));

        write(store.path(), br#"{"kotton:device_operational_key":"hex"}"#);
        assert!(matches!(how_a_store_is_kept(store.path()), HowKept::Unreadable { at: At::TextLine, .. }));
        let p = file_part_json(&file_part(1, 2));
        let mut newer = front(format!(r#"{{"format":2,"parts":[{p}],"ask":""}}"#).as_bytes());
        newer.extend([0u8; 40]);
        write(store.path(), &newer);
        assert_eq!(how_a_store_is_kept(store.path()), HowKept::Newer { found: 2 });
    }

    /// No refusal carries a byte of a part's `data`, an entry or `ask`: each
    /// refusal's text and its debug form, for a file that holds all three where
    /// the refusal is made.
    #[test]
    fn no_refusal_quotes_what_the_file_holds() {
        let dir = tempfile::tempdir().unwrap();
        let store = store_in(dir.path());
        let data = [0x5au8; SECRET_LEN];
        let part = TestPart { kind: FILE_KIND, id: [1; ID_LEN], data: data.to_vec() };
        let data_b64 = URL_SAFE_NO_PAD.encode(data);
        let entry = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
        let ask = b"an ask no refusal says";
        let ask_b64 = URL_SAFE_NO_PAD.encode(ask);
        let held = [
            data_b64.clone(),
            hex::encode(data),
            entry.to_string(),
            ask_b64.clone(),
            String::from_utf8(ask.to_vec()).unwrap(),
        ];
        let parts = std::slice::from_ref(&part);
        let key = key_from_the_text(parts, true);
        let p = file_part_json(&part);
        let the_entry = body(&[(MACHINE, entry)]);
        // A file whose header is `header`, sealed over the entry under the part's key.
        let over = |header: &[u8]| sealed(&front(header), &key, 1, &the_entry);
        let body_that_is = |object: &[u8], length: usize| {
            let mut b = (length as u32).to_be_bytes().to_vec();
            b.extend_from_slice(object);
            sealed(&front(&header(parts, ask)), &key, 1, &b)
        };
        let tpm = [TestPart { kind: "tpm", id: [1; ID_LEN], data: data.to_vec() }];
        let whole = over(&header(parts, ask));

        let cases: Vec<(&str, Vec<u8>)> = vec![
            // A value where a list should be: a parser's own message quotes it.
            ("parts holding a string", over(format!(r#"{{"format":1,"parts":"{data_b64}","ask":"{ask_b64}"}}"#).as_bytes())),
            ("ask a number", over(format!(r#"{{"format":1,"parts":[{p}],"ask":7}}"#).as_bytes())),
            ("a body that is a bare string", body_that_is(format!("\"{entry}\"").as_bytes(), entry.len() + 2)),
            ("a body cut short", body_that_is(&the_entry[4..the_entry.len() - 3], the_entry.len() - 7)),
            ("a seal that does not open", sealed(&front(&header(parts, ask)), &[0; 32], 1, &the_entry)),
            ("a closed store", over(&header(&tpm, ask))),
            ("format 2", over(format!(r#"{{"format":2,"parts":[{p}],"ask":"{ask_b64}"}}"#).as_bytes())),
            ("a field it does not name", over(format!(r#"{{"format":1,"parts":[{p}],"ask":"","{data_b64}":"{entry}"}}"#).as_bytes())),
            ("a flat map", format!(r#"{{"{MACHINE}":"{entry}"}}"#).into_bytes()),
            ("an ask over the ceiling", over(&header(parts, &[ask.as_slice(); 3000].concat()))),
            ("a truncated file", whole[..whole.len() - 30].to_vec()),
            ("a file cut in its header", whole[..60].to_vec()),
        ];
        for (case, bytes) in cases {
            write(store.path(), &bytes);
            let mut said = vec![];
            for e in [
                store.open().map(drop).map_err(|e| e.to_string()),
                store.get_secret(MACHINE).map(drop).map_err(|e| e.to_string()),
                store.set_secret(MACHINE, "x").map_err(|e| e.to_string()),
            ] {
                said.push(e.expect_err(case));
            }
            said.push(format!("{:?}", store.open()));
            said.push(format!("{:?}", how_a_store_is_kept(store.path())));
            for text in &said {
                for value in &held {
                    assert!(!text.contains(value.as_str()), "{case}: a refusal quotes what the file holds: {text}");
                }
            }
        }
    }

    /// **A store is made once, at its named call, where the install holds
    /// nothing a store was made for.** Where it holds people, on the device's
    /// list or by a directory of their own (a link to one included), or the
    /// device's identity, the install was made before the store: refused, with
    /// nothing made, not the directory's store and not its lock, and with both
    /// ways on said. What does not read is never nothing, and is told by its
    /// file's name in the Kotton directory, with the way on. A store that is
    /// there and does not open is its own answer, whatever the install holds,
    /// and is left as it is.
    #[test]
    fn the_devices_store_is_made_only_where_the_install_holds_nothing_a_store_was_made_for() {
        let nothing_made = |base: &Path| {
            let store = DeviceStore::for_base_dir(base);
            assert!(!store.path().exists(), "a store was made at {}", store.path().display());
            assert!(!store.lock_path().exists(), "a lock was made beside {}", store.path().display());
        };

        // Nothing: no list, an empty list, an empty `users/`, a file under
        // `users/`, a link under `users/` that leads nowhere.
        for setup in ["none", "empty list", "empty users dir", "a file under users", "a link to nothing"] {
            let dir = tempfile::tempdir().unwrap();
            match setup {
                "empty list" => write(&dir.path().join("system/users.json"), br#"{"users":[]}"#),
                "empty users dir" => std::fs::create_dir_all(dir.path().join("users")).unwrap(),
                "a file under users" => write(&dir.path().join("users/notes"), b"x"),
                "a link to nothing" => {
                    std::fs::create_dir_all(dir.path().join("users")).unwrap();
                    #[cfg(unix)]
                    std::os::unix::fs::symlink(dir.path().join("gone"), dir.path().join("users/avery")).unwrap();
                }
                _ => {}
            }
            let store = the_devices_store(dir.path());
            assert!(store.is_ok(), "{setup}: {store:?}");
            assert_eq!(store.unwrap().open(), Ok(()), "{setup}: the store made does not open");
            assert_eq!(
                the_devices_store(dir.path()).map(|s| s.path().to_path_buf()),
                Ok(DeviceStore::for_base_dir(dir.path()).path().to_path_buf()),
                "{setup}: a second call does not answer the same store"
            );
        }

        // What a store was made for: people on the list, a person's directory,
        // a link to one, the device's identity.
        for (setup, held) in [
            ("list", Held::People),
            ("directory", Held::People),
            ("link", Held::People),
            ("identity", Held::TheDevicesIdentity),
        ] {
            if setup == "link" && !cfg!(unix) {
                continue;
            }
            let dir = tempfile::tempdir().unwrap();
            match setup {
                "list" => write(&dir.path().join("system/users.json"), br#"{"users":[{"user_id":"avery"}]}"#),
                "directory" => std::fs::create_dir_all(dir.path().join("users").join("avery")).unwrap(),
                "link" => {
                    std::fs::create_dir_all(dir.path().join("elsewhere/avery")).unwrap();
                    std::fs::create_dir_all(dir.path().join("users")).unwrap();
                    #[cfg(unix)]
                    std::os::unix::fs::symlink(dir.path().join("elsewhere/avery"), dir.path().join("users/avery"))
                        .unwrap();
                }
                _ => write(&dir.path().join("device/identity.json"), br#"{"fingerprint":"did:key:z"}"#),
            }
            let answer = the_devices_store(dir.path());
            assert_eq!(
                answer.as_ref().map(|_| ()).map_err(Clone::clone),
                Err(DeviceStoreError::MadeBeforeThis {
                    path: DeviceStore::for_base_dir(dir.path()).path().to_path_buf(),
                    held
                }),
                "{setup}"
            );
            let said = answer.unwrap_err().to_string();
            for way_on in ["if an earlier Kotton made this install, it still runs it", "nothing was moved", "kotton device reset", "ends every identity"] {
                assert!(said.contains(way_on), "{setup}: {way_on:?} is not said: {said}");
            }
            nothing_made(dir.path());
        }

        // What does not read is not nothing, and is named in the directory.
        for (list, named) in [
            (&b"not json"[..], "system/users.json: "),
            (br#"{"people":[]}"#, "system/users.json: no list of users"),
            (br#"{"users":"avery"}"#, "system/users.json: no list of users"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            write(&dir.path().join("system/users.json"), list);
            let answer = the_devices_store(dir.path());
            match &answer {
                Err(DeviceStoreError::WhoIsHereUnread { what, .. }) => {
                    assert!(what.starts_with(named), "{list:?}: {what}");
                    assert!(!what.contains(&*dir.path().to_string_lossy()), "{list:?}: a whole path: {what}");
                }
                other => panic!("{list:?}: {other:?}"),
            }
            let said = answer.unwrap_err().to_string();
            assert!(said.contains("The way on") && said.contains("kotton device reset"), "{list:?}: {said}");
            nothing_made(dir.path());
        }

        // A store that is there and does not open, where the install holds nothing.
        for (case, bytes) in [
            ("a flat map", br#"{"kotton:device_operational_key":"hex"}"#.to_vec()),
            ("a closed store", {
                let parts = [TestPart { kind: "release", id: [4; ID_LEN], data: vec![] }];
                sealed(&front(&header(&parts, b"")), &[0; 32], 1, &body(&[]))
            }),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = DeviceStore::for_base_dir(dir.path()).path().to_path_buf();
            write(&path, &bytes);
            let answer = the_devices_store(dir.path());
            assert!(
                matches!(answer, Err(DeviceStoreError::Unreadable { .. } | DeviceStoreError::Closed { .. })),
                "{case}: {answer:?}"
            );
            assert_eq!(std::fs::read(&path).unwrap(), bytes, "{case}: the file was written");
        }
    }

    /// **The file a write lands is made by that write, owner-only at its
    /// creation**: a file left beside the store by a write that did not finish
    /// is not the one written into.
    #[cfg(unix)]
    #[test]
    fn the_file_a_write_lands_is_made_by_that_write() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let dir = tempfile::tempdir().unwrap();
        let store = store_in(dir.path());
        store.make().unwrap();
        write(&store.beside_path(), b"left");
        std::fs::set_permissions(store.beside_path(), std::fs::Permissions::from_mode(0o644)).unwrap();
        // Kept open, so the number of the file left is not given to another.
        let left = std::fs::File::open(store.beside_path()).unwrap();
        store.set_secret(MACHINE, "m").unwrap();
        let landed = std::fs::metadata(store.path()).unwrap();
        assert_ne!(landed.ino(), left.metadata().unwrap().ino(), "the write landed the file left beside the store");
        assert_eq!(landed.mode() & 0o777, 0o600);
        assert_eq!(store.get_secret(MACHINE).map_err(|e| e.to_string()), Ok(Some("m".to_string())));
    }

    /// **On Windows the store and its lock are the account's alone**: an access
    /// list of one entry, for the account this process runs as, protected from
    /// what the directory passes down.
    #[cfg(windows)]
    #[test]
    fn the_store_and_its_lock_are_the_accounts_alone_on_windows() {
        let dir = tempfile::tempdir().unwrap();
        let store = store_in(dir.path());
        store.make().unwrap();
        store.set_secret(MACHINE, "m").unwrap();
        for path in [store.path().to_path_buf(), store.lock_path()] {
            let list = super::owner_only::read_back(&path).unwrap();
            assert!(list.protected, "{}: the list takes what the directory passes down", path.display());
            assert_eq!(list.entries, 1, "{}: the list has other entries", path.display());
            assert!(list.first_is_this_account, "{}: the entry is not this account's", path.display());
            assert!(list.owner_is_this_account, "{}: the owner is not this account", path.display());
        }
    }

}
