// SPDX-License-Identifier: AGPL-3.0-or-later
//! The host file: a host's line ([`crate::line`]) and one line end, and nothing else.
//!
//! It names no person, no drive and no device, so every person of one host holds the same bytes,
//! and being handed one admits nobody to anything. A computer that has the host finds it by the
//! line's key; one that has nothing dials it with a person's recovery words.
//!
//! [`read`] runs in the program a person chose the file in, and what goes on from there is the
//! line alone. What a file is, its first word says, never its name. What follows the line is not
//! read, so a later form can carry more and this reader still reads the line.

use std::net::SocketAddr;

use crate::ipc::OperatedService;
use crate::kuid_ipc::LineRefusal;
use crate::line::{Code, InstanceLine, InviteCode};
use crate::peer::PairedNode;

/// The most a host file may be, in bytes.
pub const MAX_BYTES: usize = 4096;

/// What a file that is no host file is. It says nothing of what the file holds, which may be
/// anything, a person's words among them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotAHostFile {
    /// It is over [`MAX_BYTES`].
    TooLong,
    /// Its line is a host's invite, which makes its holder somebody the host keeps for.
    Invite,
    /// Its line is not one a device reaches a host by.
    Line(LineRefusal),
}

/// The file of the host `line` is of.
pub fn write(line: &InstanceLine) -> String {
    format!("{}\n", line.to_text())
}

/// The name a file of the host under `key` is given. Nothing reads it.
pub fn name(key: &[u8; 32]) -> String {
    format!("host-{}.kotton-host", hex::encode(&key[..4]))
}

/// The line `held`, a file's bytes, is of: its first that is not blank, past a byte order mark
/// and trimmed.
pub fn read(held: &[u8]) -> Result<String, NotAHostFile> {
    if held.len() > MAX_BYTES {
        return Err(NotAHostFile::TooLong);
    }
    let held = String::from_utf8_lossy(held);
    let text = held.strip_prefix('\u{feff}').unwrap_or(&held);
    line(text.lines().map(str::trim).find(|line| !line.is_empty()).unwrap_or_default())
}

/// `given`, trimmed, where it is the line of a host at an address a device can dial.
pub fn line(given: &str) -> Result<String, NotAHostFile> {
    match (host_at(given), Code::parse(given)) {
        (Ok(_), _) => Ok(given.trim().to_string()),
        (Err(_), Ok(Code::Invite(InviteCode::Vault { .. }))) => Err(NotAHostFile::Invite),
        (Err(why), _) => Err(NotAHostFile::Line(why)),
    }
}

/// The host a line is of: its key, and the address a device dials it at
/// ([`InstanceLine::vault`]); or what is wrong with the line.
pub fn host_at(line: &str) -> Result<([u8; 32], SocketAddr), LineRefusal> {
    InstanceLine::vault(line).map_err(|_| match Code::parse(line) {
        Ok(Code::Line(read)) if read.kind == OperatedService::Vault => LineRefusal::NoAddress,
        Ok(_) => LineRefusal::AnotherKind,
        Err(_) => LineRefusal::NotWhole,
    })
}

/// The line of the host `node` is, as this computer reaches it, and the address in it: the key
/// the node was paired under, and the first address recorded for it that a line can carry, which
/// an IPv6 address with a zone is not. `None` where no such address is recorded.
pub fn line_of(node: &PairedNode) -> Option<(InstanceLine, SocketAddr)> {
    node.addresses.iter().find_map(|at| {
        let line = InstanceLine::new(OperatedService::Vault, &at.to_string(), node.public_key).ok()?;
        Some((line, *at))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINE: &str = "kotton-instance:vault:0707070707070707070707070707070707070707070707070707070707070707@01020007011e1ecb007109";

    /// A host's invite, whole.
    fn invite() -> String {
        let of = |relay: &str| InstanceLine::new(OperatedService::Relay, relay, [8; 32]).unwrap();
        let relay_addresses = of("http://203.0.113.9:7700").addresses.unwrap();
        InviteCode::Vault { key: [7; 32], words: "amber-basin-cedar".into(), relay_key: [8; 32], relay_addresses }.to_text()
    }

    /// **The file is the host's line and a line end**, to the byte: what writes it is given a line
    /// and nothing more, so it can name no person, drive or device.
    #[test]
    fn the_file_is_the_hosts_line_and_a_line_end_and_nothing_else() {
        let line = InstanceLine::new(OperatedService::Vault, "203.0.113.9:7710", [7; 32]).unwrap();
        let file = write(&line);
        assert_eq!(file, format!("{LINE}\n"));
        assert_eq!(file.len(), 110);
        assert!(file.is_ascii());
    }

    #[test]
    fn a_file_reads_back_as_its_line_whatever_a_mail_did_to_its_ends() {
        for held in [
            format!("{LINE}\n"),
            LINE.to_string(),
            format!("{LINE}\r\n"),
            format!("\u{feff}{LINE}\r\n"),
            format!("\r\n  \n\t{LINE}  \r\n"),
            format!("{LINE}\n\nSent from a phone\n"),
            format!("{LINE}\n{}", "\n".repeat(MAX_BYTES - LINE.len() - 1)),
        ] {
            assert_eq!(read(held.as_bytes()).as_deref(), Ok(LINE), "{held:?}");
        }
        // Bytes that are no text, after the line.
        assert_eq!(read(&[LINE.as_bytes(), b"\n\xff\xfe"].concat()).as_deref(), Ok(LINE));
    }

    /// **What is no host file is refused by kind**, and the refusal holds nothing of the file.
    #[test]
    fn what_is_no_host_file_is_refused_by_kind_and_never_repeated() {
        let relay = InstanceLine::new(OperatedService::Relay, "http://203.0.113.9:7700", [7; 32]).unwrap().to_text();
        let nowhere = InstanceLine::new(OperatedService::Vault, "", [7; 32]).unwrap().to_text();
        let words = ["abandon"; 24].join(" ");
        let long = format!("{LINE}\n{}", " ".repeat(MAX_BYTES));
        for (held, why) in [
            (long.as_str(), NotAHostFile::TooLong),
            (&relay, NotAHostFile::Line(LineRefusal::AnotherKind)),
            (&nowhere, NotAHostFile::Line(LineRefusal::NoAddress)),
            (&words, NotAHostFile::Line(LineRefusal::NotWhole)),
            (&LINE[..60], NotAHostFile::Line(LineRefusal::NotWhole)),
            (&format!("my host\n{LINE}"), NotAHostFile::Line(LineRefusal::NotWhole)),
            ("", NotAHostFile::Line(LineRefusal::NotWhole)),
        ] {
            assert_eq!(read(held.as_bytes()), Err(why), "{held:?}");
        }
        let said = format!("{:?}", read(words.as_bytes()));
        assert!(!said.contains("abandon"), "{said}");
    }

    /// **An invite is an invite**, in a file of any name: nothing of it is read as a host's line.
    #[test]
    fn an_invite_reads_as_an_invite_and_never_as_a_host() {
        assert_eq!(read(format!("{}\n", invite()).as_bytes()), Err(NotAHostFile::Invite));
        assert_eq!(line(&invite()), Err(NotAHostFile::Invite));
        assert_eq!(host_at(&invite()), Err(LineRefusal::AnotherKind));
    }

    #[test]
    fn the_name_is_of_the_key_and_nothing_else() {
        let mut key = [7; 32];
        key[0] = 0xab;
        assert_eq!(name(&key), "host-ab070707.kotton-host");
    }
}
