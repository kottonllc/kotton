// SPDX-License-Identifier: AGPL-3.0-or-later
//! Where a host is, read for a host file and taken from one.
//!
//! [`line_at`] reads the line of a host of the person's as this computer reaches it. [`open`] is
//! the other way: a host this computer already has as its person's is dialled where a line says it
//! is, and the address is kept once the host has answered there under its key and admitted this
//! computer. Until then the address held stands, and the row is not touched.
//!
//! A line is text anyone can write, and being handed one is no pairing: a key this computer does
//! not have is dialled nowhere and adds nothing. A host is found by its key and by nothing else.

use std::collections::HashSet;
use std::future::Future;
use std::io;
use std::sync::{Arc, RwLock};

use kotton_peer::daemon::{db as rows, drives, nodes};
use kotton_schemas::membership::Posture;
use kotton_wire::ipc::{HostOpened, UserResponse};
use kotton_wire::line::InstanceLine;
use kotton_wire::peer::PairedNode;
use sqlx::SqlitePool;

/// Whether `row` says that it is a host's.
fn is_a_host(row: &PairedNode) -> bool {
    row.posture.as_deref() == Some(Posture::BlindStorage.as_str())
}

/// The line of the host `user_id` has under `host_key` (64 hex) as this computer reaches it; for
/// `None`, of the one host their drives are kept on.
pub async fn line_at(db: &Arc<SqlitePool>, user_id: &str, host_key: Option<&str>) -> io::Result<UserResponse> {
    let refused = |message: String| Ok(UserResponse::Error { message });
    let host = match host_key {
        Some(key) => {
            let held = rows::list_paired_nodes(db, user_id).await?;
            let key = hex::decode(key).ok().and_then(|key| <[u8; 32]>::try_from(key).ok());
            match key.and_then(|key| rows::reached_through(&held, &key).filter(|row| is_a_host(row)).cloned()) {
                Some(host) => host,
                None => return refused("this computer has no host of yours under that key".into()),
            }
        }
        None => {
            // Where no drive is known to be kept on any, as before a first pass, every host there is.
            let mut on = drives::kept(db, user_id).await?;
            if on.is_empty() {
                on = drives::list(db, user_id).await?;
            }
            let mut hosts: Vec<PairedNode> = Vec::new();
            for drive in on {
                if !hosts.iter().any(|host| host.public_key == drive.vault_key) {
                    hosts.push(drive.node);
                }
            }
            match hosts.len() {
                0 => return refused("this computer has no host of yours that keeps a drive".into()),
                1 => hosts.remove(0),
                _ => {
                    let names: Vec<String> = hosts.iter().map(|host| format!("'{}'", host.id)).collect();
                    return refused(format!("your drives are on more than one host ({}): say which", names.join(", ")));
                }
            }
        }
    };
    let line = kotton_wire::host_file::line_of(&host).map(|(line, _)| line.to_text());
    Ok(UserResponse::HostLine { host_key: hex::encode(host.public_key), host: host.id, line })
}

/// Reach the host `line` is of where it says, if it is one `user_id` has here (module doc). `dial`
/// opens a connection to a node at the address it is handed with, and no other way
/// ([`kotton_peer::dialer::Dialer::connect_itself`]); `passes` starts one pass, and is not waited
/// for. `admitted` is the set the person's paired keys are admitted from.
pub async fn open<D, P>(
    db: &Arc<SqlitePool>,
    admitted: &Arc<RwLock<HashSet<kotton_crypto::ed25519::VerifyingKey>>>,
    user_id: &str,
    line: &str,
    dial: impl FnOnce(PairedNode) -> D,
    passes: impl FnOnce() -> P,
) -> io::Result<UserResponse>
where
    D: Future<Output = anyhow::Result<()>>,
    P: Future<Output = ()>,
{
    let (key, at) = match kotton_wire::host_file::host_at(line) {
        Ok(host) => host,
        Err(why) => {
            return Ok(UserResponse::HostOpened { host_key: String::new(), host: None, came: HostOpened::NotALine(why) })
        }
    };
    let came = |host: Option<&str>, came| {
        Ok(UserResponse::HostOpened { host_key: hex::encode(key), host: host.map(str::to_string), came })
    };
    let held = rows::list_paired_nodes(db, user_id).await?;
    let Some(row) = rows::reached_through(&held, &key) else {
        let named = every_address(line);
        let there = held.iter().find(|row| is_a_host(row) && row.addresses.iter().any(|at| named.contains(at)));
        return match there {
            Some(other) => came(Some(&other.id), HostOpened::AnotherHostThere),
            None => came(None, HostOpened::NotHeld),
        };
    };
    // A row that says nothing of what it is may be a host's, added by its address and key alone.
    if row.posture.is_some() && !is_a_host(row) {
        return came(Some(&row.id), HostOpened::NotAHost);
    }
    // A copy of the row at the one address: the row itself is what every pass dials by.
    match dial(PairedNode { addresses: vec![at], ..row.clone() }).await {
        Ok(()) => {}
        Err(e) if e.is::<kotton_peer::nat::NatError>() => return came(Some(&row.id), HostOpened::NoAnswer),
        // The host's own answer, under its key, is the one error of the handshake's kind a dial
        // to an address ends in.
        Err(e) if e.is::<kotton_sys::net::TransportError>() => return came(Some(&row.id), HostOpened::NotAdmitted),
        Err(e) => return Ok(UserResponse::Error { message: format!("{e}; nothing was changed") }),
    }
    let as_before = row.addresses.first() == Some(&at);
    if !as_before && nodes::peer_readdress(db, admitted, user_id, &key, at).await?.is_none() {
        // Removed here while it was dialled.
        return came(None, HostOpened::NotHeld);
    }
    passes().await;
    came(Some(&row.id), if as_before { HostOpened::AsBefore } else { HostOpened::Reached })
}

/// Every address of `line` that a device could dial a host at.
fn every_address(line: &str) -> Vec<std::net::SocketAddr> {
    let list = InstanceLine::parse(line).ok().and_then(|line| line.addresses?.read().ok()).unwrap_or_default();
    list.iter().filter_map(kotton_wire::address::Address::vault_socket).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::users::recover::tests::agent_db;
    use kotton_wire::ipc::OperatedService;
    use kotton_wire::kuid_ipc::LineRefusal;
    use std::cell::{Cell, RefCell};
    use std::net::SocketAddr;

    const HELD: &str = "203.0.113.9:7710";
    const NEW: &str = "198.51.100.4:7711";

    fn key(n: u8) -> [u8; 32] {
        ed25519_dalek::SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes()
    }

    fn line(n: u8, at: &str) -> String {
        InstanceLine::new(OperatedService::Vault, at, key(n)).unwrap().to_text()
    }

    async fn paired(db: &Arc<SqlitePool>, label: &str, n: u8, at: &str, posture: Option<&str>) {
        let verifying = kotton_crypto::ed25519::VerifyingKey::from_bytes(&key(n)).unwrap();
        rows::insert_paired_node(db, label, "sam", &verifying, &format!("[\"{at}\"]"), 0, posture).await.unwrap();
    }

    /// Sam's computer: the host `study` under key 9, at [`HELD`], and their `laptop` under key 6.
    async fn sams() -> Arc<SqlitePool> {
        let db = agent_db().await;
        paired(&db, "study", 9, HELD, Some("blind-storage")).await;
        paired(&db, "laptop", 6, "203.0.113.20:7710", Some("full")).await;
        db
    }

    async fn rows_of(db: &Arc<SqlitePool>) -> String {
        format!("{:?}", rows::list_paired_nodes(db, "sam").await.unwrap())
    }

    /// How a dial the test holds ends.
    enum Ends {
        Admitted,
        NotAdmitted,
        NoAnswer,
    }

    /// What came of one open: its answer, the nodes that were dialled, and the passes started.
    struct Opened {
        host: Option<String>,
        came: HostOpened,
        dialled: Vec<PairedNode>,
        passes: u32,
    }

    /// Open `line` on `db`, whose dial ends as `ends` says, with the rows as they were until then.
    async fn opened(db: &Arc<SqlitePool>, line: &str, ends: Ends) -> Opened {
        let (dialled, passes) = (RefCell::new(Vec::new()), Cell::new(0));
        let before = rows_of(db).await;
        let dial = |node: PairedNode| {
            dialled.borrow_mut().push(node);
            async {
                assert_eq!(rows_of(db).await, before, "a row was written before the host answered");
                match ends {
                    Ends::Admitted => Ok(()),
                    Ends::NotAdmitted => Err(kotton_sys::net::TransportError::NotAdmitted.into()),
                    Ends::NoAnswer => Err(kotton_peer::nat::NatError::AllPathsFailed.into()),
                }
            }
        };
        let answer = open(db, &Default::default(), "sam", line, dial, || async { passes.set(passes.get() + 1) }).await;
        let UserResponse::HostOpened { host, came, .. } = answer.unwrap() else { panic!("not what was asked") };
        Opened { host, came, dialled: dialled.into_inner(), passes: passes.into_inner() }
    }

    fn at(node: &PairedNode) -> Vec<String> {
        node.addresses.iter().map(SocketAddr::to_string).collect()
    }

    /// **The address in a line is kept once the host has admitted this computer there**, and not
    /// before: the dial is to that address alone, under the key held, and nothing else of the row
    /// changes with it. One pass starts.
    #[tokio::test]
    async fn a_host_held_is_kept_at_the_files_address_only_once_it_admits_there() {
        for posture in [Some("blind-storage"), None] {
            let db = agent_db().await;
            paired(&db, "study", 9, HELD, posture).await;
            let got = opened(&db, &line(9, NEW), Ends::Admitted).await;
            assert_eq!((got.came, got.host.as_deref(), got.passes), (HostOpened::Reached, Some("study"), 1));
            assert_eq!(got.dialled.len(), 1);
            assert_eq!((got.dialled[0].public_key, at(&got.dialled[0])), (key(9), vec![NEW.to_string()]));
            let held = rows::list_paired_nodes(&db, "sam").await.unwrap();
            assert_eq!(held.len(), 1);
            assert_eq!((held[0].id.as_str(), at(&held[0]), held[0].posture.as_deref()), ("study", vec![NEW.to_string()], posture));
        }
    }

    #[tokio::test]
    async fn a_host_that_does_not_answer_keeps_the_address_held() {
        let db = sams().await;
        let before = rows_of(&db).await;
        let got = opened(&db, &line(9, NEW), Ends::NoAnswer).await;
        assert_eq!((got.came, got.host.as_deref(), got.passes), (HostOpened::NoAnswer, Some("study"), 0));
        assert_eq!(rows_of(&db).await, before);
    }

    #[tokio::test]
    async fn a_host_that_does_not_admit_this_computer_changes_nothing() {
        let db = sams().await;
        let before = rows_of(&db).await;
        let got = opened(&db, &line(9, NEW), Ends::NotAdmitted).await;
        assert_eq!((got.came, got.host.as_deref(), got.passes), (HostOpened::NotAdmitted, Some("study"), 0));
        assert_eq!(rows_of(&db).await, before);
    }

    /// **A key this computer does not have is dialled nowhere**, and no row comes of it. Nor does
    /// one come of what is no host's line.
    #[tokio::test]
    async fn a_key_not_held_is_dialled_nowhere_and_adds_nothing() {
        let db = sams().await;
        let before = rows_of(&db).await;
        for (given, came) in [
            (line(5, NEW), HostOpened::NotHeld),
            ("a line of no host".to_string(), HostOpened::NotALine(LineRefusal::NotWhole)),
            (line(9, ""), HostOpened::NotALine(LineRefusal::NoAddress)),
        ] {
            let got = opened(&db, &given, Ends::Admitted).await;
            assert_eq!((got.came, got.host, got.dialled.len(), got.passes), (came, None, 0, 0), "{given}");
        }
        // Nor is another person's host on this computer the one who asks's.
        let (dial, passes) = (|_| async { panic!("dialled") }, || async { panic!("a pass") });
        let answer = open(&db, &Default::default(), "lee", &line(9, NEW), dial, passes).await.unwrap();
        assert!(matches!(answer, UserResponse::HostOpened { host: None, came: HostOpened::NotHeld, .. }), "{answer:?}");
        assert_eq!(rows_of(&db).await, before);
    }

    /// **Another key at the address of a host held is another host's**, whatever place the address
    /// has in the line, and the one held stays.
    #[tokio::test]
    async fn another_key_at_an_address_held_changes_nothing() {
        let db = sams().await;
        let before = rows_of(&db).await;
        let got = opened(&db, &line(5, HELD), Ends::Admitted).await;
        assert_eq!((got.came, got.host.as_deref(), got.dialled.len(), got.passes), (HostOpened::AnotherHostThere, Some("study"), 0, 0));
        let list = [NEW, HELD].map(|at| kotton_wire::address::Address::vault_from_text(at).unwrap());
        let addresses = Some(kotton_wire::address::AddressList::write(&list).unwrap());
        let second = InstanceLine { addresses, ..InstanceLine::parse(&line(5, NEW)).unwrap() }.to_text();
        let got = opened(&db, &second, Ends::Admitted).await;
        assert_eq!((got.came, got.host.as_deref(), got.dialled.len()), (HostOpened::AnotherHostThere, Some("study"), 0));
        let got = opened(&db, &line(5, "203.0.113.20:7710"), Ends::Admitted).await;
        assert_eq!((got.came, got.host), (HostOpened::NotHeld, None), "a computer of theirs is no host there");
        assert_eq!(rows_of(&db).await, before);
    }

    #[tokio::test]
    async fn a_key_held_as_a_computer_is_no_host() {
        let db = sams().await;
        let before = rows_of(&db).await;
        let got = opened(&db, &line(6, NEW), Ends::Admitted).await;
        assert_eq!((got.came, got.host.as_deref(), got.dialled.len(), got.passes), (HostOpened::NotAHost, Some("laptop"), 0, 0));
        assert_eq!(rows_of(&db).await, before);
    }

    #[tokio::test]
    async fn the_address_held_already_starts_a_pass_and_writes_nothing() {
        let db = sams().await;
        let before = rows_of(&db).await;
        let got = opened(&db, &line(9, HELD), Ends::Admitted).await;
        assert_eq!((got.came, got.host.as_deref(), got.dialled.len(), got.passes), (HostOpened::AsBefore, Some("study"), 1, 1));
        assert_eq!(rows_of(&db).await, before);
    }

    /// **With no key the line is of the one host there is, and of several each is named**; once a
    /// drive is known to be on one of them, that one is meant. A computer has no host's line.
    #[tokio::test]
    async fn the_line_read_is_of_the_one_host_there_is_or_of_the_key_asked() {
        let db = sams().await;
        let asked = |host_key: Option<String>| {
            let db = Arc::clone(&db);
            async move {
                match line_at(&db, "sam", host_key.as_deref()).await.unwrap() {
                    UserResponse::HostLine { host_key, host, line } => Ok((host_key, host, line)),
                    UserResponse::Error { message } => Err(message),
                    other => panic!("{other:?}"),
                }
            }
        };
        let study = (hex::encode(key(9)), "study".to_string(), Some(line(9, HELD)));
        assert!(asked(None).await.is_err(), "no host keeps a drive yet");
        drives::record(&db, "sam", &key(9)).await.unwrap();
        assert_eq!(asked(None).await, Ok(study.clone()));
        assert_eq!(asked(Some(hex::encode(key(9)))).await, Ok(study.clone()));
        paired(&db, "desk", 7, "203.0.113.21:7710", None).await;
        for none in [hex::encode(key(6)), hex::encode(key(7)), hex::encode(key(5)), "study".into()] {
            assert!(asked(Some(none)).await.is_err());
        }

        let verifying = kotton_crypto::ed25519::VerifyingKey::from_bytes(&key(8)).unwrap();
        rows::insert_paired_node(&db, "office", "sam", &verifying, "[]", 0, Some("blind-storage")).await.unwrap();
        drives::record(&db, "sam", &key(8)).await.unwrap();
        let several = asked(None).await.unwrap_err();
        assert!(several.contains("'study'") && several.contains("'office'"), "{several}");
        assert_eq!(asked(Some(hex::encode(key(8)))).await, Ok((hex::encode(key(8)), "office".into(), None)), "no address, no line");

        let drive = drives::Listed { tree: "t1".into(), name: "personal".into(), id: "first".into(), called: None };
        drives::reconcile(&db, "sam", &key(9), &[drive]).await.unwrap();
        assert_eq!(asked(None).await, Ok(study));
    }
}
