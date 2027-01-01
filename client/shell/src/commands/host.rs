// SPDX-License-Identifier: AGPL-3.0-or-later
//! `host here`: a host on this computer, which the daemon makes once and keeps for as long as
//! Kotton is open, and is up on the person's home network alone. `host home` says which that is.
//! `host file` writes where a host of the person's is reached, as a host file
//! ([`kotton_wire::host_file`]), and `host open` reads one and reaches a host this computer has
//! there. The other words of `host` are not built.

use anyhow::Result;
use async_trait::async_trait;
use kotton_schemas::membership::Posture;
use kotton_wire::host_file::{self, NotAHostFile};
use kotton_wire::ipc::{HostNetwork, HostOpened};
use kotton_wire::line::InstanceLine;
use kotton_wire::peer::PairedNode;

use super::{Command, CommandOutput, Verb};
use crate::out::Out;
use crate::recover::{host_file_at, FileRefused};
use crate::state::ShellState;

pub struct HostCommand;

const HELP: &str = "\
host — a host you keep

USAGE:
  host here                set up a host on this computer, or show its line
  host home                say whether the network you are on is your home network:
                           your host is up there and nowhere else
  host file [<host>]       save where a host is reached, as a host file, in the folder
                           you are in: its key and its address, and nothing of you
  host open <file>         reach a host this computer has where its host file says it is

With no <host>, `host file` is for the host your drives are on. Open the file on your
other computers, or give it with your words to `kotton id recover`.

Exit 0 when done, 1 when refused or the host was not reached, 2 for a line that is not
one of the above or a file that is no host file.";

const IS_IT_HOME: &str = "Is this your home network? [y/N]";

/// Said where a home network is kept and the question got neither a yes nor a no.
const UNCHANGED: &str = "Nothing was changed.";

#[async_trait]
impl Command for HostCommand {
    fn verbs(&self) -> &'static [Verb] {
        const VERBS: &[Verb] = &[Verb::current("here"), Verb::current("home"), Verb::current("file"), Verb::current("open")];
        VERBS
    }

    fn help_text(&self) -> &'static str {
        HELP
    }

    async fn execute(&self, args: &[String], state: &mut ShellState) -> Result<CommandOutput> {
        let sets_up = match args {
            [word] if word == "here" => true,
            [word] if word == "home" => false,
            [word] if word == "file" => return file(None, state).await,
            [word, host] if word == "file" => return file(Some(host), state).await,
            [word, given] if word == "open" => return open(given, state).await,
            _ => return Ok(CommandOutput::usage("usage: host here | host home | host file [<host>] | host open <file>", None)),
        };
        Ok(match said_of_the_host(sets_up, state).await? {
            Ok(said) => CommandOutput::shapes(said),
            Err(e) => CommandOutput::fail(e.to_string(), None),
        })
    }
}

/// Set the host up where `sets_up`, ask of the network where there is something to ask, and say
/// how the host stands, its line last but for what follows from the network.
async fn said_of_the_host(sets_up: bool, state: &mut ShellState) -> Result<std::io::Result<Vec<Out>>> {
    let (client, user_id) = (state.client.clone(), state.user_id.clone());
    let mut said = Vec::new();
    if sets_up {
        match client.lock().await.host_set_up(&user_id).await {
            Ok((_, true)) => said.push(Out::Note("This computer keeps your host while Kotton is open.".into())),
            Ok((_, false)) => {}
            Err(e) => return Ok(Err(e)),
        }
    }
    let asked = client.lock().await.host_home(&user_id, None).await;
    let (mut line, mut network) = match asked {
        Ok(stands) => stands,
        Err(e) => return Ok(Err(e)),
    };
    if asks(sets_up, network) {
        match state.ask(&mut said, IS_IT_HOME)?.map(|answer| is_home(&answer)) {
            Some(Some(is_home)) => {
                (line, network) = match client.lock().await.host_home(&user_id, Some(is_home)).await {
                    Ok(stands) => stands,
                    Err(e) => return Ok(Err(e)),
                };
            }
            Some(None) if network != HostNetwork::NotSaid => said.push(Out::Note(UNCHANGED.into())),
            Some(None) | None => {}
        }
    }
    said.push(Out::Data(line));
    said.extend(follows(network).map(|note| Out::Note(note.into())));
    Ok(Ok(said))
}

/// `host file [<host>]`: the host file of a host, in the folder the program runs in.
async fn file(named: Option<&str>, state: &mut ShellState) -> Result<CommandOutput> {
    let (client, user_id) = (state.client.clone(), state.user_id.clone());
    let mut client = client.lock().await;
    let host_key = match named {
        None => None,
        Some(named) => match client.list_nodes(&user_id).await.map(|nodes| the_host(named, &nodes.rows)) {
            Ok(Ok(key)) => Some(hex_of(key)),
            Ok(Err(refused)) => return Ok(CommandOutput::fail(refused, None)),
            Err(e) => return Ok(CommandOutput::fail(e.to_string(), None)),
        },
    };
    let (host, line) = match client.host_line(&user_id, host_key.as_deref()).await {
        Ok(read) => read,
        Err(e) => return Ok(CommandOutput::fail(e.to_string(), None)),
    };
    let Some(line) = line else {
        return Ok(CommandOutput::fail(format!("this computer has no address for '{host}', so there is no file to write"), None));
    };
    let written = InstanceLine::vault(&line).and_then(|(key, at)| Ok((host_file::write(&InstanceLine::parse(&line)?), key, at)));
    let (held, key, at) = match written {
        Ok(written) => written,
        Err(e) => return Ok(CommandOutput::fail(e, None)),
    };
    let saved = std::env::current_dir().map(|folder| folder.join(host_file::name(&key))).and_then(|path| {
        std::fs::write(&path, held)?;
        Ok(path)
    });
    Ok(match saved {
        Ok(path) => CommandOutput::shapes(saved_said(&host, &path, &at)),
        Err(e) => CommandOutput::fail(format!("the host file was not written: {e}"), None),
    })
}

/// The key of the host of `nodes` that `named` names: by its label, its DID or its key, 64 hex.
fn the_host(named: &str, nodes: &[PairedNode]) -> std::result::Result<[u8; 32], String> {
    let hosts: Vec<&PairedNode> =
        nodes.iter().filter(|n| n.posture.as_deref() == Some(Posture::BlindStorage.as_str())).collect();
    let is = |n: &&&PairedNode| n.id == named || n.device_did.to_string() == named || hex_of(n.public_key) == named;
    match hosts.iter().filter(is).collect::<Vec<_>>()[..] {
        [host] => Ok(host.public_key),
        [] if hosts.is_empty() => Err(format!("this computer has no host called '{named}', or any other")),
        [] => {
            let names: Vec<String> = hosts.iter().map(|n| format!("'{}'", n.id)).collect();
            Err(format!("this computer has no host called '{named}'; it has {}", names.join(", ")))
        }
        ref several => {
            let dids: Vec<String> = several.iter().map(|n| n.device_did.to_string()).collect();
            Err(format!("'{named}' is what {} of your hosts are called: say which by its DID, {}", several.len(), dids.join(" or ")))
        }
    }
}

fn hex_of(key: [u8; 32]) -> String {
    key.iter().map(|b| format!("{b:02x}")).collect()
}

/// What `host file` says of the file it wrote at `path`, for a host reached at `at`.
fn saved_said(host: &str, path: &std::path::Path, at: &std::net::SocketAddr) -> Vec<Out> {
    let mut said = vec![Out::Note(format!("Saved where '{host}' is reached:")), Out::Data(path.display().to_string())];
    if !super::id::is_dialable_from_a_wiped_device(at) {
        said.push(Out::Note(format!("{at} is a private address: this file reaches '{host}' on your home network only.")));
    }
    said
}

/// `host open <file>`: the host in a host file, or in its line as typed, reached where it says.
async fn open(given: &str, state: &mut ShellState) -> Result<CommandOutput> {
    let line = match line_in(given) {
        Ok(line) => line,
        Err(why) => return Ok(CommandOutput::usage(why, None)),
    };
    let at = InstanceLine::vault(&line).map(|(_, at)| at.to_string()).unwrap_or_default();
    let (client, user_id) = (state.client.clone(), state.user_id.clone());
    let opened = client.lock().await.host_open(&user_id, &line).await;
    Ok(match opened {
        Ok((host, came)) => match opened_said(host.as_deref().unwrap_or("the host"), &at, came) {
            Ok(reached) => CommandOutput::shapes(vec![Out::Note(reached)]),
            Err(not) => CommandOutput::fail(not, None),
        },
        Err(e) => CommandOutput::fail(e.to_string(), None),
    })
}

/// The host's line in `given`, a line or the path of a host file. The refusal repeats nothing of
/// what a file holds.
fn line_in(given: &str) -> std::result::Result<String, String> {
    let not = match host_file::line(given) {
        Ok(line) => return Ok(line),
        Err(not) => not,
    };
    let (what, not) = match host_file_at(given) {
        Some(Ok(line)) => return Ok(line),
        Some(Err(FileRefused::Unread(e))) => return Err(format!("the file '{given}' could not be read: {e}")),
        Some(Err(FileRefused::Held(not))) => (format!("the file '{given}'"), not),
        None if not == NotAHostFile::Invite => ("this".to_string(), not),
        None => return Err("there is no file there, and that is not a host's line".to_string()),
    };
    Err(match not {
        NotAHostFile::Invite => "This is an invite, not a host file. `drive enrol` takes it.".to_string(),
        NotAHostFile::TooLong => format!("{what} is over 4 KB, so it is no host file"),
        NotAHostFile::Line(_) => format!("{what} does not start with the line of a host this computer can reach, so it is no host file"),
    })
}

/// What is said of an open: `Ok` where the host is reached. `host` is what this computer calls what
/// the answer is about, and `at` the address in the file.
fn opened_said(host: &str, at: &str, came: HostOpened) -> std::result::Result<String, String> {
    Err(match came {
        HostOpened::Reached | HostOpened::AsBefore => return Ok(format!("'{host}' is reached at {at}.")),
        HostOpened::NoAnswer => format!("'{host}' did not answer at the address in this file. Nothing was changed."),
        HostOpened::NotAdmitted => format!(
            "'{host}' answered and did not take this computer. Nothing was changed. Open the file again; if it still \
             does not, add this computer (`device add`) from one of yours that uses '{host}'."
        ),
        HostOpened::NotHeld => "This computer does not have that host. If it is yours, sync once with a host this \
             computer has, or add this computer again from one that uses it."
            .to_string(),
        HostOpened::AnotherHostThere => {
            format!("The host this computer has at that address is '{host}', and this file is another host's. Nothing was changed.")
        }
        HostOpened::NotAHost => format!("That key is '{host}', which is not a host."),
        HostOpened::NotALine(_) => "That is not the line of a host this computer can reach. Nothing was changed.".to_string(),
    })
}

/// The answer to the question: a yes, a no, or neither, which a bare Enter is and which changes
/// nothing.
fn is_home(answer: &str) -> Option<bool> {
    match answer.trim().to_ascii_lowercase().as_str() {
        "y" | "yes" => Some(true),
        "n" | "no" => Some(false),
        _ => None,
    }
}

/// Whether to ask of the network: at `host here` where no home network was said yet, and at `host
/// home` wherever there is a network to ask of.
fn asks(sets_up: bool, network: HostNetwork) -> bool {
    match network {
        HostNetwork::NotSaid => true,
        HostNetwork::Home | HostNetwork::Elsewhere => !sets_up,
        HostNetwork::CannotTell | HostNetwork::SameMachine => false,
    }
}

/// What the network comes to for the host.
fn follows(network: HostNetwork) -> Option<&'static str> {
    match network {
        HostNetwork::Home => Some("Your host is up on this network, and stops when this computer leaves it."),
        HostNetwork::Elsewhere => Some("This is not your home network, so your host is stopped until this computer is back there."),
        HostNetwork::NotSaid => Some("Your host is stopped until you say which network is home. On that network, say `host home`."),
        HostNetwork::CannotTell => Some("This computer cannot tell which network it is on, so your host is stopped."),
        HostNetwork::SameMachine => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// **Where the network cannot be told nothing is asked**, by either word; `host here` asks where
    /// no home was said, and `host home` asks again where one was.
    #[test]
    fn where_the_router_cannot_be_read_nothing_is_asked() {
        use HostNetwork::*;
        let asked = |sets_up| [Home, Elsewhere, NotSaid, CannotTell, SameMachine].map(|network| asks(sets_up, network));
        assert_eq!(asked(true), [false, false, true, false, false]);
        assert_eq!(asked(false), [true, true, true, false, false]);
    }

    /// **Only a no that was typed is a no**: a bare Enter, and what is neither, says nothing to the
    /// daemon, so a mark that is kept stays.
    #[test]
    fn a_bare_enter_is_no_answer() {
        for (typed, answer) in [
            ("\n", None), ("", None), ("  \r\n", None), ("maybe\n", None),
            ("n\n", Some(false)), ("No\r\n", Some(false)), ("y\n", Some(true)), (" YES ", Some(true)),
        ] {
            assert_eq!(is_home(typed), answer, "{typed:?}");
        }
    }

    /// A host that is up on the home network is said to be up, and every other but one kept to this
    /// computer is said to be stopped.
    #[test]
    fn a_host_that_is_stopped_is_said_to_be() {
        use HostNetwork::*;
        assert!(follows(Home).is_some_and(|note| note.contains("is up")));
        for network in [Elsewhere, NotSaid, CannotTell] {
            assert!(follows(network).is_some_and(|note| note.contains("is stopped")), "{network:?}");
        }
        assert_eq!(follows(SameMachine), None);
    }

    fn node(label: &str, n: u8, posture: Option<&str>) -> PairedNode {
        PairedNode {
            id: label.into(),
            device_did: kotton_wire::did::Did::new("key", format!("z{n}")),
            public_key: [n; 32],
            paired_at: 0,
            addresses: vec![format!("203.0.113.{n}:7710").parse().unwrap()],
            relay_url: None,
            posture: posture.map(str::to_string),
        }
    }

    /// **Where there are several hosts, one is named**: a label two of them have is asked again
    /// with the DID of each, one none has is answered with what there is, and a computer of the
    /// person's is no host.
    #[test]
    fn host_file_asks_which_host_where_there_are_several() {
        let kept = Some("blind-storage");
        let nodes = [node("study", 1, kept), node("office", 2, kept), node("office", 3, kept), node("laptop", 4, Some("full")), node("desk", 5, None)];
        assert_eq!(the_host("study", &nodes), Ok([1; 32]));
        assert_eq!(the_host("did:key:z3", &nodes), Ok([3; 32]));
        assert_eq!(the_host(&"02".repeat(32), &nodes), Ok([2; 32]));
        let which = the_host("office", &nodes).unwrap_err();
        assert!(which.contains("did:key:z2 or did:key:z3") && which.contains("say which"), "{which}");
        for none in ["attic", "laptop", "desk"] {
            let refused = the_host(none, &nodes).unwrap_err();
            assert!(refused.contains("'study', 'office', 'office'") && !refused.contains("vault"), "{refused}");
        }
        assert!(the_host("study", &nodes[3..]).unwrap_err().contains("or any other"));
    }

    /// A file's path is said whole, and an address of a home network is said to be one, once.
    #[test]
    fn host_file_says_its_path_and_an_address_that_is_private() {
        let said = |at: &str| saved_said("study", std::path::Path::new("/there/host-07070707.kotton-host"), &at.parse().unwrap());
        let public = said("203.0.113.9:7710");
        assert!(matches!(&public[..], [Out::Note(_), Out::Data(path)] if path == "/there/host-07070707.kotton-host"), "{public:?}");
        let private = said("192.168.1.4:7710");
        assert!(matches!(&private[..], [_, _, Out::Note(n)] if n.contains("192.168.1.4:7710 is a private address")), "{private:?}");
    }

    /// **Each answer to an open names the host by what this computer calls it, and says what to do
    /// next** where there is something to do; it is a success only where the host is reached.
    #[test]
    fn every_answer_to_open_says_host_and_what_to_do_next() {
        use HostOpened::*;
        for came in [Reached, AsBefore] {
            assert_eq!(opened_said("study", "203.0.113.9:7710", came), Ok("'study' is reached at 203.0.113.9:7710.".into()));
        }
        for (came, says) in [
            (NoAnswer, vec!["'study' did not answer", "Nothing was changed"]),
            (NotAdmitted, vec!["'study' answered and did not take this computer", "Nothing was changed", "Open the file again", "`device add`"]),
            (NotHeld, vec!["does not have that host", "sync once", "add this computer again"]),
            (AnotherHostThere, vec!["host this computer has at that address is 'study'", "another host's", "Nothing was changed"]),
            (NotAHost, vec!["'study', which is not a host"]),
            (NotALine(kotton_wire::LineRefusal::AnotherKind), vec!["not the line of a host", "Nothing was changed"]),
        ] {
            let said = opened_said("study", "203.0.113.9:7710", came).unwrap_err();
            for part in says {
                assert!(said.contains(part), "{came:?} does not say {part:?}: {said}");
            }
            assert!(said.contains("host") || said.contains("study"), "{said}");
            assert!(!said.contains("vault"), "{said}");
        }
    }

    /// **A host file is read for its line, and a line typed is itself**; what is neither is refused
    /// by what it is, an invite by the verb that takes one, and nothing a file holds is repeated.
    #[test]
    fn what_is_opened_is_a_host_file_or_its_line() {
        let line = format!("kotton-instance:vault:{}@01020007011e1ecb007109", "07".repeat(32));
        assert_eq!(line_in(&line), Ok(line.clone()));
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("from my other computer.txt");
        let given = file.to_str().unwrap();
        assert!(line_in(given).unwrap_err().contains("there is no file there"));
        std::fs::write(&file, format!("{line}\r\n")).unwrap();
        assert_eq!(line_in(given), Ok(line.clone()));

        let relay = format!("{}@", "08".repeat(32));
        let list = InstanceLine::new(kotton_wire::ipc::OperatedService::Relay, "http://203.0.113.9:7700", [8; 32]).unwrap();
        let invite = format!("kotton-invite:vault:{}:amber-basin-cedar:{relay}{}", "07".repeat(32), list.addresses.unwrap().to_hex());
        let over = format!("{line}{}", "\n".repeat(host_file::MAX_BYTES));
        for (held, says) in [
            (invite.as_str(), "`drive enrol` takes it"),
            (over.as_str(), "over 4 KB"),
            ("abandon ability able", "no host file"),
        ] {
            std::fs::write(&file, held).unwrap();
            let refused = line_in(given).unwrap_err();
            assert!(refused.contains(says) && !refused.contains("abandon") && !refused.contains("amber"), "{refused}");
        }
        assert!(line_in(&invite).unwrap_err().contains("This is an invite"));
    }
}
