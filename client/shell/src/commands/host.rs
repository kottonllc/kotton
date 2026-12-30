// SPDX-License-Identifier: AGPL-3.0-or-later
//! `host here`: a host on this computer, which the daemon makes once and keeps for as long as
//! Kotton is open, and is up on the person's home network alone. `host home` says which that is.
//! The other words of `host` are not built.

use anyhow::Result;
use async_trait::async_trait;
use kotton_wire::ipc::HostNetwork;

use super::{Command, CommandOutput, Verb};
use crate::out::Out;
use crate::state::ShellState;

pub struct HostCommand;

const HELP: &str = "\
host — a host you keep

USAGE:
  host here                set up a host on this computer, or show its line
  host home                say whether the network you are on is your home network:
                           your host is up there and nowhere else";

const IS_IT_HOME: &str = "Is this your home network? [y/N]";

/// Said where a home network is kept and the question got neither a yes nor a no.
const UNCHANGED: &str = "Nothing was changed.";

#[async_trait]
impl Command for HostCommand {
    fn verbs(&self) -> &'static [Verb] {
        const VERBS: &[Verb] = &[Verb::current("here"), Verb::current("home")];
        VERBS
    }

    fn help_text(&self) -> &'static str {
        HELP
    }

    async fn execute(&self, args: &[String], state: &mut ShellState) -> Result<CommandOutput> {
        let sets_up = match args {
            [word] if word == "here" => true,
            [word] if word == "home" => false,
            _ => return Ok(CommandOutput::usage("host takes one word", Some("host here".into()))),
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
}
