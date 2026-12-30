// SPDX-License-Identifier: AGPL-3.0-or-later
//! `host here`: a host on this computer, which the daemon makes once and keeps for as long as
//! Kotton is open. The other words of `host` are not built.

use anyhow::Result;
use async_trait::async_trait;

use super::{Command, CommandOutput, Verb};
use crate::out::Out;
use crate::state::ShellState;

pub struct HostCommand;

const HELP: &str = "\
host — a host you keep

USAGE:
  host here                set up a host on this computer, or show its line";

#[async_trait]
impl Command for HostCommand {
    fn verbs(&self) -> &'static [Verb] {
        const VERBS: &[Verb] = &[Verb::current("here")];
        VERBS
    }

    fn help_text(&self) -> &'static str {
        HELP
    }

    async fn execute(&self, args: &[String], state: &mut ShellState) -> Result<CommandOutput> {
        if args.len() != 1 || args[0] != "here" {
            return Ok(CommandOutput::usage("host takes one word", Some("host here".into())));
        }
        let user_id = state.user_id.clone();
        Ok(match state.client.lock().await.host_set_up(&user_id).await {
            Ok((line, made)) => CommandOutput::shapes(said(line, made)),
            Err(e) => CommandOutput::fail(e.to_string(), None),
        })
    }
}

/// The host's line, and where this made the host, how long it runs.
fn said(line: String, made: bool) -> Vec<Out> {
    let mut out = vec![Out::Data(line)];
    if made {
        out.push(Out::Note("This computer keeps your host while Kotton is open.".into()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_line_is_the_answer_and_a_host_that_was_there_is_no_news() {
        assert!(matches!(said("a line".into(), false).as_slice(), [Out::Data(line)] if line == "a line"));
        assert!(matches!(said("a line".into(), true).as_slice(), [Out::Data(_), Out::Note(_)]));
    }
}
