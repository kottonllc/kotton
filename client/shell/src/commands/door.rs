// SPDX-License-Identifier: AGPL-3.0-or-later
//! `door` — the local-network door: whether this device stands a door, and its beacon,
//! for the people it messages on the network it is on
//! (`TASK-the-local-network-is-a-door-opened-on-purpose-for-ten-minutes-and-a-relay-introduces-your-devices`).
//!
//! Three answers to one question, as the Settings row has them: `closed` (the
//! default everywhere), `10m` (open here, then shut by itself) and `always` (kept open
//! on this one network, for people who message each other there with no relay — every
//! device on it can see it).
//!
//! An answer is not a door: where this device cannot tell which network it is on, no
//! door can stand there, and the line says so rather than *open*.

use anyhow::Result;
use async_trait::async_trait;

use super::{Command, CommandOutput};
use crate::out::Out;
use crate::state::ShellState;

pub struct DoorCommand;

#[async_trait]
impl Command for DoorCommand {
    fn help_text(&self) -> &'static str {
        "door [status | closed | 10m | always] — open this device to the people you message, on this network"
    }

    async fn execute(&self, args: &[String], state: &mut ShellState) -> Result<CommandOutput> {
        let answer = match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
            [] | ["status"] => None,
            [word @ ("closed" | "10m" | "always")] => Some((*word).to_owned()),
            _ => {
                return Ok(CommandOutput::fail(
                    "usage: door [status | closed | 10m | always]",
                    None,
                ))
            }
        };
        let mut client = state.client.lock().await;
        let door = client
            .local_door(answer)
            .await
            .map_err(|e| anyhow::anyhow!("door: {e}"))?;
        Ok(CommandOutput::shapes(vec![Out::Record(said(&door))]))
    }
}

/// What `door` prints for a reading. An answer that is not *closed* reads *open* only
/// where a door can stand: a socket the reading names, or a network this device can
/// tell apart. With neither, the answer is set and nothing stands here.
fn said(door: &kotton::LocalDoor) -> Vec<(String, String)> {
    let stands = door.listening.is_some() || door.network_known;
    let said = match (door.answer.as_str(), door.remaining_secs) {
        ("closed", _) => "closed".into(),
        (_, Some(s)) if !stands => format!(
            "set open for {} minutes, but no door stands on this network",
            s.div_ceil(60)
        ),
        (_, _) if !stands => "set open, but no door stands on this network".into(),
        ("10m", Some(s)) => format!("open · {} minutes left, then closed", s.div_ceil(60)),
        ("always", _) => "always open on this network — every device here can see it".into(),
        _ => "closed".into(),
    };
    let mut record = vec![("door".into(), said)];
    if !door.network_known {
        record.push((
            "network".into(),
            "not recognised — always is not available here".into(),
        ));
    }
    record
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reading(listening: Option<&str>, network_known: bool) -> kotton::LocalDoor {
        kotton::LocalDoor {
            answer: "10m".into(),
            remaining_secs: Some(540),
            listening: listening.map(str::to_owned),
            network_known,
        }
    }

    /// *10 minutes* reads open where a door stands, and says no door stands where
    /// none can: a network this device cannot tell apart, with no socket bound.
    #[test]
    fn ten_minutes_reads_open_only_where_a_door_stands() {
        assert_eq!(
            said(&reading(Some("0.0.0.0:50112"), true))[0].1,
            "open · 9 minutes left, then closed"
        );
        let nowhere = said(&reading(None, false));
        assert_eq!(nowhere[0].1, "set open for 9 minutes, but no door stands on this network");
        assert_eq!(nowhere[1].0, "network");
        assert_eq!(
            said(&reading(Some("127.0.0.1:50112"), false))[0].1,
            "open · 9 minutes left, then closed",
            "a socket the reading names is a door, whatever the network"
        );
    }
}
