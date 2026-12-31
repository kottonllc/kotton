// SPDX-License-Identifier: AGPL-3.0-or-later
use anyhow::Result;
use async_trait::async_trait;

use super::{Command, CommandOutput};
use crate::out::Out;
use crate::state::ShellState;

/// status — what this device keeps of your drives, when it last synced, and
/// what you should know.
///
/// Read on this device, asking no vault. The protocol's `status` says more —
/// devices, host, what arrived — and grows into it with the tree's rewrite.
pub struct StatusCommand;

#[async_trait]
impl Command for StatusCommand {
    async fn execute(&self, args: &[String], state: &mut ShellState) -> Result<CommandOutput> {
        if !args.is_empty() {
            return Ok(CommandOutput::fail("status: takes no words", Some("usage: status".into())));
        }
        let user_id = state.user_id.clone();
        let mut client = state.client.lock().await;
        let status = client.status(&user_id).await.map_err(|e| anyhow::anyhow!("status: {e}"))?;
        Ok(CommandOutput::shapes(said(&status)))
    }

    fn help_text(&self) -> &'static str {
        "status — when this device last synced, which hosts it holds a channel open to, what it keeps of each drive, what it keeps until your host has it (when there is any), how many entries waiting to be sent it could not read (when some could not), and the notices: a drive no device of yours keeps whole, and this device short of room\n\nUSAGE:\n  status"
    }
}

/// What `status` says, in order: first what the person must know of
/// `personal` (kotton-protocol's storage model; kotton #124) — that it is not found, or found twice,
/// or that no device keeps it whole, so losing the one vault it lives on loses
/// it — then when this device last synced, which hosts it holds a channel open to, what it
/// keeps of each drive, what the last pass with a drive kept back for its host (said only when it
/// did), how many entries waiting to be sent this device could not read (said
/// only when some could not, and naming none), and every other notice.
fn said(status: &kotton_wire::ipc::DeviceStatus) -> Vec<Out> {
    use kotton_wire::ipc::{PinNotice, FIRST_DRIVE_NAME};
    let first = |n: &PinNotice| match n {
        PinNotice::NotFound { .. } | PinNotice::Twice { .. } => true,
        PinNotice::NoWholeDevice { drive } => drive == FIRST_DRIVE_NAME,
        PinNotice::ShortOfRoom { .. } => false,
    };
    let (prominent, rest): (Vec<PinNotice>, Vec<PinNotice>) = status.notices.iter().cloned().partition(first);
    let mut out = super::pin::notices(&prominent);
    {
        let synced = status.last_sync_at.map_or_else(|| "not since the daemon started".to_string(), |t| format!("at {t} (unix seconds)"));
        out.push(Out::Record(vec![
            ("last synced".into(), synced),
            ("keeps by default".into(), status.default.said().to_string()),
            ("holds a channel to".into(), if status.held.is_empty() { "no host".into() } else { status.held.join(", ") }),
        ]));
        out.push(Out::Table {
            columns: vec!["drive".into(), "on".into(), "this device keeps".into(), "kept whole on".into()],
            rows: status
                .drives
                .iter()
                .map(|d| {
                    let mut keeps = d.keeps.map_or("nothing yet: its vault holds it", |k| k.said()).to_string();
                    for f in &d.folders {
                        if let kotton_wire::ipc::PinScope::Folder { folder, .. } = &f.scope {
                            keeps.push_str(&format!(", {folder} {}", f.value.said()));
                        }
                    }
                    vec![
                        d.name.clone(),
                        d.vaults.join(", "),
                        keeps,
                        if d.pinned_whole.is_empty() { "-".into() } else { d.pinned_whole.join(", ") },
                    ]
                })
                .collect(),
        });
        out.extend(status.drives.iter().flat_map(|d| d.kept_back.said(&d.name)).map(Out::Note));
        if let Some(n) = status.outbox_skipped.filter(|n| *n > 0) {
            out.push(Out::Note(outbox_skipped(n)));
        }
        out.extend(super::pin::notices(&rest));
    }
    out
}

/// The line for `n` entries of the outbox this device could not read: how
/// many, and what becomes of them.
fn outbox_skipped(n: u64) -> String {
    let (entries, they) = if n == 1 { ("entry", "it is kept, and not tried") } else { ("entries", "they are kept, and not tried") };
    format!("{n} {entries} waiting to be sent could not be read on this device: {they}")
}

#[cfg(test)]
mod tests {
    use super::said;
    use crate::out::Out;
    use kotton_wire::ipc::{DeviceStatus, PinNotice, PinValue};

    /// **`status` leads with what the person must know of `personal`**
    /// (kotton #124): that no device keeps it whole is said before the
    /// readout, ahead of another drive's notice, which stays after it.
    #[test]
    fn status_leads_with_personal_kept_whole_by_no_device() {
        let status = DeviceStatus {
            last_sync_at: None,
            default: PinValue::Whole,
            drives: Vec::new(),
            notices: vec![
                PinNotice::NoWholeDevice { drive: "photos".into() },
                PinNotice::NoWholeDevice { drive: "personal".into() },
            ],
            outbox_skipped: None,
            held: Vec::new(),
        };
        let out = said(&status);
        assert!(matches!(&out[0], Out::Warn { what, .. } if what == "no device keeps 'personal' whole"), "{out:?}");
        assert!(matches!(&out[1], Out::Record(_)), "{out:?}");
        assert!(matches!(out.last(), Some(Out::Warn { what, .. }) if what == "no device keeps 'photos' whole"), "{out:?}");
    }

    /// **`status` says which hosts a channel is held open to**, and that there is none.
    #[test]
    fn status_says_which_hosts_a_channel_is_held_to() {
        for (held, line) in [(vec![], "no host"), (vec!["home".to_string(), "away".to_string()], "home, away")] {
            let status = DeviceStatus {
                last_sync_at: None,
                default: PinValue::Whole,
                drives: Vec::new(),
                notices: Vec::new(),
                outbox_skipped: None,
                held,
            };
            let out = said(&status);
            let Out::Record(rows) = &out[0] else { panic!("{out:?}") };
            assert!(rows.contains(&("holds a channel to".to_string(), line.to_string())), "{rows:?}");
        }
    }

    /// **`status` says of each drive what its last pass kept back**, by the drive's name, each line
    /// after the readout, and says nothing of a drive that kept nothing back.
    #[test]
    fn status_says_what_a_pass_kept_back_by_the_drives_name() {
        use kotton_wire::ipc::{DriveHeld, KeptBack};
        let drive = |name: &str, not_at_host, not_shown| DriveHeld {
            name: name.into(),
            vaults: vec!["home".into()],
            keeps: None,
            folders: Vec::new(),
            pinned_whole: Vec::new(),
            kept_back: KeptBack { not_at_host, not_shown },
        };
        let lines = |drives| -> Vec<String> {
            let status = DeviceStatus {
                last_sync_at: None,
                default: PinValue::Whole,
                drives,
                notices: Vec::new(),
                outbox_skipped: None,
                held: Vec::new(),
            };
            let after = said(&status).into_iter().skip_while(|o| !matches!(o, Out::Table { .. })).skip(1);
            after.map(|o| if let Out::Note(line) = o { line } else { panic!("{o:?}") }).collect()
        };
        assert_eq!(
            lines(vec![drive("personal", 2, 0), drive("photos", 0, 0), drive("work", 0, 1)]),
            [
                "Some changes in personal haven't reached your host yet. This computer keeps them until they do.",
                "Your host could not show that it holds everything in work. This computer keeps what it could not show.",
            ]
        );
        assert!(lines(vec![drive("personal", 0, 0)]).is_empty());
    }

    /// **`status` says how many entries waiting to be sent did not read, and
    /// only when some did not.** Two are said once, by their number, after the
    /// readout and before the remaining notices, and nothing of any entry;
    /// none, and a count not said, say no such line.
    ///
    /// Red when the line is missing, or said for none or for a count not said.
    #[test]
    fn status_says_how_many_entries_did_not_read_and_only_when_some_did_not() {
        let status = |outbox_skipped| DeviceStatus {
            last_sync_at: None,
            default: PinValue::Whole,
            drives: Vec::new(),
            notices: vec![PinNotice::NoWholeDevice { drive: "photos".into() }],
            outbox_skipped,
            held: Vec::new(),
        };
        let line = |out: &[Out]| -> Vec<String> {
            out.iter()
                .filter_map(|o| match o {
                    Out::Note(n) if n.contains("waiting to be sent") => Some(n.clone()),
                    _ => None,
                })
                .collect()
        };
        let out = said(&status(Some(2)));
        assert_eq!(
            line(&out),
            vec!["2 entries waiting to be sent could not be read on this device: they are kept, and not tried".to_string()],
            "{out:?}"
        );
        let at = out.iter().position(|o| matches!(o, Out::Note(_))).unwrap();
        assert!(matches!(out[at - 1], Out::Table { .. }), "the line follows the readout: {out:?}");
        assert!(matches!(out[at + 1], Out::Warn { .. }), "the line comes before the remaining notices: {out:?}");
        assert_eq!(line(&said(&status(Some(1)))), vec!["1 entry waiting to be sent could not be read on this device: it is kept, and not tried".to_string()]);
        for none in [Some(0), None] {
            let out = said(&status(none));
            assert!(line(&out).is_empty(), "{none:?}: {out:?}");
            assert_eq!(out.len(), 3, "{none:?} said more than the readout and the notice: {out:?}");
        }
    }
}
