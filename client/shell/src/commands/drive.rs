// SPDX-License-Identifier: AGPL-3.0-or-later
use anyhow::Result;
use async_trait::async_trait;
use kotton_schemas::membership::Posture;
use kotton_sys::store::key::NotCanonical;
use kotton_wire::ipc::{DriveDescriptor, DriveKeeper, DrivePlace, FirstDrive};
use kotton_wire::peer::PairedNode;

use super::device::ENROL_POSTURES;
use super::{Command, CommandOutput, Verb};
use crate::out::Out;
use crate::state::ShellState;

/// drive — your drives: where your things live.
///
/// Usage:
/// ```text
///   drive create <name> --here | --on <storage>
///   drive rename <drive> <name>
///   drive list [--json]
///   drive show <name> [--json]
///   drive move <name> --to <storage> [--from <storage>]
///   drive enrol <invite>
/// ```
///
/// The command-tree decision's "Drives" line, but `export`, which waits on the vault's cut. The
/// daemon asks the storages (`kotton_device::users::drive_verbs`); this says what
/// they answered. `enrol` is the tenant's side of a storage's invite, the ceremony `device admit`
/// named until the command-tree decision's table retired that word: `device admit` is now
/// refused with a line naming this one (exit 2, before any session, in both doors). `drive
/// enrol` sends the same request (`DeviceAdmit`), so the retirement moved no reach; the tree
/// has one word for it.
///
/// [`parse`] is the one parser for these words: `kotton drive …` hands it the
/// words after the noun (`kotton_cli::bridge`), and the REPL hands it the same.
pub struct DriveCommand;

const USAGE: &str = "usage: drive create <name> --here|--on <storage> | drive rename <drive> <name> | drive list [--json] | drive show <name> [--json] | \
                     drive move <name> --to <storage> [--from <storage>] | drive enrol <invite>";

/// The verbs, the command-tree decision's "Drives" line less `export`.
const VERBS: &[Verb] = &[
    Verb::current("create"),
    Verb::current("rename"),
    Verb::current("list"),
    Verb::current("show"),
    Verb::current("move"),
    Verb::current("enrol"),
];

/// A line of `drive`, parsed.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Line<'a> {
    /// `place` is `None` where the line says none, which the daemon refuses, naming the places.
    Create { name: &'a str, place: Option<DrivePlace> },
    Rename { name: &'a str, to: &'a str },
    List { json: bool },
    Show { name: &'a str, json: bool },
    Move { name: &'a str, to: &'a str, from: Option<&'a str> },
    Enrol { invite: String, posture: Option<Posture> },
}

/// What `drive enrol` says when no invite is among the words.
pub(super) const ENROL_USAGE: &str = "usage: drive enrol <invite>";

/// The invite among the words after `enrol` and the posture the one flag asked for, if any.
/// The one place the invite is found: exactly one word that is not a flag (not empty, not
/// starting with `-`), and at most one flag, which must be a key of
/// [`ENROL_POSTURES`](super::device::ENROL_POSTURES), the table that owns the vocabulary;
/// the posture is that key's value, so there is no second reader to disagree. A repeated flag
/// is a second flag. `None` (no invite, a second word, an odd invite, an unknown or a second
/// flag) is the usage refusal. This is grammar; the daemon remains the only guard on posture.
pub(super) fn split_invite(words: impl IntoIterator<Item = String>) -> Option<(String, Option<Posture>)> {
    let mut invite = None;
    let mut posture = None;
    for w in words {
        if w.starts_with("--") {
            let (_, p) = ENROL_POSTURES.iter().find(|(word, _)| *word == w)?;
            if posture.replace(*p).is_some() {
                return None;
            }
        } else if w.is_empty() || w.starts_with('-') || invite.replace(w).is_some() {
            return None;
        }
    }
    invite.map(|i| (i, posture))
}

/// The words after `drive`, as a [`Line`], or the usage refusal (exit 2).
pub(super) fn parse(args: &[String]) -> Result<Line<'_>, CommandOutput> {
    let json = args.iter().any(|a| a == "--json");
    let words: Vec<&str> = args.iter().map(String::as_str).filter(|a| *a != "--json").collect();
    let usage = |what: &str| Err(CommandOutput::usage(what.to_string(), Some(USAGE.into())));
    if json && !matches!(words.first(), Some(&"list") | Some(&"show")) {
        return usage("drive: `--json` is for `drive list` and `drive show`");
    }
    match words.as_slice() {
        ["create", name] => Ok(Line::Create { name, place: None }),
        ["create", name, "--here"] => Ok(Line::Create { name, place: Some(DrivePlace::Here) }),
        ["create", name, "--on", on] => Ok(Line::Create { name, place: Some(DrivePlace::On(on.to_string())) }),
        ["create", ..] => usage("drive create: unexpected words"),
        ["rename", name, to] => Ok(Line::Rename { name, to }),
        ["rename", ..] => usage("drive rename: needs the drive and its new name"),
        ["list"] => Ok(Line::List { json }),
        ["show", name] => Ok(Line::Show { name, json }),
        ["move", name, "--to", to] => Ok(Line::Move { name, to, from: None }),
        ["move", name, "--to", to, "--from", from] | ["move", name, "--from", from, "--to", to] => {
            Ok(Line::Move { name, to, from: Some(from) })
        }
        ["move", ..] => usage("drive move: needs --to <storage>"),
        ["enrol", rest @ ..] => match split_invite(rest.iter().map(|w| w.to_string())) {
            Some((invite, posture)) => Ok(Line::Enrol { invite, posture }),
            None => usage(ENROL_USAGE),
        },
        _ => usage("drive: unknown form"),
    }
}

/// A size as a person reads it; `?` when the storage did not answer, and `-` for a drive kept
/// here, which is not measured.
fn size_said(d: &DriveDescriptor) -> String {
    match (&d.kept_by, d.size) {
        (_, Some(b)) => format!("{b} bytes"),
        (DriveKeeper::ThisDevice, None) => "-".to_string(),
        (DriveKeeper::Storage { .. }, None) => "?".to_string(),
    }
}

/// What a person reads of a drive this device alone keeps.
const KEPT_HERE: &str = "one copy, on this device";

/// Where a drive is kept.
fn kept_said(d: &DriveDescriptor) -> String {
    d.storage().unwrap_or(KEPT_HERE).to_string()
}

/// A drive's name as the person reads it, a move's unfinished tree marked.
fn name_said(d: &DriveDescriptor) -> String {
    if d.unfinished {
        format!("{} (unfinished move: not the drive)", d.name)
    } else {
        d.name.clone()
    }
}

/// How many leading characters of a drive's id `drive list` prints: enough to
/// tell two drives of one name apart at a glance; `drive show` prints it whole.
const ID_SHOWN: usize = 8;

/// A drive's id as `drive show` prints it; `-` for a drive this device
/// recorded before ids, until its storage's next listing.
fn id_said(d: &DriveDescriptor) -> String {
    d.id.clone().unwrap_or_else(|| "-".to_string())
}

/// A drive's id as `drive list` prints it: its first [`ID_SHOWN`] characters.
fn id_short(d: &DriveDescriptor) -> String {
    id_said(d).chars().take(ID_SHOWN).collect()
}

fn table(drives: &[DriveDescriptor]) -> Out {
    Out::Table {
        columns: vec!["drive".into(), "id".into(), "kept at".into(), "size".into(), "kept whole on".into()],
        rows: drives
            .iter()
            .map(|d| {
                vec![
                    name_said(d),
                    id_short(d),
                    kept_said(d),
                    size_said(d),
                    if d.pinned_whole.is_empty() { "-".to_string() } else { d.pinned_whole.join(", ") },
                ]
            })
            .collect(),
    }
}

/// What `drive move` says when the storage the drive left listed keys that are
/// not storage keys: the move refused them and carried everything else
/// (kotton #274), and the person's event log names each, which `logs` reads
/// (kotton #315; the daemon records them there as the move reads the listing,
/// `kotton_device::users::drive_verbs::refused_events`). The count is said as
/// the daemon's refusals say it ([`NotCanonical::counted`]).
fn refused_said(n: u32) -> String {
    let it = if n == 1 { "it" } else { "them" };
    format!(
        "the storage the drive left listed {}; the move refused {it} and carried everything else. Your event log \
         names {it}: `logs --level warn`",
        NotCanonical::counted(usize::try_from(n).unwrap_or(usize::MAX))
    )
}

/// The line of each storage `drives` live on, one per storage, as a storage's line is listed
/// ([`super::id::line_said`]), from the nodes paired here. A move's unfinished tree is not
/// the drive, so it names no storage.
fn lines_said(drives: &[DriveDescriptor], nodes: &[PairedNode]) -> Vec<Out> {
    let mut keys: Vec<&str> = Vec::new();
    for key in drives.iter().filter(|d| !d.unfinished).filter_map(DriveDescriptor::storage_key) {
        if !keys.contains(&key) {
            keys.push(key);
        }
    }
    let hex_of = |n: &PairedNode| -> String { n.public_key.iter().map(|b| format!("{b:02x}")).collect() };
    keys.iter()
        .filter_map(|key| nodes.iter().find(|n| hex_of(n) == *key))
        .flat_map(|node| super::id::line_said(node, "keeps your things"))
        .collect()
}

/// What `drive list` says after its table: the line of each storage the drives live on.
fn list_lines_said(drives: &[DriveDescriptor], nodes: &[PairedNode]) -> Vec<Out> {
    let lines = lines_said(drives, nodes);
    if lines.is_empty() {
        return lines;
    }
    let mut out = vec![Out::Note("The line of each storage your drives live on:".to_string())];
    out.extend(lines);
    out
}

/// What `drive move` says of the move's answer (`kotton::DriveMoved`): that the drive moved;
/// the line of the storage it lives on now, from the nodes paired here; when the move
/// refused any key the storage it left listed, a note counting them, and none for none; and,
/// last, where the drive is kept. The words a person has recover from there as they did, so
/// nothing is said of them.
fn moved_said(name: &str, to: &str, moved: &kotton::DriveMoved, nodes: &[PairedNode]) -> Vec<Out> {
    let vault = moved.drives.first().and_then(DriveDescriptor::storage).unwrap_or(to);
    let mut out = vec![Out::Confirm {
        action: format!("drive moved to '{vault}'; your other computers reach it there once they have its host file"),
        subject: name.to_string(),
    }];
    out.extend(lines_said(&moved.drives, nodes));
    out.push(Out::Hint("`host file` saves where it is reached, for your other computers".to_string()));
    if moved.keys_refused > 0 {
        out.push(Out::Note(refused_said(moved.keys_refused)));
    }
    out.push(Out::Note(format!("'{name}' is kept at '{vault}' now.")));
    out
}

/// What `drive create` says of the drive it made, and where it is kept.
fn made_said(d: &DriveDescriptor) -> Out {
    let action = match d.storage() {
        Some(storage) => format!("drive made on '{storage}'"),
        None => format!("drive made: {KEPT_HERE}"),
    };
    Out::Confirm { action, subject: d.name.clone() }
}

/// What `drive rename` says of a drive called `was` until now: its old name, then its new.
fn renamed_said(was: &str, to: &str) -> Out {
    Out::Confirm { action: format!("drive '{was}' renamed"), subject: to.to_string() }
}

/// The line a person is told of the drive their device made as their identity came to it, or of
/// why there is none: what `id create`, `id join` and `id recover` each end with.
pub fn first_drive_line(first: &FirstDrive) -> String {
    match first {
        FirstDrive::Made { name } => format!(
            "Made a drive called \"{name}\" on this device. One copy. Rename it with: kotton drive rename \"{name}\" <new>"
        ),
        FirstDrive::NotMade { why } => format!(
            "No drive was made on this device: {}. Make one with: kotton drive create <name> --here",
            why.trim_end_matches('.')
        ),
    }
}

/// What `--json` prints: the descriptors the daemon answered, as they cross, a
/// payload on stdout.
fn json(drives: &[DriveDescriptor]) -> Result<CommandOutput> {
    Ok(CommandOutput::shapes(vec![Out::Data(serde_json::to_string_pretty(drives)?)]))
}

/// Run a parsed line of `drive`.
async fn run(line: Line<'_>, state: &mut ShellState) -> Result<CommandOutput> {
    let user_id = state.user_id.clone();
    let client = std::sync::Arc::clone(&state.client);
    let said = |verb: &str, e: std::io::Error| anyhow::anyhow!("drive {verb}: {e}");
    match line {
        Line::Create { name, place } => {
            let drives = client.lock().await.drive_create(&user_id, name, place).await.map_err(|e| said("create", e))?;
            Ok(CommandOutput::shapes(drives.iter().map(made_said).collect()))
        }
        Line::Rename { name, to } => {
            let drives = client.lock().await.drive_rename(&user_id, name, to).await.map_err(|e| said("rename", e))?;
            let to = drives.first().map_or(to, |d| d.name.as_str());
            Ok(CommandOutput::shapes(vec![renamed_said(name, to)]))
        }
        Line::List { json: as_json } => {
            let drives = client.lock().await.drive_list(&user_id).await.map_err(|e| said("list", e))?;
            if as_json {
                return json(&drives);
            }
            let mut noted = super::device::notes_said(&drives.notes);
            noted.extend(drives.own_unread.iter().map(|why| Out::Note(format!("the drives this device keeps are not listed: {why}"))));
            if drives.is_empty() {
                let mut shapes = vec![Out::Note(
                    "you keep no drive yet — your things live on a drive; `drive create <name> --here` makes one on this device".into(),
                )];
                shapes.extend(noted);
                return Ok(CommandOutput::shapes(shapes));
            }
            let nodes = client.lock().await.list_nodes(&user_id).await.map_err(|e| said("list", e))?;
            let mut shapes = vec![table(&drives)];
            shapes.extend(noted);
            shapes.extend(list_lines_said(&drives, &nodes));
            Ok(CommandOutput::shapes(shapes))
        }
        Line::Show { name, json: as_json } => {
            let drives = client.lock().await.drive_show(&user_id, name).await.map_err(|e| said("show", e))?;
            if as_json {
                return json(&drives);
            }
            Ok(CommandOutput::shapes(
                drives
                    .iter()
                    .map(|d| {
                        Out::Record(vec![
                            ("drive".into(), name_said(d)),
                            ("id".into(), id_said(d)),
                            ("kept at".into(), kept_said(d)),
                            ("storage key".into(), d.storage_key().unwrap_or("-").to_string()),
                            ("size".into(), size_said(d)),
                            (
                                "kept whole on".into(),
                                if d.pinned_whole.is_empty() { "-".into() } else { d.pinned_whole.join(", ") },
                            ),
                        ])
                    })
                    .collect(),
            ))
        }
        Line::Move { name, to, from } => {
            let moved = client.lock().await.drive_move(&user_id, name, to, from).await.map_err(|e| said("move", e))?;
            // The drive is moved whatever this read answers; `drive list`, which the answer
            // names, says the line again.
            let nodes = client.lock().await.list_nodes(&user_id).await.map(|n| n.rows).unwrap_or_default();
            Ok(CommandOutput::shapes(moved_said(name, to, &moved, &nodes)))
        }
        // The ceremony takes the lock for itself.
        Line::Enrol { invite, posture } => super::device::enrol_vault(&invite, posture, state).await,
    }
}

#[async_trait]
impl Command for DriveCommand {
    async fn execute(&self, args: &[String], state: &mut ShellState) -> Result<CommandOutput> {
        match parse(args) {
            Ok(line) => run(line, state).await,
            Err(usage) => Ok(usage),
        }
    }

    /// A line this noun's parser refuses is answered here, before any door connects:
    /// a usage line, or a retired word with the verb that replaced it, is the parser's
    /// to say and asks the daemon nothing, so it exits 2 with no session and no identity.
    /// Only a line that parses opens a session.
    async fn execute_without_session(&self, args: &[String], _named: Option<&str>) -> Option<Result<CommandOutput>> {
        parse(args).err().map(Ok)
    }

    fn complete(&self, _args: &[String], arg_index: usize) -> Vec<String> {
        if arg_index == 0 {
            VERBS.iter().map(|v| v.word.to_string()).collect()
        } else {
            vec![]
        }
    }

    fn flags(&self) -> Vec<&'static str> {
        vec!["--here", "--on", "--to", "--from", "--json"]
    }

    fn help_text(&self) -> &'static str {
        HELP
    }

    fn verbs(&self) -> &'static [Verb] {
        VERBS
    }

    fn answers_json(&self) -> bool {
        true
    }
}

pub(crate) const HELP: &str = "\
drive — your drives: where your things live

USAGE:
  drive create <name> --here           make a drive this device alone keeps
  drive create <name> --on <storage>   make a drive at a storage of yours
  drive rename <drive> <name>          give a drive this device alone keeps another name
  drive list [--json]                  every drive: its id, where it is kept, its size, which devices keep it whole;
                                       and the line of each storage they live on
  drive show <name> [--json]           one drive, on each storage it is kept on
  drive move <name> --to <storage> [--from <storage>]
                                       carry a drive, sealed, to another of your storages
  drive enrol <invite>                 take a storage's invite: the storage keeps drives for you

Your device makes the first for you when your identity comes to it, kept on that
device alone, under a plain name you can change with `rename`.

You say where a drive is kept when you make it. One made with `--here` is kept
on this device and nowhere else: it is one copy, and losing the device loses
it. No storage and none of your other devices is told that it is there.

A drive you make with `--on` is a sealed tree a storage keeps for you; a
storage keeps as many as you make. Its name is sealed under your key: the
storage cannot read it. The first your storages keep is `personal`: one drive, at
one storage, made at the first storage you enrol, and the one this device's files
sync with wherever it lives. A storage you enrol after that holds nothing of
yours until a drive is made or moved there.

A move copies every sealed object to the other storage under the same key, and
retires the drive where it was only once the other storage holds all of it.
Your other computers follow it at their next sync, once they have the other
storage's host file (`host file`, `host open`); one with no sync between that
storage's enrolment and the move is added again (`device add`). A move that
fails leaves the drive where it was; a copy the other storage would not take
back is listed as an unfinished move, and moving the drive there again clears
it. A move cut off after the other storage has the drive is finished by running
it again. A key the
storage lists that is not a storage key is refused, not carried, and noted in the
move's answer; `logs --level warn` names it. `personal` moves like any drive,
and each device's files follow it there the same way.

A machine that holds nothing of yours recovers with your words and the host file
of the storage your things live on. Before a move copies anything, the other
storage is handed the sealed copy your words open, and must serve it back; one
that does not is not moved to, and the drive stays where it was. So the other
storage holds every sealed copy the first did. `list` prints the line of each
storage at any time.

`enrol` takes the invite a storage's landlord gave you (`vault invite <name>`
at theirs): this device meets the storage at the invite's relay, and you type
the six digits they read out. The storage keeps sealed what you put on a drive
there and can read none of it. It asks nothing else.

FLAGS:
  --here           keep the drive on this device alone
  --on <storage>   the storage to make the drive at: its label, DID or key
  --to <storage>   the storage to move the drive to: its label, DID or key
  --from <storage> the copy to move, where two drives of yours share a name
  --json           `list` and `show`: what the storages answered, as JSON on stdout

Exit 0 when done, 1 when refused (the reason on stderr), 2 for a line that is
not one of the above.

EXAMPLES:
  drive create photos --here           # on this device alone
  drive create work --on office-vault  # at the storage labelled office-vault
  drive rename photos pictures
  drive list
  drive show photos
  drive move photos --to office-vault
  drive list --json
  drive enrol <invite>                 # the invite the landlord gave you";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::ExitCode;

    fn words(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_string).collect()
    }

    /// Every verb the table declares is a line this parser answers, so the table the
    /// verb check reads and the words the parser takes are one list.
    #[test]
    fn every_declared_verb_parses() {
        for (verb, line) in [
            ("create", "create photos --on office"),
            ("rename", "rename photos pictures"),
            ("list", "list"),
            ("show", "show photos"),
            ("move", "move photos --to office"),
            ("enrol", "enrol https://relay.example#amber-otter-kite"),
        ] {
            assert!(VERBS.iter().any(|v| v.word == verb), "{verb} is not declared");
            assert!(parse(&words(line)).is_ok(), "`drive {line}` did not parse");
        }
        assert_eq!(VERBS.len(), 6, "a verb was declared that this test does not parse");
    }

    #[test]
    fn json_is_a_word_of_list_and_show_and_of_nothing_else() {
        assert_eq!(parse(&words("list --json")).ok(), Some(Line::List { json: true }));
        assert_eq!(parse(&words("--json show photos")).ok(), Some(Line::Show { name: "photos", json: true }));
        assert_eq!(parse(&words("list")).ok(), Some(Line::List { json: false }));
        let refused = parse(&words("create photos --json")).expect_err("--json on create");
        assert_eq!(refused.exit_code, ExitCode::Code(2));
    }

    /// `enrol` takes one invite and the flags the daemon knows; anything else is usage, before a session.
    #[test]
    fn enrol_refuses_a_second_word_and_an_unknown_flag() {
        for line in ["enrol CODE extra", "enrol CODE --frob"] {
            let refused = parse(&words(line)).expect_err(line);
            assert_eq!(refused.exit_code, ExitCode::Code(2), "`drive {line}`");
        }
        for line in ["enrol CODE --blind", "enrol --blind CODE", "enrol CODE --full"] {
            assert!(parse(&words(line)).is_ok(), "`drive {line}` did not parse");
        }
    }

    /// The command-tree decision: 2 is usage. A line the tree does not have exits 2, in either door.
    #[test]
    fn a_line_that_is_not_one_exits_two() {
        for line in ["", "frobnicate", "create", "move photos", "show", "enrol", "export photos /tmp/x"] {
            let refused = parse(&words(line)).expect_err(line);
            assert_eq!(refused.exit_code, ExitCode::Code(2), "`drive {line}`");
        }
    }

    #[test]
    fn enrol_hands_the_ceremony_the_invite_and_the_flags() {
        for line in ["enrol CODE --blind", "enrol --blind CODE"] {
            assert_eq!(
                parse(&words(line)).ok(),
                Some(Line::Enrol { invite: "CODE".into(), posture: Some(Posture::BlindStorage) }),
                "{line}"
            );
        }
        assert_eq!(
            parse(&words("enrol CODE")).ok(),
            Some(Line::Enrol { invite: "CODE".into(), posture: None })
        );
        // A posture flag that would hold keys still reaches the ceremony: the daemon refuses it.
        for line in ["enrol CODE --full", "enrol --full CODE"] {
            assert_eq!(
                parse(&words(line)).ok(),
                Some(Line::Enrol { invite: "CODE".into(), posture: Some(Posture::Full) }),
                "{line}"
            );
        }
    }

    /// The grammar is the table's keys: each is accepted, and a word outside it is not.
    #[test]
    fn split_invite_accepts_exactly_the_tables_flags() {
        for (flag, posture) in ENROL_POSTURES {
            assert_eq!(split_invite(words(&format!("CODE {flag}"))), Some(("CODE".into(), Some(posture))), "{flag}");
        }
        for flag in ["--frob", "--Blind", "--", "--blind=1"] {
            assert_eq!(split_invite(words(&format!("CODE {flag}"))), None, "{flag}");
        }
    }

    /// One posture flag at most: two, or the same one twice, is usage, exit 2, before any session.
    #[test]
    fn enrol_with_two_posture_flags_is_usage_exit_two() {
        for line in ["enrol CODE --blind --full", "enrol --full CODE --blind", "enrol CODE --blind --blind"] {
            let refused = parse(&words(line)).expect_err(line);
            assert_eq!(refused.exit_code, ExitCode::Code(2), "{line}");
        }
    }

    /// An invite that is empty or starts with `-` is not an invite.
    #[test]
    fn enrol_with_a_dash_word_or_an_empty_word_for_an_invite_is_usage() {
        assert!(split_invite(vec!["-x".to_string()]).is_none());
        assert!(split_invite(vec![String::new()]).is_none());
    }

    /// An `enrol` line with only flags has no invite: usage, exit 2, before any session.
    #[test]
    fn enrol_with_only_flags_is_usage_exit_two() {
        let refused = parse(&words("enrol --blind")).expect_err("no invite");
        assert_eq!(refused.exit_code, ExitCode::Code(2));
    }

    /// `drive list` names each drive's id by its first characters, and a
    /// drive recorded before ids by `-`; `--json` carries the whole id.
    #[test]
    fn list_names_each_drives_id_and_json_carries_it_whole() {
        let described = |id: Option<String>| DriveDescriptor {
            id,
            name: "photos".into(),
            kept_by: DriveKeeper::Storage { name: "home".into(), key: "00".repeat(32) },
            size: None,
            pinned_whole: vec![],
            unfinished: false,
        };
        let drives = [described(Some("ab".repeat(16))), described(None)];
        let Out::Table { columns, rows } = table(&drives) else { panic!("drive list is a table") };
        assert_eq!(columns[1], "id");
        assert_eq!((rows[0][1].as_str(), rows[1][1].as_str()), ("abababab", "-"));
        let out = json(&drives).unwrap();
        let Some(Out::Data(text)) = out.out.first() else { panic!("--json is data") };
        let back: Vec<DriveDescriptor> = serde_json::from_str(text).unwrap();
        assert_eq!(back[0].id.as_deref(), Some("ab".repeat(16).as_str()));
    }

    /// **A move that refused keys says so; one that refused none says nothing of
    /// it** (kotton #313): the note counts the keys for a nonzero count, in the
    /// singular for one, and is absent for 0. The count is the one spelling the
    /// daemon's refusals read too, and the note says where the names are: the
    /// person's event log, `logs --level warn` (kotton #315), which reads the same
    /// in the REPL and as `kotton logs` (kotton #355), so the note names no door.
    #[test]
    fn a_move_notes_the_keys_it_refused_and_says_nothing_for_none() {
        let answered = |keys_refused| kotton::DriveMoved {
            drives: vec![DriveDescriptor {
                id: None,
                name: "photos".into(),
                kept_by: DriveKeeper::Storage { name: "vault-2".into(), key: "00".repeat(32) },
                size: None,
                pinned_whole: vec![],
                unfinished: false,
            }],
            keys_refused,
        };
        let notes = |out: &[Out]| -> Vec<String> {
            out.iter().filter_map(|o| if let Out::Note(n) = o { Some(n.clone()) } else { None }).collect()
        };

        let none = moved_said("photos", "vault-2", &answered(0), &[]);
        assert!(matches!(&none[0], Out::Confirm { action, .. } if action.contains("'vault-2'")), "{none:?}");
        assert!(!notes(&none).iter().any(|n| n.contains("refused")), "a move that refused nothing says it did: {none:?}");

        // The note of the keys is followed by where the drive is kept, and by nothing else.
        let notes = |out: &[Out]| {
            let mut said = notes(out);
            assert_eq!(said.pop().as_deref(), Some("'photos' is kept at 'vault-2' now."));
            said
        };
        let one = notes(&moved_said("photos", "vault-2", &answered(1), &[]));
        assert_eq!(one, vec![refused_said(1)]);
        assert!(one[0].contains(&format!("listed {};", NotCanonical::counted(1))), "{one:?}");
        assert!(one[0].contains("listed 1 key that is not a storage key") && one[0].contains("refused it"), "{one:?}");
        assert!(one[0].contains("names it: `logs --level warn`") && !one[0].contains("in the REPL"), "the note does not say where the key is named: {one:?}");

        let three = notes(&moved_said("photos", "vault-2", &answered(3), &[]));
        assert_eq!(three, vec![refused_said(3)]);
        assert!(three[0].contains(&format!("listed {};", NotCanonical::counted(3))), "{three:?}");
        assert!(three[0].contains("listed 3 keys that are not storage keys") && three[0].contains("refused them"), "{three:?}");
        assert!(three[0].contains("names them: `logs --level warn`") && !three[0].contains("in the REPL"), "the note does not say where the keys are named: {three:?}");
    }

    /// **A move says where the drive is kept, last, and nothing of paper**: the words a person
    /// wrote down stand, and `drive list` says nothing of paper either.
    #[test]
    fn a_move_says_where_the_drive_is_kept_and_nothing_of_paper() {
        let kept_by = DriveKeeper::Storage { name: "vault-2".into(), key: "02".repeat(32) };
        let drive = DriveDescriptor { id: None, name: "personal".into(), kept_by, size: None, pinned_whole: vec![], unfinished: false };
        let node = PairedNode {
            id: "vault-2".into(),
            device_did: kotton_wire::did::Did::new("key", "vault-2"),
            public_key: [2; 32],
            paired_at: 0,
            addresses: vec!["203.0.113.2:7710".parse().unwrap()],
            relay_url: None,
            posture: None,
        };
        for keys_refused in [0, 2] {
            let moved = kotton::DriveMoved { drives: vec![drive.clone()], keys_refused };
            let said = moved_said("personal", "vault-2", &moved, std::slice::from_ref(&node));
            assert!(matches!(said.last(), Some(Out::Note(n)) if n == "'personal' is kept at 'vault-2' now."), "{said:?}");
            let listed = list_lines_said(&moved.drives, std::slice::from_ref(&node));
            for out in said.iter().chain(&listed) {
                let text = format!("{out:?}").to_lowercase();
                assert!(!text.contains("paper") && !text.contains("words") && !text.contains("write"), "{text}");
            }
        }
    }

    /// **`drive move` prints the line of the vault the drive lives on now, and `drive list` prints
    /// the line of each vault the drives live on**: one per vault however many drives it keeps,
    /// none for a vault that keeps no drive, and none for a move's unfinished tree. Each is the
    /// line `kotton id recover` reads.
    #[test]
    fn a_move_and_a_list_print_the_line_of_the_vault_the_drive_lives_on() {
        let node = |label: &str, n: u8| PairedNode {
            id: label.into(),
            device_did: kotton_wire::did::Did::new("key", label),
            public_key: [n; 32],
            paired_at: 0,
            addresses: vec![format!("203.0.113.{n}:7710").parse().unwrap()],
            relay_url: None,
            posture: None,
        };
        let drive = |name: &str, n: u8, unfinished| DriveDescriptor {
            id: None,
            name: name.into(),
            kept_by: DriveKeeper::Storage { name: format!("vault-{n}"), key: format!("{n:02x}").repeat(32) },
            size: None,
            pinned_whole: vec![],
            unfinished,
        };
        let line = |n: u8| super::super::id::recovery_line(&node("", n)).unwrap().0;
        let printed = |out: &[Out]| -> Vec<String> {
            out.iter().filter_map(|o| if let Out::Reveal(l) = o { Some(l.clone()) } else { None }).collect()
        };
        let nodes = [node("vault-1", 1), node("vault-2", 2), node("vault-3", 3)];

        let moved = kotton::DriveMoved { drives: vec![drive("personal", 2, false)], keys_refused: 0 };
        let said = moved_said("personal", "vault-2", &moved, &nodes);
        assert_eq!(printed(&said), [line(2)]);

        let drives = [drive("personal", 2, false), drive("photos", 1, false), drive("work", 2, false), drive("old", 3, true)];
        assert_eq!(printed(&list_lines_said(&drives, &nodes)), [line(2), line(1)]);
        assert!(list_lines_said(&[], &nodes).is_empty());
    }

    /// **A drive this device alone keeps is said to be one copy, on this device**, where it is
    /// made and where it is listed, and it has no storage's line to keep on paper. A line that
    /// says no place still parses: the daemon refuses it and names the places.
    #[test]
    fn a_drive_kept_here_is_said_to_be_one_copy_on_this_device() {
        for (line, place) in [
            ("create photos", None),
            ("create photos --here", Some(DrivePlace::Here)),
            ("create photos --on home", Some(DrivePlace::On("home".into()))),
        ] {
            assert_eq!(parse(&words(line)).unwrap(), Line::Create { name: "photos", place }, "{line}");
        }
        assert!(parse(&words("create photos --here --on home")).is_err());
        assert!(parse(&words("rename photos")).is_err());

        let here = DriveDescriptor {
            id: Some("ab".repeat(16)),
            name: "photos".into(),
            kept_by: DriveKeeper::ThisDevice,
            size: None,
            pinned_whole: vec!["this device".into()],
            unfinished: false,
        };
        assert!(matches!(made_said(&here), Out::Confirm { action, .. } if action == "drive made: one copy, on this device"));
        let Out::Table { rows, .. } = table(std::slice::from_ref(&here)) else { panic!("drive list is a table") };
        assert_eq!(rows[0][2..], ["one copy, on this device", "-", "this device"]);
        assert!(lines_said(&[here], &[]).is_empty());
    }

    /// A rename is said with the old name before the new.
    #[test]
    fn a_rename_reads_old_to_new() {
        let said = crate::out::render_shape(&renamed_said("Scratch", "Desk"));
        assert!(said.find("Scratch").unwrap() < said.find("Desk").unwrap() && said.contains("drive 'Scratch' renamed"), "{said}");
    }

    /// The drive a device made for its person is named, with how to rename it; where none was
    /// made, why, and how to make one. Each command is a line this parser takes.
    #[test]
    fn the_first_drives_line_says_what_was_made_or_why_none_was() {
        assert_eq!(
            first_drive_line(&FirstDrive::Made { name: "My PC".into() }),
            "Made a drive called \"My PC\" on this device. One copy. Rename it with: kotton drive rename \"My PC\" <new>"
        );
        assert_eq!(
            first_drive_line(&FirstDrive::NotMade { why: "the disk is full.".into() }),
            "No drive was made on this device: the disk is full. Make one with: kotton drive create <name> --here"
        );
        assert!(parse(&["rename".into(), "My PC".into(), "<new>".into()]).is_ok());
        assert!(parse(&words("create <name> --here")).is_ok());
    }

    #[test]
    fn the_help_names_every_declared_verb() {
        for v in VERBS {
            assert!(HELP.contains(&format!("drive {}", v.word)), "the help does not name `drive {}`", v.word);
        }
    }
}
