// SPDX-License-Identifier: AGPL-3.0-or-later
//! An app that lists and reads what it is told to and says what each answered.
//!
//! Each launch argument named `read` is a name to read, asked of every directory the app was
//! handed, and each named `list` is a folder to list. A file is read [`RANGE`] bytes at a time until a range comes back short, and
//! `ranges` is how many that took. The report is one JSON object, committed to the first surface as a patch of format
//! `0x00`, so whoever launched the app reads it from the launch's answer:
//!
//! ```json
//! { "directories": 1, "reads": [ { "name": "a.txt", "bytes": [104, 105], "ranges": 1 },
//!                                { "name": "b.txt", "error": "…" } ],
//!   "lists": [ { "name": "", "entries": ["a.txt"] } ] }
//! ```
//!
//! `lists` is there only where a listing was asked for. At each input event it asks all of it
//! again, of the directories it was handed at its launch, and commits that report too.
//!
//! An argument named as one of [`ACTS`] changes something, or lists what was deleted. Each is done
//! once, at the launch, before anything is read or listed, in the order they were given and of the
//! first directory, and `acts` in the launch's report says what each answered.
//!
//! `drives` in the report is what `drive` of each directory answers, in order: `null`, or the drive's
//! name, its keeper's kind and name, and how many copies there are. An argument named `in` has the acts
//! and the asks be of the directory on the whole of the drive it names, and not of the first.
//!
//! Each argument named `export` names files to save copies of, with a `|` between them, and each named
//! `import` a folder to bring files into. Every one is
//! asked for at the launch, and again at each input event, of the first directory and before the
//! rest of the report. `asked` is what each ask answered, `null` where it was taken, and `transfer`
//! is what `transfer-status` answers. The message `ask` has it report as an input event does, and
//! `ask-again` has it ask for its directories anew and report of those. Any other is reported by itself, as `told`, with `transfer` and `outside`.
//!
//! Each named `open` is a file to open outside and each named `close` one to be done with, asked with
//! those above, and `outside` is what `outside-status` of the first directory answers. `cut-short` beside
//! `asked` is what `outside-cut-short` of it answers.
//!
//! Each named `copy-to` and each named `move-to` is asked with those above of the directory the asks
//! are of, and names the thing, the drive it goes to and the folder there, with a `|` between them.
//! `removed` and `kept-as` are in `transfer` where that is between two drives. The message `stop` has it ask for that
//! transfer to stop and report what that answered, as `stopped`.
//!
//! One named `new-drive` asks for the card a drive is made on and one named `settings` for the card of
//! the directory's drive, with those above. One named `add` asks for the card that adds the drive
//! `available-drives` tells by that name, or the drive numbered 99 where it tells none, and is
//! asked with nothing beside it: an app may ask it that holds no directory. One named `available`
//! has the report say, under `available`, what `available-drives` answers.

wit_bindgen::generate!({
    path: "../../../core/wasm/wit/kotton-app.wit",
    world: "app",
});

use std::cell::RefCell;

use kotton::app::files::{
    ask_add_drive, ask_new_drive, available_drives, preopens, stop_transfer, transfer_status, Directory, KeeperKind, PutBackAsk, TransferDirection, TransferState,
};

/// The arguments that change something, and `deleted`, which lists what was. `put-back` and
/// `delete-now` name a deleted file by where it was, and the id is looked up; one that is not
/// listed is asked for by the name itself. Several are named with a `|` between them, in one
/// call. In `put-back` each may have another name after a `>`, and what it left is under `left`,
/// by the names it was asked for. `rename` names what is there and, after a `>`, its new name.
const ACTS: [&str; 7] = ["rename", "replace", "delete", "delete-dir", "deleted", "put-back", "delete-now"];

/// What the probe was launched with, kept for as long as it runs. An app is told of no event on a
/// surface it let go of.
struct Launched {
    surface: Surface,
    args: Vec<(String, String)>,
    directories: Vec<Directory>,
}

thread_local! {
    static LAUNCHED: RefCell<Option<Launched>> = const { RefCell::new(None) };
}

struct FilesProbe;

/// The bytes of one read, so that a small file takes more than one.
const RANGE: u32 = 100;

/// The whole of a file, and the ranges it was read in.
fn whole(directory: &Directory, name: &str) -> Result<(Vec<u8>, u32), String> {
    let mut bytes = Vec::new();
    let mut ranges = 0;
    loop {
        let range = directory.read(name, bytes.len() as u64, RANGE)?;
        ranges += 1;
        bytes.extend_from_slice(&range);
        if range.len() < RANGE as usize {
            return Ok((bytes, ranges));
        }
    }
}

/// What reading one file answered. `{:?}` writes a list of bytes as JSON does, and a string too where
/// it is plain ASCII, which the names and the host's sentences are.
fn read(directory: &Directory, name: &str) -> String {
    match whole(directory, name) {
        Ok((bytes, ranges)) => format!(r#"{{"name":{name:?},"bytes":{bytes:?},"ranges":{ranges}}}"#),
        Err(error) => format!(r#"{{"name":{name:?},"error":{error:?}}}"#),
    }
}

/// The most entries one listing is asked for.
const ENTRIES: u32 = 100;

/// What listing one folder answered.
fn list(directory: &Directory, name: &str) -> String {
    match directory.list_entries(name, None, ENTRIES) {
        Ok(entries) => {
            let names: Vec<String> = entries.into_iter().map(|e| e.name).collect();
            format!(r#"{{"name":{name:?},"entries":{names:?}}}"#)
        }
        Err(error) => format!(r#"{{"name":{name:?},"error":{error:?}}}"#),
    }
}

/// The id of the file deleted from `name`, or `name` where none is listed.
fn id_of(directory: &Directory, name: &str) -> String {
    let deleted = directory.list_deleted(None, ENTRIES).unwrap_or_default();
    deleted.into_iter().find(|file| file.name == name).map_or(name.to_string(), |file| file.id)
}

/// [`id_of`] each of `names`, which have a `|` between them.
fn ids_of(directory: &Directory, names: &str) -> Vec<String> {
    names.split('|').map(|name| id_of(directory, name)).collect()
}

/// What doing `act` of `name` answered.
fn act(directory: &Directory, act: &str, name: &str) -> String {
    let answer = match act {
        "replace" => directory.replace_file(name, b"replaced"),
        "delete" => directory.delete_file(name),
        "delete-dir" => directory.delete_dir(name),
        "rename" => match name.split_once('>') {
            Some((name, other)) => directory.rename(name, other),
            None => Err("two names".to_string()),
        },
        "delete-now" => directory.delete_now(&ids_of(directory, name)),
        "put-back" => {
            let named = |ask: &str| match ask.split_once('>') {
                Some((name, other)) => (name.to_string(), Some(other.to_string())),
                None => (ask.to_string(), None),
            };
            let (names, others): (Vec<String>, Vec<_>) = name.split('|').map(named).unzip();
            let ids = ids_of(directory, &names.join("|"));
            let asks = ids.iter().cloned().zip(others).map(|(id, other_name)| PutBackAsk { id, other_name });
            match directory.put_back(&asks.collect::<Vec<_>>()) {
                Ok(left) => {
                    let left: Vec<&String> =
                        ids.iter().zip(&names).filter(|(id, _)| left.contains(id)).map(|(_, name)| name).collect();
                    return format!(r#"{{"act":{act:?},"name":{name:?},"left":{left:?}}}"#);
                }
                Err(error) => Err(error),
            }
        }
        _ => match directory.list_deleted(None, ENTRIES) {
            Ok(files) => {
                let names: Vec<String> = files.into_iter().map(|file| file.name).collect();
                return format!(r#"{{"act":{act:?},"names":{names:?}}}"#);
            }
            Err(error) => Err(error),
        },
    };
    match answer {
        Ok(()) => format!(r#"{{"act":{act:?},"name":{name:?}}}"#),
        Err(error) => format!(r#"{{"act":{act:?},"name":{name:?},"error":{error:?}}}"#),
    }
}

/// `said` of each directory, for each argument named `key`.
fn each(args: &[(String, String)], key: &str, directories: &[Directory], said: fn(&Directory, &str) -> String) -> Vec<String> {
    let names = args.iter().filter(|(asked, _)| asked == key);
    names.flat_map(|(_, name)| directories.iter().map(move |d| said(d, name))).collect()
}

/// `null`, or `words` as JSON has it.
fn or_null(words: Option<String>) -> String {
    words.map_or("null".to_string(), |words| format!("{words:?}"))
}

/// What `drive` of `directory` answers.
fn drive(directory: &Directory) -> String {
    let Some(facts) = directory.drive() else { return "null".to_string() };
    let kept_by = keeper_kind(facts.kept_by);
    format!(r#"{{"name":{:?},"kept-by":{kept_by:?},"keeper":{},"copies":{}}}"#, facts.name, or_null(facts.keeper), facts.copies)
}

fn keeper_kind(kind: KeeperKind) -> &'static str {
    match kind {
        KeeperKind::ThisDevice => "this-device",
        KeeperKind::OwnComputer => "own-computer",
        KeeperKind::Host => "host",
    }
}

/// What `available-drives` answers.
fn available() -> String {
    let said = available_drives().into_iter().map(|drive| {
        format!(r#"{{"name":{:?},"kept-by":{:?},"keeper":{}}}"#, drive.name, keeper_kind(drive.kept_by), or_null(drive.keeper))
    });
    format!(r#","available":[{}]"#, said.collect::<Vec<_>>().join(","))
}

/// Ask for the card that adds the drive called `name`.
fn add(name: &str) -> Result<(), String> {
    ask_add_drive(available_drives().into_iter().find(|drive| drive.name == name).map_or(99, |drive| drive.drive))
}

/// The directory on the whole of the drive called `name`.
fn on_drive<'a>(directories: &'a [Directory], name: &str) -> Option<&'a Directory> {
    directories.iter().find(|d| d.drive().is_some_and(|facts| facts.name == name))
}

/// The directory that what is asked for once is asked of: the first, or the one that `in` names.
fn asked_of<'a>(args: &[(String, String)], directories: &'a [Directory]) -> Option<&'a Directory> {
    match args.iter().find(|(key, _)| key == "in") {
        Some((_, name)) => on_drive(directories, name),
        None => directories.first(),
    }
}

/// Ask that what `first` has at the first of `names` go to the drive and the folder that the others
/// name, and leave `first` where it `moves`.
fn across(first: &Directory, directories: &[Directory], names: &str, moves: bool) -> Result<(), String> {
    let [path, drive, folder] = names.split('|').collect::<Vec<_>>()[..] else { return Err("three names".to_string()) };
    let to = on_drive(directories, drive).ok_or("no such drive")?;
    if moves { first.move_to(path, to, folder) } else { first.copy_to(path, to, folder) }
}

/// Ask for what each `export`, `import`, `copy-to`, `move-to`, `open` and `close` of `args` names, and say what each answered.
fn asked(args: &[(String, String)], directories: &[Directory]) -> Option<String> {
    if let Some((_, name)) = args.iter().find(|(asked, _)| asked == "add") {
        return Some(format!(r#","asked":[{}]"#, or_null(add(name).err())));
    }
    let first = asked_of(args, directories)?;
    let ask = |(asked, names): &(String, String)| {
        let answer = match asked.as_str() {
            "export" => first.export_copy(&names.split('|').map(str::to_string).collect::<Vec<_>>()),
            "import" => first.import_into(names),
            "copy-to" => across(first, directories, names, false),
            "move-to" => across(first, directories, names, true),
            "open" => first.open_outside(names),
            "close" => first.close_outside(names),
            "new-drive" => ask_new_drive(),
            "settings" => first.ask_drive_settings(),
            _ => return None,
        };
        Some(or_null(answer.err()))
    };
    let asked: Vec<String> = args.iter().filter_map(ask).collect();
    (!asked.is_empty()).then(|| format!(r#","asked":[{}],"transfer":{},"outside":{},"cut-short":{}"#, asked.join(","), transfer(), outside(first), first.outside_cut_short()))
}

/// What `outside-status` of `directory` answers.
fn outside(directory: &Directory) -> String {
    let said = directory.outside_status().into_iter().map(|file| {
        format!(
            r#"{{"path":{:?},"state":"{:?}","saves":{},"kept-before":{},"beside":{},"trouble":{}}}"#,
            file.path,
            file.state,
            file.saves,
            file.kept_before,
            or_null(file.beside),
            or_null(file.trouble)
        )
    });
    format!("[{}]", said.collect::<Vec<_>>().join(","))
}

/// What `transfer-status` answers.
fn transfer() -> String {
    let Some(transfer) = transfer_status() else { return "null".to_string() };
    let direction = format!("{:?}", transfer.direction);
    let across = matches!(transfer.direction, TransferDirection::CopyingAcross | TransferDirection::MovingAcross);
    let state = match transfer.state {
        TransferState::Choosing => r#""state":"choosing""#.to_string(),
        TransferState::Running(files) => format!(r#""state":"running","files":{files}"#),
        TransferState::Over(over) => {
            let left: Vec<String> =
                over.left_out.iter().map(|file| format!(r#"[{:?},"{:?}"]"#, file.name, file.why)).collect();
            let removed = if across { format!(r#","removed":{},"kept-as":{}"#, over.removed, or_null(over.kept_as)) } else { String::new() };
            format!(
                r#""state":"over","picked":{},"copied":{},"kept-both":{},"left-out":[{}],"left-out-count":{},"cut-short":{},"refused":{}{removed}"#,
                over.picked,
                over.copied,
                over.kept_both,
                left.join(","),
                over.left_out_count,
                over.cut_short,
                or_null(over.refused)
            )
        }
    };
    format!(r#"{{"direction":{direction:?},{state}}}"#)
}

/// Commit `report`, one JSON object, to `surface`.
fn commit(surface: &Surface, report: &str) -> Result<(), String> {
    let mut patch = vec![0x00];
    patch.extend_from_slice(report.as_bytes());
    surface.commit(&patch)
}

/// Ask everything `args` names of `directories`, and commit what each answered to `surface`, with
/// what each of `acts` did.
fn report(
    surface: &Surface,
    args: &[(String, String)],
    directories: &[Directory],
    acts: &[String],
) -> Result<(), String> {
    let asked = asked(args, directories).unwrap_or_default();
    let reads = each(args, "read", directories, read).join(",");
    let lists = match each(args, "list", directories, list).join(",") {
        none if none.is_empty() => none,
        lists => format!(r#","lists":[{lists}]"#),
    };
    let acts = match acts.join(",") {
        none if none.is_empty() => none,
        acts => format!(r#","acts":[{acts}]"#),
    };
    let drives: Vec<String> = directories.iter().map(drive).collect();
    let available = if args.iter().any(|(key, _)| key == "available") { available() } else { String::new() };
    let report =
        format!(r#"{{"directories":{},"drives":[{}],"reads":[{reads}]{lists}{acts}{asked}{available}}}"#, directories.len(), drives.join(","));
    commit(surface, &report)
}

impl Guest for FilesProbe {
    fn on_launch(first_surface: Surface, args: Vec<(String, String)>) -> Result<(), String> {
        let directories = preopens();
        let asked = args.iter().filter(|(asked, _)| ACTS.contains(&asked.as_str()));
        let acts: Vec<String> =
            asked.filter_map(|(asked, name)| Some(act(asked_of(&args, &directories)?, asked, name))).collect();
        report(&first_surface, &args, &directories, &acts)?;
        LAUNCHED.set(Some(Launched { surface: first_surface, args, directories }));
        Ok(())
    }

    fn on_input(surface: &Surface, _event: InputEvent) {
        LAUNCHED.with_borrow(|launched| {
            if let Some(launched) = launched {
                let _ = report(surface, &launched.args, &launched.directories, &[]);
            }
        });
    }

    fn on_message(msg: String) -> Result<(), String> {
        LAUNCHED.with_borrow(|launched| match launched {
            Some(launched) if msg == "ask" => report(&launched.surface, &launched.args, &launched.directories, &[]),
            Some(launched) if msg == "stop" => {
                commit(&launched.surface, &format!(r#"{{"stopped":{}}}"#, or_null(stop_transfer().err())))
            }
            Some(launched) if msg == "ask-again" => report(&launched.surface, &launched.args, &preopens(), &[]),
            Some(launched) => commit(&launched.surface, &format!(r#"{{"told":{msg},"transfer":{},"outside":{}}}"#, transfer(), launched.directories.first().map_or("[]".into(), outside))),
            None => Ok(()),
        })
    }

    fn on_surface_error(_reason: String) {}

    fn on_terminate() -> Result<(), String> {
        Ok(())
    }
}

export!(FilesProbe);
