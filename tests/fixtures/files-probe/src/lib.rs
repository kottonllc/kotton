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

wit_bindgen::generate!({
    path: "../../../core/wasm/wit/kotton-app.wit",
    world: "app",
});

use std::cell::RefCell;

use kotton::app::files::{preopens, Directory};

/// What the probe was launched with, kept for as long as it runs. An app is told of no event on a
/// surface it let go of.
struct Launched {
    _surface: Surface,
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

/// `said` of each directory, for each argument named `key`.
fn each(args: &[(String, String)], key: &str, directories: &[Directory], said: fn(&Directory, &str) -> String) -> Vec<String> {
    let names = args.iter().filter(|(asked, _)| asked == key);
    names.flat_map(|(_, name)| directories.iter().map(move |d| said(d, name))).collect()
}

/// Ask everything `args` names of `directories`, and commit what each answered to `surface`.
fn report(surface: &Surface, args: &[(String, String)], directories: &[Directory]) -> Result<(), String> {
    let reads = each(args, "read", directories, read).join(",");
    let lists = match each(args, "list", directories, list).join(",") {
        none if none.is_empty() => none,
        lists => format!(r#","lists":[{lists}]"#),
    };
    let report = format!(r#"{{"directories":{},"reads":[{reads}]{lists}}}"#, directories.len());

    let mut patch = vec![0x00];
    patch.extend_from_slice(report.as_bytes());
    surface.commit(&patch)
}

impl Guest for FilesProbe {
    fn on_launch(first_surface: Surface, args: Vec<(String, String)>) -> Result<(), String> {
        let directories = preopens();
        report(&first_surface, &args, &directories)?;
        LAUNCHED.set(Some(Launched { _surface: first_surface, args, directories }));
        Ok(())
    }

    fn on_input(surface: &Surface, _event: InputEvent) {
        LAUNCHED.with_borrow(|launched| {
            if let Some(launched) = launched {
                let _ = report(surface, &launched.args, &launched.directories);
            }
        });
    }

    fn on_message(_msg: String) -> Result<(), String> {
        Ok(())
    }

    fn on_surface_error(_reason: String) {}

    fn on_terminate() -> Result<(), String> {
        Ok(())
    }
}

export!(FilesProbe);
