// SPDX-License-Identifier: AGPL-3.0-or-later
//! `spawn-check`: every process a daemon starts is started through `core/proc`.
//!
//! ## Why this exists
//!
//! On Windows a confined child's pipe ends are inheritable for the length of its creation, and
//! a process created in that moment by a call that names no handles inherits them.
//! `kotton_proc::spawn_serialised` and `kotton_proc::spawn_confined` hold one lock for that
//! length, so the two never overlap (`core/proc/src/spawn.rs`). That holds only while nothing
//! starts a process past them, which this checks.
//!
//! ## What it checks
//!
//! Over every `.rs` file under `core/`, outside files under a `tests` directory, files named
//! `*_tests.rs` and items under `#[cfg(test)]`, with comments and string contents blanked first:
//!
//! 1. In a file that names `process::Command`, a call of `.spawn()`, `.output()` or `.status()`
//!    is a site: each creates the process.
//! 2. In any file, a call of `CreateProcess…(` is a site.
//!
//! [`ALLOWED`] is every file that may hold one, with why. An entry that holds none is a finding
//! too, so the list cannot outlive what it names.
//!
//! ## What a text check cannot see
//!
//! It reads text. It does not see a command built in one file and spawned in another that never
//! names the type, `Command::spawn(&mut cmd)`, or a process a dependency starts. A
//! test under any other `cfg`, `#[cfg(all(test, windows))]` for one, is read as code, which errs
//! toward refusing.

use std::path::Path;

use crate::relay_address_check::blank;
use crate::user_database_check::{rel, walk};

/// The files that may create a process, and why.
const ALLOWED: &[(&str, &str)] = &[
    ("core/proc/src/spawn.rs", "the door"),
    ("core/proc/src/provider/sandbox/windows.rs", "the confined creation, which holds the door's lock"),
    ("core/version/src/git.rs", "asks git as this tree is built, and runs in no daemon"),
];

/// The calls that create the process a `Command` describes.
const CREATES: &[&str] = &[".spawn()", ".output()", ".status()"];

pub fn run(root: &Path) {
    let mut paths = Vec::new();
    walk(&root.join("core"), &mut paths);
    paths.sort();
    let mut files = Vec::new();
    for path in paths.iter().filter(|p| p.extension().is_some_and(|e| e == "rs")) {
        let Ok(src) = std::fs::read_to_string(path) else {
            eprintln!("spawn-check: could not read {}", path.display());
            std::process::exit(1);
        };
        files.push((rel(root, path), src));
    }
    if files.is_empty() {
        eprintln!(
            "spawn-check: found no .rs file under core/. Run from the workspace root: a check that \
             inspects nothing reports success."
        );
        std::process::exit(1);
    }
    let found = findings(&files, ALLOWED);
    if found.is_empty() {
        println!(
            "spawn-check: OK: {} file(s) under core/, and a process is created in {} of them alone, \
             outside tests.",
            files.len(),
            ALLOWED.len()
        );
        return;
    }
    for f in &found {
        eprintln!("spawn-check: {f}");
    }
    eprintln!(
        "\nA daemon starts a process with kotton_proc::spawn_serialised, and a confined one on \
         Windows with kotton_proc::spawn_confined."
    );
    std::process::exit(1);
}

fn findings(files: &[(String, String)], allowed: &[(&str, &str)]) -> Vec<String> {
    let mut found = Vec::new();
    let mut used = vec![false; allowed.len()];
    for (file, src) in files {
        if file.contains("/tests/") || file.ends_with("_tests.rs") {
            continue;
        }
        let code = blank(src);
        let tests = test_items(&code);
        let names_a_command = code.contains("process::Command")
            || (code.contains("process::{") && code.contains("Command"));
        for (i, text) in code.lines().enumerate() {
            let line = i + 1;
            let creates = (names_a_command && CREATES.iter().any(|c| text.contains(c)))
                || text.contains("CreateProcess") && text.contains('(');
            if !creates || tests.iter().any(|&(a, b)| (a..=b).contains(&line)) {
                continue;
            }
            match allowed.iter().position(|(f, _)| f == file) {
                Some(entry) => used[entry] = true,
                None => found.push(format!("{file}:{line}: starts a process past core/proc: {}", text.trim())),
            }
        }
    }
    for (used, (file, _)) in used.iter().zip(allowed) {
        if !used {
            found.push(format!("{file} is allowed to start a process and starts none: take it off the list"));
        }
    }
    found
}

/// The lines of each item under `#[cfg(test)]`, 1-based and inclusive, by its braces: `code` is
/// blanked, so a brace in it is the program's. An item that ends without a body has none.
///
/// Not `docs_present_check::test_modules`, which reads indentation and so ends a module at a line
/// of a raw string that sits at the margin, as the app manifests in `core/app`'s tests do.
fn test_items(code: &str) -> Vec<(usize, usize)> {
    const TEST: &str = "#[cfg(test)]";
    let line_at = |at: usize| code[..at].matches('\n').count() + 1;
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(at) = code[from..].find(TEST).map(|i| from + i) {
        from = at + TEST.len();
        let Some(open) = code[from..].find(['{', ';']).map(|i| from + i) else { break };
        if code[open..].starts_with(';') {
            continue;
        }
        let mut depth = 0usize;
        for (i, c) in code[open..].char_indices() {
            match c {
                '{' => depth += 1,
                '}' => depth -= 1,
                _ => {}
            }
            if depth == 0 {
                out.push((line_at(at), line_at(open + i)));
                from = open + i;
                break;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::findings;

    const DAEMON: &str = "core/kuserd/src/agent/mod.rs";

    fn one(file: &str, src: &str) -> Vec<(String, String)> {
        vec![(file.to_string(), src.to_string())]
    }

    /// A spawn, on its own line or at the end of one, and a creation by hand, are findings.
    #[test]
    fn a_process_started_past_the_door_is_a_finding() {
        let src = "fn f() {\n    tokio::process::Command::new(b)\n        .env(a, b)\n        .spawn();\n    \
                   let o = cmd.output();\n}\n";
        let found = findings(&one(DAEMON, src), &[]);
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found[0].starts_with("core/kuserd/src/agent/mod.rs:4:"), "{found:?}");

        let imported = "use tokio::process::{Child, Command};\nfn f() { c.spawn(); }\n";
        assert_eq!(findings(&one(DAEMON, imported), &[]).len(), 1);
        let by_hand = "fn f() { unsafe { CreateProcessW(a) }; }\n";
        assert_eq!(findings(&one(DAEMON, by_hand), &[]).len(), 1);
    }

    /// The door, a test, a comment, a string and a call of the same name on something else pass.
    #[test]
    fn what_starts_no_process_in_a_daemon_passes() {
        let door = "fn f() {\n    let mut c = tokio::process::Command::new(b); // .spawn()\n    \
                    kotton_proc::spawn_serialised(&mut c);\n    let s = \".spawn()\";\n}\n\n\
                    #[cfg(test)]\nmod t {\n    const M: &str = r#\"\n[app]\n}\"#;\n    fn x() { c.spawn(); }\n}\n";
        assert_eq!(findings(&one(DAEMON, door), &[]), Vec::<String>::new());
        let answer = "fn f() { resp.status(); }\n";
        assert_eq!(findings(&one("core/store/src/provider/s3.rs", answer), &[]), Vec::<String>::new());
        let test = "use std::process::Command;\nfn f() { c.spawn(); }\n";
        assert_eq!(findings(&one("core/proc/tests/sandbox.rs", test), &[]), Vec::<String>::new());
    }

    /// An allowance holds for its file, and one that names nothing is itself a finding.
    #[test]
    fn an_allowance_is_for_a_file_that_uses_it() {
        let src = "use std::process::Command;\nfn f() { c.spawn(); }\n";
        assert_eq!(findings(&one(DAEMON, src), &[(DAEMON, "why")]), Vec::<String>::new());
        assert_eq!(findings(&one(DAEMON, "fn f() {}\n"), &[(DAEMON, "why")]).len(), 1);
    }
}
