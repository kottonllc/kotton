// SPDX-License-Identifier: AGPL-3.0-or-later
//! `cargo xtask key-reach-check`: each guarded key type stays inside the crates entitled to
//! it, and so do the names its row lists.
//!
//! No type may reach more authority than the crate it lives in names. This check holds that
//! for the types that carry a key, one [`Row`] each: where the type lives (its home), which
//! crates may name it, which names, defined in those crates, hand the key out, which crates
//! keep the key without naming its type (its keepers, with the names each defines), which text
//! names where the key is kept, and which types a function's answer carries the key in (its
//! carriers). A row has six halves, because each alone is defeated by another:
//!
//! 1. **The dependency edge.** A crate whose manifest does not name the home cannot name the
//!    type at all. That is absence rather than a rule: the items are not there.
//! 2. **Re-exports.** A `pub use` of the home crate, outside the home, hands the type to
//!    everything depending on the crate that re-exports it while the dependency graph still
//!    looks clean. Any `pub use` outside the home that names the row's crate or its type is
//!    refused. A `pub use` is read to its `;`, so one split over lines, the crate named on a
//!    line after the first (`pub use {` and then the crate), is caught, and reported at its
//!    first line.
//! 3. **The stale entry.** An allowed entry naming no crate reads as granted and enforces
//!    nothing, so it is an error that asks to be deleted. So is a keeper entry that names no
//!    crate, names a crate the row also allows, or lists a name the row does not guard.
//! 4. **Guarded names.** Each name the row lists is named, as a whole word, in no `.rs` file of
//!    the trees [`ROOTS`] lists outside the home and the allowed crates, comments included,
//!    but for the names a keeper is listed with, in that keeper. A crate that may not name
//!    the type could otherwise reach the key through one of these. A guarded name is one no
//!    other crate has a use for, since the check reads whole words. **Only the names listed
//!    are read:** a function, method, alias or field in an allowed crate or a keeper that
//!    hands out the key under another name is not, and such a name joins the row in the
//!    change that adds it. The sixth half reads for one kind of such name, a public function
//!    that answers a carrier; what it does not read is held by this line.
//! 5. **Spelled text.** Each text the row lists is read as written, as a substring, in no `.rs`
//!    file of the trees [`ROOTS`] lists outside the home and the allowed crates, comments
//!    included, a keeper's among them. It is for what is not a name: the prefix of the label a
//!    key is kept under. A keeper answers the key through names the fourth half holds, and the
//!    text is still read because a store beneath it, which is general and names nothing,
//!    keeps the entry under that label: a crate could spell it to read the key's bytes from
//!    such a store where it cannot name the function that makes the label.
//! 6. **Public functions that answer the key.** In each `.rs` file of an allowed crate, every
//!    `pub fn` and `pub async fn` whose answer names one of the row's carriers as a whole word
//!    has a name the row guards; in a keeper's, every such function has a name the keeper is
//!    listed with. A function is read from its `fn` to its first `{` or `;` outside brackets,
//!    so a signature split over lines is read whole, and its answer is the text after its
//!    first `->`. A violation names the file, the line of the `fn` and the function: it joins
//!    the row's guarded names, or answers without the key. A keeper cannot name the home's
//!    types (the first half), so a keeper's word that spells one is another type, and a
//!    keeper is read for the carriers that are not the home's. A row with no carriers is not
//!    read by this half. It reads `pub fn` alone: a function that is `pub(crate)`,
//!    `pub(super)` or private is the crate's own and is not read; nor is a method of a
//!    `pub trait`, a public field, an alias, a line that is a comment, or a function that
//!    answers the key inside a type that is not a carrier, as bytes or as text. A carrier
//!    defined outside the three, which any crate may build, is read all the same: what the
//!    half holds is that none of the three answers one to a caller outside them under a name
//!    the row does not guard.
//!
//! A keeper is not allowed: the first half refuses its manifest naming the home, the second
//! reads its `pub use`, and the fifth reads its files.
//!
//! A row whose home has no dependent is a broken scan, not a passing one, and fails.
//!
//! The trees read are [`ROOTS`]: the code under `core`, `client`, `guest`, `system`, `infra`
//! and the integration suite under `tests`. `xtask` and `tools` are not read: the gates name
//! the guarded functions in their own rows and fixtures, and the test instruments carry no
//! key.

use std::path::{Path, PathBuf};

/// One guarded key type and the crates entitled to it.
#[derive(Debug, Clone, Copy)]
pub struct Row {
    /// The crate directory the type lives in, relative to the workspace root.
    pub home: &'static str,
    /// The type that carries the key.
    pub key_type: &'static str,
    /// Crate directories permitted to depend on the home. Every entry must name a crate.
    pub allowed: &'static [&'static str],
    /// Names that hand out the key, named in no `.rs` file of the trees [`ROOTS`] lists outside
    /// the home and the allowed crates. Only these are read: another name for the key joins
    /// this list when it is added.
    pub guarded: &'static [&'static str],
    /// Crates that keep the key under its label without naming its type, each with the guarded
    /// names it defines: a keeper may name those and no other name of the row, may not depend
    /// on the home or re-export it, and is read for the spelled text. Every entry must name a
    /// crate that is not allowed, and list only guarded names.
    pub keepers: &'static [(&'static str, &'static [&'static str])],
    /// Text read as written, a substring, in no `.rs` file of the trees [`ROOTS`] lists outside
    /// the home and the allowed crates, a keeper's included: the prefix of the label the key is
    /// kept under.
    pub spelled: &'static [&'static str],
    /// The types a function's answer carries the key in: a `pub fn` of an allowed crate whose
    /// answer names one has a guarded name, and a keeper's has a name it is listed with. A
    /// keeper is read for the carriers that are not the home's own types. Empty: the sixth
    /// half reads nothing for the row.
    pub carriers: &'static [&'static str],
    /// What a violation of this row is told: where the key is reached from instead.
    pub hint: &'static str,
}

/// The rows the tree is held to.
pub const ROWS: &[Row] = &[
    // The content key and the path-blinding key: reached through the user's authority alone.
    Row {
        home: "core/context",
        key_type: "SealingKeys",
        allowed: &["core/store"],
        guarded: &[],
        keepers: &[],
        spelled: &[],
        carriers: &[],
        hint: "Key material is reached through `UserContext::sealing_keys()`, never as a field. A \
               crate that can name SealingKeys can reach the user's content key.",
    },
    // A person's device key: made, stored and read in `core/identity`, stood and dialed under
    // in `core/peer`, handed from one to the other in `core/device`, and kept by custody in
    // `core/secret`, which reads, keeps, adopts and removes it through a handle's four calls,
    // answers it in a type it opens once, and names nothing else of the row. Its label is made
    // in `core/identity` alone, and spelled nowhere else. A dialer that holds a person's key in
    // hand is built in the three alone, and so is the read that hands the key's label to a
    // read its caller supplies (`read_device_key_under`, its `RootRead`), the key's two
    // removals (`remove_device_key`, and `remove_device_key_at_rest` for a device with no
    // runtime) and the cases' own deletion of the key (`forget_device_key`). A public function
    // of the three that answers the key, as the key's type, a read of it, the roots a sealed
    // copy opens to or custody's root, has a guarded name.
    Row {
        home: "core/devicekey",
        key_type: "DeviceKey",
        allowed: &["core/identity", "core/peer", "core/device"],
        guarded: &[
            "make_device_key",
            "read_device_key",
            "store_device_key",
            "stand_person",
            "device_key_of",
            "device_key_label",
            "read_device_key_root",
            "keep_device_key_root",
            "adopt_device_key_root",
            "for_person_with_key_in_hand",
            "read_device_key_under",
            "RootRead",
            "forget_device_key",
            "open_device_key_root",
            "remove_device_key_root",
            "remove_device_key",
            "remove_device_key_at_rest",
        ],
        keepers: &[(
            "core/secret",
            &[
                "read_device_key_root",
                "keep_device_key_root",
                "adopt_device_key_root",
                "open_device_key_root",
                "remove_device_key_root",
            ],
        )],
        spelled: &["kotton:device_key"],
        carriers: &["DeviceKey", "Held", "OperationalRoots", "DeviceKeyRoot"],
        hint: "A person's device key is made, stored, read and removed through `core/identity` \
               alone, kept by custody in `core/secret` through a handle's own calls, and reaches \
               `core/peer` through `core/device`; a daemon names the person \
               (`DeviceRuntime::person_stands`, `remove_person_secrets`), never the key, its \
               label or its source. A public function of the three that answers the key joins \
               the row's guarded names, or answers without the key.",
    },
];

/// The trees read, relative to the workspace root.
pub const ROOTS: &[&str] = &["core", "client", "guest", "system", "infra", "tests"];

/// What one run found: a line for each row that holds, and each violation.
#[derive(Debug, Default)]
pub struct Outcome {
    pub held: Vec<String>,
    pub violations: Vec<String>,
    /// The hint of each row with a violation.
    pub hints: Vec<&'static str>,
}

/// Run the check from the workspace root and exit 1 on any violation.
pub fn run() {
    let outcome = check(Path::new("."), ROWS);
    for line in &outcome.held {
        println!("{line}");
    }
    if outcome.violations.is_empty() {
        return;
    }
    eprintln!("KEY REACH VIOLATIONS:");
    for v in &outcome.violations {
        eprintln!("  x {v}");
    }
    for hint in &outcome.hints {
        eprintln!("\n{hint}");
    }
    eprintln!(
        "\nA key is reached through the crates its row allows. A crate that can name a guarded \
         type, or a name its row lists, can reach the key; a `pub use` extends that reach to \
         everything downstream without changing the dependency graph. Rows: \
         xtask/src/key_reach_check.rs."
    );
    std::process::exit(1);
}

/// Hold every row to the tree under `root`.
pub fn check(root: &Path, rows: &[Row]) -> Outcome {
    let mut files: Vec<PathBuf> = Vec::new();
    for tree in ROOTS {
        let dir = root.join(tree);
        if dir.exists() {
            crate::collect_files(&dir, &mut files);
        }
    }
    let mut outcome = Outcome::default();
    if files.is_empty() {
        outcome.violations.push(format!("found no files under {ROOTS:?}; run from the workspace root"));
        return outcome;
    }

    // Each file once: its path relative to the root, and its text.
    let mut manifests: Vec<(String, String)> = Vec::new();
    let mut sources: Vec<(String, String)> = Vec::new();
    for file in &files {
        let rel = file
            .strip_prefix(root)
            .unwrap_or(file)
            .to_string_lossy()
            .replace(std::path::MAIN_SEPARATOR, "/");
        let rel = rel.trim_start_matches("./").to_string();
        let Ok(content) = std::fs::read_to_string(file) else {
            continue;
        };
        if rel.ends_with("/Cargo.toml") {
            manifests.push((rel, content));
        } else if rel.ends_with(".rs") {
            sources.push((rel, content));
        }
    }
    let crate_dirs: Vec<String> = manifests
        .iter()
        .map(|(rel, _)| rel.trim_end_matches("/Cargo.toml").to_string())
        .collect();

    for row in rows {
        hold_row(row, &manifests, &sources, &crate_dirs, &mut outcome);
    }
    outcome
}

fn hold_row(
    row: &Row,
    manifests: &[(String, String)],
    sources: &[(String, String)],
    crate_dirs: &[String],
    outcome: &mut Outcome,
) {
    let home = row.home;
    let within = |rel: &str, dir: &str| rel.starts_with(&format!("{dir}/"));
    let crate_name = manifests
        .iter()
        .find(|(rel, _)| rel.trim_end_matches("/Cargo.toml") == home)
        .and_then(|(_, content)| package_name(content))
        .map(|name| name.replace('-', "_"));
    let mut violations: Vec<String> = Vec::new();

    // 1. The dependency edge.
    let mut dependents: Vec<String> = Vec::new();
    for (rel, content) in manifests {
        let crate_dir = rel.trim_end_matches("/Cargo.toml");
        if crate_dir == home {
            continue;
        }
        for dep in crate::regex_find_paths(content) {
            if crate::normalise_path(&format!("{crate_dir}/{dep}")) == home {
                dependents.push(crate_dir.to_string());
            }
        }
    }
    dependents.sort();
    dependents.dedup();
    for d in &dependents {
        if !row.allowed.contains(&d.as_str()) {
            violations.push(format!(
                "{d} depends on {home}, so it can name {}. Allowed: {:?}",
                row.key_type, row.allowed
            ));
        }
    }

    // 2. Re-exports, 4. guarded names, and 5. spelled text.
    for (rel, content) in sources {
        if within(rel, home) {
            continue;
        }
        for (n, statement) in pub_uses(content) {
            if contains_word(&statement, row.key_type)
                || crate_name.as_deref().is_some_and(|name| contains_word(&statement, name))
            {
                violations.push(format!("{rel}:{}  re-exports {home}: {statement}", n + 1));
            }
        }
        if row.allowed.iter().any(|a| within(rel, a)) {
            continue;
        }
        // A keeper's own names, which it may name; every other name and the text it may not.
        let kept: &[&str] = row
            .keepers
            .iter()
            .find(|(keeper, _)| within(rel, keeper))
            .map_or(&[], |(_, names)| *names);
        for (n, line) in content.lines().enumerate() {
            for name in row.guarded {
                if kept.contains(name) {
                    continue;
                }
                if contains_word(line, name) {
                    violations.push(format!(
                        "{rel}:{}  names {name}, which reaches {}; only {home} and {:?} may",
                        n + 1,
                        row.key_type,
                        row.allowed
                    ));
                }
            }
            for text in row.spelled {
                if line.contains(text) {
                    violations.push(format!(
                        "{rel}:{}  spells {text:?}, where {} is kept; only {home} and {:?} may",
                        n + 1,
                        row.key_type,
                        row.allowed
                    ));
                }
            }
        }
    }

    // 6. Public functions that answer the key.
    if !row.carriers.is_empty() {
        // The home's own types, which a keeper cannot name.
        let home_types: Vec<&str> = row
            .carriers
            .iter()
            .copied()
            .filter(|carrier| {
                sources.iter().any(|(rel, content)| within(rel, home) && defines_type(content, carrier))
            })
            .collect();
        for (rel, content) in sources {
            let (names, carriers, whose): (&[&str], Vec<&str>, &str) =
                if row.allowed.iter().any(|a| within(rel, a)) {
                    (row.guarded, row.carriers.to_vec(), "the row's guarded names")
                } else if let Some((_, names)) = row.keepers.iter().find(|(keeper, _)| within(rel, keeper)) {
                    let carriers = row.carriers.iter().copied().filter(|c| !home_types.contains(c)).collect();
                    (*names, carriers, "the names its keeper is listed with")
                } else {
                    continue;
                };
            for (n, name, answer) in public_fns(content) {
                let Some(carrier) = carriers.iter().find(|carrier| contains_word(&answer, carrier)) else {
                    continue;
                };
                if !names.contains(&name.as_str()) {
                    violations.push(format!(
                        "{rel}:{}  pub fn {name} answers {carrier}, which carries {}, and is not among \
                         {whose}: it joins them in xtask/src/key_reach_check.rs, or answers without the key",
                        n + 1,
                        row.key_type
                    ));
                }
            }
        }
    }

    // 3. The stale entry.
    for a in row.allowed {
        if !crate_dirs.iter().any(|c| c == a) {
            violations.push(format!(
                "the allowed entry {a} for {home} names no crate. The permission is inert but \
                 still reads as granted: delete it from the row in xtask/src/key_reach_check.rs"
            ));
        }
    }
    for (keeper, names) in row.keepers {
        if !crate_dirs.iter().any(|c| c == keeper) {
            violations.push(format!(
                "the keeper entry {keeper} for {home} names no crate. It reads as kept but holds \
                 nothing: delete it from the row in xtask/src/key_reach_check.rs"
            ));
        }
        if row.allowed.contains(keeper) {
            violations.push(format!(
                "the keeper entry {keeper} for {home} is also allowed. An allowed crate may name \
                 everything a keeper may not: it is one or the other"
            ));
        }
        for name in *names {
            if !row.guarded.contains(name) {
                violations.push(format!(
                    "the keeper entry {keeper} for {home} lists {name}, which the row does not \
                     guard: a keeper is listed with guarded names alone"
                ));
            }
        }
    }

    // A check that finds nothing is broken, not passing.
    if dependents.is_empty() {
        violations.push(format!(
            "found no crate depending on {home}, which cannot be true while {home} has any \
             consumer. The manifest scan is broken and this row is silently vacuous. Fix the rule."
        ));
    }

    if !violations.is_empty() {
        outcome.hints.push(row.hint);
    }
    if violations.is_empty() {
        outcome.held.push(format!(
            "key-reach-check: OK — {} crate(s) can name {} ({}), none re-export it{}.",
            dependents.len(),
            row.key_type,
            dependents.join(", "),
            if row.guarded.is_empty() {
                String::new()
            } else {
                format!(
                    ", and no crate but those{} and {home} names {}",
                    if row.keepers.is_empty() { "" } else { ", its keeper" },
                    row.guarded.join(", ")
                )
            },
        ));
        if !row.spelled.is_empty() {
            let held = outcome.held.last_mut().expect("just pushed");
            held.pop();
            held.push_str(&format!(" or spells {:?}.", row.spelled));
        }
        for (keeper, names) in row.keepers {
            let held = outcome.held.last_mut().expect("just pushed");
            held.push_str(&format!(
                " Its keeper {keeper} names {} alone of them and spells none of it.",
                names.join(", ")
            ));
        }
        if !row.carriers.is_empty() {
            let held = outcome.held.last_mut().expect("just pushed");
            held.push_str(&format!(
                " A public function of {} or its keeper that answers {} has a name of theirs.",
                row.allowed.join(", "),
                row.carriers.join(", ")
            ));
        }
    }
    outcome.violations.extend(violations);
}

/// Each `pub use` statement in `content`, read from its first line to its `;` and joined into
/// one line, with the index of its first line.
fn pub_uses(content: &str) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    let mut open: Option<(usize, String)> = None;
    for (n, line) in content.lines().enumerate() {
        let t = line.trim();
        if open.is_none() && t.starts_with("pub use") {
            open = Some((n, String::new()));
        }
        if let Some((_, statement)) = open.as_mut() {
            if !statement.is_empty() {
                statement.push(' ');
            }
            statement.push_str(t);
            if t.contains(';') {
                found.extend(open.take());
            }
        }
    }
    found.extend(open);
    found
}

/// Each `pub fn` and `pub async fn` in `content`, with the index of the line of its `fn`, its
/// name, and its answer: the text after its first `->`, read from the `fn` to its first `{` or
/// `;` outside brackets, across lines. A line that is a comment is not read.
fn public_fns(content: &str) -> Vec<(usize, String, String)> {
    let lines: Vec<&str> = content.lines().collect();
    let mut found = Vec::new();
    for (n, line) in lines.iter().enumerate() {
        let t = line.trim_start();
        if t.starts_with("//") {
            continue;
        }
        let Some(at) = ["pub fn ", "pub async fn "].iter().find_map(|head| {
            t.match_indices(head)
                .find(|(i, _)| !t[..*i].chars().next_back().is_some_and(|c| c.is_alphanumeric() || c == '_'))
                .map(|(i, _)| i + head.len())
        }) else {
            continue;
        };
        // The signature, from the name to its first `{` or `;` outside brackets.
        let mut signature = String::new();
        let mut depth = 0i32;
        'read: for (k, text) in lines[n..].iter().enumerate() {
            let text = if k == 0 { &t[at..] } else { text.trim() };
            for c in text.chars() {
                match c {
                    '(' | '[' => depth += 1,
                    ')' | ']' => depth -= 1,
                    '{' | ';' if depth <= 0 => break 'read,
                    _ => {}
                }
                signature.push(c);
            }
            signature.push(' ');
        }
        let name: String = signature.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
        let answer = signature.split_once("->").map(|(_, answer)| answer.to_string()).unwrap_or_default();
        found.push((n, name, answer));
    }
    found
}

/// Whether `content` defines a type named `name`: a `struct`, `enum`, `type` or `trait`.
fn defines_type(content: &str, name: &str) -> bool {
    content.lines().any(|line| {
        let t = line.trim_start();
        ["struct ", "enum ", "type ", "trait "].iter().any(|kind| {
            t.split_once(kind).is_some_and(|(before, after)| {
                (before.is_empty() || before.trim_end().starts_with("pub"))
                    && after.starts_with(name)
                    && !after[name.len()..].starts_with(|c: char| c.is_alphanumeric() || c == '_')
            })
        })
    })
}

/// The `name` of a manifest's `[package]`.
fn package_name(manifest: &str) -> Option<String> {
    let mut in_package = false;
    for line in manifest.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            in_package = t == "[package]";
            continue;
        }
        if in_package {
            if let Some(rest) = t.strip_prefix("name") {
                let value = rest.trim_start().strip_prefix('=')?.trim();
                return Some(value.trim_matches('"').to_string());
            }
        }
    }
    None
}

/// Whether `word` appears in `text` with no identifier character on either side.
fn contains_word(text: &str, word: &str) -> bool {
    let is_ident = |c: char| c.is_alphanumeric() || c == '_';
    text.match_indices(word).any(|(i, _)| {
        let before = text[..i].chars().next_back();
        let after = text[i + word.len()..].chars().next();
        !before.is_some_and(is_ident) && !after.is_some_and(is_ident)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROW: Row = Row {
        home: "core/key",
        key_type: "TheKey",
        allowed: &["core/one", "core/two", "core/three"],
        guarded: &["make_the_key", "read_the_key"],
        keepers: &[],
        spelled: &["kotton:the_key"],
        carriers: &["TheKey", "Opened"],
        hint: "the key is reached through core/one",
    };

    /// A tree with the home, its three allowed crates (one depending on it), a crate outside
    /// them, and an integration suite.
    fn tree() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let put = |rel: &str, text: &str| {
            let path = dir.path().join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        };
        put("core/key/Cargo.toml", "[package]\nname = \"kotton-the-key\"\n");
        put("core/key/src/lib.rs", "pub struct TheKey;\npub use self::TheKey as Alias;\n");
        put(
            "core/one/Cargo.toml",
            "[package]\nname = \"one\"\n[dependencies]\nkotton-the-key = { path = \"../key\" }\n",
        );
        put(
            "core/one/src/lib.rs",
            "pub fn make_the_key() {}\npub fn read_the_key() {}\nfn label() -> &'static str { \"kotton:the_key:\" }\n",
        );
        put("core/two/Cargo.toml", "[package]\nname = \"two\"\n");
        put("core/two/src/lib.rs", "fn f() { one::read_the_key(); }\n");
        put("core/three/Cargo.toml", "[package]\nname = \"three\"\n");
        put("core/four/Cargo.toml", "[package]\nname = \"four\"\n");
        put("core/four/src/lib.rs", "// reads the key the way the others do: read_the_keys\n");
        put("tests/Cargo.toml", "[package]\nname = \"suite\"\n");
        put("tests/tests/suite.rs", "#[test]\nfn t() {}\n");
        dir
    }

    fn put(dir: &tempfile::TempDir, rel: &str, text: &str) {
        let path = dir.path().join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn violations(dir: &tempfile::TempDir, rows: &[Row]) -> Vec<String> {
        check(dir.path(), rows).violations
    }

    #[test]
    fn a_tree_that_keeps_the_row_passes() {
        let dir = tree();
        let outcome = check(dir.path(), &[ROW]);
        assert!(outcome.violations.is_empty(), "{:?}", outcome.violations);
        assert_eq!(outcome.held.len(), 1);
    }

    #[test]
    fn a_fourth_dependent_fails() {
        let dir = tree();
        put(&dir, "core/four/Cargo.toml", "[package]\nname = \"four\"\n[dependencies]\nk = { path = \"../key\" }\n");
        let v = violations(&dir, &[ROW]);
        assert!(v.iter().any(|v| v.starts_with("core/four depends on core/key")), "{v:?}");
    }

    #[test]
    fn a_pub_use_naming_the_crate_fails_even_split_over_lines() {
        let dir = tree();
        put(&dir, "core/two/src/lib.rs", "pub use kotton_the_key::{\n    TheKey,\n};\n");
        let v = violations(&dir, &[ROW]);
        assert!(v.iter().any(|v| v.starts_with("core/two/src/lib.rs:1  re-exports")), "{v:?}");

        put(&dir, "core/two/src/lib.rs", "pub use kotton_the_key::*;\n");
        assert!(!violations(&dir, &[ROW]).is_empty(), "a glob names the crate");

        put(&dir, "core/two/src/lib.rs", "pub use somewhere::TheKey;\n");
        assert!(!violations(&dir, &[ROW]).is_empty(), "the type named through another path");
    }

    /// `pub use {` with the crate named on a following line is read to its `;`.
    #[test]
    fn a_pub_use_naming_the_crate_on_a_later_line_fails() {
        let dir = tree();
        put(&dir, "core/two/src/lib.rs", "fn f() {}\npub use {\n    kotton_the_key::Alias,\n};\n");
        let v = violations(&dir, &[ROW]);
        assert!(v.iter().any(|v| v.starts_with("core/two/src/lib.rs:2  re-exports")), "{v:?}");
    }

    /// A violation is told its row's hint, and a row that holds says nothing.
    #[test]
    fn a_violation_is_told_its_rows_hint() {
        let dir = tree();
        assert!(check(dir.path(), &[ROW]).hints.is_empty());
        put(&dir, "core/four/src/lib.rs", "fn f() { one::make_the_key(); }\n");
        assert_eq!(check(dir.path(), &[ROW]).hints, vec![ROW.hint]);
    }

    #[test]
    fn an_allowed_entry_naming_no_crate_fails() {
        let dir = tree();
        std::fs::remove_file(dir.path().join("core/three/Cargo.toml")).unwrap();
        let v = violations(&dir, &[ROW]);
        assert!(v.iter().any(|v| v.contains("allowed entry core/three")), "{v:?}");
    }

    #[test]
    fn a_guarded_function_named_in_a_fourth_crate_fails() {
        let dir = tree();
        put(&dir, "core/four/src/lib.rs", "fn f() { one::make_the_key(); }\n");
        let v = violations(&dir, &[ROW]);
        assert!(v.iter().any(|v| v.starts_with("core/four/src/lib.rs:1  names make_the_key")), "{v:?}");
    }

    #[test]
    fn a_guarded_function_named_in_the_suite_fails() {
        let dir = tree();
        put(&dir, "tests/tests/suite.rs", "// calls read_the_key\n");
        let v = violations(&dir, &[ROW]);
        assert!(v.iter().any(|v| v.starts_with("tests/tests/suite.rs:1  names read_the_key")), "{v:?}");
    }

    /// A name that only contains a guarded one, `read_the_keys`, is another word.
    #[test]
    fn a_guarded_name_is_read_as_a_whole_word() {
        assert!(contains_word("a read_the_key(b)", "read_the_key"));
        assert!(!contains_word("read_the_keys", "read_the_key"));
        assert!(!contains_word("unread_the_key", "read_the_key"));
    }

    #[test]
    fn a_row_with_no_dependent_fails_as_broken() {
        let dir = tree();
        put(&dir, "core/one/Cargo.toml", "[package]\nname = \"one\"\n");
        let v = violations(&dir, &[ROW]);
        assert!(v.iter().any(|v| v.contains("found no crate depending on core/key")), "{v:?}");
    }

    /// Each row is held alone: a violation of one names its own home.
    #[test]
    fn each_row_is_held_on_its_own() {
        let dir = tree();
        let other = Row { home: "core/none", key_type: "Other", allowed: &[], guarded: &[], keepers: &[], spelled: &[], carriers: &[], hint: "" };
        let outcome = check(dir.path(), &[ROW, other]);
        assert_eq!(outcome.held.len(), 1);
        assert_eq!(outcome.violations.len(), 1, "{:?}", outcome.violations);
        assert!(outcome.violations[0].contains("core/none"));
    }

    /// The spelled text fails in a fourth crate's code, in its comments and in the suite, and
    /// is read as written: inside a longer word too.
    #[test]
    fn spelled_text_outside_the_three_fails_in_code_in_a_comment_and_in_the_suite() {
        for (rel, text) in [
            ("core/four/src/lib.rs", "fn f() -> String { format!(\"kotton:the_key:{}\", 1) }\n"),
            ("core/four/src/lib.rs", "// kept under kotton:the_key:<user>\n"),
            ("core/four/src/lib.rs", "const L: &str = \"xkotton:the_keys\";\n"),
            ("tests/tests/suite.rs", "#[test]\nfn t() { let _ = \"kotton:the_key:avery\"; }\n"),
        ] {
            let dir = tree();
            put(&dir, rel, text);
            let v = violations(&dir, &[ROW]);
            assert!(v.iter().any(|v| v.starts_with(rel) && v.contains("spells \"kotton:the_key\"")), "{rel}: {text:?}: {v:?}");
        }
    }

    /// A guarded name of the device key's row, named in a crate outside the three, fails, and
    /// so does its spelled text. The copy of the row names no keeper, so what it reads is what
    /// it names.
    #[test]
    fn the_device_keys_names_fail_in_a_fourth_crate() {
        let row = ROWS.iter().find(|r| r.key_type == "DeviceKey").copied().unwrap();
        let row = Row { home: "core/key", allowed: ROW.allowed, keepers: &[], ..row };
        for name in [
            "stand_person",
            "device_key_of",
            "device_key_label",
            "read_device_key_root",
            "keep_device_key_root",
            "adopt_device_key_root",
            "for_person_with_key_in_hand",
            "read_device_key_under",
            "RootRead",
            "forget_device_key",
            "open_device_key_root",
            "remove_device_key_root",
            "remove_device_key",
            "remove_device_key_at_rest",
        ] {
            let dir = tree();
            put(&dir, "core/four/src/lib.rs", &format!("fn f() {{ x.{name}(\"alice\"); }}\n"));
            let v = violations(&dir, &[row]);
            assert!(v.iter().any(|v| v.starts_with(&format!("core/four/src/lib.rs:1  names {name}"))), "{name}: {v:?}");
        }
        let dir = tree();
        put(&dir, "core/four/src/lib.rs", "// kotton:device_key:alice\n");
        let v = violations(&dir, &[row]);
        assert!(v.iter().any(|v| v.contains("spells \"kotton:device_key\"")), "{v:?}");
    }

    /// The row of [`ROW`] with `core/four` as its keeper of `read_the_key`.
    const KEPT: Row = Row { keepers: &[("core/four", &["read_the_key"])], ..ROW };

    /// A keeper names the names it is listed with, and no other name of the row.
    #[test]
    fn a_keeper_names_what_it_keeps_and_no_other_name_of_the_row() {
        let dir = tree();
        put(&dir, "core/four/src/lib.rs", "pub fn read_the_key() {}\n");
        let outcome = check(dir.path(), &[KEPT]);
        assert!(outcome.violations.is_empty(), "{:?}", outcome.violations);
        assert!(outcome.held[0].contains("Its keeper core/four names read_the_key alone"), "{:?}", outcome.held);

        put(&dir, "core/four/src/lib.rs", "pub fn read_the_key() {}\n// made by make_the_key\n");
        let v = violations(&dir, &[KEPT]);
        assert!(v.iter().any(|v| v.starts_with("core/four/src/lib.rs:2  names make_the_key")), "{v:?}");
        assert!(!v.iter().any(|v| v.contains("names read_the_key")), "{v:?}");

        // Not a keeper's names in another crate outside the row.
        put(&dir, "core/five/Cargo.toml", "[package]\nname = \"five\"\n");
        put(&dir, "core/five/src/lib.rs", "fn f() { four::read_the_key(); }\n");
        let v = violations(&dir, &[KEPT]);
        assert!(v.iter().any(|v| v.starts_with("core/five/src/lib.rs:1  names read_the_key")), "{v:?}");
    }

    /// A keeper that depends on the home fails as any crate outside the allowed does, and so
    /// does one that re-exports it.
    #[test]
    fn a_keeper_that_depends_on_the_home_fails() {
        let dir = tree();
        put(&dir, "core/four/Cargo.toml", "[package]\nname = \"four\"\n[dependencies]\nk = { path = \"../key\" }\n");
        let v = violations(&dir, &[KEPT]);
        assert!(v.iter().any(|v| v.starts_with("core/four depends on core/key")), "{v:?}");

        let dir = tree();
        put(&dir, "core/four/src/lib.rs", "pub use kotton_the_key::TheKey;\n");
        let v = violations(&dir, &[KEPT]);
        assert!(v.iter().any(|v| v.starts_with("core/four/src/lib.rs:1  re-exports")), "{v:?}");
    }

    /// A keeper is read for the spelled text, in its code and in its comments.
    #[test]
    fn a_keeper_that_spells_the_text_fails() {
        for text in ["fn f() -> String { format!(\"kotton:the_key:{}\", 1) }\n", "// kept under kotton:the_key:<user>\n"] {
            let dir = tree();
            put(&dir, "core/four/src/lib.rs", text);
            let v = violations(&dir, &[KEPT]);
            assert!(
                v.iter().any(|v| v.starts_with("core/four/src/lib.rs:1") && v.contains("spells \"kotton:the_key\"")),
                "{text:?}: {v:?}"
            );
        }
    }

    /// A keeper entry that names no crate, names a crate the row allows, or lists a name the
    /// row does not guard fails.
    #[test]
    fn a_keeper_entry_that_names_no_crate_an_allowed_crate_or_an_unguarded_name_fails() {
        let dir = tree();
        for (row, wanted) in [
            (Row { keepers: &[("core/nine", &["read_the_key"])], ..ROW }, "the keeper entry core/nine for core/key names no crate"),
            (Row { keepers: &[("core/two", &["read_the_key"])], ..ROW }, "the keeper entry core/two for core/key is also allowed"),
            (
                Row { keepers: &[("core/four", &["read_the_keys"])], ..ROW },
                "the keeper entry core/four for core/key lists read_the_keys, which the row does not guard",
            ),
        ] {
            let v = violations(&dir, &[row]);
            assert!(v.iter().any(|v| v.starts_with(wanted)), "{wanted}: {v:?}");
        }
    }

    /// Both rows pass on this tree.
    #[test]
    fn both_rows_pass_on_the_tree() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let outcome = check(root, ROWS);
        assert!(outcome.violations.is_empty(), "{:?}", outcome.violations);
        assert_eq!(outcome.held.len(), ROWS.len());
    }

    /// The violations of the sixth half alone.
    fn answering(dir: &tempfile::TempDir, rows: &[Row]) -> Vec<String> {
        violations(dir, rows).into_iter().filter(|v| v.contains("  pub fn ")).collect()
    }

    /// **A public function that answers a carrier is a guarded name.** In an allowed crate, a
    /// `pub fn` that answers the key's type under a name the row does not guard fails, naming
    /// its file, the line of its `fn` and its name; the same function under a guarded name
    /// passes, and so do one that is `pub(crate)` and one that answers the public half.
    #[test]
    fn a_public_function_that_answers_a_carrier_is_a_guarded_name() {
        let dir = tree();
        put(&dir, "core/two/src/lib.rs", "// the key, handed out\n\npub fn hand_out() -> Option<TheKey> { None }\n");
        let v = answering(&dir, &[ROW]);
        assert_eq!(v.len(), 1, "{v:?}");
        assert!(v[0].starts_with("core/two/src/lib.rs:3  pub fn hand_out answers TheKey"), "{v:?}");
        assert!(v[0].contains("answers without the key"), "{v:?}");

        for (text, why) in [
            ("pub fn read_the_key() -> Option<TheKey> { None }\n", "under a guarded name"),
            ("pub(crate) fn hand_out() -> Option<TheKey> { None }\n", "the crate's own"),
            ("pub fn hand_out() -> PublicHalf { PublicHalf }\n", "the public half"),
            ("pub fn hand_out(key: &TheKey) -> bool { true }\n", "taking the key and answering none"),
            ("    // pub fn hand_out() -> TheKey\n", "a comment"),
        ] {
            put(&dir, "core/two/src/lib.rs", text);
            assert!(answering(&dir, &[ROW]).is_empty(), "{why}: {text:?}");
        }

        put(&dir, "core/two/src/lib.rs", "impl X {\n    pub async fn hand_out(&self) -> Result<Opened, E> { todo!() }\n}\n");
        let v = answering(&dir, &[ROW]);
        assert!(v.iter().any(|v| v.starts_with("core/two/src/lib.rs:2  pub fn hand_out answers Opened")), "an async method: {v:?}");
    }

    /// **A signature split over lines is read whole**, to its first `{` or `;` outside
    /// brackets: the carrier on a line after the `fn` fails as the one-line form does.
    #[test]
    fn a_signature_split_over_lines_is_read_whole() {
        let dir = tree();
        put(
            &dir,
            "core/two/src/lib.rs",
            "pub fn hand_out(\n    seed: &[u8; 32],\n    who: &str,\n) -> Result<\n    Option<TheKey>,\n> {\n    todo!()\n}\n",
        );
        let v = answering(&dir, &[ROW]);
        assert!(v.iter().any(|v| v.starts_with("core/two/src/lib.rs:1  pub fn hand_out answers TheKey")), "{v:?}");

        put(&dir, "core/two/src/lib.rs", "pub fn hand_out() -> Option<TheKey> { None }\n");
        assert!(answering(&dir, &[ROW]).iter().any(|v| v.starts_with("core/two/src/lib.rs:1  pub fn hand_out")), "the one-line form");

        put(&dir, "core/two/src/lib.rs", "pub fn hand_out() -> u8 { 0 }\nfn other() -> TheKey { todo!() }\n");
        assert!(answering(&dir, &[ROW]).is_empty(), "read to the body's `{{`, not past it");
    }

    /// **A row with no carriers is not read for them**: a `pub fn` of an allowed crate that
    /// answers another row's type passes, as the content key's row does on the tree.
    #[test]
    fn a_row_with_no_carriers_is_not_read_for_them() {
        let dir = tree();
        put(&dir, "core/two/src/lib.rs", "pub fn hand_out() -> TheKey { todo!() }\n");
        let bare = Row { carriers: &[], ..ROW };
        assert!(answering(&dir, &[bare]).is_empty(), "{:?}", answering(&dir, &[bare]));
        assert!(!answering(&dir, &[ROW]).is_empty(), "the row with its carriers reads it");

        let sealing = ROWS.iter().find(|r| r.key_type == "SealingKeys").copied().unwrap();
        assert!(sealing.carriers.is_empty(), "the content key's row names no carriers");
    }

    /// **A keeper's function that answers a carrier is one of its names**: a `pub fn` of the
    /// keeper that answers a carrier under a name it is not listed with fails, and under one it
    /// is listed with passes. A keeper's word that spells a type of the home's is another type:
    /// the keeper cannot name the home's.
    #[test]
    fn a_keepers_function_that_answers_a_carrier_is_one_of_its_names() {
        let dir = tree();
        put(&dir, "core/four/src/lib.rs", "pub fn hand_out() -> Option<Opened> { None }\n");
        let v = answering(&dir, &[KEPT]);
        assert!(v.iter().any(|v| v.starts_with("core/four/src/lib.rs:1  pub fn hand_out answers Opened")), "{v:?}");
        assert!(v[0].contains("the names its keeper is listed with"), "{v:?}");

        put(&dir, "core/four/src/lib.rs", "pub fn read_the_key() -> Option<Opened> { None }\n");
        assert!(answering(&dir, &[KEPT]).is_empty(), "a name it is listed with");

        put(&dir, "core/four/src/lib.rs", "pub struct TheKey;\npub fn its_own() -> TheKey { TheKey }\n");
        assert!(answering(&dir, &[KEPT]).is_empty(), "the keeper's own type of the home's name");
        put(&dir, "core/two/src/lib.rs", "pub fn its_own() -> TheKey { todo!() }\n");
        assert!(!answering(&dir, &[KEPT]).is_empty(), "an allowed crate is read for the home's types");
    }
}
