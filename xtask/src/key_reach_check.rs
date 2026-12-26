// SPDX-License-Identifier: AGPL-3.0-or-later
//! `cargo xtask key-reach-check`: each guarded key type stays inside the crates entitled to
//! it, and so do the names its row lists.
//!
//! No type may reach more authority than the crate it lives in names. This check holds that
//! for the types that carry a key, one [`Row`] each: where the type lives (its home), which
//! crates may name it, which names, defined in those crates, hand the key out, which crates
//! keep the key without naming its type (its keepers, with the names each defines), which text
//! names where the key is kept, and which types a function's answer carries the key in (its
//! carriers), and which text is confined to one crate of them. A row has seven halves, because
//! each alone is defeated by another:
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
//!    that answers a carrier; what it does not read, its limits, is held by this line.
//! 5. **Spelled text.** Each text the row lists is read as written, as a substring, in no `.rs`
//!    file of the trees [`ROOTS`] lists outside the home and the allowed crates, comments
//!    included, a keeper's among them. It is for what is not a name: the prefix of the label a
//!    key is kept under. A keeper answers the key through names the fourth half holds, and the
//!    text is still read because a store beneath it, which is general and names nothing,
//!    keeps the entry under that label: a crate could spell it to read the key's bytes from
//!    such a store where it cannot name the function that makes the label.
//! 6. **Public functions that answer the key.** In each `.rs` file of an allowed crate, every
//!    public function whose answer names one of the row's carriers as a whole word has a name
//!    the row guards; in a keeper's, every such function has a name the keeper is listed
//!    with. A public function is `pub`, then any of `const`, `async`, `unsafe` and `extern`
//!    (with or without its ABI string) in any order, then `fn`. It is read from its `fn` to
//!    its first `{` or `;` outside brackets, so a signature split over lines is read whole,
//!    and its answer is the text after its first `->`; a `Self` in the answer is read as the
//!    type of the `impl` block the function stands in. A violation names the file, the line
//!    of the `fn` and the function: it joins the row's guarded names, or answers without the
//!    key. A keeper cannot name the home's types (the first half), so a keeper's word that
//!    spells one is another type, and a keeper is read for the carriers that are not the
//!    home's. A row with no carriers is not read by this half. A carrier defined outside the
//!    three, which any crate may build, is read all the same: what the half holds is that
//!    none of the three answers one to a caller outside them under a name the row does not
//!    guard.
//!
//!    Its limits, which the fourth half's line holds instead: a function that is
//!    `pub(crate)`, `pub(super)`, `pub(in …)` or private is the crate's own and is not read.
//!    Nor are a method of a `pub trait`, a public field, an alias, a line that is a comment, a
//!    function whose `pub` and `fn` stand on different lines, or one a macro writes. The
//!    answer is read as written: a function that answers the key inside a type that is not a
//!    carrier, as bytes or as text, under a generic (`-> T`, `-> impl Trait`), or that hands
//!    it to a closure it is passed or through an out-parameter rather than in its answer, is
//!    not read. A `{` before the `->`, as in a const-generic argument, ends the signature
//!    there, and an `impl` block's type is found by counting braces outside line comments,
//!    strings and character literals, not block comments or raw strings.
//!
//! 7. **Confined text.** Each text the row confines to a crate is read as written, as a
//!    substring, in no `.rs` file of the trees [`ROOTS`] lists outside that crate, comments
//!    included, the home's, the other allowed crates' and the keepers' among them. It is for
//!    what one allowed crate makes and the others must not: a derivation's info string, or
//!    the name of a function private to one file there, which the other allowed crates could
//!    otherwise spell or name, since the fourth and fifth halves do not read them.
//!
//! A keeper is not allowed: the first half refuses its manifest naming the home, the second
//! reads its `pub use`, and the fifth reads its files.
//!
//! A row whose home has no dependent is a broken scan, not a passing one, and fails.
//!
//! Two kinds of row beside these hold a name inside a crate every other may depend on: a
//! [`CallerRow`] to one function, and a [`DoorRow`] to the crates or files a door is for.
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
    /// Text, each with the one crate directory it may be written in: read as written, a
    /// substring, in no `.rs` file of the trees [`ROOTS`] lists outside that crate, the home's
    /// and the allowed crates' included. Every entry must name a crate.
    pub confined: &'static [(&'static str, &'static [&'static str])],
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
        confined: &[],
        hint: "Key material is reached through `UserContext::sealing_keys()`, never as a field. A \
               crate that can name SealingKeys can reach the user's content key.",
    },
    // A person's device key: made, stored and read in `core/identity`, stood and dialed under
    // in `core/peer`, handed from one to the other in `core/device`, and kept by custody in
    // `core/secret`, which reads it, takes it from a sealed copy and removes it through a
    // handle's three calls, answers it in a type it opens once, and names nothing else of the
    // row. Its label is made
    // in `core/identity` alone, and spelled nowhere else. A dialer that holds a person's key in
    // hand is built in the three alone, and so is the read that hands the key's label to a
    // read its caller supplies (`read_device_key_under`, its `RootRead`), the key's
    // removal (`remove_device_key`) and the cases' own hold and deletion of the key
    // (`hold_device_key_for_cases`, `forget_device_key`). A public function
    // of the three that answers the key, as the key's type, a read of it, the fourth entry a
    // sealed copy answers still sealed or custody's root, has a guarded name.
    //
    // A sealed copy's fourth entry is sealed under a key made from the entry wrap, which
    // `core/crypto` alone makes, and the copy secret, which custody keeps in the device's own
    // store under its own label (`kotton:copy_secret:<id>`) and hands out through a handle's
    // three calls and a type it opens once. The entry's key is made in `core/identity` alone,
    // in the one file whose two private functions seal and open the entry: the wrap's info
    // string is written in `core/crypto` alone, and the entry key's info string and those two
    // names in `core/identity` alone, so no other allowed crate can make either key; each is
    // also required to be written in its crate, so a renamed one fails rather than guarding
    // nothing. `SealedFourth` is read as a carrier where a public function of the three names
    // it; `core/crypto`'s open answers it inside `Opened`, in a crate this row does not read,
    // and still sealed. So is `SealedUnderTheEntryKey`, what the listed form's open answers
    // still sealed under the entry key. Which copy secrets a person's copies name, and their removal by those
    // names (`copy_secrets_of`, `remove_copy_secrets`), are not guarded: they answer labels and
    // remove, and hand out no key, as a person's removal in `core/device` needs them.
    //
    // The entry key seals one entry of a copy in the listed form, the device key: the
    // functions that seal and open under it (`seal_under_the_entry_key`,
    // `open_one_under_the_entry_key`, `open_listed_under_the_entry_key`) are confined to
    // `core/identity` beside the fourth entry's. A join's seal from hand
    // (`seal_joined_from_hand`) takes the key the join is under, made or held, in
    // `JoinedUnder`, a carrier, and answers its copy written and not yet settled, the key
    // among what it holds, in `SealedFromHand`, a carrier; the three are guarded names.
    Row {
        home: "core/devicekey",
        key_type: "DeviceKey",
        allowed: &["core/identity", "core/peer", "core/device"],
        guarded: &[
            "make_device_key",
            "read_device_key",
            "hold_device_key_for_cases",
            // A create's and a recovery's hold of the roots and the device key, in memory
            // custody alone, until the seal in the same act; and the create's seal.
            "hold_until_sealed",
            "seal_a_new_person",
            "stand_person",
            "device_key_of",
            "device_key_label",
            "read_device_key_root",
            "take_device_key_from_copy",
            "for_person_with_key_in_hand",
            "read_device_key_under",
            "RootRead",
            "forget_device_key",
            "open_device_key_root",
            "remove_device_key_root",
            "remove_device_key",
            "open_sealed_device_key",
            "seal_device_key_entry",
            "read_copy_secret",
            "keep_copy_secret",
            "remove_copy_secret",
            "open_copy_secret",
            "seal_joined_from_hand",
            "JoinedUnder",
            "SealedFromHand",
        ],
        keepers: &[(
            "core/secret",
            &[
                "read_device_key_root",
                "take_device_key_from_copy",
                "open_device_key_root",
                "remove_device_key_root",
                "read_copy_secret",
                "keep_copy_secret",
                "remove_copy_secret",
                "open_copy_secret",
            ],
        )],
        spelled: &["kotton:device_key", "kotton:copy_secret"],
        carriers: &["DeviceKey", "Held", "SealedFourth", "DeviceKeyRoot", "CopySecret", "JoinedUnder", "SealedFromHand", "SealedUnderTheEntryKey"],
        confined: &[
            ("core/crypto", &["kotton:vault:fourth-entry:v1"]),
            (
                "core/identity",
                &[
                    "kotton:vault:device-key-entry:v1",
                    "open_sealed_device_key",
                    "seal_device_key_entry",
                    "seal_under_the_entry_key",
                    "open_one_under_the_entry_key",
                    "open_listed_under_the_entry_key",
                ],
            ),
        ],
        hint: "A person's device key is made, stored, read and removed through `core/identity` \
               alone, held by custody in `core/secret` through a handle's own calls, and reaches \
               `core/peer` through `core/device`; a daemon names the person \
               (`DeviceRuntime::person_stands`, `remove_person_secrets`), never the key, its \
               label or its source. A public function of the three that answers the key joins \
               the row's guarded names, or answers without the key.",
    },
];

/// A key reached from one function alone, where the crate it lives in is one every crate may
/// depend on: its type, and the names that sign or check by it, are named outside the file that
/// defines them only inside that function. The [`Row`] halves above hold crates; this holds a
/// function, inside a crate the others already allow.
///
/// Read over every `.rs` file of the trees [`ROOTS`] lists, with comments and string contents
/// blanked, outside the home file, outside files under a `tests` or `benches` directory or named
/// `tests.rs`, and outside `#[cfg(test)] mod` blocks: each whole-word naming of a name the row
/// lists lies in the caller's file, between its `fn` and the end of its body. The caller names
/// at least one of them, so a check that finds the function gone or renamed fails rather than
/// holding nothing. Its limits are [`Row`]'s fourth half's: a name it does not list, a use by
/// inference or through a generic, and a call a macro writes are not read.
#[derive(Debug, Clone, Copy)]
pub struct CallerRow {
    /// The file the key's type and its names are defined in, relative to the workspace root.
    pub home_file: &'static str,
    /// The type that carries the key.
    pub key_type: &'static str,
    /// The names, the type's among them, that are named only in the caller.
    pub names: &'static [&'static str],
    /// The one function that may name them: (file, function).
    pub caller: (&'static str, &'static str),
    /// What a violation is told.
    pub hint: &'static str,
}

/// The keys reached from one function.
pub const CALLERS: &[CallerRow] = &[
    // A phrase's kept key signs a recovery rotation and nothing else, and its signing takes
    // about 0.8 s: the function that writes a recovery rotation is the one place it is held and
    // signs, over the rotation's tagged bytes, which its type takes and no other message.
    CallerRow {
        home_file: "core/crypto/src/provider/kept_pair.rs",
        key_type: "KeptSigningKey",
        names: &["KeptSigningKey", "sign_rotation"],
        caller: ("core/crypto/src/provider/kel_verify/form1.rs", "write_recovery_rotation"),
        hint: "A kept key signs in `kel_verify::form1::write_recovery_rotation` alone, over a \
               recovery rotation's tagged bytes; a runtime calls that function under \
               `spawn_blocking`. Hand it the key there, or add the new caller to the row in \
               xtask/src/key_reach_check.rs with the reason it must hold the key.",
    },
    // A kept key's signature is checked where a recovery rotation is checked, and nowhere else.
    CallerRow {
        home_file: "core/crypto/src/provider/kept_pair.rs",
        key_type: "KeptKey",
        names: &["verify_rotation"],
        caller: ("core/crypto/src/provider/kel_verify/form1.rs", "rotation"),
        hint: "A kept key's signature is checked in `kel_verify::form1`'s check of a recovery \
               rotation alone; check a rotation through `kel_verify::form1::check`.",
    },
];

/// Functions of a crate many depend on, each a door for one of them: named, outside the home
/// and outside tests, by the users the row lists and by nobody else. The compiler holds that a
/// crate outside the home names no store but through a door; this holds which door is whose. A
/// cargo feature could not: the workspace is built as one, so a feature one crate turns on is on
/// for all of them.
///
/// Read as a [`CallerRow`] is: every `.rs` file of [`ROOTS`], comments and string contents
/// blanked, tests' files and `#[cfg(test)] mod` blocks left out, each name a whole word. Each
/// name is defined in the home and named by a user listed, and each user names one, so a door
/// or a user that moved fails rather than holding nothing. Its limits: what a user listed
/// answers to others under a name of its own, and a call a macro writes, are not read.
#[derive(Debug, Clone, Copy)]
pub struct DoorRow {
    /// The crate directory the doors are defined in.
    pub home: &'static str,
    /// The functions.
    pub doors: &'static [&'static str],
    /// Who may name them: a crate directory, or one file.
    pub users: &'static [&'static str],
    /// What a violation is told.
    pub hint: &'static str,
}

/// The doors to what a Kotton process keeps, and whose each is.
pub const DOORS: &[DoorRow] = &[
    // Custody at a vault keeps a tenant's entries in a plain file, and the vault's own key is
    // the vault's: a person's daemon has no use for any of them.
    DoorRow {
        home: "core/secret",
        doors: &["custody_at_a_vault", "the_vaults_own_key", "the_vaults_own_key_made"],
        users: &["core/kvaultd"],
        hint: "A vault's doors are `kvaultd`'s alone. A person's device takes \
               `custody_on_a_persons_device`, through `DeviceRuntime`.",
    },
    DoorRow {
        home: "core/device",
        doors: &["new_for_a_vault"],
        users: &["core/kvaultd"],
        hint: "`DeviceRuntime::new_for_a_vault` takes the custody it is handed, and is `kvaultd`'s \
               alone. A person's device is built by `DeviceRuntime::new` or `new_asking`.",
    },
    DoorRow {
        home: "core/secret",
        doors: &["the_operators_key"],
        users: &["client/cli/src/kctl.rs"],
        hint: "This machine's operator key is opened by `kctl` alone (client/cli/src/kctl.rs).",
    },
    // Read with no key, by `device reset` and by the readout it shares with `kctl daemon status`.
    DoorRow {
        home: "core/secret",
        doors: &["how_it_is_kept"],
        users: &["client/cli/src/commands/device.rs", "client/cli/src/device_store.rs"],
        hint: "How the device's store is kept is read by `device reset` and by the readout in \
               client/cli/src/device_store.rs alone.",
    },
    // It removes the file a vault keeps its entries in.
    DoorRow {
        home: "core/secret",
        doors: &["remove_an_earlier_builds_file"],
        users: &["core/kuserd"],
        hint: "`system/secrets.json` is an earlier build's on a person's device alone, so `kuserd` \
               alone removes it; at a vault it is the vault's.",
    },
];

/// Hold every door row to the tree under `root`.
pub fn check_doors(root: &Path, rows: &[DoorRow]) -> Outcome {
    hold_doors(rows, &sources_under(root))
}

fn hold_doors(rows: &[DoorRow], sources: &[(String, String)]) -> Outcome {
    let within = |rel: &str, whose: &str| rel == whose || rel.starts_with(&format!("{whose}/"));
    // Each file's code outside tests, by line: comments and strings blank, test modules gone.
    let read: Vec<(&str, Vec<(usize, String)>)> = sources
        .iter()
        .filter(|(rel, _)| !is_test_source(rel))
        .map(|(rel, content)| {
            let tests = crate::docs_present_check::test_modules(content);
            let code = crate::relay_address_check::blank(content);
            let lines = code.lines().enumerate().map(|(n, line)| (n + 1, line.to_string()));
            (rel.as_str(), lines.filter(|(n, _)| !tests.iter().any(|&(a, z)| (a..=z).contains(n))).collect())
        })
        .collect();
    let mut outcome = Outcome::default();
    for row in rows {
        let mut violations = Vec::new();
        for door in row.doors {
            let head = format!("fn {door}");
            if !read.iter().any(|(rel, code)| within(rel, row.home) && code.iter().any(|(_, line)| contains_word(line, &head))) {
                violations.push(format!("{} defines no {door}: a row for a door that is gone holds nothing", row.home));
            }
        }
        let mut named: Vec<(&str, &str)> = Vec::new();
        for (rel, code) in read.iter().filter(|(rel, _)| !within(rel, row.home)) {
            let user = row.users.iter().find(|user| within(rel, user));
            for (n, line) in code {
                for door in row.doors.iter().filter(|door| contains_word(line, door)) {
                    match user {
                        Some(user) => named.push((user, door)),
                        None => violations.push(format!(
                            "{rel}:{n}  names {door}, a door of {}; only {} may",
                            row.home,
                            row.users.join(" and ")
                        )),
                    }
                }
            }
        }
        for user in row.users.iter().filter(|user| !named.iter().any(|(who, _)| who == *user)) {
            violations.push(format!("{user} is listed for {} and names none of them: take it off DOORS", row.doors.join(", ")));
        }
        for door in row.doors.iter().filter(|door| !named.iter().any(|(_, what)| what == *door)) {
            violations.push(format!("{door} is named by nobody it is listed for: take the door away, or its name off DOORS"));
        }
        if violations.is_empty() {
            outcome.held.push(format!(
                "key-reach-check: OK — outside {} and tests, only {} names {}.",
                row.home,
                row.users.join(" and "),
                row.doors.join(", ")
            ));
        } else {
            outcome.hints.push(row.hint);
        }
        outcome.violations.extend(violations);
    }
    outcome
}

/// Hold every caller row to the tree under `root`.
pub fn check_callers(root: &Path, rows: &[CallerRow]) -> Outcome {
    hold_callers(rows, &sources_under(root))
}

/// Every `.rs` file of the trees [`ROOTS`] lists under `root`: its path from there, and its text.
fn sources_under(root: &Path) -> Vec<(String, String)> {
    let mut files: Vec<PathBuf> = Vec::new();
    for tree in ROOTS {
        let dir = root.join(tree);
        if dir.exists() {
            crate::collect_files(&dir, &mut files);
        }
    }
    files
        .iter()
        .filter(|f| f.extension().is_some_and(|e| e == "rs"))
        .filter_map(|f| {
            let rel = f.strip_prefix(root).unwrap_or(f).to_string_lossy().replace(std::path::MAIN_SEPARATOR, "/");
            Some((rel.trim_start_matches("./").to_string(), std::fs::read_to_string(f).ok()?))
        })
        .collect()
}

/// Whether `path` is a test's own file: under a `tests` or `benches` directory, or `tests.rs`.
fn is_test_source(path: &str) -> bool {
    path.split('/').any(|c| c == "tests" || c == "benches") || path.ends_with("/tests.rs")
}

fn hold_callers(rows: &[CallerRow], sources: &[(String, String)]) -> Outcome {
    let mut outcome = Outcome::default();
    for row in rows {
        let mut violations = Vec::new();
        let mut in_caller = 0usize;
        for (rel, content) in sources {
            if rel == row.home_file || is_test_source(rel) {
                continue;
            }
            let code = crate::relay_address_check::blank(content);
            let b = code.as_bytes();
            let tests = crate::docs_present_check::test_modules(content);
            let line_of = |at: usize| 1 + b[..at].iter().filter(|&&c| c == b'\n').count();
            // The caller's span: from its `fn` to the end of its body.
            let span = (rel == row.caller.0)
                .then(|| {
                    let fns = crate::relay_address_check::functions(b);
                    let (_, open, end) = fns.iter().find(|(name, _, _)| name == row.caller.1)?;
                    let head = format!("fn {}", row.caller.1);
                    let start = code[..*open].rfind(&head)?;
                    Some((start, *end))
                })
                .flatten();
            for name in row.names {
                let mut from = 0;
                while let Some(found) = code[from..].find(name) {
                    let at = from + found;
                    from = at + name.len();
                    let ident = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
                    if (at > 0 && ident(b[at - 1])) || b.get(from).is_some_and(|&c| ident(c)) {
                        continue;
                    }
                    let line = line_of(at);
                    if tests.iter().any(|&(a, z)| (a..=z).contains(&line)) {
                        continue;
                    }
                    if span.is_some_and(|(s, e)| (s..e).contains(&at)) {
                        in_caller += 1;
                        continue;
                    }
                    violations.push(format!(
                        "{rel}:{line}  names {name}, which reaches {}; only `{}` in {} may",
                        row.key_type, row.caller.1, row.caller.0
                    ));
                }
            }
        }
        if in_caller == 0 {
            violations.push(format!(
                "found no naming of {:?} in `{}` in {}: the caller moved or is gone, and a row \
                 that finds no caller holds nothing. Point CALLERS in xtask/src/key_reach_check.rs at it.",
                row.names, row.caller.1, row.caller.0
            ));
        }
        if violations.is_empty() {
            outcome.held.push(format!(
                "key-reach-check: OK — {} is reached through {} in `{}` ({}) alone, outside its home \
                 {} and tests.",
                row.key_type,
                row.names.join(", "),
                row.caller.1,
                row.caller.0,
                row.home_file
            ));
        } else {
            outcome.hints.push(row.hint);
        }
        outcome.violations.extend(violations);
    }
    outcome
}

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
    let mut outcome = check(Path::new("."), ROWS);
    for more in [check_callers(Path::new("."), CALLERS), check_doors(Path::new("."), DOORS)] {
        outcome.held.extend(more.held);
        outcome.violations.extend(more.violations);
        outcome.hints.extend(more.hints);
    }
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

    // 7. Confined text.
    for (only, texts) in row.confined {
        if !crate_dirs.iter().any(|c| c == only) {
            violations.push(format!(
                "the confined entry {only} for {home} names no crate. It reads as confined and \
                 holds nothing: delete it, or name the crate the text is written in"
            ));
        }
        // A text its crate does not write is held to nothing: a renamed string would
        // leave a row that passes and guards nothing.
        for text in *texts {
            if !sources.iter().any(|(rel, content)| within(rel, only) && content.contains(text)) {
                violations.push(format!(
                    "the confined text {text:?} for {home} is found nowhere in {only}. It reads as \
                     confined and holds nothing: confine the text {only} writes, or delete it"
                ));
            }
        }
        for (rel, content) in sources {
            if within(rel, only) {
                continue;
            }
            for (n, line) in content.lines().enumerate() {
                for text in *texts {
                    if line.contains(text) {
                        violations.push(format!(
                            "{rel}:{}  writes {text:?}, which only {only} may write",
                            n + 1
                        ));
                    }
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
        for (only, texts) in row.confined {
            let held = outcome.held.last_mut().expect("just pushed");
            held.push_str(&format!(" Only {only} writes {}.", texts.join(", ")));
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

/// Each public function in `content`: `pub` then any of `const`, `async`, `unsafe` and
/// `extern` (with or without its ABI string), in any order, then `fn`, all on one line. Each
/// is answered with the index of the line of its `fn`, its name, and its answer: the text after
/// its first `->`, read from the `fn` to its first `{` or `;` outside brackets, across lines,
/// with a `Self` in it read as the type of the `impl` block the function stands in as well. A
/// line that is a comment is not read.
fn public_fns(content: &str) -> Vec<(usize, String, String)> {
    let lines: Vec<&str> = content.lines().collect();
    let impls = impl_types(&lines);
    let mut found = Vec::new();
    for (n, line) in lines.iter().enumerate() {
        let t = line.trim_start();
        if t.starts_with("//") {
            continue;
        }
        let Some(at) = after_public_fn(t) else {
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
        let mut answer = signature.split_once("->").map(|(_, answer)| answer.to_string()).unwrap_or_default();
        if contains_word(&answer, "Self") {
            if let Some(ty) = &impls[n] {
                answer.push(' ');
                answer.push_str(ty);
            }
        }
        found.push((n, name, answer));
    }
    found
}

/// Where `t` holds a public function's head (`pub`, its qualifiers, `fn`), the index just after
/// its `fn `. `pub(crate)`, `pub(super)` and `pub(in …)` are not public, and a `pub` that is
/// the end of a longer word is not one.
fn after_public_fn(t: &str) -> Option<usize> {
    for (i, _) in t.match_indices("pub ") {
        if t[..i].chars().next_back().is_some_and(|c| c.is_alphanumeric() || c == '_') {
            continue;
        }
        let mut at = i + "pub ".len();
        loop {
            let rest = &t[at..];
            let trimmed = rest.trim_start();
            at += rest.len() - trimmed.len();
            if let Some(after) = ["const ", "async ", "unsafe "].iter().find_map(|q| trimmed.strip_prefix(q)) {
                at += trimmed.len() - after.len();
            } else if let Some(after) = trimmed.strip_prefix("extern") {
                if !after.starts_with(|c: char| c.is_whitespace() || c == '"') {
                    break;
                }
                let after = after.trim_start();
                let after = match after.strip_prefix('"') {
                    Some(abi) => match abi.split_once('"') {
                        Some((_, after)) => after,
                        None => break,
                    },
                    None => after,
                };
                at += trimmed.len() - after.len();
            } else if trimmed.starts_with("fn ") {
                return Some(at + "fn ".len());
            } else {
                break;
            }
        }
    }
    None
}

/// For each line of a file, the type of the `impl` block it stands in, if any: the last
/// segment of the path after `impl` and its generics, or after its `for` where the block is a
/// trait's. Braces are counted outside comments, strings and character literals.
fn impl_types(lines: &[&str]) -> Vec<Option<String>> {
    let mut answer = Vec::with_capacity(lines.len());
    let mut depth = 0i32;
    // The open `impl` blocks: the depth inside each, and its type.
    let mut open: Vec<(i32, String)> = Vec::new();
    // An `impl` header read, waiting for its `{`.
    let mut pending: Option<String> = None;
    for line in lines {
        answer.push(open.last().map(|(_, ty)| ty.clone()));
        let code = code_of(line);
        let t = code.trim_start();
        let t = t.strip_prefix("unsafe ").unwrap_or(t);
        if pending.is_none() && (t.starts_with("impl ") || t.starts_with("impl<")) {
            pending = Some(String::new());
        }
        for c in code.chars() {
            if let Some(header) = pending.as_mut() {
                if c == '{' {
                    let ty = impl_type(header);
                    pending = None;
                    depth += 1;
                    open.push((depth, ty));
                    continue;
                }
                if c == ';' {
                    pending = None;
                    continue;
                }
                header.push(c);
                continue;
            }
            match c {
                '{' => depth += 1,
                '}' => {
                    if open.last().is_some_and(|(d, _)| *d == depth) {
                        open.pop();
                    }
                    depth -= 1;
                }
                _ => {}
            }
        }
        if let Some(header) = pending.as_mut() {
            header.push(' ');
        }
    }
    answer
}

/// A line with its comment, its strings' contents and its character literals left out.
fn code_of(line: &str) -> String {
    let mut code = String::new();
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '/' if chars.peek() == Some(&'/') => break,
            '"' => {
                while let Some(s) = chars.next() {
                    match s {
                        '\\' => {
                            chars.next();
                        }
                        '"' => break,
                        _ => {}
                    }
                }
                code.push_str("\"\"");
            }
            '\'' => {
                // A character literal (`'{'`, `'\''`) or a lifetime (`'a`).
                let mut ahead = chars.clone();
                let literal = match ahead.next() {
                    Some('\\') => {
                        ahead.next();
                        ahead.next() == Some('\'')
                    }
                    Some(_) => ahead.next() == Some('\''),
                    None => false,
                };
                if literal {
                    chars = ahead;
                } else {
                    code.push(c);
                }
            }
            _ => code.push(c),
        }
    }
    code
}

/// The type an `impl` header names: `impl<T> Trait<T> for a::Type<T> where …` answers `Type`.
fn impl_type(header: &str) -> String {
    let header = header.trim_start();
    let header = header.strip_prefix("unsafe ").unwrap_or(header).trim_start();
    let mut text = header.strip_prefix("impl").unwrap_or(header).trim_start();
    if text.starts_with('<') {
        let mut depth = 0;
        let mut end = text.len();
        for (i, c) in text.char_indices() {
            match c {
                '<' => depth += 1,
                '>' => {
                    depth -= 1;
                    if depth == 0 {
                        end = i + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        text = &text[end..];
    }
    let text = text.split(" where ").next().unwrap_or(text);
    let text = match text.rsplit_once(" for ") {
        Some((_, ty)) => ty,
        None => text,
    };
    let path: String =
        text.trim_start().chars().take_while(|c| c.is_alphanumeric() || *c == '_' || *c == ':').collect();
    path.rsplit("::").next().unwrap_or("").to_string()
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
    use super::{hold_callers, CallerRow, CALLERS};

    const CALLER: CallerRow = CallerRow {
        home_file: "core/key/src/pair.rs",
        key_type: "Kept",
        names: &["Kept", "sign_it"],
        caller: ("core/key/src/write.rs", "write"),
        hint: "",
    };

    fn files(extra: &[(&str, &str)]) -> Vec<(String, String)> {
        let mut out = vec![
            ("core/key/src/pair.rs".to_string(), "pub struct Kept;\nimpl Kept { pub fn sign_it(&self) {} }\n".to_string()),
            ("core/key/src/write.rs".to_string(), "/// Kept is named here.\npub fn write(\n    k: &Kept,\n) {\n    k.sign_it();\n}\n".to_string()),
        ];
        out.extend(extra.iter().map(|(a, b)| (a.to_string(), b.to_string())));
        out
    }

    /// The type and its names are named in the caller, its signature included, and in tests.
    #[test]
    fn a_caller_row_holds_where_the_caller_alone_names_the_key() {
        let held = hold_callers(&[CALLER], &files(&[
            ("core/key/src/other.rs", "// Kept in a comment, and \"sign_it\" in a string.\nfn other() {}\n#[cfg(test)]\nmod tests {\n    fn t(k: &Kept) { k.sign_it() }\n}\n"),
            ("core/key/src/x/tests.rs", "fn t(k: &Kept) {}\n"),
            ("core/key/tests/it.rs", "fn t(k: &Kept) {}\n"),
        ]));
        assert!(held.violations.is_empty(), "{:?}", held.violations);
        assert_eq!(held.held.len(), 1);
    }

    /// A naming outside the caller, in its file or another, is refused; so is a row whose caller
    /// is gone.
    #[test]
    fn a_caller_row_refuses_a_naming_outside_the_caller() {
        let found = hold_callers(&[CALLER], &files(&[
            ("core/other/src/lib.rs", "use key::Kept;\nfn f(k: &key::Kept) { k.sign_it() }\n"),
        ]));
        assert_eq!(found.violations.len(), 3, "{:?}", found.violations);
        assert!(found.violations[0].starts_with("core/other/src/lib.rs:1  names Kept"));
        let mut tree = files(&[]);
        tree[1].1.push_str("fn after(k: &Kept) {}\n");
        assert_eq!(hold_callers(&[CALLER], &tree).violations.len(), 1);
        tree[1].1 = "fn renamed(k: &Kept) { k.sign_it() }\n".to_string();
        let gone = hold_callers(&[CALLER], &tree).violations;
        assert!(gone.iter().any(|v| v.contains("the caller moved or is gone")), "{gone:?}");
    }

    /// The tree's doors, each defined in its home and named by each user listed for it.
    fn doors(extra: &[(&str, &str)]) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = Vec::new();
        for (n, row) in DOORS.iter().enumerate() {
            let defined: String = row.doors.iter().map(|door| format!("pub fn {door}() {{}}\n")).collect();
            out.push((format!("{}/src/{n}.rs", row.home), defined));
            let named: String = row.doors.iter().map(|door| format!("    home::{door}();\n")).collect();
            for user in row.users {
                let file = if user.ends_with(".rs") { user.to_string() } else { format!("{user}/src/{n}.rs") };
                out.push((file, format!("fn f() {{\n{named}}}\n")));
            }
        }
        out.extend(extra.iter().map(|(rel, text)| (rel.to_string(), text.to_string())));
        out
    }

    /// **A door is named by whose it is and by nobody else**: `kuserd` naming a vault's door or
    /// the operator's is refused, as is `kvaultd` naming the removal of its own file, and the
    /// command line outside the file a door is for. A comment, a string and a test may name one.
    #[test]
    fn a_door_named_by_another_crate_is_refused() {
        let held = hold_doors(DOORS, &doors(&[
            ("core/kuserd/src/lib.rs", "// custody_at_a_vault\nfn f() { say(\"the_operators_key\") }\n#[cfg(test)]\nmod tests {\n    fn t() { custody_at_a_vault() }\n}\n"),
            ("core/kuserd/tests/it.rs", "fn t() { the_vaults_own_key() }\n"),
        ]));
        assert!(held.violations.is_empty(), "{:?}", held.violations);
        assert_eq!(held.held.len(), DOORS.len());

        let others = ["custody_at_a_vault", "the_vaults_own_key", "the_vaults_own_key_made", "new_for_a_vault", "the_operators_key", "how_it_is_kept"];
        let elsewhere = [("core/kvaultd/src/lib.rs", "remove_an_earlier_builds_file"), ("client/cli/src/kotton.rs", "the_operators_key")];
        for (file, door) in others.map(|door| ("core/kuserd/src/lib.rs", door)).into_iter().chain(elsewhere) {
            let found = hold_doors(DOORS, &doors(&[(file, &format!("use home::{door};\n"))])).violations;
            assert_eq!(found.len(), 1, "{door}: {found:?}");
            assert!(found[0].starts_with(&format!("{file}:1  names {door}, a door of")), "{found:?}");
        }
    }

    /// A row whose door is gone, or whose user no longer names it, fails.
    #[test]
    fn a_door_row_that_holds_nothing_fails() {
        let tree = doors(&[]);
        for row in DOORS {
            let without_home: Vec<_> = tree.iter().filter(|(rel, _)| !rel.starts_with(row.home)).cloned().collect();
            let found = hold_doors(&[*row], &without_home).violations;
            assert!(found.iter().any(|v| v.contains("defines no")), "{found:?}");
            let without_user: Vec<_> = tree.iter().filter(|(rel, _)| !rel.starts_with(row.users[0])).cloned().collect();
            let found = hold_doors(&[*row], &without_user).violations;
            assert!(found.iter().any(|v| v.contains("names none of them")), "{found:?}");
        }
    }

    /// The tree as it is.
    #[test]
    fn the_door_rows_hold_on_the_tree() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        assert_eq!(check_doors(&root, DOORS).violations, Vec::<String>::new());
    }

    /// The tree's rows name files that are there.
    #[test]
    fn the_caller_rows_name_files_in_the_tree() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        for row in CALLERS {
            assert!(root.join(row.home_file).exists(), "{}", row.home_file);
            assert!(root.join(row.caller.0).exists(), "{}", row.caller.0);
        }
    }

    use super::*;

    const ROW: Row = Row {
        home: "core/key",
        key_type: "TheKey",
        allowed: &["core/one", "core/two", "core/three"],
        guarded: &["make_the_key", "read_the_key"],
        keepers: &[],
        spelled: &["kotton:the_key"],
        carriers: &["TheKey", "Opened"],
        confined: &[("core/one", &["kotton:the_key:entry", "seal_the_entry"])],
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
            "pub fn make_the_key() {}\npub fn read_the_key() {}\nfn label() -> &'static str { \"kotton:the_key:\" }\n\
             fn seal_the_entry() -> &'static str { \"kotton:the_key:entry\" }\n",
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
        let other = Row { home: "core/none", key_type: "Other", allowed: &[], guarded: &[], keepers: &[], spelled: &[], carriers: &[], confined: &[], hint: "" };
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
            "take_device_key_from_copy",
            "for_person_with_key_in_hand",
            "read_device_key_under",
            "RootRead",
            "hold_device_key_for_cases",
            "forget_device_key",
            "open_device_key_root",
            "remove_device_key_root",
            "remove_device_key",
            "open_sealed_device_key",
            "seal_device_key_entry",
            "read_copy_secret",
            "keep_copy_secret",
            "remove_copy_secret",
            "open_copy_secret",
            "seal_joined_from_hand",
            "JoinedUnder",
            "SealedFromHand",
        ] {
            let dir = tree();
            put(&dir, "core/four/src/lib.rs", &format!("fn f() {{ x.{name}(\"alice\"); }}\n"));
            let v = violations(&dir, &[row]);
            assert!(v.iter().any(|v| v.starts_with(&format!("core/four/src/lib.rs:1  names {name}"))), "{name}: {v:?}");
        }
        for spelled in ["kotton:device_key", "kotton:copy_secret"] {
            let dir = tree();
            put(&dir, "core/four/src/lib.rs", &format!("// {spelled}:alice\n"));
            let v = violations(&dir, &[row]);
            assert!(v.iter().any(|v| v.contains(&format!("spells {spelled:?}"))), "{spelled}: {v:?}");
        }
    }

    /// **The fourth entry's info strings and the two names that seal and open it are written
    /// in their one crate alone**: each, written in an allowed crate of the device key's row
    /// other than its own (`core/device`), in its home or in a fourth crate, fails, naming the
    /// file, the line and the crate it is confined to.
    #[test]
    fn the_fourth_entrys_info_strings_and_names_are_written_in_their_crate_alone() {
        let row = ROWS.iter().find(|r| r.key_type == "DeviceKey").copied().unwrap();
        for (only, texts) in row.confined {
            for text in *texts {
                for rel in ["core/device/src/lib.rs", "core/devicekey/src/lib.rs", "core/four/src/lib.rs", "tests/tests/suite.rs"] {
                    let dir = tree();
                    for crate_dir in ["core/crypto", "core/identity", "core/device", "core/devicekey"] {
                        put(&dir, &format!("{crate_dir}/Cargo.toml"), "[package]\nname = \"c\"\n");
                    }
                    // Each crate writes every text confined to it.
                    for (own, own_texts) in row.confined {
                        let consts: String = own_texts.iter().map(|t| format!("const _: &str = {t:?};\n")).collect();
                        put(&dir, &format!("{own}/src/lib.rs"), &consts);
                    }
                    let held = Row { home: "core/key", allowed: ROW.allowed, keepers: &[], ..row };
                    let before = violations(&dir, &[held]);
                    assert!(
                        !before.iter().any(|v| v.contains("writes") || v.contains("found nowhere")),
                        "{text} in {only} is its own: {before:?}"
                    );
                    put(&dir, rel, &format!("fn f() {{ let _ = {text:?}; }}\n"));
                    let v = violations(&dir, &[held]);
                    let wanted = format!("{rel}:1  writes {text:?}, which only {only} may write");
                    assert!(v.contains(&wanted), "{wanted}: {v:?}");
                }
            }
        }
    }

    /// A confined text fails outside its crate, an allowed crate's included, and a confined
    /// entry that names no crate fails.
    #[test]
    fn confined_text_fails_outside_its_crate_and_an_entry_naming_no_crate_fails() {
        let dir = tree();
        put(&dir, "core/one/src/entry.rs", "fn seal_the_entry() -> &'static str { \"kotton:the_key:entry\" }\n");
        assert!(violations(&dir, &[ROW]).is_empty(), "its own crate writes it");
        put(&dir, "core/two/src/lib.rs", "fn f() { one::seal_the_entry(); }\n");
        let v = violations(&dir, &[ROW]);
        assert_eq!(v, vec!["core/two/src/lib.rs:1  writes \"seal_the_entry\", which only core/one may write".to_string()]);

        let dir = tree();
        let row = Row { confined: &[("core/nine", &["x"])], ..ROW };
        let v = violations(&dir, &[row]);
        assert!(v.iter().any(|v| v.starts_with("the confined entry core/nine for core/key names no crate")), "{v:?}");
    }

    /// **A confined text its crate does not write fails**: a text confined to a crate that
    /// writes it nowhere, as a renamed info string would leave, holds nothing, and the row
    /// does not pass.
    #[test]
    fn a_confined_text_its_crate_does_not_write_fails() {
        let dir = tree();
        let row = Row { confined: &[("core/one", &["kotton:the_key:renamed"])], ..ROW };
        let v = violations(&dir, &[row]);
        assert_eq!(
            v,
            vec!["the confined text \"kotton:the_key:renamed\" for core/key is found nowhere in core/one. It reads \
                  as confined and holds nothing: confine the text core/one writes, or delete it"
                .to_string()]
        );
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

    /// **Every public function is read, whatever stands between `pub` and `fn`**: `const`,
    /// `async`, `unsafe` and `extern`, with or without its ABI string, alone and together, each
    /// answering a carrier under a name the row does not guard, fails. A `pub const` item and
    /// a `pub(crate)` function so qualified are not public functions.
    #[test]
    fn a_public_function_is_read_whatever_stands_between_pub_and_fn() {
        let dir = tree();
        for head in [
            "pub const fn",
            "pub async fn",
            "pub unsafe fn",
            "pub extern \"C\" fn",
            "pub extern fn",
            "pub const unsafe fn",
            "pub async unsafe fn",
            "pub unsafe extern \"C\" fn",
            "pub const unsafe extern \"C\" fn",
        ] {
            put(&dir, "core/two/src/lib.rs", &format!("{head} hand_out() -> Option<TheKey> {{ None }}\n"));
            let v = answering(&dir, &[ROW]);
            assert!(v.iter().any(|v| v.starts_with("core/two/src/lib.rs:1  pub fn hand_out answers TheKey")), "{head}: {v:?}");
        }
        for (text, why) in [
            ("pub const HAND_OUT: Option<TheKey> = None;\n", "a const item"),
            ("pub(crate) const unsafe fn hand_out() -> Option<TheKey> { None }\n", "the crate's own"),
            ("pub extern crate key;\nfn f() -> TheKey { todo!() }\n", "an extern crate"),
        ] {
            put(&dir, "core/two/src/lib.rs", text);
            assert!(answering(&dir, &[ROW]).is_empty(), "{why}: {text:?}");
        }
    }

    /// **`Self` is the type of its `impl`**: a public function of an `impl` of a carrier that
    /// answers `Self`, or `Self` inside another type, fails, as one of a trait's `impl` for a
    /// carrier with generics does; one of an `impl` of another type passes, after a carrier's
    /// block whose braces nest and whose strings and characters hold braces has closed.
    #[test]
    fn self_in_an_answer_is_the_type_of_its_impl() {
        let dir = tree();
        put(&dir, "core/two/src/lib.rs", "pub struct Opened;\nimpl Opened {\n    pub fn new() -> Self { Opened }\n}\n");
        let v = answering(&dir, &[ROW]);
        assert!(v.iter().any(|v| v.starts_with("core/two/src/lib.rs:3  pub fn new answers Opened")), "{v:?}");

        put(
            &dir,
            "core/two/src/lib.rs",
            "impl<'a> From<&'a str>\n    for crate::Opened<'a>\nwhere\n    'a: 'static,\n{\n    pub const fn taken() -> Option<Self> { None }\n}\n",
        );
        let v = answering(&dir, &[ROW]);
        assert!(v.iter().any(|v| v.starts_with("core/two/src/lib.rs:6  pub fn taken answers Opened")), "{v:?}");

        put(
            &dir,
            "core/two/src/lib.rs",
            "impl Opened {\n    fn a(&self) -> char { if true { let _ = \"}}\"; '}' } else { '{' } }\n}\nimpl Other {\n    pub fn new() -> Self { Other }\n}\n",
        );
        assert!(answering(&dir, &[ROW]).is_empty(), "{:?}", answering(&dir, &[ROW]));

        put(&dir, "core/four/src/lib.rs", "impl Opened {\n    pub fn take() -> Option<Self> { None }\n}\n");
        let v = answering(&dir, &[KEPT]);
        assert!(v.iter().any(|v| v.starts_with("core/four/src/lib.rs:2  pub fn take answers Opened")), "a keeper's: {v:?}");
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
