// SPDX-License-Identifier: AGPL-3.0-or-later
//! `suite-check`: every test file in the suite is declared, so none runs silently.
//!
//! ## Why this exists
//!
//! The integration tests were 42 files directly under `tests/tests/`, which Cargo
//! compiles as 42 separate crates — 42 links of the whole workspace, 8 GB of
//! executables, and a relink of all of them whenever a low crate changed. They are
//! now one binary: `tests/tests/suite/main.rs` with a `mod` line each.
//!
//! That trade has one sharp edge. A file directly under `tests/` is *automatically*
//! a test target — forget nothing and it still runs. A file in `suite/` with no
//! `mod` line is **not compiled at all**: no error, no warning, and the suite
//! reports success having never built it. Deleting a test by forgetting to mention
//! it is exactly the failure the consolidation could introduce, so this refuses it.
//!
//! The inverse is checked too: a `mod` line naming a file that no longer exists
//! fails the build already, so it needs nothing here.

use std::collections::HashSet;
use std::path::Path;

const SUITE: &str = "tests/tests/suite";
const MAIN: &str = "tests/tests/suite/main.rs";

pub fn suite_check() {
    let Ok(main) = std::fs::read_to_string(Path::new(MAIN)) else {
        eprintln!("suite-check: could not read {MAIN}. Run from the workspace root.");
        std::process::exit(1);
    };

    let declared: HashSet<String> = main
        .lines()
        .filter_map(|l| {
            let t = l.trim();
            t.strip_prefix("mod ")
                .and_then(|r| r.strip_suffix(';'))
                .map(|n| n.trim().to_string())
        })
        .collect();

    if declared.is_empty() {
        eprintln!(
            "suite-check: {MAIN} declares no modules. Either the suite moved or the parser \
             is broken — and a check that inspects nothing reports success."
        );
        std::process::exit(1);
    }

    let Ok(entries) = std::fs::read_dir(Path::new(SUITE)) else {
        eprintln!("suite-check: could not read {SUITE}.");
        std::process::exit(1);
    };

    let mut orphans: Vec<String> = Vec::new();
    let mut checked = 0usize;
    for e in entries.flatten() {
        let path = e.path();
        if path.extension().and_then(|s| s.to_str()) != Some("rs") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if stem == "main" {
            continue;
        }
        checked += 1;
        if !declared.contains(stem) {
            orphans.push(stem.to_string());
        }
    }

    if orphans.is_empty() {
        println!("suite-check: OK — all {checked} suite file(s) are declared in main.rs.");
        return;
    }

    orphans.sort();
    eprintln!(
        "suite-check: {} test file(s) in {SUITE} are not declared in main.rs and are \
         therefore not compiled or run:\n",
        orphans.len()
    );
    for o in &orphans {
        eprintln!("  {o}");
    }
    eprintln!(
        "\nAdd `mod {};` to {MAIN}. A file directly under tests/ used to be picked up \
         automatically; inside the suite it has to be named, and an unnamed one disappears \
         without an error.",
        orphans[0]
    );
    std::process::exit(1);
}

// ── Shards ────────────────────────────────────────────────────────────────────

/// `suite-shards <list> <n> <out-dir>`: split the suite into `n` shards for the gate
/// (`.github/workflows/suite.yml`), and refuse a split that leaves a module out.
///
/// `<list>` is the suite binary's own `--list --format terse`, the cases as the binary that
/// runs them names them, so a case added to any module is in a shard without anyone writing
/// its name down. A module is the first segment of a case's name, and the modules are the
/// `mod` lines of `main.rs`, the ones [`suite_check`] holds to the directory. A whole module
/// goes to one shard, so its reds are read in one log.
///
/// Refused, each naming what: a declared module with no case in the list (it would be in no
/// shard, and the gate would pass it without running it); a case whose module is not
/// declared; an empty list; `n` of 0 or more than there are modules (an empty shard is a run
/// of the binary with no filter, which is every case, not none). Then every case is checked
/// to be in exactly one shard, and every module in exactly one.
///
/// Writes `<out-dir>/shard-<k>.txt` for `k` in `0..n`, one exact case name a line, after
/// removing any `shard-*.txt` already there, and prints which modules each shard holds.
pub fn suite_shards(args: &[String]) {
    let [list, n, out] = args else {
        eprintln!("suite-shards: usage: cargo xtask suite-shards <list> <n> <out-dir>");
        std::process::exit(2);
    };
    let Ok(n) = n.parse::<usize>() else {
        eprintln!("suite-shards: `{n}` is not a number of shards");
        std::process::exit(2);
    };
    let (Ok(main), Ok(listed)) = (std::fs::read_to_string(MAIN), std::fs::read_to_string(list)) else {
        eprintln!("suite-shards: could not read {MAIN} and {list}. Run from the workspace root.");
        std::process::exit(1);
    };
    let split = match shards(&declared_modules(&main), &listed, n) {
        Ok(s) => s,
        Err(why) => {
            eprintln!("suite-shards: {why}");
            std::process::exit(1);
        }
    };
    let out = Path::new(out);
    if let Err(e) = std::fs::create_dir_all(out) {
        eprintln!("suite-shards: could not create {}: {e}", out.display());
        std::process::exit(1);
    }
    if let Ok(entries) = std::fs::read_dir(out) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with("shard-") && name.ends_with(".txt") {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
    let mut cases = 0;
    for (k, shard) in split.iter().enumerate() {
        let path = out.join(format!("shard-{k}.txt"));
        let text: String = shard.cases.iter().map(|c| format!("{c}\n")).collect();
        if let Err(e) = std::fs::write(&path, text) {
            eprintln!("suite-shards: could not write {}: {e}", path.display());
            std::process::exit(1);
        }
        cases += shard.cases.len();
        println!(
            "shard {k}: {} case(s) in {} module(s): {}",
            shard.cases.len(),
            shard.modules.len(),
            shard.modules.join(" ")
        );
    }
    let modules: usize = split.iter().map(|s| s.modules.len()).sum();
    println!("suite-shards: OK — {cases} case(s) of {modules} module(s), each in exactly one of {n} shard(s).");
}

/// One shard: the modules it holds and their cases, each sorted.
#[derive(Debug, PartialEq)]
pub(crate) struct Shard {
    pub modules: Vec<String>,
    pub cases: Vec<String>,
}

/// The modules `main.rs` declares, as [`suite_check`] reads them.
pub(crate) fn declared_modules(main: &str) -> Vec<String> {
    main.lines()
        .filter_map(|l| {
            l.trim()
                .strip_prefix("mod ")
                .and_then(|r| r.strip_suffix(';'))
                .map(|n| n.trim().to_string())
        })
        .collect()
}

/// Split the cases of `listed` (a `--list --format terse`) into `n` shards of whole modules,
/// the largest module first onto the shard with the fewest cases so far, ties to the lower
/// shard: the same list always gives the same split.
pub(crate) fn shards(declared: &[String], listed: &str, n: usize) -> Result<Vec<Shard>, String> {
    use std::collections::BTreeMap;
    let mut by_module: BTreeMap<&str, Vec<&str>> = declared.iter().map(|m| (m.as_str(), Vec::new())).collect();
    let mut undeclared = Vec::new();
    for case in listed.lines().filter_map(|l| l.trim().strip_suffix(": test")) {
        let module = case.split("::").next().unwrap_or(case);
        match by_module.get_mut(module) {
            Some(cases) => cases.push(case),
            None => undeclared.push(case.to_string()),
        }
    }
    if !undeclared.is_empty() {
        return Err(format!(
            "{} case(s) belong to no module {MAIN} declares: {}",
            undeclared.len(),
            undeclared.join(", ")
        ));
    }
    if by_module.values().all(|c| c.is_empty()) {
        return Err("the list names no case — it is not the suite's `--list --format terse`".into());
    }
    let empty: Vec<&str> = by_module.iter().filter(|(_, c)| c.is_empty()).map(|(m, _)| *m).collect();
    if !empty.is_empty() {
        return Err(format!(
            "{} declared module(s) have no case in the list, so would be in no shard: {}",
            empty.len(),
            empty.join(", ")
        ));
    }
    if n == 0 || n > by_module.len() {
        return Err(format!(
            "{n} shard(s) for {} module(s) — at least one, and no shard without a module (an empty shard runs every case)",
            by_module.len()
        ));
    }
    let mut order: Vec<(&str, Vec<&str>)> = by_module.into_iter().collect();
    order.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then(a.0.cmp(b.0)));
    let mut split: Vec<Shard> = (0..n).map(|_| Shard { modules: Vec::new(), cases: Vec::new() }).collect();
    let total: usize = order.iter().map(|(_, c)| c.len()).sum();
    for (module, cases) in order {
        let k = (0..n).min_by_key(|&k| (split[k].cases.len(), k)).expect("n > 0");
        split[k].modules.push(module.to_string());
        split[k].cases.extend(cases.into_iter().map(str::to_string));
    }
    for s in &mut split {
        s.modules.sort();
        s.cases.sort();
    }
    // Held, not assumed: every case once, every module once, no shard empty.
    let mut seen = HashSet::new();
    for s in &split {
        if s.cases.is_empty() {
            return Err("a shard holds no case".into());
        }
        for c in &s.cases {
            if !seen.insert(c.as_str()) {
                return Err(format!("case {c} is in two shards"));
            }
        }
    }
    let modules: Vec<&String> = split.iter().flat_map(|s| &s.modules).collect();
    if seen.len() != total || modules.len() != modules.iter().collect::<HashSet<_>>().len() {
        return Err("a case or a module is in no shard, or in two".into());
    }
    Ok(split)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn declared(names: &[&str]) -> Vec<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    const LIST: &str = "common::bins::tests::one: test\nvault::a: test\nvault::b: test\nvault::c: test\nkeep::a: test\nheadless::a: test\nheadless::b: test\n";

    /// Every case lands in exactly one shard, every module whole in one, the largest first.
    #[test]
    fn every_case_and_module_is_in_exactly_one_shard() {
        let got = shards(&declared(&["common", "vault", "keep", "headless"]), LIST, 2).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].modules, vec!["keep", "vault"]);
        assert_eq!(got[1].modules, vec!["common", "headless"]);
        let mut all: Vec<&String> = got.iter().flat_map(|s| &s.cases).collect();
        all.sort();
        let mut want: Vec<&str> = LIST.lines().map(|l| l.strip_suffix(": test").unwrap()).collect();
        want.sort();
        assert_eq!(all, want);
        // The same list gives the same split.
        assert_eq!(got, shards(&declared(&["common", "vault", "keep", "headless"]), LIST, 2).unwrap());
        // One shard is the whole suite.
        assert_eq!(shards(&declared(&["common", "vault", "keep", "headless"]), LIST, 1).unwrap()[0].cases.len(), 7);
    }

    /// **Planted: a module the list does not name** — a file declared and compiled with no case
    /// in the list would be in no shard, and the gate would pass without running it.
    #[test]
    fn a_declared_module_with_no_case_is_refused() {
        let err = shards(&declared(&["common", "vault", "keep", "headless", "inbox"]), LIST, 2).unwrap_err();
        assert!(err.contains("inbox") && err.contains("no shard"), "{err}");
    }

    /// **Planted: a case of a module `main.rs` does not declare**, an empty list, and shard
    /// counts that would leave a shard empty (which runs every case) or none at all.
    #[test]
    fn what_cannot_be_split_whole_is_refused() {
        let four = declared(&["common", "vault", "keep", "headless"]);
        let err = shards(&declared(&["common", "vault", "keep"]), LIST, 2).unwrap_err();
        assert!(err.contains("headless::a"), "{err}");
        assert!(shards(&four, "", 2).is_err());
        assert!(shards(&four, "7 tests, 0 benchmarks\n", 2).is_err());
        assert!(shards(&four, LIST, 0).is_err());
        let err = shards(&four, LIST, 5).unwrap_err();
        assert!(err.contains("5 shard(s) for 4 module(s)"), "{err}");
        assert!(shards(&four, LIST, 4).is_ok());
    }

    /// The modules are `main.rs`'s `mod` lines, as `suite-check` reads them.
    #[test]
    fn the_modules_are_main_rs_mod_lines() {
        assert_eq!(declared_modules("//! doc\nmod common;\n\nmod vault;\nuse x;\n"), vec!["common", "vault"]);
    }
}
