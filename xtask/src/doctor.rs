// SPDX-License-Identifier: AGPL-3.0-or-later
//! `doctor`: what this checkout needs, checked, in one place.
//!
//! ## Why
//!
//! `CONTRIBUTING.md` says `just lint` and `just test` must both pass, and that running them
//! *"is not optional."* On a fresh container neither can run: `just` is not installed, the
//! encrypted database finds no OpenSSL to link, and a check that searches with `rg` has
//! nothing to search with.
//!
//! Those facts were written down — in `ADVISORY.md`, whose own rule is that entries are
//! **deleted when they stop being true**. A permanent prerequisite kept in a file designed to
//! forget is a prerequisite on its way to being lost, and until then it is prose that nothing
//! reads. **A prerequisite nobody checks fails at the worst possible moment: in someone
//! else's first hour.**
//!
//! ## Tiers, because not everyone needs everything
//!
//! Blocking a documentation fix on a musl toolchain is how a contributor decides the project
//! is not worth the afternoon. So each requirement names the *smallest* thing it gates:
//!
//! | tier | what it unblocks |
//! |---|---|
//! | [`Tier::Lint`] | `just lint` — the gate every branch must pass |
//! | [`Tier::Test`] | `just test` — the suite |
//! | [`Tier::Build`] | `cargo xtask release` — the system's archive |
//! | [`Tier::Server`] | `cargo xtask release-server` — a host's two archives |
//!
//! The first two are a ladder: `doctor` always *reports* both and only *fails* on the one
//! asked for, so you can see the whole picture without being blocked by the part you do not
//! need yet.
//!
//! **`build` and `server` are beside the ladder, not on it**, and each is reported only when
//! it is asked for, with nothing else. Building the system's archive needs a C compiler,
//! `pkg-config` and OpenSSL, which sit on the lint rung, and needs none of `just`, `rg` or
//! `git`, which that rung also asks for; so a row names the other tiers that read it
//! (`Need::also`) and the lone report draws on them, rather than restating the rows or asking
//! a release runner for tools it never runs. The release workflow installs what
//! `doctor --tier build` names and then runs it.
//!
//! A contributor fixing a doc needs no musl toolchain: printing each tier's paste block to
//! the other is how a report stops being believed. The server rows are what
//! `xtask/src/release_server.rs` builds with.
//!
//! ## The rule this exists to hold
//!
//! **A check that cannot determine an answer must fail, not pass.** `measure-check` printed
//! *"`rg` could not search for `UserRequest`; treating as resolved"* — 250 times, exiting
//! zero, verifying nothing. Its reasoning was sound at the symbol level (*"reporting a stale
//! link because a tool is unavailable teaches the reader to ignore this check"*), and the
//! resolution is not to invert it there but to refuse **once, at the top**: a gate may assume
//! its tools exist exactly because `doctor` ran first.

use std::process::Command;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Tier {
    Lint,
    Test,
    Build,
    Server,
}

impl Tier {
    fn label(self) -> &'static str {
        match self {
            Tier::Lint => "lint",
            Tier::Test => "test",
            Tier::Build => "build",
            Tier::Server => "server",
        }
    }
    fn parse(s: &str) -> Option<Tier> {
        match s {
            "lint" => Some(Tier::Lint),
            "test" => Some(Tier::Test),
            "build" => Some(Tier::Build),
            "server" => Some(Tier::Server),
            _ => None,
        }
    }
    /// The tiers a report for this one shows: the ladder for a rung of it, and the server
    /// and build tiers alone for themselves (see the module's note on why neither report
    /// carries the rest of the ladder).
    fn shown(self) -> &'static [Tier] {
        match self {
            Tier::Server => &[Tier::Server],
            Tier::Build => &[Tier::Build],
            Tier::Lint | Tier::Test => &[Tier::Lint, Tier::Test],
        }
    }
    /// Whether a report for `self` lists `need`, drawn under `tier` — the tier the report
    /// is showing. A row is listed under its own tier, and under each tier it names in
    /// `also` when that tier is the one asked for alone (`Build`): the part of the lint rung
    /// the archive's build reads, without `just`, `rg` or `git`.
    fn lists(self, need: &Need, tier: Tier) -> bool {
        need.tier == tier || (self.shown() == [tier] && need.also.contains(&tier))
    }
}

/// How to find out whether a requirement is met.
enum Probe {
    /// A binary that answers `--version` on `PATH`.
    Bin(&'static str),
    /// A binary that exists on `PATH`, found without running it, for a tool
    /// whose `--version` is another tool's answer (`musl-gcc`, a wrapper around `gcc`).
    OnPath(&'static str),
    /// A rustup target, from `rustup target list --installed`.
    Target(&'static str),
    /// A C library, from `pkg-config --exists`.
    PkgConfig(&'static str),
    /// This machine is running the named `target_os`. For the one requirement that is not
    /// a package: the server release is built on Linux, and nobody has built it anywhere
    /// else.
    Os(&'static str),
    /// `libsystemd-shared-*.so`, systemd's own settings parser, in the directories the
    /// settings differential looks in — found by that test's own finder
    /// (`release_server::systemds_parser`), so this row and the test cannot disagree about
    /// one machine. No `.pc` file and, on Debian, no `ldconfig` entry: it lives under
    /// `…/systemd/`, outside the loader's path.
    SystemdsLibrary,
}

/// How a requirement is installed — by installer, not by command line — so the report
/// can merge everything one installer owes into a single line a person pastes once.
/// Ten `fix:` lines under ten rows was the report the owner called a mess; one
/// `apt-get` naming four packages is what they asked for instead (2026-09-17).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Fix {
    /// `cargo install <crate>`
    Cargo(&'static str),
    /// `rustup target add <target>`
    Rustup(&'static str),
    /// `apt-get install -y <package …>`
    Apt(&'static str),
    /// `brew install <formula>`
    Brew(&'static str),
    /// `scoop install <app>`
    Scoop(&'static str),
    /// `winget install <id>`
    Winget(&'static str),
    /// `xcode-select --install`
    Xcode,
}

pub(crate) struct Need {
    pub(crate) what: &'static str,
    probe: Probe,
    pub(crate) tier: Tier,
    /// The `target_os` values this applies to. Empty means every platform.
    ///
    /// Without it every requirement would be checked everywhere, and most are Linux's: no
    /// systemd parser exists on a Mac, `pkg-config` is not how Windows finds a library, and an
    /// `apt-get` line is not advice on either. Telling a contributor to install things their
    /// build does not use is worse than saying nothing, because the point of this file is to
    /// be believed.
    pub(crate) only: &'static [&'static str],
    /// Other tiers that ask for this same row, for a report on one of them **alone**
    /// (`doctor --tier build`). The row stays in its own tier, so the ladder lists it once;
    /// a tier that is shown by itself cannot reach the rungs below it without also asking for
    /// `just` and `rg`, so it names the rows it reads instead of restating them.
    pub(crate) also: &'static [Tier],
    /// What breaks without it — stated as the failure, not as the requirement, because the
    /// failure is what a reader will have already seen when they come here. One sentence:
    /// it is printed under the requirement's name and wrapped to the terminal, and a
    /// paragraph there is what made the report unreadable (2026-09-17).
    breaks: &'static str,
    /// How it is installed, by `target_os`. `""` applies to every platform not
    /// named; a platform may appear more than once when the fix is two steps. Only
    /// the current platform's entries are ever used: an `apt-get` beside a `cargo
    /// install` on Windows was noise that read as a choice.
    pub(crate) fix: &'static [(&'static str, Fix)],
}

/// Everything this checkout needs, and the smallest thing each one gates.
pub(crate) const NEEDS: &[Need] = &[
    Need {
        what: "just",
        probe: Probe::Bin("just"),
        tier: Tier::Lint,
        only: &[],
        also: &[],
        breaks: "`just lint` and `just test` cannot be invoked at all",
        // The platform's own package manager where it has one.
        fix: &[
            ("macos", Fix::Brew("just")),
            ("windows", Fix::Scoop("just")),
            ("", Fix::Cargo("just")),
        ],
    },
    Need {
        what: "rg (ripgrep)",
        probe: Probe::Bin("rg"),
        tier: Tier::Lint,
        only: &[],
        also: &[],
        breaks: "windows-check cannot search the tree",
        fix: &[
            ("macos", Fix::Brew("ripgrep")),
            ("windows", Fix::Scoop("ripgrep")),
            ("", Fix::Cargo("ripgrep")),
        ],
    },
    // The three below are what `cargo clippy --all-targets` on the workspace builds with on
    // Linux: the encrypted database's bundled SQLCipher links the system OpenSSL
    // (`OPENSSL_NO_VENDOR`, `.cargo/config.toml`), which pkg-config finds, and a C compiler
    // builds it and every other C source. The lint workflow installs what this tier
    // names and nothing else, so a library the gate links that is not here fails every
    // pull request on a bare runner before any check runs.
    Need {
        what: "pkg-config",
        probe: Probe::Bin("pkg-config"),
        tier: Tier::Lint,
        only: &["linux"],
        also: &[Tier::Build],
        breaks: "no sys crate's build script finds its library",
        fix: &[("linux", Fix::Apt("pkg-config"))],
    },
    Need {
        what: "cc (a C compiler)",
        probe: Probe::Bin("cc"),
        tier: Tier::Lint,
        only: &["linux"],
        also: &[Tier::Build],
        breaks: "every crate that compiles C fails; clippy stops",
        fix: &[("linux", Fix::Apt("build-essential"))],
    },
    Need {
        what: "openssl",
        probe: Probe::PkgConfig("openssl"),
        tier: Tier::Lint,
        only: &["linux"],
        also: &[Tier::Build],
        breaks: "the encrypted database cannot link OpenSSL",
        fix: &[("linux", Fix::Apt("libssl-dev"))],
    },
    Need {
        what: "git",
        probe: Probe::Bin("git"),
        tier: Tier::Lint,
        only: &[],
        also: &[],
        breaks: "signoff-check, merge, and every check's repo root",
        fix: &[
            ("linux", Fix::Apt("git")),
            ("macos", Fix::Xcode),
            ("windows", Fix::Winget("Git.Git")),
        ],
    },
    Need {
        // `just test` on Linux: the settings differential (`infra/relay` and `kvaultd`'s
        // tests, both Linux-only) calls systemd's own parser through it, and fails without it
        // unless the machine declares `KOTTON_NO_SYSTEMD_PARSER`. The parser is the row below.
        what: "python3",
        probe: Probe::Bin("python3"),
        tier: Tier::Test,
        only: &["linux"],
        also: &[],
        breaks: "the settings differential fails; it cannot call the parser",
        fix: &[("linux", Fix::Apt("python3"))],
    },
    Need {
        // `just test` on Linux: the settings differential (`infra/relay` and `kvaultd`'s
        // tests, both Linux-only) fails without systemd's own parser unless the machine declares
        // `KOTTON_NO_SYSTEMD_PARSER`. The server tier asks for the same library for the
        // release gate. `python3`, the other half, is the row above
        // (`TASK-the-settings-differential-is-not-green-where-systemds-parser-is-absent`).
        what: "libsystemd-shared (the settings differential's parser)",
        probe: Probe::SystemdsLibrary,
        tier: Tier::Test,
        only: &["linux"],
        also: &[],
        breaks: "the settings differential fails, naming the missing library",
        fix: &[("linux", Fix::Apt("libsystemd-shared"))],
    },
    // The server tier: what `cargo xtask release-server relay|vault` builds with
    // (`release_server.rs`, measured 2026-09-26 on Ubuntu 24.04). Both servers are built for
    // `x86_64-unknown-linux-musl` and static. `git`, `tar` and `sha256sum` are used too, and
    // have no row: a clean checkout of `main` already has all three.
    Need {
        what: "Linux (or WSL2) to build on",
        probe: Probe::Os("linux"),
        tier: Tier::Server,
        only: &[],
        also: &[],
        breaks: "no one has built the release off Linux; it wants a cross-linker",
        // No package makes a Mac Linux: this row is only a refusal to say `ok` about it.
        fix: &[],
    },
    Need {
        what: "x86_64-unknown-linux-musl target",
        probe: Probe::Target("x86_64-unknown-linux-musl"),
        tier: Tier::Server,
        only: &["linux"],
        also: &[],
        breaks: "cargo cannot build either server for the target a host runs",
        fix: &[("linux", Fix::Rustup("x86_64-unknown-linux-musl"))],
    },
    Need {
        what: "musl-gcc (musl-tools)",
        probe: Probe::OnPath("musl-gcc"),
        tier: Tier::Server,
        only: &["linux"],
        also: &[],
        breaks: "ring, aws-lc-sys and the vault's OpenSSL have no C compiler",
        fix: &[("linux", Fix::Apt("musl-tools"))],
    },
    Need {
        // The host half: every build script is compiled for this machine, not for musl.
        what: "cc (build-essential)",
        probe: Probe::Bin("cc"),
        tier: Tier::Server,
        only: &["linux"],
        also: &[],
        breaks: "no build script compiles; the build stops before either server",
        fix: &[("linux", Fix::Apt("build-essential"))],
    },
    Need {
        what: "make (build-essential)",
        probe: Probe::Bin("make"),
        tier: Tier::Server,
        only: &["linux"],
        also: &[],
        breaks: "the vault's OpenSSL, built from source on musl, does not build",
        fix: &[("linux", Fix::Apt("build-essential"))],
    },
    Need {
        what: "perl",
        probe: Probe::Bin("perl"),
        tier: Tier::Server,
        only: &["linux"],
        also: &[],
        breaks: "OpenSSL's Configure is perl; the vault does not build",
        fix: &[("linux", Fix::Apt("perl"))],
    },
    // The release gate's own: `release-server` runs the settings differential against
    // systemd's parser and refuses a machine where it cannot reach it, so no archive is cut on
    // the form of that test that compared nothing
    // (`TASK-the-settings-differential-is-not-green-where-systemds-parser-is-absent`).
    Need {
        what: "libsystemd-shared (systemd's own settings parser)",
        probe: Probe::SystemdsLibrary,
        tier: Tier::Server,
        only: &["linux"],
        also: &[],
        breaks: "release-server refuses; the differential has no parser",
        fix: &[("linux", Fix::Apt("libsystemd-shared"))],
    },
    Need {
        what: "python3 (the settings differential calls the parser with it)",
        probe: Probe::Bin("python3"),
        tier: Tier::Server,
        only: &["linux"],
        also: &[],
        breaks: "release-server refuses; the differential cannot call the parser",
        fix: &[("linux", Fix::Apt("python3"))],
    },
];

/// Whether the Rust target `target` is installed: [`Probe::Target`]'s question, which
/// `release-server` asks too before it builds.
pub(crate) fn target_installed(target: &str) -> bool {
    Command::new("rustup")
        .args(["target", "list", "--installed"])
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).lines().any(|l| l.trim() == target))
}

/// What a probe found.
#[derive(Clone, PartialEq, Eq, Debug)]
enum Verdict {
    Met,
    Missing,
    /// The probe could not ask, and says what stopped it. Counts as not ready — this
    /// file exists to stop "cannot tell" from reading as "fine" — but prescribes
    /// nothing, because the cure for "cannot tell" is whatever stopped the asking,
    /// and that is named here rather than guessed at.
    Unknown(String),
}

/// Whether a requirement is met. A probe whose tool is absent answers `Missing`
/// where the tool *is* the requirement, and `Unknown` where the tool is only how
/// the requirement is asked about.
fn check(probe: &Probe) -> Verdict {
    fn verdict(met: bool) -> Verdict {
        if met {
            Verdict::Met
        } else {
            Verdict::Missing
        }
    }
    match probe {
        Probe::Bin(b) => verdict(
            Command::new(b)
                .arg("--version")
                .output()
                .is_ok_and(|o| o.status.success()),
        ),
        Probe::OnPath(b) => verdict(on_path(b)),
        Probe::Target(t) => verdict(target_installed(t)),
        Probe::PkgConfig(lib) => match pkg_config_exists("pkg-config", lib) {
            Some(exists) => verdict(exists),
            None => Verdict::Unknown(
                "pkg-config could not be run, so the library cannot be asked about".into(),
            ),
        },
        Probe::Os(os) => verdict(std::env::consts::OS == *os),
        Probe::SystemdsLibrary => {
            use crate::release_server::systemds_parser::{library_in, LIBRARY_DIRS};
            let dirs: Vec<&std::path::Path> = LIBRARY_DIRS.iter().map(std::path::Path::new).collect();
            verdict(library_in(&dirs).is_some())
        }
    }
}

/// Whether `pkg_config` knows a package named `lib`.
///
/// `None` where the question was not asked: the tool could not be run. `pkg-config` is how
/// the library is asked about, not the thing being asked about (it has its own row), so
/// its absence means *nobody asked*, and answering "missing" would send someone to install
/// a library they may already have — the rule [`check`] states. The tool's name is a
/// parameter so that is tested directly.
fn pkg_config_exists(pkg_config: &str, lib: &str) -> Option<bool> {
    Command::new(pkg_config)
        .args(["--exists", lib])
        .status()
        .ok()
        .map(|status| status.success())
}

/// Every fix for a requirement on this platform: the entries naming it, or the
/// entries naming no platform. Empty where nothing here knows how to install it.
pub(crate) fn fixes_for(need: &Need, os: &str) -> Vec<Fix> {
    let named: Vec<Fix> = need
        .fix
        .iter()
        .filter(|(o, _)| *o == os)
        .map(|(_, f)| *f)
        .collect();
    if !named.is_empty() {
        return named;
    }
    need.fix
        .iter()
        .filter(|(o, _)| o.is_empty())
        .map(|(_, f)| *f)
        .collect()
}

/// The fixes for a set of requirements, merged by installer into the fewest lines: one
/// `cargo install` naming every crate, one `apt-get` naming every package, and so on,
/// in the order a person would run them.
fn render_fixes(fixes: &[Fix], sudo: bool) -> Vec<String> {
    fn push(list: &mut Vec<&'static str>, item: &'static str) {
        for word in item.split_whitespace() {
            if !list.contains(&word) {
                list.push(word);
            }
        }
    }
    let (mut cargo, mut rustup, mut apt, mut brew, mut scoop, mut winget) = (
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    let mut xcode = false;
    for f in fixes {
        match f {
            Fix::Cargo(c) => push(&mut cargo, c),
            Fix::Rustup(t) => push(&mut rustup, t),
            Fix::Apt(p) => push(&mut apt, p),
            Fix::Brew(p) => push(&mut brew, p),
            Fix::Scoop(p) => push(&mut scoop, p),
            Fix::Winget(p) => push(&mut winget, p),
            Fix::Xcode => xcode = true,
        }
    }
    let mut out = Vec::new();
    let mut line = |prefix: &str, items: &[&str]| {
        if !items.is_empty() {
            out.push(format!("{prefix} {}", items.join(" ")));
        }
    };
    line("cargo install", &cargo);
    line("rustup target add", &rustup);
    if sudo {
        line("sudo apt-get update && sudo apt-get install -y", &apt);
    } else {
        line("apt-get update && apt-get install -y", &apt);
    }
    line("brew install", &brew);
    line("scoop install", &scoop);
    line("winget install", &winget);
    if xcode {
        out.push("xcode-select --install".to_owned());
    }
    out
}

/// Whether `bin` is on `PATH`, by looking — never by running it. On Windows the
/// name is tried with `.exe` too.
fn on_path(bin: &str) -> bool {
    let Some(path) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path).any(|dir| {
        let plain = dir.join(bin);
        plain.is_file() || (cfg!(windows) && dir.join(format!("{bin}.exe")).is_file())
    })
}

/// Whether the system installer needs `sudo` in front of it: a Unix user who is not
/// root. Measured against a container that runs as root, the block said `apt-get`
/// bare, and on the owner's WSL2 that is `Permission denied` on the lock file.
fn needs_sudo() -> bool {
    if cfg!(windows) {
        return false;
    }
    Command::new("id")
        .arg("-u")
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).trim() != "0")
}

/// A command line that would run past `width`, broken at spaces into shell
/// continuation lines — each ending in ` \`, each indented — so it still pastes as
/// one command. A line that fits is returned as it is.
fn continue_at(cmd: &str, width: usize, indent: &str) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let mut cur = String::from(indent);
    let cont = format!("{indent}    ");
    for word in cmd.split_whitespace() {
        let at_start = cur.trim().is_empty();
        if !at_start && cur.len() + 1 + word.len() + 2 > width {
            cur.push_str(" \\");
            lines.push(std::mem::replace(&mut cur, cont.clone()));
        }
        if !cur.trim().is_empty() {
            cur.push(' ');
        }
        cur.push_str(word);
    }
    lines.push(cur);
    lines
}

/// The report never exceeds this many columns. A default Windows console is 80
/// and a reason that wraps there reads as noise; every string in [`NEEDS`] is held
/// to fit by `every_line_fits_the_report`, so nothing here is wrapped by the
/// printer; the closing line alone breaks before its ask when the counts would
/// carry it past the edge.
const MAX_WIDTH: usize = 78;
/// The status word is padded to the widest one (`missing`) so every name starts
/// in the same column whatever precedes it.
const STATUS_WIDTH: usize = 7;
/// The label column in the detail block: `without it` and `fix`, padded alike.
const LABEL_WIDTH: usize = 11;
/// What is left for a reason or a fix line after its indent and label.
const TEXT_WIDTH: usize = MAX_WIDTH - 2 - LABEL_WIDTH - 1;

// Every reason fits its line, checked when this file compiles. A fix may be more than
// one line and `str::lines` is not const, so the test `every_line_fits_the_report`
// holds those and the names; this holds the one that changes most.
const _: () = {
    let mut i = 0;
    while i < NEEDS.len() {
        assert!(
            NEEDS[i].breaks.len() <= TEXT_WIDTH,
            "a `breaks:` sentence in doctor::NEEDS is longer than the report allows"
        );
        i += 1;
    }
};

pub fn run(args: &[String]) {
    use colored::Colorize;
    use std::io::IsTerminal;

    // Colour is for a person at a terminal. Piped, the same text and nothing else —
    // the rule the shell's renderer states for every command.
    if !std::io::stdout().is_terminal() {
        colored::control::set_override(false);
    }

    // A tier this does not know is refused, never read as the default: a report on `lint`
    // is not an answer about the tier that was asked for.
    let want = match args.iter().position(|a| a == "--tier") {
        None => Tier::Lint,
        Some(i) => {
            let named = args.get(i + 1).map_or("", String::as_str);
            Tier::parse(named).unwrap_or_else(|| {
                eprintln!("doctor: no tier `{named}`: --tier lint | test | build | server");
                std::process::exit(2);
            })
        }
    };
    let os = std::env::consts::OS;

    // Two passes over one list: the first draws the picture, the second says what to do.
    // Interleaving the two — reason and fix under every missing row — is what made the
    // report hard to scan, because the rows stopped lining up the moment one was missing.
    let mut missing: Vec<(&Need, Tier, Verdict)> = Vec::new();

    println!(
        "{} what `{}` needs on {os}",
        "doctor —".bold(),
        want.label()
    );
    for &tier in want.shown() {
        println!();
        println!(
            "{:<width$}  {}",
            tier.label().bold(),
            gate_of(tier).dimmed(),
            width = STATUS_WIDTH + 2
        );
        let group: Vec<&Need> = NEEDS
            .iter()
            .filter(|n| want.lists(n, tier))
            .filter(|n| n.only.is_empty() || n.only.contains(&os))
            .collect();
        if group.is_empty() {
            // The header stays: a tier that vanishes reads as "doctor forgot it", and a
            // summary naming a tier the report never showed is what a reader would meet on
            // Windows, where every build requirement is Linux's.
            println!(
                "  {:<width$}  {}",
                "ok".green(),
                format!("nothing more is needed on {os}").dimmed(),
                width = STATUS_WIDTH
            );
            continue;
        }
        for n in group {
            let v = check(&n.probe);
            let word = match &v {
                Verdict::Met => "ok".green(),
                Verdict::Missing => "missing".red().bold(),
                Verdict::Unknown(_) => "unknown".yellow().bold(),
            };
            println!("  {:<width$}  {}", word, n.what, width = STATUS_WIDTH);
            if v != Verdict::Met {
                missing.push((n, tier, v));
            }
        }
    }
    println!();

    if missing.is_empty() {
        println!(
            "{} everything `{}` needs is here.",
            "doctor: OK —".green().bold(),
            want.label()
        );
        return;
    }

    let (here, later): (Vec<&Need>, Vec<&Need>) = missing
        .iter()
        // An unknown has no fix to merge: its cure is the tool that would have
        // answered, and that tool has a row and a fix of its own.
        .filter(|(_, _, v)| !matches!(v, Verdict::Unknown(_)))
        .fold((Vec::new(), Vec::new()), |(mut h, mut l), (n, t, _)| {
            if *t <= want {
                h.push(*n)
            } else {
                l.push(*n)
            }
            (h, l)
        });
    for (n, tier, v) in &missing {
        let note = if *tier <= want {
            ""
        } else {
            "  (a higher tier; not blocking you)"
        };
        println!("{}{}", n.what.bold(), note.dimmed());
        match v {
            Verdict::Unknown(why) => println!("  cannot tell: {why}"),
            _ => println!("  {}", n.breaks),
        }
    }
    println!();

    // One block a person pastes, merged by installer, for the tier they asked about;
    // a second, smaller, for what a higher tier would also want.
    let sudo = needs_sudo();
    let block = |heading: &str, needs: &[&Need]| {
        let fixes: Vec<Fix> = needs.iter().flat_map(|n| fixes_for(n, os)).collect();
        let lines = render_fixes(&fixes, sudo);
        if lines.is_empty() {
            return;
        }
        println!("{}", heading.bold());
        for cmd in lines {
            for l in continue_at(&cmd, MAX_WIDTH, "  ") {
                println!("{l}");
            }
        }
        println!();
    };
    if !here.is_empty() {
        block(&format!("To be ready for `{}`, run:", want.label()), &here);
    }
    if !later.is_empty() {
        block("And for the tiers above it:", &later);
    }

    // Counted apart: a `missing` is a thing to install, an `unknown` is a tool that could
    // not be run, and a line that calls both "missing" sends someone to install what is there.
    let count = |blocking: bool, verdict: fn(&Verdict) -> bool| {
        missing
            .iter()
            .filter(|(_, t, v)| (*t <= want) == blocking && verdict(v))
            .count()
    };
    let is_missing = |v: &Verdict| matches!(v, Verdict::Missing);
    let is_unknown = |v: &Verdict| matches!(v, Verdict::Unknown(_));
    let (absent, unasked) = (count(true, is_missing), count(true, is_unknown));
    if absent + unasked == 0 {
        println!(
            "{} for `{}`. {} for a higher tier, listed above.",
            "doctor: OK".green().bold(),
            want.label(),
            tally(count(false, is_missing), count(false, is_unknown))
        );
        return;
    }
    // A gate that runs without its tools reports OK and verifies nothing; that is the
    // whole reason this exits non-zero rather than advising — an `unknown` included.
    eprintln!("{}", not_ready(want, absent, unasked));
    std::process::exit(1);
}

/// The last line when the asked-for tier is not met. Its own function so the width
/// test can render it for the longest tier name and a two-digit count.
fn not_ready(tier: Tier, missing: usize, unknown: usize) -> String {
    use colored::Colorize;
    let said = format!(
        "`{}` is not ready: {}.",
        tier.label(),
        tally(missing, unknown)
    );
    // An unknown has no fix block (its cure is the tool that would have answered), so
    // with nothing missing there is nothing to paste.
    let ask = if missing == 0 {
        "Rerun once the tool named above can be run."
    } else {
        "Paste the block above, then rerun."
    };
    // Both counts for the longest tier name do not fit one line with the ask; the ask
    // then goes on a line of its own rather than past the edge.
    let join = if "doctor: ".len() + said.len() + 1 + ask.len() <= MAX_WIDTH {
        " "
    } else {
        "\n"
    };
    format!("{} {said}{join}{ask}", "doctor:".red().bold())
}

/// "2 missing", "3 unknown" or "2 missing, 3 unknown": a count that is zero is not said.
fn tally(missing: usize, unknown: usize) -> String {
    match (missing, unknown) {
        (m, 0) => format!("{m} missing"),
        (0, u) => format!("{u} unknown"),
        (m, u) => format!("{m} missing, {u} unknown"),
    }
}

fn gate_of(t: Tier) -> &'static str {
    match t {
        Tier::Lint => "just lint — the gate every branch must pass",
        Tier::Test => "just test — the suite",
        Tier::Build => "cargo xtask release — the system's archive",
        Tier::Server => "cargo xtask release-server — a host's two archives",
    }
}

#[cfg(test)]
mod tests {
    use super::{Tier, NEEDS};

    /// Every library asked of `pkg-config` names the platforms it applies to.
    ///
    /// [`super::Probe::PkgConfig`] answers *unknown* where its tool does not exist, so an
    /// ungated Linux library on a Mac is a "cannot tell" row that counts as not ready, for a
    /// library the build never uses.
    #[test]
    fn every_library_requirement_names_its_platform() {
        for need in NEEDS {
            if matches!(need.probe, super::Probe::PkgConfig(_)) {
                assert!(
                    !need.only.is_empty(),
                    "`{}` is a library with no platform — it will report unknown on macOS and \
                     Windows, where pkg-config is not how it is found",
                    need.what
                );
            }
        }
    }

    /// A platform list may only name real `target_os` values.
    ///
    /// A typo here fails open, not closed: `only: &["macos "]` matches nothing, the
    /// requirement is silently skipped everywhere, and the gate stops gating.
    /// The fixes used are this platform's, or the fallback, or none — never another
    /// platform's, and a platform that needs two steps gets both.
    #[test]
    fn a_fix_is_for_the_platform_it_prints_on() {
        use super::{fixes_for, Fix};
        let git = NEEDS.iter().find(|n| n.what == "git").unwrap();
        assert_eq!(fixes_for(git, "windows"), vec![Fix::Winget("Git.Git")]);
        assert_eq!(fixes_for(git, "freebsd"), vec![]);
        let just = NEEDS.iter().find(|n| n.what == "just").unwrap();
        assert_eq!(fixes_for(just, "windows"), vec![Fix::Scoop("just")]);
        // A platform with no entry of its own gets the fallback, and only the fallback.
        assert_eq!(fixes_for(just, "freebsd"), vec![Fix::Cargo("just")]);
    }

    /// `pkg-config` is how a library is asked about, not the library: one that cannot be
    /// run is "nobody asked", not "not installed", so the probe takes the tool's name and
    /// `check` turns the `None` into `Unknown`.
    #[test]
    fn pkg_config_without_pkg_config_does_not_answer() {
        assert_eq!(
            super::pkg_config_exists("kotton-no-such-pkg-config-2026", "openssl"),
            None
        );
    }

    /// **The closing line counts what is missing apart from what could not be asked.**
    /// A tool that could not be run is not a package to install, and the summary that
    /// called every row that is not `ok` "missing" overstated by exactly those.
    #[test]
    fn the_summary_counts_unknown_rows_apart_from_missing_ones() {
        colored::control::set_override(false);
        let line = |m, u| super::not_ready(Tier::Build, m, u);
        assert_eq!(
            line(2, 0),
            "doctor: `build` is not ready: 2 missing. Paste the block above, then rerun."
        );
        assert_eq!(
            line(0, 3),
            "doctor: `build` is not ready: 3 unknown.\n\
             Rerun once the tool named above can be run."
        );
        assert_eq!(
            line(5, 5),
            "doctor: `build` is not ready: 5 missing, 5 unknown.\n\
             Paste the block above, then rerun."
        );
        assert_eq!(super::tally(0, 0), "0 missing");
        assert_eq!(super::tally(1, 2), "1 missing, 2 unknown");
    }

    /// `on_path` looks and does not run: the shell that runs these tests is on PATH,
    /// and a name nothing installs is not.
    #[test]
    fn on_path_finds_a_binary_without_running_it() {
        let shell = if cfg!(windows) { "cmd" } else { "sh" };
        assert!(super::on_path(shell));
        assert!(!super::on_path("kotton-no-such-binary-2026"));
    }

    /// Fixes merge by installer into one line each, deduplicated.
    #[test]
    fn fixes_merge_into_one_line_per_installer() {
        use super::{render_fixes, Fix};
        let fixes = [
            Fix::Apt("libssl-dev"),
            Fix::Cargo("just"),
            Fix::Apt("musl-tools"),
            Fix::Apt("libssl-dev"),
            Fix::Cargo("ripgrep"),
        ];
        let lines = render_fixes(&fixes, false);
        assert_eq!(
            lines,
            vec![
                "cargo install just ripgrep",
                "apt-get update && apt-get install -y libssl-dev musl-tools",
            ]
        );
        assert!(render_fixes(&[], false).is_empty());
        // A user who is not root is told `sudo`, on the system installer only.
        assert_eq!(
            render_fixes(&fixes, true)[1],
            "sudo apt-get update && sudo apt-get install -y libssl-dev musl-tools"
        );
        assert_eq!(render_fixes(&fixes, true)[0], "cargo install just ripgrep");
    }

    /// A long command becomes continuation lines that each fit and still paste as one.
    #[test]
    fn a_long_command_continues_within_the_width() {
        let cmd = "apt-get update && apt-get install -y pkg-config build-essential \
                   libssl-dev libsystemd-shared python3 musl-tools perl git";
        let lines = super::continue_at(cmd, 40, "  ");
        assert!(lines.len() > 1);
        for (i, l) in lines.iter().enumerate() {
            assert!(l.len() <= 40, "too long: {l:?}");
            if i + 1 < lines.len() {
                assert!(l.ends_with(" \\"), "no continuation: {l:?}");
            }
        }
        let joined: String = lines
            .iter()
            .map(|l| l.trim_end_matches('\\').trim())
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(joined, cmd.split_whitespace().collect::<Vec<_>>().join(" "));
        assert_eq!(super::continue_at("short", 40, "  "), vec!["  short"]);
    }

    /// Every line the report can print fits in [`MAX_WIDTH`] columns, so it never
    /// wraps in a default console. This is the whole cap: the printer does not wrap,
    /// so a string that fails here is a line that would run past the edge.
    #[test]
    fn every_line_fits_the_report() {
        colored::control::set_override(false);
        for (missing, unknown) in [(10, 10), (0, 10), (10, 0)] {
            for last in super::not_ready(Tier::Server, missing, unknown).lines() {
                assert!(
                    last.chars().count() <= super::MAX_WIDTH,
                    "the last line is too long: {last:?}"
                );
            }
        }
        for need in NEEDS {
            assert!(
                need.what.len() + 2 + super::STATUS_WIDTH + 2 <= super::MAX_WIDTH,
                "`{}`: the name is too long for a row",
                need.what
            );
            assert!(
                need.breaks.len() <= super::TEXT_WIDTH,
                "`{}`: the reason is {} chars; the cap is {}: {:?}",
                need.what,
                need.breaks.len(),
                super::TEXT_WIDTH,
                need.breaks
            );
        }
        for tier in [
            Tier::Lint,
            Tier::Test,
            Tier::Build,
            Tier::Server,
        ] {
            let header = super::STATUS_WIDTH + 2 + 2 + super::gate_of(tier).len();
            assert!(
                header <= super::MAX_WIDTH,
                "the {} header is too long",
                tier.label()
            );
        }
    }

    /// **The server tier is reported alone, and the ladder never shows it.** A person
    /// building a host's release is not told to install `just`, and a contributor asking about
    /// `test` is not handed a musl toolchain to paste.
    #[test]
    fn the_server_tier_is_reported_alone_and_the_ladder_never_shows_it() {
        assert_eq!(Tier::parse("server"), Some(Tier::Server));
        assert_eq!(Tier::Server.shown(), &[Tier::Server]);
        for rung in [Tier::Lint, Tier::Test] {
            assert_eq!(rung.shown(), &[Tier::Lint, Tier::Test], "{}", rung.label());
        }
    }

    /// The rows a report for `want` lists, in the order it lists them: each shown tier's
    /// group, as `run` draws it.
    fn listed(want: Tier) -> Vec<&'static super::Need> {
        want.shown()
            .iter()
            .flat_map(|&t| NEEDS.iter().filter(move |n| want.lists(n, t)))
            .filter(|n| n.only.is_empty() || n.only.contains(&"linux"))
            .collect()
    }

    /// **The build tier is reported alone**, so the release runner can be held to what the
    /// archive builds with and to nothing the gate or the suite wants: none of `just`, `rg` or
    /// `git`, nor what the suite's settings differential reads.
    #[test]
    fn the_build_tier_is_reported_alone_and_asks_for_none_of_the_gates_tools() {
        use super::Probe;
        assert_eq!(Tier::parse("build"), Some(Tier::Build));
        assert_eq!(Tier::Build.shown(), &[Tier::Build]);
        assert_eq!(Tier::parse("desktop"), None, "there is no window to build here");
        let build = listed(Tier::Build);
        for absent in ["just", "rg", "git", "python3"] {
            assert!(
                !build.iter().any(|n| matches!(
                    n.probe,
                    Probe::Bin(b) | Probe::OnPath(b) if b == absent
                )),
                "the build tier asks for `{absent}`"
            );
        }
        assert!(
            !build.iter().any(|n| matches!(n.probe, Probe::SystemdsLibrary)),
            "the build tier asks for systemd's parser, which only the suite and the servers read"
        );
    }

    /// **The build tier names every library and tool `cargo xtask release` reads on
    /// Linux**: the C toolchain, `pkg-config`, and the OpenSSL sqlcipher links.
    #[test]
    fn the_build_tier_names_what_the_release_reads() {
        use super::{fixes_for, Fix};
        let build = listed(Tier::Build);
        for pkg in ["pkg-config", "build-essential", "libssl-dev"] {
            assert!(
                build.iter().any(|n| fixes_for(n, "linux") == vec![Fix::Apt(pkg)]),
                "the build tier has no row that installs `{pkg}`"
            );
        }
        assert!(
            build.iter().flat_map(|n| fixes_for(n, "linux")).all(|f| matches!(f, Fix::Apt(_))),
            "the release workflow installs the tier with apt alone, and a row wants more"
        );
    }

    /// **The release workflow installs what the build tier names and runs the tier**, in
    /// place of a list of its own: the apt packages it installs are the tier's, exactly, and
    /// `doctor --tier build` is the step's last command.
    #[test]
    fn the_release_workflow_installs_what_the_build_tier_names() {
        use super::{fixes_for, Fix};
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let text = std::fs::read_to_string(root.join(".github/workflows/release.yml"))
            .expect(".github/workflows/release.yml exists");
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        let at = lines
            .iter()
            .position(|l| *l == "cargo xtask doctor --tier build")
            .expect("the release workflow runs `doctor --tier build` as a command of its own");
        let apt = lines[..at]
            .iter()
            .rev()
            .find_map(|l| l.strip_prefix("sudo apt-get install -y "))
            .expect("the step installs with apt-get before it runs doctor");
        let mut installed: Vec<&str> = apt.split_whitespace().collect();
        let mut named: Vec<&str> = listed(Tier::Build)
            .iter()
            .flat_map(|n| fixes_for(n, "linux"))
            .filter_map(|f| match f {
                Fix::Apt(p) => Some(p),
                _ => None,
            })
            .flat_map(str::split_whitespace)
            .collect();
        installed.sort_unstable();
        named.sort_unstable();
        named.dedup();
        assert_eq!(installed, named, "release.yml's apt line is not the build tier's");
    }

    /// **The server tier asks for what `release-server` builds with**: the target it names,
    /// the C compiler `ring`, `aws-lc-sys` and OpenSSL build under on that target, the two
    /// tools OpenSSL's own build runs, and systemd's parser, which its gate requires.
    #[test]
    fn the_server_tier_asks_for_what_release_server_builds_with() {
        use super::{fixes_for, Fix, Probe};
        let server: Vec<_> = NEEDS.iter().filter(|n| n.tier == Tier::Server).collect();
        let target = server
            .iter()
            .find_map(|n| match n.probe {
                Probe::Target(t) => Some(t),
                _ => None,
            })
            .expect("the server tier checks a rustup target");
        assert_eq!(target, crate::release_server::TARGET);
        for bin in ["musl-gcc", "cc", "make", "perl"] {
            assert!(
                server.iter().any(|n| matches!(n.probe, Probe::Bin(b) | Probe::OnPath(b) if b == bin)),
                "the server tier has no row for `{bin}`"
            );
        }
        // And systemd's own settings parser, which the release gate requires
        // (`TASK-the-settings-differential-is-not-green-where-systemds-parser-is-absent`).
        let parser = server.iter().find(|n| matches!(n.probe, Probe::SystemdsLibrary)).expect("the server tier names libsystemd-shared");
        let test = NEEDS.iter().find(|n| n.tier == Tier::Test && matches!(n.probe, Probe::SystemdsLibrary)).expect("the test tier names libsystemd-shared");
        assert_eq!(fixes_for(test, "linux"), vec![Fix::Apt("libsystemd-shared")]);
        assert_eq!(fixes_for(parser, "linux"), vec![Fix::Apt("libsystemd-shared")]);
        assert!(server.iter().any(|n| matches!(n.probe, Probe::Bin("python3"))), "the server tier has no row for `python3`");
        let musl = server.iter().find(|n| n.what.starts_with("musl-gcc")).unwrap();
        assert_eq!(fixes_for(musl, "linux"), vec![Fix::Apt("musl-tools")]);
        // Off Linux the one row shown is the one no package fixes.
        let off: Vec<_> = server.iter().filter(|n| n.only.is_empty()).collect();
        assert_eq!(off.len(), 1);
        assert!(matches!(off[0].probe, Probe::Os("linux")));
        assert!(fixes_for(off[0], "macos").is_empty());
    }

    #[test]
    fn platform_names_are_real() {
        const KNOWN: &[&str] = &["linux", "macos", "windows", "freebsd", "openbsd", "netbsd"];
        for need in NEEDS {
            for os in need.only {
                assert!(
                    KNOWN.contains(os),
                    "`{}` names an unknown target_os {os:?}",
                    need.what
                );
            }
        }
    }
}
