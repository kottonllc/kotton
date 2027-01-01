// SPDX-License-Identifier: AGPL-3.0-or-later

#![cfg(unix)]
// SPDX-License-Identifier: AGPL-3.0-or-later
//! `cargo xtask story`: the developer preview's one story, walked with the binaries a person
//! runs — make an identity, keep a folder, stand up a host, add a device, lose the first,
//! recover on the second, lose that too, get everything back.
//!
//! `kotton`, `kuserd`, `kvaultd` and `kotton-relay` run as processes of their own on this one
//! machine. A machine of the story is a directory: each has its own `HOME`, so its own daemon,
//! door, store and session. Every `kotton` command is typed at a terminal of its own
//! ([`kotton_pty_drive::Live`]), because its passphrase and its words are asked for there. The
//! host is the release's own tree, laid out and installed by the scripts an archive carries
//! ([`crate::release_server`]), on loopback ports that were free.
//!
//! **What stands in, and says so in the output**: `systemd` is not asked, so the two installed
//! binaries are started from their settings files; the system's user database is
//! [`StandInSystem`]; Kotton's window, which is not in this repository, is [`window`], started
//! by a copied `kuserd` as the program beside it; the download is not walked. No daemon of a device is restarted in
//! the story.
//!
//! **Each set of words is tried alone**, against the host as it stood at a loss: a recovery
//! retires the other sets, so the host's state is put back between them. The first two sets are
//! tried against the host as the first device's loss left it, had the second been lost with it;
//! the set the second device recovered with, and the one it made after, against the host as the
//! second's loss left it.
//!
//! **A second person is made at the window**, whom no screen shows a name for, keeps a folder at
//! a host of their own, loses the machine, and comes back from the words and the host's line, at
//! the window of one that held nothing.
//! No recovery of the story types a name.
//!
//! **Last, the story walks home** ([`walk_home`]): a drive made at a window on a host this
//! computer runs, with nothing rented and no relay. A second machine adds the drive, ejects it,
//! adds it again and is lost, and one that held nothing comes back at its window from the words
//! and the host's line. Every machine is this one computer, so no network is asked for anything,
//! and the app whose press asks for each card is the suite's, opened from the terminal.
//!
//! **Nothing is left**, whatever ends this: [`Guard`].

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::time::{Duration, Instant};

use kotton_pty_drive::Live;
use kotton_wire::ipc::types::InputEventPayload;
use kotton_wire::ipc::SecretText;
use kotton_wire::line::InstanceLine;
use kotton_wire::{CompositorEvent, DriveCardAnswer, DriveHolds, DriveKeeper, FromCompositor, KuidResponse, PromptAnswer};

use crate::release::{said, SYSTEM_PATH};
use crate::release_server::{
    door, edit_env, free_port, health, host_line, installed_command, lay_out_host, service_dir, service_uid, Server,
    StandInSystem, RELAY, VAULT,
};

const PERSON: &str = "alice";

/// What the person made at the window types there: their name, and a passphrase above the bar.
const AT_THE_WINDOW: &str = "Ana";
const WINDOW_PASSPHRASE: &str = "canyon-orbit-velvet-fish-hospital";

/// What they call the drive they make there.
const DRIVE: &str = "Songs of ours";

/// The folder kept, and the names in it: none is a word a daemon would write of its own.
const FOLDER: &str = "Harbour-songs-1974";
const TEXT: &str = "saltwater-refrain.txt";
const BINARY: &str = "tape-side-b.bin";
const EMPTY: &str = "unwritten-verse.txt";
const NESTED: &str = "drafts-in-pencil/second-chorus.txt";
const FROM_SECOND: &str = "verse-from-the-second-device.txt";
const AFTER_THE_LOSS: &str = "bridge-written-after-the-loss.txt";
/// Enter, at the last question of a recovery: how the device holds the drive.
const KEEP_ALL: &str = "";

/// How long one command, or one thing waited for, may take.
const PATIENCE: Duration = Duration::from_secs(90);

/// A command that has written something and then nothing for this long is waiting to be answered.
const QUIET: Duration = Duration::from_millis(500);

/// Files by their path under a folder.
type Files = BTreeMap<String, Vec<u8>>;

pub fn run(workspace_root: &Path, args: &[String]) {
    let no_build = match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        [] => false,
        ["--no-build"] => true,
        _ => {
            eprintln!("usage: cargo xtask story [--no-build]");
            std::process::exit(2);
        }
    };
    if !no_build {
        build(workspace_root);
    }
    let programs = Programs::found().unwrap_or_else(|e| {
        eprintln!("story: {e}");
        std::process::exit(1);
    });
    let started = Instant::now();
    let mut step = String::from("making the scratch directory");
    let walked = walk(workspace_root, &programs, &mut step);
    let took = started.elapsed().as_secs();
    if let Err(why) = walked {
        eprintln!("story: FAILED after {took} s at {step}\n{why}");
        std::process::exit(1);
    }
    println!("story: every step held, in {took} s");
}

/// Build what the story runs, saying so.
fn build(workspace_root: &Path) {
    println!("story: building kotton, kuserd, kvaultd, ksyncd, kotton-runner, an app and kotton-relay (--no-build runs them as they are)");
    let bins = ["--bin", "kotton", "--bin", "kuserd", "--bin", "kvaultd", "--bin", "ksyncd", "--bin", "kotton-runner"];
    let app = ["--release", "--target", "wasm32-wasip2", "--manifest-path", "tests/fixtures/files-probe/Cargo.toml"];
    for what in [&bins[..], &app[..]] {
        let built = Command::new("cargo").args(["build", "--locked"]).args(what).current_dir(workspace_root).status();
        if !built.is_ok_and(|s| s.success()) {
            eprintln!("story: cargo build failed");
            std::process::exit(1);
        }
    }
    crate::build_relay(&["--locked".to_string()]);
}

/// The binaries the story runs, where the developer's builds leave them.
struct Programs {
    kotton: PathBuf,
    kuserd: PathBuf,
    kvaultd: PathBuf,
    ksyncd: PathBuf,
    runner: PathBuf,
    /// The suite's app, whose every ask is an argument it is launched with.
    app: PathBuf,
    relay: PathBuf,
}

impl Programs {
    fn found() -> Result<Self, String> {
        let target = crate::out::workspace_target();
        let workspace = target.join("debug");
        let at = |dir: &Path, name: &str| {
            let path = dir.join(name);
            path.is_file().then_some(path.clone()).ok_or(format!(
                "{} is not built\n  cargo xtask story builds what it runs; --no-build does not",
                path.display()
            ))
        };
        Ok(Self {
            kotton: at(&workspace, "kotton")?,
            kuserd: at(&workspace, "kuserd")?,
            kvaultd: at(&workspace, "kvaultd")?,
            ksyncd: at(&workspace, "ksyncd")?,
            runner: at(&workspace, "kotton-runner")?,
            app: at(&target.join("wasm32-wasip2/release"), "kotton_files_probe.wasm")?,
            relay: at(&crate::out::own_target("relay").join("debug"), "kotton-relay")?,
        })
    }
}

/// Everything the story starts and writes, undone when this process ends, however it ends.
///
/// A shell in a process group of its own reads what to undo from a pipe this process holds, and
/// acts when the pipe closes: at [`Guard`]'s drop, at an exit, a panic, an interrupt or a kill.
/// Each daemon is the leader of a group of its own, so what is stopped is the group this
/// started and nothing else, a sidecar the daemon left among it.
struct Guard {
    shell: Child,
    told: Option<ChildStdin>,
}

const GUARD: &str = r#"
trap '' INT TERM HUP
set -f
groups= dirs=
while read -r what which; do
    case $what in
        group) groups="$groups $which" ;;
        gone) groups=$(for g in $groups; do [ "$g" = "$which" ] || printf ' %s' "$g"; done) ;;
        dir) dirs="$dirs $which" ;;
    esac
done
for g in $groups; do kill -s TERM -- "-$g" 2>/dev/null; done
for _ in 1 2 3 4 5 6 7 8 9 10; do
    left=
    for g in $groups; do kill -s 0 -- "-$g" 2>/dev/null && left=1; done
    [ -n "$left" ] || break
    sleep 0.3
done
for g in $groups; do kill -s KILL -- "-$g" 2>/dev/null; done
rm -rf -- $dirs
"#;

impl Guard {
    fn new() -> Result<Self, String> {
        let mut shell = Command::new("/bin/sh")
            .args(["-c", GUARD])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .process_group(0)
            .spawn()
            .map_err(|e| format!("cannot run /bin/sh: {e}"))?;
        let told = shell.stdin.take();
        Ok(Self { shell, told })
    }

    fn tell(&mut self, what: &str) -> Result<(), String> {
        let told = self.told.as_mut().ok_or("the cleaning shell is gone")?;
        writeln!(told, "{what}").map_err(|e| format!("the cleaning shell is gone: {e}"))
    }

    /// Remove `dir` at the end. Its path is one word: the shell reads it so.
    fn removes(&mut self, dir: &Path) -> Result<(), String> {
        let path = dir.to_str().filter(|p| !p.contains(char::is_whitespace)).ok_or(format!(
            "{} is no path this can be sure to clean up: set TMPDIR to one with no space in it",
            dir.display()
        ))?;
        self.tell(&format!("dir {path}"))
    }

    /// Start `command` as the leader of a process group of its own, stopped at the end.
    fn starts(&mut self, mut command: Command) -> Result<Child, String> {
        let mut child = command
            .process_group(0)
            .spawn()
            .map_err(|e| format!("cannot run {}: {e}", command.get_program().to_string_lossy()))?;
        if let Err(e) = self.tell(&format!("group {}", child.id())) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
        Ok(child)
    }

    /// Stop `child`, which [`Guard::starts`] started, and whatever is left of its group.
    fn stops(&mut self, mut child: Child) -> Result<(), String> {
        let group = child.id();
        let signal = |name: &str| {
            let _ = Command::new("kill")
                .args(["-s", name, "--", &format!("-{group}")])
                .stderr(Stdio::null())
                .status();
        };
        signal("TERM");
        let deadline = Instant::now() + Duration::from_secs(10);
        while matches!(child.try_wait(), Ok(None)) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
        }
        signal("KILL");
        let _ = child.wait();
        self.tell(&format!("gone {group}"))
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        drop(self.told.take());
        let _ = self.shell.wait();
    }
}

/// Who is at a machine's window.
enum Sits<'a> {
    /// Somebody who makes an identity there.
    New,
    /// Somebody whose identity comes by a join at the terminal.
    Joining,
    /// Somebody who has their words and the line of their host.
    Back { words: &'a str, line: &'a str },
}

/// What [`window`] is given in place of a line where somebody is [`Sits::Joining`].
const JOINING: &str = "--joining";

/// The file the words are on, beside a window.
const PAPER: &str = "words";

/// One machine of the person's: a directory, with a home in it, and the daemon running there.
struct Machine {
    name: &'static str,
    dir: PathBuf,
    home: PathBuf,
    kotton: PathBuf,
    daemon: Child,
}

impl Machine {
    /// The environment of every process on the machine in `dir`, and nothing else: its `HOME`,
    /// the system's `PATH`, and a temporary directory of its own, since a daemon's door is made
    /// there. That is `dir` itself, so the home is under it.
    fn env(dir: &Path) -> [(&'static str, String); 3] {
        [("HOME", dir.join("home").display().to_string()), ("PATH", SYSTEM_PATH.into()), ("TMPDIR", dir.display().to_string())]
    }

    /// A machine that has held nothing, its daemon up.
    fn new(guard: &mut Guard, programs: &Programs, scratch: &Path, name: &'static str) -> Result<Self, String> {
        Self::started(guard, programs, scratch, name, Command::new(&programs.kuserd))
    }

    /// [`Machine::new`], where Kotton's window comes up: `kuserd` copied to a folder of its own,
    /// with a program beside it under the window's name that runs [`window`] for `sits`, a desk
    /// that does not start, and a display said to be there. `at_home`, what the daemon runs for a
    /// host, a sync and an app is beside it too, and it is started for this computer alone.
    fn with_a_window(
        guard: &mut Guard,
        programs: &Programs,
        scratch: &Path,
        name: &'static str,
        sits: Sits,
        at_home: bool,
    ) -> Result<Self, String> {
        let beside = scratch.join(format!("{name}-programs"));
        let paper = beside.join(PAPER);
        let me = std::env::current_exe().map_err(|e| format!("cannot say where this program is: {e}"))?;
        let (words, more) = match sits {
            Sits::New => (None, String::new()),
            Sits::Joining => (None, format!(" {JOINING}")),
            Sits::Back { words, line } => (Some(words), format!(" '{line}'")),
        };
        let runs = format!("#!/bin/sh\nexec '{}' story-window '{}'{more}\n", me.display(), paper.display());
        let kuid = beside.join("kuid");
        let desk = beside.join("desk");
        let laid = std::fs::create_dir_all(&desk)
            .and_then(|()| std::fs::copy(&programs.kuserd, beside.join("kuserd")).map(drop))
            .and_then(|()| words.map_or(Ok(()), |words| std::fs::write(&paper, words)))
            .and_then(|()| std::fs::write(&kuid, runs))
            .and_then(|()| std::fs::set_permissions(&kuid, std::fs::Permissions::from_mode(0o755)))
            .and_then(|()| ["app.wasm", "manifest.toml"].iter().try_for_each(|f| std::fs::write(desk.join(f), "stood in for\n")))
            .and_then(|()| {
                let installed = [("kvaultd", &programs.kvaultd), ("ksyncd", &programs.ksyncd), ("kotton-runner", &programs.runner)];
                let mut installed = installed.iter().filter(|_| at_home);
                installed.try_for_each(|(name, program)| std::os::unix::fs::symlink(program, beside.join(name)))
            });
        laid.map_err(|e| format!("cannot lay out {}: {e}", beside.display()))?;
        let mut command = Command::new(beside.join("kuserd"));
        command.env("DISPLAY", ":stood-in-for");
        if at_home {
            command.env("KOTTON_PAIR_LOCAL_ONLY", "1");
        }
        Self::started(guard, programs, scratch, name, command)
    }

    /// The paper at this machine's window, or what is kept beside it under `extension`.
    fn paper(&self, extension: &str) -> PathBuf {
        self.dir.with_file_name(format!("{}-programs", self.name)).join(PAPER).with_extension(extension)
    }

    /// The words this machine's window was shown.
    fn shown_words(&self) -> Result<String, String> {
        let mut words = None;
        until(|| {
            words = std::fs::read_to_string(self.paper("")).ok().as_deref().and_then(words_on);
            words.is_some()
        });
        words.ok_or_else(|| format!("the window was shown no words\n{}", self.log()))
    }

    /// Wait until this machine's window was told that its person is back.
    fn is_back(&self) -> Result<(), String> {
        match until(|| self.paper("back").exists()) {
            true => Ok(()),
            false => Err(format!("the window was not told that they are back\n{}\n{}", self.was_asked(), self.log())),
        }
    }

    /// Every question and card this machine's window was shown, in order, each as it was worded on
    /// the wire; one that holds the words, by its name alone.
    fn asked(&self) -> Vec<serde_json::Value> {
        let asked = std::fs::read_to_string(self.paper("asked")).unwrap_or_default();
        // The last line may be half written.
        asked.lines().filter_map(|line| serde_json::from_str(line).ok()).collect()
    }

    fn was_asked(&self) -> String {
        let asked: Vec<String> = self.asked().iter().map(|asked| format!("  {asked}")).collect();
        format!("--- what the {} machine's window was shown ---\n{}", self.name, asked.join("\n"))
    }

    /// Wait for the `nth` question or card of kind `name` at this machine's window: what it says.
    fn is_shown(&self, name: &str, nth: usize) -> Result<serde_json::Value, String> {
        let mut found = None;
        until(|| {
            found = self.asked().iter().filter_map(|asked| asked.get(name)).nth(nth - 1).cloned();
            found.is_some()
        });
        found.ok_or_else(|| format!("the window was not shown {name} {nth} time(s)\n{}\n{}", self.was_asked(), self.log()))
    }

    /// Wait for the `nth` card that says the drive waits here, under the name its person gave it,
    /// and whether they came back from it: what it says, in a sentence.
    fn is_told_it_waits(&self, nth: usize, after_recovery: bool) -> Result<String, String> {
        let card = self.is_shown("Add", nth)?;
        if card["name"] != DRIVE || card["after_recovery"] != after_recovery {
            return Err(format!("the card that adds {DRIVE:?} says something else: {card}"));
        }
        Ok(format!("the {} machine's window says that {DRIVE:?}, kept by {}, waits to be added", self.name, card["kept_by"]))
    }

    /// That this machine's window was asked about no network: it was started for this computer
    /// alone.
    fn was_asked_about_no_network(&self) -> Result<(), String> {
        match self.asked().iter().any(|asked| asked == "HomeNetwork") {
            true => Err(format!("a machine on no network was asked about one\n{}", self.was_asked())),
            false => Ok(()),
        }
    }

    /// Install an app called `id` that asks for a card of Kotton's at each press, as `asks` says,
    /// and open it. Nothing was pressed yet.
    fn opens(&self, programs: &Programs, id: &str, asks: &[&str]) -> Result<(), String> {
        let dir = self.dir.join(id);
        let manifest = format!(
            r#"[app]
id = "{id}"
name = "An app of the story's"
version = "0.1.0"
kind = "long-lived"

[[capabilities]]
id = "all"
type = "vfs-tree"
drives = "all"
access = ["read", "write"]
default = "/"
"#
        );
        std::fs::create_dir_all(&dir)
            .and_then(|()| std::fs::write(dir.join("manifest.toml"), manifest))
            .and_then(|()| std::fs::copy(&programs.app, dir.join("app.wasm")))
            .map_err(|e| format!("cannot lay out {}: {e}", dir.display()))?;
        self.runs(&["app", "sideload", &dir.display().to_string(), "--approve", "GRANT"], &[])?;
        self.runs(&[&["app", "launch", id], asks].concat(), &[]).map(drop)
    }

    /// Press at the app called `id`, which is open: asked for again it is raised, and [`window`]
    /// strikes a key at a window that is raised.
    fn presses(&self, id: &str) -> Result<(), String> {
        self.runs(&["app", "launch", id], &[]).map(drop)
    }

    /// The packs of files' contents in this machine's own directory, by name. What a host keeps
    /// here, in a directory of its own, is not among them.
    fn packs(&self) -> Result<BTreeSet<String>, String> {
        let env = Self::env(&self.dir);
        let base = kotton_common::paths::base_dir_in(&|k| env.iter().find(|(n, _)| *n == k).map(|(_, v)| v.clone()))
            .map_err(|e| e.to_string())?;
        let (mut dirs, mut packs) = (vec![base], BTreeSet::new());
        while let Some(dir) = dirs.pop() {
            // The daemon is up: what is gone since it was listed holds no pack.
            for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
                let (path, name) = (entry.path(), entry.file_name().to_string_lossy().into_owned());
                if path.is_dir() {
                    dirs.extend((name != "host").then_some(path));
                } else if dir.ends_with("_pack") && name.starts_with("c-") {
                    packs.insert(name);
                }
            }
        }
        Ok(packs)
    }

    /// `kotton <args>`, which writes files of the person's, and a sync: the packs their contents
    /// went to. What the daemon has to send of its own goes in a sync before, so that none holds
    /// both.
    fn sends(&self, args: &[&str]) -> Result<BTreeSet<String>, String> {
        self.runs(&["sync"], &[])?;
        let before = self.packs()?;
        self.runs(args, &[])?;
        self.runs(&["sync"], &[])?;
        let made: BTreeSet<String> = self.packs()?.difference(&before).cloned().collect();
        match made.is_empty() {
            false => Ok(made),
            true => Err(format!("`kotton {}` on the {} machine made no pack\n{}", args.join(" "), self.name, self.log())),
        }
    }

    /// Wait until every one of `packs` is in this machine's directory, or none is.
    fn comes_to_hold(&self, packs: &BTreeSet<String>, all: bool) -> Result<(), String> {
        let mut here = 0;
        let held = until(|| {
            here = self.packs().map_or(0, |own| own.intersection(packs).count());
            here == if all { packs.len() } else { 0 }
        });
        if held {
            return Ok(());
        }
        let want = if all { "every" } else { "no" };
        Err(format!(
            "waited for {want} pack of the drive's files in the {} machine's directory: {here} of {} are there\n{}\n{}",
            self.name,
            packs.len(),
            self.was_asked(),
            self.log()
        ))
    }

    fn started(
        guard: &mut Guard,
        programs: &Programs,
        scratch: &Path,
        name: &'static str,
        mut command: Command,
    ) -> Result<Self, String> {
        let shown: Vec<_> = command.get_envs().filter_map(|(k, v)| Some((k.to_owned(), v?.to_owned()))).collect();
        let dir = scratch.join(name);
        let home = dir.join("home");
        std::fs::create_dir_all(&home).map_err(|e| format!("cannot make {}: {e}", home.display()))?;
        let env = Self::env(&dir);
        let door = kotton_common::paths::kuserd_door_in(&|k| env.iter().find(|(n, _)| *n == k).map(|(_, v)| v.clone()))
            .map_err(|e| e.to_string())?;
        if let Some(outside) = kotton_common::paths::daemon_socket_fallback_dir(&door) {
            guard.removes(outside)?;
        }
        let log = std::fs::File::create(dir.join("kuserd.log")).map_err(|e| e.to_string())?;
        command
            .env_clear()
            .envs(env)
            .envs(shown)
            .stdin(Stdio::null())
            .stderr(log.try_clone().map_err(|e| e.to_string())?)
            .stdout(log);
        let mut daemon = guard.starts(command)?;
        let up = until(|| door.exists() || !matches!(daemon.try_wait(), Ok(None)));
        let machine = Self { name, dir, home, kotton: programs.kotton.clone(), daemon };
        if !up || !door.exists() {
            return Err(format!("kuserd did not listen at {}\n{}", door.display(), machine.log()));
        }
        Ok(machine)
    }

    fn log(&self) -> String {
        tail(&self.dir.join("kuserd.log"))
    }

    /// `kotton <args>` started at a terminal of its own on this machine.
    fn types(&self, args: &[&str]) -> Typed {
        let env = Self::env(&self.dir);
        // The driver hands on this process's `PATH` whatever it is given; `kotton` runs nothing.
        let envs: Vec<(&str, &str)> = env.iter().filter(|(k, _)| *k != "PATH").map(|(k, v)| (*k, v.as_str())).collect();
        let live = Live::start(&self.kotton, args, &envs);
        Typed { what: format!("`kotton {}` on the {} machine", args.join(" "), self.name), live }
    }

    /// `kotton <args>`, each prompt answered in turn: what it said, once it has exited 0.
    fn runs(&self, args: &[&str], answers: &[&str]) -> Result<String, String> {
        let mut typed = self.types(args);
        for answer in answers {
            typed.answers(answer).map_err(|e| format!("{e}\n{}", self.log()))?;
        }
        typed.succeeds().map_err(|e| format!("{e}\n{}", self.log()))
    }

    /// The kept folder as this machine's tree holds it, copied out by `kotton cp`.
    fn reads_the_folder(&self) -> Result<Files, String> {
        let out = self.dir.join("out");
        let _ = std::fs::remove_dir_all(&out);
        self.runs(&["cp", &format!("/{FOLDER}"), &format!("host:{}", out.display())], &[])?;
        files_under(&out.join(FOLDER))
    }

    /// That the kept folder reads here as `want`, every name and every byte.
    fn holds(&self, want: &Files) -> Result<(), String> {
        let got = self.reads_the_folder()?;
        let wrong: Vec<String> = want
            .iter()
            .filter_map(|(name, bytes)| match got.get(name) {
                None => Some(format!("{name} is not there")),
                Some(b) if b != bytes => Some(format!("{name} is {} bytes and not the {} written", b.len(), bytes.len())),
                Some(_) => None,
            })
            .chain(got.keys().filter(|n| !want.contains_key(*n)).map(|n| format!("{n} is there and was never written")))
            .collect();
        if wrong.is_empty() {
            return Ok(());
        }
        Err(format!("on the {} machine /{FOLDER} is not what was written:\n  {}\n{}", self.name, wrong.join("\n  "), self.log()))
    }

    /// Lost: its processes stopped and everything on it removed.
    fn lost(self, guard: &mut Guard) -> Result<(), String> {
        guard.stops(self.daemon)?;
        std::fs::remove_dir_all(&self.dir).map_err(|e| format!("cannot remove {}: {e}", self.dir.display()))
    }
}

/// A `kotton` command at its terminal, read while it runs.
struct Typed {
    what: String,
    live: Live,
}

impl Typed {
    fn wrong(&self, why: &str) -> String {
        format!("{} {why}\n--- its terminal ---\n{}", self.what, self.live.text())
    }

    /// Wait until it asks, then type `answer`.
    fn answers(&mut self, answer: &str) -> Result<(), String> {
        let deadline = Instant::now() + PATIENCE;
        let mut before = String::new();
        loop {
            std::thread::sleep(QUIET);
            let now = self.live.text();
            if self.live.exited().is_some() {
                return Err(self.wrong("ended before it had asked everything"));
            }
            if !now.is_empty() && now == before {
                break;
            }
            if Instant::now() > deadline {
                return Err(self.wrong("never asked"));
            }
            before = now;
        }
        let shown = before.len();
        self.live.type_line(answer);
        // The terminal moves on, if only to a new line, before another prompt is looked for.
        until(|| self.live.text().len() > shown || self.live.exited().is_some());
        Ok(())
    }

    /// Wait for a line `read` finds something in.
    fn shows<T>(&mut self, what: &str, read: impl Fn(&str) -> Option<T>) -> Result<T, String> {
        let deadline = Instant::now() + PATIENCE;
        loop {
            let ended = self.live.exited().is_some();
            if let Some(found) = self.live.text().lines().find_map(&read) {
                return Ok(found);
            }
            if ended || Instant::now() > deadline {
                return Err(self.wrong(&format!("never showed {what}")));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// Wait for it to exit 0; everything it said.
    fn succeeds(mut self) -> Result<String, String> {
        if !until(|| self.live.exited().is_some()) {
            return Err(self.wrong("never ended"));
        }
        match self.live.exited() {
            Some(true) => Ok(self.live.finish()),
            _ => Err(self.wrong("failed")),
        }
    }
}

/// The host: a relay and a vault installed under one root, and running.
struct Host {
    root: PathBuf,
    uid: Option<u32>,
    relay_port: u16,
    running: Vec<Child>,
}

impl Host {
    /// Install both under `scratch/host` for the two keys `mint host` printed: the tree an
    /// archive holds, by the `install.sh` it carries. The settings are written first, as a
    /// person's own are, with the ports free here; the installer keeps them and fills in the
    /// address. What it ended on: the host's line.
    fn installed(workspace_root: &Path, programs: &Programs, scratch: &Path, keys: &[String; 2]) -> Result<(Self, String), String> {
        let tree = scratch.join("archive");
        let root = scratch.join("host");
        let settings = root.join("etc/kotton");
        for d in [&tree, &settings] {
            std::fs::create_dir_all(d).map_err(|e| format!("cannot make {}: {e}", d.display()))?;
        }
        let notices = "the story's\n";
        let servers = [(RELAY, programs.relay.as_path(), notices), (VAULT, programs.kvaultd.as_path(), notices)];
        lay_out_host(workspace_root, &servers, "the story's\n", &tree)?;
        let (relay_port, vault_port) = (free_port()?, free_port()?);
        for (server, edits) in [
            (RELAY, [("KOTTON_RELAY_BIND", format!("127.0.0.1:{relay_port}")), ("KOTTON_RELAY_STUN_BIND", format!("127.0.0.1:{relay_port}"))].to_vec()),
            (VAULT, [("KOTTON_PEER_LISTEN_PORT", vault_port.to_string())].to_vec()),
        ] {
            let file = settings.join(server.env());
            crate::release::copy(&tree.join(server.name).join(server.env()), &file)?;
            edit_env(&file, &edits)?;
        }
        let uid = service_uid();
        let out = StandInSystem::new(&scratch.join("system"), 0, uid)?
            .command("/bin/sh")
            .arg(tree.join("install.sh"))
            .env("KOTTON_ROOT", &root)
            .env("KOTTON_PUBLIC_ADDR", "127.0.0.1")
            .env("KOTTON_OPERATOR_KEY_RELAY", &keys[0])
            .env("KOTTON_OPERATOR_KEY_VAULT", &keys[1])
            .env("TMPDIR", scratch)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("cannot run the host's install.sh: {e}"))?;
        if !out.status.success() {
            return Err(format!("the host's install.sh failed\n{}", said(&out)));
        }
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        let line = host_line(&text)?.iter().map(|(_, l)| *l).collect::<Vec<_>>().join(" ");
        // Where the unit's `StateDirectory=` and `RuntimeDirectory=` are, under the root.
        let (relay_state, vault_state) = (root.join("var/lib/kotton-relay"), root.join("var/lib/kotton-vault"));
        edit_env(&settings.join(RELAY.env()), &[("KOTTON_RELAY_STATE_DIR", relay_state.display().to_string())])?;
        edit_env(
            &settings.join(VAULT.env()),
            &[
                ("KOTTON_BASE_DIR", vault_state.display().to_string()),
                ("XDG_RUNTIME_DIR", root.join("run").display().to_string()),
            ],
        )?;
        Ok((Self { root, uid, relay_port, running: Vec::new() }, line))
    }

    fn log_of(&self, server: &Server) -> PathBuf {
        self.root.join(format!("{}.log", server.name))
    }

    fn logs(&self) -> String {
        format!("{}\n{}", tail(&self.log_of(&RELAY)), tail(&self.log_of(&VAULT)))
    }

    /// Start both from their installed settings, as the units would.
    fn starts(&mut self, guard: &mut Guard) -> Result<(), String> {
        for dir in ["var/lib/kotton-relay", "var/lib/kotton-vault", "run"] {
            service_dir(&self.root.join(dir), self.uid)?;
        }
        self.running.push(guard.starts(installed_command(&self.root, &RELAY, &self.log_of(&RELAY), self.uid)?)?);
        health(self.relay_port).map_err(|e| format!("{e}\n{}", self.logs()))?;
        // Under a long temporary directory the vault's door is outside the root, as a device's is.
        let door = door(&self.root.join("etc/kotton").join(VAULT.env()))?;
        if let Some(outside) = kotton_common::paths::daemon_socket_fallback_dir(&door) {
            guard.removes(outside)?;
        }
        self.running.push(guard.starts(installed_command(&self.root, &VAULT, &self.log_of(&VAULT), self.uid)?)?);
        let log = self.log_of(&VAULT);
        if !until(|| std::fs::read_to_string(&log).is_ok_and(|t| t.contains("vault serving"))) {
            return Err(format!("the vault did not say it was serving\n{}", self.logs()));
        }
        Ok(())
    }

    fn stops(&mut self, guard: &mut Guard) -> Result<(), String> {
        self.running.drain(..).rev().try_for_each(|child| guard.stops(child))
    }

    /// The host's state read whole — every file under its root but the installed programs — and
    /// none of it is content or a name of `files`, or the folder's. How many bytes were read.
    fn holds_nothing_readable(&self, files: &Files) -> Result<usize, String> {
        let needles = needles(files);
        let mut read = 0;
        for (path, bytes) in files_under(&self.root)?.into_iter().filter(|(p, _)| !p.starts_with("usr/")) {
            read += bytes.len();
            for (what, bytes) in [("its name", path.as_bytes()), ("it", &bytes[..])] {
                if let Some(found) = finds(&needles, bytes) {
                    return Err(format!("the host's {path}: {what} holds {:?}, which is the person's", String::from_utf8_lossy(found)));
                }
            }
        }
        Ok(read)
    }
}

/// The length every needle is cut to; each name of the story's is at least this long.
const NEEDLE: usize = 12;

/// What must not be readable on the host: the start of every name, and all of every content in
/// pieces, so any run of twice [`NEEDLE`] bytes of a file holds one whole.
fn needles(files: &Files) -> HashSet<Vec<u8>> {
    let names = files.keys().flat_map(|p| p.split('/')).chain([FOLDER]).map(|n| n.as_bytes()[..NEEDLE].to_vec());
    names.chain(files.values().flat_map(|b| b.chunks_exact(NEEDLE).map(<[u8]>::to_vec))).collect()
}

fn finds<'a>(needles: &HashSet<Vec<u8>>, bytes: &'a [u8]) -> Option<&'a [u8]> {
    bytes.windows(NEEDLE).find(|w| needles.contains(*w))
}

/// Every file under `dir`, by its path there.
fn files_under(dir: &Path) -> Result<Files, String> {
    let mut files = Files::new();
    let mut dirs = vec![dir.to_path_buf()];
    while let Some(d) = dirs.pop() {
        for entry in std::fs::read_dir(&d).map_err(|e| format!("{}: {e}", d.display()))? {
            let path = entry.map_err(|e| e.to_string())?.path();
            let kind = std::fs::symlink_metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?.file_type();
            if kind.is_dir() {
                dirs.push(path);
            } else if kind.is_file() {
                let name = path.strip_prefix(dir).map_err(|e| e.to_string())?.display().to_string();
                files.insert(name, std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?);
            }
        }
    }
    Ok(files)
}

fn write_all(dir: &Path, files: &Files) -> Result<(), String> {
    for (name, bytes) in files {
        let path = dir.join(name);
        let parent = path.parent().unwrap_or(dir);
        std::fs::create_dir_all(parent).and_then(|()| std::fs::write(&path, bytes)).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(())
}

/// Text, bytes no compression shortens and so none hides, a file of nothing, and a nested one.
fn the_folder() -> Files {
    let mut x = 0x9e37_79b9_7f4a_7c15_u64;
    let binary = std::iter::repeat_with(|| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x >> 32) as u8
    });
    Files::from([
        (TEXT.into(), b"the tide goes out, the tide comes in\nand I was never any good at the third line\n".to_vec()),
        (BINARY.into(), binary.take(300_000).collect()),
        (EMPTY.into(), Vec::new()),
        (NESTED.into(), b"second chorus, in pencil, crossed out twice\n".to_vec()),
    ])
}

/// Whether `done` became so within [`PATIENCE`].
fn until(mut done: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + PATIENCE;
    while !done() {
        if Instant::now() > deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    true
}

/// The last lines of a log, headed by its name.
fn tail(log: &Path) -> String {
    let text = std::fs::read_to_string(log).unwrap_or_default();
    let lines: Vec<&str> = text.lines().collect();
    format!("--- {}, its last lines ---\n{}", log.display(), lines[lines.len().saturating_sub(20)..].join("\n"))
}

/// The twenty-four words a card shows, on a line of their own.
fn words_on(card: &str) -> Option<String> {
    card.lines().map(str::trim).find(|l| l.split_whitespace().count() == 24).map(str::to_string)
}

/// The code in the line `device add` prints for `person`: `kotton id join <name> <code>`.
fn code_in(line: &str, person: &str) -> Option<String> {
    match line.split_whitespace().collect::<Vec<_>>().as_slice() {
        [.., "kotton", "id", "join", name, code] if *name == person => Some((*code).to_string()),
        _ => None,
    }
}

/// The six digits a joining device shows, `NNN NNN` on a line of their own.
fn digits_in(line: &str) -> Option<String> {
    let three = |s: &str| s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit());
    match line.split_whitespace().collect::<Vec<_>>().as_slice() {
        [a, b] if three(a) && three(b) => Some(format!("{a}{b}")),
        _ => None,
    }
}

/// The value `mint host` printed for `var`.
fn key_in(printed: &str, var: &str) -> Result<String, String> {
    let at = format!("{var}=");
    printed
        .split_whitespace()
        .find_map(|w| w.strip_prefix(&at))
        .map(str::to_string)
        .ok_or(format!("`kotton mint host` printed no {var}\n{printed}"))
}

/// `cargo xtask story-window <file> [<line> | --joining]`: Kotton's window, stood in for. A
/// `kuserd` starts it and speaks to it over its standard input and output. It answers the welcome
/// with a person, asks for the recovery words now, and writes the words it is shown to `file` as a
/// hand would to paper. Given a host's line, it answers the welcome as somebody who has an
/// identity already, with the words `file` holds, that line and a passphrase, and once it is told
/// they are back it writes what it was told beside `file`. With `--joining` it leaves the welcome
/// up.
///
/// It answers the cards about a drive as [`answer_to_the_card`] says, strikes Enter at a window
/// that is raised, leaves every other question up, and writes each question and card beside
/// `file`.
pub fn window(args: &[String]) {
    let (paper, line, joining) = match args {
        [paper] => (Path::new(paper), None, false),
        [paper, joining] if joining == JOINING => (Path::new(paper), None, true),
        [paper, line] => (Path::new(paper), Some(line), false),
        _ => {
            eprintln!("usage: cargo xtask story-window <file> [<line> | {JOINING}], which `cargo xtask story` runs");
            std::process::exit(2);
        }
    };
    let (mut from, mut to) = (std::io::stdin().lock(), std::io::stdout().lock());
    let mut say = |frame: FromCompositor| {
        let body = serde_json::to_vec(&frame).map_err(std::io::Error::other)?;
        to.write_all(&(body.len() as u32).to_le_bytes())?;
        to.write_all(&body)?;
        to.flush()
    };
    let mut asked = std::fs::File::create(paper.with_extension("asked")).ok();
    let mut len = [0; 4];
    while from.read_exact(&mut len).is_ok() {
        let mut body = vec![0; u32::from_le_bytes(len) as usize];
        // Read as a value and never as the request: `kuid` is the one acceptor of that type.
        let read = from.read_exact(&mut body).map_err(|e| e.to_string());
        let frame: Result<serde_json::Value, String> = read.and_then(|()| serde_json::from_slice(&body).map_err(|e| e.to_string()));
        let Ok(frame) = frame else { break };
        let (raised, card, to_front) = (&frame["PromptRaise"], &frame["DriveCardRaise"], &frame["SurfaceRestore"]);
        let prompt = &raised["prompt"];
        for shown in [prompt, &card["card"]].into_iter().filter(|shown| !shown.is_null()) {
            if let Some(asked) = &mut asked {
                let _ = writeln!(asked, "{}", without_the_words(shown));
            }
        }
        let answer = if prompt.get("Welcome").is_some() && joining {
            None
        } else if prompt.get("Welcome").is_some() && line.is_some() {
            Some(PromptAnswer::AnotherWay)
        } else if prompt.get("RecoverWords").is_some_and(|asked| asked["refused"].is_null()) {
            std::fs::read_to_string(paper).ok().map(|words| PromptAnswer::Words(SecretText::new(words)))
        } else if prompt == "HostWhere" {
            // This machine shares no link with the host, which is a process of its own.
            Some(PromptAnswer::Elsewhere)
        } else if prompt.get("HostLine").is_some_and(|asked| asked["refused"].is_null()) {
            line.cloned().map(PromptAnswer::Line)
        } else if prompt.get("NewPassphrase").is_some_and(|asked| asked["refused"].is_null())
            // Who joins at the terminal is asked for here before the join has sealed their keys.
            || prompt.get("Unlock").is_some_and(|asked| asked["refused"].is_null() || asked["refused"] == "Failed")
         {
            Some(PromptAnswer::Typed(SecretText::new(WINDOW_PASSPHRASE)))
        } else if prompt.get("Recovered").is_some() {
            std::fs::write(paper.with_extension("back"), prompt.to_string()).ok().map(|()| PromptAnswer::Seen)
        } else if prompt.get("Welcome").is_some() {
            Some(PromptAnswer::NewIdentity { name: AT_THE_WINDOW.into(), passphrase: SecretText::new(WINDOW_PASSPHRASE) })
        } else if prompt == "RecoveryOffer" {
            Some(PromptAnswer::Now)
        } else if prompt == "HomeNetwork" {
            Some(PromptAnswer::Yes)
        } else if prompt.get("HostReady").is_some() {
            Some(PromptAnswer::Seen)
        } else {
            let words = prompt["RecoveryWords"]["words"].as_str();
            words.filter(|words| std::fs::write(paper, words).is_ok()).map(|_| PromptAnswer::Seen)
        };
        let answered = raised["id"].as_u64().zip(answer).map(|(id, answer)| CompositorEvent::PromptAnswered { id, answer: Some(answer) });
        let chosen = card["id"].as_u64().map(|id| CompositorEvent::DriveCardAnswered { id, answer: answer_to_the_card(&card["card"]) });
        let struck = serde_json::from_value(to_front["handle"].clone()).ok().map(|handle| CompositorEvent::SurfaceInputEvent {
            handle,
            event: InputEventPayload::Key { key: "Enter".into(), pressed: true, shift: false, ctrl: false, alt: false },
        });
        let told = say(FromCompositor::Response(KuidResponse::SurfaceOk))
            .and_then(|()| answered.into_iter().chain(chosen).chain(struck).try_for_each(|event| say(FromCompositor::Event(event))));
        if told.is_err() {
            break;
        }
    }
}

/// What the person at [`window`] does on a card about a drive: a new one they name [`DRIVE`] and
/// have this computer keep; one that waits they add, to keep all of it; one that is added they
/// eject.
fn answer_to_the_card(card: &serde_json::Value) -> DriveCardAnswer {
    let this_computer = |keepers: &Vec<serde_json::Value>| keepers.iter().any(|keeper| keeper == "ThisComputer");
    if card["New"]["refused"].is_null() && card["New"]["keepers"].as_array().is_some_and(this_computer) {
        DriveCardAnswer::NamedFor { name: SecretText::new(DRIVE), keeper: DriveKeeper::ThisComputer }
    } else if card.get("Add").is_some() {
        DriveCardAnswer::Add(DriveHolds::All)
    } else if card["Shared"]["can_eject"] == true {
        DriveCardAnswer::Eject
    } else {
        DriveCardAnswer::Closed
    }
}

/// A question as it is kept in a record of them: one that holds the person's words, by its name
/// alone.
fn without_the_words(asked: &serde_json::Value) -> serde_json::Value {
    match ["RecoveryWords", "RecoverWords"].into_iter().find(|name| asked.get(name).is_some()) {
        Some(name) => name.into(),
        None => asked.clone(),
    }
}

/// The one name `kotton id list` shows.
fn listed_name(list: &str) -> Option<String> {
    let mut names = list.lines().filter_map(|l| l.trim().trim_start_matches('*').split_whitespace().next());
    names.next().filter(|_| names.next().is_none()).map(str::to_string)
}

/// The window's path: a person made at the window, a folder kept at a host of theirs, the
/// machine lost, and everything back from the words and the line on one that held nothing.
fn walk_the_window(
    guard: &mut Guard,
    workspace_root: &Path,
    programs: &Programs,
    scratch: &Path,
    begins: &mut impl FnMut(&str),
) -> Result<(), String> {
    begins("step 9: a person is made at the window, keeps a folder, and enrols a host of their own");
    println!("story:   stood in for: Kotton's window, which another repository draws; what stands in types a name and a passphrase, and copies down the words it is shown");
    let made = Machine::with_a_window(guard, programs, scratch, "window", Sits::New, false)?;
    let words = made.shown_words()?;
    let list = made.runs(&["id", "list"], &[])?;
    let id = listed_name(&list).ok_or(format!("`kotton id list` lists no one person\n{list}"))?;
    made.runs(&["id", "use", &id], &[])?;
    made.runs(&["id", "unlock", &id], &[WINDOW_PASSPHRASE])?;
    let files = the_folder();
    let folder = made.home.join(FOLDER);
    write_all(&folder, &files)?;
    made.runs(&["keep", &folder.display().to_string()], &[])?;
    let printed = made.runs(&["mint", "host"], &[])?;
    let keys = [key_in(&printed, "KOTTON_OPERATOR_KEY_RELAY")?, key_in(&printed, "KOTTON_OPERATOR_KEY_VAULT")?];
    let theirs = scratch.join("window-host");
    std::fs::create_dir(&theirs).map_err(|e| format!("cannot make {}: {e}", theirs.display()))?;
    let (mut host, line) = Host::installed(workspace_root, programs, &theirs, &keys)?;
    host.starts(guard)?;
    let with_host = |host: &Host, e: String| format!("{e}\n{}", host.logs());
    let enrolled: Vec<&str> = std::iter::once("enrol").chain(line.split_whitespace()).collect();
    made.runs(&enrolled, &[]).map_err(|e| with_host(&host, e))?;
    made.runs(&["sync"], &[]).map_err(|e| with_host(&host, e))?;

    begins("step 10: that machine is lost, and at the window of one that held nothing the words and the host's line alone bring back every file");
    made.lost(guard)?;
    let vaults = line.split_whitespace().last().unwrap_or_default();
    let back = Sits::Back { words: &words, line: vaults };
    let clean = Machine::with_a_window(guard, programs, scratch, "window-again", back, false)?;
    clean.is_back().map_err(|e| with_host(&host, e))?;
    clean.runs(&["id", "use", &id], &[])?;
    clean.runs(&["id", "unlock", &id], &[WINDOW_PASSPHRASE])?;
    clean.holds(&files).map_err(|e| with_host(&host, e))?;
    clean.lost(guard)?;
    host.stops(guard)
}

/// The command lines of what runs from under `scratch`, and of the windows kept there: each
/// program of this leg's machines among them, and nothing of another run.
fn run_from(scratch: &Path) -> Result<Vec<String>, String> {
    let out = Command::new("ps").args(["-A", "-ww", "-o", "args="]).output().map_err(|e| format!("cannot run ps: {e}"))?;
    let under = scratch.display().to_string();
    let window = format!("story-window {under}");
    let ours = |line: &&str| line.starts_with(&under) || line.contains(&window);
    Ok(String::from_utf8_lossy(&out.stdout).lines().filter(ours).map(str::to_string).collect())
}

/// That the host at home runs, and no program named for a relay does.
fn no_relay_runs(scratch: &Path) -> Result<(), String> {
    let runs = run_from(scratch)?;
    // The listing sees what a daemon of the story started, or it would show no relay either.
    if !runs.iter().any(|line| line.contains("kvaultd")) {
        return Err(format!("the host at home is not among what runs:\n  {}", runs.join("\n  ")));
    }
    match runs.iter().find(|line| line.contains("relay")) {
        Some(relay) => Err(format!("a relay runs, and this leg has none: {relay}")),
        None => Ok(()),
    }
}

/// The leg home: a drive made at a window on a host this computer runs, added on a second machine,
/// ejected and added again there, and back, once that machine is lost, on one that held nothing.
fn walk_home(guard: &mut Guard, programs: &Programs, scratch: &Path, begins: &mut impl FnMut(&str)) -> Result<(), String> {
    if cfg!(target_os = "macos") {
        println!("story: a Mac keeps no host yet, so the leg home is not walked here");
        return Ok(());
    }
    begins("step 11: at a window a person makes a shared drive, which a host on that machine keeps");
    println!("story:   stood in for: a home network. Every machine here is this one computer, so the host listens on this computer alone and no network is asked for anything");
    println!("story:   stood in for: the desk, which does not start, so no card is raised over it; the app whose press asks for each card, which is the test suite's");
    let keeper = Machine::with_a_window(guard, programs, scratch, "home", Sits::New, true)?;
    let words = keeper.shown_words()?;
    let list = keeper.runs(&["id", "list"], &[])?;
    let id = listed_name(&list).ok_or(format!("`kotton id list` lists no one person\n{list}"))?;
    keeper.runs(&["id", "use", &id], &[])?;
    keeper.runs(&["id", "unlock", &id], &[WINDOW_PASSPHRASE])?;
    keeper.opens(programs, "sh.kotton.story-makes", &["new-drive="])?;
    keeper.presses("sh.kotton.story-makes")?;
    let ready = keeper.is_shown("HostReady", 1)?;
    let line = ready["line"].as_str().ok_or(format!("the host is ready and has no line: {ready}"))?;
    InstanceLine::vault(line).map_err(|e| format!("the host's line names nowhere to reach it: {e}: {line}"))?;
    // All the person was shown from the welcome on, but that there is no desk: no code, no digits,
    // and nothing about their network.
    let asked: Vec<_> = keeper.asked().into_iter().filter(|asked| asked != "NoDesk").collect();
    let kinds: Vec<&str> = asked.iter().filter_map(|asked| asked.as_str().or_else(|| asked.as_object()?.keys().next().map(String::as_str))).collect();
    if kinds != ["Welcome", "RecoveryOffer", "RecoveryWords", "New", "Working", "HostReady"] {
        return Err(format!("the window was shown something else than the cards of a new drive\n{}", keeper.was_asked()));
    }
    println!("story:   the window was shown, in order: {}", kinds.join(", "));
    no_relay_runs(scratch)?;

    let mut files = the_folder();
    let folder = keeper.home.join(FOLDER);
    write_all(&folder, &files)?;
    let folder_arg = folder.display().to_string();
    let mut packs = keeper.sends(&["keep", &folder_arg])?;
    keeper.holds(&files)?;

    begins("step 12: a second machine joins at a terminal, is told that the drive waits, adds it, and a change made on each reaches the other");
    let second = Machine::with_a_window(guard, programs, scratch, "home-second", Sits::Joining, true)?;
    let mut add = keeper.types(&["device", "add"]);
    let code = add.shows("a code for the new device", |line| code_in(line, &id))?;
    let mut join = second.types(&["id", "join", &id, &code]);
    join.answers(WINDOW_PASSPHRASE)?;
    join.answers(WINDOW_PASSPHRASE)?;
    let digits = join.shows("six digits", digits_in)?;
    join.answers("y")?;
    add.answers(&digits)?;
    join.succeeds().map_err(|e| format!("{e}\n{}", second.log()))?;
    add.succeeds().map_err(|e| format!("{e}\n{}", keeper.log()))?;
    second.runs(&["sync"], &[])?;
    second.comes_to_hold(&packs, false)?;
    second.opens(programs, "sh.kotton.story-adds", &[&format!("add={DRIVE}")])?;
    second.presses("sh.kotton.story-adds")?;
    println!("story:   {}", second.is_told_it_waits(1, false)?);
    second.comes_to_hold(&packs, true)?;
    second.holds(&files)?;

    let written = Files::from([(FROM_SECOND.to_string(), b"a third line, at last, typed on the other device\n".to_vec())]);
    write_all(&second.home, &written)?;
    let from = format!("host:{}", second.home.join(FROM_SECOND).display());
    // Written over next: its packs then hold nothing of the drive's files as they are, and a device
    // that adds the drive has no use for them. Every other pack counted holds only what stays, so
    // the folder is not kept again here: that writes the record of it over too.
    let written_over = second.sends(&["cp", &from, &format!("/{FOLDER}/{FROM_SECOND}")])?;
    files.extend(written);
    keeper.runs(&["sync"], &[])?;
    keeper.holds(&files)?;
    let changed = Files::from([(FROM_SECOND.to_string(), b"a third line, and this one is the line I kept\n".to_vec())]);
    write_all(&keeper.home, &changed)?;
    let from = format!("host:{}", keeper.home.join(FROM_SECOND).display());
    packs.extend(keeper.sends(&["cp", &from, &format!("/{FOLDER}/{FROM_SECOND}")])?);
    let ever = &packs | &written_over;
    files.extend(changed);
    second.runs(&["sync"], &[])?;
    second.holds(&files)?;
    no_relay_runs(scratch)?;

    begins("step 13: the second machine ejects the drive and holds none of its files, and adds it again and holds them");
    second.opens(programs, "sh.kotton.story-ejects", &[&format!("in={DRIVE}"), "settings="])?;
    second.presses("sh.kotton.story-ejects")?;
    second.is_shown("Shared", 1)?;
    second.runs(&["sync"], &[])?;
    second.comes_to_hold(&ever, false)?;
    second.presses("sh.kotton.story-adds")?;
    second.is_told_it_waits(2, false)?;
    second.comes_to_hold(&packs, true)?;
    second.holds(&files)?;

    begins("step 14: the second machine is lost, and at the window of one that held nothing, somewhere else, the words and the host's line bring the drive back");
    second.was_asked_about_no_network()?;
    second.lost(guard)?;
    let clean = Machine::with_a_window(guard, programs, scratch, "home-again", Sits::Back { words: &words, line }, true)?;
    clean.is_back().map_err(|e| format!("{e}\n{}", keeper.log()))?;
    clean.runs(&["id", "use", &id], &[])?;
    clean.runs(&["id", "unlock", &id], &[WINDOW_PASSPHRASE])?;
    clean.comes_to_hold(&ever, false)?;
    clean.opens(programs, "sh.kotton.story-adds", &[&format!("add={DRIVE}")])?;
    clean.presses("sh.kotton.story-adds")?;
    clean.is_told_it_waits(1, true)?;
    clean.comes_to_hold(&packs, true)?;
    clean.holds(&files)?;
    if !clean.asked().iter().any(|asked| asked == "HostWhere") {
        return Err(format!("the window was not asked where the person is\n{}", clean.was_asked()));
    }
    no_relay_runs(scratch)?;
    clean.was_asked_about_no_network()?;
    keeper.was_asked_about_no_network()?;
    clean.lost(guard)?;
    keeper.lost(guard)?;
    let mut left = Ok(Vec::new());
    match until(|| {
        left = run_from(scratch);
        left.as_ref().is_ok_and(Vec::is_empty)
    }) {
        true => Ok(()),
        false => Err(format!("waited for every process of this leg to end, and these run:\n  {}", left?.join("\n  "))),
    }
}

fn walk(workspace_root: &Path, programs: &Programs, step: &mut String) -> Result<(), String> {
    let mut guard = Guard::new()?;
    let guard = &mut guard;
    let scratch = std::env::temp_dir().join(format!("kotton-story-{}", std::process::id()));
    // Made first: one that is there already is another's, and is not removed.
    std::fs::create_dir(&scratch).map_err(|e| format!("cannot make {}: {e}", scratch.display()))?;
    if let Err(e) = guard.removes(&scratch) {
        let _ = std::fs::remove_dir(&scratch);
        return Err(e);
    }
    let mut begins = |what: &str| {
        *step = what.to_string();
        println!("story: {what}");
    };
    println!("story: one machine, a home for each of the story's under {}", scratch.display());

    begins("step 1: an identity is made, and its recovery words, twice");
    let first = Machine::new(guard, programs, &scratch, "first")?;
    first.runs(&["id", "create", PERSON], &[""])?;
    let mut sets = Vec::new();
    for _ in 0..2 {
        let card = first.runs(&["id", "add-recovery", PERSON], &[])?;
        sets.push(words_on(&card).ok_or(format!("`kotton id add-recovery` printed no twenty-four words\n{card}"))?);
    }
    if sets[0] == sets[1] {
        return Err("both sets of recovery words are the same words".into());
    }

    begins("step 2: a folder is kept: a text file, a binary file, an empty file and a nested one");
    let mut files = the_folder();
    let folder = first.home.join(FOLDER);
    write_all(&folder, &files)?;
    let folder_arg = folder.display().to_string();
    first.runs(&["keep", &folder_arg], &[])?;
    first.holds(&files)?;

    begins("step 3: a host is minted, installed and enrolled, and the folder syncs to it");
    println!("story:   stood in for: systemd, which is not asked to start the host's two; the user database, which gains no user; the download");
    let printed = first.runs(&["mint", "host"], &[])?;
    let keys = [key_in(&printed, "KOTTON_OPERATOR_KEY_RELAY")?, key_in(&printed, "KOTTON_OPERATOR_KEY_VAULT")?];
    let (mut host, line) = Host::installed(workspace_root, programs, &scratch, &keys)?;
    host.starts(guard)?;
    let with_host = |host: &Host, e: String| format!("{e}\n{}", host.logs());
    let enrolled: Vec<&str> = std::iter::once("enrol").chain(line.split_whitespace()).collect();
    // Before it is enrolled: the sync helper starts then, and may send the folder ahead of `sync`.
    let before = host.holds_nothing_readable(&files)?;
    first.runs(&enrolled, &[]).map_err(|e| with_host(&host, e))?;
    first.runs(&["sync"], &[]).map_err(|e| with_host(&host, e))?;

    begins("step 4: the host's state, read whole, holds no content and no name of the person's");
    let read = host.holds_nothing_readable(&files)?;
    // A host that was sent nothing would hold nothing readable too.
    let sent: usize = files.values().map(Vec::len).sum();
    if read < before + sent {
        return Err(format!("the host's state was {before} bytes before it was enrolled and is {read} after the sync, and the folder is {sent}: it was not sent"));
    }
    println!("story:   {read} bytes read, {before} of them there before it was enrolled");

    begins("step 5: a second device joins, and a change made on each reaches the other");
    let second = Machine::new(guard, programs, &scratch, "second")?;
    let mut add = first.types(&["device", "add"]);
    let code = add.shows("a code for the new device", |line| code_in(line, PERSON))?;
    let mut join = second.types(&["id", "join", PERSON, &code]);
    join.answers("")?;
    let digits = join.shows("six digits", digits_in)?;
    join.answers("y")?;
    add.answers(&digits)?;
    join.succeeds().map_err(|e| format!("{e}\n{}", second.log()))?;
    add.succeeds().map_err(|e| format!("{e}\n{}", first.log()))?;
    second.runs(&["sync"], &[])?;
    second.holds(&files)?;

    let written = Files::from([(FROM_SECOND.to_string(), b"a third line, at last, typed on the other device\n".to_vec())]);
    write_all(&second.home, &written)?;
    let from = format!("host:{}", second.home.join(FROM_SECOND).display());
    second.runs(&["cp", &from, &format!("/{FOLDER}/{FROM_SECOND}")], &[])?;
    second.runs(&["sync"], &[])?;
    files.extend(written);
    first.runs(&["sync"], &[])?;
    first.holds(&files)?;

    let changed = Files::from([(TEXT.to_string(), b"the tide goes out, the tide comes in\nand this one is the line I kept\n".to_vec())]);
    write_all(&folder, &changed)?;
    first.runs(&["keep", &folder_arg], &[])?;
    first.runs(&["sync"], &[])?;
    files.extend(changed);
    second.runs(&["sync"], &[])?;
    second.holds(&files)?;

    begins("step 6: the first device is lost; the second recovers with set 1 of the words, makes set 3, and a change made there syncs");
    first.lost(guard)?;
    // The host as the first loss left it, copied at rest.
    host.stops(guard)?;
    let at_first_loss = (scratch.join("host-at-the-first-loss"), files.clone());
    copy_whole(&host.root, &at_first_loss.0)?;
    host.starts(guard)?;
    let vaults = line.split_whitespace().last().unwrap_or_default();
    InstanceLine::vault(vaults).map_err(|e| format!("the host's line ends on no vault's: {e}: {vaults}"))?;
    second.runs(&["id", "recover"], &[&sets[0], vaults, "", KEEP_ALL]).map_err(|e| with_host(&host, e))?;
    second.holds(&files)?;
    let card = second.runs(&["id", "add-recovery", PERSON], &[]).map_err(|e| with_host(&host, e))?;
    sets.push(words_on(&card).ok_or(format!("`kotton id add-recovery` printed no twenty-four words\n{card}"))?);
    if sets[..2].contains(&sets[2]) {
        return Err("the words made after the recovery are words made before it".into());
    }
    let written = Files::from([(AFTER_THE_LOSS.to_string(), b"a bridge, written on the device that was left\n".to_vec())]);
    write_all(&second.home, &written)?;
    let from = format!("host:{}", second.home.join(AFTER_THE_LOSS).display());
    second.runs(&["cp", &from, &format!("/{FOLDER}/{AFTER_THE_LOSS}")], &[])?;
    second.runs(&["sync"], &[]).map_err(|e| with_host(&host, e))?;
    files.extend(written);
    second.holds(&files)?;

    begins("step 7: the second device is lost too, processes and homes");
    second.lost(guard)?;
    host.stops(guard)?;
    // At rest, with all that was written since step 4 and what it wrote as it stopped.
    host.holds_nothing_readable(&files)?;
    // The host as the last loss left it.
    let at_last_loss = (scratch.join("host-at-the-last-loss"), files);
    copy_whole(&host.root, &at_last_loss.0)?;

    for (set, lost, (at_loss, files), name) in [
        (1, "first", &at_first_loss, "third"),
        (2, "first", &at_first_loss, "fourth"),
        (1, "last", &at_last_loss, "fifth"),
        (3, "last", &at_last_loss, "sixth"),
    ] {
        let words = &sets[set - 1];
        begins(&format!("step 8: from the {lost} loss, on a machine that held nothing, set {set} of the words alone brings back every file"));
        std::fs::remove_dir_all(&host.root).map_err(|e| e.to_string())?;
        copy_whole(at_loss, &host.root)?;
        host.starts(guard)?;
        let clean = Machine::new(guard, programs, &scratch, name)?;
        clean.runs(&["id", "recover"], &[words, vaults, "", KEEP_ALL]).map_err(|e| with_host(&host, e))?;
        clean.holds(files).map_err(|e| with_host(&host, e))?;
        clean.lost(guard)?;
        host.stops(guard)?;
    }
    walk_the_window(guard, workspace_root, programs, &scratch, &mut begins)?;
    walk_home(guard, programs, &scratch, &mut begins)
}

/// Copy `from` to `to`, owners and modes kept.
fn copy_whole(from: &Path, to: &Path) -> Result<(), String> {
    let out = Command::new("cp").arg("-pR").arg(from).arg(to).output().map_err(|e| format!("cannot run cp: {e}"))?;
    if !out.status.success() {
        return Err(format!("cannot copy {} to {}\n{}", from.display(), to.display(), said(&out)));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// **What is searched for is found where it is**: a piece of a file's bytes from the middle
    /// of it, a name, and the folder's own; and other bytes are not.
    #[test]
    fn a_name_or_a_piece_of_a_file_is_found_where_it_rests() {
        let files = the_folder();
        let needles = needles(&files);
        let binary = &files[BINARY];
        assert!(finds(&needles, &[&b"\0\0\0"[..], &binary[100_001..100_025], b"\0"].concat()).is_some());
        for name in [TEXT, BINARY, EMPTY, "drafts-in-pencil", "second-chorus.txt", FOLDER] {
            assert!(finds(&needles, format!("row:{name};").as_bytes()).is_some(), "{name}");
        }
        assert!(finds(&needles, &[0; 4096]).is_none());
    }

    /// **The person at the window has this computer keep a new drive, adds one that waits and
    /// ejects one that is added**, and closes a card that offers none of the three.
    #[test]
    fn each_card_about_a_drive_is_answered_as_the_leg_home_needs() {
        let answer = |card: &str| answer_to_the_card(&serde_json::from_str(card).unwrap());
        let keeps = DriveCardAnswer::NamedFor { name: SecretText::new(DRIVE), keeper: DriveKeeper::ThisComputer };
        assert_eq!(answer(r#"{"New":{"refused":null,"keepers":["ThisComputer","OnlyThisComputer"]}}"#), keeps);
        assert_eq!(answer(r#"{"New":{"refused":null,"keepers":["OnlyThisComputer"]}}"#), DriveCardAnswer::Closed);
        assert_eq!(answer(r#"{"New":{"refused":"Failed","keepers":["ThisComputer"]}}"#), DriveCardAnswer::Closed);
        assert_eq!(answer(r#"{"Add":{"name":"Letters","kept_by":null}}"#), DriveCardAnswer::Add(DriveHolds::All));
        assert_eq!(answer(r#"{"Shared":{"name":"Letters","can_eject":true}}"#), DriveCardAnswer::Eject);
        assert_eq!(answer(r#"{"Shared":{"name":"Letters","can_eject":false}}"#), DriveCardAnswer::Closed);
    }

    /// **The record of what a window was shown holds no recovery words.**
    #[test]
    fn a_question_that_holds_the_words_is_kept_by_its_name_alone() {
        for name in ["RecoveryWords", "RecoverWords"] {
            assert_eq!(without_the_words(&serde_json::json!({ name: { "words": "abandon ability" } })), name);
        }
        let other = serde_json::json!({ "HostReady": { "line": "a line" } });
        assert_eq!(without_the_words(&other), other);
    }

    /// **The guard stops the groups it was told of and removes the directories, a process its
    /// daemon left behind among them**, and nothing it was told is gone.
    #[test]
    fn the_guard_leaves_no_process_and_no_directory() {
        let dir = tempfile::tempdir().unwrap();
        let scratch = dir.path().join("scratch");
        std::fs::create_dir(&scratch).unwrap();
        let mut guard = Guard::new().unwrap();
        guard.removes(&scratch).unwrap();
        // A leader that ends at once and leaves a child of its group running.
        let mut leaves = Command::new("/bin/sh");
        leaves.args(["-c", "sleep 300 & echo $! > \"$0\"", &scratch.join("pid").display().to_string()]);
        let mut leader = guard.starts(leaves).unwrap();
        leader.wait().unwrap();
        let left = std::fs::read_to_string(scratch.join("pid")).unwrap().trim().to_string();
        let runs = |pid: &str| {
            let state = Command::new("ps").args(["-o", "stat=", "-p", pid]).output().unwrap();
            let state = String::from_utf8_lossy(&state.stdout).trim().to_string();
            !state.is_empty() && !state.starts_with('Z')
        };
        assert!(runs(&left));
        drop(guard);
        assert!(!runs(&left), "the process left in the group is still running");
        assert!(!scratch.exists());
    }

    #[test]
    fn a_code_and_six_digits_are_read_off_the_terminal() {
        assert_eq!(code_in("  kotton id join alice abc-1\r", "alice").as_deref(), Some("abc-1"));
        assert_eq!(digits_in("   123 456\r").as_deref(), Some("123456"));
        assert_eq!(digits_in("1234 56"), None);
        assert_eq!(listed_name("  * u09b2\r\n").as_deref(), Some("u09b2"));
        assert_eq!(listed_name("    alice\n    bob\n"), None);
    }
}
