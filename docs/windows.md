# Kotton on Windows

What a person running Kotton on Windows x86_64 gets, what the gate holds of it on every
pull request, and what it does not. The protocol names Windows on x86_64 as a device at
`v0.1.0` and says each device platform is built and tested in the gate, so that what a
person runs is what the release was held to; this page says how far that is true today.
Windows on arm64 is not built and not promised.

## Building it

`cargo` builds the workspace on Windows as on Linux, through PowerShell. The
[`Justfile`](../Justfile) names what to install first:

- **OpenSSL**, which the encrypted record database links against: `scoop install openssl`,
  then set `OPENSSL_DIR` to where it landed, in a gitignored `.env` that `just` loads, or in
  the shell for a bare `cargo build`. `.cargo/config.toml` forbids a vendored copy
  (`OPENSSL_NO_VENDOR`); it does not know where yours is.
- **MSVC Build Tools**, from the Visual Studio Installer ("Desktop development with C++").

The toolchain is the one `rust-toolchain.toml` names; `rustup` installs it on the first
`cargo`. Kotton's data lives under `%LOCALAPPDATA%\Kotton`, and the daemon's socket is a named
pipe where Linux has a Unix domain socket (`core/ipc`).

## What every pull request holds on Windows

One job on a `windows-latest` runner, [`.github/workflows/windows.yml`](../.github/workflows/windows.yml),
runs on every pull request and is a required check on `main`; a pull request that changes text
alone ([`CONTRIBUTING.md`](../CONTRIBUTING.md), "Before you push") is skipped by rule, and the
check says so. After each merge to `main` it builds and saves its cache and runs no test: the
tests ran on the pull request, on the merged tree. It is a build, not a check: a
check stops before codegen and the link, and the link is where a Windows-only symbol, an
import library or the linker fails. The job:

- builds the workspace with warnings refused;
- compiles every test target in the workspace, the integration suite's, xtask's and the
  daemons' included, so each one is held to compile on Windows whether or not it runs there;
- runs every test of the library crates it names, which is the greater part of the tree;
- runs the daemons' own unit tests in-process, with no daemon started.

The run is declared same-machine, so every socket binds loopback and nothing advertises on
the network; no test raises the Windows firewall dialog. The workflow's header says what it
holds and why, by test rather than by crate; it is the authority, and this page does not
restate its list.

## How an app is confined

The daemon starts each app's runner inside an AppContainer with no capabilities, in a job
object, with an access entry for that container alone on each path the app's profile names. The
container is attached as the process is created, so the runner runs no instruction outside it.
**A runner that cannot be confined is not started**: the launch fails and says why, and there is
no setting that starts it otherwise. This holds the clause *never weaken capability
confinement*. `core/proc/src/provider/sandbox/windows.rs`'s module doc says what the container
holds and what it does not.

- **What a profile names:** the app's body to read, the folder its database is in to write,
  and for the desk each root tree it is handed. For an app that folder is `app_data\` under
  Kotton's data folder, one folder shared by every app, where each app's database sits beside
  the others, the desk's as an app's. The desk's body is read from `desk\` beside the daemon's own
  executable, which its profile names to read and not to write. A person's own files are on no profile: an app asks the
  daemon for each one, and the daemon checks the grant and answers from the store.
- **What a profile does not narrow.** On every system the runner's working directory is the
  daemon's, and its environment is the daemon's less `KOTTON_USER` and `KOTTON_USER_DID`, the
  two variables of Kotton's that say who the person is. The launch adds nothing to it, and
  takes nothing else out.
- **What a hard-stopped daemon leaves.** Its sandbox's container profiles and access entries
  are not yet cleared at the next start
  ([kotton#1130](https://github.com/kottonllc/kotton/issues/1130)).
- **The runner's own image is not on it.** The daemon opens the image as it creates the process
  and the runner loads only the system's libraries after, so a launch writes nothing on an
  installed program and does not need to be able to.
- **What a launch costs.** Creating the container, the job and the process, and removing them,
  takes about 15 ms with no folder granted. A folder grant writes an entry on every file beneath
  it, and removes it after: for 10,000 files, 0.7 to 1.1 s to grant and 0.7 to 0.9 s to revoke,
  measured on GitHub's Windows runner. So a launch names no folder of a person's files. The
  desk's root trees are the one folder grant that can be large, and a large one pays per file.
- **Every other process the daemon starts** goes through `kotton_proc::spawn_serialised`, so none
  is created in the moment a runner's pipes can be inherited. `cargo xtask spawn-check` holds it.

The Windows job holds this with the daemon's own launch code, the real runner and a component
built from Rust (`core/app/tests/windows_launch.rs`): the app reads a file it was granted byte
for byte, and is refused one outside its grant. The files in that test are answered by the test
and not by a person's store; the store's half is the suite's, on Linux.

**What still needs a run on a person's own PC**, as an ordinary user and not an administrator,
which GitHub's runner is:

- a launch by a standard user;
- a launch with Kotton installed where that user cannot write;
- the whole `guest_files` case, with files kept by `kotton keep` and read from the store.

## What it does not hold

- **The integration suite** (`tests/`), which starts the daemons and the relay as processes,
  is compiled on Windows and not run there: the check `suite` runs every module of it on Linux
  on every pull request, and `just test` runs it on a contributor's machine. The relay
  itself is a workspace of its own, released for Linux alone, and is not built on Windows;
  `cargo xtask windows-check`, a grep for Unix-only calls that runs in `just lint`, is what
  still reads it, and says so in its module doc.
- **xtask's tests**, the gate's own tooling, written for Linux; `lint.yml` runs them on
  Linux, in `just lint`; Windows compiles them and does not run them.
- **kvaultd's integration tests**: three install the built vault and drive it with a shell and
  Linux tools, and one compares its settings reader with systemd's.
- **A release archive.** The release workflow produces no Windows archive today; the
  PowerShell installer kotton-dist will ship has nothing to install until it does
  (kotton #59). A Windows build of the tree has been run by hand and is not a release.
- **The window.** On Windows the daemon starts one, as [`window.md`](window.md) says, where
  `kuid.exe` and the desk are beside `kuserd.exe`. This repository ships neither: the desktop
  is built elsewhere, nothing here builds it on any platform, and no gate here exercises it.
- **That a daemon-started runner is in the container, seen from inside.** No test on the job
  shows it; today it rests on the single start path and the refusal case.
- **The kill of a long-lived runner over its frame cap, what the daemon does in place of a frame
  over its own, the caps on what a one-op runner writes, and dropping a one-op launch midway.** On Windows none has a test of its own.

A thing not held here is a thing a pull request can break without a check going red. When
one of these moves into the gate, this page and the workflow's header move with it.
