// SPDX-License-Identifier: AGPL-3.0-or-later
//! What a confined child is *granted*, said once and without a platform in it.
//!
//! `DEC-0074` rules that a process running a stranger's file is a guest and is
//! confined like one, and names `core/proc` as where that lives. This module is
//! the vocabulary; [`provider::sandbox`](crate::provider::sandbox) is the
//! enforcement, one implementation per operating system.
//!
//! # Two callers, and the profile is not shaped around either
//!
//! `kinferd` parses a weights file a stranger wrote. `kotton-runner` executes
//! WASM a third party shipped, on every launch of every app. `DEC-0074` §1 is
//! explicit that *a profile written after a choice describes that choice instead
//! of constraining it*, so nothing here is derived from what either process
//! happens to want. A [`Profile`] starts at [`Profile::nothing`] — no path, no
//! device, and no socket but a private pair — and a caller says what it adds, in
//! one line each, where a reader can count them.
//!
//! # There is no way to ask for the network
//!
//! Not a default, not a builder nobody calls: the type cannot express it. Both
//! of Kotton's confined processes are reached over a descriptor handed to them
//! at spawn and neither has any business with an address, and `Article VIII`
//! says no app reaches the network directly at all. A grant that cannot be
//! written is a grant no reviewer has to check for — the second design test in
//! `CLAUDE.md` applied to this file's own surface. If a confined process ever
//! genuinely needs an endpoint, that is a decision with a record, and the record
//! is what adds the constructor.
//!
//! # A sandbox is per-platform, and where there is none the answer is no
//!
//! [`confine`] returns [`SandboxError::Unsupported`] on an operating system it
//! has no sandbox to apply on, and `kinferd`'s caller refuses to spawn.
//! `DEC-0074` §1 accepts that cost in as many words: *where Kotton cannot
//! confine, it does not run a stranger's weights*. The alternative — spawning
//! unconfined and logging about it — is the shape that makes a sandbox
//! decorative.
//!
//! The runner's caller refuses too, on Linux and on Windows. On macOS, which has
//! no provider, it runs the app with wasmtime as the only layer, and that is a
//! stated concession rather than this module's policy: whether §1 reaches every
//! guest app there is undecided. This module answers the same way either way;
//! what a caller does with the answer is at the call site, where a reader can
//! see it.
//!
//! # On Windows the sandbox comes with the spawn
//!
//! There a sandbox is attached as the process is created, which a `Command`
//! cannot carry on stable Rust. So [`confine`] refuses on Windows, and
//! `spawn_confined`, which exists on Windows alone, creates the child confined
//! and returns it with its three pipes.

#[cfg(windows)]
use std::fs::File;
#[cfg(windows)]
use std::io;
#[cfg(windows)]
use std::os::windows::io::OwnedHandle;
#[cfg(windows)]
use std::path::Path;
use std::path::PathBuf;

/// What a confined process may do with one path.
///
/// Read implies neither write nor execute, and none of them implies the
/// network, which this vocabulary cannot say at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    /// Open for reading, and list it if it is a directory.
    Read,
    /// Read, and create, write, truncate and remove beneath it.
    Write,
    /// Read and execute — the image of the program itself, and the shared
    /// libraries its loader resolves on the way in.
    Execute,
    /// Read, write and drive a device node.
    ///
    /// Unused by either caller today and present deliberately: `DEC-0074` §3
    /// splits the inference runtime into a parse half with no device and an
    /// execute half that may hold the graphics one, and a profile that could
    /// not say "this half, not that one" would have to be widened later by
    /// whoever writes the split — which is the retrofit §1 forbids. Exercised
    /// by `provider::sandbox`'s tests against `/dev/null`.
    Device,
}

/// One path and what may be done beneath it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// The path granted. It must exist when [`confine`] is called — see
    /// [`SandboxError::NoSuchGrant`].
    pub path: PathBuf,
    /// What is permitted beneath it.
    pub reach: Reach,
}

/// Everything a confined child is allowed, and by omission everything it is not.
///
/// Built by addition from [`Profile::nothing`], so the reach of a spawn is the
/// list of lines at its call site and nothing else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    purpose: String,
    grants: Vec<Grant>,
}

impl Profile {
    /// The floor: no path, no device, and no socket but a private pair.
    ///
    /// On Linux that means `socket(2)`, `connect`, `bind`, `listen`, `accept`
    /// and the three `io_uring` calls return `EPERM`, and only
    /// `socketpair(AF_UNIX, …)` succeeds — each measured against the kernel in
    /// `core/proc/tests/sandbox.rs`. It is a list of the routes known to make
    /// an endpoint, not a proof that there are no others: `io_uring` was one
    /// nobody had listed until 2026-09-23 (`DEC-0074`).
    ///
    /// `purpose` names the confined process for diagnostics — it is not a
    /// policy key, and nothing reads it to decide anything.
    pub fn nothing(purpose: impl Into<String>) -> Self {
        Self {
            purpose: purpose.into(),
            grants: Vec::new(),
        }
    }

    /// The program the child is about to become.
    ///
    /// Confinement is applied between `fork` and `execve`, so without this the
    /// `execve` itself is the first thing denied. What else an image needs to
    /// start — a dynamic loader and the system libraries it resolves — is a
    /// platform fact and belongs to the platform's provider, not to this list.
    pub fn executing(self, exe: impl Into<PathBuf>) -> Self {
        self.granting(exe, Reach::Execute)
    }

    /// One path the child may read, and nothing outside it.
    pub fn reading(self, path: impl Into<PathBuf>) -> Self {
        self.granting(path, Reach::Read)
    }

    /// One path the child may read and write beneath.
    pub fn writing(self, path: impl Into<PathBuf>) -> Self {
        self.granting(path, Reach::Write)
    }

    /// One device node the child may open and drive.
    pub fn device(self, path: impl Into<PathBuf>) -> Self {
        self.granting(path, Reach::Device)
    }

    fn granting(mut self, path: impl Into<PathBuf>, reach: Reach) -> Self {
        self.grants.push(Grant {
            path: path.into(),
            reach,
        });
        self
    }

    /// What this profile is for, for a diagnostic.
    pub fn purpose(&self) -> &str {
        &self.purpose
    }

    /// Every grant, in the order the caller wrote it.
    pub fn grants(&self) -> &[Grant] {
        &self.grants
    }
}

/// Why a spawn was not confined — and therefore why it did not happen.
///
/// Every variant is a refusal. None of them is a reason to continue: a caller
/// that treats one as a warning has reinvented the unconfined spawn these
/// records exist to end.
#[derive(Debug)]
pub enum SandboxError {
    /// [`confine`] has no sandbox to apply on this operating system.
    ///
    /// `DEC-0074` §1: where Kotton cannot confine, it does not run a stranger's
    /// file. The remedy is a provider for the platform, not a flag.
    Unsupported {
        /// The purpose the refused profile named.
        purpose: String,
        /// The operating system, as `std::env::consts::OS` reports it.
        os: &'static str,
    },
    /// The platform has a provider, but this kernel will not enforce it.
    ///
    /// A kernel without Landlock, or a seccomp that will not load a filter, is
    /// the same answer as no provider at all — the process would run
    /// unconfined.
    Unavailable {
        /// The purpose the refused profile named.
        purpose: String,
        /// What the kernel said, in the provider's words.
        reason: String,
    },
    /// A grant named a path that does not exist.
    ///
    /// Confinement names an inode, so a grant on a path that is not there yet
    /// cannot be written without silently widening it to whichever ancestor
    /// *does* exist. The caller creates what it owns before it spawns; a
    /// missing path is its bug and says so here rather than surfacing later as
    /// a child that cannot open its own database.
    NoSuchGrant {
        /// The purpose the refused profile named.
        purpose: String,
        /// The path that was granted and is not there.
        path: PathBuf,
    },
    /// The kernel refused part of the profile.
    Refused {
        /// The purpose the refused profile named.
        purpose: String,
        /// Which step — creating the ruleset, adding a rule, loading a filter.
        step: &'static str,
        /// The errno the kernel returned.
        source: std::io::Error,
    },
}

impl std::fmt::Display for SandboxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsupported { purpose, os } => write!(
                f,
                "{purpose} cannot be confined on {os}: core/proc has no sandbox to apply to a command \
                 on this platform, and DEC-0074 §1 rules that where Kotton cannot confine it does not run a \
                 stranger's code"
            ),
            Self::Unavailable { purpose, reason } => write!(
                f,
                "{purpose} cannot be confined on this kernel: {reason}"
            ),
            Self::NoSuchGrant { purpose, path } => write!(
                f,
                "{purpose} was granted {}, which does not exist; a grant names an inode, so the \
                 caller creates what it owns before it spawns",
                path.display()
            ),
            Self::Refused {
                purpose,
                step,
                source,
            } => write!(f, "{purpose}: the kernel refused {step}: {source}"),
        }
    }
}

impl std::error::Error for SandboxError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Refused { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Confine `cmd` to `profile`, so that the process it spawns has exactly the
/// reach the profile names and no other.
///
/// The confinement is prepared here, in the parent, and applied in the child
/// between `fork` and `execve`. That order matters twice: the child never runs
/// a single instruction unconfined, and the child needs no sandbox code of its
/// own — a process cannot be trusted to confine itself, and `kinferd` and
/// `kotton-runner` do not have to be.
///
/// Returns [`Err`] rather than confining partially. A caller's only correct
/// response is to not spawn.
///
/// On Windows this refuses, and `spawn_confined` is the call to use, because a
/// command cannot carry the container.
pub fn confine(
    cmd: &mut tokio::process::Command,
    profile: &Profile,
) -> Result<(), SandboxError> {
    crate::provider::sandbox::confine(cmd, profile)
}

/// Start `program` confined to `profile`, with `args`, and with `envs` added to
/// this process's environment.
///
/// The child inherits its ends of three pipes, its standard input, output and
/// error, and no other handle of this process. It is confined before it runs an
/// instruction, as [`confine`]'s child is on Linux.
///
/// The program starts whether or not the profile grants its image, since the
/// image is opened by the caller at creation; the running child can open only
/// what the profile grants.
///
/// The child's environment is this process's with `envs` over it, as a
/// `Command`'s is on Linux: a profile says what the child may open, and nothing
/// about what it is told.
///
/// The child's three pipe ends are inheritable for the length of one process
/// creation, so a caller starts its other processes through
/// [`spawn_serialised`](crate::spawn_serialised), which never overlaps this one.
///
/// The child's environment is this process's, less the names in `without`, with
/// `envs` laid over it.
///
/// The call blocks: a grant on a folder writes an entry on every file beneath
/// it. Returns [`Err`] rather than starting a child that is not confined.
#[cfg(windows)]
pub fn spawn_confined(
    profile: &Profile,
    program: &Path,
    args: &[&str],
    envs: &[(&str, &str)],
    without: &[&str],
) -> Result<ConfinedChild, SandboxError> {
    let prepared = crate::provider::sandbox::Prepared::for_profile(profile)?;
    let (confined, ours) =
        prepared
            .spawn_piped(program, args, envs, without)
            .map_err(|source| SandboxError::Refused {
                purpose: profile.purpose().to_string(),
                step: "creating the confined process",
                source,
            })?;
    Ok(ConfinedChild {
        confined,
        stdin: Some(ours.stdin),
        stdout: Some(ours.stdout),
        stderr: Some(ours.stderr),
    })
}

/// A child [`spawn_confined`] started, and what confines it.
///
/// Dropping it ends the child if it is still running, then removes what the
/// profile granted. Like the spawn, that blocks for as long as a granted folder
/// is large.
#[cfg(windows)]
pub struct ConfinedChild {
    // First, so that a drop ends the child before its pipes close.
    pub(crate) confined: crate::provider::sandbox::Confined,
    /// This process's end of the child's standard input, until it is taken.
    pub stdin: Option<File>,
    /// This process's end of the child's standard output, until it is taken.
    pub stdout: Option<File>,
    /// This process's end of the child's standard error, until it is taken.
    pub stderr: Option<File>,
}

#[cfg(windows)]
impl ConfinedChild {
    /// The child's process id.
    pub fn id(&self) -> u32 {
        self.confined.id()
    }

    /// The child's exit code if it has exited, without waiting for it.
    pub fn try_wait(&self) -> io::Result<Option<u32>> {
        self.confined.try_wait()
    }

    /// Block until the child exits, and return its exit code.
    ///
    /// Closes [`stdin`](Self::stdin) first if it was not taken, as
    /// `std::process::Child::wait` does, so that a child reading to the end of
    /// it is not waited on for ever. An async caller uses [`Self::waiter`].
    pub fn wait(&mut self) -> io::Result<u32> {
        self.stdin = None;
        self.confined.wait()
    }

    /// Something to wait on in another thread, `spawn_blocking`'s for one, while
    /// this value stays where it can be killed or dropped.
    pub fn waiter(&self) -> io::Result<ConfinedWaiter> {
        self.confined.process().map(ConfinedWaiter)
    }

    /// End the child and everything in its job. It exits with code 1.
    ///
    /// Returns once the end is asked for; [`Self::wait`] returns once it is
    /// done. Killing a child that has exited is not an error.
    pub fn kill(&self) -> io::Result<()> {
        self.confined.kill()
    }
}

/// Waits for a [`ConfinedChild`] to exit, and does not keep it running:
/// dropping the child ends it, and this is then answered.
#[cfg(windows)]
pub struct ConfinedWaiter(OwnedHandle);

#[cfg(windows)]
impl ConfinedWaiter {
    /// Block until the child exits, and return its exit code.
    pub fn wait(&self) -> io::Result<u32> {
        crate::provider::sandbox::wait_for(&self.0)
    }
}

/// Whether this build has a sandbox for the platform it is running on.
///
/// For a test or a diagnostic to say *why* it is not running, rather than a
/// caller to decide whether to bother. What decides is the call that confines,
/// and it decides by refusing: [`confine`], or on Windows `spawn_confined`,
/// where this is true and [`confine`] refuses all the same.
pub fn available() -> bool {
    crate::provider::sandbox::AVAILABLE
}
