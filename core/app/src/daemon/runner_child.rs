// SPDX-License-Identifier: AGPL-3.0-or-later
//! One `kotton-runner`, started confined, whichever operating system confines it.
//!
//! [`RunnerChild`] is the only way this crate starts a runner. It owns the process, hands out
//! its three pipes as async streams, and is waited for and killed the same way everywhere.
//! What differs is how it is started:
//!
//! - **Elsewhere than on Windows** it is a `tokio::process::Child`: a command, confined by
//!   [`confine_runner`](super::apps::confine_runner), then spawned.
//! - **On Windows** the sandbox comes with the creation, so it is a
//!   [`kotton_proc::ConfinedChild`]. Any failure to confine it is a failure to start it: there
//!   is no unconfined spawn on that path to fall back to. Creating one and removing what it was
//!   granted both block, for as long as a granted folder is large, so both happen on a blocking
//!   thread. Its pipes are synchronous, so each is read and written on one too, as
//!   `tokio::process` does with a child's pipes there.

use std::io;
use std::path::Path;
use std::process::ExitStatus;

use kotton_wire::RunnerInput;

/// How long the runner is to live, which decides how it is told to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lifetime {
    /// One input, one answer, and it ends. Dropping it ends it.
    OneOp,
    /// An op a line until its standard input closes. Dropping it ends it.
    UntilClosed,
}

impl Lifetime {
    fn args(self) -> &'static [&'static str] {
        match self {
            Self::OneOp => &[],
            Self::UntilClosed => &["--long-lived"],
        }
    }
}

/// The variables that say who the person is: the name their own shell may set, and the
/// identifier a daemon started for one person is told. The daemon starts every runner without
/// them. A runner is told nothing of the person: it is handed what the app was given and the
/// numbers of the drives it reaches ([`RunnerInput`]), and the daemon keeps the signed grants and
/// the keys it verifies them with.
pub(crate) const NAMES_THE_PERSON: [&str; 2] = ["KOTTON_USER", "KOTTON_USER_DID"];

fn not_started(runner: &Path, why: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("spawn kotton-runner ({}): {why}", runner.display()))
}

#[cfg(not(windows))]
mod platform {
    use super::*;
    use std::process::Stdio;

    pub type RunnerStdin = tokio::process::ChildStdin;
    pub type RunnerStdout = tokio::process::ChildStdout;
    pub type RunnerStderr = tokio::process::ChildStderr;

    /// A started runner. See the module documentation.
    pub(crate) struct RunnerChild(tokio::process::Child);

    /// The command that starts `runner`, before it is confined. Whichever [`Lifetime`] it has,
    /// it is killed when its [`RunnerChild`] is dropped, so that none outlives what the daemon
    /// keeps of it.
    pub(super) fn command(runner: &Path, lifetime: Lifetime) -> tokio::process::Command {
        let mut cmd = tokio::process::Command::new(runner);
        cmd.args(lifetime.args())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        for name in NAMES_THE_PERSON {
            cmd.env_remove(name);
        }
        cmd
    }

    impl RunnerChild {
        /// Start `runner` to run `input`, confined to what `input` may reach, or refuse.
        pub(crate) async fn start(
            runner: &Path,
            input: &RunnerInput,
            lifetime: Lifetime,
        ) -> io::Result<Self> {
            let mut cmd = command(runner, lifetime);
            crate::daemon::apps::confine_runner(&mut cmd, runner, input).await?;
            kotton_proc::spawn_serialised(&mut cmd)
                .map(Self)
                .map_err(|e| not_started(runner, e))
        }

        /// The three pipes, once.
        pub(crate) fn take_pipes(&mut self) -> Option<(RunnerStdin, RunnerStdout, RunnerStderr)> {
            Some((self.0.stdin.take()?, self.0.stdout.take()?, self.0.stderr.take()?))
        }

        pub(crate) async fn wait(&mut self) -> io::Result<ExitStatus> {
            self.0.wait().await
        }

        /// End the process and wait until it has ended.
        pub(crate) async fn kill(&mut self) -> io::Result<()> {
            self.0.kill().await
        }

        /// `child` in a runner's place, for a test whose subject is what the daemon writes.
        #[cfg(all(test, unix))]
        pub(crate) fn standing_in(child: tokio::process::Child) -> Self {
            Self(child)
        }
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::os::windows::process::ExitStatusExt as _;

    use kotton_proc::ConfinedChild;
    use tokio::fs::File;
    use tokio::task::spawn_blocking;

    pub type RunnerStdin = File;
    pub type RunnerStdout = File;
    pub type RunnerStderr = File;

    /// A started runner. See the module documentation.
    pub(crate) struct RunnerChild {
        /// `None` only once dropped.
        child: Option<ConfinedChild>,
    }

    impl RunnerChild {
        /// Start `runner` to run `input`, confined to what `input` may reach, or refuse.
        pub(crate) async fn start(
            runner: &Path,
            input: &RunnerInput,
            lifetime: Lifetime,
        ) -> io::Result<Self> {
            let profile = crate::daemon::apps::runner_profile(runner, input).await?;
            let program = runner.to_path_buf();
            // The closure returns `Self`, not the bare child, so that a launch abandoned while
            // this runs still removes the grants off the runtime's workers.
            let started = spawn_blocking(move || {
                kotton_proc::spawn_confined(&profile, &program, lifetime.args(), &[], &NAMES_THE_PERSON)
                    .map(|child| Self { child: Some(child) })
            })
            .await
            .map_err(io::Error::other)?;
            started.map_err(|e| not_started(runner, e))
        }

        /// The three pipes, once.
        pub(crate) fn take_pipes(&mut self) -> Option<(RunnerStdin, RunnerStdout, RunnerStderr)> {
            let child = self.child.as_mut()?;
            Some((
                File::from_std(child.stdin.take()?),
                File::from_std(child.stdout.take()?),
                File::from_std(child.stderr.take()?),
            ))
        }

        pub(crate) async fn wait(&mut self) -> io::Result<ExitStatus> {
            let waiter = self.running()?.waiter()?;
            let code = spawn_blocking(move || waiter.wait()).await.map_err(io::Error::other)??;
            Ok(ExitStatus::from_raw(code))
        }

        /// End the process and wait until it has ended.
        pub(crate) async fn kill(&mut self) -> io::Result<()> {
            self.running()?.kill()?;
            self.wait().await.map(|_| ())
        }

        fn running(&self) -> io::Result<&ConfinedChild> {
            self.child.as_ref().ok_or_else(|| io::Error::other("the runner has been dropped"))
        }
    }

    impl Drop for RunnerChild {
        fn drop(&mut self) {
            let Some(mut child) = self.child.take() else {
                return;
            };
            // Here and not on the other thread, so that a read still waiting on one of its
            // pipes ends now. It does nothing to a runner that has already ended.
            let ended = child.kill();
            let remove = move || {
                if ended.is_ok() {
                    // Its own exit code where it ended by itself, and 1 where that ended it.
                    if let Ok(code) = child.wait() {
                        tracing::debug!(code = %format_args!("{code:#x}"), "kotton-runner ended");
                    }
                }
                drop(child);
            };
            match tokio::runtime::Handle::try_current() {
                Ok(runtime) => drop(runtime.spawn_blocking(remove)),
                Err(_) => remove(),
            }
        }
    }
}

pub(crate) use platform::RunnerChild;
pub use platform::{RunnerStderr, RunnerStdin, RunnerStdout};

#[cfg(all(test, unix))]
mod tests {
    use super::platform::{command, RunnerChild};
    use super::*;

    /// **A runner's environment does not name the person.** The command the daemon starts one
    /// with adds nothing to its environment and takes `KOTTON_USER` and `KOTTON_USER_DID` out
    /// of what it inherits.
    #[test]
    fn a_runners_environment_does_not_name_the_person() {
        for lifetime in [Lifetime::OneOp, Lifetime::UntilClosed] {
            let command = command(Path::new("kotton-runner"), lifetime);
            let changed: Vec<_> = command.as_std().get_envs().collect();
            let taken_out = [("KOTTON_USER".as_ref(), None), ("KOTTON_USER_DID".as_ref(), None)];
            assert_eq!(changed, taken_out, "{lifetime:?}");
        }
    }

    /// **A runner ends when it is dropped, whichever lifetime it has**, though nothing told it
    /// to and its standard input is still open. The command is the one a runner is confined
    /// and started from, with a shell script for the runner.
    #[tokio::test]
    async fn a_dropped_runner_is_killed() {
        use std::os::unix::fs::PermissionsExt as _;
        use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, BufReader};
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("runner");
        std::fs::write(&script, "#!/bin/sh\necho started\nexec sleep 600\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
        for lifetime in [Lifetime::OneOp, Lifetime::UntilClosed] {
            let child = kotton_proc::spawn_serialised(&mut command(&script, lifetime)).expect("it starts");
            let mut child = RunnerChild::standing_in(child);
            let (_stdin, stdout, _stderr) = child.take_pipes().expect("its pipes");
            let mut stdout = BufReader::new(stdout);
            let mut said = String::new();
            stdout.read_line(&mut said).await.unwrap();
            assert_eq!(said, "started\n");

            drop(child);
            // The process holds the only other end of the pipe, so the pipe ends with it.
            let ended = tokio::time::timeout(std::time::Duration::from_secs(30), stdout.read_to_string(&mut said));
            ended.await.unwrap_or_else(|_| panic!("{lifetime:?} outlived its handle")).unwrap();
        }
    }
}
