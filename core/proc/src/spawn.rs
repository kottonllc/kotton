// SPDX-License-Identifier: AGPL-3.0-or-later
//! The one door every process a daemon starts goes through.
//!
//! On Windows a child inherits every handle its parent has marked inheritable at the moment
//! it is created, unless its creation names the ones it gets. `std::process::Command` names
//! none, and `spawn_confined` has to mark its child's three pipe ends inheritable for the
//! length of one `CreateProcessW`. So the two are never in progress together: both hold the
//! lock here, and a runner's pipes reach that runner and no other process.
//!
//! Elsewhere a descriptor is closed across `execve` unless its owner asked otherwise, and this
//! is a plain spawn. `cargo xtask spawn-check` holds that nothing under `core/` starts a
//! process past this door.

use std::io;

#[cfg(windows)]
static CREATING: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Held while a process is created, and by a confined creation from the moment its child's
/// pipe ends are inheritable until this process has closed them.
#[cfg(windows)]
pub(crate) fn creating() -> std::sync::MutexGuard<'static, ()> {
    CREATING.lock().unwrap_or_else(|p| p.into_inner())
}

/// `cmd.spawn()`, never at the same moment as another process this one creates.
///
/// Waits, on Windows, for as long as one `CreateProcessW` takes, which is as long as the spawn
/// itself takes.
pub fn spawn_serialised(cmd: &mut tokio::process::Command) -> io::Result<tokio::process::Child> {
    #[cfg(windows)]
    let _creating = creating();
    cmd.spawn()
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    /// `start`, on another thread, does not finish while the lock is held, and does once it is
    /// let go.
    fn waits_for_the_lock(start: impl FnOnce() + Send + 'static) {
        let held = creating();
        let (done, finished) = mpsc::channel();
        let started = std::thread::spawn(move || {
            start();
            let _ = done.send(());
        });
        assert_eq!(
            finished.recv_timeout(Duration::from_millis(500)),
            Err(mpsc::RecvTimeoutError::Timeout),
            "a process was created while another creation held the lock"
        );
        drop(held);
        finished.recv_timeout(Duration::from_secs(30)).expect("it starts once the lock is let go");
        started.join().unwrap();
    }

    /// Both doors take the one lock, so a confined child's pipe ends are never inheritable
    /// while a process that names no handles is created.
    #[test]
    fn neither_door_creates_a_process_while_the_other_does() {
        waits_for_the_lock(|| {
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            runtime.block_on(async {
                let mut cmd = tokio::process::Command::new("cmd");
                cmd.args(["/C", "exit 0"]);
                assert!(spawn_serialised(&mut cmd).unwrap().wait().await.unwrap().success());
            });
        });
        waits_for_the_lock(|| {
            let shell = std::env::var_os("ComSpec").expect("Windows names its shell");
            let nothing = crate::Profile::nothing("the lock's probe");
            crate::spawn_confined(&nothing, shell.as_ref(), &["/C", "exit 0"], &[], &[])
                .expect("a system program starts in the container");
        });
    }
}
