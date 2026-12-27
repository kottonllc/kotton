// SPDX-License-Identifier: AGPL-3.0-or-later
//! What bounds an app: its time and memory inside the engine, and what the host keeps and
//! writes for it within one call.
//!
//! - **Time.** An [`EpochTicker`] thread advances the engine's epoch on a fixed tick, and
//!   every call into the app sets a deadline ([`call_deadline_ticks`]). An app still
//!   running at the deadline traps: the call answers an error and the host goes on.
//! - **Memory.** [`store_limits`] caps the app's linear memory and tables. Growth past the
//!   cap is refused, as it is when an operating system has no more to give.
//! - **The host's side.** What a call queues ([`Queue`]), the handles an app holds
//!   ([`HANDLES_MAX`]), one frame to the daemon ([`RunnerOutput::frame_max`]), one frame from it
//!   ([`DAEMON_FRAME_MAX`]) and the app's standard error ([`APP_STDERR_MAX`]) are each capped
//!   by a constant here.
//! - **What one files call asks for.** The bytes of a read ([`READ_MAX`]), the entries of a
//!   listing ([`LISTING_MAX`]) and a path ([`PATH_MAX`]). The daemon holds the same three
//!   itself, because the runner is where an app's code runs.
//!
//! A queue is emptied into the answer to its call, or dropped when the call fails, so its caps
//! are one call's. The exception is what an app asks for in `on-surface-error`: that has no
//! answer to go in, so it stays held, counts toward the next call's caps and goes with that
//! call's answer.
//!
//! # With every cap at its most
//!
//! For one app, beside its own memory in the engine, this process holds at most:
//!
//! - **205 MiB while the app calls the host:** 13 of queues (12 of patches, 1 of launches,
//!   16 KiB of raises, 256 KiB of the paths of a copy), 128 of the call's arguments, which is the engine's own default for one
//!   call, and 64 of the frame. A file write that is sent holds 189: the queues, 48 of the
//!   file, 64 of its base64 string and 64 of the frame.
//! - **29 MiB while it takes a file read:** the queues, 6 of the daemon's frame, 6 of the
//!   base64 string and 4 of the file. No frame it reads is over 16.
//! - **37 MiB while it answers:** the queues and the frame.
//!
//! The daemon, reading the frames this runner writes, holds at most:
//!
//! - **176 MiB for a file write:** 64 of the frame, 64 of the base64 string and 48 of the file.
//! - **52 MiB for an answer with every queue full:** 23 of the frame, and 29 while it is
//!   decoded, where its patches are one: 16 of the base64 string, 12 of the patch and 1 of
//!   the launches.
//!
//! These count the bytes in a buffer; one that grew may have as much again reserved. The
//! daemon's cap is on a frame's bytes and not on what they decode to.
//!
//! # Not bounded here
//!
//! A write is still one call that carries a whole file, so a file over [`WRITE_FRAME_MAX`]'s share
//! is not an app's to write. What the store opens to answer a call is the daemon's to bound,
//! and is not in the sums: `docs/window.md` has its caps.
//!
//! `KOTTON_GUEST_CALL_DEADLINE_MS` (30 000 unset) and `KOTTON_GUEST_MEMORY_MAX_MB` (256
//! unset) set the first two. The rest are constants and not settings.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

#[allow(unused_imports)] // the module's documentation links them
use kotton_wire::runner::{RunnerOutput, WRITE_FRAME_MAX};
use kotton_wire::SurfaceHandle;
use wasmtime::{Engine, StoreLimits, StoreLimitsBuilder};

/// How often the epoch advances, which is the resolution of every deadline.
pub(crate) const EPOCH_TICK_MS: u64 = 100;

/// The time one call into an app may take, in milliseconds.
const DEFAULT_CALL_DEADLINE_MS: u64 = 30_000;

/// The linear memory an app may hold, in MiB.
const DEFAULT_MEMORY_MAX_MB: u64 = 256;

/// What an app is told of a host call whose frame would pass the `most` bytes a frame of its
/// kind may be ([`RunnerOutput::frame_max`]). Nothing was asked of the daemon.
///
/// The daemon reads each frame up to the same cap, so a frame written is a frame read. An
/// answer to a call that stayed inside the queues below always fits.
pub(crate) fn over_frame(most: usize) -> String {
    format!("over the limit: this call is larger than the {most} bytes one frame of it to the daemon may be")
}

/// The bytes of one frame the daemon writes to the runner, its newline included: an op, or
/// the answer to a host call.
///
/// The daemon writes no longer a frame than this (`MAX_RUNNER_STDIN` in
/// `core/app/src/daemon/apps.rs`, which is at most as large). The largest answers are a file
/// read and a listing, each under 6 MiB. The rest is room for the first frame, which carries
/// an app's manifest and its grants, and for a message.
pub(crate) const DAEMON_FRAME_MAX: usize = 16 * 1024 * 1024;

/// Why a runner sent a frame over [`DAEMON_FRAME_MAX`] ends.
pub(crate) const OVER_DAEMON_FRAME: &str =
    "over the limit: the daemon sent a frame larger than the 16777216 bytes one may be";

/// The bytes one file read may ask for. A larger file is read in ranges.
///
/// It holds a photo or a long document in one call, and crosses in base64 as 5.6 MiB, so it
/// fits a frame of the daemon's with room to spare.
pub(crate) const READ_MAX: usize = 4 * 1024 * 1024;

/// The entries one listing may ask for. A larger folder is listed in pages.
///
/// It is more than a window shows. The names of one listing may be [`READ_MAX`] bytes, which
/// is this many of the longest path, so every folder an app can name its way through pages.
pub(crate) const LISTING_MAX: u32 = 1024;

/// The bytes of a path an app passes, which is what Linux takes for one.
pub(crate) const PATH_MAX: usize = 4096;

const _: () = assert!(LISTING_MAX as usize * PATH_MAX == READ_MAX);

/// What an app is told of a read over [`READ_MAX`].
pub(crate) fn over_read() -> String {
    format!("over the limit: one read may ask for {READ_MAX} bytes")
}

/// What an app is told of a listing of no entries, or of more than [`LISTING_MAX`].
pub(crate) fn over_listing() -> String {
    format!("over the limit: one listing may ask for 1 to {LISTING_MAX} entries")
}

/// What an app is told of a call that names more deleted files than a listing may give.
pub(crate) fn over_ids() -> String {
    format!("over the limit: one call may name {LISTING_MAX} deleted files")
}

/// What an app is told of a listing whose names are over [`READ_MAX`] bytes together.
pub(crate) fn over_names() -> String {
    format!("over the limit: the names of one listing may be {READ_MAX} bytes; ask for fewer")
}

/// What an app is told of a path over [`PATH_MAX`].
pub(crate) fn over_path() -> String {
    format!("over the limit: a path may be {PATH_MAX} bytes")
}

/// The patches one call may commit, with any that `on-surface-error` left for it. So it is for
/// [`RAISES`] and [`LAUNCHES`].
///
/// A call renders once, or once for each of its surfaces, so thousands is far past any use.
/// The 12 MiB is the patches' own bytes: a list of 10,000 rows at a kibibyte of elements each
/// fits, and they cross in base64, so they take at most 17 of the 24 MiB an answer may be.
pub(crate) const PATCHES: QueueLimit = QueueLimit {
    what: "patches",
    count: 4096,
    bytes: 12 * 1024 * 1024,
};

/// The raises one call may ask for. Each is one handle, so the count sets the bytes. An app
/// raises a surface in answer to a person, and holds few.
pub(crate) const RAISES: QueueLimit = QueueLimit {
    what: "raises",
    count: 1024,
    bytes: 1024 * std::mem::size_of::<SurfaceHandle>(),
};

/// The launches one call may ask for. A person opens one thing at a time, or a handful. The
/// mebibyte covers names and arguments, which are paths and short words.
pub(crate) const LAUNCHES: QueueLimit = QueueLimit {
    what: "launches",
    count: 64,
    bytes: 1024 * 1024,
};

/// The files one call may ask to have copied out, which is as many as a listing gives, and the
/// bytes of their paths. A person picks files out of a folder, whose path each repeats, and the
/// bytes are what an answer has room for beside every other queue at its most.
pub(crate) const COPIES: QueueLimit = QueueLimit {
    what: "files to copy",
    count: LISTING_MAX as usize,
    bytes: 256 * 1024,
};

/// The handles an app may hold at once: its surfaces, directories, roots, and WASI's streams
/// and pollables. A handle it drops makes room for another. An app holds one for each thing
/// it was given and asks for them afresh at will, so this is reached by one that never drops.
pub(crate) const HANDLES_MAX: usize = 4096;

/// The bytes of an app's standard error the runner passes on, over the instance's life. It
/// is for a panic and a few lines, not a log. It stays under what the daemon keeps of the
/// runner's (`MAX_RUNNER_STDERR`), so the runner's own lines have room beside the app's.
pub(crate) const APP_STDERR_MAX: usize = 256 * 1024;

/// What an app is told when it holds [`HANDLES_MAX`] and asks for more.
pub(crate) fn handles_full() -> String {
    format!("over the limit: an app may hold {HANDLES_MAX} handles at once")
}

/// What a [`Queue`] may hold.
#[derive(Debug, Clone, Copy)]
pub(crate) struct QueueLimit {
    /// What it holds, as the refusal names it.
    what: &'static str,
    pub(crate) count: usize,
    pub(crate) bytes: usize,
}

/// What an app asked for during a call, held until the call is answered.
pub(crate) struct Queue<T> {
    held: Vec<T>,
    bytes: usize,
    limit: QueueLimit,
}

impl<T> Queue<T> {
    pub(crate) fn new(limit: QueueLimit) -> Self {
        Self {
            held: Vec::new(),
            bytes: 0,
            limit,
        }
    }

    /// Hold `item`, which is `bytes` long. Past either cap it is not held, and the app is
    /// told which.
    pub(crate) fn push(&mut self, item: T, bytes: usize) -> Result<(), String> {
        let QueueLimit {
            what,
            count,
            bytes: most,
        } = self.limit;
        if self.held.len() >= count {
            return Err(format!(
                "over the limit: one call may ask for {count} {what}"
            ));
        }
        if bytes > most - self.bytes {
            return Err(format!(
                "over the limit: the {what} of one call may be {most} bytes"
            ));
        }
        self.bytes += bytes;
        self.held.push(item);
        Ok(())
    }

    /// Hand over what is held, leaving room for as much again.
    pub(crate) fn take(&mut self) -> Vec<T> {
        self.bytes = 0;
        std::mem::take(&mut self.held)
    }
}

impl<T> std::ops::Deref for Queue<T> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        &self.held
    }
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// The engine configuration every app's engine is built from, so that none is built
/// without epoch interruption.
pub(crate) fn engine_config() -> wasmtime::Config {
    let mut config = wasmtime::Config::new();
    config.epoch_interruption(true);
    config
}

/// One call's deadline in epoch ticks, never less than one.
pub(crate) fn call_deadline_ticks() -> u64 {
    (env_u64("KOTTON_GUEST_CALL_DEADLINE_MS", DEFAULT_CALL_DEADLINE_MS) / EPOCH_TICK_MS).max(1)
}

/// The growth limits of an app's store.
pub(crate) fn store_limits() -> StoreLimits {
    let mib = env_u64("KOTTON_GUEST_MEMORY_MAX_MB", DEFAULT_MEMORY_MAX_MB);
    let bytes = usize::try_from(mib.saturating_mul(1024 * 1024)).unwrap_or(usize::MAX);
    StoreLimitsBuilder::new()
        .memory_size(bytes)
        .memories(16)
        .tables(64)
        .table_elements(1_000_000)
        .instances(256)
        .build()
}

/// The thread that advances an engine's epoch every [`EPOCH_TICK_MS`].
///
/// The sandbox owns it, because a deadline fires only while the epoch advances. Dropping
/// it stops the thread within one tick.
pub(crate) struct EpochTicker {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl EpochTicker {
    pub(crate) fn spawn(engine: &Engine) -> std::io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let engine = engine.clone();
        let handle = std::thread::Builder::new()
            .name("kotton-epoch".into())
            .spawn(move || {
                while !stopped.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(EPOCH_TICK_MS));
                    engine.increment_epoch();
                }
            })?;
        Ok(Self {
            stop,
            handle: Some(handle),
        })
    }
}

impl Drop for EpochTicker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

// These drive what `WasmSandbox::load` composes (the configuration, the ticker, the store
// limits and a call's deadline) below any world. `tests/runner.rs` holds the same two
// limits against an app loaded whole.
#[cfg(test)]
mod tests {
    use super::*;
    use wasmtime::component::{Component, ComponentNamedList, Lift, Linker, Lower};
    use wasmtime::Store;

    /// **The most one call may commit crosses to the compositor in one frame**, as one
    /// patch, with room.
    #[test]
    fn the_patches_of_one_call_fit_one_frame_to_the_compositor() {
        let commit = kotton_wire::KuidRequest::SurfaceCommit {
            handle: SurfaceHandle::mint(),
            patch: vec![0xff; PATCHES.bytes],
        };
        let frame = serde_json::to_vec(&commit).unwrap().len();
        let most = kotton_wire::kuid_ipc::MAX_KUID_FRAME_LEN;
        assert!(frame + 1024 * 1024 < most, "{frame} bytes, past a cap of {most}");
    }

    /// Each queue holds exactly its count and exactly its bytes, and refuses one more of
    /// either by name. A refused item is not held, and taking what is held makes room again.
    #[test]
    fn a_queue_is_full_at_each_of_its_caps() {
        for limit in [PATCHES, RAISES, LAUNCHES] {
            let mut queue = Queue::new(limit);
            for _ in 0..limit.count {
                queue.push((), 0).unwrap();
            }
            let why = queue.push((), 0).unwrap_err();
            let named = format!("{} {}", limit.count, limit.what);
            assert!(
                why.starts_with("over the limit: ") && why.contains(&named),
                "{why}"
            );
            assert_eq!(queue.take().len(), limit.count);

            queue.push((), limit.bytes - 1).unwrap();
            let why = queue.push((), 2).unwrap_err();
            let named = format!("{} bytes", limit.bytes);
            assert!(why.contains(limit.what) && why.contains(&named), "{why}");
            queue.push((), 1).unwrap();
            queue.push((), 1).unwrap_err();
            assert_eq!(queue.take().len(), 2);
            queue.push((), limit.bytes).unwrap();
        }
    }

    const TRAPS_AT_ONCE: &str = r#"
        (component
          (core module $m (func (export "run") (unreachable)))
          (core instance $i (instantiate $m))
          (func (export "run") (canon lift (core func $i "run"))))
    "#;

    const LOOPS_FOREVER: &str = r#"
        (component
          (core module $m (func (export "run") (loop (br 0))))
          (core instance $i (instantiate $m))
          (func (export "run") (canon lift (core func $i "run"))))
    "#;

    /// Grows its memory a page at a time until it is refused, and answers how many pages
    /// it then holds.
    const GROWS_UNTIL_REFUSED: &str = r#"
        (component
          (core module $m
            (memory 1)
            (func (export "run") (result i32)
              (loop $l
                (if (i32.eq (memory.grow (i32.const 1)) (i32.const -1))
                  (then (return (memory.size))))
                (br $l))
              (unreachable)))
          (core instance $i (instantiate $m))
          (func (export "run") (result s32) (canon lift (core func $i "run"))))
    "#;

    /// Call `run` in `wat` under the store limits and `ticks` of time.
    async fn run<R>(wat: &str, ticks: u64) -> wasmtime::Result<R>
    where
        R: ComponentNamedList + Lift + Lower + Send + Sync + 'static,
    {
        let engine = Engine::new(&engine_config()).expect("engine");
        let _ticker = EpochTicker::spawn(&engine).expect("ticker");
        let component =
            Component::from_binary(&engine, &wat::parse_str(wat).expect("wat")).expect("component");
        let mut store = Store::new(&engine, store_limits());
        store.limiter(|limits| limits);
        store.set_epoch_deadline(ticks);
        let instance = Linker::new(&engine)
            .instantiate_async(&mut store, &component)
            .await
            .expect("instantiate");
        let run = instance
            .get_typed_func::<(), R>(&mut store, "run")
            .expect("export");
        // The timeout is what fails when the deadline does not: the call would not return.
        tokio::time::timeout(Duration::from_secs(60), run.call_async(&mut store, ()))
            .await
            .expect("the call did not return")
    }

    /// A trap ends the call and not the process, on every platform this builds for.
    #[tokio::test]
    async fn a_trap_ends_the_call_and_not_the_process() {
        assert!(run::<()>(TRAPS_AT_ONCE, call_deadline_ticks())
            .await
            .is_err());
    }

    #[tokio::test]
    async fn an_app_that_never_returns_is_stopped_at_its_deadline() {
        assert!(run::<()>(LOOPS_FOREVER, 5).await.is_err());
    }

    #[tokio::test]
    async fn an_app_that_grows_without_end_is_refused_at_the_cap() {
        let (pages,) = run::<(i32,)>(GROWS_UNTIL_REFUSED, call_deadline_ticks())
            .await
            .expect("growth is refused, and the app goes on");
        let cap = (DEFAULT_MEMORY_MAX_MB * 1024 * 1024 / 65_536) as i32;
        assert!(
            pages > 0 && pages <= cap,
            "{pages} pages, past a cap of {cap}"
        );
    }
}
