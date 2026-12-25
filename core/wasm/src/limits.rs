// SPDX-License-Identifier: AGPL-3.0-or-later
//! What bounds an app inside the engine: time and memory.
//!
//! - **Time.** An [`EpochTicker`] thread advances the engine's epoch on a fixed tick, and
//!   every call into the app sets a deadline ([`call_deadline_ticks`]). An app still
//!   running at the deadline traps: the call answers an error and the host goes on.
//! - **Memory.** [`store_limits`] caps the app's linear memory and tables. Growth past the
//!   cap is refused, as it is when an operating system has no more to give.
//!
//! `KOTTON_GUEST_CALL_DEADLINE_MS` (30 000 unset) and `KOTTON_GUEST_MEMORY_MAX_MB` (256
//! unset) set the two.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use wasmtime::{Engine, StoreLimits, StoreLimitsBuilder};

/// How often the epoch advances, which is the resolution of every deadline.
pub(crate) const EPOCH_TICK_MS: u64 = 100;

/// The time one call into an app may take, in milliseconds.
const DEFAULT_CALL_DEADLINE_MS: u64 = 30_000;

/// The linear memory an app may hold, in MiB.
const DEFAULT_MEMORY_MAX_MB: u64 = 256;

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
// limits and a call's deadline) below any world. `sandbox/tests.rs` holds the same two
// limits against an app loaded whole.
#[cfg(test)]
mod tests {
    use super::*;
    use wasmtime::component::{Component, ComponentNamedList, Lift, Linker, Lower};
    use wasmtime::Store;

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
