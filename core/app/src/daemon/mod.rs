// SPDX-License-Identifier: AGPL-3.0-or-later
//! The `app` domain's **daemon tier** — the IPC verbs, and the tables behind them.
//!
//! Moved here from `kuserd` 2026-08-21, following `grant` and `msg`.
//!
//! ## What had to happen first
//!
//! Unlike `grant`, this one was not free. `apps.rs` named three things from the
//! daemon: the event bus, `SurfaceProxy` (the `kuid` compositor client), and
//! `device/users.json`. [`apps::AppHost`] replaced all three, and the
//! compositor's best-effort failure model — RFC-0018's, spelled `.await.ok()`
//! at seven call sites — moved into the trait's return type where it is stated
//! once.
//!
//! ## Tables
//!
//! `app_registry_db`, `role_db` and `handler_registry_db` come along, per the
//! rule `grant` states: a domain's daemon tier owns its own tables. The
//! **migrations stay** with the daemon — one numbered sequence against one
//! database, and splitting a sequence across crates would make its ordering a
//! function of the dependency graph.
//!
//! No table here is an app's own: an app is given no database and no folder.
pub mod apps;
pub mod db;
/// What an app holds, of the envelopes and the approval recorded for it.
pub(crate) mod grant_check;
/// Which app handles which nsid. Its table moved here with the crate; the
/// handler followed once it was the only thing left naming it from `kuserd`.
pub mod handlers_registry;
/// One started `kotton-runner`, confined, on every operating system.
pub mod runner_child;
/// What is running or starting, whom it is for, and the surfaces it holds.
pub mod started;
/// Copies of files between a person's own and their computer, where they picked.
pub mod transfers;
