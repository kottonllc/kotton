// SPDX-License-Identifier: AGPL-3.0-or-later
//! Axum HTTP server — route definitions and request handlers.
//!
//! Routes:
//!   GET  /health             — liveness probe (also /healthz for backwards compat)
//!   GET  /metrics            — Prometheus-format counters
//!   GET  /relay              — the relay's channel (`crate::channel`): to stand, to come, an
//!                              open, to be carried, and what its operator says, each read from
//!                              inside the channel and none from a header
//!
//! **No route of its own for an operator** (kotton-protocol, "What an operator says to a relay is
//! an ask, and the relay's answer is the channel's"). What a relay's operator says to it, to read
//! its rule and to set it, is an ask in the channel, answered there under the relay's key; no
//! route reads a key, a time or a signature from a header, and the relay reads no clock.
//!
//! The relay's key signs nothing (kotton-protocol, "A relay's key has one use, and a channel is
//! not continued"): its Montgomery form keys the channel and opens an open's seal, and no route
//! answers with a signature. Whoever asks a relay who it is completes a channel and reads the key
//! its second message delivered.
//!
//! **A relay keeps no address for a label and answers none** (the decision kotton-protocol records
//! as *a relay keeps no address for a label and answers none; the addresses of a direct path cross
//! inside the circuit the two ends already have*). There is no route to publish an address and
//! none to look one up, and no table of them: what a relay is handed is what its channel is
//! asked, and where a device connects from.
//!
//! There is no inbox. The relay carries a circuit between two awake devices and keeps nothing
//! (RFC-0083 R1). Offline delivery is the user's own always-on node, never this process.

use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};

/// Shared state injected into every handler.
pub struct AppState {
    /// The relay's one rule — who may use it — read at every ask, and set only by its operator,
    /// in an ask of its own (`crate::channel`).
    pub admission: crate::admission::Admission,
    /// Relayed-circuit registry — the relayed connectivity fallback (RFC-0024
    /// sprint 07 item 2).
    pub circuits: crate::circuit::Circuits,
    /// The relay's own key, whose Montgomery form keys its channel and opens a seal, and which
    /// signs nothing (kotton-protocol's "A relay's key has one use, and a channel is not
    /// continued"). Every relay that serves has one: made at creation, or held in memory for a
    /// relay with no state directory.
    pub identity: crate::identity::RelayKey,
    /// How many operator's asks the relay has answered since it started: one number, and none
    /// for each operator.
    pub operator_asks: std::sync::atomic::AtomicU64,
    /// The places of channels that have not yet made their ask (`crate::channel::MAX_UNASKED`).
    pub unasked: crate::channel::Unasked,
    /// What the relay's operator set for carrying outward, and the count of circuits carried
    /// (`crate::carry`).
    pub outward: crate::carry::Outward,
}

pub type SharedState = Arc<AppState>;

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn build_router(state: SharedState) -> Router {
    Router::new()
        // The relay's channel: a holder stands and comes in it, and an open is made in it.
        .route("/relay", get(crate::channel::channel_handler))
        .route("/health", get(health_handler))
        .route("/healthz", get(health_handler)) // backwards compat
        .route("/metrics", get(metrics_handler))
        .with_state(state)
}

// ---------------------------------------------------------------------------
// Health + metrics handlers
// ---------------------------------------------------------------------------

/// `GET /health` (and `/healthz`) — liveness probe, no auth required.
async fn health_handler() -> impl IntoResponse {
    Json(serde_json::json!({ "status": "ok" }))
}

/// `GET /metrics` — Prometheus-format text metrics.
async fn metrics_handler(State(state): State<SharedState>) -> impl IntoResponse {
    // How many control sockets are held right now, and nothing about whose.
    // A count is not a join key: it says the relay is carrying work, and two
    // readings of it cannot be composed into anyone's history. It is here
    // because a reservation is otherwise invisible from outside this process —
    // a test that wants to know whether a ceremony reserved a mailbox has no
    // other instrument, and the honest form of that question is a gauge.
    let reservations = state.circuits.reservation_count();
    let bridged = state.circuits.bridged_count();
    // How many circuits have been carried outward: one number, and nothing of where.
    let carried = state.outward.carried();
    // How many operator's asks were answered: one number, and nothing of whose.
    let operator_asks = state.operator_asks.load(std::sync::atomic::Ordering::Relaxed);
    let body = format!(
        "# HELP kotton_relay_reservations Control sockets held right now\n\
         # TYPE kotton_relay_reservations gauge\n\
         kotton_relay_reservations {reservations}\n\
         # HELP kotton_relay_circuits_bridged_total Circuits bridged since start\n\
         # TYPE kotton_relay_circuits_bridged_total counter\n\
         kotton_relay_circuits_bridged_total {bridged}\n\
         # HELP kotton_relay_circuits_carried_outward_total Circuits carried outward since start\n\
         # TYPE kotton_relay_circuits_carried_outward_total counter\n\
         kotton_relay_circuits_carried_outward_total {carried}\n\
         # HELP kotton_relay_operator_asks_total Operator's asks answered since start\n\
         # TYPE kotton_relay_operator_asks_total counter\n\
         kotton_relay_operator_asks_total {operator_asks}\n"
    );
    (
        StatusCode::OK,
        [("content-type", "text/plain; version=0.0.4")],
        body,
    )
}
