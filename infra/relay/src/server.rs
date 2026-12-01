// SPDX-License-Identifier: AGPL-3.0-or-later
//! Axum HTTP server — route definitions and request handlers.
//!
//! Routes:
//!   GET  /health             — liveness probe (also /healthz for backwards compat)
//!   GET  /metrics            — Prometheus-format counters
//!   POST /operator           — the relay's operator reads or sets its one rule
//!   GET  /relay              — the relay's channel (`crate::channel`): to stand, to come, and
//!                              an open, each read from inside the channel and none from a header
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
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use kotton_wire::rendezvous::{RelayOperatorRequest, RelayOperatorResponse, RendezvousErrorResponse};
use tracing::{info, warn};

use crate::auth::verify_operator_auth;
use crate::logid::tag;

/// Shared state injected into every handler.
pub struct AppState {
    /// The relay's one rule — who may use it — checked at every upgrade before
    /// anything is answered, and set only by its operator
    /// (`TASK-a-relays-admission-rule-is-set-by-its-operator-over-the-wire`).
    pub admission: crate::admission::Admission,
    /// Relayed-circuit registry — the relayed connectivity fallback (RFC-0024
    /// sprint 07 item 2).
    pub circuits: crate::circuit::Circuits,
    /// The relay's own key, whose Montgomery form keys its channel and opens a seal, and which
    /// signs nothing (kotton-protocol's "A relay's key has one use, and a channel is not
    /// continued"). Every relay that serves has one: made at creation, or held in memory for a
    /// relay with no state directory.
    pub identity: crate::identity::RelayKey,
    /// The relay's one clock, which the operator's header's timestamp is read against. Nothing
    /// in the channel reads it.
    pub clock: crate::auth::Clock,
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
        .route("/operator", post(operator_handler))
        // The relay's channel: a holder stands and comes in it, and an open is made in it.
        .route("/relay", get(crate::channel::channel_handler))
        .route("/health", get(health_handler))
        .route("/healthz", get(health_handler)) // backwards compat
        .route("/metrics", get(metrics_handler))
        .with_state(state)
}

// ---------------------------------------------------------------------------
// The rule, and its operator
// ---------------------------------------------------------------------------

/// `POST /operator` — the relay's operator reads its rule or sets it.
///
/// The body is a [`RelayOperatorRequest`]; the header is the operator's own
/// scheme, signed over these exact bytes. A key that is not enrolled at the
/// relay's terminal is refused before the body is read as a request, and the
/// operators are read from their file on every call, so a key revoked there is
/// refused at its next request.
async fn operator_handler(
    State(state): State<SharedState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let auth = headers
        .get("Authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let (key, ts) = match verify_operator_auth(auth, &body, state.clock.now()) {
        Ok(k) => k,
        Err(e) => {
            warn!(error = %e, "operator request rejected: bad auth");
            return error_response(StatusCode::UNAUTHORIZED, e.to_string());
        }
    };
    if !state.admission.is_operator(&key) {
        warn!(operator = %tag(&key), "operator request rejected: not an operator of this relay");
        return error_response(
            StatusCode::FORBIDDEN,
            "not an operator of this relay".to_string(),
        );
    }
    let request: RelayOperatorRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return error_response(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let answer = state.admission.answer(&request, ts, |rule| {
        // What the relay holds is asked the rule it now keeps: a reservation
        // made under a wider rule is not carried past the set that narrowed it.
        let dropped = state
            .circuits
            .drop_unadmitted(|label, p| rule.admits_stand(&p.hash, label, p.tag.as_ref()));
        if dropped > 0 {
            info!(dropped, "reservations the new rule no longer admits were dropped");
        }
    });
    info!(operator = %tag(&key), answer = kind(&answer), "operator request answered");
    Json(answer).into_response()
}

fn kind(answer: &RelayOperatorResponse) -> &'static str {
    match answer {
        RelayOperatorResponse::Rule { .. } => "rule",
        RelayOperatorResponse::Refused { .. } => "refused",
    }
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
    let body = format!(
        "# HELP kotton_relay_reservations Control sockets held right now\n\
         # TYPE kotton_relay_reservations gauge\n\
         kotton_relay_reservations {reservations}\n\
         # HELP kotton_relay_circuits_bridged_total Circuits bridged since start\n\
         # TYPE kotton_relay_circuits_bridged_total counter\n\
         kotton_relay_circuits_bridged_total {bridged}\n\
         # HELP kotton_relay_circuits_carried_outward_total Circuits carried outward since start\n\
         # TYPE kotton_relay_circuits_carried_outward_total counter\n\
         kotton_relay_circuits_carried_outward_total {carried}\n"
    );
    (
        StatusCode::OK,
        [("content-type", "text/plain; version=0.0.4")],
        body,
    )
}

// ---------------------------------------------------------------------------
// Error helper
// ---------------------------------------------------------------------------

fn error_response(status: StatusCode, message: String) -> Response {
    (status, Json(RendezvousErrorResponse { error: message })).into_response()
}
