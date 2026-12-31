// SPDX-License-Identifier: AGPL-3.0-or-later
//! A door on a peer circuit: one request type in, one response type out.
//!
//! The rule is about *acceptors* — a thing that deserializes a wire type is a
//! channel's door, and one type should have one of them. Most doors in the tree
//! are IPC sockets, so "acceptor" and "listener" are nearly the same word, and
//! `channel-check` reads listener call sites to find them.
//!
//! A peer's bytes arrive at a door that is not a socket: a paired peer's
//! circuit, a vault's tenant circuit, a contact's mailbox reached at an address
//! derived from a key pair. What decides what may be *said* there is which type
//! the door decodes. A closure that happened to call `from_slice` would be a
//! door no gate can see — the failure `channel-check`'s own documentation calls
//! being "silently vacuous".
//!
//! So the door is named, and it is the only way to build one.
//! [`PeerHandler`], the type-erased handler every peer transport serves, has a
//! private field and is made by [`PeerDoor::serving`], or by [`PeerDoor::serving_in_turn`]
//! where an answer may wait, and by nothing else: a closure is not a
//! `PeerHandler`, and nothing outside this module can make one (kotton #278).
//! The type a peer's bytes decode as is therefore always some door's `Req`.
//! The compiler holds that much; it does not hold that the call site writes
//! `Req` out (`PeerDoor::serving` infers it from the closure), so
//! `channel-check` refuses any `PeerDoor` that is not
//! `PeerDoor::<Req, Resp>::serving(..)` with one named `Req`, the form a reader
//! and a check can both find.

use serde::de::DeserializeOwned;
use serde::Serialize;
use std::future::Future;
use std::marker::PhantomData;
use std::pin::Pin;
use std::sync::Arc;

/// Who a request on a peer circuit is from, as the transport admitted it: a key
/// (its `did:key`), or a recovery claim's standing, which names no key (#511).
pub use kotton_net::transport::Peer;
use kotton_net::transport::relayed::Turn;

/// What a peer transport serves: one request's bytes, from the peer the
/// transport admitted, to the response's bytes.
///
/// The first argument of [`Self::serve`] is who the connection is from
/// ([`Peer`]): the key it proved, as its `did:key` string (e.g.
/// `did:key:z6Mk…`), or, on a relay's circuit, the standing of a recovery claim
/// it was admitted on, which carries no key and no name. The second is the raw
/// request bytes.
///
/// Built only by [`PeerDoor::serving`] and [`PeerDoor::serving_in_turn`]: the
/// field is private to this module and there is no other constructor, so every
/// handler decodes its door's `Req` before anything of the node's runs.
///
/// A door is how one is made:
///
/// ```
/// use kotton_peer::door::PeerDoor;
/// use kotton_peer::PeerHandler;
///
/// let door: PeerHandler =
///     PeerDoor::<String, String>::serving(|_, said| async move { said }, |e| e);
/// ```
///
/// A closure is not one, wherever it is put — a binding, a struct field, an
/// argument, a `Result` — because it does not coerce to a struct (kotton #279):
///
/// ```compile_fail,E0308
/// use kotton_peer::door::{Answer, Peer};
/// use kotton_peer::PeerHandler;
/// use std::sync::Arc;
///
/// let raw: PeerHandler = Arc::new(|_: Peer, b: Vec<u8>| -> Answer {
///     Box::pin(async move { b })
/// });
/// ```
///
/// and the field is private, so it cannot be wrapped by hand either:
///
/// ```compile_fail,E0423
/// use kotton_peer::door::{Answer, Peer};
/// use kotton_peer::PeerHandler;
/// use std::sync::Arc;
///
/// let raw = PeerHandler(Arc::new(|_: Peer, b: Vec<u8>| -> Answer {
///     Box::pin(async move { b })
/// }));
/// ```
///
/// The error codes on these two are documentation: stable rustdoc runs a
/// `compile_fail` block and checks only that it fails, not why. The reasons
/// were confirmed by hand by compiling each snippet: `E0308` (mismatched
/// types) at the `Arc::new(..)` bound to a `PeerHandler`, and `E0423` (a tuple
/// struct with private fields) at `PeerHandler(..)`. A snippet that stopped
/// compiling for some other reason would still pass here.
#[derive(Clone)]
pub struct PeerHandler(Arc<Serve>);

type Serve = dyn Fn(Peer, Vec<u8>, Option<Turn>) -> AnswerOrEnd + Send + Sync;

/// The response a [`PeerHandler`] answers with, as bytes.
pub type Answer = Pin<Box<dyn Future<Output = Vec<u8>> + Send>>;

/// An [`Answer`], or nothing where the connection is to be ended without one.
pub type AnswerOrEnd = Pin<Box<dyn Future<Output = Option<Vec<u8>>> + Send>>;

impl PeerHandler {
    /// Answer one request from `peer`, on a connection where a request has no [`Turn`]: a
    /// relay's circuit, a link, an introduced session.
    pub fn serve(&self, peer: Peer, bytes: Vec<u8>) -> Answer {
        let answer = (self.0)(peer, bytes, None);
        Box::pin(async move { answer.await.unwrap_or_default() })
    }

    /// Answer one request from `peer` at the peer listener, with the request's turn there;
    /// nothing, where the connection is to be ended without an answer.
    pub fn serve_in_turn(&self, peer: Peer, bytes: Vec<u8>, turn: Option<Turn>) -> AnswerOrEnd {
        (self.0)(peer, bytes, turn)
    }
}

/// See the module doc. Constructed only through [`Self::serving`].
pub struct PeerDoor<Req, Resp>(PhantomData<fn() -> (Req, Resp)>);

impl<Req, Resp> PeerDoor<Req, Resp>
where
    Req: DeserializeOwned + Send + 'static,
    Resp: Serialize + Send + 'static,
{
    /// A handler that decodes `Req`, answers it with `serve`, and encodes `Resp`.
    ///
    /// `undecodable` answers bytes that are not a `Req` at all. That is not a
    /// refused verb — at a door of one vocabulary there is no other verb to
    /// refuse — so it is given its own arm rather than folded into `serve`.
    pub fn serving<F, Fut, U>(serve: F, undecodable: U) -> PeerHandler
    where
        F: Fn(Peer, Req) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Resp> + Send + 'static,
        U: Fn(String) -> Resp + Send + Sync + 'static,
    {
        let serve = move |peer, request, _| {
            let answer = serve(peer, request);
            async move { Some(answer.await) }
        };
        Self::serving_in_turn(serve, undecodable)
    }

    /// [`Self::serving`], where `serve` is handed the request's [`Turn`] too, on a connection
    /// where it has one, and may answer nothing there: then the connection is ended. With no
    /// turn it answers.
    pub fn serving_in_turn<F, Fut, U>(serve: F, undecodable: U) -> PeerHandler
    where
        F: Fn(Peer, Req, Option<Turn>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Option<Resp>> + Send + 'static,
        U: Fn(String) -> Resp + Send + Sync + 'static,
    {
        let serve = Arc::new(serve);
        let undecodable = Arc::new(undecodable);
        PeerHandler(Arc::new(move |peer: Peer, bytes: Vec<u8>, turn: Option<Turn>| {
            let serve = Arc::clone(&serve);
            let undecodable = Arc::clone(&undecodable);
            Box::pin(async move {
                let response = match serde_json::from_slice::<Req>(&bytes) {
                    Ok(request) => serve(peer, request, turn).await,
                    Err(e) => Some(undecodable(e.to_string())),
                };
                response.map(|response| serde_json::to_vec(&response).unwrap_or_default())
            }) as AnswerOrEnd
        }))
    }
}
