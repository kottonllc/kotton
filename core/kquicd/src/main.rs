// SPDX-License-Identifier: AGPL-3.0-or-later
//! kquicd — the QUIC gateway: one more carrier to the peer listener's door, and nothing else.
//!
//! **What crosses at the gateway's port is what crosses at the peer listener's, byte for
//! byte**: TLS that carries no identity, one stream, the version byte, the three frames, the ask
//! and its answer, then the channel. The peer listener in the user daemon holds the key and
//! answers the handshake; `kquicd` carries its frames and answers nothing. It reads no frame,
//! counts none and decodes no request type: it moves bytes.
//!
//! **How the bytes reach the daemon: two verbs on the user socket.** For each QUIC connection's
//! one stream `kquicd` opens a link with `GatewayOpen`, read as a stream: `GatewayOpened`
//! names the link, and each frame after is bytes to write to the QUIC stream as they come. What
//! the QUIC stream gives is handed in with `GatewayBytes`, at most one channel frame's length at
//! a time, on a connection of that link's own, and answered once the daemon has read it, so the
//! gateway reads no further from QUIC than the daemon has taken. Neither verb names a person,
//! and the daemon is told nothing of the far side: no address, no port, no time.
//!
//! **Nothing of a key crosses to the gateway.** The handshake's static, its ephemerals' secrets
//! and the channel's keys are made and kept in the daemon. What `kquicd` holds is QUIC's own:
//! the key made for each connection's certificate, that connection's TLS secrets, and the
//! values quinn makes at each start for Retry and stateless reset, kept nowhere.
//!
//! **What the gateway may ask is the two verbs.** Its session is a carrier's, bound from the
//! token the daemon minted for this start of `kquicd` and no other, which ends when this start
//! is reaped. It authenticates with the two verbs as its scope, and the daemon answers it those
//! and `Authenticate` and `CallerInfo`, and refuses it every other verb. It asks the daemon
//! nothing about itself: its port, bind and allowed sources are handed at spawn in
//! `KQUICD_PORT`, `KQUICD_BIND` and `KQUICD_ALLOW`, beside the socket. With `KQUICD_PORT` or
//! `KQUICD_BIND` unset or unreadable it does not start: a gateway does not guess where to
//! listen. `KQUICD_ALLOW` unset, the sources admitted are what the one rule the setter validated
//! the pair with gives for the bind with no list.
//!
//! **What QUIC is told, and TLS beneath**, is the peer listener's: the gateway binds with
//! `beneath::listener_config()` and builds no configuration of its own. TLS 1.3, a certificate
//! made for each hello, no client certificate, no session, no ticket, no token for a next
//! connection, one bidirectional stream, no datagrams.
//!
//! **Waits and bounds.** The gateway carries at most `MAX_CARRIED` connections at once, each
//! from a place given at arrival to its one close, whatever its link is doing: opening, open or
//! ended. Of those it holds at most `MAX_LISTENER_OPENING` that have no link yet. One past
//! either bound is ignored and sent no packet, before any Retry; so is a source outside the
//! allowed set. One whose address QUIC has not validated is sent a Retry. TLS, the one stream
//! and `GatewayOpened` have `FIRST_FRAME_WAIT` from when the gateway is handed the connection.
//! The opening place is given back when `GatewayOpened` is read, and the carried place when the
//! connection's task ends, which is when its one close is made. The daemon holds the link under
//! its own waits and its count of a carrier session's links: the most the daemon counts and the
//! most the gateway carries are one number, kept in `core/net`; each keeps its own count. A
//! connection holds its place for as long as it stays; the daemon's waits end a link that is not
//! admitted, and there is no wait under an admitted one; so what the far side can hold is a count
//! of connections, the count is bounded, and with every place held an arrival is sent nothing
//! until one closes. The link's stream ending closes the QUIC connection, and the QUIC
//! connection ending, whatever ended it, ends the link: the gateway drops the stream's
//! reader, which closes the connection that reads it. There is no verb that ends a link and no
//! wait under one.
//!
//! **A close carries no reason, and there is one close.** Every close the gateway makes once TLS
//! is complete is QUIC's application close with code 0 and an empty reason, with the stream
//! neither finished nor reset, whatever ended the link: a refusal, a wait run out, no place, or
//! the daemon not answering. It writes no frame of its own to a stream.
//!
//! **What is written.** Nothing on a refusal or a connection that failed: no line, no address,
//! no count. The gateway's lines are its start, where it bound, and its end; none names a
//! person.

use kotton_common::listen::{Exposure, SourceAllowList};
use kotton_common::kuserd_ipc_name;
use kotton_ipc::IpcClient;
use kotton_net::transport::quic::beneath;
use kotton_net::transport::relayed::{Openings, Place, FIRST_FRAME_WAIT, MAX_CARRIED, MAX_MESSAGE};
use kotton_sys::ipc::IpcEndpoint;
use kotton_wire::{UserRequest, UserResponse};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};

/// The verbs the gateway's session asks: carrying, and nothing else.
const SCOPE: [&str; 2] = ["GatewayOpen", "GatewayBytes"];

#[tokio::main]
async fn main() -> io::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(false)
        .init();
    tracing_log::LogTracer::init().ok();

    let token = std::env::var("KQUICD_BOOTSTRAP_TOKEN")
        .map_err(|_| io::Error::other("KQUICD_BOOTSTRAP_TOKEN not set"))?;
    let (bind, exposure) = listening_at(|name| std::env::var(name).ok())?;
    let daemon = Daemon {
        endpoint: build_ipc_endpoint()?,
        token: Arc::from(token),
    };
    // The token is presented once before anything is bound: a gateway the daemon does not admit
    // listens for nobody.
    daemon.session().await?;

    let endpoint = quinn::Endpoint::server(
        beneath::listener_config().map_err(|e| io::Error::other(format!("the QUIC configuration: {e}")))?,
        bind,
    )
    .map_err(|e| io::Error::other(format!("QUIC bind failed: {e}")))?;
    let local_addr = endpoint.local_addr()?;
    tracing::info!(%local_addr, scope = %exposure.scope, admits = %admits(&exposure.allow), "kquicd listening");
    serve(endpoint, daemon, exposure.allow).await;
    tracing::info!("kquicd: the QUIC endpoint closed; exiting");
    Ok(())
}

/// Where the gateway listens, and whom it admits, from the environment the daemon spawned it
/// with: `KQUICD_PORT` and `KQUICD_BIND`, both required, and `KQUICD_ALLOW`, read by the one
/// rule the setter validated the pair with ([`Exposure::parse`]).
fn listening_at(var: impl Fn(&str) -> Option<String>) -> io::Result<(SocketAddr, Exposure)> {
    let port: u16 = var("KQUICD_PORT")
        .ok_or_else(|| io::Error::other("KQUICD_PORT not set"))?
        .parse()
        .map_err(|_| io::Error::other("KQUICD_PORT is not a port"))?;
    let bind = var("KQUICD_BIND").ok_or_else(|| io::Error::other("KQUICD_BIND not set"))?;
    let exposure = Exposure::parse(&bind, var("KQUICD_ALLOW").as_deref())
        .map_err(|e| io::Error::other(format!("KQUICD_BIND / KQUICD_ALLOW: {e}")))?;
    let ip = exposure
        .scope
        .bind_ipv4()
        .ok_or_else(|| io::Error::other(format!("KQUICD_BIND is {}, but this listener binds IPv4", exposure.scope)))?;
    Ok((SocketAddr::new(IpAddr::V4(ip), port), exposure))
}

/// The sources admitted, as the start line says them.
fn admits(allow: &SourceAllowList) -> String {
    if allow.is_unrestricted() {
        "every source the bind reaches".to_string()
    } else {
        allow.blocks().iter().map(|b| b.to_string()).collect::<Vec<_>>().join(", ")
    }
}

/// The daemon, as the gateway reaches it: its socket, and the carrier's token.
#[derive(Clone)]
struct Daemon {
    endpoint: IpcEndpoint,
    token: Arc<str>,
}

/// A link the daemon opened: its name, the stream of what the daemon writes to it, and the
/// connection its bytes are handed in on.
struct Link {
    name: String,
    frames: mpsc::Receiver<UserResponse>,
    bytes: IpcClient<UserRequest, UserResponse>,
}

impl Daemon {
    /// A connection to the daemon under the carrier's session.
    async fn session(&self) -> io::Result<IpcClient<UserRequest, UserResponse>> {
        let mut client = IpcClient::connect_to_own_user(self.endpoint.clone()).await?;
        match client
            .send(&UserRequest::Authenticate {
                token: kotton_wire::ipc::SecretText::new(self.token.to_string()),
                scope: Some(SCOPE.iter().map(|s| s.to_string()).collect()),
            })
            .await?
        {
            UserResponse::ActiveSession { .. } => Ok(client),
            _ => Err(io::Error::other("the daemon did not admit the carrier's token")),
        }
    }

    /// Open a link: `GatewayOpened` read, and the link's own connection for its bytes. Any other
    /// answer, or the stream's end, is no link.
    async fn open(&self) -> io::Result<Link> {
        let mut frames = self.session().await?.send_streaming(&UserRequest::GatewayOpen).await?;
        let Some(UserResponse::GatewayOpened { link }) = frames.recv().await else {
            return Err(io::Error::other("no link"));
        };
        let bytes = self.session().await?;
        Ok(Link { name: link, frames, bytes })
    }
}

/// Hand each incoming connection two places, or nothing: an opening place, held until its link
/// is opened, and a carried place, held until its one close. Carry each that has both on a task
/// of its own, so one that sends nothing holds no other up.
async fn serve(endpoint: quinn::Endpoint, daemon: Daemon, allow: SourceAllowList) {
    let openings = Openings::for_listener();
    let carried = Arc::new(Semaphore::new(MAX_CARRIED));
    while let Some(incoming) = endpoint.accept().await {
        if !allow.permits(incoming.remote_address().ip())
            || !openings.has_room()
            || carried.available_permits() == 0
        {
            incoming.ignore();
            continue;
        }
        if !incoming.remote_address_validated() {
            if let Err(e) = incoming.retry() {
                e.into_incoming().ignore();
            }
            continue;
        }
        let (Some(place), Ok(held)) = (openings.admit(), Arc::clone(&carried).try_acquire_owned()) else {
            incoming.ignore();
            continue;
        };
        tokio::spawn(carry(incoming, daemon.clone(), place, held));
    }
}

/// The one close once TLS is complete: QUIC's application close, code 0, no reason.
fn close(conn: &quinn::Connection) {
    conn.close(0u32.into(), b"");
}

/// A connection's one stream. Dropped, it closes the connection ([`close`]) before the stream's
/// halves go, so the stream is neither finished nor reset.
struct Carried {
    conn: quinn::Connection,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
}

impl Drop for Carried {
    fn drop(&mut self) {
        close(&self.conn);
    }
}

/// Carry one connection, holding `place` until its link is opened: TLS, its one stream and
/// `GatewayOpened` within [`FIRST_FRAME_WAIT`] from now; then its bytes both ways until either
/// side ends, and the one close. `carried` is held to the end of this task, whichever way it
/// ends, so the connection keeps its carried place until its one close is made.
async fn carry(incoming: quinn::Incoming, daemon: Daemon, place: Place, carried: OwnedSemaphorePermit) {
    let _carried = carried;
    let first_by = tokio::time::Instant::now() + FIRST_FRAME_WAIT;
    let Ok(connecting) = incoming.accept() else { return };
    // Before TLS completes, a connection let go is closed by QUIC in its own form.
    let Ok(Ok(conn)) = tokio::time::timeout_at(first_by, connecting).await else { return };
    let mut stream = match tokio::time::timeout_at(first_by, conn.accept_bi()).await {
        Ok(Ok((send, recv))) => Carried { conn: conn.clone(), send, recv },
        _ => return close(&conn),
    };
    let Ok(Ok(link)) = tokio::time::timeout_at(first_by, daemon.open()).await else { return };
    drop(place);
    link.carry(&mut stream).await;
}

impl Link {
    /// Carry bytes both ways between the daemon and `stream` until either side ends. The link's
    /// reader and its connection are dropped on return, which ends it at the daemon.
    async fn carry(self, stream: &mut Carried) {
        let Link { name, mut frames, mut bytes } = self;
        let Carried { conn, send, recv } = stream;
        let up = async {
            let mut buf = vec![0u8; MAX_MESSAGE];
            while let Ok(Some(n)) = recv.read(&mut buf).await {
                let handed = bytes
                    .send(&UserRequest::GatewayBytes { link: name.clone(), bytes: buf[..n].to_vec() })
                    .await;
                if !matches!(handed, Ok(UserResponse::Ok)) {
                    return;
                }
            }
        };
        // The link's stream is read beside each write: its end ends the link whatever the write
        // is doing, as the door's waits drop a QUIC stream of its own mid-write. A frame that
        // comes while a write waits is held, and the stream is read again once it is written.
        let down = async {
            let mut next = frames.recv().await;
            while let Some(UserResponse::GatewayBytes { bytes }) = next.take() {
                let mut writing = std::pin::pin!(send.write_all(&bytes));
                loop {
                    tokio::select! {
                        written = &mut writing => {
                            if written.is_err() {
                                return;
                            }
                            break;
                        }
                        frame = frames.recv(), if next.is_none() => match frame {
                            Some(frame) => next = Some(frame),
                            None => return,
                        },
                    }
                }
                if next.is_none() {
                    next = frames.recv().await;
                }
            }
        };
        tokio::select! {
            () = up => {}
            () = down => {}
            _ = conn.closed() => {}
        }
    }
}

/// Build the IPC endpoint for the local kuserd instance.
fn build_ipc_endpoint() -> io::Result<IpcEndpoint> {
    let name = kuserd_ipc_name();

    #[cfg(windows)]
    {
        Ok(IpcEndpoint::NamedPipe(name))
    }

    #[cfg(unix)]
    {
        // The socket the supervisor bound, or a bare name resolved the daemon's
        // way — never a path handed to the name resolver (kotton_common).
        let _ = &name;
        let path = kotton_common::kuserd_socket_from_env().map_err(|e| io::Error::other(e.to_string()))?;
        Ok(IpcEndpoint::UnixSocket(path))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        move |name| map.get(name).cloned()
    }

    /// **The gateway does not start with `KQUICD_PORT` or `KQUICD_BIND` unset**, or either
    /// unreadable: it does not guess where to listen.
    #[test]
    fn the_gateway_does_not_start_without_its_port_and_bind() {
        assert!(listening_at(env(&[("KQUICD_BIND", "loopback")])).is_err(), "started with no port");
        assert!(listening_at(env(&[("KQUICD_PORT", "7443")])).is_err(), "started with no bind");
        assert!(listening_at(env(&[("KQUICD_PORT", "port"), ("KQUICD_BIND", "loopback")])).is_err());
        assert!(listening_at(env(&[("KQUICD_PORT", "7443"), ("KQUICD_BIND", "nowhere")])).is_err());
        let (at, _) = listening_at(env(&[("KQUICD_PORT", "7443"), ("KQUICD_BIND", "loopback")])).unwrap();
        assert_eq!(at, "127.0.0.1:7443".parse().unwrap());
    }

    /// **With `KQUICD_ALLOW` unset and the bind `lan`, a source outside the private ranges is
    /// not admitted**, and one inside them is: the bind keeps the meaning the setter's rule
    /// gives it.
    #[test]
    fn a_lan_bind_with_no_list_admits_no_source_outside_the_private_ranges() {
        let (_, exposure) = listening_at(env(&[("KQUICD_PORT", "7443"), ("KQUICD_BIND", "lan")])).unwrap();
        assert!(!exposure.allow.permits("8.8.8.8".parse().unwrap()), "a public source was admitted");
        assert!(exposure.allow.permits("192.168.1.20".parse().unwrap()), "a private source was refused");
    }
}
