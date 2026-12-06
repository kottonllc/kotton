// SPDX-License-Identifier: AGPL-3.0-or-later
use crate::{OsConnection, PeerUsers};
use kotton_sys::ipc::IpcEndpoint;
use kotton_sys::ipc::Connection;
use serde::{Deserialize, Serialize};
use std::io;
use tokio::sync::mpsc;

/// Maximum IPC response frame length (32 MiB).
///
/// Mirrors the server-side cap. Prevents the client from allocating an
/// unbounded buffer if the server (or an impersonator) sends a huge length.
const MAX_FRAME_LEN: usize = 32 * 1024 * 1024;

/// IPC client for sending requests and receiving responses.
///
/// Generic over the [`Connection`] beneath it, defaulting to the host-OS
/// transport so existing callers are unaffected. The parameter is the seam a
/// test substitutes: [`crate::MemoryConnection`] drives the same framing and
/// serialization with no daemon, no socket, and no named pipe.
pub struct IpcClient<Req, Resp, C = OsConnection> {
    connection: C,
    _phantom: std::marker::PhantomData<(Req, Resp)>,
}

impl<Req, Resp> IpcClient<Req, Resp, OsConnection>
where
    Req: Serialize,
    Resp: for<'de> Deserialize<'de>,
{
    /// Connect to a daemon that runs as **this process's own user**, and go no further
    /// unless it does: [`Self::connect_holding`] with [`PeerUsers::OwnUser`].
    ///
    /// For a client of a door that is the same user by design: every client of
    /// kdeviced and of kuserd (`kotton_wire::sys_ipc`).
    pub async fn connect_to_own_user(endpoint: IpcEndpoint) -> io::Result<Self> {
        Self::connect_holding(endpoint, PeerUsers::OwnUser).await
    }

    /// Connect, and go no further unless the server is one of `users`
    /// ([`OsConnection::connect_holding`]): nothing is written to a server of any
    /// other user.
    pub async fn connect_holding(endpoint: IpcEndpoint, users: PeerUsers) -> io::Result<Self> {
        let connection = OsConnection::connect_holding(&endpoint, users).await?;
        Ok(Self {
            connection,
            _phantom: std::marker::PhantomData,
        })
    }
}

impl<Req, Resp, C> IpcClient<Req, Resp, C>
where
    Req: Serialize,
    Resp: for<'de> Deserialize<'de>,
    C: Connection,
{
    /// Build a client over an already-established connection.
    ///
    /// The seam for tests and for any transport that is not the host OS, and for a
    /// client over an [`OsConnection`] opened by a holding constructor
    /// ([`OsConnection::connect_holding`], or on Unix
    /// `OsConnection::connect_holding_root_or_door_owner`): the vault's verbs build
    /// theirs this way over the door `kvaultd`'s `control::connect_to_door` opened and
    /// held. Outside this crate a client's `OsConnection` is made no other way (a
    /// listener's accept hands out the server's end, not a door opened), so this
    /// opens nothing and holds nothing itself.
    pub fn from_connection(connection: C) -> Self {
        Self {
            connection,
            _phantom: std::marker::PhantomData,
        }
    }

    /// Send a request and wait for a response
    pub async fn send(&mut self, request: &Req) -> io::Result<Resp> {
        self.write_request(request).await?;
        self.read_frame().await
    }

    /// Send a request and return a channel that yields a stream of response
    /// frames.  Consumes `self` — the underlying connection is dedicated to
    /// reading stream frames until the sender (daemon) closes it.
    ///
    /// The spawned task sends frames into the channel until either:
    /// - the connection is closed by the server, or fails, or
    /// - the returned [`mpsc::Receiver`] is dropped.
    ///
    /// **A stream's client closes with its reader.** When the receiver is
    /// dropped the connection is closed then, whether or not a frame is
    /// passing, and the door ends the stream on reading the close. Nothing is
    /// written on the connection after the request.
    pub async fn send_streaming(mut self, request: &Req) -> io::Result<mpsc::Receiver<Resp>>
    where
        Resp: Send + 'static,
        Req: Send + 'static,
        C: Send + 'static,
    {
        use std::future::Future as _;
        use std::task::Poll;

        self.write_request(request).await?;

        let (tx, rx) = mpsc::channel(256);
        tokio::spawn(async move {
            loop {
                // `None` once the receiver is dropped; otherwise the next frame, or
                // the error that is the connection closing or failing.
                let next = {
                    let mut read = std::pin::pin!(self.read_frame());
                    let mut gone = std::pin::pin!(tx.closed());
                    std::future::poll_fn(|cx| {
                        if gone.as_mut().poll(cx).is_ready() {
                            return Poll::Ready(None);
                        }
                        read.as_mut().poll(cx).map(Some)
                    })
                    .await
                };
                let Some(Ok(frame)) = next else { break };
                if tx.send(frame).await.is_err() {
                    break; // receiver dropped
                }
            }
            // `self`, and with it the connection, is dropped here: closed.
        });
        Ok(rx)
    }

    async fn write_request(&mut self, request: &Req) -> io::Result<()> {
        let json = serde_json::to_vec(request)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let len = json.len() as u32;
        let mut msg = Vec::with_capacity(4 + json.len());
        msg.extend_from_slice(&len.to_le_bytes());
        msg.extend_from_slice(&json);
        let mut written = 0;
        while written < msg.len() {
            let n = self
                .connection
                .write(&msg[written..])
                .await
                .map_err(io::Error::other)?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::WriteZero, "write zero bytes"));
            }
            written += n;
        }
        Ok(())
    }

    async fn read_frame(&mut self) -> io::Result<Resp> {
        let mut len_bytes = [0u8; 4];
        self.read_exact(&mut len_bytes).await?;
        let len = u32::from_le_bytes(len_bytes) as usize;
        if len > MAX_FRAME_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("IPC response frame too large: {len} bytes (max {MAX_FRAME_LEN})"),
            ));
        }
        let mut buffer = vec![0u8; len];
        self.read_exact(&mut buffer).await?;
        serde_json::from_slice(&buffer).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    async fn read_exact(&mut self, buf: &mut [u8]) -> io::Result<()> {
        let mut read = 0;
        while read < buf.len() {
            let n = self
                .connection
                .read(&mut buf[read..])
                .await
                .map_err(io::Error::other)?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed",
                ));
            }
            read += n;
        }
        Ok(())
    }
}
