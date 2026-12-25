// SPDX-License-Identifier: AGPL-3.0-or-later
//! The runner's end of the daemon's wire.
//!
//! Newline-delimited JSON over stdin and stdout: the daemon sends an init frame and then
//! [`RunnerMessage`]s, and the runner answers each with one [`RunnerOutput`]. While it
//! runs an op the runner may ask the daemon something, [`RunnerOutput::HostCall`], and it
//! waits for the answer, [`RunnerOp::HostReply`].
//!
//! There is one [`RunnerChannel`] in a process, and every read and write goes through it.
//! A buffered reader reads ahead, so two of them over one stream would each take frames
//! the other was waiting for.
//!
//! One call out, one reply in. A port refuses a reply of another kind rather than read
//! it, and tells the app which kind came and nothing it held ([`unrelated_reply`]): the
//! app is owed the answer to its own call and to no other.

use kotton_wire::runner::{RunnerHostCall, RunnerHostReply, RunnerMessage, RunnerOp, RunnerOutput};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::Mutex;

/// The runner's stdin and stdout, owned once. Generic, so a test drives it in memory.
pub struct RunnerChannel<R, W> {
    io: Mutex<Streams<R, W>>,
}

struct Streams<R, W> {
    reader: BufReader<R>,
    writer: W,
}

/// What an app is told when the daemon answered `call` with a reply of another kind:
/// which kind, by [`RunnerHostReply::name`], and nothing the reply held.
pub fn unrelated_reply(call: &str, got: &RunnerHostReply) -> String {
    format!(
        "{call}: the daemon answered with {}, which is not the reply this call expects",
        got.name()
    )
}

/// Why no frame was read or written.
#[derive(Debug)]
pub enum ChannelError {
    /// The daemon closed its end, which is how the runner is told to stop.
    Eof,
    /// The stream failed.
    Fault(String),
    /// A line arrived that is not the frame it was read as. It says where in the line
    /// the decoder stopped, and not the decoder's words, which can quote the line.
    Undecodable { column: usize },
}

impl std::fmt::Display for ChannelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Eof => write!(f, "the daemon closed the channel"),
            Self::Fault(m) => write!(f, "{m}"),
            Self::Undecodable { column } => {
                write!(f, "a frame that could not be decoded, at column {column}")
            }
        }
    }
}

impl<R, W> RunnerChannel<R, W>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    pub fn new(reader: R, writer: W) -> Self {
        Self {
            io: Mutex::new(Streams {
                reader: BufReader::new(reader),
                writer,
            }),
        }
    }

    /// Read the next frame as `T`. The init frame and the ops after it are different
    /// shapes on one stream, and the caller says which it expects. Blank lines are
    /// skipped.
    pub async fn next_frame<T: serde::de::DeserializeOwned>(&self) -> Result<T, ChannelError> {
        Self::read(&mut *self.io.lock().await).await
    }

    async fn read<T: serde::de::DeserializeOwned>(
        io: &mut Streams<R, W>,
    ) -> Result<T, ChannelError> {
        let mut line = String::new();
        loop {
            line.clear();
            match io.reader.read_line(&mut line).await {
                Ok(0) => return Err(ChannelError::Eof),
                Ok(_) => {}
                Err(e) => return Err(ChannelError::Fault(format!("read: {e}"))),
            }
            if line.trim().is_empty() {
                continue;
            }
            return serde_json::from_str(line.trim())
                .map_err(|e| ChannelError::Undecodable { column: e.column() });
        }
    }

    /// Write one frame to the daemon.
    pub async fn emit(&self, output: &RunnerOutput) -> Result<(), ChannelError> {
        Self::write(&mut *self.io.lock().await, output).await
    }

    async fn write(io: &mut Streams<R, W>, output: &RunnerOutput) -> Result<(), ChannelError> {
        let fault = |e: std::io::Error| ChannelError::Fault(format!("write: {e}"));
        let mut json =
            serde_json::to_vec(output).map_err(|e| ChannelError::Fault(format!("encode: {e}")))?;
        json.push(b'\n');
        io.writer.write_all(&json).await.map_err(fault)?;
        io.writer.flush().await.map_err(fault)
    }

    /// Ask the daemon something and wait for the answer.
    ///
    /// The lock is held over both halves, so the reply read is the answer to the call
    /// written. The error is a sentence a port hands its app, and so it holds nothing a
    /// frame held: an op out of turn is named, and a line that would not decode is said
    /// not to have.
    pub async fn round_trip(&self, call: RunnerHostCall) -> Result<RunnerHostReply, String> {
        let mut io = self.io.lock().await;
        Self::write(&mut io, &RunnerOutput::HostCall { call })
            .await
            .map_err(|e| format!("write host call: {e}"))?;
        match Self::read::<RunnerMessage>(&mut io).await {
            Ok(RunnerMessage {
                op: RunnerOp::HostReply { reply },
            }) => Ok(reply),
            Ok(RunnerMessage { op }) => Err(format!(
                "expected a host reply while a call was in flight, got {}",
                op.name()
            )),
            Err(ChannelError::Eof) => Err("the daemon closed the channel mid-call".into()),
            Err(ChannelError::Undecodable { .. }) => {
                Err("the daemon's reply to this call could not be decoded".into())
            }
            Err(e) => Err(format!("read host reply: {e}")),
        }
    }
}

/// A daemon for the ports' tests: it answers every call with one reply.
#[cfg(test)]
pub(crate) mod test_daemon {
    use std::sync::Arc;

    use kotton_wire::ipc::SecretText;
    use tokio::io::{DuplexStream, ReadHalf, WriteHalf};

    use super::*;

    /// The channel a port under test is built on.
    pub(crate) type Channel = RunnerChannel<ReadHalf<DuplexStream>, WriteHalf<DuplexStream>>;

    /// The text of a message, which no call in the contract asks for.
    pub(crate) const OPENED: &str = "the harbour gate code is 4417, see you at nine";

    /// A reply that holds [`OPENED`].
    pub(crate) fn opened() -> RunnerHostReply {
        RunnerHostReply::MessageOpened {
            text: OPENED.into(),
        }
    }

    /// A session token, which no call in the contract asks for either.
    pub(crate) const TOKEN: &str = "session-7c1e9b0d4a62f835";

    /// A reply that holds [`TOKEN`].
    pub(crate) fn session() -> RunnerHostReply {
        RunnerHostReply::AuthSession {
            token: SecretText::new(TOKEN),
        }
    }

    /// One op as the daemon writes it.
    pub(crate) fn line(op: RunnerOp) -> String {
        format!(
            "{}\n",
            serde_json::to_string(&RunnerMessage { op }).unwrap()
        )
    }

    /// A channel whose daemon answers each call with `answer`, a whole line, and the
    /// calls it was sent, in order.
    pub(crate) fn writing(
        answer: String,
    ) -> (Arc<Channel>, Arc<std::sync::Mutex<Vec<RunnerHostCall>>>) {
        let (daemon, runner) = tokio::io::duplex(64 * 1024);
        let (r, w) = tokio::io::split(runner);
        let (dr, mut dw) = tokio::io::split(daemon);
        let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = Arc::clone(&asked);
        tokio::spawn(async move {
            let mut lines = BufReader::new(dr).lines();
            while let Some(line) = lines.next_line().await.ok().flatten() {
                match serde_json::from_str(&line).unwrap() {
                    RunnerOutput::HostCall { call } => seen.lock().unwrap().push(call),
                    _ => panic!("the port wrote a frame that is not a host call"),
                }
                if dw.write_all(answer.as_bytes()).await.is_err() {
                    break;
                }
            }
        });
        (Arc::new(RunnerChannel::new(r, w)), asked)
    }

    /// A channel whose daemon answers each call with `reply`.
    pub(crate) fn answering(reply: RunnerHostReply) -> Arc<Channel> {
        writing(line(RunnerOp::HostReply { reply })).0
    }

    /// `error` names the call and the reply's variant, and holds none of `held`.
    pub(crate) fn names_only(error: &str, call: &str, variant: &str, held: &[&str]) {
        assert!(
            error.starts_with(&format!("{call}: ")),
            "the error does not name {call}: {error}"
        );
        assert!(
            error.contains(variant),
            "the error does not name {variant}: {error}"
        );
        for content in held {
            assert!(
                !error.contains(content),
                "the app was shown {content:?}: {error}"
            );
        }
        assert!(
            !error.contains("<redacted>"),
            "the reply was printed: {error}"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::test_daemon::{line, opened, writing, OPENED};
    use super::*;
    use kotton_wire::runner::{RunnerInput, RunnerNetworkVerb};
    use tokio::io::duplex;

    fn call() -> RunnerHostCall {
        RunnerHostCall::Network {
            verb: RunnerNetworkVerb::ThisDevice,
        }
    }

    #[tokio::test]
    async fn a_reply_is_the_answer_to_the_call_that_asked_for_it() {
        let (channel, asked) = writing(line(RunnerOp::HostReply { reply: opened() }));
        let reply = channel.round_trip(call()).await.unwrap();
        assert!(matches!(reply, RunnerHostReply::MessageOpened { text } if text == OPENED));
        assert_eq!(*asked.lock().unwrap(), vec![call()]);
    }

    /// An op that arrives while a call waits is named, and nothing it carries is said.
    #[tokio::test]
    async fn an_op_out_of_turn_is_named_without_what_it_carries() {
        let (channel, _) = writing(line(RunnerOp::Message { msg: OPENED.into() }));
        let err = channel.round_trip(call()).await.unwrap_err();
        assert!(
            err.contains("expected a host reply") && err.contains("Message"),
            "{err}"
        );
        assert!(
            !err.contains("4417"),
            "the app was shown the message: {err}"
        );
    }

    #[tokio::test]
    async fn a_reply_that_does_not_decode_is_not_quoted() {
        let answer = r#"{"op":"host_reply","reply":{"reply":"auth_session","token":7700417}}"#;
        let (channel, _) = writing(format!("{answer}\n"));
        let err = channel.round_trip(call()).await.unwrap_err();
        assert!(err.contains("could not be decoded"), "{err}");
        assert!(
            !err.contains("7700417"),
            "the app was shown the line: {err}"
        );
    }

    /// The same between ops, where the error goes back to the daemon and to its log.
    #[tokio::test]
    async fn a_frame_that_does_not_decode_is_not_quoted() {
        let (daemon, runner) = duplex(4096);
        let (r, w) = tokio::io::split(runner);
        let channel = RunnerChannel::new(r, w);
        let (_dr, mut dw) = tokio::io::split(daemon);
        dw.write_all(b"{\"op\":\"message\",\"msg\":7700417}\n")
            .await
            .unwrap();
        let err = channel.next_frame::<RunnerMessage>().await.unwrap_err();
        assert!(matches!(err, ChannelError::Undecodable { .. }));
        assert!(!err.to_string().contains("7700417"), "{err}");
    }

    #[tokio::test]
    async fn a_channel_closed_mid_call_fails_and_does_not_hang() {
        let (daemon, runner) = duplex(4096);
        let (r, w) = tokio::io::split(runner);
        let channel = RunnerChannel::new(r, w);
        drop(daemon);
        let answered = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            channel.round_trip(call()),
        )
        .await
        .expect("the call hung on a closed channel");
        assert!(answered.is_err());
    }

    /// The init frame and an op are two shapes on one stream, and reading the first
    /// leaves the second. A blank line between them is no frame.
    #[tokio::test]
    async fn the_init_frame_is_read_and_the_op_after_it_is_still_there() {
        let init = RunnerInput {
            manifest_toml: "[app]".into(),
            wasm_path: "/tmp/app.wasm".into(),
            app_data_path: "/tmp/app.db".into(),
            envelopes: vec![],
            approved: vec![],
            revoked_ids: vec![],
            trusted_issuers: vec![],
            kel_keys: vec![],
            user_vfs_path: None,
            occupant: true,
            roots: None,
            op: RunnerOp::Launch {
                launch_args: vec![],
                surface: kotton_wire::SurfaceHandle::mint(),
            },
        };
        let (daemon, runner) = duplex(8192);
        let (r, w) = tokio::io::split(runner);
        let channel = RunnerChannel::new(r, w);
        let (_dr, mut dw) = tokio::io::split(daemon);
        let frames = format!(
            "{}\n\n{}",
            serde_json::to_string(&init).unwrap(),
            line(RunnerOp::Terminate)
        );
        dw.write_all(frames.as_bytes()).await.unwrap();

        assert!(channel.next_frame::<RunnerInput>().await.unwrap().occupant);
        let next: RunnerMessage = channel.next_frame().await.unwrap();
        assert!(matches!(next.op, RunnerOp::Terminate));
    }
}
