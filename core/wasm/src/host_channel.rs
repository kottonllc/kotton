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

use kotton_wire::runner::{
    RunnerFileVerb, RunnerHostCall, RunnerHostReply, RunnerMessage, RunnerOp, RunnerOutput,
};
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::sync::Mutex;

use crate::limits::{over_frame, DAEMON_FRAME_MAX, OVER_DAEMON_FRAME};

/// The runner's stdin and stdout, owned once. Generic, so a test drives it in memory.
pub struct RunnerChannel<R, W> {
    io: Mutex<Streams<R, W>>,
}

struct Streams<R, W> {
    reader: BufReader<R>,
    writer: W,
    /// The daemon sent a frame over the cap. What follows in the stream is the rest of that
    /// frame, so nothing more is written, and the runner ends when it has an answer to write.
    ended: bool,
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
    /// The frame would be longer than the bytes a frame of its kind may be, which it holds.
    /// None of it was written.
    OverLimit(usize),
    /// The daemon's frame is longer than the 16 MiB one of its frames may be. It was read no
    /// further, and this channel answers nothing after it.
    Ended,
}

/// The frame of `output`, a call, of at most `most` bytes. One that is over is refused before
/// a file's bytes are encoded for it.
fn call_frame(mut output: RunnerOutput, most: usize) -> Result<Vec<u8>, ChannelError> {
    measure_write(&mut output, most)?;
    encode(&output, most)
}

/// Refuse a file write whose frame would be over `most` bytes, without encoding the file.
///
/// A file's bytes cross as one base64 string, which is built whole before a byte of it is
/// written. Its length follows from the file's, so the frame is measured as that length and
/// the frame of the same write with no bytes in it. No other call has such a field.
fn measure_write(output: &mut RunnerOutput, most: usize) -> Result<(), ChannelError> {
    fn file(output: &mut RunnerOutput) -> Option<&mut Vec<u8>> {
        match output {
            RunnerOutput::HostCall {
                call:
                    RunnerHostCall::Files {
                        verb:
                            RunnerFileVerb::Write { data, .. } | RunnerFileVerb::Replace { data, .. },
                        ..
                    },
            } => Some(data),
            _ => None,
        }
    }
    let Some(data) = file(output).map(std::mem::take) else {
        return Ok(());
    };
    let string = data.len().div_ceil(3).saturating_mul(4);
    encode(output, most.saturating_sub(string)).map_err(|e| match e {
        ChannelError::OverLimit(_) => ChannelError::OverLimit(most),
        other => other,
    })?;
    if let Some(field) = file(output) {
        *field = data;
    }
    Ok(())
}

/// `output` as one line of at most `most` bytes, its newline included. It is measured as it
/// is encoded, and given up at the write that would pass `most`, so no more than that is held
/// of the line. A file's base64 string is held whole beside it while it is written, and
/// [`measure_write`] is what keeps one that will not fit from being made.
fn encode(output: &RunnerOutput, most: usize) -> Result<Vec<u8>, ChannelError> {
    struct UpTo {
        line: Vec<u8>,
        most: usize,
        over: bool,
    }
    impl std::io::Write for UpTo {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if bytes.len() > self.most - self.line.len() {
                self.over = true;
                return Err(std::io::ErrorKind::FileTooLarge.into());
            }
            self.line.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut to = UpTo {
        line: Vec::new(),
        most: most.saturating_sub(1),
        over: false,
    };
    match serde_json::to_writer(&mut to, output) {
        Ok(()) => {
            to.line.push(b'\n');
            Ok(to.line)
        }
        Err(_) if to.over => Err(ChannelError::OverLimit(most)),
        Err(e) => Err(ChannelError::Fault(format!("encode: {e}"))),
    }
}

/// The frame that answers an op. An answer over the cap of its kind
/// ([`RunnerOutput::frame_max`]) is not sent, and an error that names the cap is sent in its
/// place, so an op always has its one answer.
pub fn answer_frame(output: &RunnerOutput) -> Result<Vec<u8>, ChannelError> {
    match encode(output, output.frame_max()) {
        Err(ChannelError::OverLimit(most)) => {
            let error = RunnerOutput::Error {
                message: format!("over the limit: an answer may be {most} bytes"),
            };
            encode(&error, error.frame_max())
        }
        encoded => encoded,
    }
}

impl std::fmt::Display for ChannelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Eof => write!(f, "the daemon closed the channel"),
            Self::Fault(m) => write!(f, "{m}"),
            Self::Undecodable { column } => {
                write!(f, "a frame that could not be decoded, at column {column}")
            }
            Self::OverLimit(most) => write!(f, "{}", over_frame(*most)),
            Self::Ended => write!(f, "{OVER_DAEMON_FRAME}"),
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
                ended: false,
            }),
        }
    }

    /// Read the next frame as `T`. The init frame and the ops after it are different
    /// shapes on one stream, and the caller says which it expects. Blank lines are
    /// skipped. A line over the cap (`DAEMON_FRAME_MAX`) ends the channel, and a channel
    /// that ended reads nothing more.
    pub async fn next_frame<T: serde::de::DeserializeOwned>(&self) -> Result<T, ChannelError> {
        Self::read(&mut *self.io.lock().await).await
    }

    async fn read<T: serde::de::DeserializeOwned>(
        io: &mut Streams<R, W>,
    ) -> Result<T, ChannelError> {
        if io.ended {
            return Err(ChannelError::Ended);
        }
        let mut line = Vec::new();
        loop {
            line.clear();
            let mut frame = (&mut io.reader).take(DAEMON_FRAME_MAX as u64 + 1);
            match frame.read_until(b'\n', &mut line).await {
                Ok(0) => return Err(ChannelError::Eof),
                Ok(read) if read > DAEMON_FRAME_MAX => {
                    io.ended = true;
                    return Err(ChannelError::Ended);
                }
                Ok(_) => {}
                Err(e) => return Err(ChannelError::Fault(format!("read: {e}"))),
            }
            if line.trim_ascii().is_empty() {
                continue;
            }
            return serde_json::from_slice(line.trim_ascii())
                .map_err(|e| ChannelError::Undecodable { column: e.column() });
        }
    }

    /// Answer an op: write [`answer_frame`] to the daemon.
    pub async fn emit(&self, output: &RunnerOutput) -> Result<(), ChannelError> {
        let frame = answer_frame(output)?;
        Self::write(&mut *self.io.lock().await, &frame).await
    }

    async fn write(io: &mut Streams<R, W>, frame: &[u8]) -> Result<(), ChannelError> {
        if io.ended {
            return Err(ChannelError::Ended);
        }
        let fault = |e: std::io::Error| ChannelError::Fault(format!("write: {e}"));
        io.writer.write_all(frame).await.map_err(fault)?;
        io.writer.flush().await.map_err(fault)
    }

    /// Ask the daemon something and wait for the answer.
    ///
    /// The lock is held over both halves, so the reply read is the answer to the call
    /// written. The error is a sentence a port hands its app, and so it holds nothing a
    /// frame held: an op out of turn is named, and a line that would not decode is said
    /// not to have. A call over the frame cap is refused with nothing written.
    pub async fn round_trip(&self, call: RunnerHostCall) -> Result<RunnerHostReply, String> {
        let output = RunnerOutput::HostCall { call };
        let most = output.frame_max();
        let frame = call_frame(output, most).map_err(|e| e.to_string())?;
        let mut io = self.io.lock().await;
        Self::write(&mut io, &frame)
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

    use kotton_wire::runner::RunnerIdentity;
    use tokio::io::{DuplexStream, ReadHalf, WriteHalf};

    use super::*;

    /// The channel a port under test is built on.
    pub(crate) type Channel = RunnerChannel<ReadHalf<DuplexStream>, WriteHalf<DuplexStream>>;

    /// A person's identifier.
    pub(crate) const PERSON: &str = "did:kel:EHarbourGateCodeIs4417";

    /// A reply that holds [`PERSON`], which one call in the contract asks for.
    pub(crate) fn person() -> RunnerHostReply {
        RunnerHostReply::AuthIdentityRead {
            identity: RunnerIdentity {
                user_id: "u1".into(),
                display_name: None,
                did: PERSON.into(),
                registered_at: 0,
            },
        }
    }

    /// What the daemon said of a surface.
    pub(crate) const SAID: &str = "the window called harbour-7c1e9b0d";

    /// A reply that holds [`SAID`], which answers a surface's calls and no other.
    pub(crate) fn surface_failed() -> RunnerHostReply {
        RunnerHostReply::SurfaceFailed { message: SAID.into() }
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
    use super::test_daemon::{line, person, writing, PERSON};
    use super::*;
    use crate::limits::{COPIES, LAUNCHES, PATCHES, RAISES};
    use kotton_wire::runner::{
        LaunchRequest, RunnerDriveCardAsk, RunnerInput, RunnerNetworkVerb, RunnerOutsideAsk, RunnerTransferAsk, SurfacePatch, ANSWER_FRAME_MAX, CALL_FRAME_MAX,
        WRITE_FRAME_MAX,
    };
    use kotton_wire::SurfaceHandle;
    use tokio::io::duplex;

    fn call() -> RunnerHostCall {
        RunnerHostCall::Network {
            verb: RunnerNetworkVerb::ThisDevice,
        }
    }

    #[tokio::test]
    async fn a_reply_is_the_answer_to_the_call_that_asked_for_it() {
        let (channel, asked) = writing(line(RunnerOp::HostReply { reply: person() }));
        let reply = channel.round_trip(call()).await.unwrap();
        assert_eq!(reply, person());
        assert_eq!(*asked.lock().unwrap(), vec![call()]);
    }

    /// An op that arrives while a call waits is named, and nothing it carries is said.
    #[tokio::test]
    async fn an_op_out_of_turn_is_named_without_what_it_carries() {
        let (channel, _) = writing(line(RunnerOp::Message { msg: PERSON.into() }));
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

    /// A frame is encoded up to its cap, newline included, and not a byte past it.
    #[test]
    fn a_frame_is_encoded_up_to_its_cap() {
        let output = RunnerOutput::HostCall { call: call() };
        let whole = encode(&output, WRITE_FRAME_MAX).unwrap();
        assert_eq!(whole.last(), Some(&b'\n'));
        assert_eq!(encode(&output, whole.len()).unwrap(), whole);
        assert!(matches!(
            encode(&output, whole.len() - 1),
            Err(ChannelError::OverLimit(_))
        ));
    }

    /// A write is measured to the byte without its file being encoded, whatever the base64
    /// pads: a frame of exactly the cap passes, as it was, and a byte over is refused.
    #[test]
    fn a_write_is_measured_before_its_file_is_encoded() {
        let path = || "/notes/\u{1}\"a\"".to_string();
        let write = |data| RunnerFileVerb::Write { path: path(), data };
        let replace = |data| RunnerFileVerb::Replace { path: path(), data };
        let verbs = [0, 1, 2, 3, 4, 3000].map(|len| vec![0xff; len]);
        for verb in verbs.iter().cloned().map(write).chain(verbs.iter().cloned().map(replace)) {
            let call = RunnerHostCall::Files { verb, drive: 1 };
            let whole = encode(&RunnerOutput::HostCall { call: call.clone() }, WRITE_FRAME_MAX).unwrap();
            let mut output = RunnerOutput::HostCall { call: call.clone() };
            measure_write(&mut output, whole.len()).unwrap();
            assert_eq!(encode(&output, WRITE_FRAME_MAX).unwrap(), whole);
            let over = measure_write(&mut output, whole.len() - 1);
            assert!(matches!(over, Err(ChannelError::OverLimit(_))));

            let output = RunnerOutput::HostCall { call };
            assert_eq!(call_frame(output.clone(), whole.len()).unwrap(), whole);
            let over = call_frame(output, whole.len() - 1);
            assert!(matches!(over, Err(ChannelError::OverLimit(_))));
        }
    }

    /// The answer to a call that filled every queue, in the bytes JSON makes the longest,
    /// is sent as it is. An answer that is over a frame goes as an error naming the cap.
    #[test]
    fn full_queues_fit_in_an_answer_and_a_larger_answer_is_an_error() {
        let surface = SurfaceHandle::mint();
        let (each, rest) = (PATCHES.bytes / PATCHES.count, PATCHES.bytes % PATCHES.count);
        assert_eq!(rest, 0);
        let patch = SurfacePatch {
            surface,
            patch: vec![0xff; each],
        };
        let launch = LaunchRequest {
            app_nsid: "\u{1}".repeat(LAUNCHES.bytes / LAUNCHES.count),
            name: Some(String::new()),
            args: vec![],
        };
        let path = "\u{1}".repeat(COPIES.bytes / COPIES.count);
        let full = answer_frame(&RunnerOutput::InputHandled {
            patches: vec![patch; PATCHES.count],
            launches: vec![launch; LAUNCHES.count],
            raises: vec![surface; RAISES.count],
            transfer: Some(RunnerTransferAsk::SavingOut { drive: u32::MAX, paths: vec![path; COPIES.count] }),
            outside: Some(RunnerOutsideAsk { drive: u32::MAX, path: "\u{1}".repeat(2 * crate::limits::PATH_MAX) }),
            drive_card: Some(RunnerDriveCardAsk::Settings { drive: u32::MAX }),
        })
        .unwrap();
        assert!(full.starts_with(br#"{"result":"input_handled""#));
        assert!(full.len() <= ANSWER_FRAME_MAX);

        let patch = SurfacePatch { surface, patch: vec![0; ANSWER_FRAME_MAX / 4 * 3] };
        let launched = RunnerOutput::Launched { patches: vec![patch], launches: vec![], raises: vec![] };
        let error = RunnerOutput::Error { message: "a".repeat(CALL_FRAME_MAX) };
        for (over, cap) in [(launched, ANSWER_FRAME_MAX), (error, CALL_FRAME_MAX)] {
            let frame = answer_frame(&over).unwrap();
            let RunnerOutput::Error { message } = serde_json::from_slice(&frame).unwrap() else {
                panic!("it is not an error")
            };
            assert!(
                message.starts_with("over the limit: ") && message.contains(&cap.to_string()),
                "{message}"
            );
        }
    }

    /// A call over a frame is refused with nothing written, so the next call has its own
    /// answer.
    #[tokio::test]
    async fn a_call_over_a_frame_is_not_sent() {
        let (channel, asked) = writing(line(RunnerOp::HostReply { reply: person() }));
        let write = RunnerFileVerb::Write {
            path: "/notes/a".into(),
            data: vec![0; WRITE_FRAME_MAX / 4 * 3],
        };
        let read = RunnerFileVerb::Read { path: "a".repeat(CALL_FRAME_MAX), offset: 0, length: 1 };
        for (verb, cap) in [(write, WRITE_FRAME_MAX), (read, CALL_FRAME_MAX)] {
            let err = channel.round_trip(RunnerHostCall::Files { verb, drive: 1 }).await.unwrap_err();
            assert!(err.starts_with("over the limit: ") && err.contains(&cap.to_string()), "{err}");
        }
        channel.round_trip(call()).await.unwrap();
        assert_eq!(*asked.lock().unwrap(), vec![call()]);
    }

    /// **A daemon's frame over the cap ends the channel.** What waits for it is told, and
    /// nothing is written after it, so the runner has no answer to give and ends. One of
    /// exactly the cap is read.
    #[tokio::test]
    async fn a_frame_over_the_cap_ends_the_channel() {
        let reply = serde_json::to_string(&RunnerMessage {
            op: RunnerOp::HostReply { reply: person() },
        })
        .unwrap();
        // Spaces before the newline, to `len` bytes with it.
        let padded = |len: usize| format!("{reply}{}\n", " ".repeat(len - 1 - reply.len()));
        let (channel, _) = writing(padded(DAEMON_FRAME_MAX));
        channel.round_trip(call()).await.unwrap();

        let (channel, asked) = writing(padded(DAEMON_FRAME_MAX + 1));
        let err = channel.round_trip(call()).await.unwrap_err();
        assert!(err.contains(OVER_DAEMON_FRAME), "{err}");
        assert!(OVER_DAEMON_FRAME.contains(&DAEMON_FRAME_MAX.to_string()));
        channel.round_trip(call()).await.unwrap_err();
        let answer = RunnerOutput::SurfaceErrorHandled;
        let ended = channel.emit(&answer).await.unwrap_err();
        assert!(matches!(ended, ChannelError::Ended));
        assert_eq!(asked.lock().unwrap().len(), 1, "it wrote after the end");
        let read = channel.next_frame::<RunnerMessage>().await.unwrap_err();
        assert!(matches!(read, ChannelError::Ended), "it read after the end");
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
            given: Default::default(),
            for_a_person: false,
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
