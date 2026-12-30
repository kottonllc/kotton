// SPDX-License-Identifier: AGPL-3.0-or-later
//! What a host is told by what started it, over the channel it was started with.
//!
//! The host a person keeps on their own computer is started by Kotton, which holds its input and
//! its output: on Unix, one end of a connected socket pair is both. The host makes no door: holding
//! the channel is the authority (`kotton_ipc::serve_inherited`). Two things can be said on it, and
//! their type has no others ([`HostStarterRequest`]). The frames of a join go out as they come, so
//! what is read and what is written are not one for one, and this is a loop of its own.

use crate::control::{self, ControlContext};
use kotton_ipc::{read_frame_within, write_frame, FrameRead, Refusal};
use kotton_session::service::tokens::SessionMap;
use kotton_wire::ipc::{HostStarterRequest, UserResponse};
use std::io;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;

/// Serve what `input` asks, to `output`, until either ends. **A frame that is neither request is
/// refused and the next is read**; one whose end cannot be found leaves nothing to read on from,
/// and is an error.
pub(crate) async fn serve(
    ctx: &ControlContext,
    input: impl AsyncRead + Unpin,
    mut output: impl AsyncWrite + Unpin,
) -> io::Result<()> {
    let mut joining = None;
    let mut asking = std::pin::pin!(next(input));
    loop {
        let answer = tokio::select! {
            // A join that has said how it ended is over before the next is read.
            biased;
            frame = frame_of(&mut joining, &ctx.sessions) => frame,
            (input, asked) = &mut asking => {
                asking.set(next(input));
                match asked {
                    FrameRead::EndOfStream => return Ok(()),
                    FrameRead::Refused(refusal @ Refusal::Undecodable { .. }) => UserResponse::Error {
                        message: format!("a host is told to join or whether the digits matched, and this was neither: {refusal}"),
                    },
                    FrameRead::Refused(refusal) => return Err(refusal.into()),
                    FrameRead::Frame(HostStarterRequest::Join { .. }) if joining.is_some() => UserResponse::Error {
                        message: "a join is under way, so a second was not begun".into(),
                    },
                    FrameRead::Frame(HostStarterRequest::Join { user_id, code }) => {
                        let join = match on_this_computer(code.expose()) {
                            Ok(()) => control::join(ctx, user_id, &code, None).await,
                            Err(refused) => Err(refused),
                        };
                        match join {
                            Ok(frames) => {
                                joining = Some(frames);
                                continue;
                            }
                            Err(e) => e.into(),
                        }
                    }
                    FrameRead::Frame(HostStarterRequest::Digits { token, matches }) => {
                        kotton_peer::daemon::nodes::confirm_code(&ctx.pending_confirms, token.expose().to_owned(), matches).await?
                    }
                }
            }
        };
        if write_frame(&mut output, &answer).await.is_err() {
            return Ok(());
        }
    }
}

/// The next frame of `input`, with `input` to read the one after from. A read that was begun is
/// never dropped part of the way.
async fn next<R: AsyncRead + Unpin>(mut input: R) -> (R, FrameRead<HostStarterRequest>) {
    let asked = read_frame_within::<HostStarterRequest, _>(&mut input, HostStarterRequest::MOST).await;
    (input, asked)
}

/// The next frame of the join under way, which is over once it has said how it ended; never, where
/// there is none. The session a completed join makes is ended here and its token not said: nothing
/// on this channel takes one.
async fn frame_of(joining: &mut Option<mpsc::Receiver<UserResponse>>, sessions: &SessionMap) -> UserResponse {
    let Some(frames) = joining else { return std::future::pending().await };
    let mut frame = frames.recv().await.unwrap_or_else(|| UserResponse::PairFailed {
        reason: "the join ended and did not say how".into(),
    });
    if let UserResponse::PairingComplete { session_token, .. } = &mut frame {
        if let Some(token) = session_token.take() {
            sessions.write().unwrap().remove(token.expose());
        }
    }
    if matches!(frame, UserResponse::PairingComplete { .. } | UserResponse::PairFailed { .. } | UserResponse::Error { .. }) {
        *joining = None;
    }
    frame
}

/// That `code` names a ceremony that listens on this computer: no other is dialled from here, and
/// none is looked for on the network.
fn on_this_computer(code: &str) -> io::Result<()> {
    let (_, at) = kotton_peer::pairing::parse_connection_code(code)
        .map_err(|e| io::Error::other(format!("invalid connection code: {e}")))?;
    if at.ip().is_loopback() {
        return Ok(());
    }
    Err(io::Error::other("the code names an address that is not this computer's own, so nothing was joined"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{instance, Vault};
    use kotton_peer::pairing::{encode_connection_code, open_pair_listener, run_enroll_issuer_committed, Ceremony, EnrolledNode};
    use kotton_ipc::read_frame;
    use kotton_wire::ipc::{SecretText, VaultRequest};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::DuplexStream;
    use tokio::task::JoinHandle;

    const LOOPBACK: std::net::IpAddr = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

    const WITHIN: Duration = Duration::from_secs(30);

    async fn within<T>(what: &str, waits: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(WITHIN, waits).await.unwrap_or_else(|_| panic!("{what}: not in {WITHIN:?}"))
    }

    /// A host that serves over its input and its output, as its starter has it.
    struct Started {
        input: DuplexStream,
        output: DuplexStream,
        serving: JoinHandle<io::Result<()>>,
        sessions: SessionMap,
        db: Arc<sqlx::SqlitePool>,
    }

    impl Started {
        /// The host of `state`, which is handed `door` as one that serves a door is.
        async fn at(state: &std::path::Path, door: kotton_sys::ipc::IpcEndpoint) -> Self {
            let secrets = Arc::new(kotton_secret::MemorySecrets::new());
            let host = Vault::new_with_base_and_secrets(state.to_owned(), door, secrets).await.expect("it starts");
            let ((input, its_input), (output, its_output)) = (tokio::io::duplex(1024), tokio::io::duplex(1024));
            let (sessions, db) = (Arc::clone(&host.control.sessions), Arc::clone(&host.control.peer.db));
            let serving = tokio::spawn(Arc::new(host).run_for_its_starter(its_input, its_output));
            Self { input, output, serving, sessions, db }
        }

        async fn tell(&mut self, request: &HostStarterRequest) {
            write_frame(&mut self.input, request).await.expect("it is told");
        }

        async fn join(&mut self, code: &str) {
            self.tell(&HostStarterRequest::Join { user_id: "lee".into(), code: SecretText::new(code) }).await;
        }

        async fn digits(&mut self, token: SecretText, matches: bool) {
            self.tell(&HostStarterRequest::Digits { token, matches }).await;
        }

        async fn says(&mut self) -> UserResponse {
            match within("it answers", read_frame(&mut self.output)).await {
                FrameRead::Frame(answer) => answer,
                FrameRead::EndOfStream | FrameRead::Refused(_) => panic!("it answered no frame"),
            }
        }

        /// What it says to a join, up to the digits it shows.
        async fn shows(&mut self) -> (SecretText, u32) {
            assert!(matches!(self.says().await, UserResponse::PairConnecting));
            match self.says().await {
                UserResponse::PairShowCode { token, sas, .. } => (token, sas),
                other => panic!("it showed no digits: {}", other.name()),
            }
        }

        /// Whether the join was completed, once it has ended.
        async fn ends(&mut self) -> bool {
            loop {
                match self.says().await {
                    UserResponse::PairingComplete { .. } => return true,
                    UserResponse::PairFailed { .. } | UserResponse::Error { .. } => return false,
                    _ => {}
                }
            }
        }

        async fn let_go(self) {
            drop(self.input);
            within("it ends with its input", self.serving).await.unwrap().expect("that is no failure");
        }
    }

    /// A state a host was made at, and a door of the case's own. The first two go with the case.
    async fn a_host() -> (tempfile::TempDir, Option<tempfile::TempDir>, Started) {
        let state = instance::tests::a_state_dir();
        instance::tests::created(state.path()).await;
        let (dir, door) = control::tests::a_door();
        let host = Started::at(state.path(), door).await;
        (state, dir, host)
    }

    /// Says yes to the digits, and which they were.
    struct SaysYes(mpsc::UnboundedSender<u32>);

    #[async_trait::async_trait]
    impl kotton_peer::pair_channel::SasConfirmer for SaysYes {
        async fn confirm(&self, sas: u32, _peer_label: Option<&str>) -> bool {
            self.0.send(sas).is_ok()
        }
    }

    struct RecordsAny;

    #[async_trait::async_trait]
    impl kotton_peer::pairing::JoinerRow for RecordsAny {
        async fn refused_for(&self, _key: &kotton_crypto::ed25519::VerifyingKey) -> io::Result<Option<String>> {
            Ok(None)
        }
    }

    /// A ceremony of lee's that listens on this computer: its code, the digits it derives, and what
    /// it came to.
    async fn a_ceremony() -> (String, mpsc::UnboundedReceiver<u32>, JoinHandle<anyhow::Result<EnrolledNode>>) {
        let (at, _, listener) = open_pair_listener(Ceremony::IssuerListens, 0, WITHIN.as_secs()).await.unwrap();
        let sid = rand::random();
        let (says, digits) = mpsc::unbounded_channel();
        let runs = tokio::spawn(async move {
            let (person, device) = (ed25519_dalek::SigningKey::from_bytes(&[11; 32]), ed25519_dalek::SigningKey::from_bytes(&[42; 32]));
            let log = vec![kotton_crypto::kel_verify::build_fresh_inception(&person)];
            let blind = kotton_schemas::membership::Posture::BlindStorage;
            let (yes, within) = (SaysYes(says), WITHIN.as_secs());
            run_enroll_issuer_committed(
                &person, &device, sid, None, blind, "desk", None, listener, within, log, None, vec![], &yes, &RecordsAny,
            )
            .await
        });
        (encode_connection_code(&sid, (LOOPBACK, at.port()).into()), digits, runs)
    }

    /// **Told to join over its input, a host writes that join's frames to its output**, under its
    /// own key, to the one that completes it. Then it may be told to join again.
    #[tokio::test]
    async fn a_host_told_to_join_over_its_input_writes_the_joins_frames_to_its_output() {
        let (_state, _dir, mut host) = a_host().await;
        for _ in 0..2 {
            let (code, mut digits, runs) = a_ceremony().await;
            host.join(&code).await;
            let (token, shown) = host.shows().await;
            assert_eq!(within("the ceremony derives digits", digits.recv()).await, Some(shown));
            host.digits(token, true).await;
            assert!(host.ends().await, "the join did not complete");
            within("the ceremony ends", runs).await.unwrap().expect("it admits the host");
        }
        host.let_go().await;
    }

    /// **A host that kept a device which did not record it keeps it again when it is asked to**: the
    /// second admission completes as the first did, and the host holds one row for the device.
    #[tokio::test]
    async fn a_second_admission_after_the_host_kept_and_the_device_did_not() {
        let (_state, _dir, mut host) = a_host().await;
        for admission in ["the first", "the second"] {
            // What the ceremony came to is dropped here, as by a device that stopped before it wrote.
            let (code, _digits, runs) = a_ceremony().await;
            host.join(&code).await;
            let (token, _) = host.shows().await;
            host.digits(token, true).await;
            assert!(host.ends().await, "{admission} did not complete");
            within("the ceremony ends", runs).await.unwrap().expect("the host says it kept");
            let rows = kotton_peer::daemon::db::list_paired_nodes(&host.db, "lee").await.unwrap();
            assert_eq!(rows.len(), 1, "{admission}: {rows:?}");
        }
        host.let_go().await;
    }

    /// **A join told over its input leaves no session and says no token.**
    #[tokio::test]
    async fn a_join_told_over_its_input_leaves_no_session() {
        let (_state, _dir, mut host) = a_host().await;
        let (code, _digits, runs) = a_ceremony().await;
        host.join(&code).await;
        let (token, _) = host.shows().await;
        host.digits(token, true).await;
        let said = loop {
            match host.says().await {
                UserResponse::PairingComplete { session_token, .. } => break session_token,
                UserResponse::PairFailed { reason } => panic!("{reason}"),
                _ => {}
            }
        };
        assert_eq!(said, None);
        assert!(host.sessions.read().unwrap().is_empty(), "a session was left");
        within("the ceremony ends", runs).await.unwrap().expect("it admits the host");
        host.let_go().await;
    }

    /// **A verdict told over its input is the ceremony's**: a no ends it, and nothing is joined.
    #[tokio::test]
    async fn a_verdict_over_its_input_reaches_the_ceremony_that_waits() {
        let (_state, _dir, mut host) = a_host().await;
        let (code, _digits, runs) = a_ceremony().await;
        host.join(&code).await;
        let (token, _) = host.shows().await;
        host.digits(token, false).await;
        assert!(!host.ends().await, "it joined over a no");
        assert!(within("the ceremony ends", runs).await.unwrap().is_err());
        host.let_go().await;
    }

    /// **A frame that is neither request is refused, and the host goes on**: a verb of the door
    /// among them.
    #[tokio::test]
    async fn a_frame_that_is_neither_is_refused_and_the_host_goes_on() {
        let (_state, _dir, mut host) = a_host().await;
        for _ in 0..2 {
            write_frame(&mut host.input, &VaultRequest::Tenants).await.unwrap();
            let UserResponse::Error { message } = host.says().await else { panic!("it was not refused") };
            assert!(message.contains("this was neither"), "{message}");
        }
        host.digits(SecretText::new("of no ceremony"), true).await;
        assert!(matches!(host.says().await, UserResponse::PairConfirmAck));
        host.let_go().await;
    }

    #[tokio::test]
    async fn a_second_join_while_one_runs_is_refused() {
        let (_state, _dir, mut host) = a_host().await;
        let (code, _digits, runs) = a_ceremony().await;
        host.join(&code).await;
        let (token, _) = host.shows().await;
        host.join(&code).await;
        let UserResponse::Error { message } = host.says().await else { panic!("a second was begun") };
        assert_eq!(message, "a join is under way, so a second was not begun");
        host.digits(token, true).await;
        assert!(host.ends().await, "the first was ended by the second");
        within("the ceremony ends", runs).await.unwrap().expect("it admits the host");
        host.let_go().await;
    }

    /// **A host joins a ceremony on its own computer and dials no other**, and looks for none.
    #[tokio::test]
    async fn a_code_that_names_another_computer_is_refused_before_it_is_dialled() {
        let (_state, _dir, mut host) = a_host().await;
        let at = |at: &str| encode_connection_code(&[9; 16], at.parse().unwrap());
        for (code, why) in [
            (at("192.0.2.7:7710"), "not this computer's own"),
            (at("0.0.0.0:7710"), "not this computer's own"),
            (at("[2001:db8::7]:7710"), "not this computer's own"),
            (String::new(), "invalid connection code"),
        ] {
            host.join(&code).await;
            let UserResponse::Error { message } = host.says().await else { panic!("{code} was dialled") };
            assert!(message.contains(why), "{message}");
        }
        host.let_go().await;
    }

    /// **A host started by its keeper serves with no door**, even where it is handed one.
    #[tokio::test]
    async fn a_host_started_by_its_keeper_binds_no_door() {
        let state = instance::tests::a_state_dir();
        instance::tests::created(state.path()).await;
        let (_dir, door) = control::tests::a_door();
        let mut host = Started::at(state.path(), door.clone()).await;
        host.digits(SecretText::new("of no ceremony"), true).await;
        assert!(matches!(host.says().await, UserResponse::PairConfirmAck), "it does not serve");
        assert!(control::connect_to_door(&door).await.is_err(), "something answers at the door");
        #[cfg(unix)]
        {
            let kotton_sys::ipc::IpcEndpoint::UnixSocket(path) = &door;
            assert!(!path.exists());
        }
        host.let_go().await;
    }

    /// A host serves while its starter's input is open, ends when that is closed, a join under way
    /// or none, and lets its state go: the next host starts on it.
    #[tokio::test]
    async fn serving_ends_when_its_starters_input_ends() {
        let state = instance::tests::a_state_dir();
        instance::tests::created(state.path()).await;
        for joins in [false, true, false] {
            let (_dir, door) = control::tests::a_door();
            let mut host = Started::at(state.path(), door).await;
            let ceremony = a_ceremony().await;
            if joins {
                host.join(&ceremony.0).await;
                host.shows().await;
            }
            assert!(!host.serving.is_finished());
            host.let_go().await;
        }
    }

    /// A frame longer than any request is the end of the channel, and an error; so are words that
    /// are no frame.
    #[tokio::test]
    async fn a_frame_over_the_most_ends_the_host() {
        use tokio::io::AsyncWriteExt as _;
        let over = u32::try_from(HostStarterRequest::MOST + 1).unwrap().to_le_bytes();
        for sent in [&over[..], b"not a frame of this channel"] {
            let (_state, _dir, mut host) = a_host().await;
            host.input.write_all(sent).await.unwrap();
            let ended = within("it ends", host.serving).await.unwrap();
            assert_eq!(ended.unwrap_err().kind(), io::ErrorKind::InvalidData);
        }
    }
}
