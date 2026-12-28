// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kotton-runner` as the daemon meets it: a process, its stdin and its stdout.

mod guest;

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use kotton_wire::ipc::types::InputEventPayload;
use kotton_wire::runner::{
    RunnerDrive, RunnerFileVerb, RunnerGrantedPath, RunnerHostCall, RunnerHostReply,
    RunnerInstanceVerb, RunnerMessage, RunnerNetworkVerb,
    RunnerPathKind, RunnerRoots, RunnerThisDevice,
};
use kotton_wire::{RunnerInput, RunnerOp, RunnerOutput, SurfaceHandle};

/// An app that reads 64 bytes of `today.md` from the seventh through its first directory when
/// it is sent `!read`, and commits what it was answered: the bytes, or the error.
fn reads_a_file() -> Vec<u8> {
    guest::app(
        r#"(import "kotton:app/files" "preopens" (func $preopens (param i32)))
           (import "kotton:app/files" "[method]directory.read" (func $read (param i32 i32 i32 i64 i32 i32)))
           (data (i32.const 96) "today.md")"#,
        r#"(call $preopens (global.get $ret))
           (call $read (i32.load (i32.load (global.get $ret))) (i32.const 96) (i32.const 8) (i64.const 7) (i32.const 64) (global.get $ret))
           (call $say (i32.load offset=4 (global.get $ret)) (i32.load offset=8 (global.get $ret)))"#,
    )
}

/// An app that asks what this device is called when it is sent `!`, and commits the name.
fn names_this_device() -> Vec<u8> {
    guest::app(
        r#"(import "kotton:app/network" "this-device" (func $this-device (param i32)))"#,
        r#"(call $this-device (global.get $ret))
           (call $say (i32.load offset=4 (global.get $ret)) (i32.load offset=8 (global.get $ret)))"#,
    )
}

/// A runner and the app it was started with.
struct Runner {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    _files: tempfile::TempDir,
}

/// The init frame for `component`, launched on a new surface, and where the component is.
fn init(component: &[u8]) -> (RunnerInput, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let wasm = dir.path().join("app.wasm");
    std::fs::write(&wasm, component).unwrap();
    let input = RunnerInput {
        manifest_toml: "[app]\nid = \"sh.kotton.test-app\"\nname = \"Test\"\nversion = \"0.1.0\"\n"
            .into(),
        wasm_path: wasm.to_str().unwrap().into(),
        given: Default::default(),
        for_a_person: false,
        occupant: false,
        roots: None,
        op: RunnerOp::Launch {
            launch_args: vec![],
            surface: SurfaceHandle::mint(),
        },
    };
    (input, dir)
}

fn spawn(args: &[&str], env: &[(&str, &str)], stderr: Stdio) -> Child {
    Command::new(env!("CARGO_BIN_EXE_kotton-runner"))
        .args(args)
        .envs(env.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(stderr)
        .spawn()
        .unwrap()
}

impl Runner {
    /// Start `component` with what `change` makes of its init frame.
    fn start(
        component: &[u8],
        env: &[(&str, &str)],
        change: impl FnOnce(&mut RunnerInput),
    ) -> Self {
        Self::start_writing_to(Stdio::inherit(), component, env, change)
    }

    /// [`Self::start`], with the runner's standard error sent to `stderr`.
    fn start_writing_to(
        stderr: Stdio,
        component: &[u8],
        env: &[(&str, &str)],
        change: impl FnOnce(&mut RunnerInput),
    ) -> Self {
        let (mut input, files) = init(component);
        change(&mut input);
        let mut child = spawn(&["--long-lived"], env, stderr);
        let stdin = child.stdin.take();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let mut runner = Self {
            child,
            stdin,
            stdout,
            _files: files,
        };
        runner.write(&serde_json::to_string(&input).unwrap());
        runner
    }

    /// [`Self::start`], through a launch that went well.
    fn launched(
        component: &[u8],
        env: &[(&str, &str)],
        change: impl FnOnce(&mut RunnerInput),
    ) -> Self {
        let mut runner = Self::start(component, env, change);
        let RunnerOutput::Launched { patches, .. } = runner.answer() else {
            panic!("the app did not launch")
        };
        assert_eq!(patches[0].patch, b"launched");
        runner
    }

    fn write(&mut self, line: &str) {
        let stdin = self.stdin.as_mut().unwrap();
        writeln!(stdin, "{line}").unwrap();
        stdin.flush().unwrap();
    }

    fn send(&mut self, op: RunnerOp) {
        self.write(&serde_json::to_string(&RunnerMessage { op }).unwrap());
    }

    fn answer(&mut self) -> RunnerOutput {
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        serde_json::from_str(&line).expect("the runner answered a frame")
    }

    /// The error the runner answered.
    fn error(&mut self) -> String {
        match self.answer() {
            RunnerOutput::Error { message } => message,
            _ => panic!("the runner did not answer an error"),
        }
    }

    /// What the app committed while it handled the message it was last sent.
    fn said(&mut self) -> Vec<u8> {
        match self.answer() {
            RunnerOutput::MessageHandled { patches, .. } => {
                patches.into_iter().flat_map(|p| p.patch).collect()
            }
            _ => panic!("the message was not handled"),
        }
    }

    fn message(&mut self, msg: &str) {
        self.send(RunnerOp::Message { msg: msg.into() });
    }

    /// The host call the runner is waiting on.
    fn call(&mut self) -> RunnerHostCall {
        match self.answer() {
            RunnerOutput::HostCall { call } => call,
            _ => panic!("the runner asked for nothing"),
        }
    }

    fn reply(&mut self, reply: RunnerHostReply) {
        self.send(RunnerOp::HostReply { reply });
    }

    /// Close the wire and wait for the process, which is how the daemon ends one.
    fn ended(mut self) -> bool {
        self.stdin = None;
        self.child.wait().unwrap().success()
    }
}

impl Drop for Runner {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Read on `/notes`, for a person.
fn may_read_notes(input: &mut RunnerInput) {
    input.given.files = true;
    input.for_a_person = true;
}

/// Answer the runner's ask for the app's drives: `/notes` in one, to read.
fn tell_of_one_drive(runner: &mut Runner, number: u32) {
    assert_eq!(runner.call(), RunnerHostCall::Instance { verb: RunnerInstanceVerb::Drives });
    let granted = vec![RunnerGrantedPath { path: "/notes".into(), readable: true, writable: false }];
    runner.reply(RunnerHostReply::FileDrives { drives: vec![RunnerDrive { number, granted }] });
}

#[test]
fn an_app_is_launched_spoken_to_and_ended() {
    let mut runner = Runner::launched(&guest::app("", ""), &[], |_| {});
    runner.message("hello");
    assert_eq!(runner.said(), b"hello");
    runner.send(RunnerOp::Input {
        surface: SurfaceHandle::mint(),
        event: InputEventPayload::CloseRequest,
    });
    assert!(
        matches!(runner.answer(), RunnerOutput::InputHandled { patches, .. } if patches.is_empty())
    );
    // What is committed here has no place in the answer, and goes with the next one.
    runner.send(RunnerOp::SurfaceError {
        reason: "bad patch".into(),
    });
    assert!(matches!(runner.answer(), RunnerOutput::SurfaceErrorHandled));
    runner.message(" then");
    assert_eq!(runner.said(), b"bad patch then");
    runner.send(RunnerOp::Terminate);
    assert!(matches!(
        runner.answer(),
        RunnerOutput::MessageHandled { .. }
    ));
    assert!(runner.ended());
}

/// A reply to no call is answered by name and with nothing it held, and the app is still
/// there after. A frame that is no op of the wire is refused with nothing it held.
#[test]
fn what_the_runner_has_no_use_for_is_named_and_not_shown() {
    let mut runner = Runner::launched(&guest::app("", ""), &[], |_| {});
    runner.reply(RunnerHostReply::SurfaceFailed {
        message: "hunter2".into(),
    });
    let said = runner.error();
    assert!(
        said.contains("SurfaceFailed") && !said.contains("hunter2"),
        "{said}"
    );
    runner.message("still here");
    assert_eq!(runner.said(), b"still here");
    runner.write(r#"{"op":"message","msg":7700417}"#);
    let said = runner.error();
    assert!(
        said.contains("could not be decoded") && !said.contains("7700417"),
        "{said}"
    );
    let mut runner = Runner::launched(&guest::app("", ""), &[], |_| {});
    runner.write(r#"{"op":"fetch","config":[["token","hunter2"]]}"#);
    let said = runner.error();
    assert!(
        said.contains("could not be decoded") && !said.contains("hunter2") && !said.contains("token"),
        "{said}"
    );
}

/// The limit on time, through the process: the call ends and the runner answers.
#[test]
fn an_app_that_never_returns_is_stopped_at_the_deadline() {
    let mut runner = Runner::launched(
        &guest::app("", ""),
        &[("KOTTON_GUEST_CALL_DEADLINE_MS", "2000")],
        |_| {},
    );
    let asked = std::time::Instant::now();
    runner.message("loop");
    let said = runner.error();
    assert!(said.starts_with("Message: "), "{said}");
    assert!(
        asked.elapsed() < std::time::Duration::from_secs(25),
        "the call outlived its deadline"
    );
}

/// The limit on memory, through the process: growth is refused at the cap.
#[test]
fn an_app_that_grows_without_end_is_refused_at_the_cap() {
    let mut runner = Runner::launched(
        &guest::app("", ""),
        &[("KOTTON_GUEST_MEMORY_MAX_MB", "4")],
        |_| {},
    );
    runner.message("grow");
    let pages = u32::from_le_bytes(runner.said().try_into().unwrap());
    assert_eq!(pages, 4 * 1024 * 1024 / 65_536);
}

/// The limit on an app's standard error, through the process: what it writes there is the
/// runner's up to the cap, then one line that says so, and the app goes on.
#[test]
fn an_apps_standard_error_is_passed_on_up_to_its_cap() {
    // 257 KiB of `!`, a kibibyte at a time; the cap is 256.
    let app = guest::app_with_stderr(
        r#"(local $left i32)
           (call $open)
           (memory.fill (i32.const 65536) (i32.const 33) (i32.const 1024))
           (local.set $left (i32.const 257))
           (loop $again
             (call $complain (i32.const 65536) (i32.const 1024) (global.get $ret))
             (local.set $left (i32.sub (local.get $left) (i32.const 1)))
             (br_if $again (local.get $left)))
           (call $say (local.get $ptr) (local.get $len))"#,
    );
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("stderr");
    let file = std::fs::File::create(&path).unwrap();
    let mut runner = Runner::start_writing_to(file.into(), &app, &[], |_| {});
    assert!(matches!(runner.answer(), RunnerOutput::Launched { .. }));
    runner.message("!done");
    assert_eq!(runner.said(), b"!done");
    assert!(runner.ended());
    let passed = std::fs::read_to_string(&path).unwrap();
    let (app, marker) = passed.split_once('\n').unwrap();
    assert_eq!(app, "!".repeat(256 * 1024));
    assert!(
        marker.starts_with("[over the limit: ") && marker.lines().count() == 1,
        "{marker}"
    );
}

/// The limit on one frame, through the process: a call larger than that is not sent, and the
/// app is told which limit it was. The channel is whole after it.
#[test]
fn a_call_over_one_frame_is_refused_to_the_app_and_not_sent() {
    // Twelve MiB of zero bytes, which JSON writes in six bytes each.
    let app = guest::app(
        r#"(import "kotton:app/surface" "[method]surface.set-title" (func $title (param i32 i32 i32 i32)))"#,
        r#"(drop (memory.grow (i32.const 192)))
           (call $title (global.get $first) (i32.const 131072) (i32.const 12582912) (global.get $ret))
           (call $say (i32.load offset=4 (global.get $ret)) (i32.load offset=8 (global.get $ret)))"#,
    );
    let mut runner = Runner::launched(&app, &[], |_| {});
    runner.message("!");
    let said = String::from_utf8(runner.said()).unwrap();
    assert!(said.starts_with("over the limit: "), "{said}");
    runner.message("still here");
    assert_eq!(runner.said(), b"still here");
}

/// The limit on what the daemon sends, through the process: a frame of exactly the cap is read,
/// and one a byte over ends the runner, which says so on its standard error.
#[test]
fn a_frame_over_the_cap_ends_the_runner() {
    const CAP: usize = 16 * 1024 * 1024;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("stderr");
    let file = std::fs::File::create(&path).unwrap();
    let mut runner = Runner::start_writing_to(file.into(), &guest::app("", ""), &[], |_| {});
    assert!(matches!(runner.answer(), RunnerOutput::Launched { .. }));

    // A whole frame, and spaces before its newline.
    let msg = "still here".into();
    let op = RunnerOp::Message { msg };
    let message = serde_json::to_string(&RunnerMessage { op }).unwrap();
    let frame = |len: usize| format!("{message}{}", " ".repeat(len - message.len()));
    runner.write(&frame(CAP - 1));
    assert_eq!(runner.said(), b"still here");
    runner.write(&frame(CAP));
    let mut answered = String::new();
    runner.stdout.read_line(&mut answered).unwrap();
    assert_eq!(answered, "", "it answered a frame over the cap");
    assert!(!runner.child.wait().unwrap().success());
    let said = std::fs::read_to_string(&path).unwrap();
    assert!(
        said.contains("over the limit: ") && said.contains(&CAP.to_string()),
        "{said}"
    );
}

/// A file is read by asking the daemon, at the path beneath the handle, and by nothing
/// else: the person's directory is a path the runner was sent and does not open.
#[test]
fn a_file_is_read_by_asking_the_daemon() {
    let mut runner = Runner::launched(&reads_a_file(), &[], may_read_notes);
    runner.message("!read");
    tell_of_one_drive(&mut runner, 5);
    let kind = RunnerFileVerb::Kind {
        path: "/notes".into(),
    };
    assert_eq!(runner.call(), RunnerHostCall::Files { verb: kind, drive: 5 });
    runner.reply(RunnerHostReply::FileKind {
        kind: Some(RunnerPathKind::Dir),
    });
    let read = RunnerFileVerb::Read {
        path: "/notes/today.md".into(),
        offset: 7,
        length: 64,
    };
    assert_eq!(runner.call(), RunnerHostCall::Files { verb: read, drive: 5 });
    runner.reply(RunnerHostReply::FileContent {
        data: b"what I wrote".to_vec(),
    });
    assert_eq!(runner.said(), b"what I wrote");
}

/// **An app given one drive is handed one directory and has no way to name another**: a handle
/// it was not given is none of the app's, so to use one ends the app where it stands and asks
/// the daemon for nothing.
#[test]
fn a_one_drive_app_is_handed_one_directory_and_cannot_name_another() {
    let app = guest::app(
        r#"(import "kotton:app/files" "preopens" (func $preopens (param i32)))
           (import "kotton:app/files" "[method]directory.read" (func $read (param i32 i32 i32 i64 i32 i32)))
           (data (i32.const 96) "today.md")"#,
        // Commits how many directories it was handed, or for `!next` reads through the number
        // after its one directory's.
        r#"(call $preopens (global.get $ret))
           (if (i32.eq (local.get $len) (i32.const 5))
             (then (call $read (i32.add (i32.load (i32.load (global.get $ret))) (i32.const 1))
               (i32.const 96) (i32.const 8) (i64.const 0) (i32.const 64) (global.get $ret))))
           (i32.store8 (i32.const 40) (i32.load offset=4 (global.get $ret)))
           (call $say (i32.const 40) (i32.const 1))"#,
    );
    let mut runner = Runner::launched(&app, &[], may_read_notes);
    runner.message("!");
    tell_of_one_drive(&mut runner, 5);
    assert_eq!(runner.call(), RunnerHostCall::Files { verb: RunnerFileVerb::Kind { path: "/notes".into() }, drive: 5 });
    runner.reply(RunnerHostReply::FileKind { kind: Some(RunnerPathKind::Dir) });
    assert_eq!(runner.said(), [1]);

    runner.message("!next");
    tell_of_one_drive(&mut runner, 5);
    runner.call();
    runner.reply(RunnerHostReply::FileKind { kind: Some(RunnerPathKind::Dir) });
    let refused = runner.error();
    assert!(refused.contains("while executing"), "it ended for another reason: {refused}");
}

/// A reply that answers another call reaches the app as an error that holds none of it.
#[test]
fn an_app_is_not_shown_a_reply_to_another_call() {
    let mut runner = Runner::launched(&reads_a_file(), &[], may_read_notes);
    runner.message("!read");
    tell_of_one_drive(&mut runner, 5);
    runner.call();
    runner.reply(RunnerHostReply::FileKind { kind: None });
    runner.call();
    runner.reply(RunnerHostReply::NetworkFailed {
        message: "did:kel:EHarbourGateCodeIs4417".into(),
    });
    let said = String::from_utf8(runner.said()).unwrap();
    assert!(
        said.contains("today.md") && !said.contains("4417"),
        "{said}"
    );
}

/// The daemon's word that an app is the desk is what gives it the desk's interfaces. The
/// same component without that word does not start.
#[test]
fn only_the_designated_app_is_given_the_desks_interfaces() {
    let component = names_this_device();
    let mut runner = Runner::launched(&component, &[], |input| {
        input.occupant = true;
        input.roots = Some(RunnerRoots::Read(vec![]));
    });
    runner.message("!");
    assert_eq!(
        runner.call(),
        RunnerHostCall::Network {
            verb: RunnerNetworkVerb::ThisDevice
        }
    );
    runner.reply(RunnerHostReply::NetworkDevice {
        device: RunnerThisDevice {
            name: "kitchen".into(),
            local_reach: true,
        },
    });
    assert_eq!(runner.said(), b"kitchen");

    // Roots alone do not make an app the desk, and the desk is not started without them.
    for component in [&component, &guest::whole_world("desk")] {
        let said = Runner::start(component, &[], |i| {
            i.roots = Some(RunnerRoots::Read(vec![]))
        })
        .error();
        assert!(said.contains("load: "), "{said}");
    }
    let said = Runner::start(&component, &[], |i| i.occupant = true).error();
    assert!(said.contains("no roots"), "{said}");
}

/// Run `input` in a runner that answers one op and ends.
fn once(input: &[u8]) -> RunnerOutput {
    let mut child = spawn(&[], &[], Stdio::inherit());
    child.stdin.take().unwrap().write_all(input).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    serde_json::from_slice(&output.stdout).unwrap()
}

/// With no live channel an app runs one op. The desk is refused, and so is a frame that
/// does not decode, which is not quoted.
#[test]
fn one_op_is_run_without_a_channel_and_the_desk_is_refused() {
    let (mut input, _files) = init(&guest::app("", ""));
    let run = |input: &RunnerInput| once(&serde_json::to_vec(input).unwrap());
    assert!(
        matches!(run(&input), RunnerOutput::Launched { patches, .. } if patches[0].patch == b"launched")
    );
    input.occupant = true;
    assert!(
        matches!(run(&input), RunnerOutput::Error { message } if message.contains("--long-lived"))
    );
    let RunnerOutput::Error { message } = once(br#"{"manifest_toml":7700417}"#) else {
        panic!("it ran")
    };
    assert!(!message.contains("7700417"), "{message}");
}
