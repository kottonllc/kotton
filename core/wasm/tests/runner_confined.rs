// SPDX-License-Identifier: AGPL-3.0-or-later
// Windows alone: this is the spawn the Windows provider owns. On Linux the daemon's own
// confinement of the runner is held by the integration suite.
#![cfg(windows)]

//! The real `kotton-runner`, started inside the Windows sandbox with the grants the
//! daemon's `runner_profile` names for an ordinary app (`core/app/src/daemon/apps.rs`): the
//! component to read and the app's data folder to write, and nothing on its own image. An
//! entry on the image is held to change nothing.

#[allow(dead_code)] // `whole_world` is for the tests of what a world imports.
mod guest;

use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

use kotton_proc::{spawn_confined, Profile};
use kotton_wire::{RunnerInput, RunnerOp, RunnerOutput, SurfaceHandle};

/// Longer than a debug runner takes to compile a component on a busy machine.
const PATIENCE: Duration = Duration::from_secs(120);

/// With an entry on its own image to execute, the component and the data folder.
#[test]
fn a_confined_runner_loads_an_app_and_answers() {
    loads_an_app_and_answers(|runner| Profile::nothing("kotton-runner").executing(runner));
}

/// **The runner needs no entry on its own image**, which is what lets it start from a place
/// where the daemon may not change an access list, an installed one.
#[test]
fn a_confined_runner_granted_nothing_on_its_own_image_loads_an_app_and_answers() {
    loads_an_app_and_answers(|_| Profile::nothing("kotton-runner"));
}

/// An app that commits `launched` loads and launches in the container, and the runner ends
/// well when its input closes. `on_the_image` begins the profile with what it says of the
/// runner's image.
fn loads_an_app_and_answers(on_the_image: impl FnOnce(&Path) -> Profile) {
    let runner = Path::new(env!("CARGO_BIN_EXE_kotton-runner"));
    let dir = tempfile::tempdir().unwrap();
    let wasm = dir.path().join("app.wasm");
    std::fs::write(&wasm, guest::app("", "")).unwrap();
    let app_data = dir.path().join("data");
    std::fs::create_dir(&app_data).unwrap();
    let input = RunnerInput {
        manifest_toml: "[app]\nid = \"sh.kotton.test-app\"\nname = \"Test\"\nversion = \"0.1.0\"\n"
            .into(),
        wasm_path: wasm.to_str().unwrap().into(),
        app_data_path: app_data.join("app.db").to_str().unwrap().into(),
        envelopes: vec![],
        approved: vec![],
        revoked_ids: vec![],
        trusted_issuers: vec![],
        kel_keys: vec![],
        for_a_person: false,
        occupant: false,
        roots: None,
        op: RunnerOp::Launch {
            launch_args: vec![],
            surface: SurfaceHandle::mint(),
        },
    };

    let profile = on_the_image(runner).reading(&wasm).writing(&app_data);
    let mut child = spawn_confined(&profile, runner, &["--long-lived"], &[("RUST_LOG", "info")], &[])
        .unwrap_or_else(|e| panic!("the confined runner did not start: {e}"));

    let mut stderr = child.stderr.take().unwrap();
    let said = std::thread::spawn(move || {
        let mut said = Vec::new();
        let _ = stderr.read_to_end(&mut said);
        String::from_utf8_lossy(&said).into_owned()
    });
    let stdout = child.stdout.take().unwrap();
    let (answered, answer) = mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let read = BufReader::new(stdout).read_line(&mut line);
        let _ = answered.send(read.map(|_| line));
    });

    // Not unwrapped: a runner that ended before it read is told apart below, by its answer.
    let mut stdin = child.stdin.take().unwrap();
    let mut frame = serde_json::to_vec(&input).unwrap();
    frame.push(b'\n');
    let sent = stdin.write_all(&frame);
    let answer = answer.recv_timeout(PATIENCE);

    // Its input closed, the runner ends. One that does not is ended, and exits 1.
    drop(stdin);
    let waiter = child.waiter().unwrap();
    let (exited, exit) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = exited.send(waiter.wait());
    });
    let (code, ended) = match exit.recv_timeout(PATIENCE) {
        Ok(code) => (code.unwrap(), "by itself"),
        Err(_) => {
            child.kill().unwrap();
            (child.wait().unwrap(), "when it was killed")
        }
    };
    let said = said.join().unwrap();
    let context = format!(
        "sent: {sent:?}\nanswer: {answer:?}\nexit code {code:#x}, {ended}\nits stderr:\n{said}"
    );

    let line = match &answer {
        Ok(Ok(line)) => line,
        _ => panic!("the confined runner answered nothing\n{context}"),
    };
    let output: RunnerOutput = serde_json::from_str(line)
        .unwrap_or_else(|e| panic!("the confined runner's answer is no frame: {e}\n{context}"));
    assert!(
        matches!(&output, RunnerOutput::Launched { patches, .. } if patches[0].patch == b"launched"),
        "the app did not launch in the confined runner\n{context}"
    );
    assert_eq!(code, 0, "the confined runner did not end well\n{context}");
}
