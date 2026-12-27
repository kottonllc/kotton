// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kotton-runner`: one process, one app.
//!
//! The daemon starts it and holds the only other ends of its stdin and stdout, which are
//! the wire (`kotton_wire::runner`). An app's code runs here and not in the daemon, so
//! what the app could reach by breaking out of the engine is this process, which holds no
//! key and opens no store.
//!
//! With no argument it reads one [`RunnerInput`] to the end of stdin, runs its op, writes
//! one [`RunnerOutput`] and ends. Nothing can answer a host call then, so such an app is
//! given no files, no further surface, and cannot be the desk.
//!
//! With `--long-lived` the first line is a [`RunnerInput`] and each line after it a
//! [`RunnerMessage`]. Each op is answered by one [`RunnerOutput`], and the host calls it
//! made come before that. It ends when the daemon closes its stdin.

use std::sync::Arc;

use kotton_schemas::{AppManifest, CapabilitySet};
use kotton_wasm::device_port::StdioDevicePort;
use kotton_wasm::file_port::{FilePort, StdioFilePort};
use kotton_wasm::grant_check::Grants;
use kotton_wasm::host_channel::{answer_frame, ChannelError, RunnerChannel};
use kotton_wasm::identity_port::StdioIdentityPort;
use kotton_wasm::network_port::StdioNetworkPort;
use kotton_wasm::sandbox::{DeskPorts, Ports};
use kotton_wasm::surface_port::StdioSurfacePort;
use kotton_wasm::{SandboxError, WasmSandbox};
use kotton_wire::runner::{LaunchRequest, RunnerMessage, SurfacePatch};
use kotton_wire::{RunnerInput, RunnerOp, RunnerOutput, SurfaceHandle};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

#[tokio::main]
async fn main() -> std::process::ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_target(false)
        // stdout is the wire.
        .with_writer(std::io::stderr)
        .init();
    // wasmtime's own records. An error is another logger already set, and costs only them.
    tracing_log::LogTracer::init().ok();

    let ran = if std::env::args().any(|a| a == "--long-lived") {
        run_long_lived(tokio::io::stdin(), tokio::io::stdout()).await
    } else {
        run_oneshot(tokio::io::stdin(), tokio::io::stdout()).await
    };
    match ran {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(why) => {
            tracing::error!(%why, "the runner stopped");
            std::process::ExitCode::FAILURE
        }
    }
}

/// Read one input to the end of the stream, run its op and answer.
async fn run_oneshot(
    mut stdin: impl AsyncRead + Unpin,
    mut stdout: impl AsyncWrite + Unpin,
) -> Result<(), ChannelError> {
    let fault = |e: std::io::Error| ChannelError::Fault(e.to_string());
    let mut read = Vec::new();
    stdin.read_to_end(&mut read).await.map_err(fault)?;
    let output = match serde_json::from_slice::<RunnerInput>(&read) {
        Err(e) => error(ChannelError::Undecodable { column: e.column() }),
        // The desk asks the daemon things, and nothing would answer it here.
        Ok(input) if input.occupant => {
            error("the desk needs a live channel: start it with --long-lived")
        }
        Ok(input) => match start(input, Ports::default()).await {
            Ok((mut sandbox, op)) => dispatch_op(&mut sandbox, op).await,
            Err(why) => error(why),
        },
    };
    stdout
        .write_all(&answer_frame(&output)?)
        .await
        .map_err(fault)?;
    stdout.flush().await.map_err(fault)
}

/// Load the app the first frame names, and answer ops until the daemon closes the stream.
async fn run_long_lived<R, W>(stdin: R, stdout: W) -> Result<(), ChannelError>
where
    R: AsyncRead + Unpin + Send + Sync + 'static,
    W: AsyncWrite + Unpin + Send + Sync + 'static,
{
    let channel = Arc::new(RunnerChannel::new(stdin, stdout));
    let mut input: RunnerInput = match channel.next_frame().await {
        Ok(input) => input,
        Err(ChannelError::Eof) => return Ok(()),
        Err(why) => return channel.emit(&error(why)).await,
    };
    let ports = match ports(&channel, &mut input) {
        Ok(ports) => ports,
        Err(why) => return channel.emit(&error(why)).await,
    };
    let (mut sandbox, first) = match start(input, ports).await {
        Ok(started) => started,
        Err(why) => return channel.emit(&error(why)).await,
    };

    let mut op = first;
    loop {
        let output = dispatch_op(&mut sandbox, op).await;
        channel.emit(&output).await?;
        op = match channel.next_frame::<RunnerMessage>().await {
            Ok(message) => message.op,
            Err(ChannelError::Eof) => return Ok(()),
            Err(why) => return channel.emit(&error(why)).await,
        };
    }
}

/// What this instance may ask the daemon, all of it over the one channel.
///
/// `occupant` is the daemon's word that the person designated this app as their desk. It
/// is the one thing that makes the desk's ports. The daemon sends the desk its roots, or
/// why it could not read them, with every start; without them the desk is not started.
fn ports<R, W>(channel: &Arc<RunnerChannel<R, W>>, input: &mut RunnerInput) -> Result<Ports, String>
where
    R: AsyncRead + Unpin + Send + Sync + 'static,
    W: AsyncWrite + Unpin + Send + Sync + 'static,
{
    let desk = match (input.occupant, input.roots.take()) {
        (false, _) => None,
        (true, Some(roots)) => Some(DeskPorts {
            identity: Arc::new(StdioIdentityPort::new(Arc::clone(channel))),
            devices: Arc::new(StdioDevicePort::new(Arc::clone(channel))),
            network: Arc::new(StdioNetworkPort::new(Arc::clone(channel))),
            roots,
        }),
        (true, None) => return Err("the desk was sent no roots, and no reason why".to_string()),
    };
    let files = input.for_a_person.then(|| {
        let port: Arc<dyn FilePort> = Arc::new(StdioFilePort::new(Arc::clone(channel)));
        port
    });
    Ok(Ports {
        files,
        surfaces: Some(Arc::new(StdioSurfacePort::new(Arc::clone(channel)))),
        desk,
    })
}

/// Load the app `input` names, and hand back the op it came with.
async fn start(input: RunnerInput, ports: Ports) -> Result<(WasmSandbox, RunnerOp), String> {
    let RunnerInput {
        manifest_toml,
        wasm_path,
        envelopes,
        approved,
        revoked_ids,
        trusted_issuers,
        kel_keys,
        own_device_key,
        for_a_person: _,
        occupant: _,
        roots: _,
        op,
    } = input;
    let manifest = AppManifest::from_toml(&manifest_toml).map_err(|e| format!("manifest: {e}"))?;
    let component = tokio::fs::read(&wasm_path)
        .await
        .map_err(|e| format!("read {wasm_path}: {e}"))?;
    let grants = Grants {
        envelopes,
        approved: CapabilitySet::new(approved),
        revoked_ids: revoked_ids.into_iter().collect(),
        trusted_issuers: trusted_issuers.into_iter().collect(),
        kel_keys: kel_keys.into_iter().collect(),
        own_device_key,
    };
    let sandbox = WasmSandbox::load(&manifest, grants, ports, &component)
        .await
        .map_err(|e| format!("load: {e}"))?;
    Ok((sandbox, op))
}

/// Run one op and answer it.
async fn dispatch_op(sandbox: &mut WasmSandbox, op: RunnerOp) -> RunnerOutput {
    let name = op.name();
    match op {
        RunnerOp::Launch {
            launch_args,
            surface,
        } => {
            let ran = sandbox.on_launch(surface, launch_args).await;
            answer(sandbox, name, ran, |patches, launches, raises| {
                RunnerOutput::Launched {
                    patches,
                    launches,
                    raises,
                }
            })
        }
        RunnerOp::Message { msg } => {
            let ran = sandbox.on_message(&msg).await;
            answer(sandbox, name, ran, |patches, launches, raises| {
                RunnerOutput::MessageHandled {
                    patches,
                    launches,
                    raises,
                }
            })
        }
        RunnerOp::Input { surface, event } => {
            let ran = sandbox.on_input(surface, event).await;
            // Read now, so that an ask goes with the answer to its own input or not at all.
            let asked = (sandbox.take_transfer(), sandbox.take_outside());
            let mut output = answer(sandbox, name, ran, |patches, launches, raises| {
                RunnerOutput::InputHandled {
                    patches,
                    launches,
                    raises,
                    transfer: None,
                    outside: None,
                }
            });
            if let RunnerOutput::InputHandled { transfer, outside, .. } = &mut output {
                (*transfer, *outside) = asked;
            }
            output
        }
        // The answer has no place for a patch, so one committed here goes with the next op's,
        // and counts toward that op's caps.
        RunnerOp::SurfaceError { reason } => match sandbox.on_surface_error(&reason).await {
            Ok(()) => RunnerOutput::SurfaceErrorHandled,
            Err(why) => error(format!("{name}: {why}")),
        },
        // The daemon ends the app whatever is answered, so a trap is logged here.
        RunnerOp::Terminate => {
            if let Err(why) = sandbox.on_terminate().await {
                tracing::warn!(%why, "the app did not finish on-terminate");
            }
            RunnerOutput::MessageHandled {
                patches: vec![],
                launches: vec![],
                raises: vec![],
            }
        }
        // A reply is read where its call waits, so one that arrives here answers no call.
        RunnerOp::HostReply { reply } => error(format!(
            "{name}: {} answers no call this runner made",
            reply.name()
        )),
    }
}

/// The answer to an op that ran: what the app asked for while it did, as `done` says it.
fn answer(
    sandbox: &mut WasmSandbox,
    op: &str,
    ran: Result<(), SandboxError>,
    done: fn(Vec<SurfacePatch>, Vec<LaunchRequest>, Vec<SurfaceHandle>) -> RunnerOutput,
) -> RunnerOutput {
    match ran {
        Ok(()) => done(
            sandbox.take_patches(),
            sandbox.take_launches(),
            sandbox.take_raises(),
        ),
        Err(why) => error(format!("{op}: {why}")),
    }
}

fn error(why: impl std::fmt::Display) -> RunnerOutput {
    RunnerOutput::Error {
        message: why.to_string(),
    }
}
