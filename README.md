# kotton

The reference implementation of Kotton: the services that hold a person's keys, the `kotton`
command, and what a host runs. For what Kotton is and why, see the
[organization page](https://github.com/kottonllc).

## What's here

| Path | What it holds |
|---|---|
| `core/` | the services (`kuserd`, `kdeviced`, `ksyncd`, `kvaultd`, `kquicd`) and the library crates under them: crypto, identity, store, wire, pairing, IPC |
| `client/` | the `kotton` command line (`client/cli`), the shell, the client library and the operator client |
| `infra/` | `relay/` and `vault/` (each with its own reference page), and `release/`, the installer scripts and files the release archives carry |
| `tests/` | the integration suite, which starts the daemons and the relay as processes |
| `xtask/` | the repository's own checks and tasks, run as `cargo xtask <task>` |
| `docs/` | what a person who builds or runs the tree reads: the command reference and the guide for a platform beyond Linux |

## The services

- `kuserd`: the per-user daemon. One instance runs per unlocked user, spawned by `kdeviced`.
  Its peer listener holds the key and answers the handshake.
- `kdeviced`: the device daemon. It manages the per-user `kuserd` instances and holds the
  device-layer IPC socket.
- `ksyncd`: the sync sidecar. It tells `kuserd` to sync this device's drives when a drive
  changes, and asks `kuserd` for only four verbs: `SyncDrives`, `SyncRuleList`, `VfsWatch`,
  `VfsReport`.
- `kvaultd`: the node a person rents to keep their data. It keeps sealed packs it cannot open,
  and has no apps, no display and no plaintext verb.
- `kquicd`: the QUIC gateway. It carries bytes to the peer listener's door and answers
  nothing. It holds no key of the person's, only QUIC's own, and may ask the daemon for two verbs.

## State of the code

Pre-alpha. No release has been made and the repository has no tag. Put nothing in it you
cannot afford to lose.

The gate runs on every pull request. On Linux, `lint.yml` runs `just lint`. A second workflow builds the workspace
on a platform beyond Linux with warnings refused, compiles every test target, and runs the
library crates' tests and the daemons' own unit tests; the guide under [`docs/`](docs/README.md)
says what that covers and what it does not yet.

From source today, the command reference in `docs/cli/reference.md` has the verbs for an
identity (`kotton id create`), a folder kept (`kotton keep`), a host (`kotton mint`,
`kotton enrol`), a second device (`kotton device add`), sync (`kotton sync`) and recovery
(`kotton id add-recovery`, `kotton id recover`).

Recovery takes the words and the host's line, and no name. The host serves the person the words
prove, and says the name it keeps them under. That name is the host's word and nothing the words
commit covers it, so the device takes it only with a sealed copy the words open, holds it to the
rule for every name, and refuses one it already has for somebody else. Conceded for now: the
device files the person under the name the host answers, so each device of theirs and the host
use one name for them. That ends with issue #1241 ("A device names a person's folder itself, and
keeps a host's name only for that host"). A host too old to say the name has recovery ask for it.
To a device too old to leave the name out, this host answers by the claim and reads no name: a
name typed wrongly there is not refused by the host, and the device files the person under what
was typed. No released build is older than this change.

## Build and check

```sh
cargo check --workspace --all-targets --locked
cargo check --manifest-path infra/relay/Cargo.toml --all-targets --locked
just lint
cargo xtask signoff-check
```

`cargo` is all the first two need; `rustup` fetches the toolchain `rust-toolchain.toml` names.
On Linux, install what `cargo xtask doctor --tier lint` names first (on Debian or Ubuntu:
`pkg-config`, `build-essential`, `libssl-dev`, `ripgrep`), and `just` with
`cargo install just --locked`. `cargo xtask schemas-check` needs a checkout of
[kotton-protocol](https://github.com/kottonllc/kotton-protocol) beside this one.

## Try it

See [`docs/try-it.md`](docs/try-it.md).

## Protocol, contributing, security

- The contract this code implements: [kotton-protocol](https://github.com/kottonllc/kotton-protocol).
- [`CONTRIBUTING.md`](CONTRIBUTING.md): how a change is made.
- [`GOVERNANCE.md`](GOVERNANCE.md): how decisions are made.
- [`SECURITY.md`](SECURITY.md): report a vulnerability there, never in a public issue.
