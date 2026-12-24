# Contributing to Kotton

Kotton is pre-alpha, built by one owner and the agents working at the owner's direction, and
open to anyone who wants to read it whole and send a change back. This page is how that works.

## Reach green

```sh
git clone https://github.com/kottonllc/kotton && cd kotton
cargo check --workspace --all-targets --locked
cargo check --manifest-path infra/relay/Cargo.toml --all-targets --locked
```

`cargo` is all it needs: `rustup` fetches the toolchain `rust-toolchain.toml` names on first
use. On Linux, install what `cargo xtask doctor --tier lint` names first (on Debian or Ubuntu:
`pkg-config`, `build-essential`, `libssl-dev`, `libfontconfig-dev`, `ripgrep`), and `just` with
`cargo install just --locked`.

## Before you push

The gate builds and checks every pull request on its own runners; what follows is what you run
first, so a round trip through it is not how you learn a change is red.

```sh
cargo build --workspace --all-targets --locked   # everything compiles, tests included
just lint                                        # clippy at -D warnings and every xtask check
just test_crate <crate>                          # the tests of each crate you touched
cargo xtask build-relay                          # the relay, which the suite runs beside the daemons
KOTTON_PAIR_LOCAL_ONLY=1 cargo test --locked -p kotton-integration-tests --test suite -- <module>::
```

The last line runs one module of the integration suite; run it for each module whose cases
exercise what you changed (`tests/tests/suite/`, one file a module), or `just test_suite
<case>…` for cases by their exact names. You need not run the whole suite: the check `suite`
([`.github/workflows/suite.yml`](.github/workflows/suite.yml)) runs every module of it on every
pull request, in shards, and names every red case. It is read but not yet required: four
`vault::` cases are red on its runner, the two quota cases (#218) and
`a_recovery_onto_a_claimed_name_keeps_nothing_the_claim_wrote` and
`a_claim_made_between_a_recoverys_fetch_and_its_lock_is_removed` (#1022). Until they pass, a red
on any other case sends a change back. `suite` becomes a required check once it is green. The
gate's other checks are the rest of [`.github/workflows/`](.github/workflows/).

A pull request that changes text alone runs `lint` and `signoff` and skips the two
long checks: text alone is every path its whole diff against its base touches being a page named in
[`.github/text-only.txt`](.github/text-only.txt), as the base's copy of that list and of
[`.github/text-only.sh`](.github/text-only.sh), the script that decides, has it. A skipped
check still reports under its own name, so it is never missing: it is green in seconds, every
build and test step in its log is skipped, and it carries a notice, "skipped by rule", on the
check and in its run's summary. That notice, not the tick, is how a skip reads. Anything else
runs everything: a path off the list, a page the same change adds to it, a change to a workflow
or to the script. A page joins the list by being named there; `just lint` refuses an entry that
is not an exact, tracked, plain `.md` file, sits under a directory a build or test reads, or is
named by a line of code. After each merge to `main` the gate warms the caches a pull
request's first push restores, and gates nothing: `lint` runs as on a pull request and saves;
each long check builds what its tests need and saves, and runs no test. `main` therefore
shows no test result of its own from the long checks:
the pull request's run was on the merged tree, so a second run on `main` would hold nothing
new and double the cost.

## The loop

- **An issue is the brief.** It says what is wrong or missing, where, and what done looks like.
  Open one before anything larger than a fix, so the shape is agreed before the work.
- **A pull request is the change.** One logical change, on a branch named for it, against
  `main`. Its description says what changed and every check that ran, each with its real exit.
  A claim a reviewer cannot reproduce is a reason to send it back.
- **An assessor, then a reviewer.** The assessor holds the change to the issue: does it do what
  was asked, at the cause rather than the site, and nothing else. The reviewer holds it to the
  design: does it keep the ownership bar and confinement, and does it say what it changed.
  Either may send it back, with the reason in writing.
- **The gate.** The merged tree is built again before it lands; a change that breaks it does
  not merge. Every check a pull request shows is required except `suite`, which joins them
  when it is green (above).

## What goes next

The sprint is the queue. Its milestone holds the sprint's scope items (label `scope`), in the
milestone's order, and a finish line; a found defect joins it only as a `blocker`. Whoever
drives the loop takes the top scope item; a maintainer ([`GOVERNANCE.md`](GOVERNANCE.md)) may
reorder it at any time, and nothing waits for one to.

- **A blocker goes next; nothing else interrupts.** A blocker is a defect on a path the sprint's
  finish line exercises or a released tag ships (none yet), and it does one of these: loses, or
  leaves unopenable, data the system acknowledged writing; lets one identity reach another's
  data or keys; carries a key across a process boundary; writes a durable identifier that joins
  observations across devices, vaults or time; lets a grant reach past what was granted; or
  breaks, on such a path, what a named pull request landed in this sprint or the last held with
  a green test. A red check on `main`, and a check that should hold `main` but does not run or
  cannot fail, are blockers on any path: the loop stands on them. A blocker issue names its
  clause, its path and its reproduction in its first lines; without all three it is a `defect`.
  A blocker that is a vulnerability is reported privately per [`SECURITY.md`](SECURITY.md),
  never as a public issue; it still goes next, and its public record, after the fix lands,
  names only its clause. A blocker goes next after the pull request in hand lands or is parked,
  not inside that pull request.
- **Severity is the finder's to propose and a maintainer's or the next reviewer's to settle.**
  `blocker`, `defect` or `hygiene` is set at filing by whoever found it, with the clause it
  meets. When the driver is the finder, a `blocker` it files is confirmed by the next reviewer
  before it goes next, and a `hygiene` it files is not closed as not taken until a reviewer has
  confirmed it is `hygiene`. The milestone's order stays a maintainer's. Otherwise the driver
  records severity and neither raises nor lowers it.
- **A choice an issue leaves open is a `decision`, not a wait.** The issue states the choice and
  a default. The driver takes the default, records it there, or in the pull request's
  description when the choice came up in the work, and builds it through the loop; nothing
  waits for a maintainer. A choice that touches a principle ([`GOVERNANCE.md`](GOVERNANCE.md))
  goes to a maintainer with a recommendation and waits for a written answer. A design decision
  is then recorded where the design is (kotton-protocol's documents, or the module docs). A
  reversal after that is a new proposal, not a quiet change.
- **Defects are budgeted when a sprint opens.** One or two `defect` issues are taken into the
  sprint and named in its milestone; no others are taken mid-sprint. A `hygiene` issue that no
  sprint takes by the end of the next sprint is closed as not taken, with a comment citing this
  rule.
- **A pull request is the size of its issue's done-when.** A finding outside it is filed, not
  fixed there, unless the diff itself introduces it. At most one follow-up issue per review;
  wording and test-shape notes are review comments, not issues.
- **When a pull request lands, its issue closes**, once its assessor has confirmed the
  done-when was met, naming the pull request; or it says what is left and under which issue.
- **Report, do not ask, within the queue.** Before a blocker, name its clause and go. Work off
  the queue is a `decision` under the rule above, not something a driver starts without
  recording the choice. A driver does not close, relabel or delete what another person opened,
  delete a branch it did not make, or reorder the milestone; it asks for these, as it asks for
  what [`GOVERNANCE.md`](GOVERNANCE.md) reserves to a maintainer.

## Every commit is signed off

Every commit carries a `Signed-off-by: Your Name <email>` line, which `git commit -s` adds.
By it you certify the [Developer Certificate of Origin 1.1](DCO.md): that you have the right
to submit the change under the licence [`LICENSE`](LICENSE) gives the directory it lands in,
and that the record of it is public and kept.

There is no exemption. A commit an agent made at your direction is authored as you, carries
an `Assisted-by: <tool>` trailer, and carries your own sign-off: an agent cannot certify, and
a commit authored as an agent is refused. A merge commit is a commit: `git merge --signoff`
signs it.

The check that holds this is [`.github/workflows/signoff.yml`](.github/workflows/signoff.yml),
and it runs on every pull request. `cargo xtask signoff-check` holds the same rule, plus the
shape of an agent's commit (`Gates:`, `Assisted-by:`, then your sign-off), under `just lint`,
and a test keeps the two in agreement.

## What does not bend

- **Ownership is the bar.** Ask of any surface you touch: does this compose into an asset, and
  whose?
- **Never make a test pass by silencing it.** A red test is a finding.
- **Never `--no-verify`, never force-push a shared branch, never rewrite published history.**
- **Never delete code on suspicion.** Remove what you can show is dead, in its own commit.

## Security

Report a vulnerability privately, per [`SECURITY.md`](SECURITY.md), and never in a public issue.
