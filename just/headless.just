set windows-shell := ["powershell", "-NoLogo", "-Command"]
set working-directory := ".."

# Headless profile — the daemons and the CLI.
# Invoked as `just headless::build`, `just headless::run <user>`.

# Build the headless binaries: the CLI and the four daemons.
#
# `ksyncd` and `kquicd` because the daemon spawns each by name from beside its own
# executable: a sidecar that was never built is a supervisor that retries three times,
# gives up, and logs `No such file or directory`.
build:
    cargo build --bin kotton --bin kdeviced --bin kuserd --bin ksyncd --bin kquicd

# Headless release build.
build-release:
    cargo build --release --bin kotton --bin kdeviced --bin kuserd --bin ksyncd --bin kquicd

# Run Kotton headless: launch kuserd, then enter the runtime identity-first — type
# your key (it resolves who you are) or create a new identity. You're identified by
# your key, not a username, so there is no name argument. Depends on `build`.
# Usage: just headless::run
run: build
    cargo xtask "run::headless"
