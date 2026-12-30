# kotton-static

**Layer 0 — Constants**

Compile-time constants and path-construction functions for Kotton. Nothing in
this crate changes at runtime — no state, and no external dependency but `anyhow` and, on
Windows, `windows-sys`.

**Modules:**

- `paths` — canonical directory layout and the path-construction functions used
  across the workspace:
  - `base_dir()` → `~/.kotton/` on all platforms
  - `user_dir(base, user_id)`, `users_dir(base)`, `sessions_dir(base)`
  - `ipc_name()` — platform-appropriate socket / named-pipe identifier
- `crypto` — KDF label strings (`LABEL_MASTER`, `LABEL_MIGRATION_SEED`, etc.) and
  algorithm identifier tags used throughout the cryptographic layer for domain
  separation. Every call to `HKDF` that uses these labels produces a key in a
  distinct, non-overlapping key space.
- `own_account` (Windows) — the security descriptor of a file or pipe that is this
  account's alone, and whether this account owns an open one. The device's store and
  each daemon's door use it.

**Depends on:** nothing internal.
