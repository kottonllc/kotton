# docs

What a person who builds or runs the tree reads. The system's design is in each crate's
`README.md` beside its code, and the protocol is in
[kottonllc/kotton-protocol](https://github.com/kottonllc/kotton-protocol).

- [`cli/reference.md`](cli/reference.md): every verb of the `kotton` command line and the
  REPL, generated from the tree by `cargo xtask-docs gen-docs`; a change to a verb's help
  regenerates it.
- [`try-it.md`](try-it.md): the walkthrough on Linux, from install to a host of your own, a
  second device and recovery, each line with what it does.
- [`window.md`](window.md): where the parts of Kotton's window live, what an app may ask of
  the system, and what is on the screen before anyone is unlocked.
- [`windows.md`](windows.md): building the tree on Windows x86_64, what every pull request
  builds and tests there, and what it does not hold yet.

## An install from an earlier build

Everything Kotton keeps on a device is in one directory, and `kotton device reset` removes it,
after saying what goes with it. An install made by an earlier build may also have left entries
named for Kotton in the system's password manager. Nothing reads them, and a reset does not
reach them. To delete them by hand: on macOS, search for `Kotton` in Keychain Access, or run
`security delete-generic-password -s Kotton` until it finds none, and again with
`-s "Kotton@<path>"` for each install that had its own `KOTTON_BASE_DIR`, `<path>` being that
directory's absolute path; on Windows, remove each
generic credential whose name ends in `.Kotton` or holds `Kotton@` in Credential Manager, under
Windows Credentials; on Linux they were in the kernel's memory, and restarting the machine
clears them (`keyctl show` lists any that are left, and `keyctl unlink <id>` removes one).

An earlier build may also have kept keys in `system/secrets.json` in that directory. Kotton
removes that file when it starts on a person's device, without reading it; a vault keeps its
own there.

Kotton can also keep keys in the machine's security hardware. On Windows it makes one by
itself, for an index of a person's data, and a person who binds their keys to the machine makes
another. `kotton device reset` does not remove these. What they opened is in the directory, and
goes with it.
