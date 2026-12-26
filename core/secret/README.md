# kotton-secret

Where an install keeps its secrets, and what holds a user's roots once they are unlocked.

The stores keep named strings and return them as written. The crate implements two traits
from `kotton-sys` (`core/sys/src/secret/mod.rs`): `SecretsStore` (get, set and delete a
named secret) and `DeviceBinding` (a 32-byte secret this machine's hardware can reproduce and
another machine cannot).

## Which store an install gets

`secrets_for_base_dir(base_dir)` opens the store for a runtime rooted at `base_dir`. It is
`SecretsProvider::for_base_dir(base_dir).open(base_dir)`, and the rule is the enum's, read
in this order:

1. **`SecretsProvider::Memory`** when `base_dir` is under the system temp directory. Both
   paths are spelled the same way before they are compared: the deepest ancestor that exists
   is canonicalized and the missing rest put back, so a path not yet created, Windows' 8.3
   short names and its verbatim prefix still match, and on Windows so does a difference in
   case. A base directory none of whose ancestors exists is throwaway. A throwaway root
   writes nothing that outlives the process.
2. **`SecretsProvider::File`** when the environment sets `KOTTON_SECRETS=file`.
3. **`SecretsProvider::Keychain`** otherwise.

A caller that must know the answer before it opens anything asks `for_base_dir`: `device reset`
does, to say what it removed. `open` returns an error, never an empty store, when the chosen
store exists and cannot be read. `kvaultd` does not take this rule: it opens `FileSecrets` for
its other entries on every host.

## The three stores

- **`MemorySecrets`** (`src/provider/memory.rs`): a map in this process, gone at exit. It is
  compiled into every build, because it is what a throwaway root gets outside tests too;
  tests also inject it directly.
- **`FileSecrets`** (`src/provider/file.rs`): one `0600` file, `system/secrets.json` under
  the base directory, for a machine with no keychain (a gateway, a node in a container). It is
  chosen by the environment variable, never as a fallback, except by `kvaultd`, which keeps
  every entry that is not the device's here on every host and reads no variable. The file is the
  store and the value holds only its path, so several processes may hold it at once: a read
  reads the file and takes no lock; a write takes an exclusive advisory lock on
  `secrets.json.lock` beside it, re-reads, applies one change, writes beside and renames over.
  Only a file that does not exist opens empty; one that exists and does not parse is an error
  naming it.
- **`OsSecrets`** (`src/provider/os.rs`): the platform keychain through the `keyring` crate:
  Windows Credential Manager, the macOS Keychain, and on Linux the kernel keyring (the
  `linux-no-secret-service` feature, so no D-Bus is needed). Entries sit under the keyring
  service `Kotton` for the default install and `Kotton@<absolute base dir>` for any other, so
  two installs on one machine keep separate entries. On Linux a kernel keyring that refuses
  this process is its own error, `SecretsError::KeyringRefused`.

## The device's store: `DeviceStore`

`DeviceStore` (`src/provider/device_store.rs`) is the store of what is the device's and no
person's: the machine's key and the operator key, the two names on the device's list
(`kdf_labels::is_the_devices` in `kotton-common`). A process of the device reaches it by one
call, `the_devices_store(base_dir)`, which opens it or makes it where the install holds nothing
a store was made for;
`kuserd`'s runtime reads the machine's key there through custody, and `kctl` its operator key.
A vault's runtime reads its key there too, the device's store of its state directory: `kvaultd
create` makes the store, and a start only opens it.

- **One file of Kotton's**, `system/device-store` under the base directory, beside an empty
  lock, `system/device-store.lock`. It is format 1: the text `kotton-device-store` and a
  newline, the header's length (four bytes, big-endian, at most 262 144), the header (one JSON
  object of exactly `format`, `parts` and `ask`), a 24-byte nonce new at every write, and the
  body sealed with XChaCha20-Poly1305 under a key HKDF-SHA256 makes from every part, in order,
  with every byte before the nonce as associated data. Nothing of the machine goes into the
  key. The module doc states the format whole.
- **Parts.** A part's kind is 1 to 32 lowercase ASCII letters (`a` to `z`); a kind outside
  that rule makes the store unreadable, not closed. A `file` part's data is exactly the 32
  bytes the key is made from, so the file alone opens the store, and data of any other length
  makes it unreadable; it is the only kind this build opens and makes. `tpm`, `passphrase`,
  `release` and any other kind within the rule close the store, said by name.
- **Five answers.** `open()` is open, or absent (nothing is made, not the directory and not
  the lock), closed (with the kinds), newer (with the number) or unreadable (where and what
  kind of break, never what is there). None is answered by making a key: `make()` is its own
  call, writes one `file` part, an empty `ask` and an empty body, owner-only, and refuses where
  any file is at the path.
- **Reads and writes** take a name on the device's list alone. A read reads the file and takes
  no lock; a write takes the lock, opens the file again, applies one change, carries every
  entry it found and every byte before the nonce as it read them, and renames over.
- **The keyless read**, `how_it_is_kept(path)`, answers absent, unreadable, newer, or the kinds
  of the parts, whether something reads before the store opens (`ask` is not empty), and on
  Unix whether anyone but the owner may read the file. It derives nothing and opens nothing.
- **Made once, at a named call.** `the_devices_store(base_dir)` answers a store that opens.
  Where no file is and the install holds nothing a store was made for (`what_this_install_holds`:
  a person on `system/users.json`, a person's directory under `users/`, or the device's
  identity, `device/identity.json`), it makes one. A person's directory is a directory or a link
  to one (`is_a_persons_directory`), the one rule the making and a reset's listing share. Where
  no file is and the install holds one of these, it was made before the device's store, or its
  store is gone: `MadeBeforeThis`, with nothing moved, nothing made and no earlier store read;
  the ways on are, if an earlier Kotton made the install, that Kotton, which still runs it, or
  `kotton device reset`, which ends every identity on the device. What does not read is never nothing (`WhoIsHereUnread`, naming
  the file in the Kotton directory, with the way on). A store that is closed, newer or
  unreadable is that error. None is ever answered by making a store or a key.
- **Owner-only on every platform, at creation.** Each write's file is made new beside the
  store and renamed over it. `0600` on Unix; on Windows an access list of one entry, for the
  account the process runs as, protected from what the directory passes down, and that account
  as owner, given as the file is made. The lock is made so too, and on Windows a lock that is
  there and is not the account's is refused.

## Custody: `SealedCustody`

`SealedCustody` (`src/provider/sealed_custody.rs`) wraps an opened store and is itself a
`SecretsStore`. It exists so that a user's operational roots, once a sealed vault holds them,
are kept in this process's memory and not as plaintext in the keychain:

- Custody is built told who has a sealed copy on the device (`told_who_is_sealed`, a question
  its host answers; `new` builds one without it). `take_from_copy(label, value)` holds the
  root a sealed copy seals in memory, reading and writing nothing on the platform, and
  `clear_on_platform(label)` deletes the platform's entry, reading nothing and leaving memory
  as it was. They are called with the roots of a copy just written or opened, or a restart
  would lose the key.
- Roots are held grouped by the identity that owns them (the owner is read from the label,
  never searched for), so `lock_identity(user_id)` drops one person's roots and no one
  else's; `lock()` drops all of them, and every end a read met with them.
- Every identity held has a deadline: `DEFAULT_WINDOW_SECS`, twelve hours, until the person
  sets their own. A fresh credential re-arms it (`set_open_until`), and a read past it reads as
  locked. `ending(now)` answers who is ending — held past the window, or met by a read — and
  takes nothing; `take_end(user_id, now)` takes one person's end, so the daemon takes each end
  under that person's own lock, the lock their store's rebuild is made under. An end a read
  meets first is kept until it is taken, once, whoever met it: one person has one pending end,
  and a person held and open again has none to take. `lock_identity` takes a pending end as it
  takes a held one.
- Custody has two builds, and the difference is what becomes of an entry no unlock holds. On
  **a person's device** (`on_a_persons_device`, as `kuserd` builds it) nothing of a person's
  goes through to the store: every label but the device's own is answered from memory or not
  at all, a write of one not held is refused, naming the kind of entry and the person and no
  value, and a delete still reaches the store. A create, a recovery and a join therefore hold
  the keys they make or are handed in memory and seal them in the same act. A vault's
  (`told_who_is_sealed`) goes through, and what the rest of this list says of reading and
  writing the platform store is said of that build.
- A read of a root looks in memory, and then, for a person with no sealed copy on the device,
  in the platform store. For a person with one it answers what memory holds and nothing where
  memory holds none, without asking the platform store, whatever it holds. Anything that is
  not a root passes straight through.
- One root is held by name: a person's device key, kept under a label whose first segment is
  `device_key`, in its owner's entry beside their other roots and under their one deadline.
  `SealedCustody` has no call for it: `new` and `told_who_is_sealed` answer custody with a
  handle, `DeviceKeyCalls`, not `Clone`, which alone reads, keeps, adopts, takes, clears and
  removes it, each call taking that label exactly (`kdf_labels::device_key_owner`): the read
  answers memory, with the owner's deadline, and then, where asked for
  `ReadsFrom::MemoryThenPlatform` alone, the platform store's copy, with no time. The key a
  sealed copy seals comes into memory as the other roots do: `take_device_key_from_copy`
  holds the value it is handed in its owner's entry and asks no store, and
  `clear_device_key_on_platform` deletes the platform's entry under the label and reads
  nothing, so for a person with a sealed copy a seal and an unlock whose take holds the key
  read nothing of it from the platform store and write nothing of it there; where the take
  does not hold it, the key's removal (`remove_device_key_root`) asks the platform store once
  whether it holds the label before it deletes it. `keep_device_key_root` writes the
  key to the platform store where memory does not hold it, which is where a person with no
  sealed copy keeps it, and `adopt_device_key_root` reads it back from there into memory.
  `cargo xtask key-reach-check` holds their names to
  the crates entitled to the key, with this crate as the key's keeper. For a label that reads
  as that key's however it is spelled (`kdf_labels::reads_as_a_device_key`), the general read
  answers nothing and `held` answers `None`, asking neither memory nor the platform, and the
  general write, the general delete, `take_from_copy` and `clear_on_platform` are refused with
  an error that names no label and no value, and change nothing. The platform's stores beneath
  are general stores, which keep that entry, for a person with no sealed copy, as they keep
  any other.
- The handle's read answers a `DeviceKeyRoot`: the text and its time, in private fields, with
  no `Debug`, `Display`, `Clone`, comparison or serialisation. It is asked whether it holds a
  value (`holds`, compared in time that does not depend on where they differ), or opened once,
  consumed, into text zeroed when dropped (`open_device_key_root`), by the key's one maker.
- One secret more is held by name, and kept in the device's own store, never in memory or the
  platform's: a sealed copy's copy secret, 32 random bytes per person per device under
  `kotton:copy_secret:<id>`, the identifier the copy carries (`kdf_labels::copy_secret_id`).
  The handle reads, keeps and removes it (`read_copy_secret`, `keep_copy_secret`,
  `remove_copy_secret`), each call taking that label exactly, from the device's store the
  handle is built over (`DeviceKeyCalls::with_the_devices_store`) and no other; a keep does
  not replace a secret already there. `copy_secret_labels` lists the labels the store keeps,
  and none of their values, for the sweep at start-up that removes those no copy names. For a label that reads as a copy secret's however it is
  spelled (`kdf_labels::reads_as_a_copy_secret`), the general read answers nothing and the
  general write and delete are refused, as for the device key. The read answers a
  `CopySecret`, which gives nothing away and is opened once into text zeroed when dropped
  (`open_copy_secret`).
- Every root's text custody holds in memory is zeroed when it is dropped, and so is every copy
  custody makes of one on its way out to the platform store or to the handle: a lock, an end,
  a delete and a replaced value leave none of it in freed memory.

Custody can be built over the device's store as well (`with_the_devices_store`): a label on
the device's list is then read, written and deleted at the device's store alone, never held in
memory and never asked of the other store, and a device's store that is not open is that
error, never "holds none". `new`, `told_who_is_sealed` and `on_a_persons_device` build custody without it.

It removes the plaintext at rest. It does not defend against code already running in the
process that holds it.

## Device bindings

`TpmBinding` (Windows, through CNG's Platform Crypto Provider) and `SecureEnclaveBinding`
(macOS) implement `DeviceBinding`. `PlatformBinding` names `SecureEnclaveBinding` on macOS
and `TpmBinding` everywhere else, so `core/identity` asks for a binding without a `cfg` of its
own; off Windows the TPM type is a stub that reports unavailable and errors on use, so Linux
has no device binding. A binding made with `create_with_credential`, where
`supports_credential_policy()` says the platform can, puts the daily credential on the
hardware key. `SecureEnclaveBinding` is built on every platform, but its enclave backend only
when building for macOS, with a stub elsewhere; no gate builds for macOS (every workflow under
`.github/workflows/` runs on `ubuntu-latest`), so no check here compiles or runs the enclave
code. `CountingBinding`, an in-memory binding that counts wrong
credentials, is compiled only under `cfg(test)` or the crate's `test-utils` feature.

## Which processes open the store

Each that opens a store opens it through `secrets_for_base_dir` or `SecretsProvider`, and the
device's store through `the_devices_store`, so the rules above are the only ones.

| Process | What it keeps or reads |
| --- | --- |
| `kuserd` | Opens the device's store and the store `secrets_for_base_dir` chooses once, when it builds its `DeviceRuntime` (`core/device/src/runtime/mod.rs`), and wraps both in `SealedCustody`, so every read in the process goes through custody: the device operational key from the device's store alone, and the keys of every user it serves from memory alone, opened from their sealed copies. It writes nothing of a person's to the other store and reads nothing of theirs there; it deletes there what an earlier build kept. A person registered with no sealed copy is named in its log at the start, with the ways back: `kotton id recover`, or joining the device again. The key domain each mount is pinned to, which is no secret, is in the person's directory, `mount-pins.json` (`core/kuserd/src/agent/mount_pins.rs`). A start that finds the device's store not open does not start. |
| `kctl` | The operator key, in the device's store, through one door that takes `kdeviced`'s challenge and answers the key's public half and a signature over the login message; minted only when the store holds none (`client/cli/src/kctl.rs`). `kctl daemon status` reads how the store is kept with no key, before it reaches `kdeviced`. |
| `kotton device reset` | Removes the base directory, the device's store with it, then asks the store `secrets_for_base_dir` chooses to delete the user and device entries an install made before the device's store kept there (`client/cli/src/commands/device.rs`). |
| `kdeviced` | None: it opens no store and hands no key to a supervised child. |
| `kvaultd` | Its own operational key in the device's store of its state directory, on every host, and the mount-domain pins, which name its tenants, in that directory's `system/secrets.json` (`FileSecrets`), on every host; both are handed to the `DeviceRuntime` it builds, so both are read through `SealedCustody`, the key from the device's store alone (`core/kvaultd/src/instance.rs`, `core/kvaultd/src/lib.rs`). `kvaultd create` makes the device's store where the state holds nothing a store was made for; a start only opens it, and a vault whose store is not open does not start. `KOTTON_SECRETS` is not read, and a value other than `file` is refused by name. |
