# kotton-vault — reference

A **vault** keeps a person's data, sealed before it arrives, and cannot open any of it. It
admits their devices, keeps the one sealed packet a phrase-only device needs to find its way
back, and reserves at their relay so they are reachable when nothing of theirs is awake. It
is paid by the byte, it has one meter, and one process keeps for many people. What is *not*
in the binary is the point — no apps, no sandbox, no display, no plaintext verb — and
`cargo xtask vault-check` holds the dependency list to that.

The design is [Nodes](../../docs/design/nodes.md).
**Anyone can run one**, and nothing is held back from the repository to do it.

**To set one up, read the guide, not this:** [Run a vault](../../docs/use/run-a-vault.md), and
[the index](../../docs/use/README.md) for everything before and after it. This file describes
the files beside it.

---

## The files here

| File | On the host | What it is |
| --- | --- | --- |
| [`kotton-vault.service`](kotton-vault.service) | `/etc/systemd/system/` | the unit: runs `/usr/local/bin/kvaultd` as `kotton-vault`, never root; systemd makes `/var/lib/kotton-vault` and `/run/kotton-vault` for that user, mode 0700; ordered after a relay on the same host and does not require one |
| [`vault.env`](vault.env) | `/etc/kotton/vault.env` | every setting below; placed once by `install.sh`, never overwritten, root's and the group `kotton-vault`'s, mode 0640 — systemd reads it as root and hands every value to the vault's user, and the verbs below read it as either |
| [`docker-compose.yml`](docker-compose.yml) | — | the scenarios' form of the same environment; **not how a host runs it** |

`cargo xtask release-server vault` packs the first two with the binary, `install.sh`,
`REVISION` and `SHA256SUMS`. Edit `/etc/kotton/vault.env`, then `systemctl restart kotton-vault`.

## Settings

| Variable | In `vault.env` | What it is |
| --- | --- | --- |
| `KOTTON_PUBLIC_ADDR` | empty | the host's one address: what a device dials, the vault announces in the ceremony, and its owner's desktop first reaches it at. `KOTTON_PUBLIC_ADDR=<ip> sh install.sh` writes it on the first install. A vault with none is not on 0.1's path |
| `KOTTON_BASE_DIR` | `/var/lib/kotton-vault` | everything it keeps |
| `KOTTON_PEER_LISTEN_PORT` | `7710` | UDP, where devices reach it — the [port table](../README.md)'s |
| `KVAULTD_QUOTA_BYTES` | `0` | the number a person starts with when their invite set none; `0` or unset is none. A person with their own number is not moved by a change here |
| `KVAULTD_FREE_FLOOR_BYTES` | `1073741824` (1 GiB) | the free space left on the disk `KOTTON_BASE_DIR` is on, whichever shelf the pools rest on; unset is the same 1 GiB, `0` is no floor. A file, a delivery or a message to carry that would leave less is refused, for everyone: a file and a message to carry with a sentence that says so, a delivery in the words a full host uses. Reads, pickups and recovery are answered all the same |
| `KVAULTD_INFLIGHT_BYTES` | `536870912` (512 MiB) | the bytes held in memory at once for files still arriving, for every device together; unset is the same 512 MiB, `0` is no number for them together. One person's devices together have at most half of them, but never less than 256 MiB, or this number where it is smaller. One device has at most 256 MiB of them, or this number where it is smaller. See **The memory a host needs** below |
| `KVAULTD_HELD_PER_PERSON` | `8` | how many requests to be told of a change this host holds waiting for one person, on channels their devices hold open to it; unset is the same 8, `0` holds none. One more is refused, and its device asks again later |
| `KVAULTD_HELD` | `64` | the same, for everyone together; unset is the same 64, `0` holds none |
| `KVAULTD_SHELF` | `local` | where pools rest: `local` (`KOTTON_BASE_DIR`) or `s3` |
| `KVAULTD_S3_ENDPOINT`, `_BUCKET`, `_REGION`, `_PREFIX` | empty; region `us-east-1` | an S3-compatible bucket — MinIO, Garage, Ceph, AWS. Path-style requests; the bucket must exist; pools live under `<prefix>/<person>/local/` |
| `KVAULTD_S3_ACCESS_KEY`, `_SECRET_KEY` | empty | a secret, which is why the file is 0640 and no one's but root's and the vault's user's. `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` are read when these are absent |
| `KOTTON_SECRETS` | not set | not read. The vault's key is in the device's store, `system/device-store` under `KOTTON_BASE_DIR`, and its other entries in `system/secrets.json` beside it, on every host. Set to anything but `file`, `create` and every start are refused, naming it: unset it |
| `KVAULTD_IPC_NAME`, `XDG_RUNTIME_DIR` | `vault`, `/run/kotton-vault` | the door's name and the directory it is made in |
| `RUST_LOG`, `NO_COLOR` | `info`, `1` | the journal's level; plain text in it |

**Keep `vault.env` in its plain form.** Three things read this file — the installer, systemd when
it starts the vault, and every `kvaultd` verb, which reads it before it runs — and they agree
because each reads one plain form. Every line is blank, a comment (`#` or `;` first, after any
blanks), or a setting written as `KEY=value`, `KEY="value"` or `KEY='value'`: at the start of the
line, no space around `=` or after the value, nothing but printable ASCII in it, no quote or
backslash inside the value, and quotes only as one pair around all of it. No line, a comment
included, ends in a backslash or holds a carriage return, and the file holds no NUL byte. A file
with any other line is refused before anything is placed, naming the file, the line and the form
to rewrite it in, and a `kvaultd` verb given one refuses too, naming the line. Each rule has a
measured cause in systemd's own parser: it fails the whole file on invalid UTF-8 in a setting;
it runs a quoted value across lines, and opens another at a quote right after a closing one; it
reads a backslash inside double quotes as an escape; it continues a setting through a trailing
backslash into the next line even when that line looks like a comment, and before v254 continues
a comment through one too; it reads a carriage return as a line break, even inside a comment;
and it stops reading at a NUL.

**No relay is set here.** A vault stands where its owner's desktop tells it — `enrol <its line>`
on the desktop, once it operates the relay — and keeps that reach set in its own state, so a
restart needs no desktop and an install that rewrites this file yields the same vault
(`TASK-the-desktop-tells-the-vault-which-relays-to-stand-at`,
RFC-0084 V12). A `KOTTON_RELAY_URL` line from an earlier install is not read, and the vault
says so once in its journal at start.

On a bucket, what stays on the vault's own disk is small and its own: its key, each person's
identity chain and sealed recovery copy, and who is paired. A person's device is told a number
of bytes, the same whichever shelf is beneath.

**What a person's number covers.** Their sealed files on every drive they keep here, the sealed
messages held for their devices until one takes them, and the sealed messages carried for them until
they are signed for: one number, which `capacity` and `tenants` print and their own device is told.
At their number they are refused one more of any of the three, and nothing kept is changed; a
delivery refused stays in its sender's outbox. A pickup gives back the room of what it clears, at
once. A refusal is answered from a count of their files at most a minute old, so many of them cost
one count a minute, and room made on the shelf by any other means is found within that minute. The
host keeps each message's length beside it, written when the message is kept, and adds the lengths
up to answer, so it reads no message to count one; a host that already holds messages gives each its
length when it starts. Beside the number, one person has at most 4,096 messages held, 1,024 carried
and 43,520 doors: a week of doors for each of 256 people they know.
A file still arriving counts toward the number at its whole size from its first part, though the
number printed is what has landed.

**The memory a host needs.** A file larger than one request arrives in parts and is held in memory
until it is whole and written, counted at its whole size from its first part. `KVAULTD_INFLIGHT_BYTES`
is the most a host holds that way: past it, or past one person's or one device's share, a new file
is refused, the ones arriving go on, and the refused one is sent again at its device's next pass. A
file left unfinished for two minutes gives its bytes back, and so does one still arriving two hours
after its first part, which is then sent again from the start: a file of the largest size, 256 MiB,
needs about 300 kbit/s sustained to land inside that. A file that arrives in one request is never
refused for this.

One person's devices together hold at most half the number, so while theirs wait another person's
file is taken: 256 MiB of the 512 MiB a host starts with. A share is never less than one file of the
largest size, 256 MiB, nor more than the number. So under 512 MiB a host serves one file of that
size at a time, and at 256 MiB or less one person's files may be all of it. With the number set to
`0` there is no share for one person.

A host needs up to twice the number in memory while files land, beside what it uses to run and to
answer requests: a server with 1 GB of memory sets `KVAULTD_INFLIGHT_BYTES=268435456` in place of
the 512 MiB a host starts with. At that setting one file of the largest size arriving is the whole
number, and large files from the rest wait for it. Below 256 MiB, a file larger than the number is
taken only in one request.

Keep it smaller than `KVAULTD_FREE_FLOOR_BYTES`. The floor is asked when a file starts to arrive, so
the files already arriving when the disk reaches it still land, and take at most this number from
the space the floor keeps: 512 MiB of 1 GiB as shipped.

## The verbs at the door

Typed at the host's shell, as root or as `kotton-vault`:

```sh
kvaultd tenants
```

Each verb reads `/etc/kotton/vault.env` itself — the file beside the binary `install.sh`
placed — so it looks for the door where the file told the vault to make it. With no vault
running it says so in one sentence. `KVAULTD_IPC_NAME` in the environment names another
door, and then the file is not read. A host that Kotton keeps on a person's own computer
(`kvaultd --until-input-ends`) makes no door, and none of these reaches it: Kotton tells it what to
do on the channel it started it with. On Unix the channel is a connected socket pair.

| Verb | Does |
| --- | --- |
| `invite <user> [--quota <bytes>] [--ttl <seconds>]` | mints an invite at the relay — its URL and three words — and waits (a day by default) for `drive enrol <invite>`. A name already kept is refused |
| `join <user> <code>` | the vault dials instead, for a device on its own network running `device add --blind` |
| `tenants` | everyone kept for: name, bytes held (files and messages), quota, how many devices paired — never a device's name or a key |
| `capacity <user> [--set <bytes>]` | one person's bytes, files and messages together, and their number; `--set` changes it while it runs. Lower than what is held deletes nothing: the next write, delivery or carry is refused |
| `drop <user> [--yes]` | removes that one person's pool, chain, recovery copy, pairings and quota, after their name is typed back; nobody else's. The vault cannot rotate the relay's key for the people its operator invites: where it holds that key, one more line names the relay's address and `relay rotate`, typed at the desktop that operates the relay, and where it could not be asked whether it holds one, one line says so with the same command |
| `create --state-dir <dir> --operator <key>` | creates the vault for its operator's key, once, before it serves — `install.sh` runs it as `kotton-vault` when given `KOTTON_OPERATOR_KEY`: the vault's own key, the key given as its first operator, and the vault's line as the last output, `kotton-instance:vault:<its key>@<address:port>`. Over a vault that has an operator it refuses and changes nothing; over older state that names none it adopts it, keeping its key and its tenants; it never makes a key over existing state. A vault with no operator refuses to start and names this; every start prints the line again, and it confers nothing |
| `operator enrol <key>` · `operator revoke <key>` · `operator revoke --all --keep <key>` | the operator credential's public half: its acts (invite and the six digits an invite's device asks for, tenants, space, drop) said from a desktop's `vault` verb, under a key of the vault's own (the relay's is another, DEC-0087). Prints the vault's line for the desktop's `enrol <line>`, and says where the vault stands — nowhere until its desktop tells it. Said at the running vault's door; there is no offline enrol. The last operator is never revoked: `--all --keep` names the one that stays |

A payload carrying a key is refused before anything is written, so `device add` without
`--blind` fails here by design. **Who may reach the door is your policy:** it is in
`/run/kotton-vault`, mode 0700, so root and the vault's user reach it and no one else does.

## What you keep, stated plainly

The tenant is on the lease. This is everything a host holds about a person, all of it under
`KOTTON_BASE_DIR` but the files a bucket holds. `cargo test` holds the tables named here to the
ones a host makes.

| What you hold | Where |
| --- | --- |
| Their name here, the identity their key history proves, and when they were admitted | `system/users.json` |
| Their key history: public keys, and which followed which | `users/<person>/identity/kel.json` |
| Their sealed recovery copy, which their words open and you cannot | `users/<person>/recovery.json` |
| A file per person that says how their folder is laid out and where their pool rests | `users/<person>/config.toml` |
| Their files, sealed, in packs, one tree a drive: how many packs, how large, and when each was written | `users/<person>/data` and `users/<person>/drives`, or `<prefix>/<person>/` in the bucket |
| For each tree, a mark of the key its files are sealed under, which is not the key | `system/secrets.json` |
| Each drive's name, sealed, and when it was made | `tenant_drives` |
| Their number, where one was set for them alone. The bytes held are counted from what is here | `pool_quotas` |
| Each device of theirs you admit: its public key, its kind and when it was admitted; for the one that took the invite, the name it gave itself. Where a device is reached is not kept: no address, no relay | `paired_nodes` |
| The public key of each device introduced or withdrawn after the first, and when that was last said. A withdrawn device's stays | `tenant_device_changes` |
| The doors held for them: the hour each is for, and the keys that stand at it and admit to it | `held_doors` |
| Each sealed message held for them: the door it came to, the one-time public key it was sealed with, its length in bytes, when it came, and whether it was handed out | `held_deliveries` |
| Each sealed message carried for them: the doors it is tried at, the one-time public key it was sealed with, its length in bytes, when it was handed to you, how often it was tried, when it is tried next, and until which hour | `carried_messages` |
| Each act said from an operator's desktop: which operator key, which act, the person's name, when, and whether it was done. Dropping the person does not remove it | `operator_acts` |

The rest is yours and names nobody you keep for: your operators' keys (`operator_key`), where this
host stands (`reach_set`) and its own settings (`device_config`). A host is built from the parts a
person's own device is, so its database has that device's tables too, and it writes nothing in them:
`access_log_pin`, `added_drives`, `app_grant_envelopes`, `app_registry`, `app_roles`, `app_schemas`,
`drive_let_go`, `drive_replaced`, `drives`, `ephemeral_sessions`, `events`, `extension_registry`,
`frost_key_packages`, `frost_orgs`, `frost_signing_contributions`, `frost_signing_sessions`,
`handler_registry`, `hold_settings`, `imported_grant_envelopes`, `introduced_devices`,
`introductions_owed`, `kept_back`, `mount_configs`, `org_identities`, `org_members`,
`personal_move`, `pin_room`, `pin_settings`, `recovered_drives`, `removed_devices`,
`revocation_list`, `schema_grants`, `sync_rules`, `trusted_issuers`, `withdrawals_owed`.

**What a held channel shows you.** A device can hold a channel open to a host it connects to itself,
to be told when a drive here changes. For as long as it does, the host is shown that the device is
connected and its person unlocked, from the second the channel opens to the second it closes, and
the address the device connects from. The host keeps none of it: no table and no file has it, no
line of the journal at the level shipped names it, and it is gone from the host's memory when the
channel closes. The answer the device gets says changed or not changed and nothing else. A request
that came through a relay is not held.

**The journal is a record too.** At the level shipped, `RUST_LOG=info`, a line that says what the
host did names no person, no device of theirs and no drive. A warning or an error that says
something failed, from the host's own program or from code it shares with a person's device, can
carry a person's name inside its text. At `RUST_LOG=debug` each admission, drive and drop is
written with the person's name, and whoever raises the level keeps that for as long as the journal
is kept.

A warrant to you yields that list and nothing that opens what is sealed. A person who leaves
admits a host elsewhere, and you are not asked
(`vault::a_person_moves_vaults_and_the_first_landlord_is_never_asked`, `tests/tests/suite/vault.rs`).
