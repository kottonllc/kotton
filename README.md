# Kotton

**You hold the keys.**

Kotton gives you an identity and a store that belong to you, and lets your apps work from them. Your files, messages and records live in one place you hold. Apps open them there with your permission, and leave them there when they're done.

## What you get

- **One identity.** You create it. No company issues it, and none can take it away. It works across all your devices.
- **One store.** Kept on your devices and on hosts you choose: your own machine or a provider's. Hosts keep it sealed and cannot read it.
- **Apps that ask.** An app requests what it needs. You grant it, refuse it, or take it back later. Change apps and your things are already there.
- **A way back.** A recovery phrase only you hold restores everything on a new device.

## How it works

Everything is encrypted on your devices before it leaves them. Devices stay in step through hosts that only ever see sealed data. Sharing hands someone a key to one specific thing, not access to an account. The protocol is open: anyone can run a host or build an app.

## For app builders

There is no account system, storage backend or sync to build. Your app reads and writes the person's own store, in published shapes. People arrive with their things, and leave with them.

## Where it stands

Pre-release. Nothing here is ready to rely on.

- **Works today, from source:** an identity, a folder kept in step across devices, a host you run yourself, recovery with a phrase.
- **Being built:** removing a lost device so it is locked out of everything.
- **Not yet:** an installable release, apps, phones.

The design has not had an outside security review.

## What's here

| | |
|---|---|
| [`core/`](core) | Identity, storage, sync, sharing, and the services that run them |
| [`client/`](client) | The `kotton` command and the shell |
| [`infra/`](infra) | What a host runs: relay and storage |
| [`tests/`](tests) | The integration suite |

[Protocol](https://github.com/kottonllc/kotton-protocol) · [Roadmap](https://github.com/kottonllc/kotton/issues/520) · [Contributing](CONTRIBUTING.md) · [Try it](docs/try-it.md)
