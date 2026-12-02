# kotton-peer

**The `peer` domain — how a device reaches, and is reached by, the other devices its
person owns.**

Pairing, the dial to a paired node, and the peer-backed object storage that rides on
the connection the dial makes.

**Reaching a paired node** (`dialer`, `nat`): a dial goes to the address this device
holds for the node, else through the circuit of the relay the node stands at, and on
one local network by the introduction inside that circuit (`introduction`). There is
no rung that publishes an address or looks one up.

**Peer-backed storage** (`provider`):

- `KottonPeerObjectStorage` — implements `ObjectStorage`. Each call serialises a
  `UserRequest` and sends it to the peer; the peer's daemon handles it and
  returns a `UserResponse`. The wire format is identical to the local IPC
  channel so the same daemon dispatch code handles both paths.
- `QuicPeerChannel` — the QUIC connection wrapper that implements `PeerChannel`.
  A new QUIC stream is opened per request; no persistent stream is held between
  calls.
- `PeerChannel` — the transport abstraction trait (allows test doubles).

**Relationship to `kotton-store`:**
`kotton-store` is a person's sealed store of objects, on a directory or a bucket.
The peer-backed storage is the _inter-node transport_. The runtime's storage router
decides which backend to write to; this crate delivers to a paired peer.

**Depends on:** `kotton-net` for the transports and the relay's circuit, and
`kotton-pair` for the pairing handshake and its channel.
