// SPDX-License-Identifier: AGPL-3.0-or-later
//! What a peer's request is lent of the machine, one handle per thing a peer verb
//! does (kotton #242).
//!
//! The peer path used to hold the whole `DeviceRuntime`, which carries the base
//! directory and the keychain a record store opens from
//! (`kotton_record::open`), the resident object stores, the sessions, the
//! dialer and every other part of the machine. No peer verb opened a record
//! store, but nothing in the type stopped one. These handles are what the verbs
//! use instead, and each has private fields and the methods its verbs ask —
//! so `handle_peer_request`, in the parent module, can reach nothing of these
//! fields but what a method here answers. That is module privacy; what a method
//! does with a field it holds is this module's discipline, not a type's.
//!
//! The introductions are the device's own lent handle,
//! `kotton_device::Introducer`: the listeners open now and the key they present.
//!
//! None of these holds the keychain, in any build. One handle outside this
//! module does, `file_host::PeerStoreHost`, for a mount's key domain.
//! `PeerStoreHost` reads and writes
//! `sealed_mount_domain` and reads `operational_cek` — or the person's **root
//! seed** `seed32` when no CEK is stored — and it holds the keychain beside
//! the resident stores, each of which answers its base directory
//! (`UserStore::base_dir`), so the inputs a record store opens from still sit
//! together there, kept apart by its methods. Lending each only its labels,
//! and no handle a base directory beside them, is kotton #256.
//!
//! [`GuestSessions`] holds no keychain and no base directory (kotton #262): it
//! holds a read-only view of the agent databases the daemon has already opened
//! (`user_db::OpenAgentDbs`), and answers
//! from a database only when the daemon opened it on its own account — at boot,
//! sign-in or unlock — never because a peer named its person. It cannot open,
//! create or migrate one, because it does not hold what opening takes, and
//! cannot add a slot to the map, because its view has no method that writes —
//! both held by its field types, not its method.
//! Every `user_id` these handles are asked about is a
//! [`crate::device_users::UserId`], parsed from the request before any of
//! them is reached.
use crate::device_users::UserId;
use kotton_device::users::admission::{Chains, PeerStanding};
use kotton_wire::ipc::UserResponse;
use kotton_wire::peer::EphemeralSession;
use sqlx::SqlitePool;
use std::collections::HashSet;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use kotton_crypto::ed25519::VerifyingKey;

/// Who a peer is to a person: the paired-node rows, the live set of that
/// person's standing a proof-admitted peer is written into, and the identity
/// chains with that standing's admission ([`Chains`]) — never the keychain, and
/// nothing of another person's standing.
pub(super) struct Standing {
    db: Arc<SqlitePool>,
    paired_keys: Arc<RwLock<HashSet<VerifyingKey>>>,
    chains: Chains,
}

impl Standing {
    pub(super) fn new(
        db: Arc<SqlitePool>,
        paired_keys: Arc<RwLock<HashSet<VerifyingKey>>>,
        chains: Chains,
    ) -> Self {
        Self { db, paired_keys, chains }
    }

    /// `kotton_device::users::admission::peer_standing`, on what this handle holds.
    pub(super) async fn of(&self, peer: &kotton_peer::door::Peer, user_id: &UserId) -> io::Result<PeerStanding> {
        kotton_device::users::admission::peer_standing_in(
            &self.chains,
            &self.db,
            &self.paired_keys,
            peer,
            Some(user_id.as_str()),
        )
        .await
    }

    /// The identity `user_id` is registered as, which a recovery claim must name.
    pub(super) fn aid_of(&self, user_id: &UserId) -> Option<String> {
        self.chains.aid_of(user_id.as_str())
    }
}

/// The guest sessions a stranger's key may hold: found in the person's own
/// database, and checked against the ones revoked since they were read.
///
/// Holds a read-only view of the agent databases the daemon has open
/// (`user_db::OpenAgentDbs`) and the revoked set, and nothing a database opens
/// from: no base directory, no keychain, no schema registry (kotton #262). A database the daemon has not opened — the
/// person is not taken up here, or their keys did not resolve — reads as no
/// session, and the lookup leaves the map as it found it
/// (`OpenAgentDbs::get`, the view's one method). So a peer naming a person it has no standing
/// with makes this node open, create, migrate or remember nothing for that
/// name, and reads no secret for it. The pool is not handed out.
pub(super) struct GuestSessions {
    user_dbs: crate::db::user_db::OpenAgentDbs,
    revoked: Arc<RwLock<HashSet<String>>>,
}

impl GuestSessions {
    pub(super) fn new(
        user_dbs: crate::db::user_db::OpenAgentDbs,
        revoked: Arc<RwLock<HashSet<String>>>,
    ) -> Self {
        Self { user_dbs, revoked }
    }

    /// The guest session `guest_did` holds for `user_id`, read from the
    /// person's database if the daemon already has it open; `None` otherwise —
    /// the same refusal shape as no session.
    pub(super) async fn find(
        &self,
        guest_did: &str,
        user_id: &UserId,
    ) -> io::Result<Option<EphemeralSession>> {
        let Some(user_db) = self.user_dbs.get(user_id) else {
            return Ok(None);
        };
        kotton_peer::daemon::db::find_ephemeral_session_by_guest_did(&user_db, guest_did, user_id.as_str())
            .await
    }

    /// Whether `session_id` was revoked since it was read.
    pub(super) fn revoked(&self, session_id: &str) -> bool {
        self.revoked.read().unwrap().contains(session_id)
    }
}

/// Where this node reserves, and the key it presents there: `NodeRelay`'s answer.
pub(super) struct NodeRelay {
    reachability: Arc<kotton_peer::Reachability>,
}

impl NodeRelay {
    pub(super) fn new(reachability: Arc<kotton_peer::Reachability>) -> Self {
        Self { reachability }
    }

    /// The relay this node reserves at, and — when `own_device` — the key it
    /// presents there for `user_id`.
    pub(super) fn answer(&self, user_id: &UserId, own_device: bool) -> UserResponse {
        let nat = self.reachability.nat();
        let relay_url = nat.relay_url;
        // The keys are held under what the relay *is*, its key, and the asker
        // is told that key beside the address.
        let relay_key = nat.relay_key;
        let admission = own_device
            .then(|| kotton_peer::relay_keys::relay_id(relay_key.as_deref()))
            .flatten()
            .and_then(|id| self.reachability.relay_keys().for_own_device(user_id.as_str(), &id));
        UserResponse::NodeRelayResult {
            relay_url: Some(relay_url).filter(|u| !u.is_empty()),
            relay_key,
            admission,
            opens_held: false,
        }
    }
}

/// A person's recovery material as this node keeps it: the public chain and the
/// phrase-sealed copy, neither of which this node can open.
pub(super) struct Recovery {
    base: PathBuf,
    chains: Chains,
}

impl Recovery {
    pub(super) fn new(base: PathBuf, chains: Chains) -> Self {
        Self { base, chains }
    }

    /// The chain and the sealed copy, verbatim, empty when absent, and the name they are kept under.
    pub(super) fn fetch(&self, user_id: &UserId) -> UserResponse {
        let kel = self.chains.chain(user_id.as_str());
        let bundle = kotton_identity::provisioning::read_recovery_bundle_raw(&self.base, user_id.as_str())
            .unwrap_or_default();
        UserResponse::RecoveryMaterial { kel, bundle, user_id: Some(user_id.as_str().to_owned()) }
    }

    /// Adopt the events that authorize a delivered copy, then keep the copy, by the rule of a join
    /// and a pass: this is a computer of the person's, and keeps what its log shows signed.
    pub(super) fn store(
        &self,
        peer_did: &str,
        user_id: &UserId,
        bundle: &str,
        kel: &[kotton_wire::kel::KelEvent],
    ) -> UserResponse {
        // The events that authorize the copy, before the copy. A chain this
        // node cannot extend is a copy it will refuse to serve, so the
        // failure belongs here rather than at the recovery six months later.
        if let Err(e) = self.chains.adopt(user_id.as_str(), kel) {
            return UserResponse::Error {
                message: format!("the key events offered with the recovery copy do not replay: {e}"),
            };
        }
        match kotton_identity::provisioning::keep_checked_recovery_copies(&self.base, user_id.as_str(), Some(bundle)) {
            Ok(()) => {
                tracing::info!(peer_did = %peer_did, user_id = %user_id, events = kel.len(), "took a delivered recovery copy by this computer's log");
                UserResponse::Ok
            }
            Err(e) => UserResponse::Error {
                message: format!("keep recovery copy: {e}"),
            },
        }
    }
}


#[cfg(test)]
mod delivered_copies {
    use super::*;
    use ed25519_dalek::SigningKey;
    use kotton_crypto::kel_verify::{build_add_recovery, build_fresh_inception, kel_recovery_pubkey, rotation_by_phrase, tip_set};
    use kotton_identity::provisioning::{read_recovery_bundle, read_recovery_bundle_raw, write_recovery_bundle, MadeAt};
    use kotton_wire::kel::KelEvent;

    /// A node of alice's, and her log as her devices write it.
    struct Node {
        base: tempfile::TempDir,
        recovery: Recovery,
        log: Vec<KelEvent>,
    }

    const KEY: [u8; 32] = [7; 32];

    impl Node {
        fn new() -> Self {
            let base = tempfile::tempdir().unwrap();
            let chains = Chains::new(base.path().to_path_buf(), kotton_net::transport::Admission::default());
            let recovery = Recovery::new(base.path().to_path_buf(), chains);
            let log = vec![build_fresh_inception(&SigningKey::from_bytes(&KEY))];
            kotton_identity::kel_store::extend(base.path(), "alice", &log).unwrap();
            Self { base, recovery, log }
        }

        /// Phrase `n` joins the log, and a copy under that phrase alone is delivered.
        fn made_and_delivered(&mut self, n: u8) {
            let mut set = tip_set(&self.log).unwrap_or_default().to_vec();
            set.push(kel_recovery_pubkey(&kotton_crypto::kdf::derive_kel_recovery_key(&[n; 32], 0)));
            self.log.push(build_add_recovery(self.log.last().unwrap(), &set, &SigningKey::from_bytes(&KEY)));
            self.takes(&copies(&[n]), &self.log);
        }

        fn takes(&self, bundle: &str, log: &[KelEvent]) {
            let answer = self.recovery.store("did:key:hers", &UserId::parse("alice").unwrap(), bundle, log);
            assert!(matches!(answer, UserResponse::Ok), "the delivery was refused: {answer:?}");
        }

        /// Which of the phrases 20, 21 and 22 open a copy the node keeps.
        fn opens(&self) -> [bool; 3] {
            [20, 21, 22].map(|n| read_recovery_bundle(self.base.path(), "alice", &[n; 32]).unwrap().is_some())
        }
    }

    /// A recovery file that holds a copy under each phrase in `of`.
    fn copies(of: &[u8]) -> String {
        let device = tempfile::tempdir().unwrap();
        let identity = SigningKey::from_bytes(&KEY);
        let made = MadeAt { identity: &identity, event: &build_fresh_inception(&identity) };
        for n in of {
            write_recovery_bundle(device.path(), "alice", &[*n; 32], &[1; 32], &[2; 32], &made).unwrap();
        }
        read_recovery_bundle_raw(device.path(), "alice").unwrap().unwrap()
    }

    /// **Copies delivered in turn, none with the others, all open here.**
    #[test]
    fn copies_delivered_in_turn_all_open() {
        let mut node = Node::new();
        (20..=22).for_each(|n| node.made_and_delivered(n));
        assert_eq!(node.opens(), [true; 3]);
        node.takes(&copies(&[20]), &node.log[..2]);
        assert_eq!(node.opens(), [true; 3], "after a late delivery, with an older log");
    }

    /// **A delivery that holds no copy drops none.**
    #[test]
    fn a_delivery_that_holds_no_copy_drops_none() {
        let mut node = Node::new();
        node.made_and_delivered(20);
        node.takes(r#"{"copies":{}}"#, &node.log);
        assert_eq!(node.opens(), [true, false, false]);
    }

    /// **A copy this computer's log does not show signed is not kept**, one with no signature or
    /// with another key's, where it holds none and where it holds one. The log that came with it is.
    #[test]
    fn a_delivered_copy_that_does_not_check_is_not_kept() {
        let mut node = Node::new();
        node.made_and_delivered(20);
        let set = [tip_set(&node.log).unwrap(), &[kel_recovery_pubkey(&kotton_crypto::kdf::derive_kel_recovery_key(&[21; 32], 0))]].concat();
        node.log.push(build_add_recovery(node.log.last().unwrap(), &set, &SigningKey::from_bytes(&KEY)));
        let held = || read_recovery_bundle_raw(node.base.path(), "alice").unwrap();
        let before = held();

        let mut plain: serde_json::Value = serde_json::from_str(&copies(&[20, 21])).unwrap();
        let mut by_another = plain.clone();
        for copy in plain["copies"].as_object_mut().unwrap().values_mut() {
            copy.as_object_mut().unwrap().remove("made").expect("it was signed");
        }
        for copy in by_another["copies"].as_object_mut().unwrap().values_mut() {
            copy["made"]["signature"] = "00".repeat(64).into();
        }
        for unchecked in [plain, by_another] {
            node.takes(&unchecked.to_string(), &node.log);
            assert_eq!(held(), before, "an unchecked copy was kept");
        }
        assert_eq!(kotton_identity::kel_store::load_chain(node.base.path(), "alice").unwrap(), node.log);
        node.takes(&copies(&[21]), &node.log);
        assert_eq!(node.opens(), [true, true, false]);
    }

    /// **A copy delivered under words the node's log answers no longer is not kept.** Three
    /// sets of words are made and the second recovers; the first, committed before it, is kept.
    /// So it is of a delivery that comes with the log as it stood before the recovery.
    #[test]
    fn a_delivered_copy_under_retired_words_is_not_kept() {
        let mut node = Node::new();
        (20..=22).for_each(|n| node.made_and_delivered(n));
        node.log.push(rotation_by_phrase(&node.log, &[21; 32], &SigningKey::from_bytes(&[8; 32]), 0).unwrap());
        for log in [&node.log[..], &node.log[..4]] {
            node.takes(&copies(&[20, 21, 22]), log);
            assert_eq!(node.opens(), [true, true, false], "with a log of {} events", log.len());
        }
    }
}
