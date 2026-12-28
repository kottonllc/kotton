// SPDX-License-Identifier: AGPL-3.0-or-later
//! What an app holds.
//!
//! The daemon reads [`Grants`] for an app when it starts one: the signed envelopes issued to it,
//! what was revoked, whose envelopes are believed, and what the person approved at install.
//! [`Grants::held`] is what holds of them. Where there are envelopes they decide. Where there is
//! none, the recorded approval does.
//!
//! It is checked here and nowhere else. The process that runs an app is sent no envelope, so it
//! holds neither who the person is nor the id of a drive of theirs.
//!
//! What one envelope grants is held when all of these hold, and one envelope that passes them all
//! is enough:
//!
//! 1. its grants cover the capability;
//! 2. it has not expired, which is asked again at each use;
//! 3. it is not revoked;
//! 4. it was issued to this app, by the `app_id` inside what was signed;
//! 5. its issuer's key signed it, or, for a grant the person issued to themselves, their device
//!    key on this device did, under the tag of an app's grant;
//! 6. it is not scoped to one device: nothing here says which device this is, so a scoped
//!    envelope cannot be told to be for it;
//! 7. its issuer is its subject, or an issuer the person trusts.
//!
//! What a manifest declares is a request and is read nowhere here.

use std::collections::{HashMap, HashSet};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use kotton_crypto::ed25519::{Signature, VerifyingKey};
use kotton_crypto::DidKeyMethod;
use kotton_schemas::{CapabilityGrant, CapabilityKind, CapabilitySet, CapabilityTarget};
use kotton_wire::runner::{RunnerGiven, RunnerLaunches};
use kotton_wire::GrantEnvelope;

/// Why an envelope grants nothing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum GrantDenied {
    #[error("grant envelope {envelope_id} has expired")]
    Expired { envelope_id: String },
    #[error("grant envelope {envelope_id} has been revoked")]
    Revoked { envelope_id: String },
    #[error("grant envelope {envelope_id} was issued to another app")]
    WrongApp { envelope_id: String },
    /// The envelope names no app. That is not any app.
    #[error("grant envelope {envelope_id} names no app")]
    NotBoundToApp { envelope_id: String },
    #[error("bad signature on grant envelope {envelope_id}")]
    BadSignature { envelope_id: String },
    #[error("grant envelope {envelope_id} is scoped to one device, and nothing here says which this is")]
    ScopedToADevice { envelope_id: String },
    #[error("the issuer of grant envelope {envelope_id} is not its subject and is not trusted")]
    UntrustedIssuer { envelope_id: String },
}

/// What one instance was granted, as it was read when the instance was started.
///
/// A grant taken back while the instance runs ends the instance
/// ([`super::started::OpenApps::taking_back`]).
#[derive(Default)]
pub(crate) struct Grants {
    /// The signed envelopes issued to this app.
    pub envelopes: Vec<GrantEnvelope>,
    /// What the person approved at install.
    pub approved: CapabilitySet,
    /// The ids of revoked envelopes.
    pub revoked_ids: HashSet<String>,
    /// Issuers whose envelopes are believed for a subject that is not themselves.
    pub trusted_issuers: HashSet<String>,
    /// The current key of each `did:kel` issuer, read from its log. An
    /// issuer that is not here has signed nothing this can check.
    pub kel_keys: HashMap<String, [u8; 32]>,
    /// The person's identifier and their device key here, which signs their grants to apps on
    /// this device. Believed for an envelope they issued to themselves, over an app grant's
    /// tagged message, and for nothing else.
    pub own_device_key: Option<(String, [u8; 32])>,
}

impl Grants {
    /// What of these `app_id` holds at `now`, in Unix seconds.
    pub(crate) fn held(&self, app_id: &str, now: i64) -> Held {
        if self.envelopes.is_empty() {
            return Held(self.approved.iter().map(|grant| (grant.clone(), None)).collect());
        }
        let mut held = Vec::new();
        for envelope in &self.envelopes {
            match self.check_envelope(envelope, app_id, now) {
                Ok(()) => held.extend(envelope.grants.iter().map(|grant| (grant.clone(), envelope.expires_at))),
                Err(why) => tracing::warn!(%app_id, %why, "an envelope that does not hold gives an app nothing"),
            }
        }
        Held(held)
    }

    /// What the app's world has: an interface for each kind of grant the person approved, there
    /// also once the grant has ended, and whether it may open apps, of what is `held`.
    pub(crate) fn given(&self, held: &Held) -> RunnerGiven {
        let approved = |is: fn(&CapabilityTarget) -> bool| self.approved.iter().any(|grant| is(&grant.target));
        RunnerGiven {
            files: approved(|target| matches!(target, CapabilityTarget::Vfs { .. })),
            apps: approved(|target| *target == CapabilityTarget::AppLaunch),
            launches: held.launches(),
        }
    }

    /// The conditions on the envelope itself, 2 to 7 above.
    fn check_envelope(
        &self,
        envelope: &GrantEnvelope,
        app_id: &str,
        now: i64,
    ) -> Result<(), GrantDenied> {
        let envelope_id = envelope.id.clone();
        if envelope.expires_at.is_some_and(|at| now > at) {
            return Err(GrantDenied::Expired { envelope_id });
        }
        if self.revoked_ids.contains(&envelope.id) {
            return Err(GrantDenied::Revoked { envelope_id });
        }
        match envelope.app_id.as_deref() {
            Some(issued_to) if issued_to == app_id => {}
            Some(_) => return Err(GrantDenied::WrongApp { envelope_id }),
            None => return Err(GrantDenied::NotBoundToApp { envelope_id }),
        }
        if !self.signature_holds(envelope) {
            return Err(GrantDenied::BadSignature { envelope_id });
        }
        if envelope.node_did.is_some() {
            return Err(GrantDenied::ScopedToADevice { envelope_id });
        }
        if envelope.issuer_did != envelope.subject_did
            && !self
                .trusted_issuers
                .contains(&envelope.issuer_did.to_string())
        {
            return Err(GrantDenied::UntrustedIssuer { envelope_id });
        }
        Ok(())
    }

    /// Whether the envelope is signed: by a device over an app grant's tagged message where it
    /// names an event of the log, and by the issuer's key over its canonical form where it
    /// names none. Anything that does not decode is no signature.
    fn signature_holds(&self, envelope: &GrantEnvelope) -> bool {
        if envelope.log_event.is_some() {
            return self
                .device_key_for(envelope)
                .is_some_and(|key| kotton_crypto::app_grant::verify(envelope, &key));
        }
        let Some(key) = self.issuer_key(envelope) else {
            return false;
        };
        let Some(signature) = URL_SAFE_NO_PAD
            .decode(&envelope.issuer_signature)
            .ok()
            .and_then(|bytes| <[u8; 64]>::try_from(bytes).ok())
        else {
            return false;
        };
        let Ok(signed) = envelope.canonical_json() else {
            return false;
        };
        key.verify(signed.as_bytes(), &Signature::from_bytes(&signature))
            .is_ok()
    }

    /// The device key that may have signed `envelope`: the person's here, for a grant they
    /// issued to themselves.
    fn device_key_for(&self, envelope: &GrantEnvelope) -> Option<VerifyingKey> {
        let (person, key) = self.own_device_key.as_ref()?;
        let theirs = envelope.issuer_did.to_string() == *person
            && envelope.subject_did == envelope.issuer_did;
        theirs.then(|| VerifyingKey::from_bytes(key).ok()).flatten()
    }

    /// The issuer's key: the one a `did:key` names, or the one the daemon resolved for a
    /// `did:kel`. A DID of any other method names none.
    fn issuer_key(&self, envelope: &GrantEnvelope) -> Option<VerifyingKey> {
        let issuer = envelope.issuer_did.to_string();
        if issuer.starts_with("did:key:") {
            DidKeyMethod::to_public_key(&envelope.issuer_did).ok()
        } else if issuer.starts_with("did:kel:") {
            VerifyingKey::from_bytes(self.kel_keys.get(&issuer)?).ok()
        } else {
            None
        }
    }
}

/// What an app holds: each grant, and the last second it holds in, or `None` where it does not end.
#[derive(Debug, Clone, Default)]
pub(crate) struct Held(Vec<(CapabilityGrant, Option<i64>)>);

impl Held {
    /// Each grant that has not ended at `now`.
    pub(crate) fn at(&self, now: i64) -> impl Iterator<Item = &CapabilityGrant> {
        self.0.iter().filter(move |(_, until)| until.is_none_or(|until| now <= until)).map(|(grant, _)| grant)
    }

    pub(crate) fn allows(&self, kind: &CapabilityKind, target: &CapabilityTarget, now: i64) -> bool {
        CapabilitySet::new(self.at(now).cloned().collect()).allows(kind, target)
    }

    /// Those of files alone.
    pub(crate) fn of_files(mut self) -> Self {
        self.0.retain(|(grant, _)| matches!(grant.target, CapabilityTarget::Vfs { .. }));
        self
    }

    /// Whether it may open apps, and until the last of the grants that say so ends.
    fn launches(&self) -> Option<RunnerLaunches> {
        let opens = |grant: &CapabilityGrant| {
            CapabilitySet::new(vec![grant.clone()]).allows(&CapabilityKind::Use, &CapabilityTarget::AppLaunch)
        };
        let ends = self.0.iter().filter(|(grant, _)| opens(grant)).map(|(_, until)| *until);
        // One that does not end comes after every one that does.
        let until = ends.max_by_key(|until| until.unwrap_or(i64::MAX))?;
        Some(RunnerLaunches { until })
    }
}

#[cfg(test)]
impl From<Vec<CapabilityGrant>> for Held {
    fn from(grants: Vec<CapabilityGrant>) -> Self {
        Self(grants.into_iter().map(|grant| (grant, None)).collect())
    }
}

#[cfg(test)]
impl Held {
    pub(crate) fn until(grants: Vec<CapabilityGrant>, until: i64) -> Self {
        Self(grants.into_iter().map(|grant| (grant, Some(until))).collect())
    }
}

/// Now, in Unix seconds.
pub(crate) fn now() -> i64 {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    i64::try_from(now.as_secs()).unwrap_or(i64::MAX)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ed25519_dalek::{Signer as _, SigningKey};
    use kotton_crypto::ed25519::{refused, refused_keys, verifying_key};
    use kotton_crypto::kel_verify::{
        build_mnemonic_rotation, build_user_inception, kel_recovery_pubkey, resolve_current_key,
        LocalArbiter,
    };
    use kotton_schemas::GrantDrive;
    use kotton_wire::did::Did;

    const APP: &str = "sh.kotton.notes-app";
    const NOW: i64 = 1_000;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn did(key: &SigningKey) -> Did {
        DidKeyMethod::from_public_key(&verifying_key(key))
    }

    pub(crate) fn sign(envelope: &mut GrantEnvelope, key: &SigningKey) {
        let signed = envelope.canonical_json().unwrap();
        envelope.issuer_signature = URL_SAFE_NO_PAD.encode(key.sign(signed.as_bytes()).to_bytes());
    }

    /// An envelope `key` issued to itself for `app`, holding `grants`.
    pub(crate) fn envelope(
        key: &SigningKey,
        id: &str,
        app: &str,
        grants: Vec<CapabilityGrant>,
    ) -> GrantEnvelope {
        let mut envelope = GrantEnvelope {
            id: id.into(),
            issuer_did: did(key),
            subject_did: did(key),
            node_did: None,
            grants,
            issued_at: 0,
            expires_at: None,
            app_id: Some(app.into()),
            issuer_signature: String::new(),
            log_event: None,
        };
        sign(&mut envelope, key);
        envelope
    }

    fn read_notes() -> Vec<CapabilityGrant> {
        vec![CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::first(), "/notes")]
    }

    /// `notes` with `change` made to it before it is signed.
    fn changed(key: &SigningKey, change: impl FnOnce(&mut GrantEnvelope)) -> GrantEnvelope {
        let mut envelope = envelope(key, "e", APP, read_notes());
        change(&mut envelope);
        sign(&mut envelope, key);
        envelope
    }

    fn holding(envelopes: Vec<GrantEnvelope>) -> Grants {
        Grants {
            envelopes,
            ..Grants::default()
        }
    }

    fn read(path: &str) -> (CapabilityKind, CapabilityTarget) {
        (
            CapabilityKind::Read,
            CapabilityTarget::Vfs { drive: GrantDrive::first(), path: path.into() },
        )
    }

    /// Whether `grants` give `app` this at `now`, and where an envelope that covers it does not, why
    /// the last such one does not.
    fn check(grants: &Grants, app: &str, (kind, target): &(CapabilityKind, CapabilityTarget), now: i64) -> Result<(), Option<GrantDenied>> {
        let covers = |envelope: &&GrantEnvelope| CapabilitySet::new(envelope.grants.clone()).allows(kind, target);
        if grants.held(app, now).allows(kind, target, now) {
            return Ok(());
        }
        Err(grants.envelopes.iter().filter(covers).filter_map(|e| grants.check_envelope(e, app, now).err()).next_back())
    }

    /// Whether these grants let [`APP`] read `/notes` at [`NOW`].
    fn asked(grants: &Grants) -> Result<(), Option<GrantDenied>> {
        check(grants, APP, &read("/notes"), NOW)
    }

    fn e() -> String {
        "e".into()
    }

    #[test]
    fn a_self_issued_envelope_grants_what_it_covers_and_nothing_else() {
        let grants = holding(vec![envelope(&key(1), "e", APP, read_notes())]);
        assert_eq!(asked(&grants), Ok(()));
        let check = |asked: (CapabilityKind, CapabilityTarget)| check(&grants, APP, &asked, NOW);
        assert_eq!(
            check(read("/notes/todo.md")),
            Ok(()),
            "what is beneath the path is covered"
        );
        assert_eq!(
            check(read("/secrets/key.pem")),
            Err(None)
        );
        let write = (
            CapabilityKind::Write,
            CapabilityTarget::Vfs {
                drive: GrantDrive::first(),
                path: "/notes".into(),
            },
        );
        assert_eq!(check(write), Err(None));
        assert_eq!(
            check((CapabilityKind::Use, CapabilityTarget::AppLaunch)),
            Err(None)
        );
    }

    /// Article IV: a grant names the app it was issued to. Another app is refused, and an
    /// envelope that names no app is not an envelope for every app.
    #[test]
    fn an_envelope_is_for_the_app_it_names_and_no_other() {
        let grants = holding(vec![envelope(&key(1), "e", APP, read_notes())]);
        let other = check(&grants, "sh.kotton.some-other-app", &read("/notes"), NOW);
        assert_eq!(other, Err(Some(GrantDenied::WrongApp { envelope_id: e() })));
        let unnamed = holding(vec![changed(&key(1), |e| e.app_id = None)]);
        assert_eq!(
            asked(&unnamed),
            Err(Some(GrantDenied::NotBoundToApp { envelope_id: e() }))
        );
    }

    /// And the name is inside what was signed, so changing it breaks the signature.
    #[test]
    fn an_envelope_moved_to_another_app_is_not_signed() {
        let mut moved = envelope(&key(1), "e", "sh.kotton.some-other-app", read_notes());
        moved.app_id = Some(APP.into());
        assert_eq!(
            asked(&holding(vec![moved])),
            Err(Some(GrantDenied::BadSignature { envelope_id: e() }))
        );
    }

    #[test]
    fn an_envelope_expires_and_one_with_no_expiry_does_not() {
        let expired = holding(vec![changed(&key(1), |e| e.expires_at = Some(NOW - 1))]);
        assert_eq!(
            asked(&expired),
            Err(Some(GrantDenied::Expired { envelope_id: e() }))
        );
        let last_second = holding(vec![changed(&key(1), |e| e.expires_at = Some(NOW))]);
        assert_eq!(asked(&last_second), Ok(()));
        let lasting = holding(vec![envelope(&key(1), "e", APP, read_notes())]);
        assert_eq!(check(&lasting, APP, &read("/notes"), i64::MAX), Ok(()));

        // One that held when the app was started ends while it runs.
        let held = last_second.held(APP, NOW);
        let (kind, target) = read("/notes");
        assert!(held.allows(&kind, &target, NOW) && !held.allows(&kind, &target, NOW + 1));
    }

    #[test]
    fn a_revoked_envelope_grants_nothing() {
        let mut grants = holding(vec![envelope(&key(1), "e", APP, read_notes())]);
        grants.revoked_ids.insert("e".into());
        assert_eq!(
            asked(&grants),
            Err(Some(GrantDenied::Revoked { envelope_id: e() }))
        );
    }

    /// Every signature the one Ed25519 check refuses is refused here, and so is every
    /// issuer whose DID names no key.
    #[test]
    fn a_signature_the_strict_check_refuses_is_refused() {
        let bad = Err(Some(GrantDenied::BadSignature { envelope_id: e() }));
        let issuer = key(1);
        let signed = envelope(&issuer, "e", APP, read_notes());
        let message = signed.canonical_json().unwrap();
        let mut forms = vec![
            URL_SAFE_NO_PAD.encode([0u8; 64]),
            "not base64!".into(),
            String::new(),
        ];
        for signature in refused::non_canonical(&issuer, message.as_bytes()) {
            forms.push(URL_SAFE_NO_PAD.encode(signature.to_bytes()));
        }
        for form in forms {
            let altered = GrantEnvelope {
                issuer_signature: form,
                ..signed.clone()
            };
            assert_eq!(asked(&holding(vec![altered])), bad);
        }
        for (name, bytes) in refused_keys() {
            let mut unnamed = signed.clone();
            unnamed.issuer_did = DidKeyMethod::spelled_over(&bytes);
            unnamed.subject_did = unnamed.issuer_did.clone();
            unnamed.issuer_signature =
                URL_SAFE_NO_PAD.encode(refused::under_small_order_key_bytes());
            assert_eq!(asked(&holding(vec![unnamed])), bad, "{name}");
        }
    }

    #[test]
    fn an_envelope_scoped_to_a_device_is_refused() {
        let scoped = holding(vec![changed(&key(1), |e| e.node_did = Some(did(&key(9))))]);
        assert_eq!(
            asked(&scoped),
            Err(Some(GrantDenied::ScopedToADevice { envelope_id: e() }))
        );
    }

    #[test]
    fn an_issuer_that_is_not_the_subject_must_be_trusted() {
        let issuer = key(1);
        let mut grants = holding(vec![changed(&issuer, |e| e.subject_did = did(&key(2)))]);
        assert_eq!(
            asked(&grants),
            Err(Some(GrantDenied::UntrustedIssuer { envelope_id: e() }))
        );
        grants.trusted_issuers.insert(did(&issuer).to_string());
        assert_eq!(asked(&grants), Ok(()));
    }

    #[test]
    fn an_envelope_that_fails_does_not_hide_one_that_holds() {
        let expired = changed(&key(1), |e| e.expires_at = Some(1));
        let grants = holding(vec![expired, envelope(&key(1), "held", APP, read_notes())]);
        assert_eq!(asked(&grants), Ok(()));
    }

    /// The approval decides only where there is no envelope: beside one it adds nothing.
    #[test]
    fn the_approval_is_read_only_where_there_is_no_envelope() {
        let approved = CapabilitySet::new(read_notes());
        let mut grants = Grants {
            approved,
            ..Grants::default()
        };
        assert_eq!(asked(&grants), Ok(()));
        grants.envelopes = vec![envelope(
            &key(1),
            "e",
            APP,
            vec![CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::first(), "/other")],
        )];
        assert_eq!(asked(&grants), Err(None));
        assert_eq!(asked(&Grants::default()), Err(None));
    }

    /// **What an app's world has is what was approved, and what it holds is what holds.** An app
    /// whose grants have all ended keeps the interfaces and opens nothing through them. Nothing but
    /// a grant to files or to open apps gives anything.
    #[test]
    fn what_a_world_has_is_from_the_approval_and_what_is_held_from_what_holds() {
        use kotton_schemas::{CallDirection, MediaDevice, MessageDirection};
        let launch = || CapabilityGrant::action(CapabilityTarget::AppLaunch);
        let of = |approved: Vec<CapabilityGrant>, envelopes| {
            let grants = Grants { approved: CapabilitySet::new(approved), ..holding(envelopes) };
            grants.given(&grants.held(APP, NOW))
        };
        let lasting = Some(RunnerLaunches { until: None });
        let both = || [read_notes(), vec![launch()]].concat();
        assert_eq!(of(both(), vec![]), RunnerGiven { files: true, apps: true, launches: lasting });
        assert_eq!(of(read_notes(), vec![]), RunnerGiven { files: true, ..Default::default() });
        let others = vec![
            CapabilityGrant::media(MediaDevice::Camera),
            CapabilityGrant::call(CallDirection::Initiate),
            CapabilityGrant::messages(MessageDirection::Send),
            CapabilityGrant::org_invite("r"),
            CapabilityGrant::root_member("r"),
            CapabilityGrant::action(CapabilityTarget::Infer),
        ];
        assert_eq!(of(others, vec![]), RunnerGiven::default());

        let ends = |id: &str, at| changed(&key(1), |e| (e.id, e.grants, e.expires_at) = (id.into(), both(), at));
        let given = |launches| RunnerGiven { files: true, apps: true, launches };
        assert_eq!(of(both(), vec![ends("a", Some(1))]), given(None), "what was approved stands for no envelope that ended");
        let until = |until| Some(RunnerLaunches { until: Some(until) });
        assert_eq!(of(both(), vec![ends("a", Some(NOW + 9)), ends("b", Some(NOW + 1))]), given(until(NOW + 9)));
        assert_eq!(of(both(), vec![ends("a", Some(NOW + 9)), ends("b", None)]), given(lasting));
    }

    /// The person's device key here signs their grants to apps, and no other key does: not
    /// another person's on this device, nor one of theirs from another device, nor their
    /// identity's. It signs only a grant they issued to themselves, and only over the tagged
    /// message.
    #[test]
    fn a_grant_is_believed_under_the_persons_device_key_here_and_no_other() {
        let person = Did::parse("did:kel:zPerson").unwrap();
        let other = Did::parse("did:kel:zOther").unwrap();
        let (here, identity) = (key(5), key(6));
        let made = |issuer: &Did, subject: &Did, device: &SigningKey| {
            let unsigned = changed(device, |e| {
                e.issuer_did = issuer.clone();
                e.subject_did = subject.clone();
            });
            kotton_crypto::app_grant::sign(unsigned, &[1; 32], device).unwrap()
        };
        let under = |envelope: GrantEnvelope, device: Option<&SigningKey>| {
            asked(&Grants {
                own_device_key: device.map(|k| (person.to_string(), *verifying_key(k).as_bytes())),
                kel_keys: [(person.to_string(), *verifying_key(&identity).as_bytes())].into(),
                trusted_issuers: [person.to_string(), other.to_string()].into(),
                ..holding(vec![envelope])
            })
        };
        let bad = Err(Some(GrantDenied::BadSignature { envelope_id: e() }));

        let own = made(&person, &person, &here);
        assert_eq!(under(own.clone(), Some(&here)), Ok(()));
        assert_eq!(under(own.clone(), None), bad, "no device key was handed over");
        assert_eq!(under(own.clone(), Some(&key(7))), bad, "the device key here is another now");
        assert_eq!(under(made(&person, &person, &key(7)), Some(&here)), bad, "a device key not held here");
        assert_eq!(under(made(&person, &person, &identity), Some(&here)), bad, "the identity's key");
        assert_eq!(under(made(&other, &other, &key(7)), Some(&here)), bad, "another person's");
        assert_eq!(under(made(&other, &other, &here), Some(&here)), bad, "for another person");
        assert_eq!(under(made(&person, &other, &here), Some(&here)), bad, "to another person");

        let mut untagged = own.clone();
        sign(&mut untagged, &here);
        assert_eq!(under(untagged.clone(), Some(&here)), bad, "over the canonical form alone");
        untagged.log_event = None;
        assert_eq!(under(untagged, Some(&here)), bad, "and naming no event");
        let other_event = GrantEnvelope { log_event: Some(hex_of(2)), ..own };
        assert_eq!(under(other_event, Some(&here)), bad);

        let before = changed(&identity, |e| {
            e.issuer_did = person.clone();
            e.subject_did = person.clone();
        });
        assert_eq!(under(before, Some(&here)), Ok(()), "one their identity's key signed stands");
    }

    /// The digest of 32 bytes of `byte`, as an envelope names it.
    fn hex_of(byte: u8) -> String {
        format!("{byte:02x}").repeat(32)
    }

    /// A `did:kel` issuer is checked under the key its log says is current. After a
    /// rotation the identifier is the same, the new key speaks for it and the old one no
    /// longer does; an issuer the daemon resolved no key for speaks for nothing.
    #[test]
    fn a_did_kel_issuer_is_checked_under_its_current_key() {
        let seed = [3u8; 32];
        let inception = build_user_inception(&seed);
        let aid = Did::parse(&inception.aid.0).unwrap();
        let first = SigningKey::from_bytes(&kotton_crypto::kdf::derive_identity_key(&seed));
        let second = key(9);
        let signed_by = |signer: &SigningKey| {
            changed(signer, |e| {
                e.issuer_did = aid.clone();
                e.subject_did = aid.clone();
            })
        };
        let under = |signer: &SigningKey, current: Option<[u8; 32]>| {
            let mut grants = holding(vec![signed_by(signer)]);
            grants
                .kel_keys
                .extend(current.map(|k| (aid.to_string(), k)));
            asked(&grants)
        };
        let bad = Err(Some(GrantDenied::BadSignature { envelope_id: e() }));

        let at_first = *resolve_current_key(std::slice::from_ref(&inception), &LocalArbiter, false)
            .unwrap()
            .as_bytes();
        assert_eq!(under(&first, Some(at_first)), Ok(()));
        assert_eq!(under(&first, None), bad);

        let reserve = kel_recovery_pubkey(&kotton_crypto::kdf::derive_kel_recovery_key(&seed, 0));
        let rotation = build_mnemonic_rotation(&inception, &seed, 0, &second, 3600, &[reserve]);
        let rotated = *resolve_current_key(&[inception, rotation], &LocalArbiter, false)
            .unwrap()
            .as_bytes();
        assert_eq!(under(&second, Some(rotated)), Ok(()));
        assert_eq!(under(&first, Some(rotated)), bad);
    }
}
