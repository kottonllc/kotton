// SPDX-License-Identifier: AGPL-3.0-or-later
//! A device signing a grant to an app, and the check of that signature.
//!
//! A person's grant to an app is made on the device the app runs on, and is signed by the
//! person's device key there. What is signed is
//! [`GrantEnvelope::app_grant_message`]: the tag `kotton-app-grant-v1`, one zero byte, the
//! digest of the latest event of the person's key log the signer holds, and the envelope's
//! canonical form. The event's digest travels in [`GrantEnvelope::log_event`].
//!
//! The check is of the signature alone. Whose key it is, and which grants that key may sign,
//! are the caller's to decide before it asks.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ed25519_dalek::{Signer as _, SigningKey};
use kotton_wire::GrantEnvelope;

use crate::ed25519::{Signature, VerifyingKey};

/// `envelope` signed by `device` at `event`, the digest of the latest event of the issuer's
/// log the signer holds.
///
/// # Errors
///
/// Where the envelope has no canonical form.
pub fn sign(mut envelope: GrantEnvelope, event: &[u8; 32], device: &SigningKey) -> serde_json::Result<GrantEnvelope> {
    let message = envelope.app_grant_message(event)?;
    envelope.issuer_signature = URL_SAFE_NO_PAD.encode(device.sign(&message).to_bytes());
    envelope.log_event = Some(hex::encode(event));
    Ok(envelope)
}

/// Whether `device` signed `envelope` as a grant to an app. An envelope that names no event, or
/// whose event or signature does not decode, is not signed by a device.
pub fn verify(envelope: &GrantEnvelope, device: &VerifyingKey) -> bool {
    let event = envelope.log_event.as_ref().and_then(|event| hex::decode(event).ok());
    let Some(event) = event.and_then(|bytes| <[u8; 32]>::try_from(bytes).ok()) else {
        return false;
    };
    let signature = URL_SAFE_NO_PAD.decode(&envelope.issuer_signature).ok();
    let Some(signature) = signature.and_then(|bytes| <[u8; 64]>::try_from(bytes).ok()) else {
        return false;
    };
    envelope
        .app_grant_message(&event)
        .is_ok_and(|message| device.verify(&message, &Signature::from_bytes(&signature)).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ed25519::verifying_key;
    use kotton_schemas::{CapabilityGrant, CapabilityKind, GrantDrive};
    use kotton_wire::did::Did;

    /// The vector: the device key of seed `07` 32 times, at an event whose digest is `0b` 32
    /// times, signs a grant to read `/notes`.
    /// The signature is OpenSSL's over these bytes.
    const SIGNED: &str = concat!(
        "kotton-app-grant-v1\0",
        "\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b",
        "\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b",
        r#"{"app_id":"com.example.notes","expires_at":null"#,
        r#","grants":[{"kind":"read","target":{"drive":{"one":"first"},"path":"/notes","resource":"vfs"}}]"#,
        r#","id":"00000000-0000-4000-8000-000000000001""#,
        r#","issued_at":1700000000,"issuer_did":"did:kel:zExamplePerson""#,
        r#","node_did":null,"subject_did":"did:kel:zExamplePerson"}"#,
    );
    const SIGNATURE: &str = "aiCcIr2RWtw6Nd3DIIyPqp3WUKAKaX4feGXocmftOiqcV_xjGUL9WPwSGEmU6w8TaAbOf-G2Uac-A7vCYPVRBw";

    fn device() -> SigningKey {
        SigningKey::from_bytes(&[7; 32])
    }

    fn unsigned() -> GrantEnvelope {
        let person = Did::parse("did:kel:zExamplePerson").unwrap();
        GrantEnvelope {
            id: "00000000-0000-4000-8000-000000000001".into(),
            issuer_did: person.clone(),
            subject_did: person,
            node_did: None,
            grants: vec![CapabilityGrant::vfs(CapabilityKind::Read, GrantDrive::first(), "/notes")],
            issued_at: 1_700_000_000,
            expires_at: None,
            app_id: Some("com.example.notes".into()),
            issuer_signature: String::new(),
            log_event: None,
        }
    }

    #[test]
    fn the_vector_is_what_is_signed_and_its_signature() {
        let signed = sign(unsigned(), &[11; 32], &device()).unwrap();
        let message = signed.app_grant_message(&[11; 32]).unwrap();
        assert_eq!(&message[..20], b"kotton-app-grant-v1\0");
        assert_eq!(message[20..52], [11; 32]);
        assert_eq!(&message[52..], unsigned().canonical_json().unwrap().as_bytes());
        assert_eq!(String::from_utf8(message).unwrap(), SIGNED);
        assert_eq!(signed.issuer_signature, SIGNATURE);
        assert!(verify(&signed, &verifying_key(&device())));
    }

    /// Each message but the whole of it is refused: the canonical form alone, and the message
    /// without its tag, its zero byte or its event.
    #[test]
    fn a_signature_over_less_than_the_tagged_message_is_refused() {
        let (event, key) = ([11; 32], verifying_key(&device()));
        let canonical = unsigned().canonical_json().unwrap();
        let canonical = canonical.as_bytes();
        let tag: &[u8] = b"kotton-app-grant-v1";
        for message in [
            canonical.to_vec(),
            [&event, canonical].concat(),
            [tag, &event, canonical].concat(),
            [tag, &[0], canonical].concat(),
        ] {
            let mut forged = sign(unsigned(), &event, &device()).unwrap();
            forged.issuer_signature = URL_SAFE_NO_PAD.encode(device().sign(&message).to_bytes());
            assert!(!verify(&forged, &key));
        }
    }

    #[test]
    fn another_key_another_event_or_an_altered_grant_is_refused() {
        let (signed, key) = (sign(unsigned(), &[11; 32], &device()).unwrap(), verifying_key(&device()));
        assert!(!verify(&signed, &verifying_key(&SigningKey::from_bytes(&[8; 32]))));
        for event in [None, Some(hex::encode([12; 32])), Some("0b".into()), Some("no hex".into())] {
            assert!(!verify(&GrantEnvelope { log_event: event, ..signed.clone() }, &key));
        }
        assert!(!verify(&GrantEnvelope { app_id: Some("com.example.other".into()), ..signed.clone() }, &key));
        assert!(!verify(&GrantEnvelope { issuer_signature: String::new(), ..signed }, &key));
    }
}
