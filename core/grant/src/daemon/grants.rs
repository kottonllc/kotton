// SPDX-License-Identifier: AGPL-3.0-or-later
//! Trust registry and grant management IPC handlers — Step 8 (identity_model).
//!
//! Covers these request variants. `GrantRevoke` ends the app the grant names, so it is
//! `kotton-app`'s:
//!
//! - `TrustAdd`    — add an org DID to the trusted-issuer registry
//! - `TrustRemove` — remove an org DID from the trusted-issuer registry
//! - `TrustList`   — list all trusted-issuer DIDs
//! - `GrantImport` — verify and store a cross-DID `GrantEnvelope`

use super::db::grant_db;
use kotton_wire::ipc::UserResponse;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::Signature;
use kotton_wire::GrantEnvelope;
use kotton_crypto::DidKeyMethod;
use sqlx::SqlitePool;
use std::io;

// ── Trust registry ────────────────────────────────────────────────────────────

/// `TrustAdd` — add `org_did` to the trusted-issuer registry.
pub async fn trust_add(pool: &SqlitePool, org_did: String) -> io::Result<UserResponse> {
    grant_db::add_trusted_issuer(pool, &org_did).await?;
    Ok(UserResponse::TrustAdded)
}

/// `TrustRemove` — remove `org_did` from the trusted-issuer registry.
pub async fn trust_remove(pool: &SqlitePool, org_did: String) -> io::Result<UserResponse> {
    grant_db::remove_trusted_issuer(pool, &org_did).await?;
    Ok(UserResponse::TrustRemoved)
}

/// `TrustList` — list all trusted-issuer DIDs.
pub async fn trust_list(pool: &SqlitePool) -> io::Result<UserResponse> {
    let dids = grant_db::list_trusted_issuers(pool).await?;
    Ok(UserResponse::TrustedIssuers { dids })
}

// ── Grant import ──────────────────────────────────────────────────────────────

/// `GrantImport` — verify and store a cross-DID `GrantEnvelope`.
///
/// Validation steps:
/// 1. Deserialise the JSON.
/// 2. Reject self-signed envelopes (`issuer_did == subject_did`).
/// 3. Reject a file grant that names a drive beyond the first, or all of them.
/// 4. Verify that `issuer_did` is in the trusted-issuer registry.
/// 5. Verify the Ed25519 signature.
/// 6. Reject envelopes whose ID is in a revocation list — the caller's own
///    (`pool`, per-user since RFC-0063 stage 3b-iii) **or** the machine-wide one
///    (`org_revocations`), where an earlier build recorded an org's revocation of a
///    member's envelope. Nothing here writes that list now; it is kept and read because
///    a revocation recorded there is the org's statement, and an import must honor it.
/// 7. Store in `imported_grant_envelopes`.
pub async fn grant_import(
    pool: &SqlitePool,
    org_revocations: &SqlitePool,
    envelope_json: String,
) -> io::Result<UserResponse> {
    // Step 1: deserialise.
    let envelope: GrantEnvelope = serde_json::from_str(&envelope_json).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid envelope JSON: {}", kotton_schemas::words_for_unread_grant(&e)),
        )
    })?;

    // Step 2: reject self-signed (those are created at app install time; they
    // are not imported by the user).
    if envelope.issuer_did == envelope.subject_did {
        return Ok(UserResponse::Error {
            message: "self-signed envelopes cannot be imported; \
                      they are created automatically at app install time"
                .to_string(),
        });
    }

    // Step 3: the first drive alone. A drive the person made, and all of them, are for their own
    // apps on their own devices.
    if !envelope.is_of_the_first_drive_alone() {
        return Ok(UserResponse::Error { message: kotton_wire::grant::OF_THE_FIRST_DRIVE_ALONE.to_owned() });
    }

    // Step 4: trusted-issuer check.
    let issuer = envelope.issuer_did.to_string();
    if !grant_db::is_trusted_issuer(pool, &issuer).await? {
        return Ok(UserResponse::Error {
            message: format!(
                "issuer '{issuer}' is not in the trusted-issuer registry; \
                 run `kotton trust add {issuer}` first"
            ),
        });
    }

    // Step 5: signature verification.
    if !verify_envelope_signature(&envelope) {
        return Ok(UserResponse::Error {
            message: format!(
                "signature verification failed for envelope '{}'",
                envelope.id
            ),
        });
    }

    // Step 6: revocation check — a revoked envelope must never be imported,
    // whether the caller revoked it themselves or its issuing org did.
    if grant_db::is_revoked(pool, &envelope.id).await?
        || grant_db::is_revoked(org_revocations, &envelope.id).await?
    {
        return Ok(UserResponse::Error {
            message: format!("envelope '{}' has been revoked", envelope.id),
        });
    }

    // Step 7: store.
    let envelope_id = envelope.id.clone();
    grant_db::store_imported_envelope(pool, &envelope).await?;

    Ok(UserResponse::GrantImported { envelope_id })
}

// ── Signature helper ──────────────────────────────────────────────────────────

/// Verify the Ed25519 signature on a `GrantEnvelope`.
///
/// Returns `true` if the signature is valid, `false` on any failure
/// (bad DID, bad base64, wrong length, or verification failure).
pub fn verify_envelope_signature(envelope: &GrantEnvelope) -> bool {
    let verifying_key = match DidKeyMethod::to_public_key(&envelope.issuer_did) {
        Ok(vk) => vk,
        Err(_) => return false,
    };

    let sig_bytes = match URL_SAFE_NO_PAD.decode(&envelope.issuer_signature) {
        Ok(b) => b,
        Err(_) => return false,
    };
    let sig_arr: [u8; 64] = match sig_bytes.try_into() {
        Ok(a) => a,
        Err(_) => return false,
    };
    let signature = Signature::from_bytes(&sig_arr);

    let canonical = match envelope.canonical_json() {
        Ok(s) => s,
        Err(_) => return false,
    };

    verifying_key.verify(canonical.as_bytes(), &signature).is_ok()
}

#[cfg(test)]
mod signature_tests {
    use super::*;
    use ed25519_dalek::{Signer as _, SigningKey};
    use kotton_crypto::ed25519::refused;
    use kotton_wire::did::Did;

    /// An envelope issued under the DID `issuer`, with no signature yet.
    fn envelope(issuer: Did) -> GrantEnvelope {
        GrantEnvelope {
            id: "2f1c5f3e-0000-4000-8000-000000000001".into(),
            issuer_did: issuer,
            subject_did: Did::parse("did:kel:z6MkBobsAid").unwrap(),
            node_did: None,
            grants: Vec::new(),
            issued_at: 1_790_000_000,
            expires_at: Some(1_790_000_100),
            app_id: None,
            issuer_signature: String::new(),
            log_event: None,
        }
    }

    #[test]
    fn an_envelope_its_issuer_signed_is_believed() {
        let issuer = SigningKey::from_bytes(&[1; 32]);
        let mut e = envelope(DidKeyMethod::from_public_key(&kotton_crypto::ed25519::verifying_key(&issuer)));
        e.issuer_signature = URL_SAFE_NO_PAD.encode(issuer.sign(e.canonical_json().unwrap().as_bytes()).to_bytes());
        assert!(verify_envelope_signature(&e));
    }

    /// An envelope whose issuer's DID names no key is refused, for every key vector the rule
    /// refuses: the decode refuses the DID, and nothing is checked under it.
    #[test]
    fn an_issuer_did_that_names_no_key_is_refused() {
        for (name, bytes) in kotton_crypto::ed25519::refused_keys() {
            let mut e = envelope(DidKeyMethod::spelled_over(&bytes));
            e.issuer_signature = URL_SAFE_NO_PAD.encode(refused::under_small_order_key_bytes());
            assert!(!verify_envelope_signature(&e), "{name}");
        }
    }

    /// A non-canonical signature by the issuer's own key is refused.
    #[test]
    fn a_non_canonical_signature_is_refused() {
        let issuer = SigningKey::from_bytes(&[1; 32]);
        let mut e = envelope(DidKeyMethod::from_public_key(&kotton_crypto::ed25519::verifying_key(&issuer)));
        let canonical = e.canonical_json().unwrap();
        for sig in refused::non_canonical(&issuer, canonical.as_bytes()) {
            e.issuer_signature = URL_SAFE_NO_PAD.encode(sig.to_bytes());
            assert!(!verify_envelope_signature(&e));
        }
    }

    /// The tables an import reads and writes.
    async fn lists() -> SqlitePool {
        let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
        for table in [
            "CREATE TABLE trusted_issuers (did TEXT PRIMARY KEY, added_at INTEGER NOT NULL)",
            "CREATE TABLE revocation_list (envelope_id TEXT PRIMARY KEY, revoked_at INTEGER NOT NULL)",
            "CREATE TABLE imported_grant_envelopes (id TEXT PRIMARY KEY, issuer_did TEXT NOT NULL, \
             subject_did TEXT NOT NULL, envelope_json TEXT NOT NULL, imported_at INTEGER NOT NULL)",
        ] {
            sqlx::query(table).execute(&pool).await.unwrap();
        }
        pool
    }

    /// An import honours a recorded revocation, in the person's own list and in the
    /// machine-wide one alike; the same envelope, in neither, is imported.
    #[tokio::test]
    async fn an_envelope_revoked_in_either_list_is_not_imported() {
        let issuer = SigningKey::from_bytes(&[1; 32]);
        let mut e = envelope(DidKeyMethod::from_public_key(&kotton_crypto::ed25519::verifying_key(&issuer)));
        e.issuer_signature = URL_SAFE_NO_PAD.encode(issuer.sign(e.canonical_json().unwrap().as_bytes()).to_bytes());
        let json = serde_json::to_string(&e).unwrap();
        for (own, machine_wide) in [(false, false), (true, false), (false, true)] {
            let (pool, machine) = (lists().await, lists().await);
            trust_add(&pool, e.issuer_did.to_string()).await.unwrap();
            if own {
                grant_db::revoke_envelope(&pool, &e.id).await.unwrap();
            }
            if machine_wide {
                grant_db::revoke_envelope(&machine, &e.id).await.unwrap();
            }
            let answer = grant_import(&pool, &machine, json.clone()).await.unwrap();
            if own || machine_wide {
                assert!(
                    matches!(&answer, UserResponse::Error { message } if message.contains("has been revoked")),
                    "own {own}, machine-wide {machine_wide}: {answer:?}"
                );
            } else {
                assert!(matches!(&answer, UserResponse::GrantImported { envelope_id } if *envelope_id == e.id), "{answer:?}");
            }
        }
    }

    /// **An imported envelope names the first drive and no other**: one that names a drive the
    /// person made, or all of them, is refused in words and stored nowhere, whoever signed it.
    #[tokio::test]
    async fn an_envelope_that_names_another_drive_is_not_imported() {
        use kotton_schemas::{CapabilityGrant, CapabilityKind, GrantDrive};
        let issuer = SigningKey::from_bytes(&[1; 32]);
        for (drives, taken) in [
            (vec![GrantDrive::first()], true),
            (vec![GrantDrive::One("d2".into())], false),
            (vec![GrantDrive::All], false),
            (vec![GrantDrive::first(), GrantDrive::One("d2".into())], false),
        ] {
            let mut e = envelope(DidKeyMethod::from_public_key(&kotton_crypto::ed25519::verifying_key(&issuer)));
            e.grants = drives.iter().map(|d| CapabilityGrant::vfs(CapabilityKind::Read, d.clone(), "/notes")).collect();
            e.issuer_signature = URL_SAFE_NO_PAD.encode(issuer.sign(e.canonical_json().unwrap().as_bytes()).to_bytes());
            let (pool, machine) = (lists().await, lists().await);
            trust_add(&pool, e.issuer_did.to_string()).await.unwrap();
            let answer = grant_import(&pool, &machine, serde_json::to_string(&e).unwrap()).await.unwrap();
            let kept: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM imported_grant_envelopes").fetch_one(&pool).await.unwrap();
            assert_eq!(kept, i64::from(taken), "{drives:?}");
            match answer {
                UserResponse::GrantImported { .. } => assert!(taken, "{drives:?}"),
                UserResponse::Error { message } => assert_eq!((message.as_str(), taken), (kotton_wire::grant::OF_THE_FIRST_DRIVE_ALONE, false)),
                other => panic!("{other:?}"),
            }
        }
    }
}
