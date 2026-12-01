// SPDX-License-Identifier: AGPL-3.0-or-later
//! What makes a relay *this relay*: the key its channel proves, not the spelling of its
//! address.
//!
//! [`prove_relay`] is the one place a device asks a relay who it is. It dials the URL (where
//! the relay was last found, a hint) and completes the relay's channel there
//! (`kotton_net::transport::relay_channel::prove`); it asks nothing in it. A relay signs nothing
//! (kotton-protocol, "A relay's key has one use, and a channel is not continued"), so the
//! channel is the proof: its second message is sealed under the relay's static key, the
//! Montgomery form of the Ed25519 key a line or a note names it by.
//!
//! **Where a device's key for a relay comes from.** A relay's line, a reach note, an invite's
//! code, and at first contact the issuer's record; never an address. A channel delivers the
//! Montgomery form of a relay's key, which two Ed25519 keys share, so what an address answers
//! cannot be recorded as the relay's key, and nothing here answers one to record: a device
//! holding a key is answered whether the channel completed under it ([`Proved::Held`]), and a
//! device holding none is answered that one completed, with the key it delivered for the one
//! use it is put to ([`Proved::Delivered`]), kept nowhere. This is the default taken: a relay is
//! added by its line, and a relay named by its address alone records no key.
//!
//! **Keys are compared in the Montgomery form.** A key held, from a line or from before, when a
//! relay proved its Ed25519 key by a signature, is compared as its Montgomery form with what
//! the channel delivers, so a device that held a relay's key before keeps holding it.
//!
//! **Nothing here compares URLs**, and nothing may: two spellings of one address are one relay,
//! one relay at a new address is the same relay, and another key at the old address is a
//! stranger.

use kotton_net::transport::relay_channel;
use kotton_sys::net::TransportError;

/// How long a relay has to complete its channel when it is named: a person naming a relay is
/// waiting on it.
pub const PROVE_TIMEOUT: std::time::Duration = relay_channel::PROVE_WAIT;

/// What a relay's channel proved.
#[derive(Debug, PartialEq, Eq)]
pub enum Proved {
    /// The channel completed under the key held: the relay is the one this device knows.
    Held,
    /// No key was held, and a channel completed: this is the key it delivered, Montgomery form,
    /// for the one use the caller puts it to. It is no Ed25519 key and is kept nowhere.
    Delivered([u8; 32]),
}

/// Why a relay was not proved.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RelayKeyError {
    /// A key was held, and the machine at the address completed a channel under another.
    #[error("the relay at {url} is not the relay this device knows: its channel is not under key {expected}")]
    Stranger { url: String, expected: String },
    /// No channel completed at the address: nothing answered, or what answered is no relay.
    /// `expected` is the key held, where one was.
    #[error(
        "no relay completed its channel at {url}{}",
        expected.as_deref().map(|k| format!(" under key {k}")).unwrap_or_default()
    )]
    NoChannel { url: String, expected: Option<String> },
}

/// Complete the relay's channel at `url`, holding `held` for it where this device holds the
/// relay's key (Ed25519).
///
/// - **`held` is `Some`**: the channel must complete under its Montgomery form. Another key is
///   [`RelayKeyError::Stranger`]; no channel is [`RelayKeyError::NoChannel`].
/// - **`held` is `None`**: a relay named by its address alone. A channel that completes is
///   [`Proved::Delivered`], the key it delivered, which the caller keeps nowhere; none is
///   [`RelayKeyError::NoChannel`].
pub async fn prove_relay(url: &str, held: Option<&[u8; 32]>) -> Result<Proved, RelayKeyError> {
    let expected = held.map(hex::encode);
    // A key held that is no Ed25519 point has no Montgomery form, and no channel completes
    // under it: whatever completes one at the address is another key.
    if held.is_some_and(|k| kotton_crypto::ed25519::VerifyingKey::from_bytes(k).is_err()) {
        return match relay_channel::prove(url, None).await {
            Ok(_) => Err(RelayKeyError::Stranger { url: url.to_owned(), expected: expected.unwrap_or_default() }),
            Err(_) => Err(RelayKeyError::NoChannel { url: url.to_owned(), expected }),
        };
    }
    match relay_channel::prove(url, held).await {
        Ok(_) if held.is_some() => Ok(Proved::Held),
        Ok(delivered) => Ok(Proved::Delivered(delivered.to_bytes())),
        Err(TransportError::AnotherKey(_)) => Err(RelayKeyError::Stranger {
            url: url.to_owned(),
            expected: expected.unwrap_or_default(),
        }),
        Err(e) => {
            tracing::debug!(url, error = %e, "no relay completed its channel");
            Err(RelayKeyError::NoChannel { url: url.to_owned(), expected })
        }
    }
}

/// The relay key to keep beside a relay's URL, from the key already `named` for it (recorded
/// on the device from a line, or written in an operator credential) and what
/// [`prove_relay`] answered with that key held. One policy for every verb that names a relay
/// whose key is held: proved, it is kept; the relay not reached, it stays as named (the relay
/// may be down); another key at the address refuses the verb. A relay with no key named keeps
/// none, whatever answered.
pub fn key_to_keep(
    named: Option<[u8; 32]>,
    proved: Result<Proved, RelayKeyError>,
) -> Result<Option<[u8; 32]>, RelayKeyError> {
    match proved {
        Ok(_) | Err(RelayKeyError::NoChannel { .. }) => Ok(named),
        Err(e @ RelayKeyError::Stranger { .. }) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay_answering_tests::channel_under;
    use ed25519_dalek::SigningKey;
    use std::sync::{Arc, Mutex};

    fn key(b: u8) -> SigningKey {
        SigningKey::from_bytes(&[b; 32])
    }

    fn montgomery(k: &SigningKey) -> [u8; 32] {
        x25519_dalek::PublicKey::from(&kotton_crypto::x25519::ed25519_priv_to_x25519(k)).to_bytes()
    }

    /// A stand-in at the relay's own address, spelled the same way, is refused by a device that
    /// holds the relay's key, and the relay itself is proved; a device that holds none is told
    /// the key the channel delivered, in its Montgomery form, which is no Ed25519 key to record.
    #[tokio::test]
    async fn a_stand_in_at_the_same_address_is_refused_where_a_key_is_held() {
        let relay = key(1);
        let who = Arc::new(Mutex::new(Some(relay.clone())));
        let url = channel_under(who.clone()).await;
        let held = relay.verifying_key().to_bytes();
        assert_eq!(prove_relay(&url, Some(&held)).await, Ok(Proved::Held));
        assert_eq!(prove_relay(&url, None).await, Ok(Proved::Delivered(montgomery(&relay))));
        assert_ne!(montgomery(&relay), held, "what a channel delivers is not the key a line names");

        let stand_in = key(2);
        *who.lock().unwrap() = Some(stand_in.clone());
        assert_eq!(
            prove_relay(&url, Some(&held)).await,
            Err(RelayKeyError::Stranger { url: url.clone(), expected: hex::encode(held) }),
            "a device that knows its relay refuses a stranger at its address"
        );
        assert_eq!(prove_relay(&url, None).await, Ok(Proved::Delivered(montgomery(&stand_in))));
    }

    /// A machine that completes no channel proves nothing, whether or not a key is held, and
    /// nothing listening at all is the same.
    #[tokio::test]
    async fn no_channel_proves_nothing() {
        let url = channel_under(Arc::new(Mutex::new(None))).await;
        let held = key(1).verifying_key().to_bytes();
        assert!(matches!(prove_relay(&url, Some(&held)).await, Err(RelayKeyError::NoChannel { expected: Some(_), .. })));
        assert!(matches!(prove_relay(&url, None).await, Err(RelayKeyError::NoChannel { expected: None, .. })));
        let silent = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            format!("http://{}", l.local_addr().unwrap())
        };
        assert!(matches!(prove_relay(&silent, Some(&held)).await, Err(RelayKeyError::NoChannel { .. })));
    }

    /// A key held that is no Ed25519 point names no relay: a channel that completes at the
    /// address is another key's, and none completing is no channel.
    #[tokio::test]
    async fn a_key_held_that_is_no_point_is_another_keys_where_a_channel_completes() {
        let not_a_point = (0u8..=255).map(|b| [b; 32]).find(|k| kotton_crypto::ed25519::VerifyingKey::from_bytes(k).is_err()).unwrap();
        let url = channel_under(Arc::new(Mutex::new(Some(key(1))))).await;
        assert!(matches!(prove_relay(&url, Some(&not_a_point)).await, Err(RelayKeyError::Stranger { .. })));
        let none = channel_under(Arc::new(Mutex::new(None))).await;
        assert!(matches!(prove_relay(&none, Some(&not_a_point)).await, Err(RelayKeyError::NoChannel { .. })));
    }

    /// Two spellings of one address are one relay: the key decides, and no spelling of the URL
    /// is compared.
    #[tokio::test]
    async fn two_spellings_of_one_address_are_one_relay() {
        let relay = key(3);
        let url = channel_under(Arc::new(Mutex::new(Some(relay.clone())))).await;
        let respelled = format!("{}/", url.replace("http://", "HTTP://"));
        assert_eq!(prove_relay(&respelled, Some(&relay.verifying_key().to_bytes())).await, Ok(Proved::Held));
    }

    /// One policy for a key held: proved or not reached, it is kept; another key refuses; and a
    /// relay with no key named keeps none, whatever answered.
    #[test]
    fn a_key_held_is_kept_unless_another_answers_and_none_is_learned() {
        let k = [7u8; 32];
        let stranger = || Err(RelayKeyError::Stranger { url: "u".into(), expected: hex::encode(k) });
        let none = |e: Option<String>| Err(RelayKeyError::NoChannel { url: "u".into(), expected: e });
        assert_eq!(key_to_keep(Some(k), Ok(Proved::Held)), Ok(Some(k)));
        assert_eq!(key_to_keep(Some(k), none(Some(hex::encode(k)))), Ok(Some(k)));
        assert!(key_to_keep(Some(k), stranger()).is_err());
        assert_eq!(key_to_keep(None, Ok(Proved::Delivered([9; 32]))), Ok(None), "an address teaches no key");
        assert_eq!(key_to_keep(None, none(None)), Ok(None));
    }
}
