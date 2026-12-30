// SPDX-License-Identifier: AGPL-3.0-or-later
//! Handing a sealed message to another person's node.
//!
//! The sender's half of the mailbox: derive where the contact answers, open a
//! circuit to it through the relay their identity resolves through, and hand
//! over one `ContactRequest`.
//!
//! **What the relay sees.** Two per-pair, per-epoch labels — the sender's own
//! mailbox handle as the dial's identity, the recipient's as its target — and
//! the handshake's version byte, fresh values, lengths and sealed frames between them. Neither label is durable and neither
//! composes with anything (Article VII). What the relay carries
//! it cannot open, and it keeps nothing.
//!
//! **What the handshake proves.** The pair's key for the epoch, and nothing
//! durable: the sender is its own mailbox handle for the pair, and the far end
//! must hold the recipient's — which the recipient's vault may hold as well as
//! their device. Neither end shows the other a device's key. So the handshake proves *this pair*, and who wrote is
//! proved inside the seal, signed. That is also
//! why a sender may dial the same door at every relay a person is reached at:
//! each relay sees the same two rotating labels, and learns no identity it did
//! not hold. A message reaches them by every path at once, and they keep one
//! copy.

use crate::reachability::{OpenAt, Reachability};
use crate::rendezvous;
use anyhow::{anyhow, Result};
use ed25519_dalek::SigningKey;
use kotton_net::transport::{CircuitOffer, RelayClient};
use kotton_wire::ipc::{ContactRequest, ContactResponse};

/// Hand `request` to the node answering for `contact_pub` at `relay_url`,
/// presenting a tag under `admission` when the sender holds a key for that
/// relay — the invited key the contact's reach note handed them, or their own.
///
/// Where `relay_url` is an address of a relay this device stands at, the open is
/// made where its stands are, in a channel held to that relay's key
/// ([`Reachability::open_at`]), and where that relay's key on record is no key,
/// none is made and the error says so; the key presented is still the one
/// chosen for `relay_url`.
///
/// Tries the current epoch's mailbox, then the previous one — a recipient whose
/// clock sits either side of the boundary still answers. An error here means
/// nothing was handed over: the caller's own copy is already written, so a
/// failure is a message waiting at home rather than a message lost.
pub async fn deliver(
    reachability: &Reachability,
    relay_url: &str,
    own_identity: &SigningKey,
    contact_pub: &[u8; 32],
    request: &ContactRequest,
    admission: Option<kotton_net::rendezvous::AdmissionKey>,
) -> Result<ContactResponse> {
    if relay_url.trim().is_empty() {
        return Err(anyhow!(
            "no relay is known for this contact, so there is nowhere to hand the message to"
        ));
    }
    let attempts = rendezvous::dm_delivery_attempts(
        own_identity,
        contact_pub,
        rendezvous::unix_now(),
    )?;
    deliver_at(Some(reachability), relay_url, attempts, request, admission).await
}

/// Hand `request` over at `relay_url` by `attempts` already derived — the
/// pair's handles for each epoch to try, in order.
///
/// What [`deliver`] does once it has derived them from the identity key, and
/// what a node holding the handles and no identity key does: the sender's
/// vault, carrying a message while no device of theirs is awake. The handles
/// label the dial and prove the pair inside the circuit;
/// they open nothing, so a carrier dialling with them can say nothing the
/// sender did not seal.
pub async fn deliver_by(
    relay_url: &str,
    attempts: Vec<rendezvous::DeliveryAttempt>,
    request: &ContactRequest,
    admission: Option<kotton_net::rendezvous::AdmissionKey>,
) -> Result<ContactResponse> {
    deliver_at(None, relay_url, attempts, request, admission).await
}

/// [`deliver_by`], made where `reachability` says an open through `relay_url`
/// is made, where one is given, and at `relay_url` holding nothing where none is.
async fn deliver_at(
    reachability: Option<&Reachability>,
    relay_url: &str,
    attempts: Vec<rendezvous::DeliveryAttempt>,
    request: &ContactRequest,
    admission: Option<kotton_net::rendezvous::AdmissionKey>,
) -> Result<ContactResponse> {
    if relay_url.trim().is_empty() {
        return Err(anyhow!(
            "no relay is known for this contact, so there is nowhere to hand the message to"
        ));
    }
    if attempts.is_empty() {
        return Err(anyhow!("no door is known for this pair at this hour"));
    }
    let body = serde_json::to_vec(request)?;
    let mut last: Option<anyhow::Error> = None;
    for attempt in attempts {
        // Both ends of the circuit are the pair's keys for this epoch, not an
        // identity: the far end may be the recipient's vault, which holds the
        // handle and nothing that opens. Who *wrote* is proved inside the seal,
        // never by this handshake.
        let own = attempt.auth_key.clone();
        // Read at each attempt, so an open waits out a walk of the stands and goes where it
        // ended.
        let open = match reachability {
            Some(r) => match r.open_at(relay_url).await {
                Ok(open) => open,
                Err(no_key) => {
                    last = Some(anyhow!("{no_key}"));
                    continue;
                }
            },
            None => OpenAt { address: relay_url.to_string(), holding: None },
        };
        let client = RelayClient::new(&open.address, attempt.auth_key)
            .with_admission(admission.clone())
            .holding(open.holding);
        tracing::debug!(
            target = %attempt.target,
            relay = %open.address,
            "dialling a contact's door"
        );
        match client
            .dial(&attempt.target, &own, &attempt.target_pub, &CircuitOffer::default())
            .await
        {
            Ok(conn) => match conn.request(&body).await {
                Ok(bytes) => {
                    return serde_json::from_slice(&bytes)
                        .map_err(|e| anyhow!("the recipient answered something unreadable: {e}"))
                }
                Err(e) => last = Some(anyhow!("handing the message over failed: {e}")),
            },
            Err(e) => last = Some(anyhow!("no mailbox answered: {}", e.into_error())),
        }
    }
    Err(last.expect("attempts is never empty here"))
}

/// How long one dial to a door heard on the local network is given. A LAN
/// handshake is milliseconds; a door that is not this contact's never answers,
/// because its front drops a knock it does not hold, and this is what each costs.
pub const KNOCK_WITHIN: std::time::Duration = std::time::Duration::from_secs(2);

/// Hand `request` to `contact_pub`'s door on the local network, if one of `heard`
/// is theirs, while their door is open.
///
/// Every beacon heard is dialled at once, under the knock this pair derives from
/// its nonce on `network`, for each hour a relayed dial would try: a door that is
/// not theirs drops the dial before any parse and never answers, and theirs admits
/// the pair's handle for the hour and nothing else. The handshake proves the same
/// two rotating handles a relay would carry, and who wrote is proved
/// inside the seal. Each dial is from its own socket on `bind_ip`, so no two doors
/// see one port.
pub async fn deliver_here(
    heard: &[crate::local_network::Beacon],
    network: &[u8; 32],
    bind_ip: std::net::IpAddr,
    own_identity: &SigningKey,
    contact_pub: &[u8; 32],
    request: &ContactRequest,
) -> Result<ContactResponse> {
    use kotton_net::transport::quic::knocked::dial_knocked;
    let body = serde_json::to_vec(request)?;
    let attempts = rendezvous::dm_delivery_attempts(own_identity, contact_pub, rendezvous::unix_now())?;
    let mut dials = tokio::task::JoinSet::new();
    for beacon in heard.iter().filter(|b| b.addr.is_ipv4() == bind_ip.is_ipv4()) {
        let Some(nonce) = crate::local_network::beacon_nonce(beacon) else {
            continue;
        };
        for attempt in &attempts {
            let knock = kotton_crypto::contact_knock_to_dial(
                own_identity,
                contact_pub,
                &nonce,
                attempt.epoch,
                network,
            )?;
            let socket = std::net::UdpSocket::bind((bind_ip, 0))?;
            let (auth_key, target_pub, front) = (attempt.auth_key.clone(), attempt.target_pub, beacon.addr);
            // The whole dial, QUIC's connection and the handshake together, is held to
            // KNOCK_WITHIN: a front that completes QUIC under the knock and answers no frame
            // is passed over at the bound, as one that never answers is.
            dials.spawn(async move {
                tokio::time::timeout(KNOCK_WITHIN, dial_knocked(&auth_key, target_pub, socket, front, knock, KNOCK_WITHIN))
                    .await
            });
        }
    }
    if dials.is_empty() {
        return Err(anyhow!("no open door is heard on this network"));
    }
    while let Some(dialled) = dials.join_next().await {
        let Ok(Ok(Ok(conn))) = dialled else { continue };
        dials.abort_all();
        let answer = conn
            .request(&body)
            .await
            .map_err(|e| anyhow!("handing the message over failed: {e}"));
        drop(conn);
        return serde_json::from_slice(&answer?)
            .map_err(|e| anyhow!("the recipient answered something unreadable: {e}"));
    }
    Err(anyhow!("none of the doors open on this network is theirs"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reachability::tests::{holding_its_relays, key_of, move_stands, silent, standing_at, walk_at};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// A relay at a loopback address under the key `key_of(n)` names, answering every open that
    /// nobody holds that door, and how many asks it has read.
    async fn relay_under(n: u8) -> (String, Arc<AtomicUsize>) {
        let sk = SigningKey::from_bytes(&[n; 32]);
        let (url, _, asked) =
            crate::relay_answering_tests::answering_under(&sk, |_, _| kotton_wire::relay::Answer::NobodyHolds).await;
        (url, asked)
    }

    fn a_message() -> ContactRequest {
        ContactRequest::CarryMessage {
            sealed: kotton_wire::ipc::SealedDm { ephemeral_pub: String::new(), nonce: String::new(), body: String::new() },
        }
    }

    fn asks(asked: &AtomicUsize) -> usize {
        asked.load(Ordering::SeqCst)
    }

    /// **After the stands move, a delivery to a contact whose note names an address of this
    /// device's relay is made at the address the stands are at and at no other; before any
    /// move, at the address kept.**
    #[tokio::test]
    async fn after_the_stands_move_a_delivery_goes_to_the_address_they_are_at() {
        let ((kept, at_kept), (other, at_other)) = (relay_under(11).await, relay_under(11).await);
        let reach = crate::reachability::tests::standing(standing_at(&kept, &key_of(11), &[&kept, &other]), SigningKey::from_bytes(&[1; 32]));
        holding_its_relays(&reach);
        let (me, them) = (SigningKey::from_bytes(&[4; 32]), SigningKey::from_bytes(&[5; 32]).verifying_key().to_bytes());

        assert!(deliver(&reach, &kept, &me, &them, &a_message(), None).await.is_err(), "nobody holds the door");
        assert!(asks(&at_kept) > 0, "before any move, no delivery was made at the address kept");
        assert_eq!(asks(&at_other), 0, "before any move, a delivery was made at the other address");

        move_stands(&reach, &kept, &other).await;
        let before = asks(&at_kept);
        assert!(deliver(&reach, &kept, &me, &them, &a_message(), None).await.is_err());
        assert!(asks(&at_other) > 0, "no delivery was made where the stands are");
        assert_eq!(asks(&at_kept), before, "a delivery was made at the address kept after the stands moved");
    }

    /// **A delivery under a deadline ends at that deadline while the stands walk:** it waits for
    /// the walk inside its own time, and no timer of its own is added.
    #[tokio::test]
    async fn a_delivery_under_a_deadline_ends_at_it_while_the_stands_walk() {
        let ((kept, at_kept), (other, at_other)) = (relay_under(11).await, relay_under(11).await);
        let reach = Arc::new(crate::reachability::tests::standing(standing_at(&kept, &key_of(11), &[&kept, &other]), SigningKey::from_bytes(&[1; 32])));
        holding_its_relays(&reach);
        let walking = Arc::new(tokio::sync::Notify::new());
        let walk = {
            let (reach, kept, walking) = (Arc::clone(&reach), kept.clone(), Arc::clone(&walking));
            tokio::spawn(async move {
                walk_at(&reach, &kept, |u| {
                    let first = u == kept;
                    let walking = Arc::clone(&walking);
                    async move {
                        if first {
                            return Err(silent());
                        }
                        walking.notify_one();
                        std::future::pending().await
                    }
                })
                .await
            })
        };
        walking.notified().await;
        let (me, them) = (SigningKey::from_bytes(&[4; 32]), SigningKey::from_bytes(&[5; 32]).verifying_key().to_bytes());
        let deadline = std::time::Duration::from_millis(300);
        let began = std::time::Instant::now();
        let ended = tokio::time::timeout(deadline, deliver(&reach, &kept, &me, &them, &a_message(), None)).await;
        assert!(ended.is_err(), "the delivery did not wait for the walk");
        assert!(began.elapsed() < deadline + std::time::Duration::from_millis(200), "the delivery outlived its deadline");
        assert_eq!((asks(&at_kept), asks(&at_other)), (0, 0));
        walk.abort();
    }

    /// **No delivery is made through a relay this device stands at whose key on record is no
    /// key,** either way it fails to be a key: it fails saying so, and no connection is made at
    /// either address of the relay's list.
    #[tokio::test]
    async fn no_delivery_is_made_through_a_relay_whose_key_on_record_is_no_key() {
        let mut point_less = [0u8; 32];
        point_less[0] = 2;
        for text in ["not a key".to_string(), hex::encode(point_less)] {
            let mut at = Vec::new();
            for _ in 0..2 {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let url = format!("http://{}", listener.local_addr().unwrap());
                let taken = Arc::new(AtomicUsize::new(0));
                let counted = Arc::clone(&taken);
                tokio::spawn(async move {
                    while listener.accept().await.is_ok() {
                        counted.fetch_add(1, Ordering::SeqCst);
                    }
                });
                at.push((url, taken));
            }
            let (kept, other) = (at[0].0.clone(), at[1].0.clone());
            let nat = crate::nat::NatNetworkConfig {
                relay_key: Some(text.clone()),
                ..standing_at(&kept, &key_of(11), &[&kept, &other])
            };
            let reach = crate::reachability::tests::standing(nat, SigningKey::from_bytes(&[1; 32]));
            holding_its_relays(&reach);
            let (me, them) = (SigningKey::from_bytes(&[4; 32]), SigningKey::from_bytes(&[5; 32]).verifying_key().to_bytes());
            let mut failures = Vec::new();
            for named in [&kept, &other] {
                failures.push(deliver(&reach, named, &me, &them, &a_message(), None).await.err());
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            assert_eq!((asks(&at[0].1), asks(&at[1].1)), (0, 0), "{text}: a connection was made");
            for failed in failures {
                let failed = failed.expect("no error").to_string();
                assert!(failed.contains("is no key") && failed.contains("add the relay again"), "{failed}");
            }
        }
    }

    /// **A front that completes QUIC under the knock and answers no frame is passed over within
    /// `KNOCK_WITHIN`.** Behind the beacon's address stands a front that takes the knock off
    /// each datagram and puts it back on each answer, in front of a QUIC listener that accepts
    /// every connection and its stream and never writes a frame. Every dial completes QUIC
    /// there, and the delivery ends as no door being theirs, inside the bound.
    #[tokio::test]
    async fn a_front_that_completes_quic_and_answers_no_frame_is_passed_over_within_the_bound() {
        use std::collections::HashMap;
        use tokio::net::UdpSocket;
        const KNOCK: usize = 16;
        let config = kotton_net::transport::quic::beneath::prefixed_listener_config().unwrap();
        let listener = quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let inner = listener.local_addr().unwrap();
        let completed = Arc::new(AtomicUsize::new(0));
        let silent_listener = tokio::spawn({
            let completed = Arc::clone(&completed);
            async move {
                let mut held = Vec::new();
                while let Some(incoming) = listener.accept().await {
                    let Ok(conn) = incoming.await else { continue };
                    completed.fetch_add(1, Ordering::SeqCst);
                    held.push(conn.clone());
                    tokio::spawn(async move {
                        let stream = conn.accept_bi().await;
                        std::future::pending::<()>().await;
                        drop(stream);
                    });
                }
            }
        });
        let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let front_at = front.local_addr().unwrap();
        let forwarding = tokio::spawn({
            let front = Arc::clone(&front);
            async move {
                let mut legs: HashMap<std::net::SocketAddr, Arc<UdpSocket>> = HashMap::new();
                let mut buf = vec![0u8; 65_535];
                loop {
                    let Ok((n, from)) = front.recv_from(&mut buf).await else { continue };
                    if n <= KNOCK {
                        continue;
                    }
                    let knock: [u8; KNOCK] = buf[..KNOCK].try_into().unwrap();
                    let leg = match legs.get(&from) {
                        Some(leg) => Arc::clone(leg),
                        None => {
                            let leg = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                            let (back, front) = (Arc::clone(&leg), Arc::clone(&front));
                            tokio::spawn(async move {
                                let mut buf = vec![0u8; 65_535];
                                while let Ok((n, _)) = back.recv_from(&mut buf).await {
                                    let _ = front.send_to(&[knock.as_slice(), &buf[..n]].concat(), from).await;
                                }
                            });
                            legs.insert(from, Arc::clone(&leg));
                            leg
                        }
                    };
                    let _ = leg.send_to(&buf[KNOCK..n], inner).await;
                }
            }
        });

        let beacon = crate::local_network::Beacon { name: hex::encode([7u8; 16]), addr: front_at };
        let started = tokio::time::Instant::now();
        let delivered = tokio::time::timeout(
            KNOCK_WITHIN * 5,
            deliver_here(
                &[beacon],
                &[9u8; 32],
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                &SigningKey::from_bytes(&[1u8; 32]),
                &SigningKey::from_bytes(&[2u8; 32]).verifying_key().to_bytes(),
                &a_message(),
            ),
        )
        .await
        .expect("the delivery was held past every bound by a front that answers no frame");
        let took = started.elapsed();
        assert!(delivered.is_err(), "a silent front was taken for a door: {delivered:?}");
        assert!(completed.load(Ordering::SeqCst) > 0, "no dial completed QUIC at the front");
        assert!(took < KNOCK_WITHIN + std::time::Duration::from_millis(500), "passed over after {took:?}");
        forwarding.abort();
        silent_listener.abort();
    }

}
