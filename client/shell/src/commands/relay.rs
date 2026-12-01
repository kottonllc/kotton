// SPDX-License-Identifier: AGPL-3.0-or-later
//! `relay` — configure this device's rendezvous relay from inside the runtime,
//! instead of a `KOTTON_RELAY_URL` env var.
//!
//! A relay is a provider-blind rendezvous point: it lets your devices (and, later,
//! your contacts) find each other by DID without knowing IPs — it routes ciphertext
//! and never sees your keys or data (RFC-0024). The value persists in the device
//! config DB (which the daemon reads at startup, ahead of the env), so you set it
//! once. The per-user *cascade* of relays — your own → a friend's → community — is
//! the planned generalization (IDEA-relay-cascade).
//!
//! A relay you run is also made and operated from here — `mint relay` and
//! `enrol <its line>` make it, `relay rule` and `relay invite` operate it, under
//! that relay's own operator credential (DEC-0087); see [`super::operated`].

use anyhow::Result;
use async_trait::async_trait;

use super::{Command, CommandOutput};
use crate::out::Out;
use crate::state::ShellState;

pub struct RelayCommand;

/// A line of `relay` for this device's own relay, read: what [`RelayCommand`] runs once
/// none of the operator's verbs ([`super::operated::relay_operator`]) has read it, and
/// `set` is none of those.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Line<'a> {
    /// `relay` or `relay status`.
    Status,
    /// `relay set <code>`: a relay's line or a relay's invite, to stand this device there,
    /// held to the key the code names.
    SetCode(&'a str),
    /// `relay set <url>`.
    SetUrl(&'a str),
    /// `relay clear`.
    Clear,
}

/// The words after `relay`, as a [`Line`], or `None` for the usage refusal. The one
/// reading of this device's verbs: [`RelayCommand`] runs what it gives, and a test reads
/// a printed `relay set` back through it.
pub(super) fn read<'a>(words: &[&'a str]) -> Option<Line<'a>> {
    match words {
        [] | ["status"] => Some(Line::Status),
        ["set", code] if code.starts_with("kotton-") => Some(Line::SetCode(code)),
        ["set", url] => Some(Line::SetUrl(url)),
        ["clear"] => Some(Line::Clear),
        _ => None,
    }
}

#[async_trait]
impl Command for RelayCommand {
    fn help_text(&self) -> &'static str {
        "relay [set <url> | set <line or invite> | clear | status | rule [<r>] [<rule>] | invite [<r>] | rotate [<r>] | forget [<r>]] — configure the rendezvous relay, and operate a relay of your own, or forget one whose host is gone; <r> only when this desktop operates more than one relay. rotate gives the relay a new key for the people you invite and a new key that opens, after you type its name back: the key before is read until the next rotation, so a second one refuses a device that has not reconnected to its vault since the first; it finishes a drop made at `kvaultd drop`, which names it. mint and enrol make one; relay and vault operate one: `mint relay`, then `enrol <its line>`, makes one"
    }

    async fn execute(&self, args: &[String], state: &mut ShellState) -> Result<CommandOutput> {
        let words: Vec<&str> = args.iter().map(String::as_str).collect();
        // The operator's verbs for a relay of your own (DEC-0087), under its
        // own credential; `set`, `clear` and `status` are this device's.
        if let Some(out) = super::operated::relay_operator(&words, state).await {
            return out;
        }
        let mut client = state.client.lock().await;

        match read(&words) {
            // `relay` / `relay status` — show the configured relay + reachability.
            Some(Line::Status) => {
                let info = client
                    .node_rendezvous_status()
                    .await
                    .map_err(|e| anyhow::anyhow!("relay: {e}"))?;
                Ok(CommandOutput::shapes(vec![status_record(info)]))
            }

            // `relay set <code>` — a relay's line or a relay's invite: stand
            // this device there, held to the key the code names.
            Some(Line::SetCode(code)) => {
                let user_id = state.user_id.clone();
                client
                    .relay_stand(&user_id, code)
                    .await
                    .map_err(|e| anyhow::anyhow!("relay set: {e}"))?;
                let at = kotton_wire::line::Code::parse(code)
                    .map(|c| match c {
                        kotton_wire::line::Code::Line(l) => l.hint(),
                        kotton_wire::line::Code::Invite(invite) => invite.relay_hint(),
                    })
                    .unwrap_or_default();
                Ok(CommandOutput::shapes(vec![Out::Confirm {
                    action: "relay set, held to the key its code names".into(),
                    subject: at,
                }]))
            }

            // `relay set <url>` — point this device at a rendezvous relay.
            Some(Line::SetUrl(url)) => {
                client
                    .node_rendezvous_set(Some(url))
                    .await
                    .map_err(|e| anyhow::anyhow!("relay set: {e}"))?;
                Ok(CommandOutput::shapes(vec![Out::Confirm {
                    action: "relay set by its address alone, its key not held — `relay set <its line>` holds it".into(),
                    subject: url.to_string(),
                }]))
            }

            // `relay clear` — remove the relay; fall back to direct-only.
            Some(Line::Clear) => {
                client
                    .node_rendezvous_set(None)
                    .await
                    .map_err(|e| anyhow::anyhow!("relay clear: {e}"))?;
                Ok(CommandOutput::shapes(vec![Out::Confirm {
                    action: "relay cleared — direct connections only".into(),
                    subject: String::new(),
                }]))
            }

            None => Ok(CommandOutput::fail(
                format!("usage: relay [set <url> | clear | status] | {}", super::operated::RELAY_OPERATOR_USAGE),
                None,
            )),
        }
    }
}

/// What `relay status` prints: the relay this device dials, each address of its list as its
/// code wrote it, an address of a kind this build does not know as its kind and its length
/// (kotton-protocol, "An address says its kind, and a key may have more than one"), whether
/// its key is held, and whether it was reached.
fn status_record(info: kotton_wire::rendezvous::RendezvousStatusInfo) -> Out {
    let named = info.url.is_some();
    let url = info.url.unwrap_or_else(|| "(none — direct connections only)".to_string());
    let reach = match info.server_reachable {
        Some(true) => "reachable",
        Some(false) => "unreachable",
        None => "not yet contacted",
    };
    let addresses = info.addresses.into_iter().map(|a| ("address".to_string(), a));
    // A relay named by its address alone is held to no key: each channel takes the key it
    // delivers, and nothing names the relay in a code or a note until its line is held.
    let key = named.then(|| {
        let said = if info.key_held {
            "held, from its line".to_string()
        } else {
            "not held: named by its address alone — `relay set <its line>` holds it".to_string()
        };
        ("key".to_string(), said)
    });
    Out::Record(
        std::iter::once(("relay".to_string(), url))
            .chain(addresses)
            .chain(key)
            .chain(std::iter::once(("status".to_string(), reach.to_string())))
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::status_record;
    use crate::out::{render_shape, Out};

    /// **`relay status` shows each address of the relay's list, one of a kind not known as its
    /// kind and its length**, in the order the list is written, from the answer
    /// `coord_status` gives for a stored list (held by kotton-device's
    /// `the_relays_status_names_each_address_of_its_list_as_its_code_wrote_it`).
    #[test]
    fn relay_status_shows_each_address_and_one_of_a_kind_not_known_as_its_kind_and_length() {
        use kotton_wire::address::{Address, AddressList};
        let list = AddressList::write(&[
            Address::relay_from_url("http://203.0.113.9:7700").unwrap(),
            Address::relay_from_url("https://relay.example").unwrap(),
            Address::Unknown { kind: 9, body: vec![1, 2, 3] },
        ])
        .unwrap();
        let info = kotton_wire::rendezvous::RendezvousStatusInfo {
            url: Some("http://203.0.113.9:7700".into()),
            addresses: list.texts().unwrap(),
            key_held: false,
            last_push: None,
            last_lookup: None,
            server_reachable: None,
        };
        let Out::Record(pairs) = status_record(info) else { panic!("relay status is a record") };
        let addresses: Vec<&str> = pairs.iter().filter(|(k, _)| k == "address").map(|(_, v)| v.as_str()).collect();
        assert_eq!(addresses, ["http://203.0.113.9:7700", "https://relay.example:443", "kind 9, 3 bytes"]);
        assert_eq!(pairs[0], ("relay".to_string(), "http://203.0.113.9:7700".to_string()));
        let shown = render_shape(&Out::Record(pairs));
        assert!(shown.contains("kind 9, 3 bytes") && shown.contains("https://relay.example:443"), "{shown}");
    }

    /// **`relay status` says whether the relay's key is held**: not held for a relay named by
    /// its address alone, with the verb that holds it; held for one stood at by its line; and
    /// nothing of a key where there is no relay.
    #[test]
    fn relay_status_says_whether_the_relays_key_is_held() {
        let info = |url: Option<&str>, key_held| kotton_wire::rendezvous::RendezvousStatusInfo {
            url: url.map(str::to_string),
            addresses: Vec::new(),
            key_held,
            last_push: None,
            last_lookup: None,
            server_reachable: None,
        };
        let key_of = |i| match status_record(i) {
            Out::Record(pairs) => pairs.into_iter().find(|(k, _)| k == "key").map(|(_, v)| v),
            _ => panic!("relay status is a record"),
        };
        let not_held = key_of(info(Some("http://203.0.113.9:7700"), false)).unwrap();
        assert!(not_held.starts_with("not held") && not_held.contains("relay set <its line>"), "{not_held}");
        assert!(key_of(info(Some("http://203.0.113.9:7700"), true)).unwrap().starts_with("held"));
        assert_eq!(key_of(info(None, false)), None);
    }
}
