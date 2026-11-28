// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kotton contact` — the people you can message (RFC-0022, `DEC-0055`).
//!
//! ```text
//! kotton contact pair  --user <id> [--as <name>] [--wait <secs>] [--relay <address>]
//! kotton contact join  <code> --user <id> [--as <name>]
//! kotton contact list  --user <id>
//! ```
//!
//! **One way to name a contact.** Every verb that takes a contact takes them
//! as `kotton contact list` shows them, or by DID, and resolves the name here,
//! with [`resolve`]: the daemon is handed a DID and never sees a name. The DID
//! a name stood for is printed by whatever verb used it, because a name is what
//! the contact said at pairing and the DID is who they are.
//!
//! **Two humans, two confirmations, and a comparison in between.** One side
//! runs `pair` and reads three words aloud; the other runs `join` and types
//! them. Both then see the same six digits, and both answer. That is the whole
//! ceremony a person performs, and neither half can be skipped: the words keep
//! the relay from forging the meeting, and the digits are how the two people
//! check that it held (RFC-0022 CP1–CP3).
//!
//! The digits are printed on their own line, in the same grouped form the shell
//! uses, because they are read aloud and compared — by a person, or by a script
//! standing in for two of them.
//!
//! **`pair` shows one address beside the code** (kotton-protocol, "An address says its
//! kind, and a key may have more than one"): of the relay this device stands at,
//! the first address of kind 1 in its list (the first a device reaches a relay
//! at), unless the person names another of them with `--relay`, which must be
//! one `host relay status` shows: the same flag and the same value as `contact
//! join --relay`, as kotton-protocol's command line names it. A list with none of kind 1 is said by name. A
//! device that stands at no relay shows none.

use clap::Subcommand;
use kotton::KottonClient;
use kotton_wire::ipc::UserResponse;
use std::fmt;
use std::io::{self, BufRead, Write};

#[derive(Subcommand)]
pub enum ContactCommand {
    /// Start pairing: print a code to read to the other person, then wait.
    Pair {
        #[arg(long)]
        user: String,
        /// The name their screen will show for you. Defaults to your user id.
        #[arg(long = "as")]
        as_name: Option<String>,
        /// How long to wait for them, in seconds.
        #[arg(long, default_value_t = 180)]
        wait: u64,
        /// Which of your relay's addresses to show beside the code, as `host relay status`
        /// shows it. Defaults to the first of its list that a device reaches a relay at.
        #[arg(long)]
        relay: Option<String>,
    },
    /// Join a pairing with the code they read to you.
    Join {
        /// The three words, however you heard them.
        code: String,
        #[arg(long)]
        user: String,
        #[arg(long = "as")]
        as_name: Option<String>,
    },
    /// The people you have paired with.
    List {
        #[arg(long)]
        user: String,
    },
}

impl ContactCommand {
    fn user(&self) -> &str {
        match self {
            ContactCommand::Pair { user, .. }
            | ContactCommand::Join { user, .. }
            | ContactCommand::List { user } => user,
        }
    }

    pub async fn execute(&self) -> io::Result<()> {
        // Acting as someone: the cached session if there is one, else a
        // credential at the terminal. `connect_as` is the one place that
        // order lives (`TASK-the-cli-has-no-session-between-commands`).
        let mut client = KottonClient::connect_as(self.user()).await?;
        match self {
            ContactCommand::Pair {
                user,
                as_name,
                wait,
                relay,
            } => {
                let addresses = client.node_rendezvous_status().await?.addresses;
                let at = shown_address(&addresses, relay.as_deref()).map_err(io::Error::other)?;
                let rx = client
                    .contact_pair_start_stream(user, as_name.as_deref(), *wait)
                    .await?;
                drive(&client, user, rx, at.as_deref()).await
            }
            ContactCommand::Join {
                code,
                user,
                as_name,
            } => {
                let rx = client
                    .contact_pair_join_stream(user, code, as_name.as_deref())
                    .await?;
                drive(&client, user, rx, None).await
            }
            ContactCommand::List { user } => {
                let contacts = client.contact_list(user).await?;
                if contacts.is_empty() {
                    println!("No contacts yet. `kotton contact pair --user {user}` to add one.");
                    return Ok(());
                }
                for (did, label) in contacts {
                    println!("{}", list_line(&did, label.as_deref()));
                }
                Ok(())
            }
        }
    }
}

/// A contact as a verb was given them: the DID, and the name it was given by
/// if it was given a name.
///
/// Shown as `name (did)`, or the DID alone, so a verb that acts on a name says
/// which DID it acted on.
pub(super) struct Named {
    pub did: String,
    name: Option<String>,
}

impl fmt::Display for Named {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.name {
            Some(name) => write!(f, "{name} ({})", self.did),
            None => f.write_str(&self.did),
        }
    }
}

/// The contact `user` means by `contact`, as [`contact_did`] reads it against
/// `user`'s contacts. Every verb that names a contact from the terminal comes
/// through here, so all of them take a name or a DID by the same rule.
///
/// A DID needs no contacts to be read, so none are fetched for one: a verb
/// given a DID asks the daemon nothing it did not ask before.
pub(super) async fn resolve(client: &mut KottonClient, user: &str, contact: &str) -> io::Result<Named> {
    let contacts = if is_did(contact) { Vec::new() } else { client.contact_list(user).await? };
    let did = contact_did(contact, &contacts).map_err(io::Error::other)?;
    Ok(Named {
        name: (did != contact).then(|| contact.to_string()),
        did: did.to_string(),
    })
}

/// The DID `name` stands for among `contacts` (`(did, label)`, as
/// `contact_list` answers): `name` itself if it is a DID; else the one contact
/// whose label is `name`; else `name`, for the daemon to take as a DID or
/// refuse.
///
/// A DID is never read as a label: a label is whatever a contact said at
/// pairing, and one that reads as somebody else's DID does not stand for them.
///
/// A label is the name a contact gave at pairing, so two contacts can give the
/// same one; then `name` is not one person, and which one is not guessed — the
/// error names every DID it could be. That is the one refusal made here, and
/// only because the daemon never sees a label to make it.
fn contact_did<'a>(name: &'a str, contacts: &'a [(String, Option<String>)]) -> Result<&'a str, String> {
    if is_did(name) {
        return Ok(name);
    }
    let named: Vec<&str> = contacts
        .iter()
        .filter(|(_, label)| label.as_deref() == Some(name))
        .map(|(did, _)| did.as_str())
        .collect();
    match named.as_slice() {
        [] => Ok(name),
        [did] => Ok(did),
        several => Err(format!(
            "{} of your contacts are named {name}; name the one you mean by DID: {}",
            several.len(),
            several.join(", ")
        )),
    }
}

/// Whether a verb was given a DID rather than a name.
fn is_did(contact: &str) -> bool {
    contact.starts_with("did:")
}

/// Follow one side of the ceremony to its end, answering the one question it
/// asks. Both sides are driven identically — in a meeting between two people
/// there is no side that only listens.
async fn drive(
    client: &KottonClient,
    user: &str,
    mut rx: tokio::sync::mpsc::Receiver<UserResponse>,
    at: Option<&str>,
) -> io::Result<()> {
    while let Some(frame) = rx.recv().await {
        match frame {
            UserResponse::PairAdvertising { code, .. } => {
                println!("Read this to them, out loud:\n");
                println!("    {}\n", code.expose());
                if let Some(at) = at {
                    println!("{}\n", address_line(at));
                }
                println!("Waiting for them…");
            }
            UserResponse::PairConnecting => println!("Looking for them…"),
            UserResponse::PairConnected => println!("Found them."),
            UserResponse::PairShowCode {
                token,
                sas,
                peer_label,
            } => {
                println!("\n{}\n", compare_line(peer_label.as_deref()));
                println!("    {}\n", format_sas(sas));
                let matched = ask("Do they match? [y/N] ")?;
                client
                    .pair_confirm_code(user, token.expose(), matched)
                    .await
                    .map_err(|e| io::Error::other(format!("confirm: {e}")))?;
                if !matched {
                    println!("Cancelled — nothing was exchanged.");
                }
            }
            UserResponse::ContactPaired { did, label } => {
                println!("\n{}\n    {did}", paired_line(&label));
                return Ok(());
            }
            UserResponse::PairFailed { reason } => {
                return Err(io::Error::other(reason));
            }
            _ => {}
        }
    }
    Err(io::Error::other(
        "the ceremony ended without saying how — the daemon may have stopped",
    ))
}

/// The line over the six digits, before the person answers. A contact
/// pairing's `PairShowCode` frame carries no label on either side
/// (kottonllc/kotton#668), so both read this program's own words, and the other
/// person's name is first printed on completion ([`paired_line`]). A frame that
/// carries a label has it printed as data by [`kotton_wire::note::quoted`]
/// (kottonllc/kotton#652).
fn compare_line(peer_label: Option<&str>) -> String {
    match peer_label {
        Some(label) => format!("Six digits — check {} sees the same:", kotton_wire::note::quoted(label)),
        None => "Six digits — check they see the same:".to_string(),
    }
}

/// The line a completed contact pairing prints, read after the pairing
/// completes: the label the `ContactPaired` frame carries, as data by
/// [`kotton_wire::note::quoted`] (kottonllc/kotton#669).
fn paired_line(label: &str) -> String {
    format!("Paired with {}.", kotton_wire::note::quoted(label))
}

/// One line of `contact list`: the contact's label, when it has one, as data by
/// [`kotton_wire::note::shown`], then two spaces and its DID; a contact with no
/// label is its DID alone. A list line is a listing, not prose: it prints the
/// name by `shown`, as a cell does, with no delimiter of its own, as the decision
/// on which characters the quoted print's rule names holds (a cell, a listing and
/// `--json` print by `shown`; [`kotton_wire::note::quoted`] is for a name between
/// delimiters in a sentence). So a name `shown` prints unchanged is typed as listed.
fn list_line(did: &str, label: Option<&str>) -> String {
    match label {
        Some(label) => format!("{}  {did}", kotton_wire::note::shown(label)),
        None => did.to_string(),
    }
}

/// The address `pair` shows beside the code, of `addresses` — the relay's list as
/// `host relay status` shows it, in its order: the one `named`, which must be one of its
/// addresses of kind 1, or else the first of kind 1, the first a device reaches a relay at.
/// `None` where this device stands at no relay; refused, by name, where its list holds no
/// address of kind 1.
fn shown_address(addresses: &[String], named: Option<&str>) -> Result<Option<String>, String> {
    // The addresses a device reaches a relay at: those of kind 1, in the list's order.
    let reached: Vec<&String> =
        addresses.iter().filter(|a| kotton_schemas::address::Address::relay_from_url(a).is_ok()).collect();
    if addresses.is_empty() {
        return match named {
            None => Ok(None),
            Some(_) => Err("this device stands at no relay, so it has no address to show beside the code".to_string()),
        };
    }
    if reached.is_empty() {
        return Err(format!(
            "the relay this device stands at names no address a device reaches a relay at (kind 1), so there is \
             none to show beside the code and nothing was started: its addresses are {}",
            addresses.join(", ")
        ));
    }
    let Some(named) = named else {
        return Ok(Some(reached[0].clone()));
    };
    match reached.iter().find(|a| kotton_schemas::membership::same_relay_address(a, named)) {
        Some(a) => Ok(Some((*a).clone())),
        None => Err(format!(
            "`{named}` is not one of the addresses the relay this device stands at is reached at, so nothing was \
             started: it is reached at {}",
            reached.iter().map(|a| a.as_str()).collect::<Vec<_>>().join(", ")
        )),
    }
}

/// The line under the code: the relay's address, to be said beside it.
fn address_line(at: &str) -> String {
    format!("and the address of your relay, to say with it:\n\n    {at}")
}

/// `"472 913"` — grouped, because it is read aloud.
fn format_sas(sas: u32) -> String {
    let s = format!("{sas:06}");
    format!("{} {}", &s[..3], &s[3..])
}

fn ask(prompt: &str) -> io::Result<bool> {
    print!("{prompt}");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    let a = line.trim().to_lowercase();
    Ok(a == "y" || a == "yes")
}

#[cfg(test)]
mod tests {
    use super::{address_line, compare_line, contact_did, list_line, paired_line, shown_address, Named};

    /// **`pair` shows the first address of kind 1 in the relay's list, the first a device
    /// reaches a relay at, unless the person names another of them** (kotton-protocol, "An
    /// address says its kind, and a key may have more than one"); one that is none of them is
    /// refused, naming them, and a list with no address of kind 1 is said by name.
    #[test]
    fn pair_shows_the_first_address_of_kind_1_unless_the_person_names_another() {
        let list = vec![
            "http://203.0.113.9:7700".to_string(),
            "https://relay.example:443".to_string(),
            "203.0.113.9:7710".to_string(),
            "kind 9, 3 bytes".to_string(),
        ];
        assert_eq!(shown_address(&list, None), Ok(Some(list[0].clone())));
        assert_eq!(shown_address(&list, Some("https://relay.example:443")), Ok(Some(list[1].clone())));
        assert_eq!(shown_address(&list, Some("https://relay.example")), Ok(Some(list[1].clone())), "the one address");
        let refused = shown_address(&list, Some("http://elsewhere.example:7700")).unwrap_err();
        assert!(refused.contains("http://203.0.113.9:7700, https://relay.example:443"), "{refused}");
        assert!(shown_address(&list, Some("203.0.113.9:7710")).is_err(), "a vault's address is not one to show");
        // A list whose first address as written is not of kind 1 shows the first that is.
        let not_first = vec!["kind 0, 1 bytes".to_string(), "https://relay.example:443".to_string()];
        assert_eq!(shown_address(&not_first, None), Ok(Some(not_first[1].clone())));
        let none_of_kind_1 = vec!["203.0.113.9:7710".to_string(), "kind 9, 3 bytes".to_string()];
        let said = shown_address(&none_of_kind_1, None).unwrap_err();
        assert!(said.contains("names no address a device reaches a relay at (kind 1)"), "{said}");
        assert_eq!(shown_address(&[], None), Ok(None), "no relay, no address");
        assert!(shown_address(&[], Some("http://203.0.113.9:7700")).is_err());
        assert!(address_line(&list[0]).ends_with("    http://203.0.113.9:7700"));
    }

    /// The shell's labels a join's lines and prompts are held over
    /// (`client/shell/src/commands/device.rs`, `LABELS`), copied here because the
    /// CLI does not link the shell (one shared set is kottonllc/kotton#661): each
    /// holds a character of a class `shown` prints by its escape
    /// (kottonllc/kotton#597, 42A), or a backtick, a letter of another script and
    /// a quote, which are printed as they are.
    const LABELS: [&str; 13] = [
        "bell\u{7}",
        "two\nlines",
        "\u{202e}enohp",
        "ph\u{200d}one",
        "ph\u{e000}one",
        "ph\u{378}one",
        "ph\u{2029}one",
        "ph\u{115f}one",
        "ph\u{2800}one",
        "\u{301}phone",
        "a\\b",
        "a`b",
        "\u{5c4b}\u{6839}'s",
    ];

    /// **The line over the digits gives the other side's label as data**
    /// (kottonllc/kotton#652; kottonllc/kotton#597, 54C), over [`LABELS`]: it is
    /// the plain word's line with that word's `quoted` print replaced by the
    /// label's, so it is one line holding the label's print once, no character
    /// `shown` escapes, and its own words after the name once. With no label —
    /// a contact pairing's frame, on either side — it is this program's own words.
    #[test]
    fn the_prompt_prints_the_label_as_data() {
        use kotton_wire::note::{quoted, shown};
        const PLAIN: &str = "sam";
        let plain = compare_line(Some(PLAIN));
        let (_, own) = plain.split_once(&quoted(PLAIN)).expect("the plain word is printed by `quoted`");
        assert_eq!(own, " sees the same:");
        for label in LABELS {
            let line = compare_line(Some(label));
            assert!(!line.contains(['\n', '\r']), "{label:?}: not one line: {line:?}");
            assert_eq!(line, plain.replace(&quoted(PLAIN), &quoted(label)), "{label:?}: printed outside its quote");
            assert_eq!(line.matches(&quoted(label)).count(), 1, "{label:?}: {line:?}");
            assert_eq!(line.matches(own).count(), 1, "{label:?}: its own words do not follow the name once: {line:?}");
            assert!(line.ends_with(&format!("{}{own}", quoted(label))), "{label:?}: {line:?}");
            let printed = shown(label);
            for c in label.chars().filter(|c| !printed.contains(*c)) {
                assert!(!line.contains(c), "{label:?}: {c:?} was printed as it is: {line:?}");
            }
        }
        assert_eq!(compare_line(None), "Six digits — check they see the same:");
    }

    /// **The line a completed pairing prints gives the label as data**
    /// (kottonllc/kotton#669; kottonllc/kotton#597, 54C), over [`LABELS`]: it is
    /// the plain word's line with that word's `quoted` print replaced by the
    /// label's, so it is one line holding the label's print once, no character
    /// `shown` escapes, and its own words after the name once.
    #[test]
    fn the_completed_line_prints_the_label_as_data() {
        use kotton_wire::note::{quoted, shown};
        const PLAIN: &str = "sam";
        let plain = paired_line(PLAIN);
        let (before, own) = plain.split_once(&quoted(PLAIN)).expect("the plain word is printed by `quoted`");
        assert_eq!((before, own), ("Paired with ", "."));
        for label in LABELS {
            let line = paired_line(label);
            assert!(!line.contains(['\n', '\r']), "{label:?}: not one line: {line:?}");
            assert_eq!(line, plain.replace(&quoted(PLAIN), &quoted(label)), "{label:?}: printed outside its quote");
            assert_eq!(line.matches(&quoted(label)).count(), 1, "{label:?}: {line:?}");
            assert!(line.ends_with(&format!("{}{own}", quoted(label))), "{label:?}: {line:?}");
            let printed = shown(label);
            for c in label.chars().filter(|c| !printed.contains(*c)) {
                assert!(!line.contains(c), "{label:?}: {c:?} was printed as it is: {line:?}");
            }
        }
    }

    /// **Each line `contact list` prints gives the label as data**, over
    /// [`LABELS`]: the plain word's line is its `shown` print, two spaces and the
    /// DID, and a label's line is that line with only the name swapped for the
    /// label's `shown` print, so it is one line and no character `shown` escapes
    /// is printed as it is. A contact with no label is its DID alone.
    #[test]
    fn each_listed_line_prints_the_label_as_data() {
        use kotton_wire::note::shown;
        const PLAIN: &str = "sam";
        const DID: &str = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
        let own = format!("  {DID}");
        let plain = list_line(DID, Some(PLAIN));
        assert_eq!(plain, format!("{}{own}", shown(PLAIN)), "the plain word is printed by `shown`, then the DID");
        for label in LABELS {
            let line = list_line(DID, Some(label));
            assert_eq!(line, plain.replacen(&shown(PLAIN), &shown(label), 1), "{label:?}: not the plain line with only the name swapped");
            assert!(!line.contains(['\n', '\r']), "{label:?}: not one line: {line:?}");
            let printed = shown(label);
            for c in label.chars().filter(|c| !printed.contains(*c)) {
                assert!(!line.contains(c), "{label:?}: {c:?} was printed as it is: {line:?}");
            }
        }
        assert_eq!(list_line(DID, None), DID);
    }

    fn contacts() -> Vec<(String, Option<String>)> {
        vec![
            ("did:kel:Esam".to_string(), Some("sam".to_string())),
            ("did:kel:Ejordan".to_string(), Some("jordan".to_string())),
            ("did:kel:Eunnamed".to_string(), None),
        ]
    }

    #[test]
    fn a_contacts_name_is_their_did() {
        assert_eq!(contact_did("sam", &contacts()), Ok("did:kel:Esam"));
    }

    #[test]
    fn a_did_is_passed_on_as_given() {
        assert_eq!(contact_did("did:kel:Eunnamed", &contacts()), Ok("did:kel:Eunnamed"));
    }

    /// A label is a contact's claim, so one shaped like somebody else's DID
    /// does not take that DID's place: the DID is who was named.
    #[test]
    fn a_did_is_never_read_as_a_label() {
        let mut posing = contacts();
        posing.push(("did:kel:Eposer".to_string(), Some("did:kel:Esam".to_string())));
        assert_eq!(contact_did("did:kel:Esam", &posing), Ok("did:kel:Esam"));
    }

    /// Not a contact's name is not refused here: whether somebody can be
    /// reached, admitted or removed is the daemon's to say, and it says so in
    /// its own words.
    #[test]
    fn a_name_no_contact_has_is_passed_on_for_the_daemon_to_answer() {
        assert_eq!(contact_did("casey", &contacts()), Ok("casey"));
    }

    #[test]
    fn a_name_two_contacts_share_is_refused_naming_both() {
        let mut both = contacts();
        both.push(("did:kel:Eothersam".to_string(), Some("sam".to_string())));
        let err = contact_did("sam", &both).expect_err("two people are named sam");
        assert!(err.contains("did:kel:Esam") && err.contains("did:kel:Eothersam"), "{err}");
    }

    /// What a verb prints for whom it acted on: the DID always, and the name
    /// beside it when it was given one.
    #[test]
    fn a_named_contact_is_shown_with_the_did_it_stood_for() {
        let named = Named { did: "did:kel:Esam".to_string(), name: Some("sam".to_string()) };
        assert_eq!(named.to_string(), "sam (did:kel:Esam)");
        let by_did = Named { did: "did:kel:Esam".to_string(), name: None };
        assert_eq!(by_did.to_string(), "did:kel:Esam");
    }
}
