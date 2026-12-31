// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kotton id recover`: this machine yours again, from the words and the vault's line.
//!
//! What `kotton id add-recovery` printed is the twenty-four words and, under them, the
//! line of each vault that keeps a copy (`kotton_shell::commands::recovery_card`). This
//! asks for the card as the REPL's `id recover` does (`kotton_shell::recover::ask`): the words at the hidden prompt, one
//! line, and a passphrase for this machine, all before it sends anything. Then, on one
//! connection:
//!
//! 1. **Recover** (`Recover`, with the line), the one request both doors send
//!    (`kotton_shell::recover::send`). It needs no session and no claim of the name
//!    before it: it is asked under the words. The daemon does the rest of what
//!    recovering is, in that one request (`kotton_device::users::recover`): on a
//!    machine that holds the name's key log it proves the words against it first,
//!    and words that do not prove are refused with nothing read or written for the
//!    name; it adds the vault the line names as the node to dial, unless a node with
//!    its key is paired for the name already; fetches the log and the sealed copy
//!    where the machine holds none, proves the phrase, rotates onto this machine's
//!    key, seals under the passphrase, records the person where the machine held no
//!    record of them, and is admitted at the vault; and then, the phrase proved,
//!    **records the vault as the person's drive** (`kotton_peer::daemon::drives`),
//!    the record enrolling the vault writes. On a refusal it takes back the node it
//!    added. Neither door adds the vault or says it is a drive: that is where the
//!    proof is.
//! 2. **Unlock** with the passphrase the recovery just sealed under, which opens the
//!    session the rest runs on.
//! 3. **Make the name the identity this machine acts as.**
//! 4. **Sync** this machine's drives, as `kotton sync` does.
//!
//! 5. **Ask how this machine holds the drive** it recovered from, where it waits to be added here
//!    (`kotton_shell::recover::ask_how_held`): the last thing the command does, whatever the sync
//!    answered.
//!
//! Four things are said beside the success: other sets of the person's words that this
//! recovery retired and each node that did not take it, as soon as it has, a sync that
//! brought nothing back, with the likely reason (`kotton_shell::recover`), and last, whatever the
//! steps after the recovery answered, the drive this machine made for the person.
//!
//! **A recovery that is refused writes nothing of the name here.** This command
//! writes nothing before the daemon's answer, and everything `Recover` can fail on
//! comes before it presents the rotation to the vault, so a refused recovery has
//! changed nothing anywhere but here, and here the daemon has removed the node it
//! added. Its refusal is this command's.
//!
//! **One thing a refusal does not put back: a vault paired here at another address.**
//! When the name already pairs a node with the line's key, at an address other than
//! the line's, the daemon re-addresses it as `peer add` does: the row keeps its posture
//! and relay route, and its addresses become the line's one and its pairing time now.
//! A refusal leaves it so. The line is the address the person wrote down for the vault,
//! so the node is left at the address the person says the vault is at, and a refusal
//! of the words says nothing against it. A refusal leaves no drive recorded that was
//! not recorded before.
//!
//! **No name is asked for.** The words say whose recovery it is, and the vault says the name
//! it keeps them under, which the daemon answers. A vault too old to say it is the one case
//! that asks: the refusal for that is answered here by the question, and the request sent
//! again with the name.

use std::io;

use kotton::KottonClient;
use kotton_shell::out::Out;
use kotton_shell::recover::{Card, NotAsked};
use kotton_shell::Asking;
use kotton_wire::ipc::FirstDrive;
use kotton_wire::line::InstanceLine;

/// What `kotton id recover` was given: the name, where one was typed after it, and the card,
/// all of it asked for before anything is sent.
#[derive(Debug)]
pub(crate) struct Answers {
    pub(crate) name: Option<String>,
    pub(crate) card: Card,
}

/// The refusal when there is nobody to answer: the words are read only at a terminal.
fn nobody_to_ask() -> String {
    "id recover asks for your words at a hidden prompt, and there is no terminal here to ask at — \
     run `kotton id recover` at a terminal; nothing was changed"
        .to_string()
}

/// Ask for the card ([`kotton_shell::recover::ask`]), saying the name where it was `given`.
/// `Ok(Err(why))` is a refusal before anything was sent, one sentence saying why.
pub(crate) fn ask(given: Option<&str>, asking: &mut Asking, said: &mut Vec<Out>) -> io::Result<Result<Answers, String>> {
    let name = given.map(str::trim).filter(|name| !name.is_empty()).map(str::to_string);
    Ok(match kotton_shell::recover::ask(name.as_deref(), asking, said)? {
        Ok(card) => Ok(Answers { name, card }),
        Err(NotAsked::NobodyToAsk(_)) => Err(nobody_to_ask()),
        Err(NotAsked::Refused(why)) => Err(why),
    })
}

/// `kotton id recover [<name>]`.
pub(crate) async fn run(given: Option<&str>) -> io::Result<()> {
    let mut asking = Asking::here();
    let mut said = Vec::new();
    let asked = ask(given, &mut asking, &mut said)?;
    kotton_shell::out::render(&std::mem::take(&mut said), None);
    let answers = asked.map_err(|why| io::Error::new(io::ErrorKind::InvalidInput, format!("id recover: {why}")))?;

    let mut client = KottonClient::connect().await?;
    let (mut first_drive, mut opened) = (None, None);
    let back = recover_here(&mut client, &answers, &mut asking, &mut first_drive, &mut opened).await;
    match &back {
        Err(_) => {}
        Ok(Back { name, things: 0, held_here }) => {
            println!("✓ '{}' is yours on this machine again, and your passphrase unlocks it here.", name);
            kotton_shell::out::render(&[kotton_shell::recover::nothing_came_back(*held_here)], None);
        }
        Ok(Back { name, things, .. }) => println!(
            "✓ '{}' is yours on this machine again: {things} thing(s) came back from the vault, and your \
             passphrase unlocks them here.",
            name
        ),
    }
    if let Some(name) = opened {
        if let Err(e) = kotton_shell::recover::ask_how_held(&mut client, &name, &mut asking, &mut said).await {
            said.push(kotton_shell::recover::not_asked_how_held(&e));
        }
        kotton_shell::out::render(&said, None);
    }
    if let Some(first) = &first_drive {
        println!("  {}", kotton_shell::commands::first_drive_line(first));
    }
    back.map(drop)
}

/// What a recovery brought back.
struct Back {
    /// The name the person is filed under here.
    name: String,
    /// How many things its sync brought here, apart from what it sent.
    things: u32,
    /// Whether this machine kept a sealed copy of the identity's keys before it.
    held_here: bool,
}

/// The pieces, in order, on one connection; what the sync brought back, in `first_drive` the
/// drive the recovery made, and in `opened` the name, once it is recovered and unlocked here,
/// whatever the steps after answer. See the module doc.
async fn recover_here(
    client: &mut KottonClient,
    a: &Answers,
    asking: &mut Asking,
    first_drive: &mut Option<FirstDrive>,
    opened: &mut Option<String>,
) -> io::Result<Back> {
    let refused = |e: String| io::Error::other(format!("id recover: {e}"));
    InstanceLine::vault(&a.card.line).map_err(|why| refused(format!("{why}; nothing was changed")))?;

    // 1. Recover, with the line, under the words and no session: the vault added, the
    // proof, the drive recorded after it, or the node taken back — all in the daemon,
    // as for the REPL's door.
    let sent = sent_with_the_name_where_needed(a.name.as_deref(), asking, async |name: Option<&str>| {
        kotton_shell::recover::send(client, name, &a.card).await
    });
    let recovered = sent.await?.map_err(|e| refused(e.to_string()))?;
    let name = recovered.user_id.as_str();
    first_drive.clone_from(&recovered.first_drive);
    // Said as soon as it is so, whatever the steps after it answer: the words it retired are
    // retired from here, and a vault that did not take it lacks it until it is reached.
    kotton_shell::out::render(&kotton_shell::recover::beside(name, &recovered), None);

    // 2. The session, by the unlock the passphrase just sealed under opens.
    match client.unlock_with_pin(name, &a.card.passphrase).await {
        Ok(kotton::PinUnlock::Unlocked) => {}
        Ok(_) => {
            return Err(refused(format!(
                "'{name}' is recovered on this machine, and the passphrase it was sealed under did not open \
                 it — `kotton id unlock {name}` opens it; do not recover again"
            )))
        }
        Err(e) => {
            return Err(refused(format!(
                "'{name}' is recovered on this machine, and it could not be opened ({e}) — `kotton id unlock \
                 {name}` opens it; do not recover again"
            )))
        }
    }

    *opened = Some(name.to_string());

    // 3. The identity this machine acts as.
    kotton::active_identity::set(name)?;

    // 4. Your things, from your drives, as `kotton sync` brings them: a device
    // syncs to its person's drives and to nothing else, and the vault just
    // recorded is one.
    let mut pulled = 0;
    let mut unsynced = Vec::new();
    match client.sync_drives(name).await {
        Ok((job, _drives)) => match client.sync_await(name, job, 300).await {
            Ok(outcome) => pulled += outcome.pulled,
            Err(e) => unsynced.push(e.to_string()),
        },
        Err(e) => unsynced.push(e.to_string()),
    }
    if let Some(why) = recovered.drive_not_recorded {
        return Err(io::Error::other(format!(
            "'{name}' is yours on this machine again, but {why}, so this machine does not yet treat it \
             as one; do not recover again{}",
            if unsynced.is_empty() { String::new() } else { format!(", and the sync did not finish ({})", unsynced.join("; ")) }
        )));
    }
    if !unsynced.is_empty() {
        return Err(io::Error::other(format!(
            "'{name}' is yours on this machine again, and the sync did not finish ({}) — `kotton sync` \
             finishes it; do not recover again",
            unsynced.join("; ")
        )));
    }
    Ok(Back { things: pulled, held_here: recovered.sealed_copy_removed, name: recovered.user_id })
}

/// What `send` answers for `name`; where that is the refusal a name answers, the name is asked for
/// and `send` called once more with it. With nobody to answer, the refusal stands. The outer error
/// is a question that could not be asked.
async fn sent_with_the_name_where_needed<T>(
    name: Option<&str>,
    asking: &mut Asking,
    mut send: impl AsyncFnMut(Option<&str>) -> io::Result<T>,
) -> io::Result<io::Result<T>> {
    let sent = send(name).await;
    if sent.as_ref().is_err_and(needs_the_name) {
        if let Some(name) = asking.line_after(&mut Vec::new(), kotton_shell::recover::NAME_QUESTION)? {
            return Ok(send(Some(name.trim())).await);
        }
    }
    Ok(sent)
}

/// Whether `refused` is the one refusal a name answers.
fn needs_the_name(refused: &io::Error) -> bool {
    refused.to_string() == kotton_wire::ipc::RECOVERY_NEEDS_THE_NAME
}

#[cfg(test)]
mod tests {
    use super::*;
    use kotton_wire::ipc::OperatedService;

    /// Twenty-four words of the list, with the checksum right: the phrase every test
    /// vector of BIP-39 starts from.
    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                          abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                          abandon abandon abandon art";

    fn key() -> [u8; 32] {
        ed25519_dalek::SigningKey::from_bytes(&[3; 32]).verifying_key().to_bytes()
    }

    fn line() -> String {
        InstanceLine::new(OperatedService::Vault, "203.0.113.9:7710", key()).unwrap().to_text()
    }

    fn asked(name: Option<&str>, answers: &[&str]) -> (Result<Answers, String>, usize) {
        let mut asking = Asking::Given(answers.iter().map(|a| a.to_string()).collect());
        let mut said = Vec::new();
        let got = ask(name, &mut asking, &mut said).expect("asking does not fail on given answers");
        let left = match asking {
            Asking::Given(left) => left.len(),
            _ => unreachable!("the tests answer in advance"),
        };
        (got, left)
    }

    /// **The card is asked for, once each, and no name.** Three answers, Enter taking the
    /// suggested passphrase, make one recovery of the vault the line names; a name given on
    /// the command line is kept. The refusal that needs one is known from every other.
    #[test]
    fn recover_asks_for_the_card_and_no_name() {
        let (got, left) = asked(None, &[PHRASE, &format!("{}\n", line()), ""]);
        let a = got.expect("the three answers are a recovery");
        assert_eq!(left, 0, "an answer was left unasked");
        assert_eq!((a.name.as_deref(), a.card.phrase.as_str(), a.card.line.as_str()), (None, PHRASE, line().as_str()));
        assert!(!format!("{a:?}").contains("abandon"), "the words print through Debug");

        let (got, left) = asked(Some("sam"), &[PHRASE, &line(), ""]);
        assert_eq!(got.expect("three answers with the name given").name.as_deref(), Some("sam"));
        assert_eq!(left, 0);
        assert!(needs_the_name(&io::Error::other(kotton_wire::ipc::RECOVERY_NEEDS_THE_NAME)));
        assert!(!needs_the_name(&io::Error::other("vault: not reached; nothing was changed")));
    }

    /// **A host that says no name has the name asked for, and the recovery sent again with it.**
    /// Once, and only for that refusal: any other stands with nothing asked, and so does that one
    /// with nobody to answer.
    #[tokio::test]
    async fn a_host_that_says_no_name_has_it_asked_for_and_the_recovery_sent_again() {
        async fn sent(refusal: &str, answers: &[&str]) -> (io::Result<()>, Vec<Option<String>>, usize) {
            let mut asking = Asking::Given(answers.iter().map(|a| a.to_string()).collect());
            let mut names = Vec::new();
            let got = sent_with_the_name_where_needed(None, &mut asking, async |name: Option<&str>| {
                names.push(name.map(str::to_string));
                name.map(drop).ok_or_else(|| io::Error::other(refusal))
            })
            .await
            .expect("asking does not fail on given answers");
            let Asking::Given(left) = asking else { unreachable!("the tests answer in advance") };
            (got, names, left.len())
        }

        let needs = kotton_wire::ipc::RECOVERY_NEEDS_THE_NAME;
        let (got, names, left) = sent(needs, &["sam\n"]).await;
        got.expect("the recovery that carries the name is the answer");
        assert_eq!((names, left), (vec![None, Some("sam".to_string())], 0));

        let (got, names, _) = sent(needs, &[]).await;
        assert_eq!((got.expect_err("nobody answered").to_string().as_str(), names), (needs, vec![None]));

        let other = "vault: not reached; nothing was changed";
        let (got, names, left) = sent(other, &["sam"]).await;
        assert_eq!((got.expect_err("another refusal").to_string().as_str(), names, left), (other, vec![None], 1));
    }

    /// With nobody at a terminal — a pipe, a script — nothing is asked and nothing sent,
    /// at whichever question nobody answers, and the refusal names the terminal form.
    #[test]
    fn with_nobody_to_answer_recover_refuses_and_sends_nothing() {
        let mut said = Vec::new();
        let why = ask(None, &mut Asking::Nobody, &mut said).unwrap().expect_err("nobody answered");
        assert!(why.contains("at a terminal") && why.contains("nothing was changed"), "{why}");
        for answers in [&[][..], &[PHRASE][..], &[PHRASE, &line()][..]] {
            let (got, _) = asked(None, answers);
            assert!(got.expect_err("an answer was missing").contains("at a terminal"), "{answers:?}");
        }
        let (got, _) = asked(Some("sam"), &["not the words", &line(), ""]);
        assert!(got.expect_err("words that are no phrase").contains("twenty-four words"));
    }

    /// **The card's line reads back as the node it was printed from.** The shell prints
    /// the line from the node a copy was delivered to; the daemon reads it back as the
    /// vault to dial, and the two agree on the key and the address.
    #[test]
    fn the_cards_line_reads_back_as_the_node_it_was_printed_from() {
        let did = kotton_crypto::DidKeyMethod::from_public_key_bytes(&key()).unwrap();
        let node = kotton_wire::peer::PairedNode {
            id: "blind-vps".to_string(),
            device_did: did,
            public_key: key(),
            paired_at: 0,
            addresses: vec!["203.0.113.9:7710".parse().unwrap()],
            relay_url: None,
            posture: None,
        };
        let card = kotton_shell::commands::recovery_card("sam", PHRASE, std::slice::from_ref(&node));
        let lines: Vec<&str> = card
            .iter()
            .filter_map(|o| match o {
                Out::Reveal(r) if r.as_str() != PHRASE => Some(r.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(lines.len(), 1, "one line for the one node: {card:?}");
        assert_eq!(InstanceLine::vault(lines[0]).expect("the card's line reads"), (node.public_key, node.addresses[0]));
    }
}
