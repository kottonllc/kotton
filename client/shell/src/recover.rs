// SPDX-License-Identifier: AGPL-3.0-or-later
//! Recovery, as both doors run it: the card asked for, and the one `Recover` sent.
//!
//! What `id add-recovery` printed is the twenty-four words
//! ([`crate::commands::recovery_card`]), and `host file` writes the line of the vault that holds
//! what they open. Recovering is giving both: the words are the authority, and the line says
//! which vault to ask. [`ask`] asks for the words at the hidden prompt, then one line,
//! then a passphrase for this device, all before anything is sent; [`send`] sends
//! them as one `Recover`, in which the daemon adds the line's vault, proves the words,
//! rotates onto this device's key, records the vault as the person's drive after the
//! proof, and takes the node back on a refusal (`kotton_device::users::recover`).
//!
//! **One path, two doors.** `kotton id recover` at a terminal (`kotton_cli`'s
//! `commands::recover`) runs these two, unlocks with the passphrase the recovery
//! sealed under, then makes the name the identity the machine acts as and syncs.
//! The REPL's `id recover` ([`crate::commands::id`]) runs these two for the identity
//! it runs as, and unlocks the same way. `Recover` needs no session: it is asked
//! under the words. Neither door adds the vault
//! itself, and neither says what a drive is: until #80 the one-shot added the vault
//! and then marked it a drive with a flag any local session could set, and the REPL's
//! door, which added the vault with `peer add`, never marked it (#76).
//!
//! **Last, each asks how this device holds the drive** the person recovered from
//! ([`ask_how_held`]), where it waits to be added here. The person answers, or it goes on waiting.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use kotton_wire::host_file::{self, NotAHostFile};
use kotton_wire::ipc::{PinScope, PinValue, FIRST_DRIVE_NAME};
use kotton_wire::line::{InstanceLine, LINE_PREFIX};

use crate::out::Out;
use crate::secret::{choose_new_passphrase, recovery_phrase_question, require_phrase, NewPassphrase};
use crate::Asking;

/// The question the name is asked with, only where the vault does not say it
/// ([`kotton_wire::ipc::RECOVERY_NEEDS_THE_NAME`]).
pub const NAME_QUESTION: &str = "the name recovery was set up for, which the host at that line does not say";

/// The question the line is asked with, by either door.
pub const LINE_QUESTION: &str = "your host file's path, or the host's line (kotton-instance:vault:…)";

/// What the card gives back: the words, the vault's line, and the passphrase chosen
/// for this device.
pub struct Card {
    /// The twenty-four words, checked to be a phrase.
    pub phrase: String,
    /// The vault's line, as given or as the file given holds it, read as a vault's
    /// ([`kotton_wire::line::InstanceLine::vault`]).
    pub line: String,
    /// The passphrase chosen for this device, offered and confirmed as every new one is.
    pub passphrase: String,
}

/// The line, and never the words or the passphrase: a debug print of what was
/// asked is somewhere a secret must not land.
impl std::fmt::Debug for Card {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Card").field("line", &self.line).finish_non_exhaustive()
    }
}

/// Why nothing was sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotAsked {
    /// Nobody is here to answer `what`; each door names where to run it instead.
    NobodyToAsk(&'static str),
    /// What was given is not a recovery: one sentence saying why, ending with
    /// "nothing was changed".
    Refused(String),
}

/// Ask for the card, in order: the words at the hidden prompt, the vault's line, and
/// a passphrase for this device. Each is asked once, and each is refused before the
/// next is asked when it is not what recovery takes. `Ok(Err(_))` is nothing sent. `name` is
/// who the questions say, where that is known; it is never asked for.
pub fn ask(name: Option<&str>, asking: &mut Asking, said: &mut Vec<Out>) -> io::Result<Result<Card, NotAsked>> {
    let words = name.map_or("recovery phrase (24 words, hidden)".to_string(), recovery_phrase_question);
    let Some(entered) = asking.hidden_after(said, &words)? else {
        return Ok(Err(NotAsked::NobodyToAsk("your recovery phrase")));
    };
    let phrase = match require_phrase(&entered) {
        Ok(phrase) => phrase,
        Err(e) => return Ok(Err(NotAsked::Refused(format!("{e}; nothing was changed")))),
    };
    if let Err(e) = kotton_crypto::try_mnemonic_to_seed32(&phrase) {
        return Ok(Err(NotAsked::Refused(format!(
            "these are not the twenty-four words of a recovery phrase ({e}) — check them against what \
             you wrote down; nothing was changed"
        ))));
    }

    let Some(typed) = asking.line_after(said, LINE_QUESTION)? else {
        return Ok(Err(NotAsked::NobodyToAsk("the vault's line")));
    };
    let line = match line_given(typed.trim()) {
        Ok(line) => line,
        Err(why) => return Ok(Err(NotAsked::Refused(format!("{why}; nothing was changed")))),
    };

    said.push(Out::Note(
        "Choose the passphrase that unlocks your keys on this device. It replaces any passphrase \
         this device knew for them."
            .to_string(),
    ));
    let whose = name.map(|name| format!(" for '{name}'")).unwrap_or_default();
    let question = format!("passphrase{whose} on this device (hidden, Enter to accept the suggestion)");
    let passphrase = match choose_new_passphrase(asking, said, &question)? {
        NewPassphrase::Chosen(passphrase) => passphrase,
        NewPassphrase::NobodyToAsk => return Ok(Err(NotAsked::NobodyToAsk("a passphrase for this device"))),
        NewPassphrase::Refused(why) => return Ok(Err(NotAsked::Refused(format!("{why}; nothing was changed")))),
    };
    Ok(Ok(Card { phrase, line, passphrase }))
}

/// The host's line, from what was `given` where it is asked for: the line itself, or, where that
/// does not read as one and names a file, the one line of a host file. Read here, by the program
/// the person runs, and refused before anything is sent. The path is taken as typed.
fn line_given(given: &str) -> Result<String, String> {
    let Err(not_a_line) = InstanceLine::vault(given) else { return Ok(given.to_string()) };
    let expected = format!("a small file whose first line is a host's line, which starts with {LINE_PREFIX}:");
    match host_file_at(given) {
        None => Err(not_a_line),
        Some(Ok(line)) => Ok(line),
        Some(Err(FileRefused::Unread(e))) => Err(format!("the file '{given}' could not be read ({e}); recovery takes {expected}")),
        Some(Err(FileRefused::Held(NotAHostFile::TooLong))) => Err(format!("the file '{given}' is over 4 KB; recovery takes {expected}")),
        Some(Err(FileRefused::Held(_))) => {
            Err(format!("the file '{given}' does not start with a line recovery can use; it takes {expected}"))
        }
    }
}

/// Why no line came of a file a person named.
#[derive(Debug)]
pub(crate) enum FileRefused {
    Unread(io::Error),
    /// What it is instead, and nothing of what it holds: it may be any file, the words among them.
    Held(NotAHostFile),
}

/// The line the host file at `path` holds; `None` where there is no file there.
pub(crate) fn host_file_at(path: &str) -> Option<Result<String, FileRefused>> {
    let path = Path::new(path);
    if !path.is_file() {
        return None;
    }
    // One byte past the most there may be says the file is over it, whatever its size was said to be.
    let mut held = Vec::new();
    let read = File::open(path).and_then(|file| file.take(host_file::MAX_BYTES as u64 + 1).read_to_end(&mut held));
    Some(match read {
        Ok(_) => host_file::read(&held).map_err(FileRefused::Held),
        Err(e) => Err(FileRefused::Unread(e)),
    })
}

/// Send the card as one `Recover`, which needs no session: for `name`, or for whoever the words
/// are of. The one place either door sends it.
pub async fn send(client: &mut kotton::KottonClient, name: Option<&str>, card: &Card) -> io::Result<kotton::Recovery> {
    client.recover(name, &card.phrase, &card.passphrase, &card.line).await
}

/// What a person is told where a recovery or a rotation retired other sets of their words
/// (`words_retired`), at the time; nothing where it retired none.
pub fn words_retired(name: &str, retired: u32) -> Option<Out> {
    let sets = match retired {
        0 => return None,
        1 => "1 other set of recovery words made for".to_string(),
        n => format!("{n} other sets of recovery words made for"),
    };
    Some(Out::Warn {
        what: format!("⚠ {sets} '{name}' no longer {} it.", if retired == 1 { "recovers" } else { "recover" }),
        consequence: format!(
            "only the words you just used recover it now: destroy the paper of every other set; \
             `kotton id add-recovery {name}` makes another set"
        ),
    })
}

/// What a person is told beside a recovery's success: the words it retired ([`words_retired`]),
/// that it was from this computer alone, where it was, and each of their nodes that did not take
/// it, in the daemon's words.
pub fn beside(name: &str, recovered: &kotton::Recovery) -> Vec<Out> {
    let alone = recovered.alone.then_some("You were recovered from this computer alone: your host did not answer for these words.");
    let said: Vec<&str> = alone.into_iter().chain(recovered.not_taken.iter().map(String::as_str)).collect();
    let said = (!said.is_empty()).then(|| Out::Note(format!("'{name}' is yours again on this device. {}", said.join(" "))));
    words_retired(name, recovered.words_retired).into_iter().chain(said).collect()
}

/// What a person is told where a recovery's sync brought nothing back, with the likely reason:
/// `held_here`, that this machine held the identity before, or that nothing had been sent to
/// the vault.
pub fn nothing_came_back(held_here: bool) -> Out {
    Out::Warn {
        what: "⚠ nothing came back from the vault.".to_string(),
        consequence: if held_here {
            "most likely because this machine held the identity already, and what the vault keeps is here or a \
             sync already running is bringing it; `kotton sync` looks again"
        } else {
            "most likely because no machine of yours had sent it anything; on one that still has your things, \
             `kotton sync` sends them, and then `kotton sync` here brings them back"
        }
        .to_string(),
    }
}

/// What a person is told where [`ask_how_held`] failed: the recovery stands.
pub fn not_asked_how_held(why: &io::Error) -> Out {
    Out::Warn {
        what: format!("⚠ how this device holds '{FIRST_DRIVE_NAME}' was not kept ({why})."),
        consequence: format!("you are recovered here; `kotton pin {FIRST_DRIVE_NAME} whole` keeps all of it on this device"),
    }
}

/// What answers [`how_held`], besides Enter.
const WHEN_NEEDED: [&str; 3] = ["when needed", "on-demand", "on demand"];

/// Ask how this device holds `drive`, with keeping all of it as what Enter takes, until an answer is
/// one of the two. `None` where nobody is here to answer, or what is typed has ended.
fn how_held(drive: &str, asking: &mut Asking, said: &mut Vec<Out>) -> io::Result<Option<PinValue>> {
    let question = format!("how this device holds '{drive}': Enter keeps all of it here, `when needed` fetches each file as you open it");
    loop {
        // Enter is a line with its end; the end of the input is a line with none.
        let Some(typed) = asking.line_after(said, &question)?.filter(|typed| !typed.is_empty()) else { return Ok(None) };
        match typed.trim().to_ascii_lowercase().as_str() {
            "" | "all" | "whole" => return Ok(Some(PinValue::Whole)),
            other if WHEN_NEEDED.contains(&other) => return Ok(Some(PinValue::OnDemand)),
            _ => said.push(Out::Note("Press Enter to keep all of it, or type `when needed`.".to_string())),
        }
    }
}

/// The last question of a recovery, by either door: how this device holds the drive `name` recovered
/// from, where it waits to be added here. The answer is given as `pin <drive>` gives it, which adds
/// the drive. With nobody to answer it is not asked, the drive waits, and `said` says so.
pub async fn ask_how_held(client: &mut kotton::KottonClient, name: &str, asking: &mut Asking, said: &mut Vec<Out>) -> io::Result<()> {
    // The listing first: it is what learns of the drive from a host just recorded.
    client.drive_list(name).await?;
    let waits = client.status(name).await?.drives.into_iter().any(|held| held.name == FIRST_DRIVE_NAME && held.keeps.is_none());
    if !waits {
        return Ok(());
    }
    let drive = FIRST_DRIVE_NAME;
    let Some(value) = how_held(drive, asking, said)? else {
        said.push(Out::Note(format!("'{drive}' waits to be added on this device: `kotton pin {drive} whole` adds it and keeps all of it here.")));
        return Ok(());
    };
    client.pin_set(name, PinScope::Drive { drive: drive.to_string() }, Some(value)).await?;
    said.push(Out::Note(match value {
        PinValue::Whole => format!("'{drive}' is added on this device, and all of it is kept here as it arrives."),
        PinValue::OnDemand => format!("'{drive}' is added on this device, and each file is fetched when you open it."),
    }));
    Ok(())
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
    /// Five distinct words of the list, above the bar a passphrase is held to.
    const PASSPHRASE: &str = "abandon-ability-able-about-above";

    fn line() -> String {
        let key = [7u8; 32];
        InstanceLine::new(OperatedService::Vault, "203.0.113.9:7710", key).unwrap().to_text()
    }

    fn asked(answers: &[&str]) -> (Result<Card, NotAsked>, usize) {
        let mut asking = Asking::Given(answers.iter().map(|a| a.to_string()).collect());
        let mut said = Vec::new();
        let got = ask(Some("sam"), &mut asking, &mut said).expect("asking does not fail on given answers");
        let left = match asking {
            Asking::Given(left) => left.len(),
            _ => unreachable!("the tests answer in advance"),
        };
        (got, left)
    }

    /// **The words, the line and the passphrase, in that order and each once.**
    /// Enter takes the suggested passphrase; a typed one is asked again to confirm.
    /// The line is kept as given, trimmed.
    #[test]
    fn the_card_is_the_words_the_line_and_a_passphrase_once_each() {
        let (got, left) = asked(&[PHRASE, &format!("{}\n", line()), ""]);
        let card = got.expect("three answers are a card");
        assert_eq!(left, 0, "an answer was left unasked");
        assert_eq!((card.phrase.as_str(), card.line.as_str()), (PHRASE, line().as_str()));
        assert!(!card.passphrase.is_empty(), "Enter takes the suggested passphrase");
        assert!(!format!("{card:?}").contains("abandon"), "the words print through Debug");

        let (got, left) = asked(&[PHRASE, &line(), PASSPHRASE, PASSPHRASE]);
        assert_eq!(got.expect("a confirmed passphrase").passphrase, PASSPHRASE);
        assert_eq!(left, 0);
    }

    /// **What is not a recovery is refused before the next question, and nothing is
    /// sent.** Words that are not a phrase are refused before the line is asked; a line
    /// that is not a vault's before the passphrase. Each refusal says nothing was changed.
    #[test]
    fn words_or_a_line_that_are_not_a_recovery_are_refused_before_the_next_question() {
        let (got, left) = asked(&["not the words", &line(), ""]);
        let Err(NotAsked::Refused(why)) = got else { panic!("words that are no phrase: {got:?}") };
        assert!(why.contains("twenty-four words") && why.contains("nothing was changed"), "{why}");
        assert_eq!(left, 2, "the line was asked after words that are no phrase");

        let relay = InstanceLine::new(OperatedService::Relay, "http://203.0.113.9:7700", [7; 32]).unwrap().to_text();
        for (bad, says) in [
            (relay.as_str(), "relay's line"),
            ("kotton-instance:vault:abcd@203.0.113.9:7710", "cut short"),
            ("203.0.113.9:7710", "not a code"),
        ] {
            let (got, left) = asked(&[PHRASE, bad, ""]);
            let Err(NotAsked::Refused(why)) = got else { panic!("`{bad}`: {got:?}") };
            assert!(why.contains(says) && why.contains("nothing was changed"), "`{bad}`: {why}");
            assert_eq!(left, 1, "`{bad}`: the passphrase was asked after a line that is not a vault's");
        }
    }

    /// **A file that holds the line is the line**, its first that is not blank, trimmed.
    #[test]
    fn a_file_that_holds_the_line_is_read_for_it() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("my host.txt");
        std::fs::write(&file, format!("\n  \r\n  {} \r\n\nkept by sam\n", line())).unwrap();
        let (got, left) = asked(&[PHRASE, &format!("{}\n", file.display()), ""]);
        assert_eq!((got.expect("the file holds the line").line, left), (line(), 0));
        assert_eq!(line_given(&line()), Ok(line()), "a line is itself");

        // At the most a file may be, it is read.
        let mut full = format!("{}\n", line()).into_bytes();
        full.resize(host_file::MAX_BYTES, b'\n');
        std::fs::write(&file, full).unwrap();
        assert_eq!(line_given(file.to_str().unwrap()), Ok(line()));
    }

    /// **A file that is not the line's is refused by name**, before the next question, saying what
    /// was expected and nothing of what it holds. The words are not read from one, and what
    /// names no file is refused as it was given.
    #[test]
    fn a_file_that_does_not_hold_the_line_is_refused_by_name() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("host.txt");
        let given = file.to_str().unwrap();
        let relay = InstanceLine::new(OperatedService::Relay, "http://203.0.113.9:7700", [7; 32]).unwrap().to_text();
        let over = format!("{}\n{}", line(), " ".repeat(host_file::MAX_BYTES));
        for (held, says) in [
            (over.as_str(), "is over 4 KB"),
            (PHRASE, "does not start with a line"),
            (&format!("my host\n{}\n", line()), "does not start with a line"),
            (&relay, "does not start with a line"),
            ("", "does not start with a line"),
        ] {
            std::fs::write(&file, held).unwrap();
            let (got, left) = asked(&[PHRASE, given, ""]);
            let Err(NotAsked::Refused(why)) = got else { panic!("`{held}`: {got:?}") };
            for part in [says, given, "a host's line, which starts with kotton-instance:", "nothing was changed"] {
                assert!(why.contains(part), "`{part}` is not in: {why}");
            }
            assert!(!why.contains("abandon") && !why.contains("vault"), "{why}");
            assert_eq!(left, 1, "the passphrase was asked after a file that does not hold the line");
        }

        std::fs::write(&file, PHRASE).unwrap();
        let (got, left) = asked(&[given, &line(), ""]);
        assert!(matches!(got, Err(NotAsked::Refused(_))), "the words were read from a file");
        assert_eq!(left, 2);

        let nowhere = dir.path().join("nowhere");
        for neither in [nowhere.to_str().unwrap(), dir.path().to_str().unwrap()] {
            assert_eq!(line_given(neither), InstanceLine::vault(neither).map(|_| String::new()), "{neither}");
        }
    }

    /// With nobody to answer, nothing is asked past the question nobody answers, and
    /// each refusal says which it was.
    #[test]
    fn with_nobody_to_answer_nothing_is_sent() {
        let line = line();
        for (answers, what) in [
            (vec![], "your recovery phrase"),
            (vec![PHRASE], "the vault's line"),
            (vec![PHRASE, line.as_str()], "a passphrase for this device"),
        ] {
            let (got, _) = asked(&answers);
            assert_eq!(got.expect_err("an answer was missing"), NotAsked::NobodyToAsk(what), "{answers:?}");
        }
    }

    /// **What did not take a recovery is said beside the success**, as the daemon said it, and so
    /// is that it was from this computer alone;
    /// nothing is said where every node took it.
    #[test]
    fn a_node_that_did_not_take_a_recovery_is_said_beside_the_success() {
        let mut recovered = kotton::Recovery {
            user_id: "sam".to_string(),
            did: String::new(),
            new_key_hex: String::new(),
            sealed_copy_removed: false,
            words_retired: 0,
            alone: false,
            drive_not_recorded: None,
            not_taken: Vec::new(),
            first_drive: None,
        };
        assert!(beside("sam", &recovered).is_empty());
        recovered.not_taken = vec!["The host 'vault' did not take the recovery.".to_string()];
        let [Out::Note(said)] = &beside("sam", &recovered)[..] else { panic!("one note") };
        assert_eq!(said, "'sam' is yours again on this device. The host 'vault' did not take the recovery.");

        // Recovered from here alone, that comes first, and is said where the host took it since.
        recovered.alone = true;
        let alone = "'sam' is yours again on this device. You were recovered from this computer alone: your host did not \
                     answer for these words.";
        for after in [" The host 'vault' did not take the recovery.", ""] {
            let [Out::Note(said)] = &beside("sam", &recovered)[..] else { panic!("one note") };
            assert_eq!(said, &format!("{alone}{after}"));
            recovered.not_taken.clear();
        }
    }

    /// **A retired set is told and counted, and none is not.** What comes back empty says so
    /// and why, by whether the machine held the identity.
    #[test]
    fn what_a_recovery_retired_or_did_not_bring_back_is_a_warning() {
        assert!(words_retired("sam", 0).is_none(), "nothing retired is said to be something");
        for (n, says) in [(1, "1 other set of"), (2, "2 other sets of")] {
            let Some(Out::Warn { what, consequence }) = words_retired("sam", n) else { panic!("{n}: no warning") };
            assert!(what.contains(says) && what.contains("'sam'"), "{what}");
            assert!(consequence.contains("kotton id add-recovery sam"), "{consequence}");
        }
        for (held, says) in [(true, "held the identity already"), (false, "had sent it anything")] {
            let Out::Warn { what, consequence } = nothing_came_back(held) else { panic!("not a warning") };
            assert!(what.contains("nothing came back") && consequence.contains(says), "{what} {consequence}");
        }
    }

    /// **Enter keeps all of the drive, and no answer is no answer**: with nobody there, or where what
    /// is typed ends, nothing is chosen. What is neither of the two is asked again.
    #[test]
    fn enter_keeps_all_of_it_and_nobody_answers_nothing() {
        let asked = |answers: &[&str]| {
            let mut asking = Asking::Given(answers.iter().map(|a| a.to_string()).collect());
            let mut said = Vec::new();
            let held = how_held("personal", &mut asking, &mut said).unwrap();
            let Asking::Given(left) = asking else { unreachable!("the tests answer in advance") };
            assert!(left.is_empty(), "{answers:?} left {left:?}");
            (held, said.len())
        };
        assert_eq!(asked(&["\n"]), (Some(PinValue::Whole), 0));
        assert_eq!(asked(&["When Needed\n"]), (Some(PinValue::OnDemand), 0));
        assert_eq!(asked(&["on-demand\n"]), (Some(PinValue::OnDemand), 0));
        assert_eq!(asked(&["what?\n", "\n"]), (Some(PinValue::Whole), 1));
        assert_eq!(asked(&[""]), (None, 0), "the input ended");
        assert_eq!(asked(&[]), (None, 0));
        assert_eq!(how_held("personal", &mut Asking::Nobody, &mut Vec::new()).unwrap(), None);
    }
}
