// SPDX-License-Identifier: AGPL-3.0-or-later
//! What a person is told of how this device keeps its own keys, and what they
//! can do: read with no key and no daemon, from the device's store's keyless
//! read (`kotton_secret::how_it_is_kept`).
//!
//! Said by `kctl daemon status`, before it reaches `kdeviced`, and by
//! `kotton device reset` before it removes anything. The store is named by
//! where it is in the Kotton directory, `system/device-store`, and not by its
//! whole path, so a line copied into a report does not carry the account's
//! home directory; a refusal at a start names the whole path, to be found.
//!
//! In this build there is one way a store is kept: the file alone. The lines
//! say so, and say that the stronger ways are decided and not built, so
//! nothing here speaks as if they were.

use std::path::Path;

use kotton_secret::{how_it_is_kept, what_this_install_holds, DeviceStore, Held, HowKept};

/// Where the store is, as the person is told it.
pub const WHERE: &str = "system/device-store in the Kotton directory";

/// What the person is told of how this device keeps its own keys: how it is
/// kept and what that means, and apart from it the way on where the store
/// does not open.
#[derive(Debug, Default)]
pub struct Told {
    /// How the store is kept, and what that means.
    pub how: Vec<String>,
    /// What the person can do where it does not open; empty where it does.
    pub way_on: Vec<String>,
}

impl Told {
    /// Every line, how it is kept and then the way on.
    pub fn lines(&self) -> impl Iterator<Item = &String> {
        self.how.iter().chain(&self.way_on)
    }
}

/// What the person is told of how the device under `base` keeps its own keys.
pub fn how_this_device_keeps_its_keys(base: &Path) -> Told {
    let store = DeviceStore::for_base_dir(base);
    told(&how_it_is_kept(store.path()), || what_this_install_holds(base))
}

/// [`how_this_device_keeps_its_keys`] over a keyless read, with what the
/// install holds asked only where the store is absent.
fn told(kept: &HowKept, held: impl FnOnce() -> Result<Option<Held>, String>) -> Told {
    let mut told = Told::default();
    let (how, way_on) = (&mut told.how, &mut told.way_on);
    match kept {
        HowKept::Kept { kinds, reads_before_it_opens, others_may_read } => {
            let unopened: Vec<&str> = kinds.iter().map(String::as_str).filter(|k| *k != "file").collect();
            if unopened.is_empty() {
                how.push(format!(
                    "this device's own keys: kept in a file of Kotton's on this machine ({WHERE}), by the file alone"
                ));
                how.push(
                    "anyone who can read this file, or a copy or backup of the Kotton directory, holds this \
                     device's own keys; they are the device's keys and open nothing of a person's; an encrypted \
                     disk is what protects them while the machine is off"
                        .into(),
                );
                how.push(
                    "no stronger way is offered by this build: sealing the file to this machine's hardware, a \
                     passphrase at each start and a keeper's approval are decided and not built"
                        .into(),
                );
            } else {
                how.push(format!(
                    "this device's own keys: kept in a file of Kotton's ({WHERE}) in a way this build does not \
                     open: {}",
                    unopened.join(", ")
                ));
                way_on.push(
                    "the way on: run the Kotton that keeps it so, or `kotton device reset`, which says first \
                     which identities come back"
                        .into(),
                );
            }
            match others_may_read {
                Some(true) => how.push(format!(
                    "anyone on this machine, not only the account Kotton runs as, can read {WHERE}; making it the \
                     owner's alone (`chmod 600`) keeps the others out"
                )),
                Some(false) => how.push("only the account Kotton runs as can read it".into()),
                None => {}
            }
            how.push(if *reads_before_it_opens {
                "something reads before the store opens".into()
            } else {
                "nothing reads before the store opens".into()
            });
        }
        HowKept::Newer { found } => {
            how.push(format!(
                "this device's own keys: kept in a file of Kotton's ({WHERE}) that a later Kotton wrote \
                 (format {found}; this build reads format 1); it was left as it is"
            ));
            way_on.push(
                "the way on: run that Kotton, or `kotton device reset`, which says first which identities come back"
                    .into(),
            );
        }
        HowKept::Unreadable { at, what } => {
            how.push(format!(
                "this device's own keys: the file that keeps them ({WHERE}) does not read: at {at}, {what}; \
                 nothing was taken from it and nothing was written over it"
            ));
            way_on.push(
                "the way on: put back a copy of the Kotton directory from before it broke, or `kotton device \
                 reset`, which says first which identities come back"
                    .into(),
            );
        }
        HowKept::Absent => match held() {
            Ok(None) => how.push(format!(
                "this device's own keys: none yet; Kotton makes their file ({WHERE}) at its first start"
            )),
            Ok(Some(held)) => {
                how.push(format!(
                    "this device's own keys: there is no file of Kotton's for them ({WHERE}), and this install \
                     holds {held}: it was made before the device's store, or its store is gone. Nothing was moved \
                     and nothing was made"
                ));
                way_on.push(kotton_secret::AN_EARLIER_INSTALLS_WAYS_ON.into());
            }
            Err(what) => {
                how.push(format!(
                    "this device's own keys: there is no file of Kotton's for them ({WHERE}), and what this \
                     install holds could not be read ({what}), so nothing was made"
                ));
                way_on.push(kotton_secret::UNREAD_WAYS_ON.into());
            }
        },
    }
    told
}

#[cfg(test)]
mod tests {
    use super::*;

    fn says(told: &Told, words: &str) -> bool {
        told.lines().any(|line| line.contains(words))
    }

    /// **What the person is told, for each answer the keyless read gives.**
    /// The file alone, with what it means and that nothing stronger is built;
    /// whether others may read it; whether something reads before it opens; a
    /// store this build does not open, by its kinds; a newer one, by its
    /// number; an unreadable one, by where it broke; and an absent one, told
    /// apart by whether the install holds what a store was made for, and by
    /// what it holds not reading. Each that does not open says the way on,
    /// apart from how it is kept; an install made before the store says both
    /// ways on. No line names a whole path.
    #[test]
    fn each_answer_is_told_with_its_way_on() {
        let nothing = || Ok(None);
        let kept = |kinds: &[&str], ask: bool, others: Option<bool>| HowKept::Kept {
            kinds: kinds.iter().map(|k| k.to_string()).collect(),
            reads_before_it_opens: ask,
            others_may_read: others,
        };

        let file = told(&kept(&["file"], false, Some(false)), nothing);
        assert!(says(&file, "by the file alone"), "{file:?}");
        assert!(says(&file, "open nothing of a person's"), "{file:?}");
        assert!(says(&file, "decided and not built"), "{file:?}");
        assert!(says(&file, "only the account Kotton runs as"), "{file:?}");
        assert!(says(&file, "nothing reads before the store opens"), "{file:?}");
        assert!(file.way_on.is_empty(), "an open store is given a way on: {file:?}");

        let wide = told(&kept(&["file"], true, Some(true)), nothing);
        assert!(says(&wide, "not only the account Kotton runs as"), "{wide:?}");
        assert!(says(&wide, "something reads before the store opens"), "{wide:?}");

        let closed = told(&kept(&["file", "tpm"], false, None), nothing);
        assert!(says(&closed, "does not open: tpm"), "{closed:?}");
        assert!(!says(&closed, "by the file alone"), "a closed store told as the file alone: {closed:?}");

        let newer = told(&HowKept::Newer { found: 2 }, nothing);
        assert!(says(&newer, "format 2"), "{newer:?}");

        let broken = told(
            &HowKept::Unreadable { at: kotton_secret::At::Seal, what: "the body does not open".into() },
            nothing,
        );
        assert!(says(&broken, "at the seal, the body does not open"), "{broken:?}");

        let fresh = told(&HowKept::Absent, nothing);
        assert!(says(&fresh, "makes their file") && fresh.way_on.is_empty(), "{fresh:?}");

        let mut before = Vec::new();
        for held in [Held::People, Held::TheDevicesIdentity] {
            let told = told(&HowKept::Absent, || Ok(Some(held)));
            assert!(
                says(&told, "made before the device's store, or its store is gone") && says(&told, &held.to_string()),
                "{told:?}"
            );
            for way_on in ["if an earlier Kotton made this install, it still runs it", "kotton device reset", "ends every identity"] {
                assert!(told.way_on.iter().any(|l| l.contains(way_on)), "{way_on:?} is not said: {told:?}");
            }
            before.push(told);
        }

        let unread = told(&HowKept::Absent, || Err("system/users.json: expected value at line 1 column 1".into()));
        assert!(says(&unread, "could not be read (system/users.json: expected value"), "{unread:?}");
        assert!(says(&unread, "nothing was made"), "{unread:?}");

        for told in [&closed, &newer, &broken, &unread] {
            assert!(told.way_on.iter().any(|l| l.contains("way on")), "no way on: {told:?}");
            assert!(!told.how.iter().any(|l| l.contains("way on")), "the way on told as how it is kept: {told:?}");
        }
        for told in [&file, &wide, &closed, &newer, &broken, &fresh, &unread].into_iter().chain(&before) {
            // A whole path begins at the root: after a space or a bracket.
            assert!(told.lines().all(|line| !line.contains(" /") && !line.contains("(/")), "a whole path: {told:?}");
        }
    }

    /// Read from a directory with no daemon and no key: a store made there is
    /// told as the file alone, owner-only on Unix; a list of people that does
    /// not read is named in the Kotton directory, never by its whole path.
    #[test]
    fn a_device_is_told_how_it_keeps_its_keys_with_no_key() {
        let dir = tempfile::tempdir().unwrap();
        assert!(says(&how_this_device_keeps_its_keys(dir.path()), "makes their file"));
        DeviceStore::for_base_dir(dir.path()).make().unwrap();
        let told = how_this_device_keeps_its_keys(dir.path());
        assert!(says(&told, "by the file alone"), "{told:?}");
        if cfg!(unix) {
            assert!(says(&told, "only the account Kotton runs as"), "{told:?}");
        }

        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("system")).unwrap();
        std::fs::write(dir.path().join("system/users.json"), b"not json").unwrap();
        let told = how_this_device_keeps_its_keys(dir.path());
        assert!(says(&told, "(system/users.json: "), "{told:?}");
        assert!(!told.way_on.is_empty(), "{told:?}");
        let whole = dir.path().to_string_lossy();
        assert!(told.lines().all(|line| !line.contains(&*whole)), "a whole path: {told:?}");
    }
}
