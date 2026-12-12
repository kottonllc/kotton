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

use kotton_secret::{anyone_on_the_device, how_it_is_kept, DeviceStore, HowKept};

/// Where the store is, as the person is told it.
pub const WHERE: &str = "system/device-store in the Kotton directory";

/// What the person is told of how the device under `base` keeps its own keys,
/// one line each: how it is kept, what that means, and the way on where the
/// store does not open.
pub fn how_this_device_keeps_its_keys(base: &Path) -> Vec<String> {
    let store = DeviceStore::for_base_dir(base);
    told(&how_it_is_kept(store.path()), || anyone_on_the_device(base))
}

/// [`how_this_device_keeps_its_keys`] over a keyless read, with who is on the
/// device asked only where the store is absent.
fn told(kept: &HowKept, anyone_here: impl FnOnce() -> Result<bool, String>) -> Vec<String> {
    let mut lines = Vec::new();
    match kept {
        HowKept::Kept { kinds, reads_before_it_opens, others_may_read } => {
            let unopened: Vec<&str> = kinds.iter().map(String::as_str).filter(|k| *k != "file").collect();
            if unopened.is_empty() {
                lines.push(format!(
                    "this device's own keys: kept in a file of Kotton's on this machine ({WHERE}), by the file alone"
                ));
                lines.push(
                    "anyone who can read this file, or a copy or backup of the Kotton directory, holds this \
                     device's own keys; they are the device's keys and open nothing of a person's; an encrypted \
                     disk is what protects them while the machine is off"
                        .into(),
                );
                lines.push(
                    "no stronger way is offered by this build: sealing the file to this machine's hardware, a \
                     passphrase at each start and a keeper's approval are decided and not built"
                        .into(),
                );
            } else {
                lines.push(format!(
                    "this device's own keys: kept in a file of Kotton's ({WHERE}) in a way this build does not \
                     open: {}",
                    unopened.join(", ")
                ));
                lines.push(
                    "the way on: run the Kotton that keeps it so, or `kotton device reset`, which says first \
                     which identities come back"
                        .into(),
                );
            }
            match others_may_read {
                Some(true) => lines.push(format!(
                    "anyone on this machine, not only the account Kotton runs as, can read {WHERE}; making it the \
                     owner's alone (`chmod 600`) keeps the others out"
                )),
                Some(false) => lines.push("only the account Kotton runs as can read it".into()),
                None => {}
            }
            lines.push(if *reads_before_it_opens {
                "something reads before the store opens".into()
            } else {
                "nothing reads before the store opens".into()
            });
        }
        HowKept::Newer { found } => {
            lines.push(format!(
                "this device's own keys: kept in a file of Kotton's ({WHERE}) that a later Kotton wrote \
                 (format {found}; this build reads format 1); it was left as it is"
            ));
            lines.push(
                "the way on: run that Kotton, or `kotton device reset`, which says first which identities come back"
                    .into(),
            );
        }
        HowKept::Unreadable { at, what } => {
            lines.push(format!(
                "this device's own keys: the file that keeps them ({WHERE}) does not read: at {at}, {what}; \
                 nothing was taken from it and nothing was written over it"
            ));
            lines.push(
                "the way on: put back a copy of the Kotton directory from before it broke, or `kotton device \
                 reset`, which says first which identities come back"
                    .into(),
            );
        }
        HowKept::Absent => match anyone_here() {
            Ok(false) => lines.push(format!(
                "this device's own keys: none yet; Kotton makes their file ({WHERE}) at its first start"
            )),
            Ok(true) => {
                lines.push(format!(
                    "this device's own keys: there is no file of Kotton's for them ({WHERE}), and people are on \
                     this device: it was made before the device's store. Nothing was moved and nothing was made"
                ));
                lines.push(
                    "the way on: `kotton device reset` now, which says first which identities come back; carrying \
                     an earlier install over is not built yet"
                        .into(),
                );
            }
            Err(what) => lines.push(format!(
                "this device's own keys: there is no file of Kotton's for them ({WHERE}), and who is on this \
                 device could not be read ({what}), so nothing was made"
            )),
        },
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    fn says(lines: &[String], words: &str) -> bool {
        lines.iter().any(|line| line.contains(words))
    }

    /// **What the person is told, for each answer the keyless read gives.**
    /// The file alone, with what it means and that nothing stronger is built;
    /// whether others may read it; whether something reads before it opens; a
    /// store this build does not open, by its kinds; a newer one, by its
    /// number; an unreadable one, by where it broke; and an absent one, told
    /// apart by whether people are on the device. Each that does not open says
    /// the way on.
    #[test]
    fn each_answer_is_told_with_its_way_on() {
        let nobody = || Ok(false);
        let kept = |kinds: &[&str], ask: bool, others: Option<bool>| HowKept::Kept {
            kinds: kinds.iter().map(|k| k.to_string()).collect(),
            reads_before_it_opens: ask,
            others_may_read: others,
        };

        let file = told(&kept(&["file"], false, Some(false)), nobody);
        assert!(says(&file, "by the file alone"), "{file:?}");
        assert!(says(&file, "open nothing of a person's"), "{file:?}");
        assert!(says(&file, "decided and not built"), "{file:?}");
        assert!(says(&file, "only the account Kotton runs as"), "{file:?}");
        assert!(says(&file, "nothing reads before the store opens"), "{file:?}");
        assert!(!says(&file, "way on"), "an open store is given a way on: {file:?}");

        let wide = told(&kept(&["file"], true, Some(true)), nobody);
        assert!(says(&wide, "not only the account Kotton runs as"), "{wide:?}");
        assert!(says(&wide, "something reads before the store opens"), "{wide:?}");

        let closed = told(&kept(&["file", "tpm"], false, None), nobody);
        assert!(says(&closed, "does not open: tpm"), "{closed:?}");
        assert!(!says(&closed, "by the file alone"), "a closed store told as the file alone: {closed:?}");
        assert!(says(&closed, "way on"), "{closed:?}");

        let newer = told(&HowKept::Newer { found: 2 }, nobody);
        assert!(says(&newer, "format 2") && says(&newer, "way on"), "{newer:?}");

        let broken = told(
            &HowKept::Unreadable { at: kotton_secret::At::Seal, what: "the body does not open".into() },
            nobody,
        );
        assert!(says(&broken, "at the seal, the body does not open") && says(&broken, "way on"), "{broken:?}");

        let fresh = told(&HowKept::Absent, nobody);
        assert!(says(&fresh, "makes their file") && !says(&fresh, "way on"), "{fresh:?}");
        let before = told(&HowKept::Absent, || Ok(true));
        assert!(says(&before, "made before the device's store") && says(&before, "kotton device reset"), "{before:?}");
        let unread = told(&HowKept::Absent, || Err("users.json: Syntax error".into()));
        assert!(says(&unread, "could not be read") && says(&unread, "nothing was made"), "{unread:?}");

        // No line names a whole path.
        for lines in [&file, &closed, &newer, &broken, &fresh, &before] {
            assert!(lines.iter().all(|line| !line.contains('/') || line.contains(WHERE)), "{lines:?}");
        }
    }

    /// Read from a directory with no daemon and no key: a store made there is
    /// told as the file alone, owner-only on Unix.
    #[test]
    fn a_device_is_told_how_it_keeps_its_keys_with_no_key() {
        let dir = tempfile::tempdir().unwrap();
        assert!(says(&how_this_device_keeps_its_keys(dir.path()), "makes their file"));
        DeviceStore::for_base_dir(dir.path()).make().unwrap();
        let lines = how_this_device_keeps_its_keys(dir.path());
        assert!(says(&lines, "by the file alone"), "{lines:?}");
        if cfg!(unix) {
            assert!(says(&lines, "only the account Kotton runs as"), "{lines:?}");
        }
    }
}
