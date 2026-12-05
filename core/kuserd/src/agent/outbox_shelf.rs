// SPDX-License-Identifier: AGPL-3.0-or-later
//! A person's outbox: the direct messages they sent that no device of the
//! recipient's has signed for yet, and the ones that have been.
//!
//! Kept where membership is, for the same reasons: a daemon object in the
//! person's own store, out of every app's reach, one object per message so two
//! of the person's devices writing at once never conflict, and carried to their
//! other devices by the same sync. So a message one device queued is one any of
//! them can retry, and one any of them reads as delivered once signed for.
//!
//! **What is kept once a message is signed for is the fact and nothing else.**
//! Which of the recipient's devices signed, and when, is a reading of that
//! person's day; the sender checks the signature and keeps only that it held
//! ([`SignedFor`]). A record of which device woke when would be a history
//! someone else could be asked for, and there is no reason to keep one.
//!
//! The logic — when to try, what an answer means — and the entry types are the
//! messaging domain's (`kotton_msg::daemon::outbox`); this is the shelf it keeps
//! them on, reached through [`kotton_msg::daemon::messages::MessageHost`].

use anyhow::{Context, Result};
use kotton_msg::daemon::outbox::{OutboxEntry, OutboxListing, SignedFor};
use kotton_peer::membership::MemberStore;

/// Where messages waiting to be signed for are kept, one object each.
const OUTBOX_PREFIX: &str = "/network/outbox/";
/// Where the fact that a message was signed for is kept, one object each.
const SIGNED_FOR_PREFIX: &str = "/network/signed-for/";

/// An id as a path segment: hex of its bytes, since a base64 id carries `/`.
fn segment(id: &str) -> String {
    hex::encode(id.as_bytes())
}

/// The outbox verbs, over any store that keeps bytes under a path.
#[async_trait::async_trait]
pub trait Outbox: MemberStore {
    /// Keep `entry`, replacing the one held under its id.
    async fn keep_outbox_entry(&self, entry: &OutboxEntry) -> Result<()> {
        let json = serde_json::to_vec(entry).context("serialize outbox entry")?;
        self.member_write(&format!("{OUTBOX_PREFIX}{}", segment(&entry.id)), &json)
            .await
            .context("keep an outbox entry")
    }

    /// Every entry waiting in `user_id`'s outbox. A listing that cannot be
    /// taken is an error, never an empty outbox — read as empty, nothing would
    /// be retried and nothing would say so. One unreadable entry among many is
    /// skipped, said at warn, and counted ([`OutboxListing::skipped`]).
    async fn outbox_entries(&self, user_id: &str) -> Result<OutboxListing> {
        let (entries, skipped) = read_all(self, user_id, OUTBOX_PREFIX).await?;
        Ok(OutboxListing { entries, skipped })
    }

    /// Whether the outbox holds the entry `id`, asked without reading it or
    /// any other. A listing would not do: a blinded store learns each name by
    /// reading the object that carries it, so listing the outbox reads every
    /// entry, a range of a share four MiB of sealed bytes.
    async fn outbox_holds(&self, id: &str) -> Result<bool> {
        self.member_exists(&format!("{OUTBOX_PREFIX}{}", segment(id)))
            .await
            .context("ask after an outbox entry — this node may be locked")
    }

    /// The entry under `id`, read alone; `None` when the outbox holds none, as
    /// when it is taken out while this asks.
    async fn outbox_entry(&self, id: &str) -> Result<Option<OutboxEntry>> {
        if !self.outbox_holds(id).await? {
            return Ok(None);
        }
        match self.member_read(&format!("{OUTBOX_PREFIX}{}", segment(id))).await {
            Ok(bytes) => serde_json::from_slice(&bytes).map(Some).context("an outbox entry could not be read"),
            Err(_) if !self.outbox_holds(id).await? => Ok(None),
            Err(e) => Err(e.context("read an outbox entry")),
        }
    }

    /// Take `id` out of the outbox.
    async fn drop_outbox_entry(&self, id: &str) -> Result<()> {
        self.member_delete(&format!("{OUTBOX_PREFIX}{}", segment(id)))
            .await
            .context("take a message out of the outbox")
    }

    /// Keep that a message was signed for.
    async fn keep_signed_for(&self, signed: &SignedFor) -> Result<()> {
        let json = serde_json::to_vec(signed).context("serialize signed-for")?;
        self.member_write(&format!("{SIGNED_FOR_PREFIX}{}", segment(&signed.id)), &json)
            .await
            .context("keep that a message was signed for")
    }

    /// Every message `user_id` sent that was signed for.
    async fn all_signed_for(&self, user_id: &str) -> Result<Vec<SignedFor>> {
        Ok(read_all(self, user_id, SIGNED_FOR_PREFIX).await?.0)
    }
}

#[async_trait::async_trait]
impl<T: MemberStore + ?Sized> Outbox for T {}

/// Every object under `prefix` that can be read, and how many could not.
///
/// **The line said for one that cannot names the person and the error, and no
/// object**: its path carries the entry's id. The error is said by its own
/// words alone, which name nothing of the object: what the store or the
/// decoder said beneath them, the path among it, stays under that context.
async fn read_all<S: MemberStore + ?Sized, T: serde::de::DeserializeOwned>(
    store: &S,
    user_id: &str,
    prefix: &str,
) -> Result<(Vec<T>, usize)> {
    let keys = store.member_list(prefix).await.context("list the outbox — this node may be locked")?;
    let mut out = Vec::new();
    let mut skipped = 0;
    for key in keys.into_iter().filter(|k| !k.ends_with('/')) {
        let read = match store.member_read(&key).await.context("an outbox object could not be read") {
            Ok(bytes) => serde_json::from_slice::<T>(&bytes).context("an outbox object is not one this build reads"),
            Err(e) => Err(e),
        };
        match read {
            Ok(v) => out.push(v),
            Err(e) => {
                skipped += 1;
                tracing::warn!(user_id, error = %e, "an outbox object could not be read; it is skipped");
            }
        }
    }
    Ok((out, skipped))
}

#[cfg(test)]
mod tests {
    use super::*;
    use kotton_crypto::derive_cek;
    use kotton_wire::ipc::SealedDm;
    use kotton_store::runtime::{user::UserStore, UserKeys};
    use tempfile::TempDir;

    fn store(temp: &TempDir) -> UserStore {
        UserStore::create(
            "alice",
            "did:key:zAlice",
            temp.path().to_path_buf(),
            UserKeys::new(Some(derive_cek(&[7u8; 32]))),
            &kotton_store::LocalShelves(kotton_fs::OsFilesystem),
        )
        .unwrap()
    }

    fn entry(id: &str) -> OutboxEntry {
        OutboxEntry {
            id: id.into(),
            to_did: "did:kel:bob".into(),
            record_id: "7".into(),
            sealed: SealedDm { ephemeral_pub: id.into(), nonce: "n".into(), body: "b".into() },
            queued_at: 1,
            attempts: 0,
            next_at: 1,
            carried: false,
            part_of: None,
            channel_did: None,
        }
    }

    /// An entry round-trips under an id carrying `/` and `+`, is replaced in
    /// place, and leaves when dropped; a signed-for fact is kept apart from it
    /// and neither is ever listed as a member.
    #[tokio::test]
    async fn the_outbox_keeps_an_entry_until_it_is_dropped() {
        use kotton_peer::membership::Membership as _;
        let temp = TempDir::new().unwrap();
        let store = store(&temp);
        let id = "ab/c+d==";
        assert!(store.outbox_entries("alice").await.unwrap().entries.is_empty());
        store.keep_outbox_entry(&entry(id)).await.unwrap();
        let mut again = entry(id);
        again.attempts = 3;
        again.carried = true;
        store.keep_outbox_entry(&again).await.unwrap();
        assert_eq!(store.outbox_entries("alice").await.unwrap(), OutboxListing { entries: vec![again.clone()], skipped: 0 });
        assert!(store.outbox_holds(id).await.unwrap());
        assert_eq!(store.outbox_entry(id).await.unwrap(), Some(again.clone()));
        assert!(!store.outbox_holds("not/held").await.unwrap());
        assert_eq!(store.outbox_entry("not/held").await.unwrap(), None);

        let signed = SignedFor { id: id.into(), to_did: "did:kel:bob".into(), record_id: "7".into() };
        store.keep_signed_for(&signed).await.unwrap();
        store.drop_outbox_entry(id).await.unwrap();
        assert!(store.outbox_entries("alice").await.unwrap().entries.is_empty());
        assert!(!store.outbox_holds(id).await.unwrap());
        assert_eq!(store.outbox_entry(id).await.unwrap(), None);
        assert_eq!(store.all_signed_for("alice").await.unwrap(), vec![signed]);
        assert!(store.list_members().await.unwrap().is_empty());
    }

    /// A store that keeps what it is told and lists it, and is not a
    /// `UserStore`: it asks after one object by the trait's default. A read of
    /// a path in its second field fails, with an error naming the path, as a
    /// store's own error does.
    #[derive(Default)]
    struct Kept(std::sync::Mutex<std::collections::BTreeMap<String, Vec<u8>>>, std::sync::Mutex<Vec<String>>);

    #[async_trait::async_trait]
    impl MemberStore for Kept {
        async fn member_write(&self, path: &str, data: &[u8]) -> Result<()> {
            self.0.lock().unwrap().insert(path.to_string(), data.to_vec());
            Ok(())
        }
        async fn member_read(&self, path: &str) -> Result<Vec<u8>> {
            if self.1.lock().unwrap().iter().any(|p| p == path) {
                anyhow::bail!("Failed to read file '{path}'");
            }
            self.0.lock().unwrap().get(path).cloned().ok_or_else(|| anyhow::anyhow!("nothing at {path}"))
        }
        async fn member_delete(&self, path: &str) -> Result<()> {
            self.0.lock().unwrap().remove(path);
            Ok(())
        }
        async fn member_list(&self, prefix: &str) -> Result<Vec<String>> {
            Ok(self.0.lock().unwrap().keys().filter(|k| k.starts_with(prefix)).cloned().collect())
        }
    }

    /// **Asking after one entry, and reading it alone, are outbox verbs over
    /// any member store**, as keeping and dropping one are: over a store that
    /// is not a `UserStore` they answer as they do over a real one.
    #[tokio::test]
    async fn one_entry_is_asked_after_and_read_alone_over_any_member_store() {
        let store = Kept::default();
        let id = "ab/c+d==";
        assert!(!store.outbox_holds(id).await.unwrap());
        assert_eq!(store.outbox_entry(id).await.unwrap(), None);
        store.keep_outbox_entry(&entry(id)).await.unwrap();
        assert!(store.outbox_holds(id).await.unwrap());
        assert_eq!(store.outbox_entry(id).await.unwrap(), Some(entry(id)));
        assert!(!store.outbox_holds("ab/c").await.unwrap());
        store.drop_outbox_entry(id).await.unwrap();
        assert!(!store.outbox_holds(id).await.unwrap());
        assert_eq!(store.outbox_entry(id).await.unwrap(), None);
    }

    /// **An entry the outbox holds and cannot read is an error when read
    /// alone, and stays held**: one whose read fails at the store, and one
    /// whose bytes no build reads. Neither is answered as not held, which
    /// would read as taken out.
    ///
    /// Red when either is answered `None`, or is no longer held after it is
    /// asked for.
    #[tokio::test]
    async fn an_entry_held_that_does_not_read_is_an_error_read_alone_and_stays() {
        let store = Kept::default();
        let (unread, undecoded) = ("ab/c+d==", "ef/g+h==");
        store.keep_outbox_entry(&entry(unread)).await.unwrap();
        store.member_write(&format!("{OUTBOX_PREFIX}{}", segment(undecoded)), b"not an entry").await.unwrap();
        store.1.lock().unwrap().push(format!("{OUTBOX_PREFIX}{}", segment(unread)));
        for id in [unread, undecoded] {
            assert!(store.outbox_entry(id).await.is_err(), "{id}, held and not read, was answered as an entry or as none");
            assert!(store.outbox_holds(id).await.unwrap(), "{id} is no longer held after it was read alone");
        }
    }

    /// Each event logged on this thread while it is the default subscriber:
    /// its level, and each field's name and debug text, `message` among them.
    #[derive(Clone, Default)]
    #[allow(clippy::type_complexity)]
    struct Logged(std::sync::Arc<std::sync::Mutex<Vec<(tracing::Level, std::collections::BTreeMap<String, String>)>>>);

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Logged {
        fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
            struct Fields(std::collections::BTreeMap<String, String>);
            impl tracing::field::Visit for Fields {
                fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                    self.0.insert(field.name().to_string(), format!("{value:?}"));
                }
            }
            let mut fields = Fields(Default::default());
            event.record(&mut fields);
            self.0.lock().unwrap().push((*event.metadata().level(), fields.0));
        }
    }

    /// **The outbox's listing counts each entry it could not read, and the
    /// line it says for one names the person and the error and nothing of the
    /// entry.** Of three entries kept, one cannot be read from the store, whose
    /// error names its path, and one is bytes no build reads: the listing holds
    /// the third and counts two skipped, and each of the two is said at warn
    /// with the fields `user_id` and `error` beside its message, none of whose
    /// words carry either entry's id or the path it is kept under.
    ///
    /// Red at the count when the listing leaves an unreadable entry out
    /// unsaid, and at the fields when the line names the entry's path.
    #[tokio::test]
    async fn the_listing_counts_what_it_could_not_read_and_its_warn_line_names_no_entry() {
        use tracing_subscriber::layer::SubscriberExt as _;
        let store = Kept::default();
        let (unread, undecoded, held) = ("ab/c+d==", "ef/g+h==", "ij/k+l==");
        for id in [unread, held] {
            store.keep_outbox_entry(&entry(id)).await.unwrap();
        }
        store.member_write(&format!("{OUTBOX_PREFIX}{}", segment(undecoded)), b"not an entry").await.unwrap();
        store.1.lock().unwrap().push(format!("{OUTBOX_PREFIX}{}", segment(unread)));

        let logged = Logged::default();
        let listing = {
            let _guard = tracing::subscriber::set_default(tracing_subscriber::registry().with(logged.clone()));
            store.outbox_entries("alice").await.unwrap()
        };
        assert_eq!(listing.entries, vec![entry(held)], "the entry that reads is listed");
        assert_eq!(listing.skipped, 2, "an entry that could not be read was not counted");

        let line = "an outbox object could not be read; it is skipped";
        let said: Vec<_> = logged
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, f)| f.get("message").is_some_and(|m| m == line))
            .cloned()
            .collect();
        assert_eq!(said.len(), 2, "each skipped entry is said once, as \"{line}\": {said:?}");
        for (level, fields) in &said {
            assert_eq!(*level, tracing::Level::WARN);
            assert_eq!(
                fields.keys().map(String::as_str).collect::<Vec<_>>(),
                ["error", "message", "user_id"],
                "the line names nothing but the person and the error"
            );
            assert_eq!(fields["user_id"], "\"alice\"");
            for id in [unread, undecoded] {
                for word in [id.to_string(), segment(id), OUTBOX_PREFIX.to_string()] {
                    assert!(!fields.values().any(|v| v.contains(&word)), "the line carries {word}: {fields:?}");
                }
            }
        }
    }
}
