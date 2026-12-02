// SPDX-License-Identifier: AGPL-3.0-or-later
//! What an operator's ask to a relay ends in, when it does not end in one of the relay's answers to
//! an operator (`kotton_wire::relay::OperatorAnswer`).
//!
//! Every ask a device makes of a relay is made in the relay's channel
//! (`crate::transport::relay_channel`), an operator's among them (`super::admission`); no route
//! of a relay is asked over plain HTTP, and no error here carries a relay's text.

/// What an operator's ask to a relay ends in, other than an answer to an operator
/// ([`super::say_as_operator`]).
#[derive(Debug, thiserror::Error)]
pub enum RendezvousError {
    /// No relay completed its channel at the address under the relay's key the device holds, so
    /// nothing was said to what answered there.
    #[error("no relay completed its channel there under the key held for it, so nothing was said to it: {0}")]
    NotTheRelay(String),

    /// Not admitted, under the relay's key: the relay's own word. It does not say which of the
    /// two it means: the key is not one of its operators, or the relay is of a build before an
    /// operator's ask and does not know it.
    #[error(
        "the relay did not admit the request, by its own word: either this key is not one of its \
         operators, or the relay is of a build before an operator's ask and does not know it; it \
         does not say which"
    )]
    NotAdmitted,

    /// The relay's channel completed under its key and ended with no answer to the ask. Of a set,
    /// it may have been kept.
    #[error("the relay did not answer{}", if *.set { "; the set may have been kept" } else { "" })]
    NoAnswer {
        /// Whether what went unanswered was a set.
        set: bool,
    },

    /// A set not said: that a read is owed at the relay before the next set, which is marked
    /// before every set is said, could not be kept.
    #[error("nothing was said to the relay: the mark that its rule is read before the next set could not be kept")]
    NotRecorded,
}

#[cfg(test)]
mod tests {
    /// The URL reader's reading of two hosts, pinned.
    #[test]
    fn the_url_reader_reads_these_hosts_as_pinned() {
        for (host, read) in [("0x7f000001", [127, 0, 0, 1]), ("1.2.3.0x4", [1, 2, 3, 4])] {
            let url = url::Url::parse(&format!("http://{host}:7700/")).expect("read");
            assert_eq!(url.host(), Some(url::Host::Ipv4(std::net::Ipv4Addr::from(read))), "{host}");
        }
    }
}
