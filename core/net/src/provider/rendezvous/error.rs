// SPDX-License-Identifier: AGPL-3.0-or-later
//! What an operator's request to a relay ends in, when it does not end in the relay's answer.
//!
//! A relay keeps no address for a label and answers none, so a device asks a relay nothing over
//! plain HTTP but an operator's request (`super::admission`); every other ask is made in the
//! relay's channel (`crate::transport::relay_channel`).

/// Errors an operator's request to a relay ends in ([`super::say_as_operator`]).
///
/// What a relay sent is another node's text, and is quoted where it enters
/// this device: this type's `Display` prints a relay's error body
/// through [`kotton_wire::note::quoted_cut`], so every
/// error, sentence and log line that prints one of these errors prints the
/// relay's words as data, once, and to the stated length. The fields hold
/// the text as it came, for a reader that matches on it.
#[derive(Debug, thiserror::Error)]
pub enum RendezvousError {
    /// The relay answered with a status that is not success. `body` is the
    /// relay's own `error` text as it came, or `(no body)` when it sent none
    /// this client could read.
    #[error("HTTP error from rendezvous server: {status} \u{2014} {}", kotton_wire::note::quoted_cut(.body))]
    HttpError { status: u16, body: String },

    #[error("Request error: {0}")]
    Request(#[from] reqwest::Error),

    #[error("Clock error: {0}")]
    Clock(String),

    /// No relay completed its channel at the address, under the relay's key where one is
    /// held, so nothing was said to what answered there.
    #[error("no relay completed its channel there, so nothing was said to it: {0}")]
    NotTheRelay(String),
}

#[cfg(test)]
mod tests {
    use super::RendezvousError;
    use kotton_wire::note::{quoted_cut, MAX_SAID_CHARS};

    /// **Another node's text is quoted where it enters this device**: a
    /// relay's error body is printed by
    /// `RendezvousError`'s `Display` through `quoted_cut`, so an error made of
    /// one, and every sentence and log line that prints that error, holds the
    /// relay's words as data, with no line break and no backtick of its own,
    /// to the stated length, and quoted once. The fields keep the text as it
    /// came.
    #[test]
    fn a_relays_text_is_quoted_where_it_enters_the_error() {
        let forged = "not an operator`\nFORGED-0b7d: admitted";
        let long = "b".repeat(MAX_SAID_CHARS + 3);
        for text in [forged, long.as_str()] {
            let http = RendezvousError::HttpError { status: 403, body: text.to_string() };
            assert_eq!(http.to_string(), format!("HTTP error from rendezvous server: 403 \u{2014} {}", quoted_cut(text)));
            // As a print site says it: once, and nothing of the relay's text
            // as it came.
            let wrapped = RendezvousError::HttpError { status: 403, body: text.to_string() };
            for said in [format!("operator: {http}"), format!("{:#}", anyhow::Error::from(wrapped))] {
                assert!(!said.contains('\n') && !said.contains(text), "{said}");
                assert_eq!(said.matches(&quoted_cut(text)).count(), 1, "{said}");
            }
            let RendezvousError::HttpError { body, .. } = http else { unreachable!() };
            assert_eq!(body, text, "the body is kept as it came");
        }
        let http = RendezvousError::HttpError { status: 500, body: forged.to_string() };
        assert_eq!(
            http.to_string(),
            "HTTP error from rendezvous server: 500 \u{2014} `not an operator\\u{60}\\nFORGED-0b7d: admitted`"
        );
    }

    /// The URL reader's reading of two hosts, pinned.
    #[test]
    fn the_url_reader_reads_these_hosts_as_pinned() {
        for (host, read) in [("0x7f000001", [127, 0, 0, 1]), ("1.2.3.0x4", [1, 2, 3, 4])] {
            let url = url::Url::parse(&format!("http://{host}:7700/")).expect("read");
            assert_eq!(url.host(), Some(url::Host::Ipv4(std::net::Ipv4Addr::from(read))), "{host}");
        }
    }
}
