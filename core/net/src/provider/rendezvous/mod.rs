// SPDX-License-Identifier: AGPL-3.0-or-later
//! A relay's operator's requests, and the key a device presents at a relay.

pub mod admission;
pub mod error;

pub use admission::{say_as_operator, AdmissionKey};
pub use error::RendezvousError;
