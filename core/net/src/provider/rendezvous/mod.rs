// SPDX-License-Identifier: AGPL-3.0-or-later
//! What a relay's operator says to it, and the key a device presents at a relay.

pub mod admission;
pub mod error;

pub use admission::{say_as_operator, this_process_began, AdmissionKey, HeldInProcess, OwedReads, OPERATOR_ANSWER_WAIT};
pub use error::RendezvousError;
