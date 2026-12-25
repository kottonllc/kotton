// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kotton records` — the project's records, in a root you are in (RFC-0088, phase one).
//!
//! ```text
//! kotton records import <dir>        [--root R]     # every record file, by name, idempotent
//! kotton records export <dir>        [--root R]     # every row back, byte for byte
//! ```
//!
//! `--root` falls back to `KOTTON_RECORDS_ROOT`. Import and export act as the converter's own
//! principal, under a grant on the record schema, and are refused without it — see
//! [`kotton::records_import`]. No verb here makes a root or that grant.

use std::io;
use std::path::PathBuf;

use clap::Subcommand;
use kotton::{records_export, records_import, KottonClient};

#[derive(Subcommand)]
pub enum RecordsCommand {
    /// Read every record file in a directory into the project's root, inserting or replacing
    /// each by its name. A second import of the same files changes nothing.
    Import {
        /// A directory of record files.
        dir: PathBuf,
        /// The project's root (defaults to KOTTON_RECORDS_ROOT)
        #[arg(long, env = "KOTTON_RECORDS_ROOT")]
        root: String,
        /// Identity to act as (defaults to the active identity / KOTTON_USER)
        #[arg(long, env = "KOTTON_USER")]
        user: String,
    },
    /// Write every row of the project's root back to a directory, one file per record.
    Export {
        /// Where to write the files.
        dir: PathBuf,
        /// The project's root (defaults to KOTTON_RECORDS_ROOT)
        #[arg(long, env = "KOTTON_RECORDS_ROOT")]
        root: String,
        /// Identity to act as (defaults to the active identity / KOTTON_USER)
        #[arg(long, env = "KOTTON_USER")]
        user: String,
    },
}

impl RecordsCommand {
    fn user(&self) -> &str {
        match self {
            RecordsCommand::Import { user, .. }
            | RecordsCommand::Export { user, .. } => user,
        }
    }

    pub async fn execute(self) -> io::Result<()> {
        // Every verb here acts as `--user`, and the daemon answers none of them on a connection
        // that has not authenticated as that person: the cached session, or a credential at
        // the terminal, as `connect_as` orders them.
        let mut client = KottonClient::connect_as(self.user()).await?;
        match self {
            RecordsCommand::Import { dir, root, user } => {
                let report = records_import(&mut client, &user, &root, &dir).await?;
                println!(
                    "✓ {} inserted, {} replaced, {} unchanged",
                    report.inserted, report.replaced, report.unchanged
                );
                Ok(())
            }
            RecordsCommand::Export { dir, root, user } => {
                let written = records_export(&mut client, &user, &root, &dir).await?;
                println!("✓ {written} records written to {}", dir.display());
                Ok(())
            }
        }
    }
}
