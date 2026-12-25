// SPDX-License-Identifier: AGPL-3.0-or-later
//! An app that reads what it is told to and says what each read answered.
//!
//! Each launch argument named `read` is a name to read, asked of every directory the app was
//! handed. The report is one JSON object, committed to the first surface as a patch of format
//! `0x00`, so whoever launched the app reads it from the launch's answer:
//!
//! ```json
//! { "directories": 1, "reads": [ { "name": "a.txt", "bytes": [104, 105] },
//!                                { "name": "b.txt", "error": "…" } ] }
//! ```

wit_bindgen::generate!({
    path: "../../../core/wasm/wit/kotton-app.wit",
    world: "app",
});

use kotton::app::files::{preopens, Directory};

struct FilesProbe;

/// What one read answered. `{:?}` writes a list of bytes as JSON does, and a string too where
/// it is plain ASCII, which the names and the host's sentences are.
fn read(directory: &Directory, name: &str) -> String {
    match directory.read(name) {
        Ok(bytes) => format!(r#"{{"name":{name:?},"bytes":{bytes:?}}}"#),
        Err(error) => format!(r#"{{"name":{name:?},"error":{error:?}}}"#),
    }
}

impl Guest for FilesProbe {
    fn on_launch(first_surface: Surface, args: Vec<(String, String)>) -> Result<(), String> {
        let directories = preopens();
        let reads: Vec<String> = args
            .iter()
            .filter(|(key, _)| key == "read")
            .flat_map(|(_, name)| directories.iter().map(move |d| read(d, name)))
            .collect();
        let report = format!(r#"{{"directories":{},"reads":[{}]}}"#, directories.len(), reads.join(","));

        let mut patch = vec![0x00];
        patch.extend_from_slice(report.as_bytes());
        first_surface.commit(&patch)
    }

    fn on_input(_surface: &Surface, _event: InputEvent) {}

    fn on_message(_msg: String) -> Result<(), String> {
        Ok(())
    }

    fn on_surface_error(_reason: String) {}

    fn on_terminate() -> Result<(), String> {
        Ok(())
    }
}

export!(FilesProbe);
