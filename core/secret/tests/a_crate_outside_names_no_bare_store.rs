// SPDX-License-Identifier: AGPL-3.0-or-later
//! A crate outside this one, built as a shipped one is, reaches a store through a door that
//! names whose it is, and cannot name a bare store or the maker of custody over one.
//!
//! Every test build here turns `test-support` on for the whole tree, so no case compiled with it
//! can hold this: the crate asked is a workspace of its own, made in the case's directory, that
//! depends on `kotton-secret` as it ships.

use std::path::Path;
use std::process::Command;

/// `cargo check` of a crate at `dir` whose whole source is `source`: whether it builds, and
/// what the compiler said.
fn checked(dir: &Path, source: &str) -> (bool, String) {
    let secret = env!("CARGO_MANIFEST_DIR").replace('\\', "/");
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(
        dir.join("Cargo.toml"),
        format!(
            "[package]\nname = \"outside\"\nversion = \"0.0.0\"\nedition = \"2021\"\n\n[workspace]\n\n\
             [dependencies]\nkotton-secret = {{ path = \"{secret}\" }}\n"
        ),
    )
    .unwrap();
    std::fs::copy(Path::new(&secret).join("../../Cargo.lock"), dir.join("Cargo.lock")).unwrap();
    std::fs::write(dir.join("src").join("lib.rs"), source).unwrap();
    let out = Command::new(env!("CARGO"))
        .args(["check", "--offline", "--message-format", "short"])
        .current_dir(dir)
        // Its own, so it does not wait for the build that runs this case.
        .env("CARGO_TARGET_DIR", dir.join("out"))
        .env_remove("RUSTFLAGS")
        .output()
        .expect("cargo runs");
    (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
}

#[test]
fn a_crate_outside_names_no_bare_store() {
    let dir = tempfile::tempdir().unwrap();
    // The premise: such a crate builds, and has its door.
    let (built, said) = checked(
        dir.path(),
        "pub fn door(base: &std::path::Path) { let _ = kotton_secret::custody_on_a_persons_device(base); }\n",
    );
    assert!(built, "{said}");

    let bare = ["DeviceStore", "FileSecrets", "MemorySecrets", "custody_for_a_case"];
    let named: String = bare.iter().map(|name| format!("pub use kotton_secret::{name};\n")).collect();
    let (built, said) = checked(dir.path(), &named);
    assert!(!built, "a bare store is named outside its crate");
    for (line, name) in bare.iter().enumerate() {
        assert!(
            said.contains(&format!("lib.rs:{}:", line + 1)) && said.contains(&format!("kotton_secret::{name}")),
            "{name} is named outside its crate: {said}"
        );
    }

    // Custody's own maker is there and is not for another crate.
    let (built, said) = checked(dir.path(), "pub fn over() { let _ = kotton_secret::SealedCustody::over; }\n");
    assert!(!built && said.contains("E0624"), "custody is made over a bare store outside its crate: {said}");
}
