// SPDX-License-Identifier: AGPL-3.0-or-later
//! `platform-store-check`: no crate of this repository can keep a secret in an operating
//! system's store.
//!
//! A person's keys are in their sealed copy and in memory under their unlock, and a device's
//! own are in the device's store, a file of Kotton's (`core/secret`). Neither is in a store the
//! operating system opens for an account, so no crate here has the means to reach one.
//!
//! ## What it reads
//!
//! **The dependencies**, from `cargo metadata --locked` for each workspace that ships
//! ([`crate::license_check::WORKSPACES`]), with no platform filtered out, so the answer is every
//! target's and the same on every host.
//!
//! - A library that exists to reach such a store ([`STORES`]) is refused wherever it is: resolved
//!   for the workspace through anything, or declared by one of its crates, optional or not.
//! - A library that reaches such a store among other things ([`SHARED`]: macOS's Security
//!   framework, and the Windows bindings with their credentials feature on) is refused by who
//!   declares it. TLS asks the operating system which certificate authorities it trusts, and the
//!   crates that ask are [`TRUST_READERS`]; any other package that declares one, a crate of this
//!   repository first, is refused. A feature is read where the dependency asks for it and, in a
//!   crate of this repository, where its own `[features]` table turns it on
//!   (`"windows-sys/Win32_Security_Credentials"`). The generated `workspace-hack`, which repeats what others
//!   asked for and holds no code, is not read for these.
//!
//! **The code**, since a crate can call an operating system's library with no dependency to
//! declare: a file under [`crate::key_reach_check::ROOTS`] that names one of the calls of such a
//! store, or one that makes or opens a key the operating system keeps ([`CALLS`]), outside a
//! comment is refused, except the hardware bindings, [`BINDINGS`], each with the calls it makes. A binding listed that no longer makes one is refused too, so the
//! list only says what is so.
//!
//! What it does not see: a store reached by running another program or over a general message
//! bus; a call spelled by a macro, or named in a string (a `link_name`, or a symbol looked up at
//! run time); a call [`CALLS`] does not list; and a feature another project's package turns on
//! from its own `[features]` table.
//!
//! It fails closed: metadata cargo does not give, or that names no crate of this repository, is a
//! failure and never a pass.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

use serde_json::Value;

/// Libraries whose work is to keep a secret in an operating system's store.
const STORES: &[&str] = &[
    "keyring",
    "keyring-core",
    "secret-service",
    "dbus-secret-service",
    "libsecret",
    "libsecret-sys",
    "oo7",
    "linux-keyutils",
    "keyutils",
    "apple-native-keyring-store",
    "windows-native-keyring-store",
    "linux-keyutils-keyring-store",
    "dbus-secret-service-keyring-store",
    "zbus-secret-service-keyring-store",
    "wincredentials",
    "winreg-keyring",
];

/// Libraries that reach an operating system's store beside other work, with the feature that
/// does where it is one feature of many.
const SHARED: &[(&str, Option<&str>)] = &[
    ("security-framework", None),
    ("security-framework-sys", None),
    ("windows-sys", Some("Win32_Security_Credentials")),
    ("windows", Some("Security_Credentials")),
    ("windows", Some("Win32_Security_Credentials")),
];

/// The packages that may declare one of [`SHARED`]: TLS, and what it reads the trusted
/// certificate authorities through.
const TRUST_READERS: &[&str] = &["rustls-native-certs", "rustls-platform-verifier", "security-framework", "schannel"];

/// The generated crate that repeats the features others asked for.
const HACK: &str = "workspace-hack";

/// Calls of an operating system's secret store, and those that make or open a key it keeps by
/// name, as its own library names them.
const CALLS: &[&str] = &[
    "SecItemAdd",
    "SecItemUpdate",
    "SecItemDelete",
    "SecItemCopyMatching",
    "SecKeychainAddGenericPassword",
    "SecKeychainFindGenericPassword",
    "CredWriteW",
    "CredReadW",
    "CredEnumerateW",
    "CredDeleteW",
    "CryptProtectData",
    "CryptUnprotectData",
    "SYS_add_key",
    "SYS_keyctl",
    "SYS_request_key",
    "secret_password_store_sync",
    "secret_password_lookup_sync",
    "NCryptCreatePersistedKey",
    "NCryptOpenKey",
    "SecKeyCreateRandomKey",
];

/// The hardware bindings: a file, and the calls it makes. Each makes a key the hardware holds
/// and opens it again: the TPM's by its name in Windows' provider, the Secure Enclave's through
/// the same library as macOS's store, where the binding looks up its own key.
const BINDINGS: &[(&str, &[&str])] = &[
    ("core/secret/src/provider/tpm_binding.rs", &["NCryptCreatePersistedKey", "NCryptOpenKey"]),
    ("core/secret/src/provider/secure_enclave_binding.rs", &["SecItemCopyMatching", "SecKeyCreateRandomKey"]),
];

/// Everything refused in one workspace's metadata, or why nothing was read.
fn dependencies_refused(metadata: &Value) -> Result<BTreeSet<String>, String> {
    let packages = metadata["packages"].as_array().ok_or("the metadata lists no packages")?;
    let mut refused = BTreeSet::new();
    let mut ours = 0;
    for package in packages {
        let name = package["name"].as_str().ok_or("a package has no name")?;
        let is_ours = package["source"].is_null();
        ours += usize::from(is_ours);
        if STORES.contains(&name) {
            refused.insert(format!("{name} is among the workspace's dependencies"));
        }
        for dependency in package["dependencies"].as_array().ok_or_else(|| format!("{name} lists no dependencies"))? {
            // The package's own name, whatever the manifest renames it to.
            let on = dependency["name"].as_str().ok_or_else(|| format!("a dependency of {name} has no name"))?;
            let mut with: Vec<&str> = dependency["features"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
            if is_ours {
                // `name = ["<dependency>/<feature>"]`, the dependency as the manifest calls it.
                let called = dependency["rename"].as_str().unwrap_or(on);
                let table = package["features"].as_object().into_iter().flat_map(|table| table.values());
                let turned_on = table.filter_map(Value::as_array).flatten().filter_map(Value::as_str);
                with.extend(turned_on.filter_map(|asked| {
                    let (dependency, feature) = asked.split_once('/')?;
                    (dependency.trim_end_matches('?') == called).then_some(feature)
                }));
            }
            if is_ours && STORES.contains(&on) {
                refused.insert(format!("{name} depends on {on}"));
            }
            let shared = SHARED.iter().any(|(library, feature)| *library == on && feature.is_none_or(|f| with.contains(&f)));
            if shared && name != HACK && !TRUST_READERS.contains(&name) {
                refused.insert(format!("{name} depends on {on}, which only what reads the certificate authorities may"));
            }
        }
    }
    if ours == 0 {
        return Err("the metadata names no crate of this repository".into());
    }
    Ok(refused)
}

/// Everything refused in one file's code, by its path from the root.
fn calls_refused(path: &str, text: &str) -> Vec<String> {
    let code = crate::user_database_check::code_only(text);
    let named: BTreeSet<&str> = code
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter_map(|word| CALLS.iter().copied().find(|call| *call == word))
        .collect();
    let its_own = BINDINGS.iter().find(|(file, _)| *file == path).map_or(&[][..], |(_, calls)| calls);
    let past = named.iter().filter(|call| !its_own.contains(call)).map(|call| format!("{path} names {call}"));
    let gone = its_own
        .iter()
        .filter(|call| !named.contains(*call))
        .map(|call| format!("{path} is listed for {call} and does not name it: take it off BINDINGS"));
    past.chain(gone).collect()
}

fn metadata(root: &Path, workspace: &str) -> Result<Value, String> {
    let out = Command::new("cargo")
        .args(["metadata", "--format-version", "1", "--locked", "--all-features", "--manifest-path"])
        .arg(root.join(workspace).join("Cargo.toml"))
        .current_dir(root)
        .output()
        .map_err(|e| format!("could not start cargo: {e}"))?;
    if !out.status.success() {
        return Err(format!("`cargo metadata` for {workspace} failed:\n{}", String::from_utf8_lossy(&out.stderr).trim_end()));
    }
    serde_json::from_slice(&out.stdout).map_err(|e| format!("`cargo metadata` for {workspace} does not read: {e}"))
}

fn rust_files(dir: &Path, into: &mut Vec<std::path::PathBuf>) -> Result<(), String> {
    for entry in std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let path = entry.map_err(|e| format!("{}: {e}", dir.display()))?.path();
        if path.is_dir() {
            rust_files(&path, into)?;
        } else if path.extension().is_some_and(|x| x == "rs") {
            into.push(path);
        }
    }
    Ok(())
}

fn checked(root: &Path) -> Result<BTreeSet<String>, String> {
    let mut refused = BTreeSet::new();
    for workspace in crate::license_check::WORKSPACES {
        refused.extend(dependencies_refused(&metadata(root, workspace)?)?);
    }
    let mut files = Vec::new();
    for tree in crate::key_reach_check::ROOTS.iter().filter(|tree| root.join(tree).is_dir()) {
        rust_files(&root.join(tree), &mut files)?;
    }
    for (file, _) in BINDINGS {
        if !files.contains(&root.join(file)) {
            refused.insert(format!("{file} is listed as a hardware binding and is not in the tree"));
        }
    }
    for file in &files {
        let text = std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
        let path = file.strip_prefix(root).unwrap_or(file).to_string_lossy().replace('\\', "/");
        refused.extend(calls_refused(&path, &text));
    }
    Ok(refused)
}

pub fn run() {
    match checked(Path::new(".")) {
        Err(why) => {
            eprintln!("platform-store-check: nothing was measured: {why}");
            std::process::exit(1);
        }
        Ok(refused) if refused.is_empty() => println!(
            "platform-store-check: OK: no crate here reaches an operating system's secret store, on any target; \
             {} read the certificate authorities, and the hardware bindings are {}.",
            TRUST_READERS.join(", "),
            BINDINGS.iter().map(|(file, _)| *file).collect::<Vec<_>>().join(", ")
        ),
        Ok(refused) => {
            for line in &refused {
                eprintln!("platform-store-check: {line}");
            }
            eprintln!(
                "platform-store-check: Kotton keeps no secret in an operating system's store. A person's keys are in their \
                 sealed copy and in memory, and a device's own in the device's store: use core/secret."
            );
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn package(name: &str, ours: bool, dependencies: Value) -> Value {
        json!({ "name": name, "source": if ours { Value::Null } else { json!("registry+x") }, "dependencies": dependencies })
    }

    /// A dependency on `on` as cargo lists one for a single target, renamed and optional.
    fn on(name: &str, features: &[&str]) -> Value {
        json!({ "name": name, "rename": "other", "optional": true, "target": "cfg(windows)", "features": features })
    }

    fn refused(packages: Vec<Value>) -> Vec<String> {
        dependencies_refused(&json!({ "packages": packages })).unwrap().into_iter().collect()
    }

    /// **Each library that is such a store is refused**, declared by a crate here for one target,
    /// renamed and optional, or resolved through another's.
    #[test]
    fn a_platform_store_library_is_refused_however_it_is_reached() {
        for store in STORES {
            let said = refused(vec![package("kotton-secret", true, json!([on(store, &[])]))]);
            assert_eq!(said, [format!("kotton-secret depends on {store}")]);
            let said = refused(vec![package("kotton-secret", true, json!([])), package(store, false, json!([]))]);
            assert_eq!(said, [format!("{store} is among the workspace's dependencies")]);
        }
    }

    /// **A library that is a store among other things is told apart by who declares it**: TLS's
    /// readers may, a crate here may not, and neither may another package.
    #[test]
    fn a_shared_library_is_refused_to_all_but_what_reads_the_certificate_authorities() {
        for (library, feature) in SHARED {
            let with: Vec<&str> = feature.iter().copied().collect();
            for reader in TRUST_READERS {
                let tree = vec![package("kotton", true, json!([])), package(reader, false, json!([on(library, &with)]))];
                assert_eq!(refused(tree), Vec::<String>::new(), "{reader} on {library}");
            }
            for (other, ours) in [("kotton-secret", true), ("some-crate", false)] {
                let tree = vec![package("kotton", true, json!([])), package(other, ours, json!([on(library, &with)]))];
                assert_eq!(refused(tree).len(), 1, "{other} on {library}");
            }
        }
        // The Windows bindings without that feature are no store.
        let plain = vec![package("kotton-ipc", true, json!([on("windows-sys", &["Win32_Security"])]))];
        assert_eq!(refused(plain), Vec::<String>::new());
    }

    /// **A feature turned on from a crate's own `[features]` table is read as if its dependency
    /// line asked for it**, under the name the manifest calls the dependency by, weak or not;
    /// another dependency's feature of that name, and another feature, are not.
    #[test]
    fn a_credentials_feature_turned_on_from_the_features_table_is_refused() {
        let said = |dependency: Value, asked: &str| {
            let mut ours = package("kotton-secret", true, json!([dependency]));
            ours["features"] = json!({ "default": [], "keep": ["dep:other", asked] });
            refused(vec![ours])
        };
        let renamed = || on("windows-sys", &["Win32_Security"]);
        let plain = || json!({ "name": "windows-sys", "rename": null, "features": [] });
        for (dependency, asked) in [
            (plain(), "windows-sys/Win32_Security_Credentials"),
            (plain(), "windows-sys?/Win32_Security_Credentials"),
            (renamed(), "other/Win32_Security_Credentials"),
        ] {
            let found = said(dependency, asked);
            assert_eq!(found.len(), 1, "{asked}: {found:?}");
            assert!(found[0].starts_with("kotton-secret depends on windows-sys"), "{found:?}");
        }
        for (dependency, asked) in [
            (plain(), "windows-sys/Win32_Security"),
            (plain(), "other/Win32_Security_Credentials"),
            (renamed(), "windows-sys/Win32_Security_Credentials"),
        ] {
            assert_eq!(said(dependency, asked), Vec::<String>::new(), "{asked}");
        }
    }

    /// Metadata that names no package, or none of this repository's, measures nothing.
    #[test]
    fn metadata_with_nothing_of_ours_measures_nothing() {
        assert!(dependencies_refused(&json!({})).is_err());
        assert!(dependencies_refused(&json!({ "packages": [] })).is_err());
        assert!(dependencies_refused(&json!({ "packages": [package("serde", false, json!([]))] })).is_err());
    }

    /// **A call with no dependency behind it is refused outside the hardware bindings**, a
    /// comment that names one is not, and a binding is held to the calls it is listed for.
    #[test]
    fn a_stores_call_is_refused_outside_the_hardware_bindings() {
        let path = "core/device/src/lib.rs";
        for call in CALLS {
            assert_eq!(calls_refused(path, &format!("fn f() {{ unsafe {{ {call}(p) }} }}\n")), [format!("{path} names {call}")]);
            assert_eq!(calls_refused(path, &format!("// {call}\nfn f() {{}}\n")), Vec::<String>::new());
        }
        for (file, calls) in BINDINGS {
            let its_own = calls.iter().map(|call| format!("{call}(p);")).collect::<String>();
            assert_eq!(calls_refused(file, &format!("fn f() {{ {its_own} }}")), Vec::<String>::new());
            assert_eq!(calls_refused(file, &format!("fn f() {{ {its_own} CredWriteW(p); }}")), [format!("{file} names CredWriteW")]);
            assert_eq!(calls_refused(file, "fn f() {}").len(), calls.len(), "a listed call no longer made is said");
        }
    }

    /// The tree as it is, read whole.
    #[test]
    fn the_tree_reaches_no_platform_store() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        assert_eq!(checked(root), Ok(BTreeSet::new()));
    }
}
