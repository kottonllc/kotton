// SPDX-License-Identifier: AGPL-3.0-or-later
//! Embeds Windows version metadata so the OS firewall dialog / Task Manager name
//! the `kotton` / `kctl` binaries "Kotton" rather than a bare path. No-op off
//! Windows; never fails the build (a missing resource compiler only drops the
//! metadata, logged as a warning). Also gives the binaries' main thread on Windows
//! the stack Linux gives it.

fn main() {
    // The main thread's stack: a megabyte by default on Windows, eight on Linux. The
    // command tree clap derives for `kotton` is built in one frame on it, which an
    // unoptimised build makes nearly a megabyte by itself, so the binaries ask Windows
    // for the eight Linux gives.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        match std::env::var("CARGO_CFG_TARGET_ENV").as_deref() {
            Ok("msvc") => println!("cargo:rustc-link-arg-bins=/STACK:8388608"),
            Ok("gnu") => println!("cargo:rustc-link-arg-bins=-Wl,--stack,8388608"),
            _ => {}
        }
    }
    #[cfg(windows)]
    {
        let mut res = winresource::WindowsResource::new();
        res.set("ProductName", "Kotton");
        res.set("CompanyName", "Kotton LLC");
        res.set("FileDescription", "Kotton CLI");
        res.set("LegalCopyright", "\u{a9} Kotton LLC");
        if let Err(e) = res.compile() {
            println!("cargo:warning=Kotton version resource skipped: {e}");
        }
    }
}
