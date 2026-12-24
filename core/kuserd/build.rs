// SPDX-License-Identifier: AGPL-3.0-or-later
//! **Windows version metadata** (ProductName / CompanyName / FileDescription) so the OS
//! firewall dialog, Task Manager and file properties identify this binary as Kotton rather
//! than a bare path. No-op off Windows. Never fails the build: if no resource compiler is
//! available the metadata is simply dropped (emitted as a cargo warning), so the .exe still
//! builds unsigned-but-named.

fn main() {
    #[cfg(windows)]
    {
        let mut res = winresource::WindowsResource::new();
        res.set("ProductName", "Kotton");
        res.set("CompanyName", "Kotton LLC");
        res.set("FileDescription", "Kotton User Daemon");
        res.set("LegalCopyright", "\u{a9} Kotton LLC");
        if let Err(e) = res.compile() {
            println!("cargo::warning=Kotton version resource skipped: {e}");
        }
    }
}
