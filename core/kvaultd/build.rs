// SPDX-License-Identifier: AGPL-3.0-or-later
//! `KOTTON_NO_SYSTEMD_PARSER` at build time: the one source is `infra/relay/tests/common/systemd_parser_cfg.rs`, which says what it does.
//! And, on Windows, the version resource `ksyncd` has too, by which the firewall's window and Task
//! Manager name this program. A missing resource compiler drops the resource and not the build.
macro_rules! shared { () => { "../../infra/relay/tests/common/systemd_parser_cfg.rs" } }
include!(shared!());
fn main() {
    declare_systemd_parser_cfg(shared!());
    #[cfg(windows)]
    {
        let mut res = winresource::WindowsResource::new();
        res.set("ProductName", "Kotton");
        res.set("CompanyName", "Kotton LLC");
        res.set("FileDescription", "Kotton Host");
        res.set("LegalCopyright", "\u{a9} Kotton LLC");
        if let Err(e) = res.compile() {
            println!("cargo:warning=Kotton version resource skipped: {e}");
        }
    }
}
