//! Windows Recovery Environment (`ReAgent.xml`) and system path defaults.

use std::path::PathBuf;

pub(super) fn default_cbs_log() -> PathBuf {
    crate::utils::cmd::windows_root().join(r"Logs\CBS\CBS.log")
}

pub(super) fn default_reagent_xml() -> PathBuf {
    crate::utils::cmd::windows_root().join(r"System32\Recovery\ReAgent.xml")
}

/// Whether ReAgent.xml says the recovery environment is enabled.
///
/// `reagentc /info` says so too, but only elevated and only in the display
/// language. The file it reads is neither: `<InstallState state="1"/>` means
/// enabled on every Windows, unelevated or not.
pub fn winre_enabled(reagent_xml: &str) -> Option<bool> {
    let tag = &reagent_xml[reagent_xml.find("<InstallState")?..];
    let tag = &tag[..tag.find('>')?];
    let value = tag.split("state=").nth(1)?.trim_start_matches(['"', '\'']);
    match value.chars().next()? {
        '1' => Some(true),
        '0' => Some(false),
        _ => None,
    }
}
