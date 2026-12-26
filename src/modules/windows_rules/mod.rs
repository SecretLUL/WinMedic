//! Target-agnostic Windows diagnostic rules shared by online [`crate::modules::tweaks`]
//! and offline WinRE [`crate::modules::offline`] checks.
//!
//! Centralizes the pure parsing and evaluation logic for the four shared
//! Windows rule families so quirks and policy semantics are fixed once and
//! never drift between online and offline modes:
//! - [`bcd`] — Boot Configuration Data (`bcdedit /enum`, WMI `BcdStore`, boot traps)
//! - [`winlogon`] — `Winlogon\Userinit` and `Winlogon\Shell` validation & defaults
//! - [`profiles`] — `ProfileList` `.bak` / `TEMP` / `State` temporary-profile detection
//! - [`policies`] — Windows Update, Store, Defender, AuthRoot, tool-lock (including
//!   `DisableRegistryTools = 2`), and AppPrivacy policy rules.
//!
//! ## New Scan & Repair Checklist
//!
//! - **Declarative first:** Model static registry/service checks as [`RegRule`] or
//!   [`ServiceRule`] here before writing bespoke logic; reuse `ps_json` and
//!   `CmdOutput::error_detail()` for command-based probes.
//! - **Freshness boundary:** Put only reboot/reinstall-immutable constants in
//!   `StaticSystemFacts`. Query all mutable Windows state live on every scan
//!   (services, registry, drivers, event logs, disk, network, Windows Update,
//!   BitLocker, Firewall, Defender, power plans). Never cache failures.
//! - **GUI boundary:** Non-GUI code under `src/` must never reference
//!   `crate::gui`, `slint`, or `winmedic_ui_slint` (enforced by `test_guard`);
//!   generated Slint code lives in `crates/winmedic-ui-slint`.

pub mod bcd;
pub mod engine;
pub mod policies;
pub mod profiles;
pub mod winlogon;

pub use engine::{
    MatchedReg, RegCheck, RegCondition, RegFix, RegRoot, RegRule, RegRuleMatch, RuleTarget,
    ServiceRule, ServiceTarget, evaluate_reg_rule, evaluate_reg_rules, evaluate_service_rule,
    fix_reg_rule, fix_service_rule_in_registry,
};

#[cfg(test)]
mod tests;

use std::path::Path;

/// Expand a leading `%SystemRoot%` or `%windir%` prefix using `windows_root`,
/// normalizing slashes to backslashes.
///
/// Leaves paths containing any other `%VAR%` untouched so callers can fail safe
/// instead of guessing ambient user environment variables from an elevated or
/// WinRE session.
pub fn expand_system_root(raw: &str, windows_root: &Path) -> String {
    let trimmed = raw.trim();
    let root = windows_root
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_string();
    for var in ["%SystemRoot%", "%windir%"] {
        if trimmed
            .get(..var.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(var))
        {
            let rest = &trimmed[var.len()..];
            if rest.is_empty() || rest.starts_with(['\\', '/']) {
                return format!("{root}{}", rest.replace('/', "\\"));
            }
        }
    }
    trimmed.to_string()
}
