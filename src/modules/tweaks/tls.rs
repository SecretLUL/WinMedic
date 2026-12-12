//! TLS 1.2 client and root certificate auto-update sabotage checks.
//!
//! 1. `HKLM\SOFTWARE\Policies\Microsoft\SystemCertificates\AuthRoot\DisableRootAutoUpdate = 1`:
//!    Prevents Windows from downloading updated root certificates from Windows
//!    Update, causing HTTPS, Store, and signature validation failures over time.
//!    Checked via the domain/Entra-aware policy path.
//! 2. `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.2\Client`:
//!    `Enabled = 0` or `DisabledByDefault = 1` breaks TLS 1.2 connections for
//!    Windows Update, Microsoft services, and modern HTTPS clients.

use super::policies::{PolicyHit, is_on};
use crate::engine::issue::Severity;
use crate::utils::registry::{self, RegKeyValues};

pub(super) const AUTH_ROOT_POLICY_KEY: &str =
    r"HKLM\SOFTWARE\Policies\Microsoft\SystemCertificates\AuthRoot";
pub const POLICY_DISABLE_ROOT_AUTO_UPDATE_ID: &str = "tweak_policy_disable_root_auto_update";

pub(super) const TLS12_CLIENT_KEY: &str =
    r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.2\Client";
pub const TLS12_DISABLED_ID: &str = "tweak_tls12_disabled";

/// Policy hit when automatic root certificate updates are switched off.
pub fn auth_root_policy_hit(auth_root: &[RegKeyValues]) -> Option<PolicyHit> {
    is_on(auth_root, AUTH_ROOT_POLICY_KEY, "DisableRootAutoUpdate").then_some(PolicyHit {
        id: POLICY_DISABLE_ROOT_AUTO_UPDATE_ID,
        title: "Automatic root certificate updates are disabled by policy",
        severity: Severity::Warning,
        description: "A policy (DisableRootAutoUpdate = 1) stops Windows from fetching updated root certificates. Over time, HTTPS websites, Windows Update, Microsoft Store, and signed installers fail with certificate trust errors.",
        values: vec![(AUTH_ROOT_POLICY_KEY, "DisableRootAutoUpdate")],
    })
}

/// Which SCHANNEL values under [`TLS12_CLIENT_KEY`] currently disable TLS 1.2.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tls12DisabledState {
    pub enabled_zero: bool,
    pub disabled_by_default: bool,
}

impl Tls12DisabledState {
    pub fn is_disabled(&self) -> bool {
        self.enabled_zero || self.disabled_by_default
    }

    pub fn evidence_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.enabled_zero {
            lines.push(format!("{TLS12_CLIENT_KEY}\\Enabled = 0"));
        }
        if self.disabled_by_default {
            lines.push(format!("{TLS12_CLIENT_KEY}\\DisabledByDefault = 1"));
        }
        lines
    }
}

/// Inspect `reg query` results for [`TLS12_CLIENT_KEY`].
///
/// TLS 1.2 Client is enabled by default on Windows 10/11 when the key or its
/// values are absent. It is disabled only when `Enabled == 0` or
/// `DisabledByDefault != 0`.
pub fn tls12_client_state(keys: &[RegKeyValues]) -> Tls12DisabledState {
    let enabled_zero =
        registry::find(keys, TLS12_CLIENT_KEY, "Enabled").and_then(|v| v.number()) == Some(0);
    let disabled_by_default = registry::find(keys, TLS12_CLIENT_KEY, "DisabledByDefault")
        .and_then(|v| v.number())
        .is_some_and(|n| n != 0);
    Tls12DisabledState {
        enabled_zero,
        disabled_by_default,
    }
}
