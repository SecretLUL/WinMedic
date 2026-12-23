//! Windows Defender Firewall profile & outbound lockout diagnostics.
//!
//! 1. **Disabled profiles (`tweak_firewall_profiles_disabled`):**
//!    Flags disabled Windows Defender Firewall profiles (Domain, Private, Public)
//!    *only* when Windows Security Center (`root\SecurityCenter2`
//!    `FirewallProduct`) reports NO active third-party firewall (decoded cleanly
//!    from the language-neutral `productState` bitmask). If `SecurityCenter2`
//!    cannot be queried while profiles are disabled, the check records an
//!    `Unchecked` note and fails safe instead of raising a false positive.
//! 2. **Outbound lockout (`tweak_firewall_block_all_outbound`):**
//!    Flags enabled Windows Defender Firewall profiles with
//!    `DefaultOutboundAction = Block` (commonly left behind by a crashed or
//!    uninstalled VPN killswitch), blocking all outbound network traffic.
//!
//! Both repairs are opt-in (`RiskScore::High`, starting unticked,
//! `RepairPhase::PoliciesAndServices`), back up `FirewallPolicy` when
//! `auto_backup_registry` is enabled, respect `auto_restart_services`, and
//! perform read-back verification after every mutation.

use crate::engine::issue::{Issue, RepairBenefit, RepairPhase, RiskScore, Severity};
use crate::modules::{ModuleConfig, Unchecked};
use crate::utils::cmd::CommandRunner;
use crate::utils::registry::{self, BackupSpec, RegKeyValues, RegView, SafeRegistry};
use crate::utils::service::{self, SERVICE_DISABLED, SERVICE_RUNNING, SERVICE_START_PENDING};
use serde::Deserialize;
use std::time::Duration;

pub const FIREWALL_PROFILES_DISABLED_ID: &str = "tweak_firewall_profiles_disabled";
pub const FIREWALL_BLOCK_OUTBOUND_ID: &str = "tweak_firewall_block_all_outbound";

pub const FIREWALL_NOT_CHECKED: &str =
    "Windows Defender Firewall profiles were not checked: firewall state could not be read.";
pub const FIREWALL_SECURITY_CENTER_NOT_CHECKED: &str = "Disabled Windows Defender Firewall profiles were not judged: Windows Security did not say whether a third-party firewall is active.";

/// Registry root where Windows Defender Firewall stores persistent profile settings.
pub const FIREWALL_POLICY_KEY: &str =
    r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy";

const DOMAIN_PROFILE_KEY: &str =
    r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile";
const PRIVATE_PROFILE_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile";
const PUBLIC_PROFILE_KEY: &str =
    r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile";

/// Windows Defender's known `SecurityCenter2` GUID (excluded if it ever appears
/// in `FirewallProduct`).
const DEFENDER_GUID: &str = "{D68DDC3A-831F-4fae-9E44-DA132C1ACF46}";

/// Language-neutral PowerShell query reading Windows Defender Firewall profiles
/// (`Get-NetFirewallProfile`), active network categories (`Get-NetConnectionProfile`),
/// and registered third-party firewalls (`root\SecurityCenter2` `FirewallProduct`).
pub const FIREWALL_STATUS_SCRIPT: &str = r#"$fwOk = $false; $fwProfiles = @(); $activeCats = @(); $scOk = $false; $scProducts = @()
try {
  $fwProfiles = @(Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object {
    [PSCustomObject]@{
      name = [string]$_.Name
      enabled = [string]$_.Enabled
      default_inbound = [string]$_.DefaultInboundAction
      default_outbound = [string]$_.DefaultOutboundAction
    }
  })
  $fwOk = $true
} catch {}
try {
  $activeCats = @(Get-NetConnectionProfile -ErrorAction Stop | ForEach-Object { [string]$_.NetworkCategory })
} catch {}
try {
  $scProducts = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName FirewallProduct -ErrorAction Stop | ForEach-Object {
    [PSCustomObject]@{
      state = [uint32]$_.productState
      guid = [string]$_.instanceGuid
      name = [string]$_.displayName
    }
  })
  $scOk = $true
} catch {}
[PSCustomObject]@{
  fw_ok = $fwOk
  profiles = $fwProfiles
  active_categories = $activeCats
  sc_ok = $scOk
  products = $scProducts
} | ConvertTo-Json -Depth 4 -Compress"#;

/// The three Windows Defender Firewall profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallProfileName {
    Domain,
    Private,
    Public,
}

impl FirewallProfileName {
    /// Canonical PowerShell / `Set-NetFirewallProfile -Name` literal.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Domain => "Domain",
            Self::Private => "Private",
            Self::Public => "Public",
        }
    }

    /// Persistent registry subkey storing this profile's settings (without
    /// exporting unrelated `FirewallRules` / `RestrictedServices` keys).
    pub fn registry_key(self) -> &'static str {
        match self {
            Self::Domain => DOMAIN_PROFILE_KEY,
            Self::Private => PRIVATE_PROFILE_KEY,
            Self::Public => PUBLIC_PROFILE_KEY,
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "domain" | "domainauthenticated" => Some(Self::Domain),
            "private" | "standard" => Some(Self::Private),
            "public" => Some(Self::Public),
            _ => None,
        }
    }
}

/// Language-neutral outbound default action of a Windows Firewall profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboundAction {
    Allow,
    Block,
    NotConfigured,
    Unknown,
}

impl OutboundAction {
    fn from_net_firewall_value(raw: &serde_json::Value) -> Self {
        match raw {
            serde_json::Value::Number(n) => match n.as_u64() {
                Some(0) => Self::NotConfigured,
                Some(2) => Self::Allow,
                Some(4) => Self::Block,
                _ => Self::Unknown,
            },
            serde_json::Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
                "allow" | "2" => Self::Allow,
                "block" | "4" => Self::Block,
                "notconfigured" | "not configured" | "0" => Self::NotConfigured,
                _ => Self::Unknown,
            },
            _ => Self::Unknown,
        }
    }
}

/// Decoded state of one Windows Defender Firewall profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirewallProfileState {
    pub profile: FirewallProfileName,
    /// `Some(true)` enabled, `Some(false)` disabled, `None` not configured / unknown.
    pub enabled: Option<bool>,
    pub default_outbound: OutboundAction,
}

/// Decoded `WSC_SECURITY_PRODUCT_STATE` from bits 12..=15 of `productState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityCenterProductState {
    Off,
    On,
    Snoozed,
    Expired,
    Unknown(u8),
}

/// Decode bits 12..=15 (`(productState >> 12) & 0xF`) of a Windows
/// `root\SecurityCenter2` `productState` bitmask.
///
/// Matches the Microsoft Security Center bit layout (language-neutral):
/// - `0x0` -> Off (`0x040000`, `0x040010`)
/// - `0x1` -> On / active (`0x041000`, `0x041010`, `0x061000`)
/// - `0x2` -> Snoozed (`0x042000`)
/// - `0x3` -> Expired (`0x043000`)
pub fn decode_product_state(product_state: u32) -> SecurityCenterProductState {
    match ((product_state >> 12) & 0xF) as u8 {
        0x0 => SecurityCenterProductState::Off,
        0x1 => SecurityCenterProductState::On,
        0x2 => SecurityCenterProductState::Snoozed,
        0x3 => SecurityCenterProductState::Expired,
        other => SecurityCenterProductState::Unknown(other),
    }
}

/// One `root\SecurityCenter2` `FirewallProduct` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityCenterFirewall {
    pub name: String,
    pub guid: String,
    pub product_state: u32,
}

/// Combined firewall & Security Center snapshot used for scanning and read-back.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FirewallSnapshot {
    pub profiles: Vec<FirewallProfileState>,
    pub active_profiles: Vec<FirewallProfileName>,
    pub security_center_ok: bool,
    pub third_party_firewalls: Vec<SecurityCenterFirewall>,
}

/// Intermediate result of [`parse_firewall_status_json`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FirewallQueryParsed {
    pub fw_ok: bool,
    pub profiles: Vec<FirewallProfileState>,
    pub active_profiles: Vec<FirewallProfileName>,
    pub sc_ok: bool,
    pub products: Vec<SecurityCenterFirewall>,
}

#[derive(Debug, Deserialize)]
struct RawFirewallQuery {
    #[serde(default)]
    fw_ok: bool,
    #[serde(default)]
    profiles: serde_json::Value,
    #[serde(default)]
    active_categories: serde_json::Value,
    #[serde(default)]
    sc_ok: bool,
    #[serde(default)]
    products: serde_json::Value,
}

fn json_objects(val: &serde_json::Value) -> Vec<&serde_json::Map<String, serde_json::Value>> {
    match val {
        serde_json::Value::Array(items) => items.iter().filter_map(|v| v.as_object()).collect(),
        serde_json::Value::Object(map) => vec![map],
        _ => Vec::new(),
    }
}

fn json_strings(val: &serde_json::Value) -> Vec<String> {
    match val {
        serde_json::Value::Array(items) => items
            .iter()
            .filter_map(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        serde_json::Value::String(s) if !s.trim().is_empty() => vec![s.trim().to_string()],
        _ => Vec::new(),
    }
}

fn parse_enabled_value(val: &serde_json::Value) -> Option<bool> {
    match val {
        serde_json::Value::Bool(b) => Some(*b),
        serde_json::Value::Number(n) => match n.as_u64() {
            Some(0) => Some(false),
            Some(1) => Some(true),
            _ => None,
        },
        serde_json::Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" => Some(true),
            "false" | "0" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

fn parse_u32_value(val: &serde_json::Value) -> Option<u32> {
    match val {
        serde_json::Value::Number(n) => n.as_u64().and_then(|v| u32::try_from(v).ok()),
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            if let Some(hex) = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
            {
                u32::from_str_radix(hex, 16).ok()
            } else {
                trimmed.parse::<u32>().ok()
            }
        }
        _ => None,
    }
}

/// Parse the JSON emitted by [`FIREWALL_STATUS_SCRIPT`].
pub fn parse_firewall_status_json(stdout: &str) -> Result<FirewallQueryParsed, String> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Err("Firewall status query returned empty output".to_string());
    }
    let raw: RawFirewallQuery = serde_json::from_str(trimmed)
        .map_err(|e| format!("Could not parse firewall status JSON: {e}"))?;

    let mut profiles = Vec::new();
    for obj in json_objects(&raw.profiles) {
        let Some(name) = obj
            .get("name")
            .and_then(|v| v.as_str())
            .and_then(FirewallProfileName::parse)
        else {
            continue;
        };
        let enabled = obj.get("enabled").and_then(parse_enabled_value);
        let default_outbound = obj
            .get("default_outbound")
            .map(OutboundAction::from_net_firewall_value)
            .unwrap_or(OutboundAction::Unknown);
        if !profiles
            .iter()
            .any(|p: &FirewallProfileState| p.profile == name)
        {
            profiles.push(FirewallProfileState {
                profile: name,
                enabled,
                default_outbound,
            });
        }
    }
    profiles.sort_by_key(|p| p.profile);

    let mut active_profiles = Vec::new();
    for cat in json_strings(&raw.active_categories) {
        if let Some(profile) = FirewallProfileName::parse(&cat)
            && !active_profiles.contains(&profile)
        {
            active_profiles.push(profile);
        }
    }
    active_profiles.sort();

    let mut products = Vec::new();
    for obj in json_objects(&raw.products) {
        let Some(product_state) = obj.get("state").and_then(parse_u32_value) else {
            continue;
        };
        let guid = obj
            .get("guid")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .trim()
            .to_string();
        let name = obj
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .trim()
            .to_string();
        products.push(SecurityCenterFirewall {
            name,
            guid,
            product_state,
        });
    }

    Ok(FirewallQueryParsed {
        fw_ok: raw.fw_ok,
        profiles,
        active_profiles,
        sc_ok: raw.sc_ok,
        products,
    })
}

/// Fallback parser for `reg query HKLM\...\FirewallPolicy /s`.
///
/// In the Windows registry `FirewallPolicy` keys:
/// - `EnableFirewall`: `0` = disabled, `1` (or absent) = enabled
/// - `DefaultOutboundAction`: `0` (or absent) = Allow, `1` = Block
pub fn parse_firewall_policy_registry(keys: &[RegKeyValues]) -> Vec<FirewallProfileState> {
    let mapping = [
        (FirewallProfileName::Domain, DOMAIN_PROFILE_KEY),
        (FirewallProfileName::Private, PRIVATE_PROFILE_KEY),
        (FirewallProfileName::Public, PUBLIC_PROFILE_KEY),
    ];
    let mut profiles = Vec::new();
    for (profile, key_path) in mapping {
        let expanded = registry::expand_hive(key_path);
        let Some(entry) = keys
            .iter()
            .find(|k| registry::expand_hive(&k.key).eq_ignore_ascii_case(&expanded))
        else {
            continue;
        };
        let enabled = match entry.value("EnableFirewall").and_then(|v| v.number()) {
            Some(0) => Some(false),
            Some(1) => Some(true),
            Some(_) => None,
            // Absent EnableFirewall in an existing profile key defaults to enabled on Windows.
            None => Some(true),
        };
        let default_outbound = match entry
            .value("DefaultOutboundAction")
            .and_then(|v| v.number())
        {
            Some(1) => OutboundAction::Block,
            Some(0) | None => OutboundAction::Allow,
            Some(_) => OutboundAction::Unknown,
        };
        profiles.push(FirewallProfileState {
            profile,
            enabled,
            default_outbound,
        });
    }
    profiles
}

fn is_builtin_windows_firewall(product: &SecurityCenterFirewall) -> bool {
    if product.guid.eq_ignore_ascii_case(DEFENDER_GUID) {
        return true;
    }
    matches!(
        product.name.trim().to_ascii_lowercase().as_str(),
        "windows defender firewall" | "windows firewall"
    )
}

/// Active third-party firewalls registered in `root\SecurityCenter2`.
pub fn active_third_party_firewalls(products: &[SecurityCenterFirewall]) -> Vec<String> {
    let mut active = Vec::new();
    for product in products {
        if decode_product_state(product.product_state) != SecurityCenterProductState::On {
            continue;
        }
        if is_builtin_windows_firewall(product) {
            continue;
        }
        let label = if !product.name.is_empty() {
            product.name.clone()
        } else if !product.guid.is_empty() {
            product.guid.clone()
        } else {
            format!(
                "Third-party firewall (state 0x{:06x})",
                product.product_state
            )
        };
        if !active
            .iter()
            .any(|existing: &String| existing.eq_ignore_ascii_case(&label))
        {
            active.push(label);
        }
    }
    active
}

/// Disabled Windows Defender Firewall profiles, ignoring `SecurityCenter2`
/// suppression (used internally and for read-back).
pub fn raw_disabled_profiles(profiles: &[FirewallProfileState]) -> Vec<FirewallProfileName> {
    profiles
        .iter()
        .filter(|p| p.enabled == Some(false))
        .map(|p| p.profile)
        .collect()
}

/// Disabled Windows Defender Firewall profiles that should be reported.
///
/// Returns an empty list whenever:
/// - `SecurityCenter2` could not be queried (fail-safe; caller records `Unchecked`), OR
/// - any active third-party firewall is registered in `SecurityCenter2`.
pub fn disabled_profiles(snapshot: &FirewallSnapshot) -> Vec<FirewallProfileName> {
    if !snapshot.security_center_ok {
        return Vec::new();
    }
    if !active_third_party_firewalls(&snapshot.third_party_firewalls).is_empty() {
        return Vec::new();
    }
    raw_disabled_profiles(&snapshot.profiles)
}

/// Enabled Windows Defender Firewall profiles currently locking out all outbound
/// traffic (`DefaultOutboundAction = Block`).
///
/// When Windows reports active network profile categories (via
/// `Get-NetConnectionProfile`), an active enabled profile set to `Block` is
/// flagged — as is a system-wide lockout where all reported profiles block
/// outbound traffic. When no active network profile is reported (for instance
/// when the lockout itself breaks network location detection), any enabled
/// profile with `DefaultOutboundAction = Block` is flagged.
pub fn outbound_locked_profiles(snapshot: &FirewallSnapshot) -> Vec<FirewallProfileName> {
    let all_enabled_blocking: Vec<FirewallProfileName> = snapshot
        .profiles
        .iter()
        .filter(|p| p.enabled == Some(true) && p.default_outbound == OutboundAction::Block)
        .map(|p| p.profile)
        .collect();

    if all_enabled_blocking.is_empty() {
        return Vec::new();
    }

    if snapshot.active_profiles.is_empty() {
        return all_enabled_blocking;
    }

    // If every reported profile is blocking outbound, report all of them.
    if !snapshot.profiles.is_empty() && all_enabled_blocking.len() == snapshot.profiles.len() {
        return all_enabled_blocking;
    }

    // Otherwise flag enabled profiles that match an active network connection.
    all_enabled_blocking
        .into_iter()
        .filter(|p| snapshot.active_profiles.contains(p))
        .collect()
}

/// Whether `issue_id` belongs to this firewall submodule.
pub fn is_firewall_issue(issue_id: &str) -> bool {
    matches!(
        issue_id,
        FIREWALL_PROFILES_DISABLED_ID | FIREWALL_BLOCK_OUTBOUND_ID
    )
}

/// Read the current Windows Defender Firewall and `SecurityCenter2` state via
/// PowerShell, falling back to `FirewallPolicy` in [`SafeRegistry`] if
/// `Get-NetFirewallProfile` fails.
pub async fn read_firewall_snapshot(
    runner: &dyn CommandRunner,
    reg: &SafeRegistry,
) -> Result<FirewallSnapshot, String> {
    let mut parsed = match runner
        .query_powershell(FIREWALL_STATUS_SCRIPT, Duration::from_secs(20))
        .await
    {
        Ok(out) if out.success => parse_firewall_status_json(&out.stdout).ok(),
        _ => None,
    };

    if let Some(ref p) = parsed
        && p.fw_ok
        && !p.profiles.is_empty()
    {
        return Ok(FirewallSnapshot {
            profiles: p.profiles.clone(),
            active_profiles: p.active_profiles.clone(),
            security_center_ok: p.sc_ok,
            third_party_firewalls: p.products.clone(),
        });
    }

    // Fallback: read persistent profile keys directly from FirewallPolicy.
    let reg_profiles = match reg
        .query_key(FIREWALL_POLICY_KEY, RegView::Default, true)
        .await
    {
        Ok(Some(keys)) => parse_firewall_policy_registry(&keys),
        Ok(None) => Vec::new(),
        Err(e) => {
            return Err(format!(
                "Get-NetFirewallProfile failed and FirewallPolicy registry fallback failed: {e}"
            ));
        }
    };

    if reg_profiles.is_empty() {
        return Err(
            "Neither Get-NetFirewallProfile nor FirewallPolicy registry reported any firewall profiles"
                .to_string(),
        );
    }

    let (active_profiles, sc_ok, products) = match parsed.take() {
        Some(p) => (p.active_profiles, p.sc_ok, p.products),
        None => (Vec::new(), false, Vec::new()),
    };

    Ok(FirewallSnapshot {
        profiles: reg_profiles,
        active_profiles,
        security_center_ok: sc_ok,
        third_party_firewalls: products,
    })
}

fn format_profile_list(profiles: &[FirewallProfileName]) -> String {
    profiles
        .iter()
        .map(|p| p.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

fn format_profile_details(
    snapshot: &FirewallSnapshot,
    mark_active: bool,
    extra_line: Option<String>,
) -> String {
    let mut details: Vec<String> = snapshot
        .profiles
        .iter()
        .map(|p| {
            let active_tag = if mark_active && snapshot.active_profiles.contains(&p.profile) {
                " [active]"
            } else {
                ""
            };
            format!(
                "{} profile{active_tag}: Enabled={}, DefaultOutboundAction={:?}",
                p.profile.as_str(),
                p.enabled.map_or("Unknown".to_string(), |b| b.to_string()),
                p.default_outbound
            )
        })
        .collect();
    if let Some(line) = extra_line {
        details.push(line);
    }
    details.join("\n")
}

struct FirewallIssueSpec {
    id: &'static str,
    title: String,
    severity: Severity,
    description: String,
    recommended_fix: String,
    mark_active: bool,
    extra_detail: Option<String>,
    ps_flag: &'static str,
    verify_step: &'static str,
    benefit: RepairBenefit,
}

fn build_firewall_issue(
    profiles: &[FirewallProfileName],
    snapshot: &FirewallSnapshot,
    config: &ModuleConfig,
    spec: FirewallIssueSpec,
) -> Issue {
    let ps_names = profiles
        .iter()
        .map(|p| p.as_str())
        .collect::<Vec<_>>()
        .join(",");

    let mut steps = Vec::new();
    if config.auto_backup_registry {
        for profile in profiles {
            steps.push(format!(
                "Back up {} to the registry backups",
                profile.registry_key()
            ));
        }
    }
    steps.push(format!(
        "Set-NetFirewallProfile -Name {ps_names} {}",
        spec.ps_flag
    ));
    steps.push(spec.verify_step.to_string());

    let mut issue = Issue::new(
        spec.id,
        "tweaks",
        spec.title,
        "Tweaks & Policies",
        spec.severity,
        RiskScore::High,
        spec.description,
        format_profile_details(snapshot, spec.mark_active, spec.extra_detail),
        spec.recommended_fix,
        steps,
    )
    .with_repair_phase(RepairPhase::PoliciesAndServices)
    .with_benefit(spec.benefit);
    issue.is_selected = false;
    issue
}

fn build_disabled_profiles_issue(
    disabled: &[FirewallProfileName],
    snapshot: &FirewallSnapshot,
    config: &ModuleConfig,
) -> Issue {
    let names = format_profile_list(disabled);
    let all_disabled = !snapshot.profiles.is_empty() && disabled.len() == snapshot.profiles.len();
    let (severity, title) = if all_disabled {
        (
            Severity::Critical,
            "Windows Defender Firewall is disabled on all profiles".to_string(),
        )
    } else {
        (
            Severity::Warning,
            format!("Windows Defender Firewall is disabled ({names})"),
        )
    };

    build_firewall_issue(
        disabled,
        snapshot,
        config,
        FirewallIssueSpec {
            id: FIREWALL_PROFILES_DISABLED_ID,
            title,
            severity,
            description: format!(
                "Windows Defender Firewall is switched off for the {names} profile(s), and Windows Security reports no active third-party firewall protecting this PC. Tweak tools, malware, or leftover uninstallers often leave the firewall off. Leave unticked if you deliberately manage traffic with an external or unregistered firewall."
            ),
            recommended_fix: format!("Re-enable Windows Defender Firewall for {names}"),
            mark_active: false,
            extra_detail: Some(
                "SecurityCenter2 FirewallProduct: no active third-party firewall".to_string(),
            ),
            ps_flag: "-Enabled True",
            verify_step: "Read firewall profile states back and verify they are enabled",
            benefit: RepairBenefit::WindowsParts,
        },
    )
}

fn build_outbound_lockout_issue(
    locked: &[FirewallProfileName],
    snapshot: &FirewallSnapshot,
    config: &ModuleConfig,
) -> Issue {
    let names = format_profile_list(locked);
    let extra_detail = (!snapshot.active_profiles.is_empty()).then(|| {
        format!(
            "Active network profile(s): {}",
            format_profile_list(&snapshot.active_profiles)
        )
    });

    build_firewall_issue(
        locked,
        snapshot,
        config,
        FirewallIssueSpec {
            id: FIREWALL_BLOCK_OUTBOUND_ID,
            title: format!("Windows Firewall blocks all outbound traffic ({names})"),
            severity: Severity::Warning,
            description: format!(
                "Windows Defender Firewall is set to DefaultOutboundAction = Block on the {names} profile(s). Crashed or removed VPN killswitches commonly leave this lockout behind, cutting off browsers, Windows Update, and apps. Leave unticked if you intentionally use a strict outbound-whitelist firewall or an active VPN killswitch."
            ),
            recommended_fix: format!("Restore DefaultOutboundAction to Allow on {names}"),
            mark_active: true,
            extra_detail,
            ps_flag: "-DefaultOutboundAction Allow",
            verify_step: "Read firewall profile states back and verify DefaultOutboundAction is Allow",
            benefit: RepairBenefit::Internet,
        },
    )
}

/// Scan Windows Defender Firewall profiles and outbound lockout state.
pub(crate) async fn scan(
    runner: &dyn CommandRunner,
    reg: &SafeRegistry,
    config: &ModuleConfig,
    not_checked: &Unchecked,
) -> Vec<Issue> {
    let snapshot = match read_firewall_snapshot(runner, reg).await {
        Ok(s) => s,
        Err(_) => {
            not_checked.push(FIREWALL_NOT_CHECKED);
            return Vec::new();
        }
    };

    let mut issues = Vec::new();

    // 1. Disabled profiles (strictly gated on SecurityCenter2 confirmation).
    let raw_disabled = raw_disabled_profiles(&snapshot.profiles);
    if !raw_disabled.is_empty() {
        if !snapshot.security_center_ok {
            not_checked.push(FIREWALL_SECURITY_CENTER_NOT_CHECKED);
        } else {
            let reportable = disabled_profiles(&snapshot);
            if !reportable.is_empty() {
                issues.push(build_disabled_profiles_issue(
                    &reportable,
                    &snapshot,
                    config,
                ));
            }
        }
    }

    // 2. BlockAllOutbound lockout (VPN killswitch leftover).
    let locked = outbound_locked_profiles(&snapshot);
    if !locked.is_empty() {
        issues.push(build_outbound_lockout_issue(&locked, &snapshot, config));
    }

    issues
}

/// Ensure the Windows Defender Firewall service (`MpsSvc`) can accept live
/// profile updates, respecting `auto_restart_services`.
async fn ensure_mpssvc_ready(
    runner: &dyn CommandRunner,
    config: &ModuleConfig,
) -> Result<(), String> {
    if let Ok(Some(SERVICE_DISABLED)) = service::start_type(runner, "mpssvc").await {
        return Err(
            "Windows Defender Firewall service (MpsSvc) is disabled. Repair the disabled service first and restart Windows before changing firewall profiles."
                .to_string(),
        );
    }
    match service::state(runner, "mpssvc").await {
        Ok(Some(SERVICE_RUNNING | SERVICE_START_PENDING)) | Ok(None) | Err(_) => Ok(()),
        Ok(Some(_stopped)) => {
            if !config.auto_restart_services {
                return Err(
                    "Windows Defender Firewall service (MpsSvc) is stopped and 'Restart services automatically' is off in Settings. Start MpsSvc or enable automatic service restarts, then retry."
                        .to_string(),
                );
            }
            let _ = runner
                .run("net.exe", &["start", "mpssvc"], Duration::from_secs(20))
                .await;
            match service::state(runner, "mpssvc").await {
                Ok(Some(SERVICE_RUNNING | SERVICE_START_PENDING)) => Ok(()),
                Ok(Some(state)) => Err(format!(
                    "Could not start Windows Defender Firewall service (MpsSvc); service state is {state}. Nothing was changed."
                )),
                Ok(None) | Err(_) => Err(
                    "Could not verify whether Windows Defender Firewall service (MpsSvc) started. Nothing was changed."
                        .to_string(),
                ),
            }
        }
    }
}

/// Apply a firewall repair with optional registry backup and mandatory read-back.
pub(crate) async fn fix(
    runner: &dyn CommandRunner,
    reg: &SafeRegistry,
    config: &ModuleConfig,
    issue_id: &str,
) -> Result<String, String> {
    match issue_id {
        FIREWALL_PROFILES_DISABLED_ID => fix_disabled_profiles(runner, reg, config).await,
        FIREWALL_BLOCK_OUTBOUND_ID => fix_outbound_lockout(runner, reg, config).await,
        _ => Err(format!("Unknown firewall issue id: {issue_id}")),
    }
}

struct FirewallChangeSpec {
    backup_reason_prefix: &'static str,
    ps_flag: &'static str,
    still_broken_suffix: &'static str,
    success_prefix: &'static str,
}

async fn apply_firewall_profile_change(
    runner: &dyn CommandRunner,
    reg: &SafeRegistry,
    config: &ModuleConfig,
    target_profiles: &[FirewallProfileName],
    spec: FirewallChangeSpec,
    is_still_broken: impl Fn(&FirewallSnapshot, FirewallProfileName) -> bool,
) -> Result<String, String> {
    ensure_mpssvc_ready(runner, config).await?;

    let backups: Vec<BackupSpec> = target_profiles
        .iter()
        .map(|&profile| {
            BackupSpec::key(
                profile.registry_key(),
                RegView::Default,
                format!(
                    "{} ({} profile)",
                    spec.backup_reason_prefix,
                    profile.as_str()
                ),
            )
        })
        .collect();

    // Profile names come exclusively from the closed `FirewallProfileName` enum.
    let ps_names = target_profiles
        .iter()
        .map(|p| format!("'{}'", p.as_str()))
        .collect::<Vec<_>>()
        .join(",");
    let script = format!(
        "Set-NetFirewallProfile -Name @({ps_names}) {} -ErrorAction Stop",
        spec.ps_flag
    );
    let (_, out) = reg
        .run_with_backups(&backups, || async {
            runner
                .run_powershell(&script, Duration::from_secs(20))
                .await
        })
        .await
        .map_err(|e| e.to_string())?;
    if !out.success {
        return Err(format!(
            "Set-NetFirewallProfile failed (exit code {:?}): {}",
            out.exit_code,
            [out.stderr.trim(), out.stdout.trim()].join(" ").trim()
        ));
    }

    let after = read_firewall_snapshot(runner, reg).await?;
    let still_broken: Vec<FirewallProfileName> = target_profiles
        .iter()
        .copied()
        .filter(|&target| is_still_broken(&after, target))
        .collect();
    if !still_broken.is_empty() {
        return Err(format!(
            "Set-NetFirewallProfile ran, but {} profile(s) {}",
            format_profile_list(&still_broken),
            spec.still_broken_suffix
        ));
    }

    Ok(format!(
        "{}: {}.{}",
        spec.success_prefix,
        format_profile_list(target_profiles),
        if config.auto_backup_registry {
            " A registry backup of the modified firewall profile key(s) was taken first."
        } else {
            ""
        }
    ))
}

async fn fix_disabled_profiles(
    runner: &dyn CommandRunner,
    reg: &SafeRegistry,
    config: &ModuleConfig,
) -> Result<String, String> {
    let before = read_firewall_snapshot(runner, reg).await?;
    if !before.security_center_ok {
        return Err(
            "Aborted: Windows Security Center could not be queried to verify whether a third-party firewall is active. Nothing was changed."
                .to_string(),
        );
    }
    let active_3p = active_third_party_firewalls(&before.third_party_firewalls);
    if !active_3p.is_empty() {
        return Err(format!(
            "Aborted: third-party firewall ({}) is active in Windows Security. Nothing was changed.",
            active_3p.join(", ")
        ));
    }

    let target_profiles = raw_disabled_profiles(&before.profiles);
    if target_profiles.is_empty() {
        return Ok(
            "All Windows Defender Firewall profiles are already enabled - nothing to change."
                .to_string(),
        );
    }

    apply_firewall_profile_change(
        runner,
        reg,
        config,
        &target_profiles,
        FirewallChangeSpec {
            backup_reason_prefix: "Before re-enabling Windows Defender Firewall",
            ps_flag: "-Enabled True",
            still_broken_suffix:
                "are still disabled - a Group Policy or security product may enforce it.",
            success_prefix: "Re-enabled Windows Defender Firewall for",
        },
        |after, target| {
            !after
                .profiles
                .iter()
                .any(|p| p.profile == target && p.enabled == Some(true))
        },
    )
    .await
}

async fn fix_outbound_lockout(
    runner: &dyn CommandRunner,
    reg: &SafeRegistry,
    config: &ModuleConfig,
) -> Result<String, String> {
    let before = read_firewall_snapshot(runner, reg).await?;
    let target_profiles = outbound_locked_profiles(&before);
    if target_profiles.is_empty() {
        return Ok(
            "No Windows Defender Firewall profile is blocking all outbound traffic - nothing to change."
                .to_string(),
        );
    }

    apply_firewall_profile_change(
        runner,
        reg,
        config,
        &target_profiles,
        FirewallChangeSpec {
            backup_reason_prefix:
                "Before restoring Windows Defender Firewall DefaultOutboundAction to Allow",
            ps_flag: "-DefaultOutboundAction Allow",
            still_broken_suffix:
                "still block all outbound traffic - a Group Policy or VPN client may enforce it.",
            success_prefix: "Restored DefaultOutboundAction to Allow for",
        },
        |after, target| {
            after
                .profiles
                .iter()
                .any(|p| p.profile == target && p.default_outbound == OutboundAction::Block)
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safety::reg_backup::RegBackupManager;
    use crate::utils::cmd::{CmdOutput, MockCommandRunner};
    use crate::utils::decode::{CodePage, decode_output_in};
    use crate::utils::service::test_support::{sc_qc_output, sc_query_output};
    use crate::utils::test_tmp::TempDir;
    use std::path::Path;
    use std::sync::Arc;

    fn reg_for(
        mock: &MockCommandRunner,
        cfg: &ModuleConfig,
        backup_dir: Option<&Path>,
    ) -> SafeRegistry {
        let mut reg = SafeRegistry::via_runner(Arc::new(mock.clone()))
            .with_auto_backup(cfg.auto_backup_registry);
        if let Some(dir) = backup_dir {
            reg = reg.with_backup_dir(dir.to_path_buf());
        }
        reg
    }

    // Real Windows 11 capture of FIREWALL_STATUS_SCRIPT (all 3 profiles enabled,
    // default outbound NotConfigured, SecurityCenter2 FirewallProduct empty).
    const REAL_FIREWALL_STATUS: &[u8] =
        include_bytes!("../../../tests/fixtures/console/powershell_firewall_status.bin");

    // Constructed payloads for unhealthy/third-party states modeled on the real
    // FIREWALL_STATUS_SCRIPT JSON shape (capture host runs stock enabled Defender Firewall).
    const FW_ALL_DISABLED_CONSTRUCTED: &str = r#"{"fw_ok":true,"profiles":[{"name":"Domain","enabled":"False","default_outbound":"Allow"},{"name":"Private","enabled":"False","default_outbound":"Allow"},{"name":"Public","enabled":"False","default_outbound":"Allow"}],"active_categories":["Private"],"sc_ok":true,"products":[]}"#;
    const FW_ALL_DISABLED_WITH_3P_CONSTRUCTED: &str = r#"{"fw_ok":true,"profiles":[{"name":"Domain","enabled":"False","default_outbound":"Allow"},{"name":"Private","enabled":"False","default_outbound":"Allow"},{"name":"Public","enabled":"False","default_outbound":"Allow"}],"active_categories":["Private"],"sc_ok":true,"products":[{"state":266240,"guid":"{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}","name":"ESET Firewall"}]}"#;
    const FW_OUTBOUND_BLOCK_CONSTRUCTED: &str = r#"{"fw_ok":true,"profiles":[{"name":"Domain","enabled":"True","default_outbound":"Block"},{"name":"Private","enabled":"True","default_outbound":"Block"},{"name":"Public","enabled":"True","default_outbound":"Block"}],"active_categories":["Private"],"sc_ok":true,"products":[]}"#;

    fn utf16le_reg(text: &str) -> Vec<u8> {
        let mut bytes = vec![0xFF, 0xFE];
        for unit in text.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        bytes
    }

    #[tokio::test]
    async fn parses_real_captured_firewall_status_fixture_cleanly() {
        let text = decode_output_in(REAL_FIREWALL_STATUS, CodePage::of("powershell"));
        let parsed = parse_firewall_status_json(&text).expect("real firewall fixture parses");
        assert!(parsed.fw_ok);
        assert!(parsed.sc_ok);
        assert_eq!(parsed.profiles.len(), 3);
        assert!(parsed.profiles.iter().all(|p| p.enabled == Some(true)));
        assert!(
            parsed
                .profiles
                .iter()
                .all(|p| p.default_outbound == OutboundAction::NotConfigured)
        );
        assert!(parsed.products.is_empty());

        let mock = MockCommandRunner::new();
        mock.add_response("Get-NetFirewallProfile", CmdOutput::ok(text));
        let cfg = ModuleConfig::default();
        let not_checked = Unchecked::default();
        let issues = scan(&mock, &reg_for(&mock, &cfg, None), &cfg, &not_checked).await;
        assert!(issues.is_empty(), "{issues:?}");
        assert!(not_checked.notes().is_empty(), "{:?}", not_checked.notes());
    }

    #[tokio::test]
    async fn firewall_status_script_parses_in_powershell() {
        assert_eq!(
            crate::utils::cmd::powershell_parse_errors(FIREWALL_STATUS_SCRIPT).await,
            0
        );
    }

    #[test]
    fn decodes_security_center_product_state_bitmask_cleanly() {
        assert_eq!(
            decode_product_state(0x040000),
            SecurityCenterProductState::Off
        );
        assert_eq!(
            decode_product_state(0x040010),
            SecurityCenterProductState::Off
        );
        // 266240 == 0x041000 (standard active third-party firewall)
        assert_eq!(
            decode_product_state(266_240),
            SecurityCenterProductState::On
        );
        assert_eq!(
            decode_product_state(0x041010),
            SecurityCenterProductState::On
        );
        assert_eq!(
            decode_product_state(0x061000),
            SecurityCenterProductState::On
        );
        assert_eq!(
            decode_product_state(0x042000),
            SecurityCenterProductState::Snoozed
        );
        assert_eq!(
            decode_product_state(0x043000),
            SecurityCenterProductState::Expired
        );
        assert_eq!(
            decode_product_state(0x04F000),
            SecurityCenterProductState::Unknown(0xF)
        );
    }

    #[test]
    fn third_party_firewall_presence_and_absence_suppress_or_allow_finding() {
        let profiles = vec![
            FirewallProfileState {
                profile: FirewallProfileName::Domain,
                enabled: Some(false),
                default_outbound: OutboundAction::Allow,
            },
            FirewallProfileState {
                profile: FirewallProfileName::Private,
                enabled: Some(false),
                default_outbound: OutboundAction::Allow,
            },
            FirewallProfileState {
                profile: FirewallProfileName::Public,
                enabled: Some(false),
                default_outbound: OutboundAction::Allow,
            },
        ];

        // Active third-party firewall (0x041000) suppresses disabled-profile finding.
        let with_3p = FirewallSnapshot {
            profiles: profiles.clone(),
            active_profiles: vec![FirewallProfileName::Private],
            security_center_ok: true,
            third_party_firewalls: vec![SecurityCenterFirewall {
                name: "Bitdefender Firewall".to_string(),
                guid: "{11111111-2222-3333-4444-555555555555}".to_string(),
                product_state: 0x041000,
            }],
        };
        assert!(disabled_profiles(&with_3p).is_empty());

        // Inactive third-party firewall (0x040000 Off or 0x043000 Expired) does NOT suppress.
        let with_inactive_3p = FirewallSnapshot {
            profiles: profiles.clone(),
            active_profiles: vec![FirewallProfileName::Private],
            security_center_ok: true,
            third_party_firewalls: vec![
                SecurityCenterFirewall {
                    name: "Old Firewall".to_string(),
                    guid: "{11111111-2222-3333-4444-555555555555}".to_string(),
                    product_state: 0x040000,
                },
                SecurityCenterFirewall {
                    name: "Expired Firewall".to_string(),
                    guid: "{22222222-2222-3333-4444-555555555555}".to_string(),
                    product_state: 0x043000,
                },
            ],
        };
        assert_eq!(
            disabled_profiles(&with_inactive_3p),
            vec![
                FirewallProfileName::Domain,
                FirewallProfileName::Private,
                FirewallProfileName::Public,
            ]
        );

        // SecurityCenter2 failure fails safe (returns empty so caller records Unchecked).
        let sc_failed = FirewallSnapshot {
            profiles,
            active_profiles: vec![FirewallProfileName::Private],
            security_center_ok: false,
            third_party_firewalls: Vec::new(),
        };
        assert!(disabled_profiles(&sc_failed).is_empty());
    }

    #[tokio::test]
    async fn scan_flags_disabled_profiles_without_third_party_and_suppresses_with_active_third_party()
     {
        // Case 1: No third-party firewall -> raises Critical, High risk, unticked, PoliciesAndServices.
        let mock = MockCommandRunner::new();
        mock.add_response(
            "Get-NetFirewallProfile",
            CmdOutput::ok(FW_ALL_DISABLED_CONSTRUCTED),
        );
        let cfg = ModuleConfig::default();
        let not_checked = Unchecked::default();
        let issues = scan(&mock, &reg_for(&mock, &cfg, None), &cfg, &not_checked).await;
        assert!(not_checked.notes().is_empty());
        assert_eq!(issues.len(), 1);
        let issue = &issues[0];
        assert_eq!(issue.id, FIREWALL_PROFILES_DISABLED_ID);
        assert_eq!(issue.severity, Severity::Critical);
        assert_eq!(issue.risk_score, RiskScore::High);
        assert!(!issue.is_selected);
        assert!(!issue.requires_reboot);
        assert!(!issue.advice_only);
        assert_eq!(
            issue.effective_repair_phase(),
            RepairPhase::PoliciesAndServices
        );

        // Case 2: Active third-party firewall present (0x041000 = 266240) -> suppressed cleanly.
        let mock_3p = MockCommandRunner::new();
        mock_3p.add_response(
            "Get-NetFirewallProfile",
            CmdOutput::ok(FW_ALL_DISABLED_WITH_3P_CONSTRUCTED),
        );
        let not_checked_3p = Unchecked::default();
        let issues_3p = scan(
            &mock_3p,
            &reg_for(&mock_3p, &cfg, None),
            &cfg,
            &not_checked_3p,
        )
        .await;
        assert!(issues_3p.is_empty(), "{issues_3p:?}");
        assert!(not_checked_3p.notes().is_empty());

        // Case 3: SecurityCenter2 failed while profiles disabled -> Unchecked + zero findings.
        let mock_sc_fail = MockCommandRunner::new();
        mock_sc_fail.add_response(
            "Get-NetFirewallProfile",
            CmdOutput::ok(
                r#"{"fw_ok":true,"profiles":[{"name":"Private","enabled":"False","default_outbound":"Allow"}],"active_categories":["Private"],"sc_ok":false,"products":[]}"#,
            ),
        );
        let not_checked_fail = Unchecked::default();
        let issues_fail = scan(
            &mock_sc_fail,
            &reg_for(&mock_sc_fail, &cfg, None),
            &cfg,
            &not_checked_fail,
        )
        .await;
        assert!(issues_fail.is_empty());
        assert_eq!(
            not_checked_fail.notes(),
            vec![FIREWALL_SECURITY_CENTER_NOT_CHECKED]
        );
    }

    #[tokio::test]
    async fn scan_detects_vpn_killswitch_block_all_outbound_lockout() {
        let mock = MockCommandRunner::new();
        mock.add_response(
            "Get-NetFirewallProfile",
            CmdOutput::ok(FW_OUTBOUND_BLOCK_CONSTRUCTED),
        );
        let cfg = ModuleConfig::default();
        let not_checked = Unchecked::default();
        let issues = scan(&mock, &reg_for(&mock, &cfg, None), &cfg, &not_checked).await;
        assert!(not_checked.notes().is_empty());
        assert_eq!(issues.len(), 1);
        let issue = &issues[0];
        assert_eq!(issue.id, FIREWALL_BLOCK_OUTBOUND_ID);
        assert_eq!(issue.severity, Severity::Warning);
        assert_eq!(issue.risk_score, RiskScore::High);
        assert!(!issue.is_selected);
        assert_eq!(
            issue.effective_repair_phase(),
            RepairPhase::PoliciesAndServices
        );
        assert!(
            issue
                .technical_details
                .contains("DefaultOutboundAction=Block")
        );
        assert!(
            issue
                .fix_steps
                .iter()
                .any(|s| s.contains(PRIVATE_PROFILE_KEY)),
            "{:?}",
            issue.fix_steps
        );
        assert!(
            !issue
                .fix_steps
                .iter()
                .any(|s| s.ends_with(&format!("{FIREWALL_POLICY_KEY} to the registry backups"))),
            "{:?}",
            issue.fix_steps
        );
    }

    #[tokio::test]
    async fn scan_falls_back_to_firewall_policy_registry_when_powershell_fails() {
        let mock = MockCommandRunner::new();
        mock.add_response(
            "Get-NetFirewallProfile",
            CmdOutput::failed(1, "CIM unavailable"),
        );
        mock.add_response(
            format!("query {FIREWALL_POLICY_KEY} /s"),
            CmdOutput::ok(
                "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\StandardProfile\r\n\
                 \x20\x20\x20\x20EnableFirewall    REG_DWORD    0x1\r\n\
                 \x20\x20\x20\x20DefaultOutboundAction    REG_DWORD    0x1\r\n",
            ),
        );
        let cfg = ModuleConfig::default();
        let not_checked = Unchecked::default();
        let issues = scan(&mock, &reg_for(&mock, &cfg, None), &cfg, &not_checked).await;
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].id, FIREWALL_BLOCK_OUTBOUND_ID);
    }

    #[tokio::test]
    async fn fix_disabled_profiles_backs_up_enables_and_verifies_readback() {
        let dir = TempDir::new("fw_fix_enable");
        let backup_dir = dir.path().join("backups");
        let reg_public_full = r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile";
        let export_text = format!(
            "Windows Registry Editor Version 5.00\r\n\r\n[{reg_public_full}]\r\n\"EnableFirewall\"=dword:00000000\r\n"
        );

        let before = r#"{"fw_ok":true,"profiles":[{"name":"Domain","enabled":"True","default_outbound":"Allow"},{"name":"Private","enabled":"True","default_outbound":"Allow"},{"name":"Public","enabled":"False","default_outbound":"Allow"}],"active_categories":["Public"],"sc_ok":true,"products":[]}"#;
        let after = r#"{"fw_ok":true,"profiles":[{"name":"Domain","enabled":"True","default_outbound":"Allow"},{"name":"Private","enabled":"True","default_outbound":"Allow"},{"name":"Public","enabled":"True","default_outbound":"Allow"}],"active_categories":["Public"],"sc_ok":true,"products":[]}"#;

        let mock = MockCommandRunner::new();
        mock.add_response("Get-NetFirewallProfile", CmdOutput::ok(before));
        mock.add_response("sc.exe qc mpssvc", CmdOutput::ok(sc_qc_output("mpssvc", 2)));
        mock.add_response(
            "sc.exe query mpssvc",
            CmdOutput::ok(sc_query_output("mpssvc", SERVICE_RUNNING)),
        );
        mock.add_written_file(
            format!("reg.exe export {PUBLIC_PROFILE_KEY}"),
            2,
            utf16le_reg(&export_text),
        );
        mock.add_response(
            format!("reg.exe export {PUBLIC_PROFILE_KEY}"),
            CmdOutput::ok(""),
        );
        mock.add_response("Set-NetFirewallProfile", CmdOutput::ok(""));
        mock.add_response_after(
            "Set-NetFirewallProfile",
            "Get-NetFirewallProfile",
            CmdOutput::ok(after),
        );

        let cfg = ModuleConfig {
            auto_backup_registry: true,
            ..ModuleConfig::default()
        };
        let msg = fix(
            &mock,
            &reg_for(&mock, &cfg, Some(&backup_dir)),
            &cfg,
            FIREWALL_PROFILES_DISABLED_ID,
        )
        .await
        .unwrap();
        assert!(msg.contains("Public"), "{msg}");
        assert!(msg.contains("registry backup"), "{msg}");
        let backups = RegBackupManager::with_dir(backup_dir.clone()).list_backups();
        assert_eq!(backups.len(), 1);
        assert_eq!(
            backups[0].key_path, PUBLIC_PROFILE_KEY,
            "must anchor only the targeted profile subkey, not the entire FirewallPolicy tree"
        );

        // If any targeted profile backup fails, abort before mutating anything.
        let mock_abort = MockCommandRunner::new();
        mock_abort.add_response("Get-NetFirewallProfile", CmdOutput::ok(before));
        mock_abort.add_response("sc.exe qc mpssvc", CmdOutput::ok(sc_qc_output("mpssvc", 2)));
        mock_abort.add_response(
            "sc.exe query mpssvc",
            CmdOutput::ok(sc_query_output("mpssvc", SERVICE_RUNNING)),
        );
        mock_abort.add_response(
            format!("reg.exe export {PUBLIC_PROFILE_KEY}"),
            CmdOutput::failed(1, "Access denied"),
        );
        let err = fix(
            &mock_abort,
            &reg_for(&mock_abort, &cfg, Some(&backup_dir)),
            &cfg,
            FIREWALL_PROFILES_DISABLED_ID,
        )
        .await
        .unwrap_err();
        assert!(err.contains("registry backup"), "{err}");
        assert!(
            !mock_abort
                .executed()
                .iter()
                .any(|c| c.contains("Set-NetFirewallProfile")),
            "{:?}",
            mock_abort.executed()
        );
    }

    #[tokio::test]
    async fn fix_disabled_profiles_fails_honestly_on_readback_or_third_party_race() {
        let dir = TempDir::new("fw_fix_fail");
        let backup_dir = dir.path().join("backups");
        let still_off = r#"{"fw_ok":true,"profiles":[{"name":"Private","enabled":"False","default_outbound":"Allow"}],"active_categories":["Private"],"sc_ok":true,"products":[]}"#;

        // Read-back still disabled (e.g. GPO enforced).
        let mock = MockCommandRunner::new();
        mock.add_response("Get-NetFirewallProfile", CmdOutput::ok(still_off));
        mock.add_response("sc.exe qc mpssvc", CmdOutput::ok(sc_qc_output("mpssvc", 2)));
        mock.add_response(
            "sc.exe query mpssvc",
            CmdOutput::ok(sc_query_output("mpssvc", SERVICE_RUNNING)),
        );
        mock.add_response("Set-NetFirewallProfile", CmdOutput::ok(""));

        let cfg = ModuleConfig {
            auto_backup_registry: false,
            ..ModuleConfig::default()
        };
        let err = fix(
            &mock,
            &reg_for(&mock, &cfg, Some(&backup_dir)),
            &cfg,
            FIREWALL_PROFILES_DISABLED_ID,
        )
        .await
        .unwrap_err();
        assert!(err.contains("still disabled"), "{err}");

        // Third-party firewall appeared before repair -> aborts safely without mutating.
        let mock_3p = MockCommandRunner::new();
        mock_3p.add_response(
            "Get-NetFirewallProfile",
            CmdOutput::ok(
                r#"{"fw_ok":true,"profiles":[{"name":"Private","enabled":"False","default_outbound":"Allow"}],"active_categories":["Private"],"sc_ok":true,"products":[{"state":266240,"guid":"{1234}","name":"Kaspersky Firewall"}]}"#,
            ),
        );
        let err_3p = fix(
            &mock_3p,
            &reg_for(&mock_3p, &cfg, Some(&backup_dir)),
            &cfg,
            FIREWALL_PROFILES_DISABLED_ID,
        )
        .await
        .unwrap_err();
        assert!(err_3p.contains("Kaspersky Firewall"), "{err_3p}");
        assert!(
            !mock_3p
                .executed()
                .iter()
                .any(|c| c.contains("Set-NetFirewallProfile"))
        );
    }

    #[tokio::test]
    async fn fix_outbound_lockout_restores_allow_and_verifies_readback() {
        let dir = TempDir::new("fw_fix_outbound");
        let backup_dir = dir.path().join("backups");
        let before = r#"{"fw_ok":true,"profiles":[{"name":"Private","enabled":"True","default_outbound":"Block"},{"name":"Public","enabled":"True","default_outbound":"Block"}],"active_categories":["Private"],"sc_ok":true,"products":[]}"#;
        let after = r#"{"fw_ok":true,"profiles":[{"name":"Private","enabled":"True","default_outbound":"Allow"},{"name":"Public","enabled":"True","default_outbound":"Allow"}],"active_categories":["Private"],"sc_ok":true,"products":[]}"#;

        let priv_export = "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\StandardProfile]\r\n\"DefaultOutboundAction\"=dword:00000001\r\n";
        let pub_export = "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\PublicProfile]\r\n\"DefaultOutboundAction\"=dword:00000001\r\n";

        let mock = MockCommandRunner::new();
        mock.add_response("Get-NetFirewallProfile", CmdOutput::ok(before));
        mock.add_response("sc.exe qc mpssvc", CmdOutput::ok(sc_qc_output("mpssvc", 2)));
        mock.add_response(
            "sc.exe query mpssvc",
            CmdOutput::ok(sc_query_output("mpssvc", SERVICE_RUNNING)),
        );
        mock.add_written_file(
            format!("reg.exe export {PRIVATE_PROFILE_KEY}"),
            2,
            utf16le_reg(priv_export),
        );
        mock.add_response(
            format!("reg.exe export {PRIVATE_PROFILE_KEY}"),
            CmdOutput::ok(""),
        );
        mock.add_written_file(
            format!("reg.exe export {PUBLIC_PROFILE_KEY}"),
            2,
            utf16le_reg(pub_export),
        );
        mock.add_response(
            format!("reg.exe export {PUBLIC_PROFILE_KEY}"),
            CmdOutput::ok(""),
        );
        mock.add_response("Set-NetFirewallProfile", CmdOutput::ok(""));
        mock.add_response_after(
            "Set-NetFirewallProfile",
            "Get-NetFirewallProfile",
            CmdOutput::ok(after),
        );

        let cfg = ModuleConfig {
            auto_backup_registry: true,
            ..ModuleConfig::default()
        };
        let msg = fix(
            &mock,
            &reg_for(&mock, &cfg, Some(&backup_dir)),
            &cfg,
            FIREWALL_BLOCK_OUTBOUND_ID,
        )
        .await
        .unwrap();
        assert!(msg.contains("DefaultOutboundAction to Allow"), "{msg}");
        assert!(
            mock.executed()
                .iter()
                .any(|c| c.contains("-DefaultOutboundAction Allow"))
        );
        let backups = RegBackupManager::with_dir(backup_dir).list_backups();
        assert_eq!(backups.len(), 2);
        let keys: Vec<&str> = backups.iter().map(|b| b.key_path.as_str()).collect();
        assert!(keys.contains(&PRIVATE_PROFILE_KEY), "{keys:?}");
        assert!(keys.contains(&PUBLIC_PROFILE_KEY), "{keys:?}");
        assert!(!keys.contains(&FIREWALL_POLICY_KEY), "{keys:?}");
    }

    #[tokio::test]
    async fn fix_respects_auto_restart_services_when_mpssvc_is_stopped() {
        let dir = TempDir::new("fw_fix_stopped");
        let backup_dir = dir.path().join("backups");
        let before = r#"{"fw_ok":true,"profiles":[{"name":"Private","enabled":"False","default_outbound":"Allow"}],"active_categories":["Private"],"sc_ok":true,"products":[]}"#;

        let mock = MockCommandRunner::new();
        mock.add_response("Get-NetFirewallProfile", CmdOutput::ok(before));
        mock.add_response("sc.exe qc mpssvc", CmdOutput::ok(sc_qc_output("mpssvc", 2)));
        mock.add_response(
            "sc.exe query mpssvc",
            CmdOutput::ok(sc_query_output("mpssvc", service::SERVICE_STOPPED)),
        );

        let cfg = ModuleConfig {
            auto_backup_registry: false,
            auto_restart_services: false,
            ..ModuleConfig::default()
        };
        let err = fix(
            &mock,
            &reg_for(&mock, &cfg, Some(&backup_dir)),
            &cfg,
            FIREWALL_PROFILES_DISABLED_ID,
        )
        .await
        .unwrap_err();
        assert!(err.contains("Restart services automatically"), "{err}");
        assert!(!mock.executed().iter().any(|c| c.contains("net.exe start")));
    }
}
