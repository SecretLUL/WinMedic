//! Windows Defender Firewall disabled-profile and outbound-lockout diagnostics.

use crate::engine::issue::{Issue, RepairBenefit, RepairPhase, RiskScore, Severity};
use crate::modules::{ModuleConfig, Unchecked};
use crate::utils::cmd::{CommandRunner, parse_ps_json, ps_vec_or_one};
use crate::utils::registry::{self, BackupSpec, RegKeyValues, RegView, SafeRegistry};
use crate::utils::service::{self, SERVICE_DISABLED, SERVICE_RUNNING, SERVICE_START_PENDING};
use serde::Deserialize;
use std::time::Duration;

pub const FIREWALL_PROFILES_DISABLED_ID: &str = "tweak_firewall_profiles_disabled";
pub const FIREWALL_BLOCK_OUTBOUND_ID: &str = "tweak_firewall_block_all_outbound";
pub const FIREWALL_NOT_CHECKED: &str =
    "Windows Defender Firewall profiles were not checked: firewall state could not be read.";
pub const FIREWALL_SECURITY_CENTER_NOT_CHECKED: &str = "Disabled Windows Defender Firewall profiles were not judged: Windows Security did not say whether a third-party firewall is active.";
pub const FIREWALL_POLICY_KEY: &str =
    r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy";
const DOMAIN_KEY: &str =
    r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile";
const PRIVATE_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile";
const PUBLIC_KEY: &str =
    r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile";
const DEFENDER_GUID: &str = "{D68DDC3A-831F-4fae-9E44-DA132C1ACF46}";

pub const FIREWALL_STATUS_SCRIPT: &str = r#"$fwOk = $false; $fwProfiles = @(); $activeCats = @(); $scOk = $false; $scProducts = @()
try {
  $fwProfiles = @(Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object {
    [PSCustomObject]@{ name = [string]$_.Name; enabled = [string]$_.Enabled; default_inbound = [string]$_.DefaultInboundAction; default_outbound = [string]$_.DefaultOutboundAction }
  })
  $fwOk = $true
} catch {}
try { $activeCats = @(Get-NetConnectionProfile -ErrorAction Stop | ForEach-Object { [string]$_.NetworkCategory }) } catch {}
try {
  $scProducts = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName FirewallProduct -ErrorAction Stop | ForEach-Object {
    [PSCustomObject]@{ state = [uint32]$_.productState; guid = [string]$_.instanceGuid; name = [string]$_.displayName }
  })
  $scOk = $true
} catch {}
[PSCustomObject]@{ fw_ok = $fwOk; profiles = $fwProfiles; active_categories = $activeCats; sc_ok = $scOk; products = $scProducts } | ConvertTo-Json -Depth 4 -Compress"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallProfileName {
    Domain,
    Private,
    Public,
}
impl FirewallProfileName {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Domain => "Domain",
            Self::Private => "Private",
            Self::Public => "Public",
        }
    }
    pub fn registry_key(self) -> &'static str {
        match self {
            Self::Domain => DOMAIN_KEY,
            Self::Private => PRIVATE_KEY,
            Self::Public => PUBLIC_KEY,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboundAction {
    Allow,
    Block,
    NotConfigured,
    Unknown,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirewallProfileState {
    pub profile: FirewallProfileName,
    pub enabled: Option<bool>,
    pub default_outbound: OutboundAction,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityCenterProductState {
    Off,
    On,
    Snoozed,
    Expired,
    Unknown(u8),
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityCenterFirewall {
    pub name: String,
    pub guid: String,
    pub product_state: u32,
}
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FirewallSnapshot {
    pub profiles: Vec<FirewallProfileState>,
    pub active_profiles: Vec<FirewallProfileName>,
    pub security_center_ok: bool,
    pub third_party_firewalls: Vec<SecurityCenterFirewall>,
}
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FirewallQueryParsed {
    pub fw_ok: bool,
    pub profiles: Vec<FirewallProfileState>,
    pub active_profiles: Vec<FirewallProfileName>,
    pub sc_ok: bool,
    pub products: Vec<SecurityCenterFirewall>,
}
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum FlexScalar {
    Bool(bool),
    U64(u64),
    Str(String),
    Other(serde::de::IgnoredAny),
}

impl FlexScalar {
    fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            Self::U64(1) => Some(true),
            Self::U64(0) => Some(false),
            Self::Str(s) => match s.trim().to_ascii_lowercase().as_str() {
                "true" | "1" => Some(true),
                "false" | "0" => Some(false),
                _ => None,
            },
            _ => None,
        }
    }

    fn as_u32(&self) -> Option<u32> {
        match self {
            Self::U64(n) => u32::try_from(*n).ok(),
            Self::Str(s) => {
                let t = s.trim();
                t.strip_prefix("0x")
                    .or_else(|| t.strip_prefix("0X"))
                    .map_or_else(|| t.parse().ok(), |h| u32::from_str_radix(h, 16).ok())
            }
            _ => None,
        }
    }

    fn as_outbound(&self) -> OutboundAction {
        match self {
            Self::U64(0) => OutboundAction::NotConfigured,
            Self::U64(2) => OutboundAction::Allow,
            Self::U64(4) => OutboundAction::Block,
            Self::Str(s) => match s.trim().to_ascii_lowercase().as_str() {
                "allow" | "2" => OutboundAction::Allow,
                "block" | "4" => OutboundAction::Block,
                "notconfigured" | "not configured" | "0" => OutboundAction::NotConfigured,
                _ => OutboundAction::Unknown,
            },
            _ => OutboundAction::Unknown,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RawProfile {
    name: Option<String>,
    enabled: Option<FlexScalar>,
    default_outbound: Option<FlexScalar>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RawProduct {
    state: Option<FlexScalar>,
    guid: Option<String>,
    name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawFw {
    #[serde(default)]
    fw_ok: bool,
    #[serde(default, deserialize_with = "ps_vec_or_one")]
    profiles: Vec<RawProfile>,
    #[serde(default, deserialize_with = "ps_vec_or_one")]
    active_categories: Vec<String>,
    #[serde(default)]
    sc_ok: bool,
    #[serde(default, deserialize_with = "ps_vec_or_one")]
    products: Vec<RawProduct>,
}

pub fn decode_product_state(s: u32) -> SecurityCenterProductState {
    match ((s >> 12) & 0xF) as u8 {
        0 => SecurityCenterProductState::Off,
        1 => SecurityCenterProductState::On,
        2 => SecurityCenterProductState::Snoozed,
        3 => SecurityCenterProductState::Expired,
        x => SecurityCenterProductState::Unknown(x),
    }
}

pub fn parse_firewall_status_json(stdout: &str) -> Result<FirewallQueryParsed, String> {
    let raw: RawFw = parse_ps_json(stdout)?;
    let mut profiles: Vec<_> = raw
        .profiles
        .into_iter()
        .filter_map(|p| {
            Some(FirewallProfileState {
                profile: FirewallProfileName::parse(p.name.as_deref()?)?,
                enabled: p.enabled.as_ref().and_then(FlexScalar::as_bool),
                default_outbound: p
                    .default_outbound
                    .as_ref()
                    .map_or(OutboundAction::Unknown, FlexScalar::as_outbound),
            })
        })
        .collect();
    profiles.sort_by_key(|p| p.profile);
    profiles.dedup_by_key(|p| p.profile);
    let mut active_profiles: Vec<_> = raw
        .active_categories
        .iter()
        .filter_map(|s| FirewallProfileName::parse(s))
        .collect();
    active_profiles.sort();
    active_profiles.dedup();
    let products = raw
        .products
        .into_iter()
        .filter_map(|p| {
            Some(SecurityCenterFirewall {
                product_state: p.state.as_ref()?.as_u32()?,
                guid: p.guid.as_deref().unwrap_or_default().trim().to_string(),
                name: p.name.as_deref().unwrap_or_default().trim().to_string(),
            })
        })
        .collect();
    Ok(FirewallQueryParsed {
        fw_ok: raw.fw_ok,
        profiles,
        active_profiles,
        sc_ok: raw.sc_ok,
        products,
    })
}

/// Absent `EnableFirewall` defaults to enabled on Windows.
pub fn parse_firewall_policy_registry(keys: &[RegKeyValues]) -> Vec<FirewallProfileState> {
    [
        (FirewallProfileName::Domain, DOMAIN_KEY),
        (FirewallProfileName::Private, PRIVATE_KEY),
        (FirewallProfileName::Public, PUBLIC_KEY),
    ]
    .into_iter()
    .filter_map(|(profile, kp)| {
        let exp = registry::expand_hive(kp);
        let e = keys
            .iter()
            .find(|k| registry::expand_hive(&k.key).eq_ignore_ascii_case(&exp))?;
        Some(FirewallProfileState {
            profile,
            enabled: match e.value("EnableFirewall").and_then(|v| v.number()) {
                Some(0) => Some(false),
                Some(1) | None => Some(true),
                _ => None,
            },
            default_outbound: match e.value("DefaultOutboundAction").and_then(|v| v.number()) {
                Some(1) => OutboundAction::Block,
                Some(0) | None => OutboundAction::Allow,
                _ => OutboundAction::Unknown,
            },
        })
    })
    .collect()
}

pub fn active_third_party_firewalls(products: &[SecurityCenterFirewall]) -> Vec<String> {
    let mut out = Vec::new();
    for p in products.iter().filter(|p| {
        decode_product_state(p.product_state) == SecurityCenterProductState::On
            && !p.guid.eq_ignore_ascii_case(DEFENDER_GUID)
            && !matches!(
                p.name.trim().to_ascii_lowercase().as_str(),
                "windows defender firewall" | "windows firewall"
            )
    }) {
        let l = if !p.name.is_empty() {
            p.name.clone()
        } else if !p.guid.is_empty() {
            p.guid.clone()
        } else {
            format!("0x{:06x}", p.product_state)
        };
        if !out.iter().any(|x: &String| x.eq_ignore_ascii_case(&l)) {
            out.push(l);
        }
    }
    out
}

pub fn raw_disabled_profiles(ps: &[FirewallProfileState]) -> Vec<FirewallProfileName> {
    ps.iter()
        .filter(|p| p.enabled == Some(false))
        .map(|p| p.profile)
        .collect()
}
/// Fail-safe: empty when SecurityCenter2 failed or an active third-party firewall exists.
pub fn disabled_profiles(s: &FirewallSnapshot) -> Vec<FirewallProfileName> {
    if !s.security_center_ok || !active_third_party_firewalls(&s.third_party_firewalls).is_empty() {
        vec![]
    } else {
        raw_disabled_profiles(&s.profiles)
    }
}
pub fn outbound_locked_profiles(s: &FirewallSnapshot) -> Vec<FirewallProfileName> {
    let blk: Vec<_> = s
        .profiles
        .iter()
        .filter(|p| p.enabled == Some(true) && p.default_outbound == OutboundAction::Block)
        .map(|p| p.profile)
        .collect();
    if blk.is_empty()
        || s.active_profiles.is_empty()
        || (!s.profiles.is_empty() && blk.len() == s.profiles.len())
    {
        blk
    } else {
        blk.into_iter()
            .filter(|p| s.active_profiles.contains(p))
            .collect()
    }
}
pub fn is_firewall_issue(id: &str) -> bool {
    matches!(
        id,
        FIREWALL_PROFILES_DISABLED_ID | FIREWALL_BLOCK_OUTBOUND_ID
    )
}

pub async fn read_firewall_snapshot(
    runner: &dyn CommandRunner,
    reg: &SafeRegistry,
) -> Result<FirewallSnapshot, String> {
    let parsed = match runner
        .query_powershell(FIREWALL_STATUS_SCRIPT, Duration::from_secs(20))
        .await
    {
        Ok(o) if o.success => parse_firewall_status_json(&o.stdout).ok(),
        _ => None,
    };
    if let Some(p) = &parsed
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
    let rp = reg
        .query_key(FIREWALL_POLICY_KEY, RegView::Default, true)
        .await
        .map_err(|e| e.to_string())?
        .map(|k| parse_firewall_policy_registry(&k))
        .unwrap_or_default();
    if rp.is_empty() {
        return Err("No firewall profiles could be read.".into());
    }
    let (ap, sc, pr) = parsed.map_or((vec![], false, vec![]), |p| {
        (p.active_profiles, p.sc_ok, p.products)
    });
    Ok(FirewallSnapshot {
        profiles: rp,
        active_profiles: ap,
        security_center_ok: sc,
        third_party_firewalls: pr,
    })
}

fn names(ps: &[FirewallProfileName]) -> String {
    ps.iter().map(|p| p.as_str()).collect::<Vec<_>>().join(", ")
}
#[allow(clippy::too_many_arguments)]
fn fw_issue(
    id: &'static str,
    title: String,
    sev: Severity,
    desc: String,
    rec: String,
    ps: &[FirewallProfileName],
    snap: &FirewallSnapshot,
    cfg: &ModuleConfig,
    flag: &str,
    benefit: RepairBenefit,
) -> Issue {
    let det = snap
        .profiles
        .iter()
        .map(|p| {
            format!(
                "{}: Enabled={}, Outbound={:?}",
                p.profile.as_str(),
                p.enabled.map_or("?".into(), |b| b.to_string()),
                p.default_outbound
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    let mut steps: Vec<_> = if cfg.auto_backup_registry {
        ps.iter()
            .map(|p| format!("Back up {}", p.registry_key()))
            .collect()
    } else {
        vec![]
    };
    steps.extend([
        format!(
            "Set-NetFirewallProfile -Name {} {flag}",
            ps.iter().map(|p| p.as_str()).collect::<Vec<_>>().join(",")
        ),
        "Read profile states back to verify".into(),
    ]);
    let mut i = super::tweak_issue(id, title, sev, RiskScore::High, desc, det, rec, steps)
        .with_repair_phase(RepairPhase::PoliciesAndServices)
        .with_benefit(benefit);
    i.is_selected = false;
    i
}

pub(crate) async fn scan(
    runner: &dyn CommandRunner,
    reg: &SafeRegistry,
    cfg: &ModuleConfig,
    nc: &Unchecked,
) -> Vec<Issue> {
    let Ok(snap) = read_firewall_snapshot(runner, reg).await else {
        nc.push(FIREWALL_NOT_CHECKED);
        return vec![];
    };
    let mut out = Vec::new();
    if !raw_disabled_profiles(&snap.profiles).is_empty() {
        if !snap.security_center_ok {
            nc.push(FIREWALL_SECURITY_CENTER_NOT_CHECKED);
        } else {
            let dis = disabled_profiles(&snap);
            if !dis.is_empty() {
                let (n, all) = (
                    names(&dis),
                    !snap.profiles.is_empty() && dis.len() == snap.profiles.len(),
                );
                let (sev, title) = if all {
                    (
                        Severity::Critical,
                        "Windows Defender Firewall is disabled on all profiles".into(),
                    )
                } else {
                    (
                        Severity::Warning,
                        format!("Windows Defender Firewall is disabled ({n})"),
                    )
                };
                out.push(fw_issue(
                    FIREWALL_PROFILES_DISABLED_ID,
                    title,
                    sev,
                    format!("Firewall off for {n} with no active third-party firewall."),
                    format!("Re-enable Windows Defender Firewall for {n}"),
                    &dis,
                    &snap,
                    cfg,
                    "-Enabled True",
                    RepairBenefit::WindowsParts,
                ));
            }
        }
    }
    let lk = outbound_locked_profiles(&snap);
    if !lk.is_empty() {
        let n = names(&lk);
        out.push(fw_issue(
            FIREWALL_BLOCK_OUTBOUND_ID,
            format!("Windows Firewall blocks all outbound traffic ({n})"),
            Severity::Warning,
            format!("DefaultOutboundAction = Block on {n}."),
            format!("Restore DefaultOutboundAction to Allow on {n}"),
            &lk,
            &snap,
            cfg,
            "-DefaultOutboundAction Allow",
            RepairBenefit::Internet,
        ));
    }
    out
}

async fn apply(
    runner: &dyn CommandRunner,
    reg: &SafeRegistry,
    cfg: &ModuleConfig,
    targets: &[FirewallProfileName],
    flag: &str,
    ok_pfx: &str,
    still: impl Fn(&FirewallSnapshot, FirewallProfileName) -> bool,
) -> Result<String, String> {
    if let Ok(Some(SERVICE_DISABLED)) = service::start_type(runner, "mpssvc").await {
        return Err("MpsSvc is disabled.".into());
    }
    if let Ok(Some(st)) = service::state(runner, "mpssvc").await
        && !matches!(st, SERVICE_RUNNING | SERVICE_START_PENDING)
    {
        if !cfg.auto_restart_services {
            return Err("MpsSvc is stopped and auto-restart is off.".into());
        }
        let _ = runner
            .run("net.exe", &["start", "mpssvc"], Duration::from_secs(20))
            .await;
        if !matches!(
            service::state(runner, "mpssvc").await,
            Ok(Some(SERVICE_RUNNING | SERVICE_START_PENDING))
        ) {
            return Err("Could not start MpsSvc.".into());
        }
    }
    let baks: Vec<_> = targets
        .iter()
        .map(|&p| {
            BackupSpec::key(
                p.registry_key(),
                RegView::Default,
                format!("Before firewall change ({})", p.as_str()),
            )
        })
        .collect();
    let script = format!(
        "Set-NetFirewallProfile -Name @({}) {flag} -ErrorAction Stop",
        targets
            .iter()
            .map(|p| format!("'{}'", p.as_str()))
            .collect::<Vec<_>>()
            .join(",")
    );
    let (_, out) = reg
        .run_with_backups(&baks, || {
            runner.run_powershell(&script, Duration::from_secs(20))
        })
        .await
        .map_err(|e| e.to_string())?;
    if !out.success {
        return Err(format!(
            "Set-NetFirewallProfile failed: {}",
            out.error_detail()
        ));
    }
    let after = read_firewall_snapshot(runner, reg).await?;
    if targets.iter().any(|&t| still(&after, t)) {
        return Err("Firewall change did not persist on readback.".into());
    }
    Ok(format!(
        "{ok_pfx}: {}.{}",
        names(targets),
        super::backup_note(
            cfg.auto_backup_registry,
            " A registry backup was taken first."
        )
    ))
}

pub(crate) async fn fix(
    runner: &dyn CommandRunner,
    reg: &SafeRegistry,
    cfg: &ModuleConfig,
    id: &str,
) -> Result<String, String> {
    let before = read_firewall_snapshot(runner, reg).await?;
    match id {
        FIREWALL_PROFILES_DISABLED_ID => {
            if !before.security_center_ok
                || !active_third_party_firewalls(&before.third_party_firewalls).is_empty()
            {
                return Err("Aborted: third-party firewall check failed or active.".into());
            }
            let t = raw_disabled_profiles(&before.profiles);
            if t.is_empty() {
                return Ok("All profiles already enabled.".into());
            }
            apply(
                runner,
                reg,
                cfg,
                &t,
                "-Enabled True",
                "Re-enabled Firewall for",
                |a, p| {
                    !a.profiles
                        .iter()
                        .any(|x| x.profile == p && x.enabled == Some(true))
                },
            )
            .await
        }
        FIREWALL_BLOCK_OUTBOUND_ID => {
            let t = outbound_locked_profiles(&before);
            if t.is_empty() {
                return Ok("No profile blocks outbound traffic.".into());
            }
            apply(
                runner,
                reg,
                cfg,
                &t,
                "-DefaultOutboundAction Allow",
                "Restored Allow outbound for",
                |a, p| {
                    a.profiles
                        .iter()
                        .any(|x| x.profile == p && x.default_outbound == OutboundAction::Block)
                },
            )
            .await
        }
        _ => Err(format!("Unknown firewall id: {id}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safety::reg_backup::RegBackupManager;
    use crate::utils::cmd::{CmdOutput, MockCommandRunner};
    use crate::utils::decode::{CodePage, decode_output_in};
    use crate::utils::registry::InMemoryRegistryStore;
    use crate::utils::service::test_support::{sc_qc_output, sc_query_output};
    use crate::utils::test_tmp::TempDir;

    const REAL_FW: &[u8] =
        include_bytes!("../../../tests/fixtures/console/powershell_firewall_status.bin");
    const FW_OFF: &str = r#"{"fw_ok":true,"profiles":[{"name":"Private","enabled":"False","default_outbound":"Allow"}],"active_categories":["Private"],"sc_ok":true,"products":[]}"#;
    const FW_3P: &str = r#"{"fw_ok":true,"profiles":[{"name":"Private","enabled":"False","default_outbound":"Allow"}],"active_categories":["Private"],"sc_ok":true,"products":[{"state":266240,"guid":"{1}","name":"ESET"}]}"#;
    const FW_BLK: &str = r#"{"fw_ok":true,"profiles":[{"name":"Private","enabled":"True","default_outbound":"Block"}],"active_categories":["Private"],"sc_ok":true,"products":[]}"#;

    fn fw_mock(json: &str, st: u32) -> MockCommandRunner {
        let m = MockCommandRunner::new();
        m.add_response("Get-NetFirewallProfile", CmdOutput::ok(json));
        m.add_response("sc.exe qc mpssvc", CmdOutput::ok(sc_qc_output("mpssvc", 2)));
        m.add_response(
            "sc.exe query mpssvc",
            CmdOutput::ok(sc_query_output("mpssvc", st)),
        );
        m
    }

    #[tokio::test]
    async fn firewall_fixture_scan_and_fix() {
        assert_eq!(
            crate::utils::cmd::powershell_parse_errors(FIREWALL_STATUS_SCRIPT).await,
            0
        );
        let text = decode_output_in(REAL_FW, CodePage::of("powershell"));
        assert!(
            parse_firewall_status_json(&text).unwrap().profiles.len() == 3
                && decode_product_state(266_240) == SecurityCenterProductState::On
        );
        let cfg = ModuleConfig::default();
        let sc_f = r#"{"fw_ok":true,"profiles":[{"name":"Private","enabled":"False","default_outbound":"Allow"}],"sc_ok":false,"products":[]}"#;
        for (out, exp, note, fb) in [
            (CmdOutput::ok(text), None, None, false),
            (
                CmdOutput::ok(FW_OFF),
                Some((FIREWALL_PROFILES_DISABLED_ID, Severity::Critical)),
                None,
                false,
            ),
            (CmdOutput::ok(FW_3P), None, None, false),
            (
                CmdOutput::ok(sc_f),
                None,
                Some(FIREWALL_SECURITY_CENTER_NOT_CHECKED),
                false,
            ),
            (
                CmdOutput::ok(FW_BLK),
                Some((FIREWALL_BLOCK_OUTBOUND_ID, Severity::Warning)),
                None,
                false,
            ),
            (
                CmdOutput::failed(1, "d"),
                Some((FIREWALL_BLOCK_OUTBOUND_ID, Severity::Warning)),
                None,
                true,
            ),
        ] {
            let m = MockCommandRunner::new();
            m.add_response("Get-NetFirewallProfile", out);
            let s = InMemoryRegistryStore::new();
            if fb {
                s.insert_dword(PRIVATE_KEY, "EnableFirewall", 1);
                s.insert_dword(PRIVATE_KEY, "DefaultOutboundAction", 1);
            }
            let nc = Unchecked::default();
            let i = scan(&m, &super::super::test_reg(&s, false, None), &cfg, &nc).await;
            assert!(
                i.first().map(|x| (x.id.as_str(), x.severity)) == exp
                    && nc.notes() == note.into_iter().collect::<Vec<_>>()
            );
        }
        let d = TempDir::new("fw");
        let b1 = d.path().join("b1");
        let m = fw_mock(FW_OFF, SERVICE_RUNNING);
        let s = InMemoryRegistryStore::new();
        s.insert_dword(PRIVATE_KEY, "EnableFirewall", 0);
        m.add_response("Set-NetFirewallProfile", CmdOutput::ok(""));
        m.add_response_after("Set-NetFirewallProfile", "Get-NetFirewallProfile", CmdOutput::ok(r#"{"fw_ok":true,"profiles":[{"name":"Private","enabled":"True","default_outbound":"Allow"}],"sc_ok":true,"products":[]}"#));
        fix(
            &m,
            &super::super::test_reg(&s, true, Some(&b1)),
            &cfg,
            FIREWALL_PROFILES_DISABLED_ID,
        )
        .await
        .unwrap();
        assert_eq!(
            RegBackupManager::with_dir(b1).list_backups()[0].key_path,
            PRIVATE_KEY
        );
        for (json, st, bak, rs, set) in [
            (FW_OFF, SERVICE_RUNNING, true, true, false),
            (FW_OFF, SERVICE_RUNNING, false, true, true),
            (FW_3P, SERVICE_RUNNING, false, true, false),
            (FW_OFF, service::SERVICE_STOPPED, false, false, false),
        ] {
            let mm = fw_mock(json, st);
            let ss = InMemoryRegistryStore::new();
            ss.insert_dword(PRIVATE_KEY, "EnableFirewall", 0);
            ss.fail_exports_matching("StandardProfile", "d");
            mm.add_response("Set-NetFirewallProfile", CmdOutput::ok(""));
            let c = ModuleConfig {
                auto_backup_registry: bak,
                auto_restart_services: rs,
                ..cfg
            };
            assert!(
                fix(
                    &mm,
                    &super::super::test_reg(&ss, bak, Some(&d.path().join("x"))),
                    &c,
                    FIREWALL_PROFILES_DISABLED_ID
                )
                .await
                .is_err()
                    && mm
                        .executed()
                        .iter()
                        .any(|x| x.contains("Set-NetFirewallProfile"))
                        == set
            );
        }
    }
}
