//! BCD `hypervisorlaunchtype = Off` trap when Hyper-V, WSL2, or Windows Sandbox
//! optional features are enabled.
//!
//! Gaming/latency tweak guides and third-party hypervisor workarounds often run
//! `bcdedit /set hypervisorlaunchtype off`, which silently breaks Hyper-V,
//! WSL2 (`VirtualMachinePlatform` / `Microsoft-Windows-Subsystem-Linux`), and
//! Windows Sandbox (`Containers-DisposableClientVM`).
//!
//! Primary inspection queries WMI `ROOT\WMI` `BcdStore` using Microsoft's
//! official language-neutral element ID (`0x250000F0`,
//! `BcdOSLoaderInteger_HypervisorLaunchType`), with a `bcdedit /enum {current}`
//! fallback. Optional feature state is queried language-neutrally via CIM
//! `Win32_OptionalFeature` (`InstallState == 1`), with a
//! `DISM /Online /Get-Features /Format:Table /English` fallback. Any failed or
//! refused query records an `Unchecked` note rather than assuming healthy.

use crate::engine::issue::{Issue, RepairBenefit, RepairPhase, RiskScore, Severity};
use crate::modules::{ModuleConfig, Unchecked, dism_finished};
use crate::utils::cmd::CommandRunner;
use serde::Deserialize;
use std::path::Path;
use std::time::Duration;

/// Official Microsoft `BcdOSLoaderInteger_HypervisorLaunchType` element type
/// (`0` = Off, `1` = Auto).
pub const BCD_TYPE_HYPERVISOR_LAUNCH_TYPE: u32 = 0x2500_00F0;

pub const HYPERVISOR_LAUNCH_OFF_ID: &str = "tweak_hypervisor_launch_off";
pub const HYPERVISOR_NOT_CHECKED: &str = "BCD hypervisor launch setting was not checked: neither BCD state nor virtualization optional features could be queried.";

/// Windows optional features that require the Windows Hypervisor to run.
pub const HYPERVISOR_REQUIRED_FEATURES: &[&str] = &[
    "Microsoft-Hyper-V",
    "Microsoft-Hyper-V-Hypervisor",
    "Microsoft-Hyper-V-All",
    "VirtualMachinePlatform",
    "Microsoft-Windows-Subsystem-Linux",
    "Containers-DisposableClientVM",
];

/// Language-neutral WMI `ROOT\WMI` `BcdStore` query for
/// `BcdOSLoaderInteger_HypervisorLaunchType` (`0x250000F0`) on `{current}`.
const HYPERVISOR_BCD_WMI_SCRIPT: &str = r#"try {
  $cls = Get-CimClass -Namespace 'root/wmi' -ClassName BcdStore -ErrorAction Stop
  $sr = Invoke-CimMethod -CimClass $cls -MethodName OpenStore -Arguments @{ File = '' } -ErrorAction Stop
  if (-not $sr.ReturnValue -or -not $sr.Store) { throw 'OpenStore failed' }
  $or = Invoke-CimMethod -InputObject $sr.Store -MethodName OpenObject -Arguments @{ Id = '{fa926493-6f1c-4193-a414-58f0b2456d1e}' } -ErrorAction Stop
  if (-not $or.ReturnValue -or -not $or.Object) { throw 'OpenObject failed' }
  $er = Invoke-CimMethod -InputObject $or.Object -MethodName EnumerateElements -ErrorAction Stop
  if (-not $er.ReturnValue) { throw 'EnumerateElements failed' }
  $val = $null
  foreach ($el in @($er.Elements)) {
    if ([uint32]$el.Type -eq 0x250000F0 -and $null -ne $el.PSObject.Properties['Integer'] -and $null -ne $el.Integer) {
      $val = [string]$el.Integer
      break
    }
  }
  [PSCustomObject]@{ ok = $true; hypervisorlaunchtype = $val } | ConvertTo-Json -Compress
} catch {
  [PSCustomObject]@{ ok = $false; error = $_.Exception.Message } | ConvertTo-Json -Compress
}"#;

/// Language-neutral CIM `Win32_OptionalFeature` query returning enabled
/// Hyper-V / WSL2 / Windows Sandbox features (`InstallState == 1`).
const VIRTUALIZATION_FEATURES_SCRIPT: &str = r#"try {
  $wanted = @('Microsoft-Hyper-V','Microsoft-Hyper-V-Hypervisor','Microsoft-Hyper-V-All','VirtualMachinePlatform','Microsoft-Windows-Subsystem-Linux','Containers-DisposableClientVM')
  $enabled = @(Get-CimInstance -ClassName Win32_OptionalFeature -ErrorAction Stop | Where-Object { $wanted -contains $_.Name -and [int]$_.InstallState -eq 1 } | ForEach-Object { [string]$_.Name })
  [PSCustomObject]@{ ok = $true; enabled = $enabled } | ConvertTo-Json -Compress
} catch {
  [PSCustomObject]@{ ok = $false; error = $_.Exception.Message } | ConvertTo-Json -Compress
}"#;

/// Parsed state of BCD `{current}` `hypervisorlaunchtype`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HypervisorLaunchType {
    /// Element absent on `{current}` (Windows default).
    NotSet,
    /// `0` / `Off`.
    Off,
    /// `1` / `Auto`.
    Auto,
    /// Any other or unrecognized value (fail safe: never invent a finding).
    Unknown,
}

#[derive(Debug, Deserialize)]
struct RawHypervisorBcdResponse {
    ok: bool,
    #[serde(default)]
    hypervisorlaunchtype: Option<serde_json::Value>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawFeaturesResponse {
    ok: bool,
    #[serde(default)]
    enabled: serde_json::Value,
    #[serde(default)]
    error: Option<String>,
}

fn parse_bcd_u64(raw: &serde_json::Value) -> Option<u64> {
    match raw {
        serde_json::Value::Number(n) => n.as_u64(),
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            if let Some(hex) = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
            {
                u64::from_str_radix(hex, 16).ok()
            } else {
                trimmed.parse::<u64>().ok()
            }
        }
        _ => None,
    }
}

/// Parse the JSON emitted by `HYPERVISOR_BCD_WMI_SCRIPT`.
pub fn parse_hypervisor_bcd_wmi_json(stdout: &str) -> Result<HypervisorLaunchType, String> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Err("BcdStore WMI hypervisor query returned empty output".to_string());
    }
    let resp: RawHypervisorBcdResponse = serde_json::from_str(trimmed)
        .map_err(|e| format!("Could not parse BcdStore hypervisor JSON: {e}"))?;
    if !resp.ok {
        return Err(resp
            .error
            .unwrap_or_else(|| "BcdStore WMI hypervisor query failed".to_string()));
    }
    match resp.hypervisorlaunchtype {
        None | Some(serde_json::Value::Null) => Ok(HypervisorLaunchType::NotSet),
        Some(ref v) => match parse_bcd_u64(v) {
            Some(0) => Ok(HypervisorLaunchType::Off),
            Some(1) => Ok(HypervisorLaunchType::Auto),
            _ => Ok(HypervisorLaunchType::Unknown),
        },
    }
}

/// Parse `bcdedit.exe /enum {current}` output for `hypervisorlaunchtype`.
pub fn parse_bcdedit_hypervisor(stdout: &str) -> Result<HypervisorLaunchType, String> {
    let mut saw_bcd_entry = false;
    let mut launch = HypervisorLaunchType::NotSet;

    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(name) = parts.next() else {
            continue;
        };
        let rest = line[name.len()..].trim();
        if rest.is_empty() {
            continue;
        }
        let rest_lower = rest.to_ascii_lowercase();
        if rest_lower == "{current}"
            || rest_lower == "{fa926493-6f1c-4193-a414-58f0b2456d1e}"
            || rest_lower.starts_with("partition=")
            || rest_lower.starts_with("vhd=")
            || rest_lower.contains(r"\winload.")
        {
            saw_bcd_entry = true;
        }
        match name.to_ascii_lowercase().as_str() {
            "identifier" | "device" | "path" | "osdevice" | "systemroot" => {
                saw_bcd_entry = true;
            }
            "hypervisorlaunchtype" => {
                saw_bcd_entry = true;
                launch = match rest.to_lowercase().as_str() {
                    "off" | "0" | "aus" | "désactivé" | "desactivado" | "disattivato"
                    | "desativado" | "uit" | "выкл" | "выкл." => HypervisorLaunchType::Off,
                    // Match localized Windows `bcdedit` `Auto` labels across EN,
                    // DE/NL, FR, ES/PT, IT, RU, and other common display languages.
                    "auto"
                    | "1"
                    | "automatisch"
                    | "automatique"
                    | "automático"
                    | "automatico"
                    | "авто"
                    | "авто."
                    | "автоматически"
                    | "automatyczny"
                    | "automatycznie"
                    | "automatisk"
                    | "otomatik"
                    | "automaticky"
                    | "automatický"
                    | "automatikus"
                    | "automaattinen"
                    | "自動"
                    | "自动"
                    | "자동" => HypervisorLaunchType::Auto,
                    _ => HypervisorLaunchType::Unknown,
                };
            }
            _ => {}
        }
    }

    if !saw_bcd_entry {
        return Err("bcdedit /enum {current} returned no recognizable BCD entry".to_string());
    }
    Ok(launch)
}

fn normalize_enabled_features(raw: Vec<String>) -> Vec<String> {
    let mut matched = Vec::new();
    for item in raw {
        if let Some(&canonical) = HYPERVISOR_REQUIRED_FEATURES
            .iter()
            .find(|&&f| f.eq_ignore_ascii_case(item.trim()))
            && !matched
                .iter()
                .any(|existing: &String| existing == canonical)
        {
            matched.push(canonical.to_string());
        }
    }
    matched.sort();
    matched
}

/// Parse the JSON emitted by `VIRTUALIZATION_FEATURES_SCRIPT`.
pub fn parse_virtualization_features_json(stdout: &str) -> Result<Vec<String>, String> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Err("Win32_OptionalFeature query returned empty output".to_string());
    }
    let resp: RawFeaturesResponse = serde_json::from_str(trimmed)
        .map_err(|e| format!("Could not parse optional features JSON: {e}"))?;
    if !resp.ok {
        return Err(resp
            .error
            .unwrap_or_else(|| "Win32_OptionalFeature query failed".to_string()));
    }
    let names = match resp.enabled {
        serde_json::Value::Null => Vec::new(),
        serde_json::Value::String(s) => vec![s],
        serde_json::Value::Array(arr) => arr
            .into_iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        other => {
            return Err(format!("Unexpected enabled features payload: {other}"));
        }
    };
    Ok(normalize_enabled_features(names))
}

/// Fallback parser for `DISM /Online /Get-Features /Format:Table /English`.
pub fn parse_dism_features_table(stdout: &str) -> Result<Vec<String>, String> {
    let mut saw_table = false;
    let mut enabled = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        let Some((left, right)) = trimmed.split_once('|') else {
            continue;
        };
        let name = left.trim();
        let state = right.trim();
        if name.eq_ignore_ascii_case("Feature Name")
            || (name.chars().all(|c| c == '-') && !name.is_empty())
        {
            saw_table = true;
            continue;
        }
        saw_table = true;
        if state.eq_ignore_ascii_case("Enabled") {
            enabled.push(name.to_string());
        }
    }
    if !saw_table {
        return Err("DISM /Get-Features returned no recognizable feature table".to_string());
    }
    Ok(normalize_enabled_features(enabled))
}

async fn read_hypervisor_launch_type(
    runner: &dyn CommandRunner,
) -> Result<HypervisorLaunchType, String> {
    let wmi_err = match runner
        .query_powershell(HYPERVISOR_BCD_WMI_SCRIPT, Duration::from_secs(20))
        .await
    {
        Ok(out) if out.success => match parse_hypervisor_bcd_wmi_json(&out.stdout) {
            Ok(state) => return Ok(state),
            Err(e) => e,
        },
        Ok(out) => format!(
            "BcdStore WMI failed (exit code {:?}): {}",
            out.exit_code,
            out.stderr.trim()
        ),
        Err(e) => e,
    };

    let out = runner
        .run(
            "bcdedit.exe",
            &["/enum", "{current}"],
            Duration::from_secs(15),
        )
        .await
        .map_err(|e| format!("{wmi_err}; bcdedit fallback failed: {e}"))?;
    if !out.success {
        return Err(format!(
            "{wmi_err}; bcdedit /enum {{current}} failed (exit code {:?}): {}",
            out.exit_code,
            out.stderr.trim()
        ));
    }
    parse_bcdedit_hypervisor(&out.stdout)
        .map_err(|e| format!("{wmi_err}; bcdedit fallback failed: {e}"))
}

async fn query_enabled_virtualization_features(
    runner: &dyn CommandRunner,
) -> Result<Vec<String>, String> {
    let cim_err = match runner
        .query_powershell(VIRTUALIZATION_FEATURES_SCRIPT, Duration::from_secs(25))
        .await
    {
        Ok(out) if out.success => match parse_virtualization_features_json(&out.stdout) {
            Ok(feats) => return Ok(feats),
            Err(e) => e,
        },
        Ok(out) => format!(
            "Win32_OptionalFeature query failed (exit code {:?}): {}",
            out.exit_code,
            out.stderr.trim()
        ),
        Err(e) => e,
    };

    let out = runner
        .run(
            "dism.exe",
            &["/Online", "/Get-Features", "/Format:Table", "/English"],
            Duration::from_secs(45),
        )
        .await
        .map_err(|e| format!("{cim_err}; DISM fallback failed: {e}"))?;
    if !dism_finished(&out) {
        return Err(format!(
            "{cim_err}; DISM /Get-Features failed (exit code {:?}): {}",
            out.exit_code,
            out.stderr.trim()
        ));
    }
    parse_dism_features_table(&out.stdout)
        .map_err(|e| format!("{cim_err}; DISM fallback failed: {e}"))
}

fn build_issue(config: &ModuleConfig, backup_dir: &Path, enabled_features: &[String]) -> Issue {
    let mut steps = Vec::new();
    if config.auto_backup_registry {
        steps.push(format!(
            "Back up the current BCD store via bcdedit /export into {}",
            backup_dir.display()
        ));
    }
    steps.push(
        "Suspend BitLocker protection for one reboot if active on the system volume (manage-bde -protectors -disable <drive> -rc 1)"
            .to_string(),
    );
    steps.push("bcdedit /set {current} hypervisorlaunchtype auto".to_string());
    steps.push("Read {current} back and confirm hypervisorlaunchtype is set to Auto".to_string());
    steps.push("Restart Windows for the hypervisor boot setting to take effect".to_string());

    let mut issue = Issue::new(
        HYPERVISOR_LAUNCH_OFF_ID,
        "tweaks",
        "Windows Hypervisor is disabled in BCD while virtualization features are enabled",
        "Tweaks & Policies",
        Severity::Warning,
        RiskScore::High,
        format!(
            "The Windows boot entry sets 'hypervisorlaunchtype = Off' while virtualization features ({}) are installed and enabled. With the hypervisor switched off at boot, Hyper-V, WSL2, and Windows Sandbox fail to start. Changing hypervisorlaunchtype affects BitLocker boot measurements (PCR 11), so WinMedic suspends BitLocker for one reboot if active before applying the change. Leave unticked only if you deliberately disabled the Windows hypervisor for an older third-party VM engine.",
            enabled_features.join(", ")
        ),
        format!(
            "BCD {{current}} element 0x{BCD_TYPE_HYPERVISOR_LAUNCH_TYPE:08X} (hypervisorlaunchtype) = Off (0)\nEnabled virtualization features: {}",
            enabled_features.join(", ")
        ),
        "Set hypervisorlaunchtype back to Auto on {current} and restart Windows",
        steps,
    )
    .with_requires_reboot(true)
    .with_repair_phase(RepairPhase::PoliciesAndServices)
    .with_benefit(RepairBenefit::WindowsParts);
    issue.is_selected = false;
    issue
}

pub(crate) fn handles_issue(issue_id: &str) -> bool {
    issue_id == HYPERVISOR_LAUNCH_OFF_ID
}

/// Scan `{current}` BCD for `hypervisorlaunchtype = Off` while Hyper-V, WSL2,
/// or Windows Sandbox optional features are enabled.
pub(crate) async fn scan(
    runner: &dyn CommandRunner,
    config: &ModuleConfig,
    backup_dir: &Path,
    not_checked: &Unchecked,
) -> Vec<Issue> {
    let launch = match read_hypervisor_launch_type(runner).await {
        Ok(state) => state,
        Err(_) => {
            not_checked.push(HYPERVISOR_NOT_CHECKED);
            return Vec::new();
        }
    };

    if launch != HypervisorLaunchType::Off {
        return Vec::new();
    }

    match query_enabled_virtualization_features(runner).await {
        Ok(enabled) if !enabled.is_empty() => vec![build_issue(config, backup_dir, &enabled)],
        Ok(_) => Vec::new(),
        Err(_) => {
            not_checked.push(HYPERVISOR_NOT_CHECKED);
            Vec::new()
        }
    }
}

/// Restore `bcdedit /set {current} hypervisorlaunchtype auto`, backing up the
/// BCD store first when `config.auto_backup_registry` is enabled, suspending
/// BitLocker for one reboot if active on the system volume (since
/// `hypervisorlaunchtype` is measured into BitLocker PCR 11), and verifying by
/// reading `{current}` back.
pub(crate) async fn fix(
    runner: &dyn CommandRunner,
    config: &ModuleConfig,
    backup_dir: &Path,
    windows_root: &Path,
) -> Result<String, String> {
    match read_hypervisor_launch_type(runner).await? {
        HypervisorLaunchType::Auto => {
            return Ok(
                "BCD hypervisorlaunchtype is already set to Auto - nothing to change.".to_string(),
            );
        }
        HypervisorLaunchType::Off => {}
        _ => {
            return Ok(
                "BCD hypervisorlaunchtype is no longer set to Off - nothing to change.".to_string(),
            );
        }
    }

    let mut backup_note = String::new();
    if config.auto_backup_registry {
        let backup_path =
            super::export_bcd_backup(runner, backup_dir, "hypervisorlaunchtype").await?;
        backup_note = format!(" A BCD backup was saved to {}.", backup_path.display());
    }

    // `hypervisorlaunchtype` (0x250000F0) is part of the BitLocker BCD
    // validation profile (PCR 11). Suspend BitLocker for one reboot if active
    // so changing it does not trigger the 48-digit BitLocker recovery screen.
    let bitlocker = super::run_bitlocker_guarded_bcd_mutation(
        runner,
        windows_root,
        Some("changing 'hypervisorlaunchtype'"),
        &["/set", "{current}", "hypervisorlaunchtype", "auto"],
        || async {
            match read_hypervisor_launch_type(runner).await? {
                HypervisorLaunchType::Auto => Ok(()),
                other => Err(format!(
                    "bcdedit accepted the change, but hypervisorlaunchtype still reads {other:?} on {{current}}."
                )),
            }
        },
    )
    .await?;

    Ok(format!(
        "Set hypervisorlaunchtype to Auto on {{current}}.{backup_note}{} Restart Windows for the change to take effect.",
        bitlocker.note
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::cmd::{CmdOutput, MockCommandRunner, powershell_parse_errors};
    use crate::utils::decode::{CodePage, decode_output_in};
    use crate::utils::test_tmp::TempDir;

    const POWERSHELL_VIRT_FEATURES_REAL: &[u8] =
        include_bytes!("../../../tests/fixtures/console/powershell_virtualization_features.bin");
    const SET_AUTO: &str = "bcdedit.exe /set {current} hypervisorlaunchtype auto";
    const BDE_DISABLE: &str = "manage-bde.exe -protectors -disable C: -rc 1";
    const BDE_ENABLE: &str = "manage-bde.exe -protectors -enable C:";

    fn hv_mock(bl_status: &str) -> MockCommandRunner {
        let m = MockCommandRunner::new();
        m.add_response(
            "BcdStore",
            CmdOutput::ok(r#"{"ok":true,"hypervisorlaunchtype":"0"}"#),
        );
        m.add_response(
            "Win32_EncryptableVolume",
            CmdOutput::ok(format!("{bl_status}\n")),
        );
        m
    }

    #[tokio::test]
    async fn scripts_parse_and_parsers_cover_fixture_and_locales() {
        assert_eq!(powershell_parse_errors(HYPERVISOR_BCD_WMI_SCRIPT).await, 0);
        assert_eq!(
            powershell_parse_errors(VIRTUALIZATION_FEATURES_SCRIPT).await,
            0
        );

        let decoded = decode_output_in(POWERSHELL_VIRT_FEATURES_REAL, CodePage::of("powershell"));
        let enabled = parse_virtualization_features_json(&decoded).unwrap();
        for f in [
            "VirtualMachinePlatform",
            "Microsoft-Windows-Subsystem-Linux",
            "Containers-DisposableClientVM",
            "Microsoft-Hyper-V",
        ] {
            assert!(enabled.contains(&f.to_string()), "{f}");
        }

        for (raw, expected) in [
            (
                r#"{"ok":true,"hypervisorlaunchtype":"0"}"#,
                Some(HypervisorLaunchType::Off),
            ),
            (
                r#"{"ok":true,"hypervisorlaunchtype":1}"#,
                Some(HypervisorLaunchType::Auto),
            ),
            (
                r#"{"ok":true,"hypervisorlaunchtype":null}"#,
                Some(HypervisorLaunchType::NotSet),
            ),
            (r#"{"ok":false,"error":"denied"}"#, None),
        ] {
            assert_eq!(parse_hypervisor_bcd_wmi_json(raw).ok(), expected, "{raw}");
        }

        for (label, expected) in [
            ("Aus", HypervisorLaunchType::Off),
            ("Auto", HypervisorLaunchType::Auto),
            ("Automatisch", HypervisorLaunchType::Auto),
            ("Automatique", HypervisorLaunchType::Auto),
            ("Automático", HypervisorLaunchType::Auto),
            ("Automatico", HypervisorLaunchType::Auto),
            ("Авто", HypervisorLaunchType::Auto),
            ("Автоматически", HypervisorLaunchType::Auto),
            ("MysteryMode", HypervisorLaunchType::Unknown),
        ] {
            let dump = format!("identifier {{current}}\r\nhypervisorlaunchtype {label}\r\n");
            assert_eq!(
                parse_bcdedit_hypervisor(&dump).unwrap(),
                expected,
                "{label}"
            );
        }
        assert_eq!(
            parse_bcdedit_hypervisor("Bezeichner {current}\r\nGerät partition=C:\r\n").unwrap(),
            HypervisorLaunchType::NotSet
        );
        assert!(parse_bcdedit_hypervisor("Access denied.").is_err());

        assert_eq!(
            parse_virtualization_features_json(
                r#"{"ok":true,"enabled":"Containers-DisposableClientVM"}"#
            )
            .unwrap(),
            vec!["Containers-DisposableClientVM"]
        );
        assert!(parse_virtualization_features_json(r#"{"ok":false,"error":"WMI down"}"#).is_err());
        assert_eq!(parse_dism_features_table("Feature Name | State\r\n---|---\r\nMicrosoft-Hyper-V-All | Enabled\r\nContainers-DisposableClientVM | Disabled\r\nVirtualMachinePlatform | Enabled\r\n").unwrap(), vec!["Microsoft-Hyper-V-All", "VirtualMachinePlatform"]);
        assert!(parse_dism_features_table("Error: 740 Elevation required").is_err());
    }

    #[tokio::test]
    async fn scan_gates_on_hypervisor_features_fallback_and_unchecked() {
        let dir = TempDir::new("bcd_hv_scan");
        let cfg = ModuleConfig::default();

        // Off + WSL2 enabled -> High risk, unticked, reboot, Phase 2.
        let m = hv_mock("OFF");
        m.add_response(
            "Win32_OptionalFeature",
            CmdOutput::ok(r#"{"ok":true,"enabled":"VirtualMachinePlatform"}"#),
        );
        let nc = Unchecked::default();
        let issues = scan(&m, &cfg, dir.path(), &nc).await;
        assert!(nc.notes().is_empty() && issues.len() == 1);
        let i = &issues[0];
        assert_eq!(
            (
                i.id.as_str(),
                i.risk_score,
                i.is_selected,
                i.requires_reboot
            ),
            (HYPERVISOR_LAUNCH_OFF_ID, RiskScore::High, false, true)
        );
        assert_eq!(i.effective_repair_phase(), RepairPhase::PoliciesAndServices);
        assert!(handles_issue(&i.id));

        // Off + no features, and Auto (skips feature query) -> clean.
        let no_feat = hv_mock("OFF");
        no_feat.add_response(
            "Win32_OptionalFeature",
            CmdOutput::ok(r#"{"ok":true,"enabled":[]}"#),
        );
        assert!(
            scan(&no_feat, &cfg, dir.path(), &Unchecked::default())
                .await
                .is_empty()
        );

        let auto = MockCommandRunner::new();
        auto.add_response(
            "BcdStore",
            CmdOutput::ok(r#"{"ok":true,"hypervisorlaunchtype":"1"}"#),
        );
        assert!(
            scan(&auto, &cfg, dir.path(), &Unchecked::default())
                .await
                .is_empty()
        );
        assert_eq!(auto.executed().len(), 1);

        // Fallback to bcdedit + DISM.
        let fb = MockCommandRunner::new();
        fb.add_response("BcdStore", CmdOutput::failed(1, "WMI failed"));
        fb.add_response(
            "bcdedit.exe /enum",
            CmdOutput::ok("identifier {current}\r\nhypervisorlaunchtype Off\r\n"),
        );
        fb.add_response("Win32_OptionalFeature", CmdOutput::failed(1, "CIM failed"));
        fb.add_response(
            "dism.exe /Online /Get-Features",
            CmdOutput::ok(
                "Feature Name | State\r\n---|---\r\nContainers-DisposableClientVM | Enabled\r\n",
            ),
        );
        assert_eq!(
            scan(&fb, &cfg, dir.path(), &Unchecked::default())
                .await
                .len(),
            1
        );

        // Both fail -> Unchecked.
        let fail = MockCommandRunner::new();
        fail.add_response("BcdStore", CmdOutput::failed(1, "WMI failed"));
        fail.add_response("bcdedit.exe", CmdOutput::failed(1, "Access denied"));
        let nc = Unchecked::default();
        assert!(scan(&fail, &cfg, dir.path(), &nc).await.is_empty());
        assert_eq!(nc.notes(), vec![HYPERVISOR_NOT_CHECKED]);
    }

    #[tokio::test]
    async fn fix_bitlocker_safety_and_pcr11_rollback_matrix() {
        let dir = TempDir::new("bcd_hv_fix");
        let win = Path::new(r"C:\Windows");
        let no_bak = ModuleConfig {
            auto_backup_registry: false,
            ..ModuleConfig::default()
        };
        let with_bak = ModuleConfig::default();

        // Issue dry-run steps must order BitLocker suspend before bcdedit /set.
        let steps =
            build_issue(&with_bak, dir.path(), &["VirtualMachinePlatform".into()]).fix_steps;
        let bl_pos = steps
            .iter()
            .position(|s| s.contains("manage-bde -protectors -disable"))
            .unwrap();
        let set_pos = steps
            .iter()
            .position(|s| s.contains("bcdedit /set {current} hypervisorlaunchtype auto"))
            .unwrap();
        assert!(bl_pos < set_pos);

        // Backup export failure aborts before BitLocker suspension or /set.
        let exp_fail = hv_mock("PROTECTED");
        exp_fail.add_response("bcdedit.exe /export", CmdOutput::failed(1, "export failed"));
        assert!(
            fix(&exp_fail, &with_bak, &dir.path().join("exp"), win)
                .await
                .is_err()
        );
        assert!(
            !exp_fail
                .executed()
                .iter()
                .any(|c| c.contains("/set") || c.contains("manage-bde.exe"))
        );

        enum Mode {
            OffOk,
            ProtectedOk,
            ProtectedFrOk,
            SuspendFail,
            SuspendSpawnErr,
            SetFailRollbackOk,
            SetSpawnErrRollbackOk,
            SetFailRollbackFail,
            ReadbackOffNoRollback,
            ReadbackUnknownNoRollback,
            ReadbackErrNoRollback,
        }

        for (case, mode, expect_ok, expect_set, expect_enable) in [
            ("off_ok", Mode::OffOk, true, true, false),
            ("protected_ok", Mode::ProtectedOk, true, true, false),
            ("protected_fr_ok", Mode::ProtectedFrOk, true, true, false),
            (
                "suspend_fail_aborts",
                Mode::SuspendFail,
                false,
                false,
                false,
            ),
            (
                "suspend_spawn_err_aborts",
                Mode::SuspendSpawnErr,
                false,
                false,
                false,
            ),
            (
                "set_fail_rolls_back",
                Mode::SetFailRollbackOk,
                false,
                true,
                true,
            ),
            (
                "set_spawn_err_rolls_back",
                Mode::SetSpawnErrRollbackOk,
                false,
                true,
                true,
            ),
            (
                "set_fail_rollback_fail",
                Mode::SetFailRollbackFail,
                false,
                true,
                true,
            ),
            (
                "readback_off_no_rollback",
                Mode::ReadbackOffNoRollback,
                false,
                true,
                false,
            ),
            (
                "readback_unknown_no_rollback",
                Mode::ReadbackUnknownNoRollback,
                false,
                true,
                false,
            ),
            (
                "readback_err_no_rollback",
                Mode::ReadbackErrNoRollback,
                false,
                true,
                false,
            ),
        ] {
            let bl = if matches!(mode, Mode::OffOk) {
                "OFF"
            } else {
                "PROTECTED"
            };
            let m = hv_mock(bl);
            m.add_response("bcdedit.exe /export", CmdOutput::ok(""));
            if !matches!(
                mode,
                Mode::OffOk | Mode::SuspendFail | Mode::SuspendSpawnErr
            ) {
                m.add_response(BDE_DISABLE, CmdOutput::ok(""));
            }
            match mode {
                Mode::OffOk | Mode::ProtectedOk => {
                    m.add_response(SET_AUTO, CmdOutput::ok(""));
                    m.add_response_after(
                        "hypervisorlaunchtype auto",
                        "BcdStore",
                        CmdOutput::ok(r#"{"ok":true,"hypervisorlaunchtype":"1"}"#),
                    );
                }
                Mode::ProtectedFrOk => {
                    m.add_response(SET_AUTO, CmdOutput::ok(""));
                    m.add_response_after(
                        "hypervisorlaunchtype auto",
                        "BcdStore",
                        CmdOutput::ok(r#"{"ok":false,"error":"WMI"}"#),
                    );
                    m.add_response_after(
                        "hypervisorlaunchtype auto",
                        "bcdedit.exe /enum",
                        CmdOutput::ok(
                            "identificateur {current}\r\nhypervisorlaunchtype Automatique\r\n",
                        ),
                    );
                }
                Mode::SuspendFail => {
                    m.add_response(BDE_DISABLE, CmdOutput::failed(1, "Access denied"))
                }
                Mode::SuspendSpawnErr | Mode::SetSpawnErrRollbackOk => {
                    if matches!(mode, Mode::SetSpawnErrRollbackOk) {
                        m.add_response(BDE_ENABLE, CmdOutput::ok(""));
                    }
                }
                Mode::SetFailRollbackOk => {
                    m.add_response(SET_AUTO, CmdOutput::failed(1, "Access denied"));
                    m.add_response(BDE_ENABLE, CmdOutput::ok(""));
                }
                Mode::SetFailRollbackFail => {
                    m.add_response(SET_AUTO, CmdOutput::failed(1, "Access denied"));
                    m.add_response(BDE_ENABLE, CmdOutput::failed(1, "BitLocker unavailable"));
                }
                Mode::ReadbackOffNoRollback => m.add_response(SET_AUTO, CmdOutput::ok("")),
                Mode::ReadbackUnknownNoRollback => {
                    m.add_response(SET_AUTO, CmdOutput::ok(""));
                    m.add_response_after(
                        "hypervisorlaunchtype auto",
                        "BcdStore",
                        CmdOutput::ok(r#"{"ok":false,"error":"WMI"}"#),
                    );
                    m.add_response_after(
                        "hypervisorlaunchtype auto",
                        "bcdedit.exe /enum",
                        CmdOutput::ok(
                            "identifier {current}\r\nhypervisorlaunchtype Unrecognized\r\n",
                        ),
                    );
                }
                Mode::ReadbackErrNoRollback => {
                    m.add_response(SET_AUTO, CmdOutput::ok(""));
                    m.add_response_after(
                        "hypervisorlaunchtype auto",
                        "BcdStore",
                        CmdOutput::ok(r#"{"ok":false,"error":"WMI"}"#),
                    );
                    m.add_response_after(
                        "hypervisorlaunchtype auto",
                        "bcdedit.exe /enum",
                        CmdOutput::failed(1, "enum failed"),
                    );
                }
            }
            let res = fix(&m, &no_bak, &dir.path().join(case), win).await;
            assert_eq!(res.is_ok(), expect_ok, "{case}: {res:?}");
            let cmds = m.executed();
            assert_eq!(
                cmds.iter().any(|c| c.contains(SET_AUTO)),
                expect_set,
                "{case}: {cmds:?}"
            );
            // PCR 11: re-enable BitLocker ONLY when bcdedit /set failed, never after it succeeded.
            assert_eq!(
                cmds.iter().any(|c| c.contains(BDE_ENABLE)),
                expect_enable,
                "{case}: {cmds:?}"
            );
            if matches!(mode, Mode::ProtectedOk | Mode::SetFailRollbackOk) {
                let d = cmds.iter().position(|c| c.contains(BDE_DISABLE)).unwrap();
                let s = cmds.iter().position(|c| c.contains(SET_AUTO)).unwrap();
                assert!(d < s, "{case}: {cmds:?}");
            }
            if matches!(mode, Mode::SetFailRollbackFail) {
                assert!(
                    res.unwrap_err()
                        .contains("manage-bde -protectors -enable C:"),
                    "{case}"
                );
            }
        }
    }
}
