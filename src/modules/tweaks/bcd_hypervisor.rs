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
use crate::safety::reg_backup::RegBackupManager;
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

/// Parse the JSON emitted by [`HYPERVISOR_BCD_WMI_SCRIPT`].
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

/// Parse the JSON emitted by [`VIRTUALIZATION_FEATURES_SCRIPT`].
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

/// Whether `issue_id` belongs to this submodule.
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
        let stamp = chrono::Local::now().format("%Y%m%d_%H%M%S");
        let (_folder, backup_path) = RegBackupManager::with_dir(backup_dir.to_path_buf())
            .reserve_file_path(&format!("bcd_{stamp}_hypervisorlaunchtype"), "bak")
            .map_err(|e| {
                format!(
                    "Aborted: BCD backup folder could not be prepared ({e}). Nothing was changed."
                )
            })?;
        let backup_arg = backup_path.to_string_lossy().into_owned();
        let export_out = runner
            .run(
                "bcdedit.exe",
                &["/export", &backup_arg],
                Duration::from_secs(15),
            )
            .await?;
        if !export_out.success {
            return Err(format!(
                "Aborted: bcdedit /export failed (exit code {:?}): {}. Nothing was changed.",
                export_out.exit_code,
                [export_out.stderr.trim(), export_out.stdout.trim()]
                    .join(" ")
                    .trim()
            ));
        }
        backup_note = format!(" A BCD backup was saved to {}.", backup_path.display());
    }

    // `hypervisorlaunchtype` (0x250000F0) is part of the BitLocker BCD
    // validation profile (PCR 11). Suspend BitLocker for one reboot if active
    // so changing it does not trigger the 48-digit BitLocker recovery screen.
    let bitlocker = super::suspend_bitlocker_for_bcd_change(
        runner,
        windows_root,
        "changing 'hypervisorlaunchtype'",
    )
    .await?;

    let bcd_result: Result<(), String> = async {
        let out = runner
            .run(
                "bcdedit.exe",
                &["/set", "{current}", "hypervisorlaunchtype", "auto"],
                Duration::from_secs(15),
            )
            .await?;
        if !out.success {
            return Err(format!(
                "bcdedit /set {{current}} hypervisorlaunchtype auto failed (exit code {:?}): {}",
                out.exit_code,
                [out.stderr.trim(), out.stdout.trim()].join(" ").trim()
            ));
        }
        Ok(())
    }
    .await;

    if let Err(err) = bcd_result {
        return Err(bitlocker.rollback_on_error(runner, err).await);
    }

    // `bcdedit` already succeeded, so the BCD store may have been modified.
    // Never re-enable BitLocker protectors on verification read-back failures
    // or `Unknown` values: re-arming PCR 11 after a BCD change risks triggering
    // the 48-digit BitLocker recovery screen on the next reboot.
    match read_hypervisor_launch_type(runner).await {
        Ok(HypervisorLaunchType::Auto) => {}
        Ok(other) => {
            return Err(bitlocker.keep_suspended_on_verify_error(format!(
                "bcdedit accepted the change, but hypervisorlaunchtype still reads {other:?} on {{current}}."
            )));
        }
        Err(err) => {
            return Err(bitlocker.keep_suspended_on_verify_error(err));
        }
    }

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

    /// Real Windows 11 Pro `VIRTUALIZATION_FEATURES_SCRIPT` raw UTF-8 pipe bytes.
    const POWERSHELL_VIRT_FEATURES_REAL: &[u8] =
        include_bytes!("../../../tests/fixtures/console/powershell_virtualization_features.bin");

    /// Constructed `bcdedit /enum {current}` samples (real capture requires Administrator elevation).
    const BCDEDIT_GERMAN_OFF_CONSTRUCTED: &str = "\r\nWindows-Startladeprogramm\r\n-------------------------\r\n\
        Bezeichner              {current}\r\n\
        Pfad                    \\WINDOWS\\system32\\winload.efi\r\n\
        hypervisorlaunchtype    Aus\r\n";
    const BCDEDIT_ENGLISH_AUTO_CONSTRUCTED: &str =
        "identifier {current}\r\nhypervisorlaunchtype Auto\r\n";
    const BCDEDIT_ABSENT_CONSTRUCTED: &str = "Bezeichner {current}\r\nGerät partition=C:\r\n";

    /// Constructed `DISM /Online /Get-Features /Format:Table /English` sample
    /// (real capture requires Administrator elevation).
    const DISM_FEATURES_TABLE_CONSTRUCTED: &str = "\r\nDeployment Image Servicing and Management tool\r\n\
        Feature Name                                | State\r\n\
        --------------------------------------------|---------\r\n\
        Microsoft-Hyper-V-All                       | Enabled\r\n\
        Containers-DisposableClientVM               | Disabled\r\n\
        VirtualMachinePlatform                      | Enabled\r\n";

    #[tokio::test]
    async fn hypervisor_and_feature_scripts_have_zero_powershell_parse_errors() {
        assert_eq!(powershell_parse_errors(HYPERVISOR_BCD_WMI_SCRIPT).await, 0);
        assert_eq!(
            powershell_parse_errors(VIRTUALIZATION_FEATURES_SCRIPT).await,
            0
        );
    }

    #[test]
    fn parses_real_captured_virtualization_features_fixture() {
        let decoded = decode_output_in(POWERSHELL_VIRT_FEATURES_REAL, CodePage::of("powershell"));
        let enabled = parse_virtualization_features_json(&decoded).unwrap();
        assert!(enabled.contains(&"VirtualMachinePlatform".to_string()));
        assert!(enabled.contains(&"Microsoft-Windows-Subsystem-Linux".to_string()));
        assert!(enabled.contains(&"Containers-DisposableClientVM".to_string()));
        assert!(enabled.contains(&"Microsoft-Hyper-V".to_string()));
    }

    #[test]
    fn parses_wmi_json_and_multilingual_bcdedit_hypervisor_launch_type() {
        assert_eq!(
            parse_hypervisor_bcd_wmi_json(r#"{"ok":true,"hypervisorlaunchtype":"0"}"#).unwrap(),
            HypervisorLaunchType::Off
        );
        assert_eq!(
            parse_hypervisor_bcd_wmi_json(r#"{"ok":true,"hypervisorlaunchtype":1}"#).unwrap(),
            HypervisorLaunchType::Auto
        );
        assert_eq!(
            parse_hypervisor_bcd_wmi_json(r#"{"ok":true,"hypervisorlaunchtype":null}"#).unwrap(),
            HypervisorLaunchType::NotSet
        );
        assert!(parse_hypervisor_bcd_wmi_json(r#"{"ok":false,"error":"denied"}"#).is_err());

        assert_eq!(
            parse_bcdedit_hypervisor(BCDEDIT_GERMAN_OFF_CONSTRUCTED).unwrap(),
            HypervisorLaunchType::Off
        );
        assert_eq!(
            parse_bcdedit_hypervisor(BCDEDIT_ENGLISH_AUTO_CONSTRUCTED).unwrap(),
            HypervisorLaunchType::Auto
        );
        assert_eq!(
            parse_bcdedit_hypervisor(BCDEDIT_ABSENT_CONSTRUCTED).unwrap(),
            HypervisorLaunchType::NotSet
        );

        // Localized `Auto` labels across EN, DE, NL, FR, ES, IT, PT, and RU.
        for (locale, label) in [
            ("EN", "Auto"),
            ("DE/NL", "Automatisch"),
            ("FR", "Automatique"),
            ("ES/PT", "Automático"),
            ("IT/ES/PT-ascii", "Automatico"),
            ("RU-short", "Авто"),
            ("RU-full", "Автоматически"),
        ] {
            let dump = format!("identifier {{current}}\r\nhypervisorlaunchtype {label}\r\n");
            assert_eq!(
                parse_bcdedit_hypervisor(&dump).unwrap(),
                HypervisorLaunchType::Auto,
                "{locale} label '{label}' must parse as Auto"
            );
        }
        // Unrecognized localized text must still fail safe as Unknown.
        assert_eq!(
            parse_bcdedit_hypervisor(
                "identifier {current}\r\nhypervisorlaunchtype MysteryMode\r\n"
            )
            .unwrap(),
            HypervisorLaunchType::Unknown
        );

        assert!(parse_bcdedit_hypervisor("Access denied.").is_err());
    }

    #[test]
    fn parses_cim_and_dism_virtualization_features() {
        assert_eq!(
            parse_virtualization_features_json(
                r#"{"ok":true,"enabled":["VirtualMachinePlatform","Microsoft-Windows-Subsystem-Linux"]}"#
            )
            .unwrap(),
            vec![
                "Microsoft-Windows-Subsystem-Linux",
                "VirtualMachinePlatform"
            ]
        );
        // PowerShell single-string scalar serialization quirk.
        assert_eq!(
            parse_virtualization_features_json(
                r#"{"ok":true,"enabled":"Containers-DisposableClientVM"}"#
            )
            .unwrap(),
            vec!["Containers-DisposableClientVM"]
        );
        assert!(
            parse_virtualization_features_json(r#"{"ok":true,"enabled":[]}"#)
                .unwrap()
                .is_empty()
        );
        assert!(parse_virtualization_features_json(r#"{"ok":false,"error":"WMI down"}"#).is_err());

        assert_eq!(
            parse_dism_features_table(DISM_FEATURES_TABLE_CONSTRUCTED).unwrap(),
            vec!["Microsoft-Hyper-V-All", "VirtualMachinePlatform"]
        );
        assert!(parse_dism_features_table("Error: 740 Elevation required").is_err());
    }

    #[tokio::test]
    async fn scan_flags_only_when_hypervisor_off_and_virtualization_feature_enabled() {
        let dir = TempDir::new("bcd_hv_scan");

        // Off + WSL2 enabled -> High risk, unticked, requires reboot, Phase 2.
        let mock = MockCommandRunner::new();
        mock.add_response(
            "BcdStore",
            CmdOutput::ok(r#"{"ok":true,"hypervisorlaunchtype":"0"}"#),
        );
        mock.add_response(
            "Win32_OptionalFeature",
            CmdOutput::ok(r#"{"ok":true,"enabled":"VirtualMachinePlatform"}"#),
        );
        let unchecked = Unchecked::default();
        let issues = scan(&mock, &ModuleConfig::default(), dir.path(), &unchecked).await;
        assert!(unchecked.notes().is_empty());
        assert_eq!(issues.len(), 1);
        let issue = &issues[0];
        assert_eq!(issue.id, HYPERVISOR_LAUNCH_OFF_ID);
        assert_eq!(issue.risk_score, RiskScore::High);
        assert!(!issue.is_selected);
        assert!(issue.requires_reboot);
        assert_eq!(
            issue.effective_repair_phase(),
            RepairPhase::PoliciesAndServices
        );
        assert!(issue.description.contains("VirtualMachinePlatform"));
        assert!(handles_issue(&issue.id));

        // Off + NO virtualization features enabled -> healthy, no false positive.
        let mock_no_feats = MockCommandRunner::new();
        mock_no_feats.add_response(
            "BcdStore",
            CmdOutput::ok(r#"{"ok":true,"hypervisorlaunchtype":"0"}"#),
        );
        mock_no_feats.add_response(
            "Win32_OptionalFeature",
            CmdOutput::ok(r#"{"ok":true,"enabled":[]}"#),
        );
        let unchecked2 = Unchecked::default();
        assert!(
            scan(
                &mock_no_feats,
                &ModuleConfig::default(),
                dir.path(),
                &unchecked2
            )
            .await
            .is_empty()
        );
        assert!(unchecked2.notes().is_empty());

        // Auto -> healthy without even querying Win32_OptionalFeature.
        let mock_auto = MockCommandRunner::new();
        mock_auto.add_response(
            "BcdStore",
            CmdOutput::ok(r#"{"ok":true,"hypervisorlaunchtype":"1"}"#),
        );
        let unchecked3 = Unchecked::default();
        assert!(
            scan(
                &mock_auto,
                &ModuleConfig::default(),
                dir.path(),
                &unchecked3
            )
            .await
            .is_empty()
        );
        assert!(unchecked3.notes().is_empty());
        assert_eq!(mock_auto.executed().len(), 1);
    }

    #[tokio::test]
    async fn scan_falls_back_to_bcdedit_and_dism_and_records_unchecked_when_both_fail() {
        let dir = TempDir::new("bcd_hv_fallback");

        // WMI + CIM both fail -> falls back to bcdedit + DISM /English and succeeds.
        let mock = MockCommandRunner::new();
        mock.add_response("BcdStore", CmdOutput::failed(1, "WMI failed"));
        mock.add_response(
            "bcdedit.exe /enum",
            CmdOutput::ok("identifier {current}\r\nhypervisorlaunchtype Off\r\n"),
        );
        mock.add_response("Win32_OptionalFeature", CmdOutput::failed(1, "CIM failed"));
        mock.add_response(
            "dism.exe /Online /Get-Features",
            CmdOutput::ok(
                "Feature Name | State\r\n---|---\r\nContainers-DisposableClientVM | Enabled\r\n",
            ),
        );
        let unchecked = Unchecked::default();
        let issues = scan(&mock, &ModuleConfig::default(), dir.path(), &unchecked).await;
        assert!(unchecked.notes().is_empty());
        assert_eq!(issues.len(), 1);
        assert!(
            issues[0]
                .technical_details
                .contains("Containers-DisposableClientVM")
        );

        // Both WMI & bcdedit fail -> Unchecked.
        let mock_fail = MockCommandRunner::new();
        mock_fail.add_response("BcdStore", CmdOutput::failed(1, "WMI failed"));
        mock_fail.add_response("bcdedit.exe", CmdOutput::failed(1, "Access denied"));
        let unchecked_fail = Unchecked::default();
        assert!(
            scan(
                &mock_fail,
                &ModuleConfig::default(),
                dir.path(),
                &unchecked_fail
            )
            .await
            .is_empty()
        );
        assert_eq!(unchecked_fail.notes(), vec![HYPERVISOR_NOT_CHECKED]);
    }

    #[tokio::test]
    async fn fix_exports_bcd_sets_auto_and_verifies_readback() {
        let dir = TempDir::new("bcd_hv_fix_ok");
        let backup_dir = dir.path().join("backups");
        let win = Path::new(r"C:\Windows");
        let mock = MockCommandRunner::new();
        mock.add_response(
            "BcdStore",
            CmdOutput::ok(r#"{"ok":true,"hypervisorlaunchtype":"0"}"#),
        );
        mock.add_response_after(
            "hypervisorlaunchtype auto",
            "BcdStore",
            CmdOutput::ok(r#"{"ok":true,"hypervisorlaunchtype":"1"}"#),
        );
        mock.add_response("bcdedit.exe /export", CmdOutput::ok(""));
        mock.add_response("Win32_EncryptableVolume", CmdOutput::ok("OFF\n"));
        mock.add_response(
            "bcdedit.exe /set {current} hypervisorlaunchtype auto",
            CmdOutput::ok(""),
        );

        let msg = fix(&mock, &ModuleConfig::default(), &backup_dir, win)
            .await
            .unwrap();
        assert!(msg.contains("Auto"), "{msg}");
        assert!(msg.contains("BCD backup"), "{msg}");
        assert!(!msg.contains("BitLocker"), "{msg}");
        assert!(
            !mock.executed().iter().any(|c| c.contains("manage-bde.exe")),
            "BitLocker OFF must not invoke manage-bde: {:?}",
            mock.executed()
        );
        assert!(
            mock.executed()
                .iter()
                .any(|c| c.contains("bcdedit.exe /set {current} hypervisorlaunchtype auto"))
        );
    }

    #[tokio::test]
    async fn fix_suspends_bitlocker_when_active_and_aborts_before_bcdedit_if_suspend_fails() {
        let dir = TempDir::new("bcd_hv_fix_bitlocker");
        let win = Path::new(r"C:\Windows");

        // 1. BitLocker active + suspension succeeds -> suspends for 1 reboot BEFORE bcdedit /set.
        let mock_ok = MockCommandRunner::new();
        mock_ok.add_response(
            "BcdStore",
            CmdOutput::ok(r#"{"ok":true,"hypervisorlaunchtype":"0"}"#),
        );
        mock_ok.add_response_after(
            "hypervisorlaunchtype auto",
            "BcdStore",
            CmdOutput::ok(r#"{"ok":true,"hypervisorlaunchtype":"1"}"#),
        );
        mock_ok.add_response("bcdedit.exe /export", CmdOutput::ok(""));
        mock_ok.add_response("Win32_EncryptableVolume", CmdOutput::ok("PROTECTED\n"));
        mock_ok.add_response("manage-bde.exe", CmdOutput::ok("Protectors suspended."));
        mock_ok.add_response(
            "bcdedit.exe /set {current} hypervisorlaunchtype auto",
            CmdOutput::ok(""),
        );

        let msg = fix(
            &mock_ok,
            &ModuleConfig::default(),
            &dir.path().join("b_ok"),
            win,
        )
        .await
        .unwrap();
        assert!(
            msg.contains("BitLocker protection on C: was suspended for one reboot"),
            "{msg}"
        );
        let cmds = mock_ok.executed();
        let bde_idx = cmds
            .iter()
            .position(|c| c.contains("manage-bde.exe -protectors -disable C: -rc 1"))
            .expect("must call manage-bde -protectors -disable C: -rc 1");
        let bcd_idx = cmds
            .iter()
            .position(|c| c.contains("bcdedit.exe /set {current} hypervisorlaunchtype auto"))
            .expect("must call bcdedit /set");
        assert!(
            bde_idx < bcd_idx,
            "manage-bde must run before bcdedit /set: {cmds:?}"
        );

        // 2. BitLocker active + manage-bde fails -> MUST abort and NEVER call bcdedit /set.
        let mock_fail = MockCommandRunner::new();
        mock_fail.add_response(
            "BcdStore",
            CmdOutput::ok(r#"{"ok":true,"hypervisorlaunchtype":"0"}"#),
        );
        mock_fail.add_response("bcdedit.exe /export", CmdOutput::ok(""));
        mock_fail.add_response("Win32_EncryptableVolume", CmdOutput::ok("PROTECTED\n"));
        mock_fail.add_response("manage-bde.exe", CmdOutput::failed(1, "Access denied"));

        let err = fix(
            &mock_fail,
            &ModuleConfig::default(),
            &dir.path().join("b_fail"),
            win,
        )
        .await
        .unwrap_err();
        assert!(
            err.contains("BitLocker protection is active on C:"),
            "{err}"
        );
        assert!(err.contains("48-digit recovery key"), "{err}");
        assert!(
            !mock_fail.executed().iter().any(|c| c.contains("/set")),
            "must NOT call bcdedit /set when BitLocker suspension fails: {:?}",
            mock_fail.executed()
        );

        // 3. BitLocker active + manage-bde spawn error -> MUST abort and NEVER call bcdedit /set.
        let mock_spawn_err = MockCommandRunner::new();
        mock_spawn_err.add_response(
            "BcdStore",
            CmdOutput::ok(r#"{"ok":true,"hypervisorlaunchtype":"0"}"#),
        );
        mock_spawn_err.add_response("bcdedit.exe /export", CmdOutput::ok(""));
        mock_spawn_err.add_response("Win32_EncryptableVolume", CmdOutput::ok("PROTECTED\n"));
        // No response for manage-bde.exe -> runner returns Err(...)
        let err_spawn = fix(
            &mock_spawn_err,
            &ModuleConfig::default(),
            &dir.path().join("b_spawn"),
            win,
        )
        .await
        .unwrap_err();
        assert!(
            err_spawn.contains("BitLocker protection is active on C:"),
            "{err_spawn}"
        );
        assert!(
            !mock_spawn_err.executed().iter().any(|c| c.contains("/set")),
            "must NOT call bcdedit /set on manage-bde spawn failure: {:?}",
            mock_spawn_err.executed()
        );

        // 4. BitLocker status unknown -> proceeds with explicit recovery-key note.
        let mock_unk = MockCommandRunner::new();
        mock_unk.add_response(
            "BcdStore",
            CmdOutput::ok(r#"{"ok":true,"hypervisorlaunchtype":"0"}"#),
        );
        mock_unk.add_response_after(
            "hypervisorlaunchtype auto",
            "BcdStore",
            CmdOutput::ok(r#"{"ok":true,"hypervisorlaunchtype":"1"}"#),
        );
        mock_unk.add_response("Win32_EncryptableVolume", CmdOutput::ok("UNKNOWN\n"));
        mock_unk.add_response(
            "bcdedit.exe /set {current} hypervisorlaunchtype auto",
            CmdOutput::ok(""),
        );
        let msg_unk = fix(
            &mock_unk,
            &ModuleConfig {
                auto_backup_registry: false,
                ..ModuleConfig::default()
            },
            dir.path(),
            win,
        )
        .await
        .unwrap();
        assert!(
            msg_unk.contains("BitLocker status could not be verified"),
            "{msg_unk}"
        );

        // 5. build_issue includes BitLocker suspension step before bcdedit /set.
        let issue = build_issue(
            &ModuleConfig::default(),
            dir.path(),
            &["VirtualMachinePlatform".to_string()],
        );
        let bl_step = issue
            .fix_steps
            .iter()
            .position(|s| s.contains("manage-bde -protectors -disable"))
            .expect("issue steps must mention BitLocker suspension");
        let set_step = issue
            .fix_steps
            .iter()
            .position(|s| s.contains("bcdedit /set {current} hypervisorlaunchtype auto"))
            .expect("issue steps must mention bcdedit /set");
        assert!(bl_step < set_step, "{:?}", issue.fix_steps);
    }

    #[tokio::test]
    async fn fix_fails_honestly_if_readback_remains_off_or_backup_fails() {
        let dir = TempDir::new("bcd_hv_fix_fail");
        let win = Path::new(r"C:\Windows");

        // Backup export failure aborts before BitLocker suspension or /set.
        let mock_exp = MockCommandRunner::new();
        mock_exp.add_response(
            "BcdStore",
            CmdOutput::ok(r#"{"ok":true,"hypervisorlaunchtype":"0"}"#),
        );
        mock_exp.add_response("bcdedit.exe /export", CmdOutput::failed(1, "export failed"));
        let err = fix(
            &mock_exp,
            &ModuleConfig::default(),
            &dir.path().join("b1"),
            win,
        )
        .await
        .unwrap_err();
        assert!(err.contains("bcdedit /export failed"), "{err}");
        assert!(!mock_exp.executed().iter().any(|c| c.contains("/set")));
        assert!(
            !mock_exp
                .executed()
                .iter()
                .any(|c| c.contains("manage-bde.exe"))
        );

        // Read-back stays Off -> fails honestly.
        let mock_stale = MockCommandRunner::new();
        mock_stale.add_response(
            "BcdStore",
            CmdOutput::ok(r#"{"ok":true,"hypervisorlaunchtype":"0"}"#),
        );
        mock_stale.add_response("Win32_EncryptableVolume", CmdOutput::ok("OFF\n"));
        mock_stale.add_response("bcdedit.exe /set", CmdOutput::ok(""));
        let err2 = fix(
            &mock_stale,
            &ModuleConfig {
                auto_backup_registry: false,
                ..ModuleConfig::default()
            },
            dir.path(),
            win,
        )
        .await
        .unwrap_err();
        assert!(err2.contains("still reads Off"), "{err2}");
    }

    #[tokio::test]
    async fn fix_bitlocker_rollback_runs_only_on_bcdedit_failure() {
        let dir = TempDir::new("bcd_hv_bl_rollback");
        let win = Path::new(r"C:\Windows");
        let no_backup = ModuleConfig {
            auto_backup_registry: false,
            ..ModuleConfig::default()
        };

        // 1. bcdedit /set fails -> BCD unchanged -> manage-bde -protectors -enable C: succeeds.
        let mock_set_fail = MockCommandRunner::new();
        mock_set_fail.add_response(
            "BcdStore",
            CmdOutput::ok(r#"{"ok":true,"hypervisorlaunchtype":"0"}"#),
        );
        mock_set_fail.add_response("Win32_EncryptableVolume", CmdOutput::ok("PROTECTED\n"));
        mock_set_fail.add_response(
            "manage-bde.exe -protectors -disable C: -rc 1",
            CmdOutput::ok("Protectors suspended."),
        );
        mock_set_fail.add_response(
            "bcdedit.exe /set {current} hypervisorlaunchtype auto",
            CmdOutput::failed(1, "Access denied"),
        );
        mock_set_fail.add_response(
            "manage-bde.exe -protectors -enable C:",
            CmdOutput::ok("Protectors enabled."),
        );

        let err1 = fix(&mock_set_fail, &no_backup, dir.path(), win)
            .await
            .unwrap_err();
        assert!(err1.contains("hypervisorlaunchtype auto failed"), "{err1}");
        assert!(
            err1.contains("BitLocker protection on C: was re-enabled"),
            "{err1}"
        );
        let cmds1 = mock_set_fail.executed();
        let disable_pos = cmds1
            .iter()
            .position(|c| c.contains("manage-bde.exe -protectors -disable C: -rc 1"))
            .expect("must suspend BitLocker");
        let set_pos = cmds1
            .iter()
            .position(|c| c.contains("bcdedit.exe /set {current} hypervisorlaunchtype auto"))
            .expect("must invoke bcdedit /set");
        let enable_pos = cmds1
            .iter()
            .position(|c| c.contains("manage-bde.exe -protectors -enable C:"))
            .expect("must re-enable BitLocker when bcdedit /set fails");
        assert!(disable_pos < set_pos && set_pos < enable_pos, "{cmds1:?}");

        // 1b. bcdedit /set runner returns Err(...) -> BCD unchanged -> re-enables BitLocker.
        let mock_spawn_fail = MockCommandRunner::new();
        mock_spawn_fail.add_response(
            "BcdStore",
            CmdOutput::ok(r#"{"ok":true,"hypervisorlaunchtype":"0"}"#),
        );
        mock_spawn_fail.add_response("Win32_EncryptableVolume", CmdOutput::ok("PROTECTED\n"));
        mock_spawn_fail.add_response(
            "manage-bde.exe -protectors -disable C: -rc 1",
            CmdOutput::ok("Protectors suspended."),
        );
        // No response for bcdedit /set -> runner returns Err(...)
        mock_spawn_fail.add_response(
            "manage-bde.exe -protectors -enable C:",
            CmdOutput::ok("Protectors enabled."),
        );
        let err_spawn = fix(&mock_spawn_fail, &no_backup, dir.path(), win)
            .await
            .unwrap_err();
        assert!(
            err_spawn.contains("BitLocker protection on C: was re-enabled"),
            "{err_spawn}"
        );
        assert!(
            mock_spawn_fail
                .executed()
                .iter()
                .any(|c| c.contains("manage-bde.exe -protectors -enable C:")),
            "{:?}",
            mock_spawn_fail.executed()
        );

        // 1c. bcdedit /set succeeds and localized FR bcdedit /enum fallback returns Automatique
        // -> succeeds cleanly without rolling back BitLocker.
        let mock_fr_ok = MockCommandRunner::new();
        mock_fr_ok.add_response(
            "BcdStore",
            CmdOutput::ok(r#"{"ok":true,"hypervisorlaunchtype":"0"}"#),
        );
        mock_fr_ok.add_response_after(
            "hypervisorlaunchtype auto",
            "BcdStore",
            CmdOutput::ok(r#"{"ok":false,"error":"WMI unavailable"}"#),
        );
        mock_fr_ok.add_response_after(
            "hypervisorlaunchtype auto",
            "bcdedit.exe /enum",
            CmdOutput::ok("identificateur {current}\r\nhypervisorlaunchtype Automatique\r\n"),
        );
        mock_fr_ok.add_response("Win32_EncryptableVolume", CmdOutput::ok("PROTECTED\n"));
        mock_fr_ok.add_response(
            "manage-bde.exe -protectors -disable C: -rc 1",
            CmdOutput::ok("Protectors suspended."),
        );
        mock_fr_ok.add_response(
            "bcdedit.exe /set {current} hypervisorlaunchtype auto",
            CmdOutput::ok(""),
        );
        let msg_fr = fix(&mock_fr_ok, &no_backup, dir.path(), win)
            .await
            .expect("FR localized Automatique readback must succeed");
        assert!(
            msg_fr.contains("Set hypervisorlaunchtype to Auto"),
            "{msg_fr}"
        );
        assert!(
            !mock_fr_ok
                .executed()
                .iter()
                .any(|c| c.contains("manage-bde.exe -protectors -enable")),
            "{:?}",
            mock_fr_ok.executed()
        );

        // 2. bcdedit /set succeeds, then read-back returns Unknown (e.g. unrecognized
        // localized bcdedit /enum fallback) -> MUST NOT re-enable BitLocker (PCR 11).
        let mock_readback_unknown = MockCommandRunner::new();
        mock_readback_unknown.add_response(
            "BcdStore",
            CmdOutput::ok(r#"{"ok":true,"hypervisorlaunchtype":"0"}"#),
        );
        mock_readback_unknown.add_response_after(
            "hypervisorlaunchtype auto",
            "BcdStore",
            CmdOutput::ok(r#"{"ok":false,"error":"WMI unavailable"}"#),
        );
        mock_readback_unknown.add_response_after(
            "hypervisorlaunchtype auto",
            "bcdedit.exe /enum",
            CmdOutput::ok("identifier {current}\r\nhypervisorlaunchtype UnrecognizedLocale\r\n"),
        );
        mock_readback_unknown.add_response("Win32_EncryptableVolume", CmdOutput::ok("PROTECTED\n"));
        mock_readback_unknown.add_response(
            "manage-bde.exe -protectors -disable C: -rc 1",
            CmdOutput::ok("Protectors suspended."),
        );
        mock_readback_unknown.add_response(
            "bcdedit.exe /set {current} hypervisorlaunchtype auto",
            CmdOutput::ok(""),
        );

        let err_unknown = fix(&mock_readback_unknown, &no_backup, dir.path(), win)
            .await
            .unwrap_err();
        assert!(err_unknown.contains("still reads Unknown"), "{err_unknown}");
        assert!(
            err_unknown.contains("BitLocker protection on C: remains suspended for one reboot"),
            "{err_unknown}"
        );
        assert!(
            !mock_readback_unknown
                .executed()
                .iter()
                .any(|c| c.contains("manage-bde.exe -protectors -enable")),
            "must NOT re-enable BitLocker when read-back returns Unknown after bcdedit succeeded: {:?}",
            mock_readback_unknown.executed()
        );

        // 3. bcdedit /set succeeds, then read-back stays Off -> MUST NOT re-enable BitLocker.
        let mock_readback_off = MockCommandRunner::new();
        mock_readback_off.add_response(
            "BcdStore",
            CmdOutput::ok(r#"{"ok":true,"hypervisorlaunchtype":"0"}"#),
        );
        mock_readback_off.add_response("Win32_EncryptableVolume", CmdOutput::ok("PROTECTED\n"));
        mock_readback_off.add_response(
            "manage-bde.exe -protectors -disable C: -rc 1",
            CmdOutput::ok("Protectors suspended."),
        );
        mock_readback_off.add_response(
            "bcdedit.exe /set {current} hypervisorlaunchtype auto",
            CmdOutput::ok(""),
        );

        let err2 = fix(&mock_readback_off, &no_backup, dir.path(), win)
            .await
            .unwrap_err();
        assert!(err2.contains("still reads Off"), "{err2}");
        assert!(
            err2.contains("BitLocker protection on C: remains suspended for one reboot"),
            "{err2}"
        );
        assert!(
            !mock_readback_off
                .executed()
                .iter()
                .any(|c| c.contains("manage-bde.exe -protectors -enable")),
            "must NOT re-enable BitLocker after bcdedit succeeded: {:?}",
            mock_readback_off.executed()
        );

        // 4. bcdedit /set succeeds, then read-back errors -> MUST NOT re-enable BitLocker.
        let mock_readback_err = MockCommandRunner::new();
        mock_readback_err.add_response(
            "BcdStore",
            CmdOutput::ok(r#"{"ok":true,"hypervisorlaunchtype":"0"}"#),
        );
        mock_readback_err.add_response_after(
            "hypervisorlaunchtype auto",
            "BcdStore",
            CmdOutput::ok(r#"{"ok":false,"error":"WMI failure"}"#),
        );
        mock_readback_err.add_response_after(
            "hypervisorlaunchtype auto",
            "bcdedit.exe /enum",
            CmdOutput::failed(1, "bcdedit enum failed"),
        );
        mock_readback_err.add_response("Win32_EncryptableVolume", CmdOutput::ok("PROTECTED\n"));
        mock_readback_err.add_response(
            "manage-bde.exe -protectors -disable C: -rc 1",
            CmdOutput::ok("Protectors suspended."),
        );
        mock_readback_err.add_response(
            "bcdedit.exe /set {current} hypervisorlaunchtype auto",
            CmdOutput::ok(""),
        );

        let err3 = fix(&mock_readback_err, &no_backup, dir.path(), win)
            .await
            .unwrap_err();
        assert!(
            err3.contains("BitLocker protection on C: remains suspended for one reboot"),
            "{err3}"
        );
        assert!(
            !mock_readback_err
                .executed()
                .iter()
                .any(|c| c.contains("manage-bde.exe -protectors -enable")),
            "must NOT re-enable BitLocker on read-back error after bcdedit succeeded: {:?}",
            mock_readback_err.executed()
        );

        // 5. bcdedit /set fails AND rollback itself fails -> returns prominent warning.
        let mock_rollback_fail = MockCommandRunner::new();
        mock_rollback_fail.add_response(
            "BcdStore",
            CmdOutput::ok(r#"{"ok":true,"hypervisorlaunchtype":"0"}"#),
        );
        mock_rollback_fail.add_response("Win32_EncryptableVolume", CmdOutput::ok("PROTECTED\n"));
        mock_rollback_fail.add_response(
            "manage-bde.exe -protectors -disable C: -rc 1",
            CmdOutput::ok("Protectors suspended."),
        );
        mock_rollback_fail.add_response(
            "bcdedit.exe /set {current} hypervisorlaunchtype auto",
            CmdOutput::failed(1, "Access denied"),
        );
        mock_rollback_fail.add_response(
            "manage-bde.exe -protectors -enable C:",
            CmdOutput::failed(1, "BitLocker service unavailable"),
        );

        let err4 = fix(&mock_rollback_fail, &no_backup, dir.path(), win)
            .await
            .unwrap_err();
        assert!(err4.contains("Access denied"), "{err4}");
        assert!(
            err4.contains("WARNING: BitLocker protectors remain suspended on C:"),
            "{err4}"
        );
        assert!(err4.contains("manage-bde -protectors -enable C:"), "{err4}");
        assert!(err4.contains("BitLocker service unavailable"), "{err4}");
    }
}
