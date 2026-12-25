//! Secure Boot 2026 CA (Windows UEFI CA 2023) rollover diagnostics.
//!
//! Microsoft's original 2011 Secure Boot certificates expire in June 2026 and
//! are being replaced by the "Windows UEFI CA 2023" chain. On UEFI machines,
//! Windows tracks rollover progress under
//! `HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing`
//! (`UEFICA2023Status`, `UEFICA2023Error`, `UEFICA2023Capable`) and logs
//! outcomes in the System event log under provider `Microsoft-Windows-TPM-WMI`
//! (Events `1795`, `1796`, `1801`, `1808`).
//!
//! Legacy BIOS systems are detected first and skipped cleanly with zero false
//! positives. When firmware detection or required telemetry queries fail, an
//! `Unchecked` note is recorded instead of assuming a healthy state.
//!
//! Because fixing Secure Boot CA rollover requires OEM UEFI/BIOS firmware
//! updates, Windows Updates, or deliberate UEFI NVRAM / DBX key actions, every
//! finding is `with_advice_only()` with clear `BY_HAND` steps.

use crate::engine::issue::{BY_HAND, Issue, RiskScore, Severity};
use crate::modules::Unchecked;
use crate::utils::cmd::CommandRunner;
use crate::utils::event_xml::{self, EventRecord};
use crate::utils::registry::{self, RegKeyValues, RegView, SafeRegistry};
use serde::Deserialize;
use std::time::Duration;

pub const SECURE_BOOT_CA_ROLLOVER_ID: &str = "tweak_secure_boot_ca_rollover";

pub const SECURE_BOOT_CA_NOT_CHECKED: &str = "Secure Boot 2026 CA rollover state was not checked: firmware type or Secure Boot servicing state could not be read.";
pub const SECURE_BOOT_EVENTS_NOT_CHECKED: &str = "Secure Boot 2026 CA event log entries (TPM-WMI) were not checked: the System event log could not be read.";

pub const CONTROL_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Control";
pub const SECURE_BOOT_STATE_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State";
pub const SECURE_BOOT_SERVICING_KEY: &str =
    r"HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing";

pub const TPM_WMI_PROVIDER: &str = "Microsoft-Windows-TPM-WMI";
pub const TPM_WMI_EVENT_IDS: &[u32] = &[1795, 1796, 1801, 1808];

const TPM_WMI_FILTER: &str = "Provider[@Name='Microsoft-Windows-TPM-WMI'] and (EventID=1795 or EventID=1796 or EventID=1801 or EventID=1808)";
const TPM_WMI_MAX_EVENTS: usize = 20;

/// Language-neutral PowerShell fallback to distinguish UEFI from Legacy BIOS
/// when `PEFirmwareType` and `Control\SecureBoot\State` are unavailable.
///
/// `Confirm-SecureBootUEFI` returns `$true`/`$false` on UEFI machines and
/// throws `System.PlatformNotSupportedException` on Legacy BIOS machines.
pub const FIRMWARE_TYPE_SCRIPT: &str = r#"try {
  $sb = Confirm-SecureBootUEFI -ErrorAction Stop
  [PSCustomObject]@{ ok = $true; firmware = 'UEFI'; secure_boot = [bool]$sb } | ConvertTo-Json -Compress
} catch [System.PlatformNotSupportedException] {
  [PSCustomObject]@{ ok = $true; firmware = 'BIOS'; secure_boot = $false } | ConvertTo-Json -Compress
} catch {
  [PSCustomObject]@{ ok = $false; error = $_.Exception.Message } | ConvertTo-Json -Compress
}"#;

/// Detected system firmware mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirmwareType {
    /// Legacy BIOS (MBR/CSM); Secure Boot does not apply.
    LegacyBios,
    /// UEFI firmware, with optional Secure Boot enabled state.
    Uefi { secure_boot_enabled: Option<bool> },
}

#[derive(Debug, Deserialize)]
struct RawFirmwareResult {
    #[serde(default)]
    ok: bool,
    #[serde(default)]
    firmware: Option<String>,
    #[serde(default)]
    secure_boot: Option<bool>,
    #[serde(default)]
    error: Option<String>,
}

/// Parse the JSON emitted by [`FIRMWARE_TYPE_SCRIPT`].
pub fn parse_firmware_powershell_json(stdout: &str) -> Result<FirmwareType, String> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Err("Firmware type query returned empty output".to_string());
    }
    let raw: RawFirmwareResult = serde_json::from_str(trimmed)
        .map_err(|e| format!("Could not parse firmware type JSON: {e}"))?;
    if !raw.ok {
        return Err(raw
            .error
            .unwrap_or_else(|| "Confirm-SecureBootUEFI failed".to_string()));
    }
    match raw
        .firmware
        .as_deref()
        .map(|s| s.trim().to_ascii_uppercase())
        .as_deref()
    {
        Some("UEFI") => Ok(FirmwareType::Uefi {
            secure_boot_enabled: raw.secure_boot,
        }),
        Some("BIOS") => Ok(FirmwareType::LegacyBios),
        other => Err(format!("Unrecognized firmware type: {other:?}")),
    }
}

/// Detect UEFI vs. Legacy BIOS using registry values first (`PEFirmwareType`,
/// `Control\SecureBoot\State\UEFISecureBootEnabled`) and `Confirm-SecureBootUEFI`
/// as a fallback.
pub async fn detect_firmware_type(
    runner: &dyn CommandRunner,
    reg: &SafeRegistry,
) -> Result<FirmwareType, String> {
    let pe_type = reg
        .read_value(CONTROL_KEY, "PEFirmwareType", RegView::Default)
        .await;
    let sb_state = reg
        .read_value(
            SECURE_BOOT_STATE_KEY,
            "UEFISecureBootEnabled",
            RegView::Default,
        )
        .await;

    let secure_boot_enabled = sb_state
        .as_ref()
        .ok()
        .and_then(|opt| opt.as_ref())
        .and_then(|v| v.number())
        .map(|n| n != 0);

    if let Ok(Some(val)) = &pe_type {
        match val.number() {
            Some(1) => return Ok(FirmwareType::LegacyBios),
            Some(2) => {
                return Ok(FirmwareType::Uefi {
                    secure_boot_enabled,
                });
            }
            _ => {}
        }
    }

    if let Some(enabled) = secure_boot_enabled {
        return Ok(FirmwareType::Uefi {
            secure_boot_enabled: Some(enabled),
        });
    }

    let ps_out = runner
        .query_powershell(FIRMWARE_TYPE_SCRIPT, Duration::from_secs(15))
        .await;
    match ps_out {
        Ok(out) if out.success => parse_firmware_powershell_json(&out.stdout),
        Ok(out) => Err(format!(
            "Firmware type query failed (exit code {:?}): {}",
            out.exit_code,
            out.stderr.trim()
        )),
        Err(e) => Err(format!(
            "Could not determine firmware type (PEFirmwareType={pe_type:?}, PowerShell={e})"
        )),
    }
}

/// Decoded `UEFICA2023Status` string from `SecureBoot\Servicing`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UefiCa2023Status {
    NotStarted,
    InProgress,
    Updated,
    Failed,
    Other(String),
}

impl UefiCa2023Status {
    pub fn parse(raw: &str) -> Self {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("NotStarted") {
            Self::NotStarted
        } else if trimmed.eq_ignore_ascii_case("InProgress") {
            Self::InProgress
        } else if trimmed.eq_ignore_ascii_case("Updated") {
            Self::Updated
        } else if trimmed.eq_ignore_ascii_case("Failed") {
            Self::Failed
        } else {
            Self::Other(trimmed.to_string())
        }
    }

    pub fn label(&self) -> &str {
        match self {
            Self::NotStarted => "NotStarted",
            Self::InProgress => "InProgress",
            Self::Updated => "Updated",
            Self::Failed => "Failed",
            Self::Other(s) => s.as_str(),
        }
    }
}

/// Values read from `HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SecureBootServicingState {
    pub status: Option<UefiCa2023Status>,
    pub error_code: Option<u32>,
    pub error_event: Option<u32>,
    /// `0` = 2023 CA not in DB, `1` = 2023 CA in DB, `2` = booting from 2023 CA boot manager.
    pub capable: Option<u32>,
}

/// Parse `reg query HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing`.
///
/// Windows 11 stores the capability DWORD as `WindowsUEFICA2023Capable`
/// (verified against real Windows 11 Servicing output); `UEFICA2023Capable` is
/// also accepted for compatibility.
pub fn parse_servicing_registry(keys: &[RegKeyValues]) -> SecureBootServicingState {
    let status = registry::find(keys, SECURE_BOOT_SERVICING_KEY, "UEFICA2023Status")
        .map(|v| v.data.trim())
        .filter(|s| !s.is_empty())
        .map(UefiCa2023Status::parse);
    let error_code = registry::find(keys, SECURE_BOOT_SERVICING_KEY, "UEFICA2023Error")
        .and_then(|v| v.number())
        .map(|n| n as u32);
    let error_event = registry::find(keys, SECURE_BOOT_SERVICING_KEY, "UEFICA2023ErrorEvent")
        .and_then(|v| v.number())
        .map(|n| n as u32);
    let capable = registry::find(keys, SECURE_BOOT_SERVICING_KEY, "WindowsUEFICA2023Capable")
        .or_else(|| registry::find(keys, SECURE_BOOT_SERVICING_KEY, "UEFICA2023Capable"))
        .and_then(|v| v.number())
        .map(|n| n as u32);

    SecureBootServicingState {
        status,
        error_code,
        error_event,
        capable,
    }
}

/// A relevant `Microsoft-Windows-TPM-WMI` Secure Boot rollover event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TpmWmiRolloverEvent {
    pub event_id: u32,
    pub time_created: Option<String>,
    pub error_detail: Option<String>,
    pub summary: String,
}

/// Extract `TPM-WMI` Events `1795`, `1796`, `1801`, `1808` from parsed XML events,
/// ordered newest-first when RFC 3339 timestamps are present.
pub fn extract_tpm_wmi_events(events: &[EventRecord]) -> Vec<TpmWmiRolloverEvent> {
    let mut matched: Vec<(
        Option<chrono::DateTime<chrono::Utc>>,
        usize,
        TpmWmiRolloverEvent,
    )> = events
        .iter()
        .enumerate()
        .filter(|(_, e)| {
            e.provider.eq_ignore_ascii_case(TPM_WMI_PROVIDER)
                && TPM_WMI_EVENT_IDS.contains(&e.event_id)
        })
        .map(|(idx, e)| {
            let error_detail = extract_event_error_detail(e);
            let rec = TpmWmiRolloverEvent {
                event_id: e.event_id,
                time_created: e.time_created.clone(),
                error_detail,
                summary: e.summary(),
            };
            (event_xml::logged_at(e), idx, rec)
        })
        .collect();

    // Sort newest timestamp first; preserve original order as tie-breaker (wevtutil /rd:true).
    matched.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    matched.into_iter().map(|(_, _, rec)| rec).collect()
}

fn extract_event_error_detail(event: &EventRecord) -> Option<String> {
    for field in [
        "Error",
        "HResult",
        "HRESULT",
        "Status",
        "ErrorCode",
        "ReturnCode",
    ] {
        if let Some(val) = event.data(field).map(str::trim).filter(|s| !s.is_empty()) {
            return Some(format!("{field}={val}"));
        }
    }
    // Fall back to any non-empty short hex/numeric data field if unnamed.
    event
        .data
        .iter()
        .map(|(name, val)| (name.as_str(), val.trim()))
        .find(|(_, val)| {
            !val.is_empty()
                && val.len() <= 64
                && (val.starts_with("0x") || val.starts_with("0X") || val.starts_with('-'))
        })
        .map(|(name, val)| {
            if name.is_empty() {
                val.to_string()
            } else {
                format!("{name}={val}")
            }
        })
}

/// Human-readable hint for well-known Secure Boot UEFI variable error codes.
pub fn describe_uefi_error(code: u32) -> Option<&'static str> {
    match code {
        0x8007_0013 => Some(
            "ERROR_WRITE_PROTECT (firmware write-protected the Secure Boot variable; BIOS/UEFI update usually required)",
        ),
        0x8007_0070 | 0xC000_0017 | 0x8000_0009 => {
            Some("UEFI NVRAM out of space / insufficient resources for DB/DBX update")
        }
        0x8007_0005 | 0x8000_001A => Some(
            "Access denied / EFI_SECURITY_VIOLATION (firmware rejected the signed update; OEM KEK/BIOS update required)",
        ),
        0x800F_0922 => Some(
            "CBS_E_INSTALLERS_FAILED (often caused by low EFI System Partition space or firmware refusal)",
        ),
        _ => None,
    }
}

/// Diagnostic detail payload when Secure Boot 2026 CA rollover needs attention.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RolloverFinding {
    pub severity: Severity,
    pub title: String,
    pub reason: String,
    pub evidence: Vec<String>,
    pub has_nvram_or_firmware_error: bool,
}

/// Verdict of [`evaluate_rollover`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RolloverVerdict {
    Healthy,
    SkipLegacyBios,
    SkipSecureBootDisabled,
    Failed(RolloverFinding),
    Incomplete(RolloverFinding),
}

/// Evaluate Secure Boot 2026 CA rollover health from firmware type, servicing
/// registry values, and newest-first `TPM-WMI` events.
pub fn evaluate_rollover(
    firmware: FirmwareType,
    servicing: &SecureBootServicingState,
    events: &[TpmWmiRolloverEvent],
) -> RolloverVerdict {
    let secure_boot_enabled = match firmware {
        FirmwareType::LegacyBios => return RolloverVerdict::SkipLegacyBios,
        FirmwareType::Uefi {
            secure_boot_enabled,
        } => secure_boot_enabled,
    };

    let reg_error = servicing.error_code.filter(|&c| c != 0);
    let reg_failed = matches!(servicing.status, Some(UefiCa2023Status::Failed));
    let reg_updated = matches!(servicing.status, Some(UefiCa2023Status::Updated));
    let reg_in_progress = matches!(servicing.status, Some(UefiCa2023Status::InProgress));
    let capable_booted = servicing.capable == Some(2);

    let latest_event = events.first();
    let latest_succeeded = latest_event.is_some_and(|e| e.event_id == 1808);
    let latest_failed_event = latest_event.filter(|e| matches!(e.event_id, 1795 | 1796));
    let latest_pending_event = latest_event.filter(|e| e.event_id == 1801);

    let build_evidence = || {
        let mut lines = Vec::new();
        lines.push(format!(
            "Firmware: UEFI (Secure Boot: {})",
            match secure_boot_enabled {
                Some(true) => "Enabled",
                Some(false) => "Disabled",
                None => "Unknown",
            }
        ));
        if let Some(status) = &servicing.status {
            lines.push(format!(
                "{SECURE_BOOT_SERVICING_KEY}\\UEFICA2023Status = {}",
                status.label()
            ));
        }
        if let Some(capable) = servicing.capable {
            let cap_desc = match capable {
                0 => "0 (2023 CA not yet in UEFI DB)",
                1 => "1 (2023 CA in UEFI DB; boot manager pending)",
                2 => "2 (2023 CA in UEFI DB and active boot manager)",
                _ => "unknown",
            };
            lines.push(format!(
                "{SECURE_BOOT_SERVICING_KEY}\\UEFICA2023Capable = {cap_desc}"
            ));
        }
        if let Some(err) = reg_error {
            let hint = describe_uefi_error(err)
                .map(|h| format!(" - {h}"))
                .unwrap_or_default();
            lines.push(format!(
                "{SECURE_BOOT_SERVICING_KEY}\\UEFICA2023Error = 0x{err:08X}{hint}"
            ));
        }
        if let Some(ev) = servicing.error_event
            && ev != 0
        {
            lines.push(format!(
                "{SECURE_BOOT_SERVICING_KEY}\\UEFICA2023ErrorEvent = {ev}"
            ));
        }
        for ev in events.iter().take(5) {
            let extra = ev
                .error_detail
                .as_deref()
                .map(|d| format!(" ({d})"))
                .unwrap_or_default();
            lines.push(format!("Event log: {}{extra}", ev.summary));
        }
        lines
    };

    // 1. Explicit registry failure or non-zero UEFICA2023Error always triggers a Critical finding.
    if reg_error.is_some() || reg_failed {
        let mut reasons = Vec::new();
        if reg_failed {
            reasons.push("UEFICA2023Status reports Failed".to_string());
        }
        if let Some(code) = reg_error {
            reasons.push(format!("UEFICA2023Error recorded 0x{code:08X}"));
        }
        if let Some(ev) = latest_failed_event {
            reasons.push(format!("TPM-WMI logged Event {}", ev.event_id));
        }
        return RolloverVerdict::Failed(RolloverFinding {
            severity: Severity::Critical,
            title: "Secure Boot 2026 CA certificate rollover failed".to_string(),
            reason: reasons.join("; "),
            evidence: build_evidence(),
            has_nvram_or_firmware_error: true,
        });
    }

    // 2. Completed rollover in registry supersedes older failure/pending logs.
    if reg_updated || capable_booted {
        return RolloverVerdict::Healthy;
    }

    // 3. Un-superseded TPM-WMI failure event (1795 firmware error / 1796 update failure).
    if let Some(ev) = latest_failed_event {
        let meaning = if ev.event_id == 1795 {
            "firmware returned an error while updating a Secure Boot variable (Event 1795)"
        } else {
            "Windows failed to apply the Secure Boot certificate update (Event 1796)"
        };
        return RolloverVerdict::Failed(RolloverFinding {
            severity: Severity::Critical,
            title: "Secure Boot 2026 CA certificate rollover failed".to_string(),
            reason: meaning.to_string(),
            evidence: build_evidence(),
            has_nvram_or_firmware_error: true,
        });
    }

    // 4. Event 1808 as newest event confirms rollover succeeded.
    if latest_succeeded {
        return RolloverVerdict::Healthy;
    }

    // 5. Secure Boot intentionally disabled with no error/pending signal -> skip cleanly.
    if secure_boot_enabled == Some(false) && latest_pending_event.is_none() {
        return RolloverVerdict::SkipSecureBootDisabled;
    }

    // 6. Pending / stuck rollover (Event 1801 or UEFICA2023Status = InProgress).
    if latest_pending_event.is_some() || reg_in_progress {
        let reason = match (latest_pending_event.is_some(), reg_in_progress) {
            (true, true) => {
                "UEFICA2023Status is InProgress and TPM-WMI Event 1801 reports the UEFI Secure Boot certificates have not been updated yet"
            }
            (true, false) => {
                "TPM-WMI Event 1801 reports this UEFI PC still requires updated Secure Boot 2023/2026 certificates"
            }
            (false, true) => {
                "UEFICA2023Status is stuck InProgress and has not finished switching to the Windows UEFI CA 2023 certificate"
            }
            (false, false) => unreachable!(),
        };
        return RolloverVerdict::Incomplete(RolloverFinding {
            severity: Severity::Warning,
            title: "Secure Boot 2026 CA certificate rollover is incomplete".to_string(),
            reason: reason.to_string(),
            evidence: build_evidence(),
            has_nvram_or_firmware_error: false,
        });
    }

    RolloverVerdict::Healthy
}

/// Build the advice-only [`Issue`] for a failed or incomplete Secure Boot CA rollover.
pub fn build_rollover_issue(finding: &RolloverFinding) -> Issue {
    let mut steps = vec![
        format!(
            "{BY_HAND}Install all pending Windows cumulative updates via Settings -> Windows Update, then restart Windows (twice if UEFICA2023Status is InProgress)."
        ),
        format!(
            "{BY_HAND}Check your motherboard or PC manufacturer's support site for the latest UEFI/BIOS firmware update (older firmware frequently rejects the 2023 KEK/DB certificate updates with Event 1795/1796 or 1801)."
        ),
    ];
    if finding.has_nvram_or_firmware_error {
        steps.push(format!(
            "{BY_HAND}If firmware reports NVRAM full or variable write errors, back up your BitLocker recovery key first, then clear stale UEFI boot entries or reset Secure Boot keys to Factory Defaults in UEFI/BIOS Setup (also ensure the EFI System Partition has at least 15 MB free)."
        ));
    } else {
        steps.push(format!(
            "{BY_HAND}Ensure Secure Boot is enabled in Standard/User mode in UEFI/BIOS Setup and that the EFI System Partition has at least 15 MB free for boot manager updates."
        ));
    }
    steps.push(format!(
        "{BY_HAND}After updating firmware/Windows and restarting, re-run WinMedic or check HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\Servicing until UEFICA2023Status reads 'Updated' (or TPM-WMI logs Event 1808)."
    ));

    Issue::new(
        SECURE_BOOT_CA_ROLLOVER_ID,
        "tweaks",
        finding.title.clone(),
        "Tweaks & Policies",
        finding.severity,
        RiskScore::Low,
        format!(
            "Microsoft's 2011 Secure Boot certificates expire in June 2026 and must roll over to the Windows UEFI CA 2023 certificates. On this UEFI PC, {}. Without this update, future Secure Boot DBX security updates and boot manager updates may fail.",
            finding.reason
        ),
        finding.evidence.join("\n"),
        "Install pending Windows and UEFI/BIOS firmware updates to complete the Secure Boot 2026 CA rollover",
        steps,
    )
    .with_advice_only()
}

/// Scan UEFI Secure Boot 2026 CA rollover status and `TPM-WMI` events.
pub(crate) async fn scan(
    runner: &dyn CommandRunner,
    reg: &SafeRegistry,
    not_checked: &Unchecked,
) -> Vec<Issue> {
    let firmware = match detect_firmware_type(runner, reg).await {
        Ok(FirmwareType::LegacyBios) => return Vec::new(),
        Ok(uefi @ FirmwareType::Uefi { .. }) => uefi,
        Err(_) => {
            not_checked.push(SECURE_BOOT_CA_NOT_CHECKED);
            return Vec::new();
        }
    };

    let servicing_res = reg
        .query_key(SECURE_BOOT_SERVICING_KEY, RegView::Default, false)
        .await;
    let servicing = match &servicing_res {
        Ok(Some(keys)) => parse_servicing_registry(keys),
        Ok(None) => SecureBootServicingState::default(),
        Err(_) => {
            not_checked.push(SECURE_BOOT_CA_NOT_CHECKED);
            SecureBootServicingState::default()
        }
    };

    let args = event_xml::event_query("System", TPM_WMI_FILTER, TPM_WMI_MAX_EVENTS);
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let events_res = event_xml::read_events(
        runner
            .run("wevtutil.exe", &arg_refs, Duration::from_secs(15))
            .await,
    );
    let events = match &events_res {
        Ok(records) => extract_tpm_wmi_events(records),
        Err(_) => Vec::new(),
    };

    let verdict = evaluate_rollover(firmware, &servicing, &events);
    match verdict {
        RolloverVerdict::Failed(finding) | RolloverVerdict::Incomplete(finding) => {
            if events_res.is_err() {
                not_checked.push(SECURE_BOOT_EVENTS_NOT_CHECKED);
            }
            vec![build_rollover_issue(&finding)]
        }
        RolloverVerdict::Healthy => {
            // If registry did not already confirm Updated/Capable=2 and event log failed,
            // record Unchecked so a broken event log does not hide 1795/1796/1801 errors.
            let reg_confirmed_healthy = matches!(servicing.status, Some(UefiCa2023Status::Updated))
                || servicing.capable == Some(2);
            if events_res.is_err() && !reg_confirmed_healthy {
                not_checked.push(SECURE_BOOT_EVENTS_NOT_CHECKED);
            }
            Vec::new()
        }
        RolloverVerdict::SkipLegacyBios | RolloverVerdict::SkipSecureBootDisabled => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::cmd::{CmdOutput, MockCommandRunner};
    use crate::utils::decode::{CodePage, decode_output_in};
    use std::sync::Arc;

    const REAL_SECUREBOOT_STATE: &[u8] =
        include_bytes!("../../../tests/fixtures/console/reg_query_secureboot_state.bin");
    const REAL_SECUREBOOT_SERVICING: &[u8] =
        include_bytes!("../../../tests/fixtures/console/reg_query_secureboot_servicing.bin");
    const REAL_TPM_WMI_1808: &[u8] =
        include_bytes!("../../../tests/fixtures/events/wevtutil_tpm_wmi_1808.bin");

    fn reg_for(store: &crate::utils::registry::InMemoryRegistryStore) -> SafeRegistry {
        SafeRegistry::new(Arc::new(store.clone()))
    }

    fn tpm_xml(id: u32, time: &str, data: &str) -> String {
        format!(
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>\
             <System><Provider Name='Microsoft-Windows-TPM-WMI'/><EventID>{id}</EventID>\
             <Level>2</Level><TimeCreated SystemTime='{time}'/></System>\
             <EventData>{data}</EventData></Event>"
        )
    }

    fn uefi_mock(servicing: CmdOutput, events: CmdOutput) -> MockCommandRunner {
        let mock = MockCommandRunner::new();
        mock.add_response(format!("query {CONTROL_KEY} /v PEFirmwareType"), CmdOutput::ok("\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\r\n    PEFirmwareType    REG_DWORD    0x2\r\n"));
        mock.add_response(format!("query {SECURE_BOOT_STATE_KEY} /v UEFISecureBootEnabled"), CmdOutput::ok("\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State\r\n    UEFISecureBootEnabled    REG_DWORD    0x1\r\n"));
        mock.add_response(format!("query {SECURE_BOOT_SERVICING_KEY}"), servicing);
        mock.add_response("wevtutil.exe", events);
        mock
    }

    #[tokio::test]
    async fn parses_real_fixtures_and_firmware_script() {
        assert_eq!(
            crate::utils::cmd::powershell_parse_errors(FIRMWARE_TYPE_SCRIPT).await,
            0
        );
        let state = decode_output_in(REAL_SECUREBOOT_STATE, CodePage::of("reg.exe"));
        let servicing = decode_output_in(REAL_SECUREBOOT_SERVICING, CodePage::of("reg.exe"));
        let xml = decode_output_in(REAL_TPM_WMI_1808, CodePage::of("wevtutil.exe"));

        let parsed = parse_servicing_registry(&registry::parse_reg_query(&servicing));
        assert_eq!(
            (parsed.status, parsed.capable, parsed.error_code),
            (Some(UefiCa2023Status::Updated), Some(2), None)
        );
        let evs = extract_tpm_wmi_events(&event_xml::parse_events(&xml));
        assert!(!evs.is_empty() && evs.iter().all(|e| e.event_id == 1808));

        let mock = MockCommandRunner::new();
        mock.add_response("wevtutil.exe", CmdOutput::ok(xml));
        let store = crate::utils::registry::InMemoryRegistryStore::new();
        store.load_reg_query(&state, RegView::Default);
        store.load_reg_query(&servicing, RegView::Default);
        let nc = Unchecked::default();
        assert!(scan(&mock, &reg_for(&store), &nc).await.is_empty());
        assert!(nc.notes().is_empty());
    }

    #[tokio::test]
    async fn scan_handles_legacy_bios_detection_failure_and_event_log_failure() {
        let bios_mock = MockCommandRunner::new();
        let bios_store = crate::utils::registry::InMemoryRegistryStore::new();
        bios_store.insert_dword(CONTROL_KEY, "PEFirmwareType", 1);
        let nc = Unchecked::default();
        assert!(
            scan(&bios_mock, &reg_for(&bios_store), &nc)
                .await
                .is_empty()
        );
        assert!(nc.notes().is_empty());
        assert!(
            !bios_mock
                .executed()
                .iter()
                .any(|c| c.contains("wevtutil.exe"))
        );

        for (case, ps_json, expected_note) in [
            (
                "ps_bios",
                r#"{"ok":true,"firmware":"BIOS","secure_boot":false}"#,
                None,
            ),
            (
                "ps_fail",
                r#"{"ok":false,"error":"Access denied"}"#,
                Some(SECURE_BOOT_CA_NOT_CHECKED),
            ),
        ] {
            let m = MockCommandRunner::new();
            m.add_response("Confirm-SecureBootUEFI", CmdOutput::ok(ps_json));
            let empty_store = crate::utils::registry::InMemoryRegistryStore::new();
            let nc = Unchecked::default();
            assert!(
                scan(&m, &reg_for(&empty_store), &nc).await.is_empty(),
                "{case}"
            );
            assert_eq!(
                nc.notes(),
                expected_note.into_iter().collect::<Vec<_>>(),
                "{case}"
            );
        }

        let ev_fail = uefi_mock(
            CmdOutput::with_output(1, "", "ERROR: not found"),
            CmdOutput::failed(5, "Access denied"),
        );
        let uefi_store = crate::utils::registry::InMemoryRegistryStore::new();
        uefi_store.insert_dword(CONTROL_KEY, "PEFirmwareType", 2);
        uefi_store.insert_dword(SECURE_BOOT_STATE_KEY, "UEFISecureBootEnabled", 1);
        let nc = Unchecked::default();
        assert!(scan(&ev_fail, &reg_for(&uefi_store), &nc).await.is_empty());
        assert_eq!(nc.notes(), vec![SECURE_BOOT_EVENTS_NOT_CHECKED]);
    }

    #[tokio::test]
    async fn rollover_failure_and_verdict_superseding_rules() {
        let mock = uefi_mock(
            CmdOutput::ok(""),
            CmdOutput::ok(tpm_xml(
                1795,
                "2026-05-14T10:15:00.000Z",
                "<Data Name='Error'>0x80070013</Data>",
            )),
        );
        let store = crate::utils::registry::InMemoryRegistryStore::new();
        store.insert_dword(CONTROL_KEY, "PEFirmwareType", 2);
        store.insert_dword(SECURE_BOOT_STATE_KEY, "UEFISecureBootEnabled", 1);
        store.load_reg_query(
            "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\Servicing\r\n    UEFICA2023Status    REG_SZ    InProgress\r\n    UEFICA2023Error    REG_DWORD    0x80070013\r\n    UEFICA2023Capable    REG_DWORD    0x0\r\n",
            RegView::Default,
        );
        let nc = Unchecked::default();
        let issues = scan(&mock, &reg_for(&store), &nc).await;
        assert!(nc.notes().is_empty());
        assert_eq!(issues.len(), 1);
        let issue = &issues[0];
        assert_eq!(
            (issue.id.as_str(), issue.severity, issue.risk_score),
            (
                SECURE_BOOT_CA_ROLLOVER_ID,
                Severity::Critical,
                RiskScore::Low
            )
        );
        assert!(issue.advice_only && !issue.is_selected && !issue.requires_reboot);
        assert!(issue.fix_steps.iter().all(|s| s.starts_with(BY_HAND)));
        assert!(
            issue.technical_details.contains("0x80070013")
                && issue.technical_details.contains("1795")
        );

        // Event 1808 or Updated status supersedes older failure events; 1801 warns.
        let uefi = FirmwareType::Uefi {
            secure_boot_enabled: Some(true),
        };
        let evs_1808 = extract_tpm_wmi_events(&event_xml::parse_events(&format!(
            "{}{}",
            tpm_xml(1808, "2026-05-20T09:00:00.000Z", ""),
            tpm_xml(
                1795,
                "2026-05-10T09:00:00.000Z",
                "<Data Name='Error'>0x80070013</Data>"
            )
        )));
        assert_eq!(
            evaluate_rollover(uefi, &SecureBootServicingState::default(), &evs_1808),
            RolloverVerdict::Healthy
        );

        let old_1796 = extract_tpm_wmi_events(&event_xml::parse_events(&tpm_xml(
            1796,
            "2026-05-01T08:00:00.000Z",
            "<Data Name='Error'>0x80070005</Data>",
        )));
        let updated = SecureBootServicingState {
            status: Some(UefiCa2023Status::Updated),
            error_code: Some(0),
            error_event: None,
            capable: Some(2),
        };
        assert_eq!(
            evaluate_rollover(uefi, &updated, &old_1796),
            RolloverVerdict::Healthy
        );

        let ev_1801 = extract_tpm_wmi_events(&event_xml::parse_events(&tpm_xml(
            1801,
            "2026-05-18T12:00:00.000Z",
            "",
        )));
        let not_started = SecureBootServicingState {
            status: Some(UefiCa2023Status::NotStarted),
            error_code: Some(0),
            error_event: None,
            capable: Some(0),
        };
        let RolloverVerdict::Incomplete(finding) = evaluate_rollover(uefi, &not_started, &ev_1801)
        else {
            panic!("expected Incomplete verdict");
        };
        assert_eq!(finding.severity, Severity::Warning);
        let warn = build_rollover_issue(&finding);
        assert!(
            warn.advice_only
                && !warn.is_selected
                && warn.fix_steps.iter().all(|s| s.starts_with(BY_HAND))
        );
    }
}
