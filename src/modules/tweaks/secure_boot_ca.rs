//! Secure Boot 2026 CA (Windows UEFI CA 2023) rollover diagnostics (advice-only).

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

/// Throws `PlatformNotSupportedException` on Legacy BIOS machines.
pub const FIRMWARE_TYPE_SCRIPT: &str = r#"try {
  $sb = Confirm-SecureBootUEFI -ErrorAction Stop
  [PSCustomObject]@{ ok = $true; firmware = 'UEFI'; secure_boot = [bool]$sb } | ConvertTo-Json -Compress
} catch [System.PlatformNotSupportedException] {
  [PSCustomObject]@{ ok = $true; firmware = 'BIOS'; secure_boot = $false } | ConvertTo-Json -Compress
} catch {
  [PSCustomObject]@{ ok = $false; error = $_.Exception.Message } | ConvertTo-Json -Compress
}"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirmwareType {
    LegacyBios,
    Uefi { secure_boot_enabled: Option<bool> },
}

#[derive(Debug, Deserialize)]
struct RawFw {
    #[serde(default)]
    ok: bool,
    #[serde(default)]
    firmware: Option<String>,
    #[serde(default)]
    secure_boot: Option<bool>,
    #[serde(default)]
    error: Option<String>,
}

pub fn parse_firmware_powershell_json(stdout: &str) -> Result<FirmwareType, String> {
    let t = stdout.trim();
    if t.is_empty() {
        return Err("Firmware type query returned empty output".into());
    }
    let r: RawFw =
        serde_json::from_str(t).map_err(|e| format!("Could not parse firmware type JSON: {e}"))?;
    if !r.ok {
        return Err(r
            .error
            .unwrap_or_else(|| "Confirm-SecureBootUEFI failed".into()));
    }
    match r
        .firmware
        .as_deref()
        .map(|s| s.trim().to_ascii_uppercase())
        .as_deref()
    {
        Some("UEFI") => Ok(FirmwareType::Uefi {
            secure_boot_enabled: r.secure_boot,
        }),
        Some("BIOS") => Ok(FirmwareType::LegacyBios),
        other => Err(format!("Unrecognized firmware type: {other:?}")),
    }
}

pub async fn detect_firmware_type(
    runner: &dyn CommandRunner,
    reg: &SafeRegistry,
) -> Result<FirmwareType, String> {
    let sb = reg
        .read_value(
            SECURE_BOOT_STATE_KEY,
            "UEFISecureBootEnabled",
            RegView::Default,
        )
        .await
        .ok()
        .flatten()
        .and_then(|v| v.number())
        .map(|n| n != 0);
    if let Ok(Some(v)) = reg
        .read_value(CONTROL_KEY, "PEFirmwareType", RegView::Default)
        .await
    {
        match v.number() {
            Some(1) => return Ok(FirmwareType::LegacyBios),
            Some(2) => {
                return Ok(FirmwareType::Uefi {
                    secure_boot_enabled: sb,
                });
            }
            _ => {}
        }
    }
    if let Some(en) = sb {
        return Ok(FirmwareType::Uefi {
            secure_boot_enabled: Some(en),
        });
    }
    let out = runner
        .query_powershell(FIRMWARE_TYPE_SCRIPT, Duration::from_secs(15))
        .await?;
    if !out.success {
        return Err(format!("Firmware type query failed ({:?})", out.exit_code));
    }
    parse_firmware_powershell_json(&out.stdout)
}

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
        let t = raw.trim();
        if t.eq_ignore_ascii_case("NotStarted") {
            Self::NotStarted
        } else if t.eq_ignore_ascii_case("InProgress") {
            Self::InProgress
        } else if t.eq_ignore_ascii_case("Updated") {
            Self::Updated
        } else if t.eq_ignore_ascii_case("Failed") {
            Self::Failed
        } else {
            Self::Other(t.into())
        }
    }
    pub fn label(&self) -> &str {
        match self {
            Self::NotStarted => "NotStarted",
            Self::InProgress => "InProgress",
            Self::Updated => "Updated",
            Self::Failed => "Failed",
            Self::Other(s) => s,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SecureBootServicingState {
    pub status: Option<UefiCa2023Status>,
    pub error_code: Option<u32>,
    pub error_event: Option<u32>,
    pub capable: Option<u32>,
}

/// Checks `WindowsUEFICA2023Capable` first (Windows 11 name), falling back to `UEFICA2023Capable`.
pub fn parse_servicing_registry(keys: &[RegKeyValues]) -> SecureBootServicingState {
    let find = |n| registry::find(keys, SECURE_BOOT_SERVICING_KEY, n);
    let num = |n| find(n).and_then(|v| v.number()).map(|x| x as u32);
    SecureBootServicingState {
        status: find("UEFICA2023Status")
            .map(|v| v.data.trim())
            .filter(|s| !s.is_empty())
            .map(UefiCa2023Status::parse),
        error_code: num("UEFICA2023Error"),
        error_event: num("UEFICA2023ErrorEvent"),
        capable: num("WindowsUEFICA2023Capable").or_else(|| num("UEFICA2023Capable")),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TpmWmiRolloverEvent {
    pub event_id: u32,
    pub time_created: Option<String>,
    pub error_detail: Option<String>,
    pub summary: String,
}

pub fn extract_tpm_wmi_events(events: &[EventRecord]) -> Vec<TpmWmiRolloverEvent> {
    let mut m: Vec<_> = events
        .iter()
        .enumerate()
        .filter(|(_, e)| {
            e.provider.eq_ignore_ascii_case(TPM_WMI_PROVIDER)
                && TPM_WMI_EVENT_IDS.contains(&e.event_id)
        })
        .map(|(i, e)| {
            let err = [
                "Error",
                "HResult",
                "HRESULT",
                "Status",
                "ErrorCode",
                "ReturnCode",
            ]
            .iter()
            .find_map(|f| {
                e.data(f)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|v| format!("{f}={v}"))
            })
            .or_else(|| {
                e.data
                    .iter()
                    .find(|(_, v)| {
                        let t = v.trim();
                        !t.is_empty()
                            && t.len() <= 64
                            && (t.starts_with("0x") || t.starts_with("0X") || t.starts_with('-'))
                    })
                    .map(|(n, v)| {
                        if n.is_empty() {
                            v.trim().into()
                        } else {
                            format!("{n}={}", v.trim())
                        }
                    })
            });
            (
                event_xml::logged_at(e),
                i,
                TpmWmiRolloverEvent {
                    event_id: e.event_id,
                    time_created: e.time_created.clone(),
                    error_detail: err,
                    summary: e.summary(),
                },
            )
        })
        .collect();
    m.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    m.into_iter().map(|(_, _, r)| r).collect()
}

pub fn describe_uefi_error(code: u32) -> Option<&'static str> {
    match code {
        0x8007_0013 => Some(
            "ERROR_WRITE_PROTECT (firmware write-protected the Secure Boot variable; BIOS/UEFI update usually required)",
        ),
        0x8007_0070 | 0xC000_0017 | 0x8000_0009 => {
            Some("UEFI NVRAM out of space / insufficient resources for DB/DBX update")
        }
        0x8007_0005 | 0x8000_001A => {
            Some("Access denied / EFI_SECURITY_VIOLATION (OEM KEK/BIOS update required)")
        }
        0x800F_0922 => Some(
            "CBS_E_INSTALLERS_FAILED (often low EFI System Partition space or firmware refusal)",
        ),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RolloverFinding {
    pub severity: Severity,
    pub title: String,
    pub reason: String,
    pub evidence: Vec<String>,
    pub has_nvram_or_firmware_error: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RolloverVerdict {
    Healthy,
    SkipLegacyBios,
    SkipSecureBootDisabled,
    Failed(RolloverFinding),
    Incomplete(RolloverFinding),
}

pub fn evaluate_rollover(
    fw: FirmwareType,
    svc: &SecureBootServicingState,
    events: &[TpmWmiRolloverEvent],
) -> RolloverVerdict {
    let sb = match fw {
        FirmwareType::LegacyBios => return RolloverVerdict::SkipLegacyBios,
        FirmwareType::Uefi {
            secure_boot_enabled,
        } => secure_boot_enabled,
    };
    let (reg_err, reg_fail) = (
        svc.error_code.filter(|&c| c != 0),
        matches!(svc.status, Some(UefiCa2023Status::Failed)),
    );
    let (latest_ok, latest_fail, latest_pend) = (
        events.first().is_some_and(|e| e.event_id == 1808),
        events.first().filter(|e| matches!(e.event_id, 1795 | 1796)),
        events.first().filter(|e| e.event_id == 1801),
    );
    let ev_lines = || {
        let mut l = vec![format!(
            "Firmware: UEFI (Secure Boot: {})",
            match sb {
                Some(true) => "Enabled",
                Some(false) => "Disabled",
                None => "Unknown",
            }
        )];
        if let Some(s) = &svc.status {
            l.push(format!(
                "{SECURE_BOOT_SERVICING_KEY}\\UEFICA2023Status = {}",
                s.label()
            ));
        }
        if let Some(c) = svc.capable {
            l.push(format!(
                "{SECURE_BOOT_SERVICING_KEY}\\UEFICA2023Capable = {c}"
            ));
        }
        if let Some(e) = reg_err {
            l.push(format!(
                "{SECURE_BOOT_SERVICING_KEY}\\UEFICA2023Error = 0x{e:08X}{}",
                describe_uefi_error(e).map_or(String::new(), |h| format!(" - {h}"))
            ));
        }
        if let Some(e) = svc.error_event.filter(|&x| x != 0) {
            l.push(format!(
                "{SECURE_BOOT_SERVICING_KEY}\\UEFICA2023ErrorEvent = {e}"
            ));
        }
        for e in events.iter().take(5) {
            l.push(format!(
                "Event log: {}{}",
                e.summary,
                e.error_detail
                    .as_deref()
                    .map_or(String::new(), |d| format!(" ({d})"))
            ));
        }
        l
    };
    if reg_err.is_some() || reg_fail {
        let mut r = Vec::new();
        if reg_fail {
            r.push("UEFICA2023Status reports Failed".into());
        }
        if let Some(c) = reg_err {
            r.push(format!("UEFICA2023Error recorded 0x{c:08X}"));
        }
        if let Some(e) = latest_fail {
            r.push(format!("TPM-WMI logged Event {}", e.event_id));
        }
        return RolloverVerdict::Failed(RolloverFinding {
            severity: Severity::Critical,
            title: "Secure Boot 2026 CA certificate rollover failed".into(),
            reason: r.join("; "),
            evidence: ev_lines(),
            has_nvram_or_firmware_error: true,
        });
    }
    if matches!(svc.status, Some(UefiCa2023Status::Updated)) || svc.capable == Some(2) {
        return RolloverVerdict::Healthy;
    }
    if let Some(e) = latest_fail {
        let reason = if e.event_id == 1795 {
            "firmware returned an error while updating a Secure Boot variable (Event 1795)"
        } else {
            "Windows failed to apply the Secure Boot certificate update (Event 1796)"
        };
        return RolloverVerdict::Failed(RolloverFinding {
            severity: Severity::Critical,
            title: "Secure Boot 2026 CA certificate rollover failed".into(),
            reason: reason.into(),
            evidence: ev_lines(),
            has_nvram_or_firmware_error: true,
        });
    }
    if latest_ok {
        return RolloverVerdict::Healthy;
    }
    if sb == Some(false) && latest_pend.is_none() {
        return RolloverVerdict::SkipSecureBootDisabled;
    }
    if latest_pend.is_some() || matches!(svc.status, Some(UefiCa2023Status::InProgress)) {
        return RolloverVerdict::Incomplete(RolloverFinding {
            severity: Severity::Warning,
            title: "Secure Boot 2026 CA certificate rollover is incomplete".into(),
            reason: "the UEFI Secure Boot 2023/2026 certificate rollover has not completed yet"
                .into(),
            evidence: ev_lines(),
            has_nvram_or_firmware_error: false,
        });
    }
    RolloverVerdict::Healthy
}

pub fn build_rollover_issue(f: &RolloverFinding) -> Issue {
    let mid = if f.has_nvram_or_firmware_error {
        "If firmware reports NVRAM full or write errors, back up your BitLocker recovery key first, then reset Secure Boot keys to Factory Defaults in UEFI Setup (ensure ESP has >= 15 MB free)."
    } else {
        "Ensure Secure Boot is enabled in Standard/User mode in UEFI Setup and that the EFI System Partition has >= 15 MB free."
    };
    super::tweak_issue(
        SECURE_BOOT_CA_ROLLOVER_ID, &f.title, f.severity, RiskScore::Low,
        format!("Microsoft's 2011 Secure Boot certificates expire in June 2026. On this UEFI PC, {}.", f.reason),
        f.evidence.join("\n"),
        "Install pending Windows and UEFI/BIOS firmware updates to complete the Secure Boot 2026 CA rollover",
        vec![
            format!("{BY_HAND}Install all pending Windows cumulative updates and restart Windows."),
            format!("{BY_HAND}Install the latest UEFI/BIOS firmware update from your PC or motherboard vendor."),
            format!("{BY_HAND}{mid}"),
            format!("{BY_HAND}Verify UEFICA2023Status reads 'Updated' (or TPM-WMI logs Event 1808)."),
        ],
    ).with_advice_only()
}

pub(crate) async fn scan(
    runner: &dyn CommandRunner,
    reg: &SafeRegistry,
    not_checked: &Unchecked,
) -> Vec<Issue> {
    let fw = match detect_firmware_type(runner, reg).await {
        Ok(FirmwareType::LegacyBios) => return vec![],
        Ok(u) => u,
        Err(_) => {
            not_checked.push(SECURE_BOOT_CA_NOT_CHECKED);
            return vec![];
        }
    };
    let svc = match reg
        .query_key(SECURE_BOOT_SERVICING_KEY, RegView::Default, false)
        .await
    {
        Ok(Some(k)) => parse_servicing_registry(&k),
        Ok(None) => SecureBootServicingState::default(),
        Err(_) => {
            not_checked.push(SECURE_BOOT_CA_NOT_CHECKED);
            SecureBootServicingState::default()
        }
    };
    let args = event_xml::event_query("System", TPM_WMI_FILTER, TPM_WMI_MAX_EVENTS);
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let ev_res = event_xml::read_events(
        runner
            .run("wevtutil.exe", &refs, Duration::from_secs(15))
            .await,
    );
    let events = ev_res
        .as_ref()
        .map_or_else(|_| vec![], |r| extract_tpm_wmi_events(r));
    match evaluate_rollover(fw, &svc, &events) {
        RolloverVerdict::Failed(f) | RolloverVerdict::Incomplete(f) => {
            if ev_res.is_err() {
                not_checked.push(SECURE_BOOT_EVENTS_NOT_CHECKED);
            }
            vec![build_rollover_issue(&f)]
        }
        RolloverVerdict::Healthy => {
            let confirmed =
                matches!(svc.status, Some(UefiCa2023Status::Updated)) || svc.capable == Some(2);
            if ev_res.is_err() && !confirmed {
                not_checked.push(SECURE_BOOT_EVENTS_NOT_CHECKED);
            }
            vec![]
        }
        _ => vec![],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::cmd::{CmdOutput, MockCommandRunner};
    use crate::utils::decode::{CodePage, decode_output_in};
    use crate::utils::registry::InMemoryRegistryStore;

    const REAL_STATE: &[u8] =
        include_bytes!("../../../tests/fixtures/console/reg_query_secureboot_state.bin");
    const REAL_SVC: &[u8] =
        include_bytes!("../../../tests/fixtures/console/reg_query_secureboot_servicing.bin");
    const REAL_1808: &[u8] =
        include_bytes!("../../../tests/fixtures/events/wevtutil_tpm_wmi_1808.bin");

    fn reg(s: &InMemoryRegistryStore) -> SafeRegistry {
        super::super::test_reg(s, false, None)
    }
    fn tpm(id: u32, t: &str, d: &str) -> String {
        format!(
            "<Event><System><Provider Name='Microsoft-Windows-TPM-WMI'/><EventID>{id}</EventID><TimeCreated SystemTime='{t}'/></System><EventData>{d}</EventData></Event>"
        )
    }

    #[tokio::test]
    async fn fixtures_and_verdicts() {
        assert_eq!(
            crate::utils::cmd::powershell_parse_errors(FIRMWARE_TYPE_SCRIPT).await,
            0
        );
        let s = InMemoryRegistryStore::new();
        s.load_reg_query(
            &decode_output_in(REAL_STATE, CodePage::of("reg.exe")),
            RegView::Default,
        );
        s.load_reg_query(
            &decode_output_in(REAL_SVC, CodePage::of("reg.exe")),
            RegView::Default,
        );
        let m = MockCommandRunner::new();
        m.add_response(
            "wevtutil.exe",
            CmdOutput::ok(decode_output_in(REAL_1808, CodePage::of("wevtutil.exe"))),
        );
        let nc = Unchecked::default();
        assert!(scan(&m, &reg(&s), &nc).await.is_empty() && nc.notes().is_empty());
        for (pe, ps, ev, note) in [
            (Some(1), None, CmdOutput::ok(""), None),
            (
                None,
                Some(r#"{"ok":true,"firmware":"BIOS"}"#),
                CmdOutput::ok(""),
                None,
            ),
            (
                None,
                Some(r#"{"ok":false,"error":"d"}"#),
                CmdOutput::ok(""),
                Some(SECURE_BOOT_CA_NOT_CHECKED),
            ),
            (
                Some(2),
                None,
                CmdOutput::failed(5, "d"),
                Some(SECURE_BOOT_EVENTS_NOT_CHECKED),
            ),
        ] {
            let st = InMemoryRegistryStore::new();
            if let Some(v) = pe {
                st.insert_dword(CONTROL_KEY, "PEFirmwareType", v);
            }
            let mk = MockCommandRunner::new();
            if let Some(j) = ps {
                mk.add_response("Confirm-SecureBootUEFI", CmdOutput::ok(j));
            }
            mk.add_response("wevtutil.exe", ev);
            let nc = Unchecked::default();
            assert!(
                scan(&mk, &reg(&st), &nc).await.is_empty()
                    && nc.notes() == note.into_iter().collect::<Vec<_>>()
            );
        }
        let uefi = FirmwareType::Uefi {
            secure_boot_enabled: Some(true),
        };
        let ok = extract_tpm_wmi_events(&event_xml::parse_events(&format!(
            "{}{}",
            tpm(1808, "2026-05-20T09:00:00Z", ""),
            tpm(
                1795,
                "2026-05-10T09:00:00Z",
                "<Data Name='Error'>0x80070013</Data>"
            )
        )));
        assert_eq!(
            evaluate_rollover(uefi, &SecureBootServicingState::default(), &ok),
            RolloverVerdict::Healthy
        );
        let fm = MockCommandRunner::new();
        fm.add_response(
            "wevtutil.exe",
            CmdOutput::ok(tpm(
                1795,
                "2026-05-14T10:15:00Z",
                "<Data Name='Error'>0x80070013</Data>",
            )),
        );
        let fs = InMemoryRegistryStore::new();
        fs.insert_dword(CONTROL_KEY, "PEFirmwareType", 2);
        fs.insert_dword(SECURE_BOOT_SERVICING_KEY, "UEFICA2023Error", 0x8007_0013);
        let i = scan(&fm, &reg(&fs), &Unchecked::default()).await;
        assert!(
            i.len() == 1
                && i[0].id == SECURE_BOOT_CA_ROLLOVER_ID
                && i[0].severity == Severity::Critical
                && i[0].advice_only
        );
    }
}
