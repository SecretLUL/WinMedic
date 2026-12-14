//! TCP Receive Window Auto-Tuning diagnostic check and repair.
//!
//! Windows tunes the TCP receive window dynamically (`Normal` by default) so
//! high-bandwidth or high-latency connections can scale beyond the legacy 64 KB
//! window. Tweaking utilities and outdated guides frequently disable it with
//! `netsh interface tcp set global autotuninglevel=disabled`, which can cap
//! throughput on modern broadband connections, Windows Update downloads, and
//! cloud transfers.
//!
//! Detection prefers the language-neutral PowerShell cmdlet
//! `Get-NetTCPSetting -SettingName Internet` (reading both the numeric
//! `AutoTuningLevelLocal` enum value and its invariant enum name) and falls
//! back to `netsh interface tcp show global` if PowerShell/CIM is unavailable.
//! Any failed, refused, or unrecognized query records [`NOT_CHECKED`] in
//! [`Unchecked`] instead of reporting the system healthy.
//!
//! Repair restores `autotuninglevel=normal` via `netsh.exe` and reads the
//! setting back to verify it took effect. It is classified [`RiskScore::Low`]
//! (ticked by default, no reboot required, [`RepairPhase::NetworkAndTime`])
//! because restoring Windows' default auto-tuning level is non-destructive,
//! restarts no services, drops no active connections, and is trivially
//! reversible.

use crate::engine::issue::{Issue, RepairBenefit, RepairPhase, RiskScore, Severity};
use crate::modules::Unchecked;
use crate::utils::cmd::CommandRunner;
use std::time::Duration;

/// Stable issue ID for disabled TCP Receive Window Auto-Tuning.
pub const ISSUE_ID: &str = "net_tcp_autotuning_disabled";

/// User-facing `not_checked` note when neither PowerShell nor `netsh` could
/// report the TCP Receive Window Auto-Tuning setting.
pub const NOT_CHECKED: &str =
    "TCP Receive Window Auto-Tuning was not checked: Windows did not report the setting.";

/// Language-neutral PowerShell query reading `AutoTuningLevelLocal` on the
/// `Internet` TCP setting template as `<int>|<EnumName>` (e.g. `3|Normal`,
/// `0|Disabled`).
pub(crate) const PS_QUERY_SCRIPT: &str = "$s = Get-NetTCPSetting -SettingName Internet -ErrorAction Stop | Select-Object -First 1; if ($null -eq $s) { exit 2 }; '{0}|{1}' -f [int]$s.AutoTuningLevelLocal, $s.AutoTuningLevelLocal";

/// Windows `AutoTuningLevelLocal` enum values for `MSFT_NetTCPSetting`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpAutoTuningLevel {
    /// `0` (`Disabled`): fixed receive window, severely throttles throughput.
    Disabled,
    /// `1` (`HighlyRestricted`): conservative scaling.
    HighlyRestricted,
    /// `2` (`Restricted`): limited scaling.
    Restricted,
    /// `3` (`Normal`): Windows default dynamic receive window scaling.
    Normal,
    /// `4` (`Experimental`): aggressive scaling.
    Experimental,
}

impl TcpAutoTuningLevel {
    /// Invariant enum / `netsh` name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "Disabled",
            Self::HighlyRestricted => "HighlyRestricted",
            Self::Restricted => "Restricted",
            Self::Normal => "Normal",
            Self::Experimental => "Experimental",
        }
    }

    /// Parse from the Windows `AutoTuningLevelLocal` integer representation.
    pub fn from_code(code: u32) -> Option<Self> {
        match code {
            0 => Some(Self::Disabled),
            1 => Some(Self::HighlyRestricted),
            2 => Some(Self::Restricted),
            3 => Some(Self::Normal),
            4 => Some(Self::Experimental),
            _ => None,
        }
    }

    /// Parse from the invariant English enum / `netsh` value name.
    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "disabled" => Some(Self::Disabled),
            "highlyrestricted" => Some(Self::HighlyRestricted),
            "restricted" => Some(Self::Restricted),
            "normal" => Some(Self::Normal),
            "experimental" => Some(Self::Experimental),
            _ => None,
        }
    }
}

/// Source that answered the TCP auto-tuning query, for technical details.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpQuerySource {
    PowerShell,
    NetshFallback,
}

impl TcpQuerySource {
    fn label(self) -> &'static str {
        match self {
            Self::PowerShell => "Get-NetTCPSetting -SettingName Internet",
            Self::NetshFallback => "netsh interface tcp show global",
        }
    }
}

/// Parse the `<int>|<EnumName>` (or plain integer / enum name) printed by
/// [`PS_QUERY_SCRIPT`]. Returns `None` on empty or unrecognized output so the
/// caller never assumes healthy on garbage output.
pub fn parse_ps_tcp_setting(stdout: &str) -> Option<TcpAutoTuningLevel> {
    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some((code_part, name_part)) = line.split_once('|') {
            if let Ok(code) = code_part.trim().parse::<u32>()
                && let Some(level) = TcpAutoTuningLevel::from_code(code)
            {
                return Some(level);
            }
            if let Some(level) = TcpAutoTuningLevel::from_name(name_part) {
                return Some(level);
            }
        } else if let Ok(code) = line.parse::<u32>() {
            if let Some(level) = TcpAutoTuningLevel::from_code(code) {
                return Some(level);
            }
        } else if let Some(level) = TcpAutoTuningLevel::from_name(line) {
            return Some(level);
        }
    }
    None
}

/// Parse `netsh interface tcp show global` output as a fail-safe fallback.
///
/// Only matches the specific Receive Window Auto-Tuning line (English or
/// German `.mui` label) and invariant English value tokens (`disabled`,
/// `normal`, `restricted`, `highlyrestricted`, `experimental`). Never scans
/// arbitrary `: disabled` lines (ECN, RFC 1323 timestamps, etc.) and returns
/// `None` on unrecognized display languages so the caller marks the check
/// `Unchecked` instead of guessing.
pub fn parse_netsh_tcp_global(stdout: &str) -> Option<TcpAutoTuningLevel> {
    for line in stdout.lines() {
        let Some((label, value)) = line.split_once(':') else {
            continue;
        };
        let label_lower = label.trim().to_ascii_lowercase();
        let is_autotuning_label = label_lower.contains("receive window auto-tuning")
            || label_lower.contains("autom. abstimmungsgrad empfangsfenster")
            || label_lower.contains("automatischer abstimmungsgrad");
        if !is_autotuning_label {
            continue;
        }
        if let Some(level) = TcpAutoTuningLevel::from_name(value) {
            return Some(level);
        }
    }
    None
}

/// Query the current TCP Receive Window Auto-Tuning level using PowerShell
/// first and `netsh` as a fail-safe fallback.
pub async fn query_tcp_autotuning(
    runner: &dyn CommandRunner,
) -> Result<(TcpAutoTuningLevel, TcpQuerySource), String> {
    let ps_err = match runner
        .query_powershell(PS_QUERY_SCRIPT, Duration::from_secs(15))
        .await
    {
        Ok(out) if out.success => {
            if let Some(level) = parse_ps_tcp_setting(&out.stdout) {
                return Ok((level, TcpQuerySource::PowerShell));
            }
            format!(
                "Get-NetTCPSetting returned unrecognized output: '{}'",
                out.stdout.trim()
            )
        }
        Ok(out) => format!(
            "Get-NetTCPSetting failed (exit code {:?}): {}",
            out.exit_code,
            first_non_empty(&out.stderr, &out.stdout)
        ),
        Err(err) => format!("Get-NetTCPSetting could not be run: {err}"),
    };

    let netsh_err = match runner
        .run(
            "netsh.exe",
            &["interface", "tcp", "show", "global"],
            Duration::from_secs(10),
        )
        .await
    {
        Ok(out) if out.success => {
            if let Some(level) = parse_netsh_tcp_global(&out.stdout) {
                return Ok((level, TcpQuerySource::NetshFallback));
            }
            "netsh interface tcp show global did not contain a recognized auto-tuning line"
                .to_string()
        }
        Ok(out) => format!(
            "netsh interface tcp show global failed (exit code {:?}): {}",
            out.exit_code,
            first_non_empty(&out.stderr, &out.stdout)
        ),
        Err(err) => format!("netsh interface tcp show global could not be run: {err}"),
    };

    Err(format!("{ps_err}; fallback failed: {netsh_err}"))
}

/// Scan entry point for `@integrator` inside `NetworkModule::scan`.
///
/// Only `TcpAutoTuningLevel::Disabled` raises a finding; `Normal`,
/// `Restricted`, `HighlyRestricted`, and `Experimental` are left untouched.
/// Query failures record [`NOT_CHECKED`] in `not_checked`.
pub(crate) async fn scan_tcp_tuning(
    runner: &dyn CommandRunner,
    not_checked: &Unchecked,
) -> Vec<Issue> {
    match query_tcp_autotuning(runner).await {
        Ok((TcpAutoTuningLevel::Disabled, source)) => vec![
            Issue::new(
                ISSUE_ID,
                "network",
                "TCP Receive Window Auto-Tuning is disabled",
                "Network & DNS",
                Severity::Warning,
                RiskScore::Low,
                "TCP Receive Window Auto-Tuning is explicitly disabled on the Internet TCP template. This caps the TCP receive window (often to 64 KB) and severely throttles download speeds on broadband, high-latency links, Windows Update, and cloud transfers. Restoring the Windows default (Normal) lets the network stack scale receive buffers automatically without rebooting or dropping connections.",
                format!(
                    "Source: {}\nSettingName: Internet\nAutoTuningLevelLocal: Disabled (0; Windows default is Normal)",
                    source.label()
                ),
                "Restore TCP Receive Window Auto-Tuning to Normal (netsh interface tcp set global autotuninglevel=normal)",
                vec![
                    "Run netsh interface tcp set global autotuninglevel=normal".to_string(),
                    "Verify AutoTuningLevelLocal reads back as Normal".to_string(),
                ],
            )
            .with_repair_phase(RepairPhase::NetworkAndTime)
            .with_benefit(RepairBenefit::Internet),
        ],
        Ok(_) => Vec::new(),
        Err(_) => {
            not_checked.push(NOT_CHECKED);
            Vec::new()
        }
    }
}

/// Repair entry point for `@integrator` inside `NetworkModule::fix` for
/// [`ISSUE_ID`].
///
/// Re-checks the live state first, applies
/// `netsh interface tcp set global autotuninglevel=normal`, and verifies via
/// read-back that `AutoTuningLevelLocal` is now [`TcpAutoTuningLevel::Normal`].
pub(crate) async fn fix_tcp_autotuning(runner: &dyn CommandRunner) -> Result<String, String> {
    let (before, _) = query_tcp_autotuning(runner).await.map_err(|err| {
        format!("Could not read current TCP Receive Window Auto-Tuning level before repair: {err}")
    })?;
    if before != TcpAutoTuningLevel::Disabled {
        return Ok(format!(
            "TCP Receive Window Auto-Tuning is already set to {} - nothing was changed.",
            before.as_str()
        ));
    }

    let out = runner
        .run(
            "netsh.exe",
            &[
                "interface",
                "tcp",
                "set",
                "global",
                "autotuninglevel=normal",
            ],
            Duration::from_secs(15),
        )
        .await?;
    if !out.success {
        return Err(format!(
            "netsh interface tcp set global autotuninglevel=normal failed (exit code {:?}): {}",
            out.exit_code,
            first_non_empty(&out.stderr, &out.stdout)
        ));
    }

    let (after, _) = query_tcp_autotuning(runner).await.map_err(|err| {
        format!(
            "netsh ran, but the TCP Receive Window Auto-Tuning level could not be read back to verify the change: {err}"
        )
    })?;
    if after == TcpAutoTuningLevel::Normal {
        Ok(
            "TCP Receive Window Auto-Tuning was restored to Normal. To revert, run: netsh interface tcp set global autotuninglevel=disabled"
                .to_string(),
        )
    } else {
        Err(format!(
            "netsh accepted the change, but TCP Receive Window Auto-Tuning still reads as {}. A group policy or tuning tool may be reverting it.",
            after.as_str()
        ))
    }
}

fn first_non_empty<'a>(primary: &'a str, secondary: &'a str) -> &'a str {
    primary
        .lines()
        .chain(secondary.lines())
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("(no output)")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::cmd::{CmdOutput, MockCommandRunner};
    use crate::utils::decode::{CodePage, decode_output_in};

    const REAL_NETSH_TCP_GLOBAL_DE: &[u8] =
        include_bytes!("../../../tests/fixtures/console/netsh_tcp_global_de.bin");
    const REAL_PS_TCP_SETTING: &[u8] =
        include_bytes!("../../../tests/fixtures/console/powershell_tcp_setting.bin");

    #[test]
    fn parses_real_captured_powershell_and_netsh_fixtures_through_decode() {
        let ps_text = decode_output_in(REAL_PS_TCP_SETTING, CodePage::of("powershell"));
        assert_eq!(
            parse_ps_tcp_setting(&ps_text),
            Some(TcpAutoTuningLevel::Normal)
        );

        let netsh_text = decode_output_in(REAL_NETSH_TCP_GLOBAL_DE, CodePage::of("netsh.exe"));
        assert_eq!(
            parse_netsh_tcp_global(&netsh_text),
            Some(TcpAutoTuningLevel::Normal)
        );
    }

    const NETSH_TCP_GLOBAL_DE_NORMAL: &str = "\
Der aktive Status wird abgefragt...

Globale TCP-Parameter
----------------------------------------------
Zustand der empfangsseitigen Skalierung          : enabled 
Autom. Abstimmungsgrad Empfangsfenster    : normal 
Add-On \"Überlastungssteuerungsanbieter\"  : default 
ECN-Funktion                      : disabled 
RFC 1323-Zeitstempel                 : disabled 
Nicht-SACK-RTT-Widerstandsfähigkeit             : disabled 
";

    const NETSH_TCP_GLOBAL_EN_DISABLED: &str = "\
Querying active state...

TCP Global Parameters
----------------------------------------------
Receive-Side Scaling State          : enabled
Receive Window Auto-Tuning Level    : disabled
Add-On Congestion Control Provider  : default
ECN Capability                      : disabled
RFC 1323 Timestamps                 : disabled
";

    const NETSH_TCP_GLOBAL_FR_UNKNOWN: &str = "\
Paramètres globaux TCP
----------------------------------------------
État de la mise à l'échelle côté réception : enabled
Niveau de réglage automatique fenêtre de réception : disabled
Fonctionnalité ECN : disabled
";

    #[test]
    fn parses_powershell_numeric_and_enum_outputs() {
        assert_eq!(
            parse_ps_tcp_setting("0|Disabled\r\n"),
            Some(TcpAutoTuningLevel::Disabled)
        );
        assert_eq!(
            parse_ps_tcp_setting("1|HighlyRestricted"),
            Some(TcpAutoTuningLevel::HighlyRestricted)
        );
        assert_eq!(
            parse_ps_tcp_setting("2|Restricted"),
            Some(TcpAutoTuningLevel::Restricted)
        );
        assert_eq!(
            parse_ps_tcp_setting("3|Normal\n"),
            Some(TcpAutoTuningLevel::Normal)
        );
        assert_eq!(
            parse_ps_tcp_setting("4|Experimental"),
            Some(TcpAutoTuningLevel::Experimental)
        );
        assert_eq!(
            parse_ps_tcp_setting("0"),
            Some(TcpAutoTuningLevel::Disabled)
        );
        assert_eq!(
            parse_ps_tcp_setting("Normal"),
            Some(TcpAutoTuningLevel::Normal)
        );
        assert_eq!(parse_ps_tcp_setting(""), None);
        assert_eq!(parse_ps_tcp_setting("99|Unknown"), None);
        assert_eq!(parse_ps_tcp_setting("not valid output"), None);
    }

    #[test]
    fn netsh_parser_matches_only_autotuning_line_and_fails_safe_on_unknown_language() {
        // German healthy output has other `: disabled` lines (ECN, RFC 1323) that must be ignored.
        assert_eq!(
            parse_netsh_tcp_global(NETSH_TCP_GLOBAL_DE_NORMAL),
            Some(TcpAutoTuningLevel::Normal)
        );
        let de_disabled = NETSH_TCP_GLOBAL_DE_NORMAL.replace(
            "Autom. Abstimmungsgrad Empfangsfenster    : normal",
            "Autom. Abstimmungsgrad Empfangsfenster    : disabled",
        );
        assert_eq!(
            parse_netsh_tcp_global(&de_disabled),
            Some(TcpAutoTuningLevel::Disabled)
        );
        assert_eq!(
            parse_netsh_tcp_global(NETSH_TCP_GLOBAL_EN_DISABLED),
            Some(TcpAutoTuningLevel::Disabled)
        );
        // Unrecognized language returns None so caller records Unchecked rather than guessing.
        assert_eq!(parse_netsh_tcp_global(NETSH_TCP_GLOBAL_FR_UNKNOWN), None);
        assert_eq!(parse_netsh_tcp_global(""), None);
    }

    #[tokio::test]
    async fn scan_reports_no_issue_when_normal_or_restricted() {
        for output in [
            "3|Normal",
            "2|Restricted",
            "1|HighlyRestricted",
            "4|Experimental",
        ] {
            let mock = MockCommandRunner::new();
            mock.add_response("Get-NetTCPSetting", CmdOutput::ok(output));
            let unchecked = Unchecked::default();

            let issues = scan_tcp_tuning(&mock, &unchecked).await;
            assert!(issues.is_empty(), "unexpected finding for {output}");
            assert!(unchecked.notes().is_empty());
        }
    }

    #[tokio::test]
    async fn scan_flags_disabled_autotuning_with_expected_metadata() {
        let mock = MockCommandRunner::new();
        mock.add_response("Get-NetTCPSetting", CmdOutput::ok("0|Disabled\r\n"));
        let unchecked = Unchecked::default();

        let issues = scan_tcp_tuning(&mock, &unchecked).await;
        assert_eq!(issues.len(), 1);
        let issue = &issues[0];
        assert_eq!(issue.id, ISSUE_ID);
        assert_eq!(issue.module_id, "network");
        assert_eq!(issue.severity, Severity::Warning);
        assert_eq!(issue.risk_score, RiskScore::Low);
        assert!(issue.is_selected);
        assert!(!issue.requires_reboot);
        assert!(!issue.advice_only);
        assert_eq!(issue.effective_repair_phase(), RepairPhase::NetworkAndTime);
        assert_eq!(issue.benefit, Some(RepairBenefit::Internet));
        assert!(unchecked.notes().is_empty());
    }

    #[tokio::test]
    async fn scan_falls_back_to_netsh_when_powershell_fails() {
        let mock = MockCommandRunner::new();
        mock.add_response("Get-NetTCPSetting", CmdOutput::failed(1, "CIM unavailable"));
        mock.add_response(
            "interface tcp show global",
            CmdOutput::ok(NETSH_TCP_GLOBAL_EN_DISABLED),
        );
        let unchecked = Unchecked::default();

        let issues = scan_tcp_tuning(&mock, &unchecked).await;
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].id, ISSUE_ID);
        assert!(
            issues[0]
                .technical_details
                .contains("netsh interface tcp show global")
        );
        assert!(unchecked.notes().is_empty());
    }

    #[tokio::test]
    async fn scan_marks_unchecked_when_both_queries_fail_or_language_unrecognized() {
        let mock = MockCommandRunner::new();
        mock.add_response("Get-NetTCPSetting", CmdOutput::failed(1, "access denied"));
        mock.add_response(
            "interface tcp show global",
            CmdOutput::ok(NETSH_TCP_GLOBAL_FR_UNKNOWN),
        );
        let unchecked = Unchecked::default();

        let issues = scan_tcp_tuning(&mock, &unchecked).await;
        assert!(issues.is_empty());
        assert_eq!(unchecked.notes(), vec![NOT_CHECKED.to_string()]);
    }

    #[tokio::test]
    async fn scan_marks_unchecked_on_spawn_error() {
        let mock = MockCommandRunner::new();
        mock.add_error("Get-NetTCPSetting", "powershell refused");
        mock.add_error("interface tcp show global", "netsh refused");
        let unchecked = Unchecked::default();

        let issues = scan_tcp_tuning(&mock, &unchecked).await;
        assert!(issues.is_empty());
        assert_eq!(unchecked.notes(), vec![NOT_CHECKED.to_string()]);
    }

    #[tokio::test]
    async fn fix_restores_normal_and_verifies_readback() {
        let mock = MockCommandRunner::new();
        mock.add_response("Get-NetTCPSetting", CmdOutput::ok("0|Disabled"));
        mock.add_response("autotuninglevel=normal", CmdOutput::ok("Ok.\r\n"));
        mock.add_response_after(
            "autotuninglevel=normal",
            "Get-NetTCPSetting",
            CmdOutput::ok("3|Normal"),
        );

        let msg = fix_tcp_autotuning(&mock).await.expect("repair succeeds");
        assert!(msg.contains("restored to Normal"), "{msg}");
        assert!(
            mock.executed()
                .iter()
                .any(|c| c == "netsh.exe interface tcp set global autotuninglevel=normal"),
            "{:?}",
            mock.executed()
        );
    }

    #[tokio::test]
    async fn fix_is_noop_when_already_normal() {
        let mock = MockCommandRunner::new();
        mock.add_response("Get-NetTCPSetting", CmdOutput::ok("3|Normal"));

        let msg = fix_tcp_autotuning(&mock).await.expect("noop succeeds");
        assert!(msg.contains("already set to Normal"), "{msg}");
        assert!(
            !mock
                .executed()
                .iter()
                .any(|c| c.contains("autotuninglevel=normal")),
            "must not run netsh set when already normal"
        );
    }

    #[tokio::test]
    async fn fix_fails_honestly_when_readback_stays_disabled() {
        let mock = MockCommandRunner::new();
        mock.add_response("Get-NetTCPSetting", CmdOutput::ok("0|Disabled"));
        mock.add_response("autotuninglevel=normal", CmdOutput::ok("Ok.\r\n"));

        let err = fix_tcp_autotuning(&mock)
            .await
            .expect_err("must fail if read-back stays Disabled");
        assert!(err.contains("still reads as Disabled"), "{err}");
    }

    #[tokio::test]
    async fn fix_fails_when_netsh_returns_error() {
        let mock = MockCommandRunner::new();
        mock.add_response("Get-NetTCPSetting", CmdOutput::ok("0|Disabled"));
        mock.add_response(
            "autotuninglevel=normal",
            CmdOutput::failed(1, "Access is denied."),
        );

        let err = fix_tcp_autotuning(&mock).await.unwrap_err();
        assert!(err.contains("Access is denied."), "{err}");
    }
}
