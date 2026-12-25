//! TCP Receive Window Auto-Tuning check and repair.

use crate::engine::issue::{Issue, RepairBenefit, RepairPhase, RiskScore, Severity};
use crate::modules::Unchecked;
use crate::utils::cmd::CommandRunner;
use std::time::Duration;

pub const ISSUE_ID: &str = "net_tcp_autotuning_disabled";
pub const NOT_CHECKED: &str =
    "TCP Receive Window Auto-Tuning was not checked: Windows did not report the setting.";
/// Emits `<int>|<EnumName>` from `Get-NetTCPSetting` for language-neutral parsing.
pub(crate) const PS_QUERY_SCRIPT: &str = "$s = Get-NetTCPSetting -SettingName Internet -ErrorAction Stop | Select-Object -First 1; if ($null -eq $s) { exit 2 }; '{0}|{1}' -f [int]$s.AutoTuningLevelLocal, $s.AutoTuningLevelLocal";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpAutoTuningLevel {
    Disabled,
    HighlyRestricted,
    Restricted,
    Normal,
    Experimental,
}

impl TcpAutoTuningLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "Disabled",
            Self::HighlyRestricted => "HighlyRestricted",
            Self::Restricted => "Restricted",
            Self::Normal => "Normal",
            Self::Experimental => "Experimental",
        }
    }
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpQuerySource {
    PowerShell,
    NetshFallback,
}

pub fn parse_ps_tcp_setting(stdout: &str) -> Option<TcpAutoTuningLevel> {
    stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .find_map(|l| {
            let (a, b) = l.split_once('|').unwrap_or((l, l));
            a.trim()
                .parse::<u32>()
                .ok()
                .and_then(TcpAutoTuningLevel::from_code)
                .or_else(|| TcpAutoTuningLevel::from_name(b))
        })
}

/// Matches only English/German auto-tuning labels so unrelated `: disabled` lines are ignored.
pub fn parse_netsh_tcp_global(stdout: &str) -> Option<TcpAutoTuningLevel> {
    stdout.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        let kl = k.trim().to_ascii_lowercase();
        (kl.contains("receive window auto-tuning")
            || kl.contains("autom. abstimmungsgrad empfangsfenster")
            || kl.contains("automatischer abstimmungsgrad"))
        .then(|| TcpAutoTuningLevel::from_name(v))
        .flatten()
    })
}

pub async fn query_tcp_autotuning(
    runner: &dyn CommandRunner,
) -> Result<(TcpAutoTuningLevel, TcpQuerySource), String> {
    if let Ok(o) = runner
        .query_powershell(PS_QUERY_SCRIPT, Duration::from_secs(15))
        .await
        && o.success
        && let Some(lvl) = parse_ps_tcp_setting(&o.stdout)
    {
        return Ok((lvl, TcpQuerySource::PowerShell));
    }
    if let Ok(o) = runner
        .run(
            "netsh.exe",
            &["interface", "tcp", "show", "global"],
            Duration::from_secs(10),
        )
        .await
        && o.success
        && let Some(lvl) = parse_netsh_tcp_global(&o.stdout)
    {
        return Ok((lvl, TcpQuerySource::NetshFallback));
    }
    Err("could not query TCP Receive Window Auto-Tuning".into())
}

pub(crate) async fn scan_tcp_tuning(
    runner: &dyn CommandRunner,
    not_checked: &Unchecked,
) -> Vec<Issue> {
    match query_tcp_autotuning(runner).await {
        Ok((TcpAutoTuningLevel::Disabled, src)) => {
            let lbl = match src {
                TcpQuerySource::PowerShell => "Get-NetTCPSetting -SettingName Internet",
                TcpQuerySource::NetshFallback => "netsh interface tcp show global",
            };
            vec![Issue::new(ISSUE_ID, "network", "TCP Receive Window Auto-Tuning is disabled", "Network & DNS", Severity::Warning, RiskScore::Low, "Disabled auto-tuning caps throughput on broadband and Windows Update.", format!("Source: {lbl}\nSettingName: Internet\nAutoTuningLevelLocal: Disabled (0; default is Normal)"), "Restore TCP auto-tuning to Normal", vec!["netsh interface tcp set global autotuninglevel=normal".into(), "Verify Normal".into()]).with_repair_phase(RepairPhase::NetworkAndTime).with_benefit(RepairBenefit::Internet)]
        }
        Ok(_) => Vec::new(),
        Err(_) => {
            not_checked.push(NOT_CHECKED);
            Vec::new()
        }
    }
}

pub(crate) async fn fix_tcp_autotuning(runner: &dyn CommandRunner) -> Result<String, String> {
    let (before, _) = query_tcp_autotuning(runner).await?;
    if before != TcpAutoTuningLevel::Disabled {
        return Ok(format!(
            "TCP Receive Window Auto-Tuning is already set to {}.",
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
            "netsh failed ({:?}): {}",
            out.exit_code,
            out.stderr.trim()
        ));
    }
    match query_tcp_autotuning(runner).await? {
        (TcpAutoTuningLevel::Normal, _) => {
            Ok("TCP Receive Window Auto-Tuning restored to Normal.".into())
        }
        (other, _) => Err(format!(
            "TCP Receive Window Auto-Tuning still reads as {}.",
            other.as_str()
        )),
    }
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
