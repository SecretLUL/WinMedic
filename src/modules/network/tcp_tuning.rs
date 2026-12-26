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
            vec![Issue::new(ISSUE_ID, "network", "TCP Receive Window Auto-Tuning is disabled", "Network & DNS", Severity::Warning, RiskScore::Low, "Disabled auto-tuning caps throughput on broadband and Windows Update.", format!("Source: {lbl}\nSettingName: Internet\nAutoTuningLevelLocal: Disabled (0; default is Normal)"), "Restore TCP auto-tuning to Normal", vec!["netsh interface tcp set global autotuninglevel=normal".into(), "Verify Normal".into()]).with_repair_phase(RepairPhase::NetworkAndTime).with_fix_kind("net_tcp_autotuning_disabled").with_benefit(RepairBenefit::Internet)]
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
            out.error_detail()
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

    const REAL_NETSH_DE: &[u8] =
        include_bytes!("../../../tests/fixtures/console/netsh_tcp_global_de.bin");
    const REAL_PS: &[u8] =
        include_bytes!("../../../tests/fixtures/console/powershell_tcp_setting.bin");

    #[test]
    fn parsers_handle_real_fixtures_and_fail_safe() {
        let ps = decode_output_in(REAL_PS, CodePage::of("powershell"));
        let de = decode_output_in(REAL_NETSH_DE, CodePage::of("netsh.exe"));
        assert_eq!(parse_ps_tcp_setting(&ps), Some(TcpAutoTuningLevel::Normal));
        assert_eq!(
            parse_netsh_tcp_global(&de),
            Some(TcpAutoTuningLevel::Normal)
        );
        assert_eq!(
            parse_ps_tcp_setting("0|Disabled\r\n"),
            Some(TcpAutoTuningLevel::Disabled)
        );
        assert_eq!(parse_ps_tcp_setting("99|Unknown"), None);
        assert_eq!(
            parse_netsh_tcp_global("Receive Window Auto-Tuning Level : disabled"),
            Some(TcpAutoTuningLevel::Disabled)
        );
        assert_eq!(
            parse_netsh_tcp_global("Niveau de réglage automatique : disabled"),
            None
        );
    }

    #[tokio::test]
    async fn scan_and_fix_contracts() {
        for (ps, netsh, want, nc) in [
            (CmdOutput::ok("3|Normal"), None, false, false),
            (CmdOutput::ok("0|Disabled\r\n"), None, true, false),
            (
                CmdOutput::failed(1, "e"),
                Some(CmdOutput::ok("Receive Window Auto-Tuning Level : disabled")),
                true,
                false,
            ),
            (
                CmdOutput::failed(1, "e"),
                Some(CmdOutput::ok("unknown")),
                false,
                true,
            ),
        ] {
            let m = MockCommandRunner::new();
            m.add_response("Get-NetTCPSetting", ps);
            if let Some(n) = netsh {
                m.add_response("interface tcp show global", n);
            }
            let u = Unchecked::default();
            let got = scan_tcp_tuning(&m, &u).await;
            assert_eq!((got.len() == 1, !u.notes().is_empty()), (want, nc));
        }

        let ok = MockCommandRunner::new();
        ok.add_response("Get-NetTCPSetting", CmdOutput::ok("0|Disabled"));
        ok.add_response("autotuninglevel=normal", CmdOutput::ok("Ok."));
        ok.add_response_after(
            "autotuninglevel=normal",
            "Get-NetTCPSetting",
            CmdOutput::ok("3|Normal"),
        );
        assert!(fix_tcp_autotuning(&ok).await.is_ok());

        let stay = MockCommandRunner::new();
        stay.add_response("Get-NetTCPSetting", CmdOutput::ok("0|Disabled"));
        stay.add_response("autotuninglevel=normal", CmdOutput::ok("Ok."));
        assert!(fix_tcp_autotuning(&stay).await.is_err());

        let noop = MockCommandRunner::new();
        noop.add_response("Get-NetTCPSetting", CmdOutput::ok("3|Normal"));
        assert!(fix_tcp_autotuning(&noop).await.is_ok());
        assert!(noop.executed().iter().all(|c| !c.contains("set global")));
    }
}
