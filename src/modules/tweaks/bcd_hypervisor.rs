//! BCD `hypervisorlaunchtype = Off` trap when Hyper-V, WSL2, or Windows Sandbox features are enabled.

use crate::engine::issue::{Issue, RepairBenefit, RepairPhase, RiskScore, Severity};
pub use crate::modules::windows_rules::bcd::{
    BCD_TYPE_HYPERVISOR_LAUNCH_TYPE, BcdState, HypervisorLaunchType,
};
use crate::modules::{ModuleConfig, Unchecked, dism_finished};
use crate::utils::cmd::CommandRunner;
use serde::Deserialize;
use std::path::Path;
use std::time::Duration;

pub const HYPERVISOR_LAUNCH_OFF_ID: &str = "tweak_hypervisor_launch_off";
pub const HYPERVISOR_NOT_CHECKED: &str = "BCD hypervisor launch setting was not checked: neither BCD state nor virtualization optional features could be queried.";
pub const HYPERVISOR_REQUIRED_FEATURES: &[&str] = &[
    "Microsoft-Hyper-V",
    "Microsoft-Hyper-V-Hypervisor",
    "Microsoft-Hyper-V-All",
    "VirtualMachinePlatform",
    "Microsoft-Windows-Subsystem-Linux",
    "Containers-DisposableClientVM",
];

const VIRTUALIZATION_FEATURES_SCRIPT: &str = r#"try {
  $wanted = @('Microsoft-Hyper-V','Microsoft-Hyper-V-Hypervisor','Microsoft-Hyper-V-All','VirtualMachinePlatform','Microsoft-Windows-Subsystem-Linux','Containers-DisposableClientVM')
  $enabled = @(Get-CimInstance -ClassName Win32_OptionalFeature -ErrorAction Stop | Where-Object { $wanted -contains $_.Name -and [int]$_.InstallState -eq 1 } | ForEach-Object { [string]$_.Name })
  [PSCustomObject]@{ ok = $true; enabled = $enabled } | ConvertTo-Json -Compress
} catch { [PSCustomObject]@{ ok = $false; error = $_.Exception.Message } | ConvertTo-Json -Compress }"#;

#[derive(Debug, Deserialize)]
struct RawFeats {
    ok: bool,
    #[serde(default)]
    enabled: serde_json::Value,
    #[serde(default)]
    error: Option<String>,
}

fn norm_features(raw: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = raw
        .into_iter()
        .filter_map(|item| {
            HYPERVISOR_REQUIRED_FEATURES
                .iter()
                .find(|&&f| f.eq_ignore_ascii_case(item.trim()))
                .copied()
                .map(str::to_string)
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

pub fn parse_virtualization_features_json(stdout: &str) -> Result<Vec<String>, String> {
    let t = stdout.trim();
    if t.is_empty() {
        return Err("Win32_OptionalFeature query returned empty output".into());
    }
    let r: RawFeats = serde_json::from_str(t)
        .map_err(|e| format!("Could not parse optional features JSON: {e}"))?;
    if !r.ok {
        return Err(r
            .error
            .unwrap_or_else(|| "Win32_OptionalFeature query failed".into()));
    }
    let names = match r.enabled {
        serde_json::Value::Null => vec![],
        serde_json::Value::String(s) => vec![s],
        serde_json::Value::Array(a) => a
            .into_iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        other => return Err(format!("Unexpected enabled features payload: {other}")),
    };
    Ok(norm_features(names))
}

pub fn parse_dism_features_table(stdout: &str) -> Result<Vec<String>, String> {
    let (mut saw, mut en) = (false, Vec::new());
    for (left, right) in stdout.lines().filter_map(|l| l.trim().split_once('|')) {
        saw = true;
        if right.trim().eq_ignore_ascii_case("Enabled") {
            en.push(left.trim().to_string());
        }
    }
    if !saw {
        return Err("DISM /Get-Features returned no recognizable feature table".into());
    }
    Ok(norm_features(en))
}

async fn query_enabled_features(runner: &dyn CommandRunner) -> Result<Vec<String>, String> {
    let cim_err = match runner
        .query_powershell(VIRTUALIZATION_FEATURES_SCRIPT, Duration::from_secs(25))
        .await
    {
        Ok(o) if o.success => match parse_virtualization_features_json(&o.stdout) {
            Ok(f) => return Ok(f),
            Err(e) => e,
        },
        Ok(o) => format!("Win32_OptionalFeature failed ({:?})", o.exit_code),
        Err(e) => e.into(),
    };
    let o = runner
        .run(
            "dism.exe",
            &["/Online", "/Get-Features", "/Format:Table", "/English"],
            Duration::from_secs(45),
        )
        .await
        .map_err(|e| format!("{cim_err}; DISM: {e}"))?;
    if !dism_finished(&o) {
        return Err(format!("{cim_err}; DISM failed ({:?})", o.exit_code));
    }
    parse_dism_features_table(&o.stdout).map_err(|e| format!("{cim_err}; {e}"))
}

pub(crate) fn handles_issue(issue_id: &str) -> bool {
    issue_id == HYPERVISOR_LAUNCH_OFF_ID
}

pub(crate) async fn scan_state(
    bcd_state: &Result<BcdState, String>,
    runner: &dyn CommandRunner,
    cfg: &ModuleConfig,
    bak_dir: &Path,
    not_checked: &Unchecked,
) -> Vec<Issue> {
    match bcd_state {
        Ok(state) if state.hypervisorlaunchtype == HypervisorLaunchType::Off => {}
        Ok(_) => return vec![],
        Err(_) => {
            not_checked.push(HYPERVISOR_NOT_CHECKED);
            return vec![];
        }
    }
    let feats = match query_enabled_features(runner).await {
        Ok(f) if !f.is_empty() => f,
        Ok(_) => return vec![],
        Err(_) => {
            not_checked.push(HYPERVISOR_NOT_CHECKED);
            return vec![];
        }
    };
    let mut steps = Vec::new();
    if cfg.auto_backup_registry {
        steps.push(format!(
            "Back up the current BCD store via bcdedit /export into {}",
            bak_dir.display()
        ));
    }
    steps.extend([
        "Suspend BitLocker protection for one reboot if active on the system volume (manage-bde -protectors -disable <drive> -rc 1)".into(),
        "bcdedit /set {current} hypervisorlaunchtype auto".into(),
        "Read {current} back and confirm hypervisorlaunchtype is set to Auto".into(),
        "Restart Windows for the hypervisor boot setting to take effect".into(),
    ]);
    let mut i = super::tweak_issue(
        HYPERVISOR_LAUNCH_OFF_ID, "Windows Hypervisor is disabled in BCD while virtualization features are enabled",
        Severity::Warning, RiskScore::High,
        format!("'hypervisorlaunchtype = Off' while virtualization features ({}) are enabled. Changing it affects BitLocker PCR 11, so WinMedic suspends BitLocker for one reboot if active.", feats.join(", ")),
        format!("BCD {{current}} element 0x{BCD_TYPE_HYPERVISOR_LAUNCH_TYPE:08X} (hypervisorlaunchtype) = Off (0)\nEnabled virtualization features: {}", feats.join(", ")),
        "Set hypervisorlaunchtype back to Auto on {current} and restart Windows", steps,
    ).with_requires_reboot(true).with_repair_phase(RepairPhase::PoliciesAndServices).with_benefit(RepairBenefit::WindowsParts);
    i.is_selected = false;
    vec![i]
}

pub(crate) async fn fix(
    runner: &dyn CommandRunner,
    cfg: &ModuleConfig,
    bak_dir: &Path,
    win: &Path,
) -> Result<String, String> {
    match super::bcd::read_bcd_state(runner, 0)
        .await?
        .hypervisorlaunchtype
    {
        HypervisorLaunchType::Auto => {
            return Ok(
                "BCD hypervisorlaunchtype is already set to Auto - nothing to change.".into(),
            );
        }
        HypervisorLaunchType::Off => {}
        _ => {
            return Ok(
                "BCD hypervisorlaunchtype is no longer set to Off - nothing to change.".into(),
            );
        }
    }
    let bak_note = if cfg.auto_backup_registry {
        format!(
            " A BCD backup was saved to {}.",
            super::export_bcd_backup(runner, bak_dir, "hypervisorlaunchtype")
                .await?
                .display()
        )
    } else {
        String::new()
    };
    // PCR 11: suspend BitLocker for one reboot; roll back only if bcdedit /set fails.
    let bl = super::run_bitlocker_guarded_bcd_mutation(
        runner,
        win,
        Some("changing 'hypervisorlaunchtype'"),
        &["/set", "{current}", "hypervisorlaunchtype", "auto"],
        || async {
            match super::bcd::read_bcd_state(runner, 0)
                .await?
                .hypervisorlaunchtype
            {
                HypervisorLaunchType::Auto => Ok(()),
                other => Err(format!(
                    "bcdedit accepted the change, but hypervisorlaunchtype still reads {other:?}."
                )),
            }
        },
    )
    .await?;
    Ok(format!(
        "Set hypervisorlaunchtype to Auto on {{current}}.{bak_note}{} Restart Windows for the change to take effect.",
        bl.note
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::windows_rules::bcd::{parse_bcd_wmi_json, parse_bcdedit_enum};
    use crate::utils::cmd::{CmdOutput, MockCommandRunner, powershell_parse_errors};
    use crate::utils::decode::{CodePage, decode_output_in};
    use crate::utils::test_tmp::TempDir;

    const REAL_FEATS: &[u8] =
        include_bytes!("../../../tests/fixtures/console/powershell_virtualization_features.bin");
    const SET_AUTO: &str = "bcdedit.exe /set {current} hypervisorlaunchtype auto";
    const BDE_DIS: &str = "manage-bde.exe -protectors -disable C: -rc 1";
    const BDE_EN: &str = "manage-bde.exe -protectors -enable C:";
    fn bcd_hv_json(val: u64) -> String {
        format!(
            r#"{{"ok":true,"logical_cpus":8,"elements":[{{"type":{BCD_TYPE_HYPERVISOR_LAUNCH_TYPE},"integer":"{val}"}}]}}"#
        )
    }
    fn hv_mock(bl: &str) -> MockCommandRunner {
        let m = MockCommandRunner::new();
        m.add_response("BcdStore", CmdOutput::ok(bcd_hv_json(0)));
        m.add_response("Win32_EncryptableVolume", CmdOutput::ok(format!("{bl}\n")));
        m
    }
    async fn scan_live(
        runner: &dyn CommandRunner,
        cfg: &ModuleConfig,
        bak_dir: &Path,
        not_checked: &Unchecked,
    ) -> Vec<Issue> {
        let state = super::super::bcd::read_bcd_state(runner, 0).await;
        scan_state(&state, runner, cfg, bak_dir, not_checked).await
    }

    #[tokio::test]
    async fn scripts_scan_and_pcr11_fix() {
        assert_eq!(
            powershell_parse_errors(VIRTUALIZATION_FEATURES_SCRIPT).await,
            0
        );
        let en = parse_virtualization_features_json(&decode_output_in(
            REAL_FEATS,
            CodePage::of("powershell"),
        ))
        .unwrap();
        assert!(
            en.contains(&"VirtualMachinePlatform".into())
                && en.contains(&"Microsoft-Hyper-V".into())
        );
        assert_eq!(
            parse_bcd_wmi_json(&bcd_hv_json(0))
                .unwrap()
                .hypervisorlaunchtype,
            HypervisorLaunchType::Off
        );
        assert_eq!(
            parse_bcdedit_enum("identifier {current}\r\nhypervisorlaunchtype Aus\r\n", 0)
                .unwrap()
                .hypervisorlaunchtype,
            HypervisorLaunchType::Off
        );
        assert!(parse_bcdedit_enum("Access denied.", 0).is_err());

        let (d, cfg) = (TempDir::new("bcd_hv"), ModuleConfig::default());
        let m = hv_mock("OFF");
        m.add_response(
            "Win32_OptionalFeature",
            CmdOutput::ok(r#"{"ok":true,"enabled":"VirtualMachinePlatform"}"#),
        );
        let i = scan_live(&m, &cfg, d.path(), &Unchecked::default()).await;
        assert!(
            i.len() == 1
                && i[0].id == HYPERVISOR_LAUNCH_OFF_ID
                && !i[0].is_selected
                && i[0].requires_reboot
        );
        let fb = MockCommandRunner::new();
        fb.add_response("BcdStore", CmdOutput::failed(1, "d"));
        fb.add_response(
            "bcdedit.exe /enum",
            CmdOutput::ok("identifier {current}\r\nhypervisorlaunchtype Off\r\n"),
        );
        fb.add_response("Win32_OptionalFeature", CmdOutput::failed(1, "d"));
        fb.add_response(
            "dism.exe /Online /Get-Features",
            CmdOutput::ok(
                "Feature Name | State\r\n---|---\r\nContainers-DisposableClientVM | Enabled\r\n",
            ),
        );
        assert_eq!(
            scan_live(&fb, &cfg, d.path(), &Unchecked::default())
                .await
                .len(),
            1
        );
        let fail = MockCommandRunner::new();
        fail.add_response("BcdStore", CmdOutput::failed(1, "d"));
        fail.add_response("bcdedit.exe", CmdOutput::failed(1, "d"));
        let nc = Unchecked::default();
        assert!(
            scan_live(&fail, &cfg, d.path(), &nc).await.is_empty()
                && nc.notes() == vec![HYPERVISOR_NOT_CHECKED]
        );

        let win = Path::new(r"C:\Windows");
        let nb = ModuleConfig {
            auto_backup_registry: false,
            ..cfg
        };
        let ef = hv_mock("PROTECTED");
        ef.add_response("bcdedit.exe /export", CmdOutput::failed(1, "f"));
        assert!(
            fix(&ef, &cfg, &d.path().join("e"), win).await.is_err()
                && !ef.executed().iter().any(|c| c.contains("/set"))
        );
        let auto_json = bcd_hv_json(1);
        for (bl, dis_ok, set_ok, after, ok, set, en_rb) in [
            (
                "OFF",
                true,
                true,
                Some(auto_json.as_str()),
                true,
                true,
                false,
            ),
            ("PROTECTED", false, true, None, false, false, false),
            ("PROTECTED", true, false, None, false, true, true),
            ("PROTECTED", true, true, None, false, true, false),
        ] {
            let (mm, o) = (hv_mock(bl), |b| {
                if b {
                    CmdOutput::ok("")
                } else {
                    CmdOutput::failed(1, "d")
                }
            });
            if bl == "PROTECTED" {
                mm.add_response(BDE_DIS, o(dis_ok));
            }
            mm.add_response(SET_AUTO, o(set_ok));
            if let Some(a) = after {
                mm.add_response_after("hypervisorlaunchtype auto", "BcdStore", CmdOutput::ok(a));
            }
            mm.add_response(BDE_EN, CmdOutput::ok(""));
            let r = fix(&mm, &nb, &d.path().join("x"), win).await;
            let ex = mm.executed();
            assert_eq!(
                (
                    r.is_ok(),
                    ex.iter().any(|c| c.contains(SET_AUTO)),
                    ex.iter().any(|c| c.contains(BDE_EN))
                ),
                (ok, set, en_rb)
            );
        }
    }
}
