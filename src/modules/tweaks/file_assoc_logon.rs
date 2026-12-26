//! `.lnk` `UserChoice`, `exefile\shell\open\command`, `Winlogon\Userinit`, and dead `AppInit_DLLs` checks & repairs.

use crate::engine::issue::{Issue, RepairBenefit, RepairPhase, RiskScore, Severity};
use crate::modules::windows_rules::expand_system_root;
pub use crate::modules::windows_rules::winlogon::WINLOGON_KEY;
use crate::modules::windows_rules::winlogon::{
    WinlogonTarget, default_winlogon_userinit as shared_default_winlogon_userinit,
    is_valid_winlogon_userinit as shared_is_valid_winlogon_userinit,
};
use crate::modules::{ModuleConfig, Unchecked};
use crate::utils::registry::{self, BackupSpec, RegData, RegValue, RegView, SafeRegistry};
use crate::utils::system_info::{is_gone, on_fixed_drive};
use std::path::{Path, PathBuf};

pub const LNK_USERCHOICE_KEY: &str =
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\.lnk\UserChoice";
pub const HKLM_EXEFILE_OPEN_KEY: &str = r"HKLM\SOFTWARE\Classes\exefile\shell\open\command";
pub const HKCU_EXEFILE_OPEN_KEY: &str = r"HKCU\SOFTWARE\Classes\exefile\shell\open\command";
pub const APPINIT_KEY: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows";
pub const APPINIT_WOW64_KEY: &str =
    r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows";
pub const LNK_USERCHOICE_ID: &str = "tweak_file_assoc_lnk_userchoice";
pub const EXEFILE_OPEN_ID: &str = "tweak_file_assoc_exefile_open";
pub const WINLOGON_USERINIT_ID: &str = "tweak_winlogon_userinit";
pub const APPINIT_DLLS_ID: &str = "tweak_appinit_dlls";
pub const APPINIT_DLLS_WOW64_ID: &str = "tweak_appinit_dlls_wow64";
pub const FILE_ASSOC_LOGON_NOT_CHECKED: &str = "File associations, Winlogon Userinit, or AppInit_DLLs were not fully checked: one or more registry keys could not be read.";
const EXEFILE_DEFAULT_CMD: &str = r#""%1" %*"#;

pub(crate) fn handles_issue(issue_id: &str) -> bool {
    matches!(
        issue_id,
        LNK_USERCHOICE_ID
            | EXEFILE_OPEN_ID
            | WINLOGON_USERINIT_ID
            | APPINIT_DLLS_ID
            | APPINIT_DLLS_WOW64_ID
    )
}

async fn read_str(reg: &SafeRegistry, key: &str, name: &str) -> Result<Option<RegValue>, String> {
    reg.read_value(key, name, RegView::Default)
        .await
        .map_err(|e| e.to_string())
}

#[allow(clippy::too_many_arguments)]
fn opt_in_issue(
    id: &'static str,
    title: impl Into<String>,
    sev: Severity,
    desc: impl Into<String>,
    details: impl Into<String>,
    rec: impl Into<String>,
    steps: Vec<String>,
    reboot: bool,
    benefit: RepairBenefit,
) -> Issue {
    let mut i = super::tweak_issue(id, title, sev, RiskScore::High, desc, details, rec, steps)
        .with_requires_reboot(reboot)
        .with_repair_phase(RepairPhase::PoliciesAndServices)
        .with_benefit(benefit);
    i.is_selected = false;
    i
}

pub fn broken_lnk_userchoice(keys: Option<&[registry::RegKeyValues]>) -> Option<String> {
    let keys = keys.filter(|k| !k.is_empty())?;
    let p = registry::find(keys, LNK_USERCHOICE_KEY, "ProgId").map_or("", |v| v.data.trim());
    if p.eq_ignore_ascii_case("lnkfile") {
        None
    } else if p.is_empty() {
        Some("(empty or missing ProgId)".into())
    } else {
        Some(p.into())
    }
}

pub fn is_valid_exefile_open_command(raw: &str) -> bool {
    let mut parts = raw.split_whitespace();
    parts.next() == Some(r#""%1""#) && parts.next() == Some("%*") && parts.next().is_none()
}

/// Distinguishes localized `(value not set)` placeholders from an explicit empty `""` hijack.
fn looks_like_unset_default(raw: &str) -> bool {
    let t = raw.trim();
    t.starts_with('(') && t.ends_with(')') && !t.contains(['\\', '%', '"'])
}

struct ExefileState {
    hklm_exists: bool,
    hklm_val: Option<String>,
    hklm_bad: bool,
    hkcu_bad: bool,
    hkcu_val: Option<String>,
}

async fn read_exefile_state(reg: &SafeRegistry) -> Result<ExefileState, String> {
    let (hklm_exists, hklm_val, hklm_bad) = match reg
        .read_default_value_state(HKLM_EXEFILE_OPEN_KEY, RegView::Default)
        .await
        .map_err(|e| e.to_string())?
    {
        None => (false, None, true),
        Some(None) => (true, None, true),
        Some(Some(v)) => {
            let bad = !is_valid_exefile_open_command(&v.data);
            (true, Some(v.data), bad)
        }
    };
    let (hkcu_bad, hkcu_val) = match reg
        .read_default_value_state(HKCU_EXEFILE_OPEN_KEY, RegView::Default)
        .await
        .map_err(|e| e.to_string())?
    {
        None | Some(None) => (false, None),
        Some(Some(v)) => {
            let bad = !looks_like_unset_default(&v.data) && !is_valid_exefile_open_command(&v.data);
            (bad, Some(v.data))
        }
    };
    Ok(ExefileState {
        hklm_exists,
        hklm_val,
        hklm_bad,
        hkcu_bad,
        hkcu_val,
    })
}

pub fn default_winlogon_userinit(windows_root: &Path) -> String {
    shared_default_winlogon_userinit(WinlogonTarget::Online { windows_root })
}

pub fn is_valid_winlogon_userinit(raw: &str, windows_root: &Path) -> bool {
    shared_is_valid_winlogon_userinit(raw, WinlogonTarget::Online { windows_root })
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AppInitPartition {
    pub kept_raw: Vec<String>,
    pub dead: Vec<(String, PathBuf)>,
}

fn tokenize_appinit(raw: &str, win: &Path, drive_type: &dyn Fn(char) -> u32) -> Vec<String> {
    let (mut segs, mut start, mut q) = (Vec::new(), 0, false);
    for (i, ch) in raw.char_indices() {
        if ch == '"' {
            q = !q;
        } else if ch == ',' && !q {
            segs.push(&raw[start..i]);
            start = i + 1;
        }
    }
    segs.push(&raw[start..]);
    let mut out = Vec::new();
    for seg in segs.into_iter().map(str::trim).filter(|s| !s.is_empty()) {
        if !seg.contains('"') && seg.contains(char::is_whitespace) {
            let exp = expand_system_root(seg, win);
            let low = exp.to_ascii_lowercase();
            let second_drive = exp.char_indices().skip(2).any(|(i, c)| {
                c == ':'
                    && i > 0
                    && exp.as_bytes()[i - 1].is_ascii_alphabetic()
                    && exp.as_bytes().get(i + 1) == Some(&b'\\')
                    && exp[..i - 1].ends_with(char::is_whitespace)
            });
            let single_dll =
                low.ends_with(".dll") && low.match_indices(".dll").count() == 1 && !second_drive;
            let wp = Path::new(&exp);
            if single_dll
                || (!exp.contains('%')
                    && wp.is_absolute()
                    && on_fixed_drive(wp, drive_type)
                    && !is_gone(wp))
            {
                out.push(seg.to_string());
                continue;
            }
        }
        let (mut cur, mut iq) = (String::new(), false);
        for ch in seg.chars() {
            if ch == '"' {
                iq = !iq;
                cur.push(ch);
            } else if ch.is_whitespace() && !iq {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            } else {
                cur.push(ch);
            }
        }
        if !cur.is_empty() {
            out.push(cur);
        }
    }
    out
}

/// Flags only confirmed-missing absolute fixed-drive entries; leaves network/removable/env-var/bare names untouched.
pub fn partition_appinit_entries(
    raw: &str,
    win: &Path,
    drive_type: &dyn Fn(char) -> u32,
) -> AppInitPartition {
    let mut res = AppInitPartition::default();
    for tok in tokenize_appinit(raw, win, drive_type) {
        let u = tok.trim().trim_matches('"').trim();
        if u.is_empty() {
            continue;
        }
        let exp = expand_system_root(u, win);
        let p = PathBuf::from(&exp);
        if !exp.contains('%') && p.is_absolute() && on_fixed_drive(&p, drive_type) && is_gone(&p) {
            res.dead.push((tok, p));
        } else {
            res.kept_raw.push(tok);
        }
    }
    res
}

fn bak_suffix(on: bool) -> &'static str {
    if on {
        " A registry backup was taken first."
    } else {
        ""
    }
}

pub(crate) async fn scan(
    reg: &SafeRegistry,
    cfg: &ModuleConfig,
    win: &Path,
    drive_type: &(dyn Fn(char) -> u32 + Sync),
    not_checked: &Unchecked,
) -> Vec<Issue> {
    let (mut issues, mut err) = (Vec::new(), false);
    match reg
        .query_key(LNK_USERCHOICE_KEY, RegView::Default, false)
        .await
    {
        Ok(k) => {
            if let Some(pid) = broken_lnk_userchoice(k.as_deref()) {
                let mut steps = Vec::new();
                if cfg.auto_backup_registry {
                    steps.push(format!(
                        "Back up {LNK_USERCHOICE_KEY} to the registry backups"
                    ));
                }
                steps.extend([
                    format!(r#"reg delete "{LNK_USERCHOICE_KEY}" /f"#),
                    "Read the .lnk UserChoice key back and confirm it is gone".into(),
                ]);
                issues.push(opt_in_issue(
                    LNK_USERCHOICE_ID,
                    "Shortcut (.lnk) file association is overridden by UserChoice",
                    Severity::Critical,
                    format!("A per-user UserChoice override redirects .lnk shortcuts to '{pid}'."),
                    format!("{LNK_USERCHOICE_KEY}\\ProgId = {pid}"),
                    "Back up and delete the .lnk UserChoice override key",
                    steps,
                    false,
                    RepairBenefit::WindowsParts,
                ));
            }
        }
        Err(_) => err = true,
    }
    match read_exefile_state(reg).await {
        Ok(st) if st.hklm_bad || st.hkcu_bad => {
            let (mut det, mut steps) = (Vec::new(), Vec::new());
            if st.hklm_bad {
                det.push(format!(
                    "{HKLM_EXEFILE_OPEN_KEY}\\(Default) = {}",
                    st.hklm_val.as_deref().unwrap_or("(missing)")
                ));
                if cfg.auto_backup_registry && st.hklm_exists {
                    steps.push(format!(
                        "Back up {HKLM_EXEFILE_OPEN_KEY} to the registry backups"
                    ));
                }
                steps.push(format!(
                    r#"reg add "{HKLM_EXEFILE_OPEN_KEY}" /ve /t REG_SZ /d "\"%1\" %*" /f"#
                ));
            }
            if st.hkcu_bad {
                det.push(format!(
                    "{HKCU_EXEFILE_OPEN_KEY}\\(Default) = {}",
                    st.hkcu_val.as_deref().unwrap_or("(override)")
                ));
                if cfg.auto_backup_registry {
                    steps.push(format!(
                        "Back up {HKCU_EXEFILE_OPEN_KEY} to the registry backups"
                    ));
                }
                steps.push(format!(r#"reg delete "{HKCU_EXEFILE_OPEN_KEY}" /f"#));
            }
            steps.push(format!(
                "Read exefile\\shell\\open\\command back and confirm it is {EXEFILE_DEFAULT_CMD}"
            ));
            issues.push(opt_in_issue(EXEFILE_OPEN_ID, "Executable (.exe) open command association is broken", Severity::Critical, format!("exefile\\shell\\open\\command does not match Windows' default {EXEFILE_DEFAULT_CMD}."), det.join("\n"), format!("Back up the key and restore exefile\\shell\\open\\command to {EXEFILE_DEFAULT_CMD}"), steps, false, RepairBenefit::WindowsParts));
        }
        Ok(_) => {}
        Err(_) => err = true,
    }
    match read_str(reg, WINLOGON_KEY, "Userinit").await {
        Ok(val)
            if val
                .as_ref()
                .is_none_or(|v| !is_valid_winlogon_userinit(&v.data, win)) =>
        {
            let def = default_winlogon_userinit(win);
            let shown = match val.as_ref().map(|v| v.data.trim()) {
                Some(s) if !s.is_empty() => format!("'{s}'"),
                Some(_) => "(empty)".into(),
                None => "(missing)".into(),
            };
            let mut steps = Vec::new();
            if cfg.auto_backup_registry && val.is_some() {
                steps.push(format!(
                    "Back up Userinit of {WINLOGON_KEY} to the registry backups"
                ));
            }
            steps.extend([
                format!(r#"reg add "{WINLOGON_KEY}" /v Userinit /t REG_SZ /d "{def}" /f"#),
                "Read Winlogon\\Userinit back and confirm it includes userinit.exe".into(),
                "Restart Windows".into(),
            ]);
            issues.push(opt_in_issue(WINLOGON_USERINIT_ID, "Windows logon initializer (Winlogon\\Userinit) is missing userinit.exe", Severity::Critical, format!("Winlogon\\Userinit is {shown} and does not reference userinit.exe, causing sign-in loops."), format!("{WINLOGON_KEY}\\Userinit = {shown}\nExpected default: {def}"), format!("Back up and restore Winlogon\\Userinit to {def}, then restart Windows"), steps, true, RepairBenefit::WindowsParts));
        }
        Ok(_) => {}
        Err(_) => err = true,
    }
    for (id, key, label) in [
        (APPINIT_DLLS_ID, APPINIT_KEY, "native"),
        (APPINIT_DLLS_WOW64_ID, APPINIT_WOW64_KEY, "WOW6432Node"),
    ] {
        match read_str(reg, key, "AppInit_DLLs").await {
            Ok(Some(v)) if !v.data.trim().is_empty() => {
                let part = partition_appinit_entries(&v.data, win, drive_type);
                if !part.dead.is_empty() {
                    let dead_s = part
                        .dead
                        .iter()
                        .map(|(_, p)| p.display().to_string())
                        .collect::<Vec<_>>()
                        .join(", ");
                    let mut steps = Vec::new();
                    if cfg.auto_backup_registry {
                        steps.push(format!(
                            "Back up AppInit_DLLs of {key} to the registry backups"
                        ));
                    }
                    steps.extend([
                        format!(
                            r#"reg add "{key}" /v AppInit_DLLs /t REG_SZ /d "{}" /f"#,
                            part.kept_raw.join(",")
                        ),
                        "Read AppInit_DLLs back and confirm dead entries are removed".into(),
                        "Restart Windows".into(),
                    ]);
                    issues.push(opt_in_issue(id, format!("Dead AppInit_DLLs entry ({label}) references {} missing DLL(s)", part.dead.len()), Severity::Warning, format!("AppInit_DLLs under {label} Windows loads {} missing fixed-drive DLL(s).", part.dead.len()), format!("{key}\\AppInit_DLLs\nMissing fixed-drive DLL(s): {dead_s}"), "Back up AppInit_DLLs, remove only the missing fixed-drive entries, and restart Windows", steps, true, RepairBenefit::Leftovers));
                }
            }
            Ok(_) => {}
            Err(_) => err = true,
        }
    }
    if err {
        not_checked.push(FILE_ASSOC_LOGON_NOT_CHECKED);
    }
    issues
}

pub(crate) async fn fix(
    id: &str,
    reg: &SafeRegistry,
    cfg: &ModuleConfig,
    win: &Path,
    drive_type: &(dyn Fn(char) -> u32 + Sync),
) -> Result<String, String> {
    match id {
        LNK_USERCHOICE_ID => {
            if broken_lnk_userchoice(
                reg.query_key(LNK_USERCHOICE_KEY, RegView::Default, false)
                    .await
                    .map_err(|e| e.to_string())?
                    .as_deref(),
            )
            .is_none()
            {
                return Ok(
                    "The .lnk UserChoice override is no longer present - nothing to change.".into(),
                );
            }
            reg.delete_key_verified(
                LNK_USERCHOICE_KEY,
                RegView::Default,
                Some(BackupSpec::key(
                    LNK_USERCHOICE_KEY,
                    RegView::Default,
                    "Before removing broken .lnk UserChoice override",
                )),
            )
            .await
            .map_err(|e| e.to_string())?;
            Ok(format!(
                "Removed the broken .lnk UserChoice override.{}",
                bak_suffix(cfg.auto_backup_registry)
            ))
        }
        EXEFILE_OPEN_ID => {
            let b = read_exefile_state(reg).await?;
            if !b.hklm_bad && !b.hkcu_bad {
                return Ok(format!(
                    "exefile\\shell\\open\\command is already {EXEFILE_DEFAULT_CMD} - nothing to change."
                ));
            }
            let mut baks = Vec::new();
            if b.hklm_bad && b.hklm_exists {
                baks.push(BackupSpec::key(
                    HKLM_EXEFILE_OPEN_KEY,
                    RegView::Default,
                    "Before restoring HKLM exefile\\shell\\open\\command",
                ));
            }
            if b.hkcu_bad {
                baks.push(BackupSpec::key(
                    HKCU_EXEFILE_OPEN_KEY,
                    RegView::Default,
                    "Before removing broken HKCU exefile\\shell\\open\\command override",
                ));
            }
            let no_bak = reg.clone().with_auto_backup(false);
            reg.run_with_backups(&baks, || async {
                if b.hklm_bad {
                    no_bak
                        .set_default_value_verified(
                            HKLM_EXEFILE_OPEN_KEY,
                            &RegData::Sz(EXEFILE_DEFAULT_CMD.into()),
                            RegView::Default,
                            None,
                        )
                        .await
                        .map_err(|e| crate::utils::error::OpError::from_message(e.to_string()))?;
                }
                if b.hkcu_bad {
                    no_bak
                        .delete_key_verified(HKCU_EXEFILE_OPEN_KEY, RegView::Default, None)
                        .await
                        .map_err(|e| crate::utils::error::OpError::from_message(e.to_string()))?;
                }
                Ok(())
            })
            .await
            .map_err(|e| e.to_string())?;
            let a = read_exefile_state(reg).await?;
            if a.hklm_bad || a.hkcu_bad {
                return Err("exefile\\shell\\open\\command was updated but verification still shows a broken handler.".into());
            }
            Ok(format!(
                "Restored exefile\\shell\\open\\command to {EXEFILE_DEFAULT_CMD}.{}",
                bak_suffix(cfg.auto_backup_registry)
            ))
        }
        WINLOGON_USERINIT_ID => {
            let cur = read_str(reg, WINLOGON_KEY, "Userinit").await?;
            if cur
                .as_ref()
                .is_some_and(|v| is_valid_winlogon_userinit(&v.data, win))
            {
                return Ok(
                    "Winlogon\\Userinit already references userinit.exe - nothing to change."
                        .into(),
                );
            }
            let def = default_winlogon_userinit(win);
            let bak = cur.as_ref().map(|_| {
                BackupSpec::value(
                    WINLOGON_KEY,
                    "Userinit",
                    RegView::Default,
                    "Before restoring Winlogon\\Userinit to userinit.exe",
                )
            });
            reg.set_value_verified(
                WINLOGON_KEY,
                "Userinit",
                &RegData::Sz(def.clone()),
                RegView::Default,
                bak,
            )
            .await
            .map_err(|e| e.to_string())?;
            Ok(format!(
                "Restored Winlogon\\Userinit to {def}. Restart Windows for the change to take effect.{}",
                bak_suffix(cfg.auto_backup_registry && cur.is_some())
            ))
        }
        APPINIT_DLLS_ID | APPINIT_DLLS_WOW64_ID => {
            let key = if id == APPINIT_DLLS_ID {
                APPINIT_KEY
            } else {
                APPINIT_WOW64_KEY
            };
            let Some(cur) = read_str(reg, key, "AppInit_DLLs").await? else {
                return Ok(format!(
                    "{key}\\AppInit_DLLs is not set - nothing to change."
                ));
            };
            let part = partition_appinit_entries(&cur.data, win, drive_type);
            if part.dead.is_empty() {
                return Ok(format!(
                    "No dead fixed-drive AppInit_DLLs entries remain under {key}."
                ));
            }
            reg.set_value_verified(
                key,
                "AppInit_DLLs",
                &RegData::Sz(part.kept_raw.join(",")),
                RegView::Default,
                Some(BackupSpec::value(
                    key,
                    "AppInit_DLLs",
                    RegView::Default,
                    format!("Before removing dead AppInit_DLLs entries from {key}"),
                )),
            )
            .await
            .map_err(|e| e.to_string())?;
            Ok(format!(
                "Removed {} dead AppInit_DLLs entry/entries from {key}. Restart Windows.{}",
                part.dead.len(),
                bak_suffix(cfg.auto_backup_registry)
            ))
        }
        other => Err(format!("Unknown file_assoc_logon issue id: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safety::reg_backup::RegBackupManager;
    use crate::utils::decode::{CodePage, decode_output_in};
    use crate::utils::registry::InMemoryRegistryStore;
    use crate::utils::system_info::DRIVE_FIXED;
    use crate::utils::test_tmp::TempDir;

    const REAL_EXE: &[u8] =
        include_bytes!("../../../tests/fixtures/console/reg_query_exefile_open_command.bin");
    const REAL_UNSET_DE: &[u8] =
        include_bytes!("../../../tests/fixtures/console/reg_query_exefile_open_unset_de.bin");
    const REAL_UI: &[u8] =
        include_bytes!("../../../tests/fixtures/console/reg_query_winlogon_userinit.bin");

    fn reg(s: &InMemoryRegistryStore, bak: bool, d: Option<&Path>) -> SafeRegistry {
        super::super::test_reg(s, bak, d)
    }

    #[tokio::test]
    async fn validators_scan_fix_and_guards() {
        assert!(
            is_valid_exefile_open_command(r#""%1" %*"#)
                && !is_valid_exefile_open_command(r#"notepad.exe "%1""#)
        );
        let de =
            registry::parse_reg_query(&decode_output_in(REAL_UNSET_DE, CodePage::of("reg.exe")))[0]
                .values[0]
                .data
                .clone();
        assert!(looks_like_unset_default(&de) && !looks_like_unset_default(""));

        let (dir, win, cfg) = (
            TempDir::new("fa"),
            PathBuf::from(r"C:\Windows"),
            ModuleConfig::default(),
        );
        let good = dir.write_file("legit.dll", b"MZ");
        let miss = dir.join("removed.dll");
        let part = partition_appinit_entries(
            &format!(
                r#""{}", {}, Z:\Net\h.dll, bare.dll, %X%\h.dll"#,
                good.display(),
                miss.display()
            ),
            &win,
            &|c| if c == 'Z' { 4 } else { DRIVE_FIXED },
        );
        assert_eq!(
            (
                part.dead.len(),
                part.kept_raw.len(),
                part.dead[0].1.as_path()
            ),
            (1, 4, miss.as_path())
        );

        let ok = InMemoryRegistryStore::new();
        ok.load_reg_query(
            &decode_output_in(REAL_EXE, CodePage::of("reg.exe")),
            RegView::Default,
        );
        ok.load_reg_query(
            &decode_output_in(REAL_UI, CodePage::of("reg.exe")),
            RegView::Default,
        );
        assert!(
            scan(
                &reg(&ok, false, None),
                &cfg,
                &win,
                &|_| DRIVE_FIXED,
                &Unchecked::default()
            )
            .await
            .is_empty()
        );

        let s = InMemoryRegistryStore::new();
        s.insert_sz(LNK_USERCHOICE_KEY, "ProgId", "txtfile");
        s.insert_default(
            HKLM_EXEFILE_OPEN_KEY,
            RegData::Sz(r#"bad.exe "%1""#.into()),
            RegView::Default,
        );
        s.insert_sz(WINLOGON_KEY, "Userinit", "");
        s.insert_value(
            APPINIT_KEY,
            "AppInit_DLLs",
            RegData::Sz(miss.display().to_string()),
            RegView::Wow64_64,
        );
        s.insert_value(
            APPINIT_WOW64_KEY,
            "AppInit_DLLs",
            RegData::Sz(miss.display().to_string()),
            RegView::Wow64_32,
        );
        let issues = scan(
            &reg(&s, false, None),
            &cfg,
            &win,
            &|_| DRIVE_FIXED,
            &Unchecked::default(),
        )
        .await;
        assert!(
            issues.len() == 5
                && issues.iter().all(|i| i.risk_score == RiskScore::High
                    && !i.is_selected
                    && handles_issue(&i.id))
        );
        for id in [
            LNK_USERCHOICE_ID,
            EXEFILE_OPEN_ID,
            WINLOGON_USERINIT_ID,
            APPINIT_DLLS_ID,
        ] {
            let bak = dir.path().join(id);
            fix(id, &reg(&s, true, Some(&bak)), &cfg, &win, &|_| DRIVE_FIXED)
                .await
                .unwrap();
            assert_eq!(RegBackupManager::with_dir(bak).list_backups().len(), 1);
        }
        ok.insert_default(
            HKCU_EXEFILE_OPEN_KEY,
            RegData::Sz(String::new()),
            RegView::Default,
        );
        fix(
            EXEFILE_OPEN_ID,
            &reg(&ok, true, Some(&dir.path().join("hkcu"))),
            &cfg,
            &win,
            &|_| DRIVE_FIXED,
        )
        .await
        .unwrap();
        assert!(!ok.key_exists_sync(HKCU_EXEFILE_OPEN_KEY, RegView::Default));
        let denied = InMemoryRegistryStore::new();
        denied.fail_reads_matching("", "ERROR: Access is denied.");
        let nc = Unchecked::default();
        assert!(
            scan(
                &reg(&denied, false, None),
                &cfg,
                &win,
                &|_| DRIVE_FIXED,
                &nc
            )
            .await
            .is_empty()
                && nc.notes() == vec![FILE_ASSOC_LOGON_NOT_CHECKED]
        );
        let stale = InMemoryRegistryStore::new();
        stale.insert_sz(WINLOGON_KEY, "Userinit", r"C:\Bad.exe,");
        stale.make_write_sticky(WINLOGON_KEY, Some("Userinit"), RegView::Default);
        assert!(
            fix(
                WINLOGON_USERINIT_ID,
                &reg(&stale, false, None),
                &cfg,
                &win,
                &|_| DRIVE_FIXED
            )
            .await
            .is_err()
        );
    }
}
