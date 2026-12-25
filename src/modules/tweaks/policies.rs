//! Online policy benefit mapping and `[MS-GPREG]` `Registry.pol` parser.

use super::defender::{
    self, DEFENDER_OFF, DEFENDER_POLICY_KEY, POLICY_REFRESH_ARGS, defender_policy_hit,
    parse_entra_joined,
};
use crate::engine::issue::{Issue, RepairBenefit, RiskScore, Severity};
#[cfg(test)]
pub(super) use crate::modules::windows_rules::policies::{DO_NOT_CONNECT, WU_AU_POLICY_KEY};
use crate::modules::windows_rules::policies::{POLICY_DISABLE_REGEDIT_ID, POLICY_REG_RULES};
pub use crate::modules::windows_rules::policies::{
    PolicyHit, WU_CHECK_HIDDEN, policy_rule_by_id, store_policies_apply,
    wu_and_store_policy_hits as policy_hits,
};
pub(super) use crate::modules::windows_rules::policies::{STORE_POLICY_KEY, is_on};
use crate::modules::windows_rules::{
    RuleTarget, evaluate_reg_rule, evaluate_reg_rules, fix_reg_rule,
};
use crate::modules::{ModuleConfig, ModuleProgress, Unchecked, send_progress};
use crate::utils::cmd::CommandRunner;
use crate::utils::registry::WU_POLICY_KEY;
use crate::utils::registry::{
    BackupSpec, DeleteValueOp, RegKeyValues, RegView, RegistryError, SafeRegistry,
};
use std::path::Path;
use std::time::Duration;
use tokio::sync::mpsc::Sender;

pub(super) const POLICIES_NOT_CHECKED: &str =
    "Windows Update, Store and Defender policies were not checked: they could not be read.";
pub(super) const MEMBERSHIP_NOT_KNOWN: &str = "Windows Update, Store and Defender policies were not checked: Windows did not say whether this PC belongs to an organisation.";
pub(super) const DEFENDER_POLICY_NOT_CHECKED: &str = "A policy that switches Defender off was not judged: neither Defender nor Windows Security answered.";

pub(super) const CURRENT_VERSION_KEY: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion";

async fn query_key_or_empty(
    safe: &SafeRegistry,
    key: &str,
    recursive: bool,
) -> Result<Vec<RegKeyValues>, String> {
    Ok(safe
        .query_key(key, RegView::Default, recursive)
        .await
        .map_err(|e| e.to_string())?
        .unwrap_or_default())
}

async fn query_compound_hits(safe: &SafeRegistry) -> Result<Vec<PolicyHit>, String> {
    let wu = query_key_or_empty(safe, WU_POLICY_KEY, true).await?;
    let store = query_key_or_empty(safe, STORE_POLICY_KEY, false).await?;
    let def = query_key_or_empty(safe, DEFENDER_POLICY_KEY, true).await?;
    let edition = if store.is_empty() {
        None
    } else {
        safe.read_value(CURRENT_VERSION_KEY, "EditionID", RegView::Default)
            .await
            .ok()
            .flatten()
            .map(|v| v.data)
    };
    let mut hits: Vec<_> = policy_hits(&wu, &store, edition.as_deref())
        .into_iter()
        .filter(|h| matches!(h.id, "tweak_policy_wsus" | "tweak_policy_store_off"))
        .collect();
    hits.extend(defender_policy_hit(&def));
    Ok(hits)
}

async fn guard_local_gpo(
    values: &[(&str, &str)],
    local_pol: &Path,
    user_pol: &Path,
) -> Result<(), String> {
    let has_hive = |k: &str, s: &str, l: &str| {
        let u = k.to_ascii_uppercase();
        u.starts_with(s) || u.starts_with(l)
    };
    let mp = values
        .iter()
        .any(|(k, _)| has_hive(k, r"HKLM\", r"HKEY_LOCAL_MACHINE\"))
        .then(|| local_pol.to_path_buf());
    let up = values
        .iter()
        .any(|(k, _)| has_hive(k, r"HKCU\", r"HKEY_CURRENT_USER\"))
        .then(|| user_pol.to_path_buf());
    let (mb, ub) = tokio::task::spawn_blocking(move || {
        (
            mp.and_then(|p| std::fs::read(p).ok()),
            up.and_then(|p| std::fs::read(p).ok()),
        )
    })
    .await
    .ok()
    .unwrap_or((None, None));
    if let Some(name) = values.iter().find_map(|&(k, n)| {
        let hit = (has_hive(k, r"HKLM\", r"HKEY_LOCAL_MACHINE\")
            && mb.as_deref().is_some_and(|b| is_value_set_in_preg(b, k, n)))
            || (has_hive(k, r"HKCU\", r"HKEY_CURRENT_USER\")
                && ub.as_deref().is_some_and(|b| is_value_set_in_preg(b, k, n)));
        hit.then_some(n)
    }) {
        return Err(format!(
            "'{name}' is set in the local Group Policy; change it in gpedit.msc instead."
        ));
    }
    Ok(())
}

fn policy_issue(hit: PolicyHit, av_unknown: bool, cfg: &ModuleConfig) -> Issue {
    let evidence = hit
        .values
        .iter()
        .map(|(k, n)| format!("{k}\\{n}"))
        .collect::<Vec<_>>()
        .join("\n");
    let (severity, desc) = if av_unknown {
        (
            Severity::Warning,
            "A policy switches Microsoft Defender's protection off. Windows Security did not answer, so whether another antivirus protects this PC is not known.",
        )
    } else {
        (hit.severity, hit.description)
    };
    let mut steps = Vec::new();
    if cfg.auto_backup_registry {
        let mut keys: Vec<_> = hit.values.iter().map(|(k, _)| *k).collect();
        keys.sort_unstable();
        keys.dedup();
        steps.extend(
            keys.into_iter()
                .map(|k| format!("Back up {k} to the registry backups")),
        );
    }
    steps.extend(hit.values.iter().map(|(k, n)| {
        if hit.id == POLICY_DISABLE_REGEDIT_ID {
            format!("Delete {k}\\{n} via the Windows Registry API (bypasses reg.exe lock)")
        } else {
            format!("reg delete \"{k}\" /v {n} /f")
        }
    }));
    if hit.id == DEFENDER_OFF {
        steps.extend([
            format!("gpupdate {}", POLICY_REFRESH_ARGS.join(" ")),
            "Check that Defender's real-time protection is on".into(),
        ]);
    }
    let mut i = super::tweak_issue(
        hit.id,
        hit.title,
        severity,
        RiskScore::Medium,
        format!("{desc} If this PC belongs to an organisation, ask its IT before changing it."),
        evidence,
        if cfg.auto_backup_registry {
            "Remove the policy values after a registry backup"
        } else {
            "Remove the policy values"
        },
        steps,
    );
    if let Some(b) = policy_benefit(hit.id) {
        i = i.with_benefit(b);
    }
    i.is_selected = false;
    i
}

pub(super) async fn scan(
    runner: &dyn CommandRunner,
    safe: &SafeRegistry,
    cfg: &ModuleConfig,
    not_checked: &Unchecked,
    tx: &Option<Sender<ModuleProgress>>,
) -> Vec<Issue> {
    send_progress(
        tx,
        super::MODULE_ID,
        50,
        "Checking Windows Update and Store policies...",
        None,
    )
    .await;
    let membership = match runner
        .query_powershell(
            "(Get-CimInstance -ClassName Win32_ComputerSystem).PartOfDomain",
            Duration::from_secs(10),
        )
        .await
    {
        Ok(o) => match o.stdout.trim() {
            "True" => Some(true),
            "False" => Some(false),
            _ => None,
        },
        Err(_) => None,
    };
    let entra = if membership == Some(false) {
        match runner
            .run("dsregcmd.exe", &["/status"], Duration::from_secs(15))
            .await
        {
            Ok(o) if o.success => parse_entra_joined(&o.stdout),
            _ => None,
        }
    } else {
        None
    };
    if membership != Some(false) || entra != Some(false) {
        if membership.is_none() || (membership == Some(false) && entra.is_none()) {
            not_checked.push(MEMBERSHIP_NOT_KNOWN);
        }
        return vec![];
    }
    let (rule_matches, rule_errors) =
        evaluate_reg_rules(&RuleTarget::Online(safe), POLICY_REG_RULES).await;
    let mut has_err = !rule_errors.is_empty();
    let compound = query_compound_hits(safe).await.unwrap_or_else(|_| {
        has_err = true;
        vec![]
    });
    let mut issues: Vec<_> = rule_matches
        .into_iter()
        .map(|h| h.to_issue(super::MODULE_ID, cfg.auto_backup_registry))
        .collect();
    for hit in compound {
        let mut av_unknown = false;
        if hit.id == DEFENDER_OFF {
            match defender::defender_status(runner).await {
                Some(s) if s.realtime_failed && s.antivirus_failed => {
                    not_checked.push(DEFENDER_POLICY_NOT_CHECKED);
                    continue;
                }
                Some(s) if !s.realtime_on && s.other_antivirus.is_empty() => {
                    av_unknown = s.antivirus_failed
                }
                Some(_) => continue,
                None => {
                    not_checked.push(DEFENDER_POLICY_NOT_CHECKED);
                    continue;
                }
            }
        }
        issues.push(policy_issue(hit, av_unknown, cfg));
    }
    if has_err {
        not_checked.push(POLICIES_NOT_CHECKED);
    }
    issues
}

pub(super) async fn fix(
    issue_id: &str,
    runner: &dyn CommandRunner,
    safe: &SafeRegistry,
    cfg: &ModuleConfig,
    local_pol: &Path,
    user_pol: &Path,
    defender_wait: Duration,
) -> Result<String, String> {
    if let Some(rule) = policy_rule_by_id(issue_id) {
        let target = RuleTarget::Online(safe);
        let hit = evaluate_reg_rule(&target, rule)
            .await?
            .ok_or("The policy is no longer set - nothing to change.")?;
        let vals: Vec<_> = hit
            .matched
            .iter()
            .map(|m| (m.2.as_str(), m.0.value))
            .collect();
        guard_local_gpo(&vals, local_pol, user_pol).await?;
        let removed = fix_reg_rule(
            &target,
            rule,
            &format!("Before removing the policy behind '{}'", rule.title),
        )
        .await?;
        return Ok(format!(
            "Removed {} policy value(s): {}.{}",
            removed.len(),
            removed.join(", "),
            super::backup_note(safe.auto_backup(), " A registry backup was taken first.")
        ));
    }
    let hit = query_compound_hits(safe)
        .await?
        .into_iter()
        .find(|h| h.id == issue_id)
        .ok_or("The policy is no longer set - nothing to change.")?;
    guard_local_gpo(&hit.values, local_pol, user_pol).await?;
    let mut keys: Vec<_> = hit.values.iter().map(|(k, _)| *k).collect();
    keys.sort_unstable();
    keys.dedup();
    let backups: Vec<_> = keys
        .into_iter()
        .map(|k| {
            BackupSpec::key(
                k,
                RegView::Default,
                format!("Before removing the policy behind '{}'", hit.title),
            )
        })
        .collect();
    let ops: Vec<_> = hit
        .values
        .iter()
        .map(|(k, n)| DeleteValueOp::new(*k, *n, RegView::Default))
        .collect();
    safe.delete_values_verified(&ops, &backups)
        .await
        .map_err(|e| match e {
            RegistryError::StillPresent { .. } => {
                "The values were deleted but the policy is still in effect.".into()
            }
            other => other.to_string(),
        })?;
    if query_compound_hits(safe)
        .await?
        .iter()
        .any(|s| s.id == issue_id)
    {
        return Err("The values were deleted but the policy is still in effect.".into());
    }
    let names = hit
        .values
        .iter()
        .map(|(_, n)| *n)
        .collect::<Vec<_>>()
        .join(", ");
    if issue_id == DEFENDER_OFF && !defender::defender_came_on(runner, defender_wait).await {
        return Err(format!(
            "Removed {names}, but Defender's real-time protection is still off."
        ));
    }
    Ok(format!(
        "Removed {} policy value(s): {names}.{}",
        hit.values.len(),
        super::backup_note(
            cfg.auto_backup_registry,
            " A registry backup was taken first."
        )
    ))
}

pub(super) fn policy_benefit(issue_id: &str) -> Option<RepairBenefit> {
    policy_rule_by_id(issue_id)
        .map(|r| r.benefit)
        .unwrap_or(match issue_id {
            "tweak_policy_wsus" => Some(RepairBenefit::Updates),
            "tweak_policy_store_off" | DEFENDER_OFF => Some(RepairBenefit::WindowsParts),
            _ => None,
        })
}

const PREG_HEADER: &[u8; 8] = b"PReg\x01\x00\x00\x00";
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_DWORD: u32 = 4;
const REG_DWORD_BIG_ENDIAN: u32 = 5;
const REG_QWORD: u32 = 11;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PRegEntry {
    pub(super) key: String,
    pub(super) value: String,
    pub(super) reg_type: u32,
    pub(super) data: Vec<u8>,
}

fn read_u16_le(bytes: &[u8], pos: &mut usize) -> Option<u16> {
    let v = u16::from_le_bytes(bytes.get(*pos..*pos + 2)?.try_into().ok()?);
    *pos += 2;
    Some(v)
}
fn read_u32_le(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    let v = u32::from_le_bytes(bytes.get(*pos..*pos + 4)?.try_into().ok()?);
    *pos += 4;
    Some(v)
}
fn read_utf16le_z(bytes: &[u8], pos: &mut usize) -> Option<String> {
    let mut u = Vec::new();
    while let Some(c) = read_u16_le(bytes, pos) {
        if c == 0 {
            return Some(String::from_utf16_lossy(&u));
        }
        u.push(c);
    }
    None
}
fn decode_utf16le_lossy(data: &[u8]) -> String {
    let u: Vec<u16> = data
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&p| u16::from_le_bytes(p))
        .collect();
    String::from_utf16_lossy(&u).trim_end_matches('\0').into()
}

/// Stops safely on invalid header or truncated record.
pub(super) fn parse_preg(bytes: &[u8]) -> Vec<PRegEntry> {
    if bytes.get(..8) != Some(PREG_HEADER.as_slice()) {
        return Vec::new();
    }
    let (mut pos, mut entries) = (8usize, Vec::new());
    let expect = |p: &mut usize, ch: u8| read_u16_le(bytes, p) == Some(ch as u16);
    while pos < bytes.len() && expect(&mut pos, b'[') {
        let (Some(key), true, Some(value), true, Some(reg_type), true, Some(size), true) = (
            read_utf16le_z(bytes, &mut pos),
            expect(&mut pos, b';'),
            read_utf16le_z(bytes, &mut pos),
            expect(&mut pos, b';'),
            read_u32_le(bytes, &mut pos),
            expect(&mut pos, b';'),
            read_u32_le(bytes, &mut pos),
            expect(&mut pos, b';'),
        ) else {
            break;
        };
        let Some(data) = pos
            .checked_add(size as usize)
            .and_then(|end| bytes.get(pos..end).inspect(|_| pos = end))
        else {
            break;
        };
        if !expect(&mut pos, b']') {
            break;
        }
        entries.push(PRegEntry {
            key,
            value,
            reg_type,
            data: data.to_vec(),
        });
    }
    entries
}

fn strip_hive_prefix(key: &str) -> &str {
    [
        r"HKLM\",
        r"HKEY_LOCAL_MACHINE\",
        r"HKCU\",
        r"HKEY_CURRENT_USER\",
    ]
    .into_iter()
    .find_map(|p| {
        key.get(..p.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(p))
            .then(|| &key[p.len()..])
    })
    .unwrap_or(key)
}

/// Whether `full_key\value_name` is actively set (non-zero/non-empty) after applying `**del*` ops.
pub(super) fn is_value_set_in_preg(bytes: &[u8], full_key: &str, value_name: &str) -> bool {
    let subkey = strip_hive_prefix(full_key);
    let mut active = false;
    for e in parse_preg(bytes) {
        if !e.key.eq_ignore_ascii_case(subkey) {
            continue;
        }
        if e.value.eq_ignore_ascii_case("**delvals.")
            || (e
                .value
                .get(..6)
                .is_some_and(|p| p.eq_ignore_ascii_case("**del."))
                && e.value[6..].eq_ignore_ascii_case(value_name))
        {
            active = false;
        } else if e.value.eq_ignore_ascii_case("**deletevalues") {
            if decode_utf16le_lossy(&e.data)
                .split(';')
                .any(|item| item.trim().eq_ignore_ascii_case(value_name))
            {
                active = false;
            }
        } else if e.value.eq_ignore_ascii_case(value_name) {
            active = match e.reg_type {
                REG_DWORD => e
                    .data
                    .try_into()
                    .ok()
                    .is_some_and(|b| u32::from_le_bytes(b) != 0),
                REG_DWORD_BIG_ENDIAN => e
                    .data
                    .try_into()
                    .ok()
                    .is_some_and(|b| u32::from_be_bytes(b) != 0),
                REG_QWORD => e
                    .data
                    .try_into()
                    .ok()
                    .is_some_and(|b| u64::from_le_bytes(b) != 0),
                REG_SZ | REG_EXPAND_SZ => !decode_utf16le_lossy(&e.data).trim().is_empty(),
                _ => !e.data.is_empty(),
            };
        }
    }
    active
}
