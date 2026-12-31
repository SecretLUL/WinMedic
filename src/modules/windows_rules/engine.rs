//! Declarative registry and service rule engine shared by online and offline checks.
//!
//! Rules declare target, predicate, metadata, and fix once; [`RuleTarget`] and
//! [`ServiceTarget`] run them against [`SafeRegistry`] / SCM or mounted offline hives.

use crate::engine::issue::{Issue, RepairBenefit, RiskScore, Severity};
use crate::utils::cmd::CommandRunner;
use crate::utils::registry::{
    self, BackupSpec, DeleteValueOp, RegData, RegValue, RegView, SafeRegistry, SetValueOp,
};
use crate::utils::service::{self, SERVICE_DISABLED, StartMode};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegRoot {
    HklmSoftware,
    HkcuSoftware,
    HklmSystemCcs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegCondition {
    DwordEq(u64),
    DwordNonZero,
    DwordNeIfPresent(u64),
    DwordMustBe(u64),
    StrNeIfPresent(&'static str),
}

impl RegCondition {
    pub fn matches(self, val: Option<&RegValue>) -> bool {
        let num = val.and_then(|v| v.number());
        match self {
            Self::DwordEq(x) => num == Some(x),
            Self::DwordNonZero => num.is_some_and(|n| n != 0),
            Self::DwordNeIfPresent(x) => num.is_some_and(|n| n != x),
            Self::DwordMustBe(x) => num != Some(x),
            Self::StrNeIfPresent(s) => val.is_some_and(|v| !v.data.trim().eq_ignore_ascii_case(s)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegFix {
    AdviceOnly,
    DeleteValue,
    SetDword(u32),
    SetSz(&'static str),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegCheck {
    pub root: RegRoot,
    pub subkey: &'static str,
    pub value: &'static str,
    pub view: RegView,
    pub fault: RegCondition,
    pub fix: RegFix,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegRule {
    pub id: &'static str,
    pub category: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    pub risk: RiskScore,
    pub description: &'static str,
    pub recommendation: &'static str,
    pub benefit: Option<RepairBenefit>,
    pub requires_reboot: bool,
    pub selected_by_default: bool,
    /// `true` backs up only the modified value; `false` backs up its parent key.
    pub backup_value: bool,
    pub checks: &'static [RegCheck],
}

/// Target for [`RegRule`] checks/repairs (`OfflineHive` is read-only via `reg.exe`).
pub enum RuleTarget<'a> {
    Online(&'a SafeRegistry),
    OfflineHive(&'a dyn CommandRunner, &'a str, Option<&'a str>),
    OfflineStore(&'a SafeRegistry, &'a str, Option<&'a str>),
}

impl<'a> RuleTarget<'a> {
    /// Returns `(resolved_key, display_key)` for `root\sub` on this target.
    pub fn key_paths(&self, root: RegRoot, sub: &str) -> Option<(String, String)> {
        let mount = match self {
            Self::Online(_) => None,
            Self::OfflineHive(_, m, c) | Self::OfflineStore(_, m, c) => Some((*m, *c)),
        };
        let cs = mount.and_then(|(_, c)| c).unwrap_or("CurrentControlSet");
        let display = match root {
            RegRoot::HklmSoftware => format!(r"HKLM\SOFTWARE\{sub}"),
            RegRoot::HkcuSoftware => format!(r"HKCU\SOFTWARE\{sub}"),
            RegRoot::HklmSystemCcs => format!(r"HKLM\SYSTEM\{cs}\{sub}"),
        };
        let resolved = match (mount, root) {
            (None, _) => display.clone(),
            (Some((m, _)), RegRoot::HklmSoftware) => format!(r"{m}\{sub}"),
            (Some((m, Some(c))), RegRoot::HklmSystemCcs) => format!(r"{m}\{c}\{sub}"),
            _ => return None,
        };
        Some((resolved, display))
    }
    pub async fn read_value(
        &self,
        key: &str,
        name: &str,
        view: RegView,
    ) -> Result<Option<RegValue>, String> {
        match self {
            Self::Online(r) | Self::OfflineStore(r, _, _) => r
                .read_value(key, name, view)
                .await
                .map_err(|e| e.to_string()),
            Self::OfflineHive(runner, _, _) => registry::query_value(*runner, key, name).await,
        }
    }
}

fn safe_of<'a>(t: &RuleTarget<'a>) -> Result<&'a SafeRegistry, String> {
    match t {
        RuleTarget::Online(r) | RuleTarget::OfflineStore(r, _, _) => Ok(r),
        RuleTarget::OfflineHive(..) => Err("Offline reg.exe target is read-only.".into()),
    }
}

/// `(check, resolved_key, display_key, actual_value)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedReg(pub RegCheck, pub String, pub String, pub Option<RegValue>);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegRuleMatch<'a> {
    pub rule: &'a RegRule,
    pub matched: Vec<MatchedReg>,
}

fn backup_lbl(val_only: bool, key: &str, val: &str) -> String {
    if val_only {
        format!(r"{key}\{val}")
    } else {
        key.to_string()
    }
}

impl RegRuleMatch<'_> {
    pub fn to_issue(&self, module_id: &str, auto_backup: bool) -> Issue {
        let r = self.rule;
        let advice = self
            .matched
            .iter()
            .all(|m| matches!(m.0.fix, RegFix::AdviceOnly));
        let mut steps = Vec::new();
        if !advice {
            if auto_backup {
                let mut seen = BTreeSet::new();
                for m in &self.matched {
                    let lbl = backup_lbl(r.backup_value, &m.2, m.0.value);
                    if seen.insert(lbl.to_ascii_lowercase()) {
                        steps.push(format!("Back up {lbl} to the registry backups"));
                    }
                }
            }
            for m in &self.matched {
                let (k, v) = (&m.2, m.0.value);
                match m.0.fix {
                    RegFix::DeleteValue => {
                        if r.id
                            == crate::modules::windows_rules::policies::POLICY_DISABLE_REGEDIT_ID
                        {
                            steps.push(format!(
                                "Delete {k}\\{v} via the Windows Registry API (bypasses reg.exe lock)"
                            ));
                        } else {
                            steps.push(format!("reg delete \"{k}\" /v {v} /f"));
                        }
                    }
                    RegFix::SetDword(n) => {
                        steps.push(format!("reg add \"{k}\" /v {v} /t REG_DWORD /d {n} /f"))
                    }
                    RegFix::SetSz(s) => {
                        steps.push(format!("reg add \"{k}\" /v {v} /t REG_SZ /d \"{s}\" /f"))
                    }
                    RegFix::AdviceOnly => {}
                }
            }
            steps.push("Read the updated registry value(s) back to verify".into());
            if r.requires_reboot {
                steps.push("Restart Windows".into());
            }
        }
        let ev = self
            .matched
            .iter()
            .map(|m| {
                format!(
                    r"{}\{} = {}",
                    m.2,
                    m.0.value,
                    m.3.as_ref().map_or("(missing)", |v| &v.data)
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        let mut issue = Issue::new(
            r.id,
            module_id,
            r.title,
            r.category,
            r.severity,
            r.risk,
            r.description,
            ev,
            r.recommendation,
            steps,
        );
        if let Some(b) = r.benefit {
            issue = issue.with_benefit(b);
        }
        issue.requires_reboot = r.requires_reboot;
        issue.is_selected = if r.requires_reboot {
            false
        } else {
            r.selected_by_default
        };
        let phase = crate::engine::issue::RepairPhase::classify(&issue);
        let kind = crate::utils::usage_data::fix_kind(&issue.id);
        let issue = issue.with_repair_phase(phase).with_fix_kind(kind);
        if advice {
            issue.with_advice_only()
        } else {
            issue
        }
    }
}

pub async fn evaluate_reg_rule<'a>(
    target: &RuleTarget<'_>,
    rule: &'a RegRule,
) -> Result<Option<RegRuleMatch<'a>>, String> {
    let mut matched = Vec::new();
    for &c in rule.checks {
        let Some((k, disp)) = target.key_paths(c.root, c.subkey) else {
            continue;
        };
        let val = target.read_value(&k, c.value, c.view).await?;
        if c.fault.matches(val.as_ref()) {
            matched.push(MatchedReg(c, k, disp, val));
        }
    }
    Ok((!matched.is_empty()).then_some(RegRuleMatch { rule, matched }))
}

pub async fn evaluate_reg_rules<'a>(
    target: &RuleTarget<'_>,
    rules: &'a [RegRule],
) -> (Vec<RegRuleMatch<'a>>, Vec<String>) {
    let (mut hits, mut errs) = (Vec::new(), Vec::new());
    for rule in rules {
        match evaluate_reg_rule(target, rule).await {
            Ok(Some(h)) => hits.push(h),
            Ok(None) => {}
            Err(e) => errs.push(e),
        }
    }
    (hits, errs)
}

/// Apply a [`RegRule`] via [`SafeRegistry`] with backup-before-mutate and readback.
pub async fn fix_reg_rule(
    target: &RuleTarget<'_>,
    rule: &RegRule,
    backup_desc: &str,
) -> Result<Vec<&'static str>, String> {
    let safe = safe_of(target)?;
    let Some(hit) = evaluate_reg_rule(target, rule).await? else {
        return Ok(Vec::new());
    };
    let (mut backups, mut seen) = (Vec::new(), BTreeSet::new());
    let (mut dels, mut sets, mut values) = (Vec::new(), Vec::new(), Vec::new());
    for m in &hit.matched {
        let (k, v, view) = (&m.1, m.0.value, m.0.view);
        match m.0.fix {
            RegFix::AdviceOnly => continue,
            RegFix::DeleteValue => dels.push(DeleteValueOp::new(k, v, view)),
            RegFix::SetDword(n) => sets.push(SetValueOp::named(k, v, RegData::Dword(n), view)),
            RegFix::SetSz(s) => sets.push(SetValueOp::named(k, v, RegData::Sz(s.into()), view)),
        }
        values.push(v);
        if seen.insert(backup_lbl(rule.backup_value, k, v).to_ascii_lowercase()) {
            backups.push(if rule.backup_value {
                BackupSpec::value(k, v, view, backup_desc)
            } else {
                BackupSpec::key(k, view, backup_desc)
            });
        }
    }
    if values.is_empty() {
        return Err(format!("Finding '{}' is advisory only.", rule.id));
    }
    let mut pending = Some(backups);
    if !dels.is_empty() {
        safe.delete_values_verified(&dels, &pending.take().unwrap_or_default())
            .await
            .map_err(|e| e.to_string())?;
    }
    if !sets.is_empty() {
        safe.set_values_verified(&sets, &pending.take().unwrap_or_default())
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(values)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceRule {
    pub name: &'static str,
    pub display: &'static str,
    pub restore: StartMode,
    pub severity: Severity,
    pub impact: &'static str,
}

pub enum ServiceTarget<'a> {
    OnlineScm(&'a dyn CommandRunner),
    Registry(&'a RuleTarget<'a>),
}

/// Returns `Ok(true)` when the service is disabled (`START_TYPE == 4`).
pub async fn evaluate_service_rule(
    target: &ServiceTarget<'_>,
    rule: &ServiceRule,
) -> Result<bool, String> {
    match target {
        ServiceTarget::OnlineScm(runner) => {
            Ok(service::start_type(*runner, rule.name).await? == Some(SERVICE_DISABLED))
        }
        ServiceTarget::Registry(reg) => {
            let Some((k, _)) =
                reg.key_paths(RegRoot::HklmSystemCcs, &format!(r"Services\{}", rule.name))
            else {
                return Ok(false);
            };
            Ok(reg
                .read_value(&k, "Start", RegView::Default)
                .await?
                .and_then(|v| v.number())
                == Some(u64::from(SERVICE_DISABLED)))
        }
    }
}

/// Restore a service's registry `Start` value via [`SafeRegistry`] with backup and readback.
pub async fn fix_service_rule_in_registry(
    target: &RuleTarget<'_>,
    rule: &ServiceRule,
) -> Result<String, String> {
    let safe = safe_of(target)?;
    let (k, _) = target
        .key_paths(RegRoot::HklmSystemCcs, &format!(r"Services\{}", rule.name))
        .ok_or_else(|| format!("ControlSet required for '{}'.", rule.name))?;
    let (wanted, label, v) = (
        rule.restore.start_value() as u32,
        rule.restore.label(),
        RegView::Default,
    );
    let start = safe
        .read_dword(&k, "Start", v)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("{k}\\Start could not be read. Nothing was changed."))?;
    if start == wanted {
        return Ok(format!("'{}' is already set to {label}.", rule.display));
    }
    let b = BackupSpec::value(
        &k,
        "Start",
        v,
        format!("Before setting '{}' back to {label}", rule.display),
    );
    safe.set_value_verified(&k, "Start", &RegData::Dword(wanted), v, Some(b))
        .await
        .map_err(|e| e.to_string())?;
    Ok(format!("'{}' is set to {label} again.", rule.display))
}
