//! Offline `SOFTWARE` hive checks delegating to `crate::modules::windows_rules`.

use super::OfflineModule;
use super::winlogon::{
    is_valid_winlogon_shell, is_valid_winlogon_userinit, offline_winlogon_shell_issue,
    offline_winlogon_userinit_issue,
};
use crate::engine::issue::{Issue, RiskScore, Severity};
use crate::modules::windows_rules::policies::OFFLINE_POLICY_RULES;
use crate::modules::windows_rules::profiles::{
    PROFILE_LIST_SUBKEY, find_temp_profile_any_mount, find_temp_profile_under,
};
use crate::modules::windows_rules::winlogon::WINLOGON_SUBKEY;
use crate::modules::windows_rules::{RuleTarget, evaluate_reg_rule};
use crate::modules::{DiagnosticModule, ModuleProgress};
use crate::utils::registry::{self, RegKeyValues};
use tokio::sync::mpsc::Sender;

pub fn detect_offline_bak_profiles(keys: &[RegKeyValues]) -> Option<String> {
    find_temp_profile_any_mount(keys).map(|f| f.format_offline_evidence())
}

impl OfflineModule {
    pub(super) async fn check_software_hive(
        &self,
        progress_tx: &Option<Sender<ModuleProgress>>,
    ) -> Vec<Issue> {
        let hive = self.target.software_hive();
        self.inspect_hive("SOFTWARE", &hive, progress_tx, 85, |m| async move {
            self.inspect_software_mounted(&m).await
        })
        .await
    }

    async fn inspect_software_mounted(&self, mount_key: &str) -> Vec<Issue> {
        let mut issues = Vec::new();
        let target = RuleTarget::OfflineHive(&*self.runner, mount_key, None);
        for rule in OFFLINE_POLICY_RULES {
            if self.cancel.is_cancelled() {
                return issues;
            }
            match evaluate_reg_rule(&target, rule).await {
                Ok(Some(hit)) => {
                    let (sub, val) = (hit.matched[0].0.subkey, hit.matched[0].0.value);
                    let mut issue = hit.to_issue(self.id(), false);
                    issue.recommended_fix =
                        format!("Remove or reset '{val}' in the offline SOFTWARE hive");
                    issue.fix_steps = vec![
                        format!(
                            "Load {} into HKLM\\OfflineSoft in WinRE",
                            self.target.software_hive().display()
                        ),
                        format!(r"Delete '{val}' under HKLM\OfflineSoft\{sub} and unload the hive"),
                    ];
                    issues.push(issue);
                }
                Ok(None) => {}
                Err(_) => self
                    .not_checked
                    .push("One or more offline policies could not be read from SOFTWARE hive."),
            }
        }
        if self.cancel.is_cancelled() {
            return issues;
        }
        let pkey = format!(r"{mount_key}\{PROFILE_LIST_SUBKEY}");
        match registry::query(&*self.runner, &pkey, true).await {
            Ok(Some(keys)) => {
                if let Some(f) = find_temp_profile_under(&keys, &pkey) {
                    issues.push(
                        Issue::new(
                            "offline_profile_bak_temp", self.id(),
                            "Offline Windows has a temporary user profile (.bak bug)",
                            "Offline Profiles", Severity::Warning, RiskScore::High,
                            "ProfileList in the offline SOFTWARE hive contains a .bak entry or TEMP redirect; files remain under Users\\.",
                            f.format_offline_evidence(),
                            "Back up the user folder first, then repair ProfileList (.bak) in Registry Editor",
                            vec![
                                "Back up <Drive>\\Users\\<Username>".into(),
                                "Under ProfileList, remove the TEMP SID key and rename the .bak SID key back (State/RefCount = 0)".into(),
                            ],
                        )
                        .with_advice_only()
                        .with_repair_phase(crate::engine::issue::RepairPhase::RebootAndRemaining)
                        .with_fix_kind("other"),
                    );
                }
            }
            Ok(None) => {}
            Err(_) => self
                .not_checked
                .push("Offline ProfileList could not be read from SOFTWARE hive."),
        }
        if self.cancel.is_cancelled() {
            return issues;
        }
        let wl = format!(r"{mount_key}\{WINLOGON_SUBKEY}");
        match registry::query_value(&*self.runner, &wl, "Shell").await {
            Ok(Some(v)) if !is_valid_winlogon_shell(&v.data) => {
                issues.push(offline_winlogon_shell_issue(
                    self.id(),
                    &self.target,
                    &v.data,
                    self.auto_backup_registry,
                ))
            }
            Ok(_) => {}
            Err(_) => self
                .not_checked
                .push("Offline Winlogon\\Shell could not be read."),
        }
        if self.cancel.is_cancelled() {
            return issues;
        }
        match registry::query_value(&*self.runner, &wl, "Userinit").await {
            Ok(Some(v)) if !is_valid_winlogon_userinit(&v.data) => {
                issues.push(offline_winlogon_userinit_issue(
                    self.id(),
                    &self.target,
                    &v.data,
                    self.auto_backup_registry,
                ))
            }
            // Repair skips `.reg` export when Userinit is absent, so mirror `auto_backup = false` in steps.
            Ok(None) => {
                let mut i =
                    offline_winlogon_userinit_issue(self.id(), &self.target, "(missing)", false);
                i.technical_details =
                    format!(r"HKLM\SOFTWARE\{WINLOGON_SUBKEY}\Userinit = (missing)");
                issues.push(i);
            }
            Ok(_) => {}
            Err(_) => self
                .not_checked
                .push("Offline Winlogon\\Userinit could not be read."),
        }
        issues
    }
}
