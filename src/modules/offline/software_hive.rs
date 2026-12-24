//! Offline `SOFTWARE` hive checks: machine policies, `ProfileList` `.bak` /
//! temporary profiles, and `Winlogon\Shell` / `Winlogon\Userinit`.
//!
//! All three diagnostic rule families delegate directly to
//! [`crate::modules::windows_rules`] so online and offline checks stay in sync
//! (including `DisableRegistryTools = 2` and `ProfileList` `State` flags).

use super::OfflineModule;
use super::winlogon::{
    is_valid_winlogon_shell, is_valid_winlogon_userinit, offline_winlogon_shell_issue,
    offline_winlogon_userinit_issue,
};
use crate::engine::issue::{Issue, RiskScore, Severity};
use crate::modules::windows_rules::policies::{OFFLINE_POLICY_SPECS, matches_offline_policy};
use crate::modules::windows_rules::profiles::{
    PROFILE_LIST_SUBKEY, find_temp_profile_any_mount, find_temp_profile_under,
};
use crate::modules::windows_rules::winlogon::WINLOGON_SUBKEY;
use crate::modules::{DiagnosticModule, ModuleProgress, send_progress};
use crate::utils::registry::{self, RegKeyValues};
use tokio::sync::mpsc::Sender;

/// Detect `.bak` profile entries, `Users\TEMP*` profile redirects, or temporary
/// `State` flags (`0x0800`/`0x8000`) in a parsed `ProfileList` registry query.
pub fn detect_offline_bak_profiles(keys: &[RegKeyValues]) -> Option<String> {
    find_temp_profile_any_mount(keys).map(|finding| finding.format_offline_evidence())
}

impl OfflineModule {
    pub(super) async fn check_software_hive(
        &self,
        progress_tx: &Option<Sender<ModuleProgress>>,
    ) -> Vec<Issue> {
        let mut issues = Vec::new();
        let hive_path = self.target.software_hive();
        send_progress(
            progress_tx,
            self.id(),
            85,
            "Inspecting offline SOFTWARE registry hive (read-only)...",
            Some(&format!("Loading {}...", hive_path.display())),
        )
        .await;

        let guard = match self.mount_hive("SOFTWARE", &hive_path).await {
            Ok(guard) => guard,
            Err(err) => {
                self.not_checked.push(format!(
                    "Offline SOFTWARE hive was not checked: could not mount hive ({err})."
                ));
                return issues;
            }
        };

        let mount = guard.mount_key().to_string();
        let inspect_res = tokio::select! {
            biased;
            _ = self.cancel.cancelled() => None,
            res = self.inspect_software_hive_mounted(&mount) => Some(res),
        };

        let unload_res = if let Some(found) = inspect_res {
            issues.extend(found);
            guard.unload().await
        } else {
            guard.unload_after_cancel().await
        };

        if let Err(err) = unload_res {
            self.not_checked.push(format!(
                "Warning: offline SOFTWARE hive unload reported an error ({err})."
            ));
        }

        issues
    }

    async fn inspect_software_hive_mounted(&self, mount_key: &str) -> Vec<Issue> {
        let mut issues = Vec::new();

        // 1. Harmful machine policies (shared trigger rules — catches DisableRegistryTools = 1 & 2)
        for spec in OFFLINE_POLICY_SPECS {
            if self.cancel.is_cancelled() {
                return issues;
            }
            let key = format!(r"{mount_key}\{}", spec.rule.subkey);
            match registry::query_value(&*self.runner, &key, spec.rule.value_name).await {
                Ok(Some(val)) if matches_offline_policy(spec, &val) => {
                    issues.push(
                        Issue::new(
                            spec.issue_id,
                            self.id(),
                            spec.title,
                            "Offline Policies",
                            spec.severity,
                            RiskScore::Medium,
                            spec.description,
                            format!(
                                r"HKLM\SOFTWARE\{}\{} = {}",
                                spec.rule.subkey, spec.rule.value_name, val.data
                            ),
                            format!(
                                "Remove or reset '{}' in the offline SOFTWARE hive after backing up the key",
                                spec.rule.value_name
                            ),
                            vec![
                                format!(
                                    "Load {} into HKLM\\OfflineSoft in WinRE",
                                    self.target.software_hive().display()
                                ),
                                format!(
                                    r"Delete value '{}' under HKLM\OfflineSoft\{} and unload the hive",
                                    spec.rule.value_name, spec.rule.subkey
                                ),
                            ],
                        )
                        .with_advice_only(),
                    );
                }
                Ok(_) => {}
                Err(_) => {
                    self.not_checked.push(
                        "One or more offline policies could not be read from the SOFTWARE hive."
                            .to_string(),
                    );
                }
            }
        }

        if self.cancel.is_cancelled() {
            return issues;
        }

        // 2. ProfileList .bak / TEMP / State-bit profile bug (shared rules)
        let profile_list_key = format!(r"{mount_key}\{PROFILE_LIST_SUBKEY}");
        match registry::query(&*self.runner, &profile_list_key, true).await {
            Ok(Some(keys)) => {
                if let Some(finding) = find_temp_profile_under(&keys, &profile_list_key) {
                    issues.push(
                        Issue::new(
                            "offline_profile_bak_temp",
                            self.id(),
                            "Offline Windows has a temporary user profile (.bak bug)",
                            "Offline Profiles",
                            Severity::Warning,
                            RiskScore::High,
                            "ProfileList in the offline SOFTWARE hive contains a .bak profile entry or a TEMP profile redirect. Personal files are still intact in the original user folder under Users\\.",
                            finding.format_offline_evidence(),
                            "Back up the user folder first, then repair ProfileList (.bak) carefully in Registry Editor",
                            vec![
                                "Verify personal files are intact under <Drive>\\Users\\<Username> and back them up".to_string(),
                                "In the offline SOFTWARE hive under Microsoft\\Windows NT\\CurrentVersion\\ProfileList, remove the temporary SID key pointing to Users\\TEMP and rename the matching .bak SID key back (resetting State and RefCount to 0)".to_string(),
                            ],
                        )
                        .with_advice_only(),
                    );
                }
            }
            Ok(None) => {}
            Err(_) => {
                self.not_checked.push(
                    "Offline ProfileList could not be read from the SOFTWARE hive.".to_string(),
                );
            }
        }

        if self.cancel.is_cancelled() {
            return issues;
        }

        // 3. Winlogon\Shell hijack / corruption (repairable offline, shared rules)
        let winlogon_key = format!(r"{mount_key}\{WINLOGON_SUBKEY}");
        match registry::query_value(&*self.runner, &winlogon_key, "Shell").await {
            Ok(Some(val)) if !is_valid_winlogon_shell(&val.data) => {
                issues.push(offline_winlogon_shell_issue(
                    self.id(),
                    &self.target,
                    &val.data,
                    self.auto_backup_registry,
                ));
            }
            Ok(_) => {}
            Err(_) => {
                self.not_checked.push(
                    "Offline Winlogon\\Shell could not be read from the SOFTWARE hive.".to_string(),
                );
            }
        }

        if self.cancel.is_cancelled() {
            return issues;
        }

        // 4. Winlogon\Userinit missing, empty, or corrupted (repairable offline, shared rules)
        match registry::query_value(&*self.runner, &winlogon_key, "Userinit").await {
            Ok(Some(val)) if !is_valid_winlogon_userinit(&val.data) => {
                issues.push(offline_winlogon_userinit_issue(
                    self.id(),
                    &self.target,
                    &val.data,
                    self.auto_backup_registry,
                ));
            }
            Ok(None) => {
                // Match online Winlogon\Userinit detection and offline repair
                // (`repair_mounted_winlogon_value` skips `.reg` backup export
                // when `current.is_none()`).
                let mut issue =
                    offline_winlogon_userinit_issue(self.id(), &self.target, "(missing)", false);
                issue.technical_details =
                    format!(r"HKLM\SOFTWARE\{WINLOGON_SUBKEY}\Userinit = (missing)");
                issues.push(issue);
            }
            Ok(_) => {}
            Err(_) => {
                self.not_checked.push(
                    "Offline Winlogon\\Userinit could not be read from the SOFTWARE hive."
                        .to_string(),
                );
            }
        }

        issues
    }
}
