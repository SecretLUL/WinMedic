//! Shared Windows policy detection rules for both online [`crate::modules::tweaks`]
//! and offline WinRE [`crate::modules::offline`] checks.
//!
//! Defines each policy's registry subkey, value name, and trigger predicate in
//! one place so semantics (such as `DisableRegistryTools` matching any non-zero
//! DWORD, including both `1` and `2`) stay identical across online and offline
//! modes.

use crate::engine::issue::Severity;
use crate::utils::registry::{self, RegKeyValues, RegValue, WU_POLICY_KEY};

// Relative subkeys under `HKLM\SOFTWARE` (and `HKCU\SOFTWARE` where applicable).
pub const SYSTEM_POLICY_SUBKEY: &str = r"Microsoft\Windows\CurrentVersion\Policies\System";
pub const WINDOWS_SYSTEM_POLICY_SUBKEY: &str = r"Policies\Microsoft\Windows\System";
pub const APP_PRIVACY_POLICY_SUBKEY: &str = r"Policies\Microsoft\Windows\AppPrivacy";
pub const WU_POLICY_SUBKEY: &str = r"Policies\Microsoft\Windows\WindowsUpdate";
pub const WU_AU_POLICY_SUBKEY: &str = r"Policies\Microsoft\Windows\WindowsUpdate\AU";
pub const STORE_POLICY_SUBKEY: &str = r"Policies\Microsoft\WindowsStore";
pub const DEFENDER_POLICY_SUBKEY: &str = r"Policies\Microsoft\Windows Defender";
pub const DEFENDER_RTP_POLICY_SUBKEY: &str =
    r"Policies\Microsoft\Windows Defender\Real-Time Protection";
pub const AUTH_ROOT_POLICY_SUBKEY: &str = r"Policies\Microsoft\SystemCertificates\AuthRoot";

// Full online registry paths.
pub const HKCU_SYSTEM_POLICY_KEY: &str =
    r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
pub const HKLM_SYSTEM_POLICY_KEY: &str =
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
pub const HKCU_WINDOWS_SYSTEM_POLICY_KEY: &str = r"HKCU\SOFTWARE\Policies\Microsoft\Windows\System";
pub const HKLM_WINDOWS_SYSTEM_POLICY_KEY: &str = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\System";
pub const APP_PRIVACY_POLICY_KEY: &str = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy";
pub const WU_AU_POLICY_KEY: &str = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU";
pub const STORE_POLICY_KEY: &str = r"HKLM\SOFTWARE\Policies\Microsoft\WindowsStore";
pub const DO_NOT_CONNECT: &str = "DoNotConnectToWindowsUpdateInternetLocations";

// Online issue IDs.
pub const WU_CHECK_HIDDEN: &str = "tweak_policy_wu_check_hidden";
pub const POLICY_DISABLE_TASKMGR_ID: &str = "tweak_policy_disable_taskmgr";
pub const POLICY_DISABLE_REGEDIT_ID: &str = "tweak_policy_disable_regedit";
pub const POLICY_DISABLE_CMD_ID: &str = "tweak_policy_disable_cmd";
pub const POLICY_APP_PRIVACY_MIC_ID: &str = "tweak_policy_app_privacy_mic";
pub const POLICY_APP_PRIVACY_CAMERA_ID: &str = "tweak_policy_app_privacy_camera";

/// Trigger condition for a numeric (`REG_DWORD` / `REG_QWORD`) Windows policy value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyTrigger {
    /// Active only when the value equals `1`.
    EqualsOne,
    /// Active for any non-zero value (e.g. `DisableRegistryTools = 1 | 2` or
    /// `DisableCMD = 1 | 2`).
    NonZero,
    /// Active only when the value equals a specific constant (e.g. `AppPrivacy`
    /// Force Deny = `2`).
    Equals(u64),
}

impl PolicyTrigger {
    pub const fn matches_u64(self, value: u64) -> bool {
        match self {
            Self::EqualsOne => value == 1,
            Self::NonZero => value != 0,
            Self::Equals(expected) => value == expected,
        }
    }

    pub fn matches_value(self, value: &RegValue) -> bool {
        value.number().is_some_and(|n| self.matches_u64(n))
    }

    pub fn matches_in(self, keys: &[RegKeyValues], key: &str, name: &str) -> bool {
        registry::find(keys, key, name).is_some_and(|v| self.matches_value(v))
    }
}

/// Target-agnostic definition of a single numeric Windows policy rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyRule {
    pub subkey: &'static str,
    pub value_name: &'static str,
    pub trigger: PolicyTrigger,
}

pub const RULE_DISABLE_TASKMGR: PolicyRule = PolicyRule {
    subkey: SYSTEM_POLICY_SUBKEY,
    value_name: "DisableTaskMgr",
    trigger: PolicyTrigger::EqualsOne,
};

/// `DisableRegistryTools = 1` blocks regedit and `.reg` import; `= 2` blocks
/// regedit while still permitting silent `.reg` import. Both block interactive
/// Registry Editor and are caught identically online and offline.
pub const RULE_DISABLE_REGEDIT: PolicyRule = PolicyRule {
    subkey: SYSTEM_POLICY_SUBKEY,
    value_name: "DisableRegistryTools",
    trigger: PolicyTrigger::NonZero,
};

/// `DisableCMD = 1` blocks Command Prompt and batch scripts; `= 2` blocks
/// interactive Command Prompt. Any non-zero value triggers identically online
/// and offline.
pub const RULE_DISABLE_CMD: PolicyRule = PolicyRule {
    subkey: WINDOWS_SYSTEM_POLICY_SUBKEY,
    value_name: "DisableCMD",
    trigger: PolicyTrigger::NonZero,
};

pub const RULE_NO_AUTO_UPDATE: PolicyRule = PolicyRule {
    subkey: WU_AU_POLICY_SUBKEY,
    value_name: "NoAutoUpdate",
    trigger: PolicyTrigger::EqualsOne,
};

pub const RULE_WU_ACCESS_DISABLED: PolicyRule = PolicyRule {
    subkey: WU_POLICY_SUBKEY,
    value_name: "DisableWindowsUpdateAccess",
    trigger: PolicyTrigger::EqualsOne,
};

pub const RULE_WU_CHECK_HIDDEN: PolicyRule = PolicyRule {
    subkey: WU_POLICY_SUBKEY,
    value_name: "SetDisableUXWUAccess",
    trigger: PolicyTrigger::EqualsOne,
};

pub const RULE_DEFENDER_DISABLE_ANTISPYWARE: PolicyRule = PolicyRule {
    subkey: DEFENDER_POLICY_SUBKEY,
    value_name: "DisableAntiSpyware",
    trigger: PolicyTrigger::EqualsOne,
};

pub const RULE_DEFENDER_DISABLE_RTP: PolicyRule = PolicyRule {
    subkey: DEFENDER_RTP_POLICY_SUBKEY,
    value_name: "DisableRealtimeMonitoring",
    trigger: PolicyTrigger::EqualsOne,
};

pub const RULE_AUTHROOT_DISABLE_AUTO_UPDATE: PolicyRule = PolicyRule {
    subkey: AUTH_ROOT_POLICY_SUBKEY,
    value_name: "DisableRootAutoUpdate",
    trigger: PolicyTrigger::EqualsOne,
};

pub const RULE_APP_PRIVACY_MIC: PolicyRule = PolicyRule {
    subkey: APP_PRIVACY_POLICY_SUBKEY,
    value_name: "LetAppsAccessMicrophone",
    trigger: PolicyTrigger::Equals(2),
};

pub const RULE_APP_PRIVACY_CAMERA: PolicyRule = PolicyRule {
    subkey: APP_PRIVACY_POLICY_SUBKEY,
    value_name: "LetAppsAccessCamera",
    trigger: PolicyTrigger::Equals(2),
};

/// Machine-wide policy rule checked in the offline `SOFTWARE` hive, backed by
/// the same [`PolicyRule`] trigger definitions used online.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfflinePolicySpec {
    pub issue_id: &'static str,
    pub rule: PolicyRule,
    pub severity: Severity,
    pub title: &'static str,
    pub description: &'static str,
}

pub const OFFLINE_POLICY_SPECS: &[OfflinePolicySpec] = &[
    OfflinePolicySpec {
        issue_id: "offline_policy_disable_taskmgr",
        rule: RULE_DISABLE_TASKMGR,
        severity: Severity::Warning,
        title: "Offline policy disables Task Manager (DisableTaskMgr)",
        description: "The offline SOFTWARE hive contains a policy blocking Task Manager from opening.",
    },
    OfflinePolicySpec {
        issue_id: "offline_policy_disable_regedit",
        rule: RULE_DISABLE_REGEDIT,
        severity: Severity::Warning,
        title: "Offline policy disables Registry Editor (DisableRegistryTools)",
        description: "The offline SOFTWARE hive contains a policy blocking Registry Editor (regedit).",
    },
    OfflinePolicySpec {
        issue_id: "offline_policy_disable_cmd",
        rule: RULE_DISABLE_CMD,
        severity: Severity::Warning,
        title: "Offline policy disables Command Prompt (DisableCMD)",
        description: "The offline SOFTWARE hive contains a policy blocking cmd.exe / batch scripts.",
    },
    OfflinePolicySpec {
        issue_id: "offline_policy_wu_disabled",
        rule: RULE_NO_AUTO_UPDATE,
        severity: Severity::Warning,
        title: "Offline policy disables automatic Windows Updates (NoAutoUpdate)",
        description: "The offline SOFTWARE hive disables automatic Windows Updates via Group Policy.",
    },
    OfflinePolicySpec {
        issue_id: "offline_policy_wu_access_disabled",
        rule: RULE_WU_ACCESS_DISABLED,
        severity: Severity::Warning,
        title: "Offline policy blocks Windows Update access (DisableWindowsUpdateAccess)",
        description: "The offline SOFTWARE hive blocks access to Windows Update features.",
    },
    OfflinePolicySpec {
        issue_id: "offline_policy_defender_disabled",
        rule: RULE_DEFENDER_DISABLE_ANTISPYWARE,
        severity: Severity::Critical,
        title: "Offline policy disables Microsoft Defender (DisableAntiSpyware)",
        description: "The offline SOFTWARE hive disables Microsoft Defender Antivirus via policy.",
    },
    OfflinePolicySpec {
        issue_id: "offline_policy_defender_rtp_disabled",
        rule: RULE_DEFENDER_DISABLE_RTP,
        severity: Severity::Warning,
        title: "Offline policy disables Defender real-time protection",
        description: "The offline SOFTWARE hive turns off Microsoft Defender real-time monitoring via policy.",
    },
    OfflinePolicySpec {
        issue_id: "offline_policy_authroot_disabled",
        rule: RULE_AUTHROOT_DISABLE_AUTO_UPDATE,
        severity: Severity::Warning,
        title: "Offline policy disables root certificate updates (DisableRootAutoUpdate)",
        description: "The offline SOFTWARE hive prevents Windows from updating trusted root certificates, which breaks HTTPS/TLS connections and Windows Update.",
    },
];

/// Whether `val` triggers the shared rule behind `spec`.
pub fn matches_offline_policy(spec: &OfflinePolicySpec, val: &RegValue) -> bool {
    spec.rule.trigger.matches_value(val)
}

/// Whether Windows of the edition `edition_id` (`EditionID`) reads the Store
/// policies `RemoveWindowsStore` and `DisableStoreApps`. Microsoft documents
/// both for Enterprise and Education only, IoT Enterprise among the Enterprise
/// editions, and calls their lack of effect on Pro by design.
pub fn store_policies_apply(edition_id: &str) -> bool {
    let edition_id = edition_id.trim();
    ["Enterprise", "Education", "IoTEnterprise"]
        .iter()
        .any(|prefix| {
            edition_id
                .get(..prefix.len())
                .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
        })
}

/// A policy setting that stops part of Windows from working (online tweaks).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyHit {
    pub id: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    pub description: &'static str,
    /// `(key, value name)` of every value this finding is about; the repair
    /// deletes exactly these.
    pub values: Vec<(&'static str, &'static str)>,
}

/// Whether `key\name` in `keys` is set to numeric `1`.
pub fn is_on(keys: &[RegKeyValues], key: &str, name: &str) -> bool {
    PolicyTrigger::EqualsOne.matches_in(keys, key, name)
}

fn has_text(keys: &[RegKeyValues], key: &str, name: &str) -> bool {
    registry::find(keys, key, name).is_some_and(|v| !v.data.trim().is_empty())
}

/// Evaluate harmful Windows Update and Microsoft Store policies for online
/// diagnostics.
pub fn wu_and_store_policy_hits(
    wu: &[RegKeyValues],
    store: &[RegKeyValues],
    edition: Option<&str>,
) -> Vec<PolicyHit> {
    let mut hits = Vec::new();

    if is_on(wu, WU_AU_POLICY_KEY, "UseWUServer") && has_text(wu, WU_POLICY_KEY, "WUServer") {
        let mut values = vec![
            (WU_POLICY_KEY, "WUServer"),
            (WU_AU_POLICY_KEY, "UseWUServer"),
        ];
        if registry::find(wu, WU_POLICY_KEY, "WUStatusServer").is_some() {
            values.push((WU_POLICY_KEY, "WUStatusServer"));
        }
        // Applies only when configured to connect to an intranet update service.
        if is_on(wu, WU_POLICY_KEY, DO_NOT_CONNECT) {
            values.push((WU_POLICY_KEY, DO_NOT_CONNECT));
        }
        hits.push(PolicyHit {
            id: "tweak_policy_wsus",
            title: "Windows Update is pointed at a WSUS server",
            severity: Severity::Critical,
            description: "A policy sends Windows Update to a company update server (WSUS) instead of Microsoft. On a PC outside that company, updates, optional features and .NET installs fail because nobody answers.",
            values,
        });
    }

    if RULE_WU_ACCESS_DISABLED.trigger.matches_in(
        wu,
        WU_POLICY_KEY,
        RULE_WU_ACCESS_DISABLED.value_name,
    ) {
        hits.push(PolicyHit {
            id: "tweak_policy_wu_blocked",
            title: "Windows Update is blocked by policy",
            severity: Severity::Critical,
            description: "A policy turns off access to all Windows Update features. Security updates stop, and so do the repairs DISM downloads from Windows Update.",
            values: vec![(WU_POLICY_KEY, RULE_WU_ACCESS_DISABLED.value_name)],
        });
    }

    if RULE_WU_CHECK_HIDDEN
        .trigger
        .matches_in(wu, WU_POLICY_KEY, RULE_WU_CHECK_HIDDEN.value_name)
    {
        hits.push(PolicyHit {
            id: WU_CHECK_HIDDEN,
            title: "'Check for updates' is switched off by policy",
            severity: Severity::Info,
            description: "A policy switches off 'Check for updates' in Settings, so updates cannot be looked for by hand. Windows still scans for, downloads and installs updates in the background.",
            values: vec![(WU_POLICY_KEY, RULE_WU_CHECK_HIDDEN.value_name)],
        });
    }

    if RULE_NO_AUTO_UPDATE
        .trigger
        .matches_in(wu, WU_AU_POLICY_KEY, RULE_NO_AUTO_UPDATE.value_name)
    {
        hits.push(PolicyHit {
            id: "tweak_policy_no_auto_update",
            title: "Automatic updates are switched off by policy",
            severity: Severity::Warning,
            description: "A policy stops Windows from installing updates on its own. Security fixes arrive only when someone remembers to install them by hand.",
            values: vec![(WU_AU_POLICY_KEY, RULE_NO_AUTO_UPDATE.value_name)],
        });
    }

    if edition.is_some_and(store_policies_apply) {
        let remove = is_on(store, STORE_POLICY_KEY, "RemoveWindowsStore");
        let apps = is_on(store, STORE_POLICY_KEY, "DisableStoreApps");
        let found = match (remove, apps) {
            (false, false) => None,
            (true, false) => Some((
                "The Microsoft Store is switched off by policy",
                "A policy turns the Microsoft Store app off, so apps cannot be installed from it.",
            )),
            (false, true) => Some((
                "Microsoft Store apps are switched off by policy",
                "A policy keeps every app from the Microsoft Store from starting, the ones Windows came with included.",
            )),
            (true, true) => Some((
                "The Microsoft Store is switched off by policy",
                "A policy turns the Microsoft Store app off, so apps cannot be installed from it, and another keeps every app from the Store from starting, the ones Windows came with included.",
            )),
        };
        if let Some((title, description)) = found {
            hits.push(PolicyHit {
                id: "tweak_policy_store_off",
                title,
                severity: Severity::Warning,
                description,
                values: [
                    (remove, (STORE_POLICY_KEY, "RemoveWindowsStore")),
                    (apps, (STORE_POLICY_KEY, "DisableStoreApps")),
                ]
                .into_iter()
                .filter_map(|(on, value)| on.then_some(value))
                .collect(),
            });
        }
    }

    hits
}

/// Build the `DisableRegistryTools` policy hit for the given keys (`HKCU` and/or `HKLM`).
pub fn disable_regedit_policy_hit(keys: &[&'static str]) -> Option<PolicyHit> {
    if keys.is_empty() {
        return None;
    }
    Some(PolicyHit {
        id: POLICY_DISABLE_REGEDIT_ID,
        title: "Registry Editor is disabled by policy",
        severity: Severity::Warning,
        description: "A registry policy (DisableRegistryTools) blocks regedit and registry editing tools. Malware and lockdown tools commonly set this on standalone PCs.",
        values: keys
            .iter()
            .map(|&k| (k, RULE_DISABLE_REGEDIT.value_name))
            .collect(),
    })
}

/// Evaluate non-domain tool locks (`DisableTaskMgr`, `DisableRegistryTools`,
/// `DisableCMD`) and `AppPrivacy` microphone/camera hard-deny (`== 2`) for
/// online diagnostics using the shared [`PolicyRule`] definitions.
pub fn tool_and_privacy_policy_hits(
    hkcu_sys: &[RegKeyValues],
    hklm_sys: &[RegKeyValues],
    hkcu_win_sys: &[RegKeyValues],
    hklm_win_sys: &[RegKeyValues],
    app_privacy: &[RegKeyValues],
) -> Vec<PolicyHit> {
    let mut hits = Vec::new();

    let mut taskmgr_vals = Vec::new();
    if RULE_DISABLE_TASKMGR.trigger.matches_in(
        hkcu_sys,
        HKCU_SYSTEM_POLICY_KEY,
        RULE_DISABLE_TASKMGR.value_name,
    ) {
        taskmgr_vals.push((HKCU_SYSTEM_POLICY_KEY, RULE_DISABLE_TASKMGR.value_name));
    }
    if RULE_DISABLE_TASKMGR.trigger.matches_in(
        hklm_sys,
        HKLM_SYSTEM_POLICY_KEY,
        RULE_DISABLE_TASKMGR.value_name,
    ) {
        taskmgr_vals.push((HKLM_SYSTEM_POLICY_KEY, RULE_DISABLE_TASKMGR.value_name));
    }
    if !taskmgr_vals.is_empty() {
        hits.push(PolicyHit {
            id: POLICY_DISABLE_TASKMGR_ID,
            title: "Task Manager is disabled by policy",
            severity: Severity::Warning,
            description: "A registry policy (DisableTaskMgr) blocks Task Manager from opening. Malware and aggressive lockdown scripts commonly set this on standalone PCs.",
            values: taskmgr_vals,
        });
    }

    let mut regedit_keys = Vec::new();
    if RULE_DISABLE_REGEDIT.trigger.matches_in(
        hkcu_sys,
        HKCU_SYSTEM_POLICY_KEY,
        RULE_DISABLE_REGEDIT.value_name,
    ) {
        regedit_keys.push(HKCU_SYSTEM_POLICY_KEY);
    }
    if RULE_DISABLE_REGEDIT.trigger.matches_in(
        hklm_sys,
        HKLM_SYSTEM_POLICY_KEY,
        RULE_DISABLE_REGEDIT.value_name,
    ) {
        regedit_keys.push(HKLM_SYSTEM_POLICY_KEY);
    }
    if let Some(hit) = disable_regedit_policy_hit(&regedit_keys) {
        hits.push(hit);
    }

    let mut cmd_vals = Vec::new();
    if RULE_DISABLE_CMD.trigger.matches_in(
        hkcu_win_sys,
        HKCU_WINDOWS_SYSTEM_POLICY_KEY,
        RULE_DISABLE_CMD.value_name,
    ) {
        cmd_vals.push((HKCU_WINDOWS_SYSTEM_POLICY_KEY, RULE_DISABLE_CMD.value_name));
    }
    if RULE_DISABLE_CMD.trigger.matches_in(
        hklm_win_sys,
        HKLM_WINDOWS_SYSTEM_POLICY_KEY,
        RULE_DISABLE_CMD.value_name,
    ) {
        cmd_vals.push((HKLM_WINDOWS_SYSTEM_POLICY_KEY, RULE_DISABLE_CMD.value_name));
    }
    if !cmd_vals.is_empty() {
        hits.push(PolicyHit {
            id: POLICY_DISABLE_CMD_ID,
            title: "Command Prompt is disabled by policy",
            severity: Severity::Warning,
            description: "A registry policy (DisableCMD) blocks Command Prompt (and optionally batch scripts) from running. Lockdown tools or malware set this on standalone PCs.",
            values: cmd_vals,
        });
    }

    if RULE_APP_PRIVACY_MIC.trigger.matches_in(
        app_privacy,
        APP_PRIVACY_POLICY_KEY,
        RULE_APP_PRIVACY_MIC.value_name,
    ) {
        hits.push(PolicyHit {
            id: POLICY_APP_PRIVACY_MIC_ID,
            title: "Microphone access is force-denied for apps by policy",
            severity: Severity::Warning,
            description: "An AppPrivacy policy (LetAppsAccessMicrophone = 2) blocks all apps from using the microphone, greying out the toggle in Windows Settings. Privacy/debloat tools commonly set this.",
            values: vec![(APP_PRIVACY_POLICY_KEY, RULE_APP_PRIVACY_MIC.value_name)],
        });
    }

    if RULE_APP_PRIVACY_CAMERA.trigger.matches_in(
        app_privacy,
        APP_PRIVACY_POLICY_KEY,
        RULE_APP_PRIVACY_CAMERA.value_name,
    ) {
        hits.push(PolicyHit {
            id: POLICY_APP_PRIVACY_CAMERA_ID,
            title: "Camera access is force-denied for apps by policy",
            severity: Severity::Warning,
            description: "An AppPrivacy policy (LetAppsAccessCamera = 2) blocks all apps from using the camera, greying out the toggle in Windows Settings. Privacy/debloat tools commonly set this.",
            values: vec![(APP_PRIVACY_POLICY_KEY, RULE_APP_PRIVACY_CAMERA.value_name)],
        });
    }

    hits
}
