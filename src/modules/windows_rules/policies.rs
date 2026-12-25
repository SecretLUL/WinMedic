//! Shared Windows policy and TLS 1.2 rules for online [`crate::modules::tweaks`]
//! and offline WinRE [`crate::modules::offline`] checks.

use super::engine::{RegCheck, RegCondition, RegFix, RegRoot, RegRule, ServiceRule};
use crate::engine::issue::{RepairBenefit, RiskScore, Severity};
use crate::utils::registry::{self, RegKeyValues, WU_POLICY_KEY};
use crate::utils::service::StartMode;
use RegCondition::{DwordEq, DwordNonZero};
use RegFix::{AdviceOnly, DeleteValue, SetDword};
use RepairBenefit::{Internet, Updates, WindowsParts};
use Severity::{Critical, Info, Warning};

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
pub const TLS12_CLIENT_SUBKEY: &str =
    r"Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.2\Client";

pub const HKCU_SYSTEM_POLICY_KEY: &str =
    r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
pub const HKLM_SYSTEM_POLICY_KEY: &str =
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
pub const HKCU_WINDOWS_SYSTEM_POLICY_KEY: &str = r"HKCU\SOFTWARE\Policies\Microsoft\Windows\System";
pub const HKLM_WINDOWS_SYSTEM_POLICY_KEY: &str = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\System";
pub const APP_PRIVACY_POLICY_KEY: &str = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy";
pub const WU_AU_POLICY_KEY: &str = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU";
pub const STORE_POLICY_KEY: &str = r"HKLM\SOFTWARE\Policies\Microsoft\WindowsStore";
pub const AUTH_ROOT_POLICY_KEY: &str =
    r"HKLM\SOFTWARE\Policies\Microsoft\SystemCertificates\AuthRoot";
pub const TLS12_CLIENT_KEY: &str =
    r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.2\Client";
pub const DO_NOT_CONNECT: &str = "DoNotConnectToWindowsUpdateInternetLocations";

pub const WU_CHECK_HIDDEN: &str = "tweak_policy_wu_check_hidden";
pub const POLICY_DISABLE_TASKMGR_ID: &str = "tweak_policy_disable_taskmgr";
pub const POLICY_DISABLE_REGEDIT_ID: &str = "tweak_policy_disable_regedit";
pub const POLICY_DISABLE_CMD_ID: &str = "tweak_policy_disable_cmd";
pub const POLICY_APP_PRIVACY_MIC_ID: &str = "tweak_policy_app_privacy_mic";
pub const POLICY_APP_PRIVACY_CAMERA_ID: &str = "tweak_policy_app_privacy_camera";
pub const POLICY_DISABLE_ROOT_AUTO_UPDATE_ID: &str = "tweak_policy_disable_root_auto_update";
pub const TLS12_DISABLED_ID: &str = "tweak_tls12_disabled";

const LM: RegRoot = RegRoot::HklmSoftware;
const CU: RegRoot = RegRoot::HkcuSoftware;
const CCS: RegRoot = RegRoot::HklmSystemCcs;
const SYS: &str = SYSTEM_POLICY_SUBKEY;
const WSYS: &str = WINDOWS_SYSTEM_POLICY_SUBKEY;
const PRIV: &str = APP_PRIVACY_POLICY_SUBKEY;
const WU: &str = WU_POLICY_SUBKEY;
const WUAU: &str = WU_AU_POLICY_SUBKEY;
const DEF: &str = DEFENDER_POLICY_SUBKEY;
const RTP: &str = DEFENDER_RTP_POLICY_SUBKEY;
const AUTH: &str = AUTH_ROOT_POLICY_SUBKEY;

const fn rc(r: RegRoot, s: &'static str, v: &'static str, f: RegCondition, x: RegFix) -> RegCheck {
    RegCheck {
        root: r,
        subkey: s,
        value: v,
        fault: f,
        fix: x,
    }
}

const fn online(
    id: &'static str,
    title: &'static str,
    severity: Severity,
    description: &'static str,
    benefit: Option<RepairBenefit>,
    backup_value: bool,
    checks: &'static [RegCheck],
) -> RegRule {
    RegRule {
        id,
        category: "Tweaks & Policies",
        title,
        severity,
        risk: RiskScore::Medium,
        description,
        recommendation: "Remove the policy values after a registry backup",
        benefit,
        requires_reboot: false,
        selected_by_default: false,
        backup_value,
        checks,
    }
}

const fn offline(
    id: &'static str,
    title: &'static str,
    severity: Severity,
    description: &'static str,
    checks: &'static [RegCheck],
) -> RegRule {
    RegRule {
        id,
        category: "Offline Policies",
        title,
        severity,
        risk: RiskScore::Medium,
        description,
        recommendation: "Remove or reset the policy value in the offline SOFTWARE hive after backing up the key",
        benefit: None,
        requires_reboot: false,
        selected_by_default: false,
        backup_value: false,
        checks,
    }
}

/// SCHANNEL TLS 1.2 Client rule (enabled by default when absent).
pub const TLS12_CLIENT_RULE: RegRule = RegRule {
    id: TLS12_DISABLED_ID,
    category: "Tweaks & Policies",
    title: "TLS 1.2 client protocol is disabled in SCHANNEL",
    severity: Critical,
    risk: RiskScore::High,
    description: "Windows SCHANNEL disables outgoing TLS 1.2 connections. Modern HTTPS websites, Windows Update, Microsoft Store, and app updaters require TLS 1.2 and fail with connection or handshake errors when it is switched off.",
    recommendation: "Back up the SCHANNEL TLS 1.2 Client key, re-enable TLS 1.2, and restart Windows",
    benefit: Some(Internet),
    requires_reboot: true,
    selected_by_default: false,
    backup_value: false,
    checks: &[
        rc(CCS, TLS12_CLIENT_SUBKEY, "Enabled", DwordEq(0), SetDword(1)),
        rc(
            CCS,
            TLS12_CLIENT_SUBKEY,
            "DisabledByDefault",
            DwordNonZero,
            SetDword(0),
        ),
    ],
};

// `DisableRegistryTools` / `DisableCMD` match any non-zero DWORD (both 1 and 2).
pub const POLICY_REG_RULES: &[RegRule] = &[
    online(
        "tweak_policy_wu_blocked",
        "Windows Update is blocked by policy",
        Critical,
        "A policy turns off access to all Windows Update features. Security updates stop, and so do the repairs DISM downloads from Windows Update. If this PC belongs to an organisation, ask its IT before changing it.",
        Some(Updates),
        false,
        &[rc(
            LM,
            WU,
            "DisableWindowsUpdateAccess",
            DwordEq(1),
            DeleteValue,
        )],
    ),
    online(
        WU_CHECK_HIDDEN,
        "'Check for updates' is switched off by policy",
        Info,
        "A policy switches off 'Check for updates' in Settings, so updates cannot be looked for by hand. Windows still scans for, downloads and installs updates in the background. If this PC belongs to an organisation, ask its IT before changing it.",
        None,
        false,
        &[rc(LM, WU, "SetDisableUXWUAccess", DwordEq(1), DeleteValue)],
    ),
    online(
        "tweak_policy_no_auto_update",
        "Automatic updates are switched off by policy",
        Warning,
        "A policy stops Windows from installing updates on its own. Security fixes arrive only when someone remembers to install them by hand. If this PC belongs to an organisation, ask its IT before changing it.",
        Some(Updates),
        false,
        &[rc(LM, WUAU, "NoAutoUpdate", DwordEq(1), DeleteValue)],
    ),
    online(
        POLICY_DISABLE_TASKMGR_ID,
        "Task Manager is disabled by policy",
        Warning,
        "A registry policy (DisableTaskMgr) blocks Task Manager from opening. Malware and aggressive lockdown scripts commonly set this on standalone PCs. If this PC belongs to an organisation, ask its IT before changing it.",
        Some(WindowsParts),
        false,
        &[
            rc(CU, SYS, "DisableTaskMgr", DwordEq(1), DeleteValue),
            rc(LM, SYS, "DisableTaskMgr", DwordEq(1), DeleteValue),
        ],
    ),
    online(
        POLICY_DISABLE_REGEDIT_ID,
        "Registry Editor is disabled by policy",
        Warning,
        "A registry policy (DisableRegistryTools) blocks regedit and registry editing tools. Malware and lockdown tools commonly set this on standalone PCs. If this PC belongs to an organisation, ask its IT before changing it.",
        Some(WindowsParts),
        true,
        &[
            rc(CU, SYS, "DisableRegistryTools", DwordNonZero, DeleteValue),
            rc(LM, SYS, "DisableRegistryTools", DwordNonZero, DeleteValue),
        ],
    ),
    online(
        POLICY_DISABLE_CMD_ID,
        "Command Prompt is disabled by policy",
        Warning,
        "A registry policy (DisableCMD) blocks Command Prompt (and optionally batch scripts) from running. Lockdown tools or malware set this on standalone PCs. If this PC belongs to an organisation, ask its IT before changing it.",
        Some(WindowsParts),
        false,
        &[
            rc(CU, WSYS, "DisableCMD", DwordNonZero, DeleteValue),
            rc(LM, WSYS, "DisableCMD", DwordNonZero, DeleteValue),
        ],
    ),
    online(
        POLICY_APP_PRIVACY_MIC_ID,
        "Microphone access is force-denied for apps by policy",
        Warning,
        "An AppPrivacy policy (LetAppsAccessMicrophone = 2) blocks all apps from using the microphone, greying out the toggle in Windows Settings. Privacy/debloat tools commonly set this. If this PC belongs to an organisation, ask its IT before changing it.",
        Some(WindowsParts),
        false,
        &[rc(
            LM,
            PRIV,
            "LetAppsAccessMicrophone",
            DwordEq(2),
            DeleteValue,
        )],
    ),
    online(
        POLICY_APP_PRIVACY_CAMERA_ID,
        "Camera access is force-denied for apps by policy",
        Warning,
        "An AppPrivacy policy (LetAppsAccessCamera = 2) blocks all apps from using the camera, greying out the toggle in Windows Settings. Privacy/debloat tools commonly set this. If this PC belongs to an organisation, ask its IT before changing it.",
        Some(WindowsParts),
        false,
        &[rc(LM, PRIV, "LetAppsAccessCamera", DwordEq(2), DeleteValue)],
    ),
    online(
        POLICY_DISABLE_ROOT_AUTO_UPDATE_ID,
        "Automatic root certificate updates are disabled by policy",
        Warning,
        "A policy (DisableRootAutoUpdate = 1) stops Windows from fetching updated root certificates. Over time, HTTPS websites, Windows Update, Microsoft Store, and signed installers fail with certificate trust errors. If this PC belongs to an organisation, ask its IT before changing it.",
        Some(Internet),
        false,
        &[rc(
            LM,
            AUTH,
            "DisableRootAutoUpdate",
            DwordEq(1),
            DeleteValue,
        )],
    ),
];

pub fn policy_rule_by_id(id: &str) -> Option<&'static RegRule> {
    POLICY_REG_RULES.iter().find(|rule| rule.id == id)
}

/// Offline `SOFTWARE` hive policy rules sharing the exact [`RegCondition`] semantics as online checks.
pub const OFFLINE_POLICY_RULES: &[RegRule] = &[
    offline(
        "offline_policy_disable_taskmgr",
        "Offline policy disables Task Manager (DisableTaskMgr)",
        Warning,
        "The offline SOFTWARE hive contains a policy blocking Task Manager from opening.",
        &[rc(LM, SYS, "DisableTaskMgr", DwordEq(1), AdviceOnly)],
    ),
    offline(
        "offline_policy_disable_regedit",
        "Offline policy disables Registry Editor (DisableRegistryTools)",
        Warning,
        "The offline SOFTWARE hive contains a policy blocking Registry Editor (regedit).",
        &[rc(
            LM,
            SYS,
            "DisableRegistryTools",
            DwordNonZero,
            AdviceOnly,
        )],
    ),
    offline(
        "offline_policy_disable_cmd",
        "Offline policy disables Command Prompt (DisableCMD)",
        Warning,
        "The offline SOFTWARE hive contains a policy blocking cmd.exe / batch scripts.",
        &[rc(LM, WSYS, "DisableCMD", DwordNonZero, AdviceOnly)],
    ),
    offline(
        "offline_policy_wu_disabled",
        "Offline policy disables automatic Windows Updates (NoAutoUpdate)",
        Warning,
        "The offline SOFTWARE hive disables automatic Windows Updates via Group Policy.",
        &[rc(LM, WUAU, "NoAutoUpdate", DwordEq(1), AdviceOnly)],
    ),
    offline(
        "offline_policy_wu_access_disabled",
        "Offline policy blocks Windows Update access (DisableWindowsUpdateAccess)",
        Warning,
        "The offline SOFTWARE hive blocks access to Windows Update features.",
        &[rc(
            LM,
            WU,
            "DisableWindowsUpdateAccess",
            DwordEq(1),
            AdviceOnly,
        )],
    ),
    offline(
        "offline_policy_defender_disabled",
        "Offline policy disables Microsoft Defender (DisableAntiSpyware)",
        Critical,
        "The offline SOFTWARE hive disables Microsoft Defender Antivirus via policy.",
        &[rc(LM, DEF, "DisableAntiSpyware", DwordEq(1), AdviceOnly)],
    ),
    offline(
        "offline_policy_defender_rtp_disabled",
        "Offline policy disables Defender real-time protection",
        Warning,
        "The offline SOFTWARE hive turns off Microsoft Defender real-time monitoring via policy.",
        &[rc(
            LM,
            RTP,
            "DisableRealtimeMonitoring",
            DwordEq(1),
            AdviceOnly,
        )],
    ),
    offline(
        "offline_policy_authroot_disabled",
        "Offline policy disables root certificate updates (DisableRootAutoUpdate)",
        Warning,
        "The offline SOFTWARE hive prevents Windows from updating trusted root certificates, which breaks HTTPS/TLS connections and Windows Update.",
        &[rc(
            LM,
            AUTH,
            "DisableRootAutoUpdate",
            DwordEq(1),
            AdviceOnly,
        )],
    ),
];

const fn off_svc(
    name: &'static str,
    display: &'static str,
    restore: StartMode,
    severity: Severity,
    impact: &'static str,
) -> ServiceRule {
    ServiceRule {
        name,
        display,
        restore,
        severity,
        impact,
    }
}

/// Critical services checked for `Start = 4` (Disabled) in offline `SYSTEM` hives.
pub const OFFLINE_CRITICAL_SERVICES: &[ServiceRule] = &[
    off_svc(
        "RpcSs",
        "Remote Procedure Call (RPC)",
        StartMode::Auto,
        Critical,
        "Core boot/logon subsystems depend on RPC.",
    ),
    off_svc(
        "EventLog",
        "Windows Event Log",
        StartMode::Auto,
        Warning,
        "Crash and boot failures cannot be logged.",
    ),
    off_svc(
        "TrustedInstaller",
        "Windows Modules Installer",
        StartMode::Demand,
        Warning,
        "DISM, SFC, and updates cannot run.",
    ),
    off_svc(
        "wuauserv",
        "Windows Update",
        StartMode::Demand,
        Warning,
        "Updates and online DISM repairs cannot run.",
    ),
    off_svc(
        "VSS",
        "Volume Shadow Copy",
        StartMode::Demand,
        Warning,
        "Restore points and shadow copies cannot be created.",
    ),
    off_svc(
        "Dhcp",
        "DHCP Client",
        StartMode::Auto,
        Warning,
        "Adapters cannot obtain IP addresses automatically.",
    ),
    off_svc(
        "Dnscache",
        "DNS Client",
        StartMode::Auto,
        Warning,
        "Domain name resolution fails.",
    ),
    off_svc(
        "WinDefend",
        "Microsoft Defender Antivirus",
        StartMode::Auto,
        Warning,
        "Built-in antivirus protection is disabled.",
    ),
    off_svc(
        "BFE",
        "Base Filtering Engine",
        StartMode::Auto,
        Warning,
        "Firewall and IPsec networking depend on BFE.",
    ),
    off_svc(
        "CryptSvc",
        "Cryptographic Services",
        StartMode::Auto,
        Warning,
        "Signatures, updates, and TLS validation fail.",
    ),
];

/// Whether Windows of `edition_id` (`EditionID`) enforces Store removal policies.
pub fn store_policies_apply(edition_id: &str) -> bool {
    let e = edition_id.trim();
    ["Enterprise", "Education", "IoTEnterprise"]
        .iter()
        .any(|p| e.get(..p.len()).is_some_and(|s| s.eq_ignore_ascii_case(p)))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyHit {
    pub id: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    pub description: &'static str,
    pub values: Vec<(&'static str, &'static str)>,
}

pub fn is_on(keys: &[RegKeyValues], key: &str, name: &str) -> bool {
    DwordEq(1).matches(registry::find(keys, key, name))
}

fn online_key(root: RegRoot, subkey: &str) -> &'static str {
    match (root, subkey) {
        (LM, WU) => WU_POLICY_KEY,
        (LM, WUAU) => WU_AU_POLICY_KEY,
        (LM, SYS) => HKLM_SYSTEM_POLICY_KEY,
        (CU, SYS) => HKCU_SYSTEM_POLICY_KEY,
        (LM, WSYS) => HKLM_WINDOWS_SYSTEM_POLICY_KEY,
        (CU, WSYS) => HKCU_WINDOWS_SYSTEM_POLICY_KEY,
        (LM, PRIV) => APP_PRIVACY_POLICY_KEY,
        (LM, AUTH) => AUTH_ROOT_POLICY_KEY,
        _ => "",
    }
}

fn hit_from_rule<'a>(
    rule: &RegRule,
    keys_for: impl Fn(&RegCheck) -> &'a [RegKeyValues],
) -> Option<PolicyHit> {
    let values: Vec<_> = rule
        .checks
        .iter()
        .filter_map(|c| {
            let k = online_key(c.root, c.subkey);
            c.fault
                .matches(registry::find(keys_for(c), k, c.value))
                .then_some((k, c.value))
        })
        .collect();
    (!values.is_empty()).then_some(PolicyHit {
        id: rule.id,
        title: rule.title,
        severity: rule.severity,
        description: rule.description,
        values,
    })
}

pub fn wu_and_store_policy_hits(
    wu: &[RegKeyValues],
    store: &[RegKeyValues],
    edition: Option<&str>,
) -> Vec<PolicyHit> {
    let mut hits = Vec::new();
    let has_wsus =
        registry::find(wu, WU_POLICY_KEY, "WUServer").is_some_and(|v| !v.data.trim().is_empty());
    if is_on(wu, WU_AU_POLICY_KEY, "UseWUServer") && has_wsus {
        let mut values = vec![
            (WU_POLICY_KEY, "WUServer"),
            (WU_AU_POLICY_KEY, "UseWUServer"),
        ];
        if registry::find(wu, WU_POLICY_KEY, "WUStatusServer").is_some() {
            values.push((WU_POLICY_KEY, "WUStatusServer"));
        }
        if is_on(wu, WU_POLICY_KEY, DO_NOT_CONNECT) {
            values.push((WU_POLICY_KEY, DO_NOT_CONNECT));
        }
        hits.push(PolicyHit {
            id: "tweak_policy_wsus",
            title: "Windows Update is pointed at a WSUS server",
            severity: Critical,
            description: "A policy sends Windows Update to a company update server (WSUS) instead of Microsoft. On a PC outside that company, updates, optional features and .NET installs fail because nobody answers.",
            values,
        });
    }
    for id in [
        "tweak_policy_wu_blocked",
        WU_CHECK_HIDDEN,
        "tweak_policy_no_auto_update",
    ] {
        if let Some(hit) = policy_rule_by_id(id).and_then(|r| hit_from_rule(r, |_| wu)) {
            hits.push(hit);
        }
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
                severity: Warning,
                description,
                values: [
                    (remove, (STORE_POLICY_KEY, "RemoveWindowsStore")),
                    (apps, (STORE_POLICY_KEY, "DisableStoreApps")),
                ]
                .into_iter()
                .filter_map(|(on, v)| on.then_some(v))
                .collect(),
            });
        }
    }
    hits
}

pub fn tool_and_privacy_policy_hits(
    hkcu_sys: &[RegKeyValues],
    hklm_sys: &[RegKeyValues],
    hkcu_win_sys: &[RegKeyValues],
    hklm_win_sys: &[RegKeyValues],
    app_privacy: &[RegKeyValues],
) -> Vec<PolicyHit> {
    let pick = |c: &RegCheck| match (c.root, c.subkey) {
        (CU, SYS) => hkcu_sys,
        (LM, SYS) => hklm_sys,
        (CU, WSYS) => hkcu_win_sys,
        (LM, WSYS) => hklm_win_sys,
        (LM, PRIV) => app_privacy,
        _ => &[],
    };
    [
        POLICY_DISABLE_TASKMGR_ID,
        POLICY_DISABLE_REGEDIT_ID,
        POLICY_DISABLE_CMD_ID,
        POLICY_APP_PRIVACY_MIC_ID,
        POLICY_APP_PRIVACY_CAMERA_ID,
    ]
    .into_iter()
    .filter_map(|id| policy_rule_by_id(id).and_then(|r| hit_from_rule(r, pick)))
    .collect()
}
