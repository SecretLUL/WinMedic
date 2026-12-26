use crate::engine::issue::{Issue, RepairBenefit, RiskScore, Severity};
use crate::modules::windows_rules::{
    RuleTarget, ServiceRule, ServiceTarget, evaluate_service_rule, fix_service_rule_in_registry,
};
use crate::modules::{ModuleConfig, ModuleProgress, Unchecked, send_progress};
use crate::utils::cmd::CommandRunner;
use crate::utils::registry::SafeRegistry;
pub(super) use crate::utils::service::StartMode;
use crate::utils::service::{self, EnableError, EnableStartOutcome, StartAfterEnable};
use Severity::{Critical, Info, Warning};
use StartMode::{Auto, DelayedAuto, Demand};
use std::time::Duration;
use tokio::sync::mpsc::Sender;

pub(super) const CORE_SERVICES_NOT_CHECKED: &str =
    "Some core Windows services were not checked: their start types could not be read.";
pub(super) const CONDITIONAL_SERVICES_NOT_CHECKED: &str = "Wireless and Bluetooth services were not checked: physical adapter hardware could not be queried.";

pub(super) struct CoreService {
    pub(super) name: &'static str,
    pub(super) display: &'static str,
    pub(super) restore: StartMode,
    pub(super) breaks: &'static str,
    pub(super) severity: Severity,
    pub(super) often_deliberate: bool,
    /// `sc config` returns error 5 even for admins; repair writes `Start` in the registry.
    pub(super) start_in_registry: bool,
}

impl CoreService {
    pub(super) const fn as_rule(&self) -> ServiceRule {
        ServiceRule {
            name: self.name,
            display: self.display,
            restore: self.restore,
            severity: self.severity,
            impact: self.breaks,
        }
    }
}

macro_rules! core_svcs {
    ($($name:expr, $display:expr, $restore:ident, $sev:ident, $delib:expr, $reg:expr, $breaks:expr;)*) => {
        &[$(CoreService {
            name: $name, display: $display, restore: $restore, breaks: $breaks,
            severity: $sev, often_deliberate: $delib, start_in_registry: $reg,
        }),*]
    };
}

/// Core services checked on every PC (wuauserv/bits/cryptsvc live in Update, vss in Integrity).
pub(super) const CORE_SERVICES: &[CoreService] = core_svcs! {
    "Dhcp", "DHCP Client", Auto, Critical, false, false, "The PC asks the router for no IP address, so it has no network and no internet.";
    "Dnscache", "DNS Client", Auto, Critical, false, true, "Names no longer resolve reliably: websites, updates and sign-ins fail while the network itself works.";
    "nsi", "Network Store Interface Service", Auto, Critical, false, false, "Windows loses track of its network adapters; the network icon shows no connection.";
    "Wcmsvc", "Windows Connection Manager", Auto, Critical, false, false, "Wi-Fi networks cannot be joined and connections drop between networks.";
    "BFE", "Base Filtering Engine", Auto, Critical, false, true, "The firewall, IPsec and most VPN clients stop working.";
    "mpssvc", "Windows Defender Firewall", Auto, Warning, false, true, "The firewall is off, and Store apps that register firewall rules fail to install.";
    "EventLog", "Windows Event Log", Auto, Critical, false, false, "Crashes, update failures and driver faults leave no trace, and services that depend on the log do not start.";
    "Winmgmt", "Windows Management Instrumentation", Auto, Critical, false, false, "System information, many drivers' tools and several of WinMedic's own checks get no answers.";
    "AudioSrv", "Windows Audio", Auto, Warning, false, false, "There is no sound, and the volume icon shows a red cross.";
    "AudioEndpointBuilder", "Windows Audio Endpoint Builder", Auto, Warning, false, false, "Windows finds no playback or recording devices, so there is no sound.";
    "LanmanWorkstation", "Workstation", Auto, Warning, false, false, "Network shares, mapped drives and network printers are unreachable.";
    "UsoSvc", "Update Orchestrator Service", Demand, Critical, false, false, "Windows Update never scans, downloads or installs anything, without saying why.";
    "TrustedInstaller", "Windows Modules Installer", Demand, Critical, false, false, "Updates cannot install and SFC cannot repair system files.";
    "msiserver", "Windows Installer", Demand, Warning, false, true, "Every .msi setup fails, including installers of drivers and runtimes.";
    "AppXSvc", "AppX Deployment Service", Demand, Warning, false, true, "Store apps cannot install or update, and Settings, Start or the Store may not open.";
    "ClipSVC", "Client License Service", Demand, Warning, false, true, "Store apps refuse to start with a licence error.";
    "InstallService", "Microsoft Store Install Service", Demand, Warning, false, false, "Downloads from the Microsoft Store never start.";
    "wlidsvc", "Microsoft Account Sign-in Assistant", Demand, Warning, false, false, "Signing in with a Microsoft account fails in Windows, the Store and Office.";
    "TokenBroker", "Web Account Manager", Demand, Warning, false, false, "The Store, Office and other apps cannot sign in and keep asking for credentials.";
    "NlaSvc", "Network Location Awareness", Demand, Warning, false, false, "Windows reports 'No internet' on a working connection, and apps that trust that report stay offline.";
    "netprofm", "Network List Service", Demand, Warning, false, false, "The network icon and the network profile (public/private) stop working.";
    "W32Time", "Windows Time", Demand, Warning, false, false, "The clock drifts, and a clock that is off by minutes breaks HTTPS, sign-ins and updates.";
    "WSearch", "Windows Search", DelayedAuto, Info, true, false, "Search in Start, Settings, Explorer and Outlook finds little or nothing.";
    "DoSvc", "Delivery Optimization", Demand, Info, true, false, "Windows Update and Store downloads can stall at 0 %.";
};

pub(super) fn service_issue_id(name: &str) -> String {
    format!("tweak_svc_{}", name.to_ascii_lowercase())
}

pub(super) fn service_benefit(name: &str) -> RepairBenefit {
    match name.to_ascii_lowercase().as_str() {
        "usosvc" | "trustedinstaller" => RepairBenefit::Updates,
        "dhcp" | "dnscache" | "nsi" | "wcmsvc" | "wlansvc" => RepairBenefit::Internet,
        "bthserv" => RepairBenefit::Devices,
        _ => RepairBenefit::WindowsParts,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HardwareRequirement {
    PhysicalWlan,
    PhysicalBluetooth,
}

pub(super) struct ConditionalService {
    pub(super) service: CoreService,
    pub(super) hardware: HardwareRequirement,
}

pub(super) const CONDITIONAL_SERVICES: &[ConditionalService] = &[
    ConditionalService {
        service: CoreService {
            name: "WlanSvc",
            display: "WLAN AutoConfig",
            restore: Auto,
            breaks: "Wi-Fi disappears from Settings and the taskbar, and this PC cannot see or join wireless networks.",
            severity: Warning,
            often_deliberate: false,
            start_in_registry: false,
        },
        hardware: HardwareRequirement::PhysicalWlan,
    },
    ConditionalService {
        service: CoreService {
            name: "bthserv",
            display: "Bluetooth Support Service",
            restore: Demand,
            breaks: "Bluetooth devices cannot be paired, connected or discovered.",
            severity: Warning,
            often_deliberate: false,
            start_in_registry: false,
        },
        hardware: HardwareRequirement::PhysicalBluetooth,
    },
];

pub(super) fn service_for_issue(issue_id: &str) -> Option<&'static CoreService> {
    CORE_SERVICES
        .iter()
        .chain(CONDITIONAL_SERVICES.iter().map(|c| &c.service))
        .find(|s| service_issue_id(s.name) == issue_id)
}

pub(super) const WIRELESS_HARDWARE_SCRIPT: &str = r#"$wlanOk = $false; $hasWlan = $false; $btOk = $false; $hasBt = $false
try {
  $adapters = @(Get-CimInstance -Namespace 'root/StandardCimv2' -ClassName MSFT_NetAdapter -ErrorAction Stop)
  $wlanOk = $true
  $hasWlan = @($adapters | Where-Object { $_.HardwareInterface -eq $true -and ($_.NdisPhysicalMedium -in @(1, 9) -or $_.InterfaceType -eq 71) }).Count -gt 0
} catch {}
try {
  $bt = @(Get-CimInstance -ClassName Win32_PnPEntity -Filter "ClassGuid='{e0cbf06c-cd8b-4647-bb8a-263b43f0f974}'" -ErrorAction Stop)
  $btOk = $true
  $hasBt = @($bt | Where-Object { $_.PNPDeviceID -match '^(USB|PCI|ACPI|SD|UART)\\' }).Count -gt 0
} catch {}
[PSCustomObject]@{ wlan_ok = $wlanOk; has_wlan = $hasWlan; bt_ok = $btOk; has_bluetooth = $hasBt } | ConvertTo-Json -Compress"#;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Deserialize)]
pub struct WirelessHardware {
    #[serde(default)]
    pub wlan_ok: bool,
    #[serde(default)]
    pub has_wlan: bool,
    #[serde(default)]
    pub bt_ok: bool,
    #[serde(default)]
    pub has_bluetooth: bool,
}

pub fn parse_wireless_hardware(stdout: &str) -> Result<WirelessHardware, String> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Err("Wireless hardware CIM query returned empty output".to_string());
    }
    serde_json::from_str(trimmed)
        .map_err(|e| format!("Could not parse wireless hardware JSON: {e}"))
}

pub(super) const SERVICES_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Services";

pub(super) fn service_key(svc: &CoreService) -> String {
    format!(r"{SERVICES_KEY}\{}", svc.name)
}

fn service_issue(svc: &CoreService, cfg: &ModuleConfig) -> Issue {
    let found = format!("sc qc {}: START_TYPE 4 (DISABLED)", svc.name);
    let desc = format!(
        "The service '{}' ({}) is disabled. {} Tweak and debloat tools switch it off; Windows never does.",
        svc.display, svc.name, svc.breaks
    );
    if !svc.start_in_registry {
        let mut steps = vec![format!(
            "sc config {} start= {}",
            svc.name,
            svc.restore.sc_arg()
        )];
        if svc.restore != StartMode::Demand && cfg.auto_restart_services {
            steps.push(format!("net start {}", svc.name));
        }
        let mut i = super::tweak_issue(
            service_issue_id(svc.name),
            format!("Service '{}' is disabled", svc.display),
            svc.severity,
            RiskScore::Medium,
            desc,
            found,
            format!("Set '{}' back to {}", svc.display, svc.restore.label()),
            steps,
        )
        .with_benefit(service_benefit(svc.name));
        i.is_selected = !svc.often_deliberate;
        return i;
    }
    let key = service_key(svc);
    let mut steps = Vec::new();
    if cfg.auto_backup_registry {
        steps.push(format!("Back up Start of {key} to the registry backups"));
    }
    steps.extend([
        format!(
            "reg add {key} /v Start /t REG_DWORD /d {} /f",
            svc.restore.start_value()
        ),
        "Read Start back from the registry".into(),
        "Restart Windows: until then the service stays disabled".into(),
    ]);
    let mut i = super::tweak_issue(
        service_issue_id(svc.name),
        format!("Service '{}' is disabled", svc.display),
        svc.severity,
        RiskScore::High,
        desc,
        format!("{found}\nWindows refuses sc config for Administrators; repair sets {key}\\Start"),
        format!(
            "Set '{}' back to {} in the registry and restart Windows",
            svc.display,
            svc.restore.label()
        ),
        steps,
    )
    .with_benefit(service_benefit(svc.name))
    .with_requires_reboot(true)
    .with_repair_phase(crate::engine::issue::RepairPhase::PoliciesAndServices);
    i.is_selected = false;
    i
}

pub(super) async fn scan(
    runner: &dyn CommandRunner,
    cfg: &ModuleConfig,
    not_checked: &Unchecked,
    tx: &Option<Sender<ModuleProgress>>,
) -> Vec<Issue> {
    send_progress(
        tx,
        super::MODULE_ID,
        10,
        "Checking core Windows services...",
        Some("sc qc"),
    )
    .await;
    let (mut issues, mut disabled, mut total, mut unread) =
        (Vec::new(), 0usize, CORE_SERVICES.len(), 0usize);
    let target = ServiceTarget::OnlineScm(runner);
    for svc in CORE_SERVICES {
        match evaluate_service_rule(&target, &svc.as_rule()).await {
            Ok(true) => {
                disabled += 1;
                issues.push(service_issue(svc, cfg));
            }
            Ok(false) => {}
            Err(_) => unread += 1,
        }
    }
    let mut cond_off = Vec::new();
    for cond in CONDITIONAL_SERVICES {
        match evaluate_service_rule(&target, &cond.service.as_rule()).await {
            Ok(true) => cond_off.push(cond),
            Ok(false) => {}
            Err(_) => unread += 1,
        }
    }
    if !cond_off.is_empty() {
        let hw = match runner
            .query_powershell(WIRELESS_HARDWARE_SCRIPT, Duration::from_secs(20))
            .await
        {
            Ok(o) if o.success => parse_wireless_hardware(&o.stdout).ok(),
            _ => None,
        };
        match hw {
            Some(hw) => {
                let mut gap = false;
                for cond in cond_off {
                    let (ok, present) = match cond.hardware {
                        HardwareRequirement::PhysicalWlan => (hw.wlan_ok, hw.has_wlan),
                        HardwareRequirement::PhysicalBluetooth => (hw.bt_ok, hw.has_bluetooth),
                    };
                    if !ok {
                        gap = true;
                    } else if present {
                        total += 1;
                        disabled += 1;
                        issues.push(service_issue(&cond.service, cfg));
                    }
                }
                if gap {
                    not_checked.push(CONDITIONAL_SERVICES_NOT_CHECKED);
                }
            }
            None => not_checked.push(CONDITIONAL_SERVICES_NOT_CHECKED),
        }
    }
    if unread > 0 {
        not_checked.push(CORE_SERVICES_NOT_CHECKED);
    }
    send_progress(
        tx,
        super::MODULE_ID,
        35,
        "Core services checked",
        Some(&format!(
            "{disabled} of {total} core services disabled ({unread} unreadable)."
        )),
    )
    .await;
    issues
}

pub(super) async fn fix(
    svc: &CoreService,
    runner: &dyn CommandRunner,
    safe: &SafeRegistry,
    cfg: &ModuleConfig,
) -> Result<String, String> {
    if svc.start_in_registry {
        let msg = fix_service_rule_in_registry(&RuleTarget::Online(safe), &svc.as_rule()).await?;
        return Ok(format!(
            "{msg} Windows applies it when it restarts: restart Windows.{}",
            super::backup_note(
                cfg.auto_backup_registry,
                " Its old setting is in the registry backups."
            )
        ));
    }
    let start_after = if svc.restore == StartMode::Demand {
        StartAfterEnable::Skip
    } else {
        StartAfterEnable::IfAllowed(cfg.auto_restart_services)
    };
    let outcome = service::enable_service(runner, svc.name, svc.restore, start_after)
        .await
        .map_err(|err| match err {
            EnableError::ConfigFailed(e) | EnableError::ReadbackFailed(e) => e,
            EnableError::StillDisabled => format!(
                "Windows accepted the change but '{}' is still disabled - a group policy may enforce it",
                svc.name
            ),
            EnableError::ServiceMissing => format!(
                "Windows accepted the change for '{}' but its start type could not be verified (service not found)",
                svc.name
            ),
        })?;
    let set = format!(
        "'{}' is set to start {} again.",
        svc.display,
        svc.restore.label()
    );
    Ok(match outcome.start {
        EnableStartOutcome::NotRequested => set,
        EnableStartOutcome::SkippedByPolicy => format!(
            "{set} Starting it was skipped because 'Restart services automatically' is off."
        ),
        EnableStartOutcome::Running(_) => format!("{set} It is now running."),
        EnableStartOutcome::NotRunning(Some(st)) => {
            format!("{set} Not running yet (state {st}); Windows will start it at restart.")
        }
        EnableStartOutcome::NotRunning(None) | EnableStartOutcome::StateUnverified(_) => {
            format!("{set} Running state could not be verified; Windows will start it at restart.")
        }
    })
}
