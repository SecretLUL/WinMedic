use crate::engine::issue::{RepairBenefit, Severity};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StartMode {
    Auto,
    DelayedAuto,
    Demand,
}

impl StartMode {
    pub(super) fn sc_arg(self) -> &'static str {
        match self {
            StartMode::Auto => "auto",
            StartMode::DelayedAuto => "delayed-auto",
            StartMode::Demand => "demand",
        }
    }

    /// The `Start` value Windows stores for it; a delayed start is 2 as well,
    /// with `DelayedAutostart` 1 beside it.
    pub(super) fn start_value(self) -> u64 {
        match self {
            StartMode::Auto | StartMode::DelayedAuto => 2,
            StartMode::Demand => 3,
        }
    }

    pub(super) fn label(self) -> &'static str {
        match self {
            StartMode::Auto => "Automatic",
            StartMode::DelayedAuto => "Automatic (Delayed Start)",
            StartMode::Demand => "Manual",
        }
    }
}

/// A service Windows needs, and what goes wrong without it.
pub(super) struct CoreService {
    pub(super) name: &'static str,
    pub(super) display: &'static str,
    /// What the repair sets. Manual for every service Windows starts on
    /// demand or by trigger; its own default differs between builds, and
    /// Manual works on all of them.
    pub(super) restore: StartMode,
    pub(super) breaks: &'static str,
    pub(super) severity: Severity,
    /// Commonly switched off on purpose, so the finding starts unticked.
    pub(super) often_deliberate: bool,
    /// Windows refuses `sc config` for it even to Administrators: its
    /// security descriptor gives them no `SERVICE_CHANGE_CONFIG` right (no
    /// `DC` in `sc sdshow`), and `OpenService` with that right fails with
    /// error 5. They have full control of its registry key, where debloat
    /// tools set `Start` to 4, so the repair writes `Start` there. The
    /// service manager reads it when Windows starts.
    pub(super) start_in_registry: bool,
}

/// wuauserv, bits and cryptsvc are checked by the Windows Update module and
/// vss by System Integrity, so they are not repeated here.
pub(super) const CORE_SERVICES: &[CoreService] = &[
    CoreService {
        name: "Dhcp",
        display: "DHCP Client",
        restore: StartMode::Auto,
        breaks: "The PC asks the router for no IP address, so it has no network and no internet.",
        severity: Severity::Critical,
        often_deliberate: false,
        start_in_registry: false,
    },
    CoreService {
        name: "Dnscache",
        display: "DNS Client",
        restore: StartMode::Auto,
        breaks: "Names no longer resolve reliably: websites, updates and sign-ins fail while the network itself works.",
        severity: Severity::Critical,
        often_deliberate: false,
        start_in_registry: true,
    },
    CoreService {
        name: "nsi",
        display: "Network Store Interface Service",
        restore: StartMode::Auto,
        breaks: "Windows loses track of its network adapters; the network icon shows no connection.",
        severity: Severity::Critical,
        often_deliberate: false,
        start_in_registry: false,
    },
    CoreService {
        name: "Wcmsvc",
        display: "Windows Connection Manager",
        restore: StartMode::Auto,
        breaks: "Wi-Fi networks cannot be joined and connections drop between networks.",
        severity: Severity::Critical,
        often_deliberate: false,
        start_in_registry: false,
    },
    CoreService {
        name: "BFE",
        display: "Base Filtering Engine",
        restore: StartMode::Auto,
        breaks: "The firewall, IPsec and most VPN clients stop working.",
        severity: Severity::Critical,
        often_deliberate: false,
        start_in_registry: true,
    },
    CoreService {
        name: "mpssvc",
        display: "Windows Defender Firewall",
        restore: StartMode::Auto,
        breaks: "The firewall is off, and Store apps that register firewall rules fail to install.",
        severity: Severity::Warning,
        often_deliberate: false,
        start_in_registry: true,
    },
    CoreService {
        name: "EventLog",
        display: "Windows Event Log",
        restore: StartMode::Auto,
        breaks: "Crashes, update failures and driver faults leave no trace, and services that depend on the log do not start.",
        severity: Severity::Critical,
        often_deliberate: false,
        start_in_registry: false,
    },
    CoreService {
        name: "Winmgmt",
        display: "Windows Management Instrumentation",
        restore: StartMode::Auto,
        breaks: "System information, many drivers' tools and several of WinMedic's own checks get no answers.",
        severity: Severity::Critical,
        often_deliberate: false,
        start_in_registry: false,
    },
    CoreService {
        name: "AudioSrv",
        display: "Windows Audio",
        restore: StartMode::Auto,
        breaks: "There is no sound, and the volume icon shows a red cross.",
        severity: Severity::Warning,
        often_deliberate: false,
        start_in_registry: false,
    },
    CoreService {
        name: "AudioEndpointBuilder",
        display: "Windows Audio Endpoint Builder",
        restore: StartMode::Auto,
        breaks: "Windows finds no playback or recording devices, so there is no sound.",
        severity: Severity::Warning,
        often_deliberate: false,
        start_in_registry: false,
    },
    CoreService {
        name: "LanmanWorkstation",
        display: "Workstation",
        restore: StartMode::Auto,
        breaks: "Network shares, mapped drives and network printers are unreachable.",
        severity: Severity::Warning,
        often_deliberate: false,
        start_in_registry: false,
    },
    CoreService {
        name: "UsoSvc",
        display: "Update Orchestrator Service",
        restore: StartMode::Demand,
        breaks: "Windows Update never scans, downloads or installs anything, without saying why.",
        severity: Severity::Critical,
        often_deliberate: false,
        start_in_registry: false,
    },
    CoreService {
        name: "TrustedInstaller",
        display: "Windows Modules Installer",
        restore: StartMode::Demand,
        breaks: "Updates cannot install and SFC cannot repair system files.",
        severity: Severity::Critical,
        often_deliberate: false,
        start_in_registry: false,
    },
    CoreService {
        name: "msiserver",
        display: "Windows Installer",
        restore: StartMode::Demand,
        breaks: "Every .msi setup fails, including installers of drivers and runtimes.",
        severity: Severity::Warning,
        often_deliberate: false,
        start_in_registry: true,
    },
    CoreService {
        name: "AppXSvc",
        display: "AppX Deployment Service",
        restore: StartMode::Demand,
        breaks: "Store apps cannot install or update, and Settings, Start or the Store may not open.",
        severity: Severity::Warning,
        often_deliberate: false,
        start_in_registry: true,
    },
    CoreService {
        name: "ClipSVC",
        display: "Client License Service",
        restore: StartMode::Demand,
        breaks: "Store apps refuse to start with a licence error.",
        severity: Severity::Warning,
        often_deliberate: false,
        start_in_registry: true,
    },
    CoreService {
        name: "InstallService",
        display: "Microsoft Store Install Service",
        restore: StartMode::Demand,
        breaks: "Downloads from the Microsoft Store never start.",
        severity: Severity::Warning,
        often_deliberate: false,
        start_in_registry: false,
    },
    CoreService {
        name: "wlidsvc",
        display: "Microsoft Account Sign-in Assistant",
        restore: StartMode::Demand,
        breaks: "Signing in with a Microsoft account fails in Windows, the Store and Office.",
        severity: Severity::Warning,
        often_deliberate: false,
        start_in_registry: false,
    },
    CoreService {
        name: "TokenBroker",
        display: "Web Account Manager",
        restore: StartMode::Demand,
        breaks: "The Store, Office and other apps cannot sign in and keep asking for credentials.",
        severity: Severity::Warning,
        often_deliberate: false,
        start_in_registry: false,
    },
    CoreService {
        name: "NlaSvc",
        display: "Network Location Awareness",
        restore: StartMode::Demand,
        breaks: "Windows reports 'No internet' on a working connection, and apps that trust that report stay offline.",
        severity: Severity::Warning,
        often_deliberate: false,
        start_in_registry: false,
    },
    CoreService {
        name: "netprofm",
        display: "Network List Service",
        restore: StartMode::Demand,
        breaks: "The network icon and the network profile (public/private) stop working.",
        severity: Severity::Warning,
        often_deliberate: false,
        start_in_registry: false,
    },
    CoreService {
        name: "W32Time",
        display: "Windows Time",
        restore: StartMode::Demand,
        breaks: "The clock drifts, and a clock that is off by minutes breaks HTTPS, sign-ins and updates.",
        severity: Severity::Warning,
        often_deliberate: false,
        start_in_registry: false,
    },
    CoreService {
        name: "WSearch",
        display: "Windows Search",
        restore: StartMode::DelayedAuto,
        breaks: "Search in Start, Settings, Explorer and Outlook finds little or nothing.",
        severity: Severity::Info,
        often_deliberate: true,
        start_in_registry: false,
    },
    CoreService {
        name: "DoSvc",
        display: "Delivery Optimization",
        restore: StartMode::Demand,
        breaks: "Windows Update and Store downloads can stall at 0 %.",
        severity: Severity::Info,
        often_deliberate: true,
        start_in_registry: false,
    },
];

pub(super) fn service_issue_id(name: &str) -> String {
    format!("tweak_svc_{}", name.to_ascii_lowercase())
}

pub(super) fn service_benefit(name: &str) -> RepairBenefit {
    match name.to_ascii_lowercase().as_str() {
        "usosvc" | "trustedinstaller" => RepairBenefit::Updates,
        "dhcp" | "dnscache" | "nsi" | "wcmsvc" => RepairBenefit::Internet,
        _ => RepairBenefit::WindowsParts,
    }
}

/// Where each service's settings are, `Start` among them.
pub(super) const SERVICES_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Services";

pub(super) fn service_key(svc: &CoreService) -> String {
    format!(r"{SERVICES_KEY}\{}", svc.name)
}
