use crate::modules::Repaired;
use chrono::Local;
use serde::{Deserialize, Serialize};

/// How a step starts that the repair does not take: it is the user's to do,
/// such as a BIOS setting or a look inside the case. The steps of a finding
/// are shown as its "Recommended fix" and listed by a simulation, which
/// counted every one of them among the steps that "would run".
pub const BY_HAND: &str = "By hand: ";

/// Longest finding ID the command line accepts (`--show`, `--fix`,
/// `--archive`, `--unarchive`), and so the longest a module may make.
pub const MAX_ISSUE_ID_LEN: usize = 256;

/// `{prefix}{slug}_{hash}`, the ASCII `slug` cut so that the ID stays within
/// [`MAX_ISSUE_ID_LEN`]. The hash of the full name keeps a cut ID unique.
pub fn hashed_issue_id(prefix: &str, slug: &str, hash: &str) -> String {
    let room = MAX_ISSUE_ID_LEN.saturating_sub(prefix.len() + 1 + hash.len());
    let slug: String = slug.chars().take(room).collect();
    format!("{prefix}{slug}_{hash}")
}

/// Ordered from highest to lowest severity (`Critical < Warning < Info`);
/// callers rely on derived `Ord` for sorting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    Critical,
    Warning,
    Info,
}

impl Severity {
    pub fn badge(&self) -> &'static str {
        match self {
            Severity::Critical => "[!] CRITICAL",
            Severity::Warning => "[!] WARNING",
            Severity::Info => "[i] INFO",
        }
    }

    /// The severity on its own, for surfaces that draw their own mark.
    ///
    /// [`Self::badge`] is the same thing for surfaces that cannot: a report
    /// file or a terminal has no way to paint an octagon.
    pub fn name(&self) -> &'static str {
        match self {
            Severity::Critical => "CRITICAL",
            Severity::Warning => "WARNING",
            Severity::Info => "INFO",
        }
    }

    /// Count `(critical, warning, info)` findings in `issues` in a single pass.
    pub fn counts<'a>(issues: impl IntoIterator<Item = &'a Issue>) -> (usize, usize, usize) {
        let (mut crit, mut warn, mut info) = (0, 0, 0);
        for issue in issues {
            match issue.severity {
                Self::Critical => crit += 1,
                Self::Warning => warn += 1,
                Self::Info => info += 1,
            }
        }
        (crit, warn, info)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RiskScore {
    Low,    // Safe to auto-fix, zero disruption
    Medium, // Safe with backup, may restart a service
    High,   // Advanced fix, requires reboot or user verification
}

impl RiskScore {
    pub fn badge(&self) -> &'static str {
        match self {
            RiskScore::Low => "[OK] LOW (safe)",
            RiskScore::Medium => "[~] MEDIUM (service restart)",
            RiskScore::High => "[!] HIGH (reboot/system)",
        }
    }
}

/// One kind of user-visible improvement a repair brings, in the order Easy
/// mode lists them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RepairBenefit {
    Updates,
    SystemFiles,
    Internet,
    Devices,
    OpenGl,
    WindowsParts,
    Recovery,
    Disk,
    Clock,
    Leftovers,
    Memory,
    FreshStart,
}

impl RepairBenefit {
    pub fn text(self) -> &'static str {
        match self {
            RepairBenefit::Updates => "Windows Update works again",
            RepairBenefit::SystemFiles => "Damaged Windows files are repaired",
            RepairBenefit::Internet => "The internet connection is repaired",
            RepairBenefit::Devices => "Stopped devices are started again",
            RepairBenefit::OpenGl => "Games and programs that use OpenGL work again",
            RepairBenefit::WindowsParts => "Switched-off Windows services work again",
            RepairBenefit::Recovery => "Restore points and recovery work again",
            RepairBenefit::Disk => "The disk is checked for errors",
            RepairBenefit::Clock => "The clock is right again",
            RepairBenefit::Leftovers => "Leftovers of removed programs are gone",
            RepairBenefit::Memory => "Windows manages its memory itself again",
            RepairBenefit::FreshStart => "Shutting down starts Windows fresh",
        }
    }
}

/// About how long a repair takes, slowest last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RepairPace {
    /// A restore point and repairs of a few seconds each.
    Quick,
    /// The component store cleanup.
    Minutes,
    /// DISM's repair, SFC or chkdsk.
    Long,
}

impl RepairPace {
    pub fn text(self) -> &'static str {
        match self {
            RepairPace::Quick => "The repair takes about a minute.",
            RepairPace::Minutes => "The repair takes a few minutes.",
            RepairPace::Long => "The repair can take 15 minutes or longer.",
        }
    }
}

/// Dependency phase in which a repair runs during
/// [`crate::engine::runner::DiagnosticEngine::run_repairs`].
///
/// Repairs execute in ascending phase order (preserving original scan order
/// within each phase) so prerequisites — system time, network access,
/// policies, unlocked tools, core services, and disk space — are restored
/// before servicing tools (`DISM`, `SFC`) and reboot-requiring fixes run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RepairPhase {
    /// Phase 1: System clock & network connectivity (adapters, DHCP, DNS,
    /// NRPT, Proxy/PAC/WinHTTP, hosts file, NCSI).
    NetworkAndTime,
    /// Phase 2: Policies, unlocked tools/Shell/IFEO, BCD traps, TLS/cert
    /// fixes, disabled core/update/VSS/WLAN/BT services, devices, startup,
    /// and scheduled tasks.
    PoliciesAndServices,
    /// Phase 3: Storage & cache cleanup (`system_cleaner`, `storage` SSD
    /// TRIM/cleanup, `page_file`, Windows Update cache).
    StorageAndCleanup,
    /// Phase 4: Component store repair (`DISM /RestoreHealth`).
    ComponentStore,
    /// Phase 5: Protected system file repair (`SFC /scannow`).
    SystemFiles,
    /// Phase 6: Reboot-requiring fixes (unless an earlier phase is explicitly
    /// needed) and remaining repairs.
    RebootAndRemaining,
}

/// Non-rebooting prerequisite services required by Phase 1 network and clock
/// repairs (`Dhcp`, `nsi`, `Wcmsvc`, `WlanSvc`, `W32Time`).
const NETWORK_TIME_SERVICE_IDS: &[&str] = &[
    "tweak_svc_dhcp",
    "tweak_svc_nsi",
    "tweak_svc_wcmsvc",
    "tweak_svc_wlansvc",
    "tweak_svc_w32time",
];

const COMPONENT_STORE_IDS: &[&str] = &[
    "sys_dism_corrupt",
    "offline_dism_corrupt",
    "offline_pending_updates",
];

const SYSTEM_FILES_IDS: &[&str] = &["sys_sfc_corrupt", "offline_sfc_corrupt"];

const NETWORK_PHASE_SUBSTRINGS: &[&str] = &["nrpt", "autoconfig", "pac_proxy", "ncsi"];

const POLICIES_PREFIXES: &[&str] = &[
    "wu_svc_",
    "tweak_svc_",
    "tweak_policy",
    "tweak_bcd",
    "tweak_hypervisor_",
    "tweak_ifeo",
    "tweak_tls",
    "tweak_authroot",
    "tweak_winlogon",
    "tweak_shell",
    "tweak_firewall_",
    "tweak_file_assoc_",
    "tweak_appinit_",
    "tweak_msi_",
    "tweak_system_path_",
    "net_capi2_",
    "audio_svc_",
    "dev_vulkan_",
    "search_index_",
    "shell_folder_",
];

const POLICIES_SUBSTRINGS: &[&str] = &[
    "_bcd_", "ifeo", "winlogon", "authroot", "tls_", "_tls", "wlansvc", "bthserv", "policy",
];

const STORAGE_CLEANUP_IDS: &[&str] = &["wu_cache_bloat", "crash_stale_dumps"];

const CRASH_POLICIES_SUBSTRINGS: &[&str] = &["throttle", "cpu", "power"];

impl RepairPhase {
    /// Human-readable phase label for logs and diagnostics.
    pub fn label(self) -> &'static str {
        match self {
            Self::NetworkAndTime => "Phase 1: System Time & Network",
            Self::PoliciesAndServices => "Phase 2: Policies & Services",
            Self::StorageAndCleanup => "Phase 3: Storage & Cleanup",
            Self::ComponentStore => "Phase 4: Component Store (DISM)",
            Self::SystemFiles => "Phase 5: System Files (SFC)",
            Self::RebootAndRemaining => "Phase 6: Reboot-Requiring & Remaining",
        }
    }

    /// Determine the execution phase of `issue`.
    ///
    /// An explicit [`Issue::repair_phase`] always takes precedence. Otherwise
    /// classification uses `issue.id`, `issue.module_id`, and
    /// `issue.requires_reboot` so both existing and future module findings land
    /// in the right dependency phase.
    pub fn classify(issue: &Issue) -> Self {
        if let Some(explicit) = issue.repair_phase {
            return explicit;
        }

        let id = issue.id.to_ascii_lowercase();
        let module = issue.module_id.as_str();

        // Phase 4 & Phase 5: DISM (and offline pending update revert) must always precede SFC.
        if COMPONENT_STORE_IDS.contains(&id.as_str())
            || (matches!(module, "system_integrity" | "offline") && id.contains("dism"))
        {
            return Self::ComponentStore;
        }
        if SYSTEM_FILES_IDS.contains(&id.as_str())
            || (matches!(module, "system_integrity" | "offline") && id.contains("sfc"))
        {
            return Self::SystemFiles;
        }

        // Phase 1: Non-rebooting network/time prerequisite services, hosts file
        // blocks, clock offset, and non-rebooting network fixes (adapters,
        // DHCP, DNS, NRPT, Proxy/PAC/WinHTTP, NCSI).
        if !issue.requires_reboot && is_network_or_time_service_id(&id) {
            return Self::NetworkAndTime;
        }
        if id.starts_with("tweak_hosts") || id == "clock_offset" {
            return Self::NetworkAndTime;
        }
        if !issue.requires_reboot
            && !id.starts_with("net_capi2_")
            && (module == "network"
                || id.starts_with("net_")
                || NETWORK_PHASE_SUBSTRINGS.iter().any(|s| id.contains(s)))
        {
            return Self::NetworkAndTime;
        }

        // Phase 2 explicit overrides (even when requires_reboot = true):
        // BCD traps, IFEO/Winlogon\Shell/tool unlocks, TLS/Cert/AuthRoot/CAPI2,
        // policies, firewall profiles, file associations, shell folders, and
        // disabled core/update/VSS/BT/audio services (plus any reboot-requiring
        // network services such as Dnscache).
        if id == "sys_vss_disabled"
            || POLICIES_PREFIXES.iter().any(|p| id.starts_with(p))
            || POLICIES_SUBSTRINGS.iter().any(|s| id.contains(s))
        {
            return Self::PoliciesAndServices;
        }

        // Phase 3 explicit overrides (cache cleanup inside windows_updates,
        // stale crash dumps, VSS shadow storage expansion).
        if STORAGE_CLEANUP_IDS.contains(&id.as_str()) || id.starts_with("storage_vss_") {
            return Self::StorageAndCleanup;
        }

        // Phase 6: Reboot-requiring fixes that do not need an earlier phase
        // (e.g. chkdsk dirty bit, Fast Startup, Winsock reset, svchost split
        // threshold, pagefile reboot changes, OpenGL driver).
        if issue.requires_reboot {
            return Self::RebootAndRemaining;
        }

        // Remaining non-rebooting issues classified by module / topic.
        match module {
            "clock_restart" | "network" => Self::NetworkAndTime,
            "tweaks" | "devices" | "windows_updates" | "registry_startup" | "scheduled_tasks"
            | "system_integrity" | "search_index" | "shell_folders" => Self::PoliciesAndServices,
            "system_cleaner" | "storage" | "page_file" => Self::StorageAndCleanup,
            "crash_analysis" if CRASH_POLICIES_SUBSTRINGS.iter().any(|s| id.contains(s)) => {
                Self::PoliciesAndServices
            }
            _ => Self::RebootAndRemaining,
        }
    }

    /// Deterministic sub-ordering within `self` when the caller has already
    /// computed [`Issue::effective_repair_phase`].
    ///
    /// Within Phase 1 (`NetworkAndTime`), concurrent scan completion order must
    /// not let `clock_offset` or network repairs run before their prerequisite
    /// services:
    /// - `0`: non-rebooting network/time services (`Dhcp`, `nsi`, `Wcmsvc`,
    ///   `WlanSvc`, `W32Time`)
    /// - `1`: hosts file and network/DNS/NRPT/proxy/NCSI fixes
    /// - `2`: `clock_offset` (NTP resync requires `W32Time` and working network)
    ///
    /// Other phases return `0` to preserve stable relative order.
    pub(crate) fn intra_phase_rank_for(self, issue: &Issue) -> u8 {
        if self != Self::NetworkAndTime {
            return 0;
        }
        if is_network_or_time_service_id(&issue.id) {
            0
        } else if issue.id.eq_ignore_ascii_case("clock_offset") {
            2
        } else {
            1
        }
    }

    /// Deterministic sub-ordering within a [`RepairPhase`].
    pub(crate) fn intra_phase_rank(issue: &Issue) -> u8 {
        issue.effective_repair_phase().intra_phase_rank_for(issue)
    }
}

/// Non-rebooting prerequisite services required by Phase 1 network and clock
/// repairs (`Dhcp`, `nsi`, `Wcmsvc`, `WlanSvc`, `W32Time`).
pub(crate) fn is_network_or_time_service_id(id: &str) -> bool {
    NETWORK_TIME_SERVICE_IDS
        .iter()
        .any(|svc| id.eq_ignore_ascii_case(svc))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Issue {
    pub id: String,
    pub module_id: String,
    pub title: String,
    pub category: String,
    pub severity: Severity,
    pub risk_score: RiskScore,
    pub description: String,
    pub technical_details: String,
    pub recommended_fix: String,
    pub fix_steps: Vec<String>,
    pub is_selected: bool,
    pub is_fixed: bool,
    #[serde(default)]
    pub requires_reboot: bool,
    #[serde(default)]
    pub is_reboot_pending: bool,
    pub fix_error: Option<String>,
    pub timestamp: String,
    /// What the repair would free on disk, for a cleanup the scan measured.
    ///
    /// A number rather than something read back out of the title, so Easy
    /// mode can add the findings up. `None` for everything that frees nothing
    /// and for cleanups whose size is not known before they run.
    #[serde(default)]
    pub reclaimable_bytes: Option<u64>,
    /// WinMedic has nothing to run for this finding; it tells the user what
    /// to do. It can never be ticked, so a repair run neither touches it nor
    /// counts it as fixed, and it keeps weighing on the health score.
    #[serde(default)]
    pub advice_only: bool,
    /// The repair ran, but Windows had nothing it would remove: why. That
    /// settles the finding like a repair (`is_fixed`), but the window says
    /// what happened instead of "Fixed".
    #[serde(default)]
    pub nothing_to_remove: Option<String>,
    /// What user-visible improvement repairing this finding brings, if any.
    #[serde(default)]
    pub benefit: Option<RepairBenefit>,
    /// Estimated runtime category for this repair, when slower than [`RepairPace::Quick`].
    #[serde(default)]
    pub pace: Option<RepairPace>,
    /// Whether this repair frees disk space whose size cannot be measured beforehand.
    #[serde(default)]
    pub frees_unmeasured: bool,
    /// Whether this repair deletes files (which a System Restore point cannot recover).
    #[serde(default)]
    pub deletes_files: bool,
    /// Optional explicit dependency phase overriding automatic phase classification.
    #[serde(default)]
    pub repair_phase: Option<RepairPhase>,
    /// Untick this finding automatically when a repair fails, so retrying
    /// without an external change (hardware, driver install, reboot) does not
    /// loop in Easy mode or repeated repair runs (#369).
    #[serde(default)]
    pub deselect_on_failure: bool,
}

impl Issue {
    // Every parameter maps to one required field of a fully-described finding.
    // Bundling them into a builder is worthwhile, but it touches every module's
    // scan path, so it is tracked separately rather than hidden behind a
    // crate-wide lint allow.
    #[allow(clippy::too_many_arguments)]
    #[cfg_attr(test, track_caller)]
    pub fn new(
        id: impl Into<String>,
        module_id: impl Into<String>,
        title: impl Into<String>,
        category: impl Into<String>,
        severity: Severity,
        risk_score: RiskScore,
        description: impl Into<String>,
        technical_details: impl Into<String>,
        recommended_fix: impl Into<String>,
        fix_steps: Vec<String>,
    ) -> Self {
        let id = id.into();
        let module_id = module_id.into();
        #[cfg(test)]
        assert_has_a_kind(&id, &module_id, std::panic::Location::caller().file());
        Self {
            id,
            module_id,
            title: title.into(),
            category: category.into(),
            severity,
            risk_score,
            description: description.into(),
            technical_details: technical_details.into(),
            recommended_fix: recommended_fix.into(),
            fix_steps,
            is_selected: risk_score != RiskScore::High,
            is_fixed: false,
            requires_reboot: false,
            is_reboot_pending: false,
            fix_error: None,
            timestamp: Local::now().format("%H:%M:%S").to_string(),
            reclaimable_bytes: None,
            advice_only: false,
            nothing_to_remove: None,
            benefit: None,
            pace: None,
            frees_unmeasured: false,
            deletes_files: false,
            repair_phase: None,
            deselect_on_failure: false,
        }
    }

    /// Record how a repair of this finding ended. A repair that needs a
    /// restart leaves it pending, and out of the next run; one that found
    /// nothing to remove changed nothing a restart could finish.
    pub fn record_repair(&mut self, result: &Result<Repaired, String>) {
        match result {
            Ok(Repaired::Changed(_)) if self.requires_reboot => {
                self.is_reboot_pending = true;
                self.is_fixed = false;
                self.is_selected = false;
            }
            Ok(_) => {
                self.is_fixed = true;
                self.is_reboot_pending = false;
            }
            Err(_) => {
                self.is_fixed = false;
                self.is_reboot_pending = false;
                if self.deselect_on_failure {
                    self.is_selected = false;
                }
            }
        }
        self.fix_error = result.as_ref().err().cloned();
        self.nothing_to_remove = match result {
            Ok(Repaired::NothingToRemove(why)) => Some(why.clone()),
            _ => None,
        };
    }

    /// Mark the finding as advice only. It starts unticked, like every finding
    /// the user has to act on.
    pub fn with_advice_only(mut self) -> Self {
        self.advice_only = true;
        self.is_selected = false;
        self
    }

    /// Whether a repair run could still do something for this finding.
    pub fn is_repairable(&self) -> bool {
        !self.advice_only && !self.is_fixed && !self.is_reboot_pending
    }

    /// Whether the next repair run works on this finding.
    pub fn will_repair(&self) -> bool {
        self.is_selected && self.is_repairable()
    }

    /// Mark whether this repair requires a restart. Rebooting repairs start
    /// unselected so unattended runs never force unexpected restarts.
    pub fn with_requires_reboot(mut self, requires_reboot: bool) -> Self {
        self.requires_reboot = requires_reboot;
        if requires_reboot {
            self.is_selected = false;
        }
        self
    }

    pub fn with_reclaimable_bytes(mut self, bytes: u64) -> Self {
        self.reclaimable_bytes = Some(bytes);
        self
    }

    pub fn with_benefit(mut self, benefit: RepairBenefit) -> Self {
        self.benefit = Some(benefit);
        self
    }

    pub fn with_pace(mut self, pace: RepairPace) -> Self {
        self.pace = Some(pace);
        self
    }

    pub fn with_frees_unmeasured(mut self, frees_unmeasured: bool) -> Self {
        self.frees_unmeasured = frees_unmeasured;
        self
    }

    pub fn with_deletes_files(mut self, deletes_files: bool) -> Self {
        self.deletes_files = deletes_files;
        self
    }

    /// Set whether this finding starts selected for repair. Opt-in findings
    /// (such as emptying the Recycle Bin) can start unselected without needing
    /// [`RiskScore::High`]. Advice-only findings always remain unselected.
    pub fn with_selected(mut self, is_selected: bool) -> Self {
        self.is_selected = is_selected && !self.advice_only;
        self
    }

    /// Pin this finding to a specific [`RepairPhase`] during repair runs.
    pub fn with_repair_phase(mut self, phase: RepairPhase) -> Self {
        self.repair_phase = Some(phase);
        self
    }

    /// Untick this finding automatically if a repair attempt fails.
    pub fn with_deselect_on_failure(mut self, deselect: bool) -> Self {
        self.deselect_on_failure = deselect;
        self
    }

    /// The dependency phase this finding executes in during a repair run.
    pub fn effective_repair_phase(&self) -> RepairPhase {
        RepairPhase::classify(self)
    }
}

/// Fails the test of a check that makes a finding
/// [`crate::utils::usage_data::fix_kind`] does not know: its repairs would be
/// counted as `other`, and nothing else would say so (#428).
///
/// Only for findings made in `src/modules`; other tests make up their IDs.
/// The offline checks are left out, they never report usage data.
#[cfg(test)]
fn assert_has_a_kind(id: &str, module_id: &str, made_in: &str) {
    let by_a_check = made_in.replace('\\', "/").contains("src/modules/");
    if by_a_check && module_id != "offline" {
        assert_ne!(
            crate::utils::usage_data::fix_kind(id),
            "other",
            "add the finding '{id}' to usage_data::fix_kind"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(risk: RiskScore) -> Issue {
        Issue::new(
            "test_id",
            "test_mod",
            "Test title",
            "Test category",
            Severity::Warning,
            risk,
            "Desc",
            "Details",
            "Fix",
            vec!["Step 1".to_string()],
        )
    }

    #[test]
    fn high_risk_and_rebooting_issues_default_unselected() {
        assert!(sample(RiskScore::Low).is_selected);
        assert!(sample(RiskScore::Medium).is_selected);
        assert!(!sample(RiskScore::High).is_selected);

        let reboot_low = sample(RiskScore::Low).with_requires_reboot(true);
        assert!(reboot_low.requires_reboot);
        assert!(!reboot_low.is_selected);

        let no_reboot = sample(RiskScore::Low).with_requires_reboot(false);
        assert!(!no_reboot.requires_reboot);
        assert!(no_reboot.is_selected);
    }

    #[test]
    fn with_selected_decouples_opt_in_default_from_high_risk() {
        let opt_in = sample(RiskScore::Medium).with_selected(false);
        assert_eq!(opt_in.risk_score, RiskScore::Medium);
        assert!(!opt_in.is_selected);

        let advice = sample(RiskScore::Low)
            .with_advice_only()
            .with_selected(true);
        assert!(advice.advice_only);
        assert!(!advice.is_selected);
    }

    #[test]
    fn metadata_builders_and_serde_defaults_round_trip() {
        let issue = sample(RiskScore::Low)
            .with_benefit(RepairBenefit::SystemFiles)
            .with_pace(RepairPace::Long)
            .with_frees_unmeasured(true)
            .with_deletes_files(true);

        assert_eq!(issue.benefit, Some(RepairBenefit::SystemFiles));
        assert_eq!(issue.pace, Some(RepairPace::Long));
        assert!(issue.frees_unmeasured);
        assert!(issue.deletes_files);

        let json = serde_json::to_string(&issue).unwrap();
        let restored: Issue = serde_json::from_str(&json).unwrap();
        assert_eq!(restored, issue);

        // Older serialized JSON lacking the new metadata fields deserializes cleanly.
        let mut value = serde_json::to_value(&issue).unwrap();
        let obj = value.as_object_mut().unwrap();
        obj.remove("benefit");
        obj.remove("pace");
        obj.remove("frees_unmeasured");
        obj.remove("deletes_files");
        let legacy: Issue = serde_json::from_value(value).unwrap();
        assert_eq!(legacy.benefit, None);
        assert_eq!(legacy.pace, None);
        assert!(!legacy.frees_unmeasured);
        assert!(!legacy.deletes_files);
    }

    #[test]
    fn benefit_and_pace_ordering_and_labels_are_stable() {
        assert!(RepairBenefit::Updates < RepairBenefit::FreshStart);
        assert!(RepairPace::Quick < RepairPace::Minutes && RepairPace::Minutes < RepairPace::Long);
        assert_eq!(
            RepairPace::Long.text(),
            "The repair can take 15 minutes or longer."
        );
        assert_eq!(RepairBenefit::Updates.text(), "Windows Update works again");
    }

    #[test]
    fn repair_phase_ordering_and_classification_cover_all_phases() {
        assert!(RepairPhase::NetworkAndTime < RepairPhase::PoliciesAndServices);
        assert!(RepairPhase::PoliciesAndServices < RepairPhase::StorageAndCleanup);
        assert!(RepairPhase::StorageAndCleanup < RepairPhase::ComponentStore);
        assert!(RepairPhase::ComponentStore < RepairPhase::SystemFiles);
        assert!(RepairPhase::SystemFiles < RepairPhase::RebootAndRemaining);

        let mk = |id: &str, module: &str, reboot: bool| {
            Issue::new(
                id,
                module,
                id,
                "Cat",
                Severity::Warning,
                RiskScore::Low,
                "d",
                "t",
                "f",
                vec![],
            )
            .with_requires_reboot(reboot)
        };

        // Phase 1: System time & network (including new NRPT/PAC/NCSI + hosts)
        assert_eq!(
            mk("clock_offset", "clock_restart", false).effective_repair_phase(),
            RepairPhase::NetworkAndTime
        );
        assert_eq!(
            mk("net_dns_failure", "network", false).effective_repair_phase(),
            RepairPhase::NetworkAndTime
        );
        assert_eq!(
            mk("net_nrpt_dead_vpn_killswitch", "network", false).effective_repair_phase(),
            RepairPhase::NetworkAndTime
        );
        assert_eq!(
            mk("net_autoconfig_url", "network", false).effective_repair_phase(),
            RepairPhase::NetworkAndTime
        );
        assert_eq!(
            mk("net_ncsi_probing_disabled", "network", false).effective_repair_phase(),
            RepairPhase::NetworkAndTime
        );
        assert_eq!(
            mk("net_tcp_autotuning_disabled", "network", false).effective_repair_phase(),
            RepairPhase::NetworkAndTime
        );
        assert_eq!(
            mk("net_stale_route_if12_10_0_0_1", "network", false).effective_repair_phase(),
            RepairPhase::NetworkAndTime
        );
        assert_eq!(
            mk("tweak_hosts_blocks_windows", "tweaks", false).effective_repair_phase(),
            RepairPhase::NetworkAndTime
        );
        // Non-rebooting network/time prerequisite services also belong in Phase 1.
        for svc_id in [
            "tweak_svc_dhcp",
            "tweak_svc_nsi",
            "tweak_svc_wcmsvc",
            "tweak_svc_wlansvc",
            "tweak_svc_w32time",
        ] {
            assert_eq!(
                mk(svc_id, "tweaks", false).effective_repair_phase(),
                RepairPhase::NetworkAndTime,
                "non-rebooting {svc_id} must run in Phase 1"
            );
            assert_eq!(
                mk(svc_id, "tweaks", true).effective_repair_phase(),
                RepairPhase::PoliciesAndServices,
                "reboot-requiring {svc_id} stays in Phase 2"
            );
        }

        // Phase 2: Policies, unlocked tools/Shell/IFEO, BCD, TLS/AuthRoot, services
        assert_eq!(
            mk("tweak_bcd_numproc", "tweaks", true).effective_repair_phase(),
            RepairPhase::PoliciesAndServices
        );
        assert_eq!(
            mk("tweak_bcd_truncatememory", "tweaks", true).effective_repair_phase(),
            RepairPhase::PoliciesAndServices
        );
        assert_eq!(
            mk("tweak_bcd_removememory", "tweaks", true).effective_repair_phase(),
            RepairPhase::PoliciesAndServices
        );
        assert_eq!(
            mk("tweak_bcd_useplatformclock", "tweaks", true).effective_repair_phase(),
            RepairPhase::PoliciesAndServices
        );
        assert_eq!(
            mk("tweak_bcd_safeboot", "tweaks", true).effective_repair_phase(),
            RepairPhase::PoliciesAndServices
        );
        assert_eq!(
            mk("tweak_bcd_testsigning", "tweaks", true).effective_repair_phase(),
            RepairPhase::PoliciesAndServices
        );
        assert_eq!(
            mk("tweak_bcd_nointegritychecks", "tweaks", true).effective_repair_phase(),
            RepairPhase::PoliciesAndServices
        );
        assert_eq!(
            mk("tweak_ifeo_taskmgr_exe", "tweaks", false).effective_repair_phase(),
            RepairPhase::PoliciesAndServices
        );
        assert_eq!(
            mk("tweak_ifeo_explorer_exe", "tweaks", false).effective_repair_phase(),
            RepairPhase::PoliciesAndServices
        );
        assert_eq!(
            mk("tweak_winlogon_shell", "tweaks", true).effective_repair_phase(),
            RepairPhase::PoliciesAndServices
        );
        assert_eq!(
            mk("tweak_tls12_disabled", "tweaks", true).effective_repair_phase(),
            RepairPhase::PoliciesAndServices
        );
        assert_eq!(
            mk("tweak_policy_disable_root_auto_update", "tweaks", false).effective_repair_phase(),
            RepairPhase::PoliciesAndServices
        );
        assert_eq!(
            mk("tweak_policy_disable_taskmgr", "tweaks", false).effective_repair_phase(),
            RepairPhase::PoliciesAndServices
        );
        assert_eq!(
            mk("tweak_policy_disable_regedit", "tweaks", false).effective_repair_phase(),
            RepairPhase::PoliciesAndServices
        );
        assert_eq!(
            mk("tweak_policy_disable_cmd", "tweaks", false).effective_repair_phase(),
            RepairPhase::PoliciesAndServices
        );
        assert_eq!(
            mk("tweak_policy_app_privacy_mic", "tweaks", false).effective_repair_phase(),
            RepairPhase::PoliciesAndServices
        );
        assert_eq!(
            mk("tweak_policy_app_privacy_camera", "tweaks", false).effective_repair_phase(),
            RepairPhase::PoliciesAndServices
        );
        assert_eq!(
            mk("tweak_svc_dnscache", "tweaks", true).effective_repair_phase(),
            RepairPhase::PoliciesAndServices
        );
        assert_eq!(
            mk("tweak_svc_bthserv", "tweaks", false).effective_repair_phase(),
            RepairPhase::PoliciesAndServices
        );
        assert_eq!(
            mk("wu_svc_disabled_wuauserv", "windows_updates", false).effective_repair_phase(),
            RepairPhase::PoliciesAndServices
        );
        assert_eq!(
            mk("sys_vss_disabled", "system_integrity", false).effective_repair_phase(),
            RepairPhase::PoliciesAndServices
        );
        assert_eq!(
            mk("crash_cpu_ac_throttle_limit", "crash_analysis", false).effective_repair_phase(),
            RepairPhase::PoliciesAndServices
        );
        // New Phase 2 modules/findings (fallback classification even without explicit pin)
        for (id, module, reboot) in [
            ("search_index_corrupt", "search_index", false),
            ("shell_folder_documents", "shell_folders", true),
            ("tweak_firewall_profiles_disabled", "tweaks", false),
            ("tweak_firewall_block_all_outbound", "tweaks", false),
            ("tweak_hypervisor_launch_off", "tweaks", true),
            ("tweak_winlogon_userinit", "tweaks", true),
            ("tweak_appinit_dlls", "tweaks", true),
            ("audio_svc_stopped_audiosrv", "devices", false),
            ("dev_vulkan_orphan_x64_nv_12345678", "devices", false),
            ("net_capi2_ctl_corrupt", "network", false),
            ("offline_bcd_safeboot", "offline", false),
            ("offline_winlogon_shell", "offline", false),
            ("offline_winlogon_userinit", "offline", false),
        ] {
            assert_eq!(
                mk(id, module, reboot).effective_repair_phase(),
                RepairPhase::PoliciesAndServices,
                "{id} must classify into PoliciesAndServices"
            );
        }

        // Phase 3: Storage & cache cleanup
        assert_eq!(
            mk("storage_vss_shadowstorage_low", "storage", false).effective_repair_phase(),
            RepairPhase::StorageAndCleanup
        );
        assert_eq!(
            mk("sys_clean_driver_store", "system_cleaner", false).effective_repair_phase(),
            RepairPhase::StorageAndCleanup
        );
        assert_eq!(
            mk("sys_clean_windows_old", "system_cleaner", false).effective_repair_phase(),
            RepairPhase::StorageAndCleanup
        );
        assert_eq!(
            mk("sys_clean_system_temp", "system_cleaner", false).effective_repair_phase(),
            RepairPhase::StorageAndCleanup
        );
        assert_eq!(
            mk("storage_ssd_trim_disabled", "storage", false).effective_repair_phase(),
            RepairPhase::StorageAndCleanup
        );
        assert_eq!(
            mk("wu_cache_bloat", "windows_updates", false).effective_repair_phase(),
            RepairPhase::StorageAndCleanup
        );
        assert_eq!(
            mk("pagefile_low_space", "page_file", false).effective_repair_phase(),
            RepairPhase::StorageAndCleanup
        );

        // Phase 4 & 5: DISM before SFC
        assert_eq!(
            mk("sys_dism_corrupt", "system_integrity", false).effective_repair_phase(),
            RepairPhase::ComponentStore
        );
        assert_eq!(
            mk("offline_pending_updates", "offline", false).effective_repair_phase(),
            RepairPhase::ComponentStore
        );
        assert_eq!(
            mk("sys_sfc_corrupt", "system_integrity", false).effective_repair_phase(),
            RepairPhase::SystemFiles
        );

        // Phase 6: Reboot-requiring & remaining
        assert_eq!(
            mk("storage_dirty_bit", "storage", true).effective_repair_phase(),
            RepairPhase::RebootAndRemaining
        );
        assert_eq!(
            mk("net_winsock_corrupt", "network", true).effective_repair_phase(),
            RepairPhase::RebootAndRemaining
        );
        assert_eq!(
            mk("restart_overdue", "clock_restart", true).effective_repair_phase(),
            RepairPhase::RebootAndRemaining
        );
        assert_eq!(
            mk("pagefile_disabled", "page_file", true).effective_repair_phase(),
            RepairPhase::RebootAndRemaining
        );

        // Explicit RepairPhase overrides classification.
        let pinned =
            mk("custom_item", "unknown_mod", true).with_repair_phase(RepairPhase::NetworkAndTime);
        assert_eq!(pinned.effective_repair_phase(), RepairPhase::NetworkAndTime);
        let json = serde_json::to_string(&pinned).unwrap();
        let restored: Issue = serde_json::from_str(&json).unwrap();
        assert_eq!(restored.repair_phase, Some(RepairPhase::NetworkAndTime));
    }

    #[test]
    fn deselect_on_failure_unticks_failed_repair_without_affecting_default() {
        let mut standard = sample(RiskScore::Low);
        standard.record_repair(&Err("locked".to_string()));
        assert!(
            standard.is_selected,
            "default findings stay ticked on failure"
        );
        assert_eq!(standard.fix_error.as_deref(), Some("locked"));

        let mut once = sample(RiskScore::Low).with_deselect_on_failure(true);
        once.record_repair(&Err("no driver".to_string()));
        assert!(!once.is_selected, "deselect_on_failure unticks on Err");
        assert!(!once.will_repair());
        assert_eq!(once.fix_error.as_deref(), Some("no driver"));

        // Serde preserves the flag and defaults to false when absent in old JSON.
        let json = serde_json::to_string(&once).unwrap();
        let restored: Issue = serde_json::from_str(&json).unwrap();
        assert!(restored.deselect_on_failure);
        let stripped = json.replace(",\"deselect_on_failure\":true", "");
        let legacy: Issue = serde_json::from_str(&stripped).unwrap();
        assert!(!legacy.deselect_on_failure);
    }
}
