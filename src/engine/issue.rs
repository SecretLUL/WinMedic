use crate::modules::Repaired;
use chrono::Local;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Prefix for manual user steps that repairs do not execute automatically.
pub const BY_HAND: &str = "By hand: ";
/// Maximum finding ID length accepted by the CLI (`--show`, `--fix`, `--archive`, `--unarchive`).
pub const MAX_ISSUE_ID_LEN: usize = 256;

/// Lowercase ASCII identifier slug replacing non-alphanumeric chars with `_`.
pub fn slug_ascii(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect()
}

/// 8-hex-char lowercase prefix of SHA-256 over `bytes` (for stable collision-resistant IDs).
pub fn sha256_short_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)[..4]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Format `{prefix}{slug}_{hash}`, truncating `slug` to stay within [`MAX_ISSUE_ID_LEN`].
pub fn hashed_issue_id(prefix: &str, slug: &str, hash: &str) -> String {
    let room = MAX_ISSUE_ID_LEN.saturating_sub(prefix.len() + 1 + hash.len());
    let slug: String = slug.chars().take(room).collect();
    format!("{prefix}{slug}_{hash}")
}

/// Ordered highest to lowest (`Critical < Warning < Info`); derived `Ord` is relied on for sorting.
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

    pub fn name(&self) -> &'static str {
        match self {
            Severity::Critical => "CRITICAL",
            Severity::Warning => "WARNING",
            Severity::Info => "INFO",
        }
    }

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
    Low,
    Medium,
    High,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RepairPace {
    Quick,
    Minutes,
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

/// Ascending execution order so prerequisites run before DISM, SFC, and rebooting fixes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RepairPhase {
    NetworkAndTime,
    PoliciesAndServices,
    StorageAndCleanup,
    ComponentStore,
    SystemFiles,
    RebootAndRemaining,
}

const NETWORK_TIME_SERVICE_IDS: &str =
    "tweak_svc_dhcp tweak_svc_nsi tweak_svc_wcmsvc tweak_svc_wlansvc tweak_svc_w32time";
const COMPONENT_STORE_IDS: &str = "sys_dism_corrupt offline_dism_corrupt offline_pending_updates";
const SYSTEM_FILES_IDS: &str = "sys_sfc_corrupt offline_sfc_corrupt";
const NETWORK_PHASE_SUBSTRINGS: &str = "nrpt autoconfig pac_proxy ncsi";
const POLICIES_PREFIXES: &str = "\
wu_svc_ tweak_svc_ tweak_policy tweak_bcd tweak_hypervisor_ tweak_ifeo tweak_tls tweak_authroot \
tweak_winlogon tweak_shell tweak_firewall_ tweak_file_assoc_ tweak_appinit_ tweak_msi_ \
tweak_system_path_ tweak_uac_ net_capi2_ audio_svc_ dev_vulkan_ search_index_ shell_folder_";
const POLICIES_SUBSTRINGS: &str = "_bcd_ ifeo winlogon authroot tls_ _tls wlansvc bthserv policy";
const STORAGE_CLEANUP_IDS: &str = "wu_cache_bloat crash_stale_dumps";
const CRASH_POLICIES_SUBSTRINGS: &str = "throttle cpu power";

fn has_word(list: &str, needle: &str) -> bool {
    list.split_ascii_whitespace().any(|w| w == needle)
}
fn any_prefix(list: &str, s: &str) -> bool {
    list.split_ascii_whitespace().any(|p| s.starts_with(p))
}
fn any_substr(list: &str, s: &str) -> bool {
    list.split_ascii_whitespace().any(|sub| s.contains(sub))
}

impl RepairPhase {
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

    pub fn classify(issue: &Issue) -> Self {
        if let Some(explicit) = issue.repair_phase {
            return explicit;
        }
        Self::classify_default(issue)
    }

    fn classify_default(issue: &Issue) -> Self {
        let id = issue.id.to_ascii_lowercase();
        let module = issue.module_id.as_str();

        // DISM (and offline pending update revert) must always precede SFC.
        if has_word(COMPONENT_STORE_IDS, &id)
            || (matches!(module, "system_integrity" | "offline") && id.contains("dism"))
        {
            return Self::ComponentStore;
        }
        if has_word(SYSTEM_FILES_IDS, &id)
            || (matches!(module, "system_integrity" | "offline") && id.contains("sfc"))
        {
            return Self::SystemFiles;
        }
        if (!issue.requires_reboot && is_network_or_time_service_id(&id))
            || id.starts_with("tweak_hosts")
            || id == "clock_offset"
        {
            return Self::NetworkAndTime;
        }
        if !issue.requires_reboot
            && !id.starts_with("net_capi2_")
            && (module == "network"
                || id.starts_with("net_")
                || any_substr(NETWORK_PHASE_SUBSTRINGS, &id))
        {
            return Self::NetworkAndTime;
        }
        if id == "sys_vss_disabled"
            || any_prefix(POLICIES_PREFIXES, &id)
            || any_substr(POLICIES_SUBSTRINGS, &id)
        {
            return Self::PoliciesAndServices;
        }
        if has_word(STORAGE_CLEANUP_IDS, &id) || id.starts_with("storage_vss_") {
            return Self::StorageAndCleanup;
        }
        if issue.requires_reboot {
            return Self::RebootAndRemaining;
        }
        match module {
            "clock_restart" | "network" => Self::NetworkAndTime,
            "tweaks" | "devices" | "windows_updates" | "registry_startup" | "scheduled_tasks"
            | "system_integrity" | "search_index" | "shell_folders" => Self::PoliciesAndServices,
            "system_cleaner" | "storage" | "page_file" => Self::StorageAndCleanup,
            "crash_analysis" if any_substr(CRASH_POLICIES_SUBSTRINGS, &id) => {
                Self::PoliciesAndServices
            }
            _ => Self::RebootAndRemaining,
        }
    }

    // Within NetworkAndTime: prerequisite services (0) -> network fixes (1) -> clock_offset (2).
    pub(crate) fn intra_phase_rank_for(self, issue: &Issue) -> u8 {
        if self != Self::NetworkAndTime || is_network_or_time_service_id(&issue.id) {
            0
        } else if issue.id.eq_ignore_ascii_case("clock_offset") {
            2
        } else {
            1
        }
    }

    pub(crate) fn intra_phase_rank(issue: &Issue) -> u8 {
        issue.effective_repair_phase().intra_phase_rank_for(issue)
    }
}

pub(crate) fn is_network_or_time_service_id(id: &str) -> bool {
    NETWORK_TIME_SERVICE_IDS
        .split_ascii_whitespace()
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
    #[serde(default)]
    pub reclaimable_bytes: Option<u64>,
    #[serde(default)]
    pub advice_only: bool,
    #[serde(default)]
    pub nothing_to_remove: Option<String>,
    #[serde(default)]
    pub benefit: Option<RepairBenefit>,
    #[serde(default)]
    pub pace: Option<RepairPace>,
    #[serde(default)]
    pub frees_unmeasured: bool,
    #[serde(default)]
    pub deletes_files: bool,
    #[serde(default)]
    pub repair_phase: Option<RepairPhase>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix_kind: Option<String>,
    #[serde(default)]
    pub deselect_on_failure: bool,
}

impl Issue {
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
            fix_kind: None,
            deselect_on_failure: false,
        }
    }

    pub fn record_repair(&mut self, result: &Result<Repaired, crate::utils::error::OpError>) {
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
        self.fix_error = result.as_ref().err().map(|e| e.message.clone());
        self.nothing_to_remove = match result {
            Ok(Repaired::NothingToRemove(why)) => Some(why.clone()),
            _ => None,
        };
    }

    pub fn with_advice_only(mut self) -> Self {
        self.advice_only = true;
        self.is_selected = false;
        self
    }

    pub fn is_repairable(&self) -> bool {
        !self.advice_only && !self.is_fixed && !self.is_reboot_pending
    }

    pub fn will_repair(&self) -> bool {
        self.is_selected && self.is_repairable()
    }

    pub fn with_requires_reboot(mut self, requires_reboot: bool) -> Self {
        let auto_phase = self.repair_phase == Some(RepairPhase::classify_default(&self));
        self.requires_reboot = requires_reboot;
        if requires_reboot {
            self.is_selected = false;
        }
        if auto_phase {
            self.repair_phase = Some(RepairPhase::classify_default(&self));
        }
        self
    }

    /// Populate `repair_phase` and `fix_kind` via [`RepairPhase::classify`] and `usage_data::fix_kind`.
    pub fn with_classified_metadata(mut self) -> Self {
        let phase = RepairPhase::classify(&self);
        let kind = crate::utils::usage_data::fix_kind(&self.id);
        self.repair_phase = Some(phase);
        self.fix_kind = Some(kind.to_string());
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

    pub fn with_selected(mut self, is_selected: bool) -> Self {
        self.is_selected = is_selected && !self.advice_only;
        self
    }

    pub fn with_repair_phase(mut self, phase: RepairPhase) -> Self {
        self.repair_phase = Some(phase);
        self
    }

    pub fn with_fix_kind(mut self, kind: impl Into<String>) -> Self {
        self.fix_kind = Some(kind.into());
        self
    }

    pub fn effective_fix_kind(&self) -> &str {
        self.fix_kind
            .as_deref()
            .unwrap_or_else(|| crate::utils::usage_data::fix_kind(&self.id))
    }

    pub fn with_deselect_on_failure(mut self, deselect: bool) -> Self {
        self.deselect_on_failure = deselect;
        self
    }

    pub fn effective_repair_phase(&self) -> RepairPhase {
        RepairPhase::classify(self)
    }
}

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

    fn mk(id: &str, m: &str, r: RiskScore, rb: bool) -> Issue {
        Issue::new(id, m, id, "C", Severity::Warning, r, "d", "t", "f", vec![])
            .with_requires_reboot(rb)
    }

    #[test]
    fn selection_defaults_and_deselect_on_failure() {
        let s = |r| mk("id", "m", r, false);
        assert!(s(RiskScore::Low).is_selected && s(RiskScore::Medium).is_selected);
        assert!(!s(RiskScore::High).is_selected);
        assert!(!mk("id", "m", RiskScore::Low, true).is_selected);
        assert!(!s(RiskScore::Medium).with_selected(false).is_selected);
        assert!(
            !s(RiskScore::Low)
                .with_advice_only()
                .with_selected(true)
                .is_selected
        );

        let mut keep = s(RiskScore::Low);
        keep.record_repair(&Err("locked".into()));
        assert!(keep.is_selected && keep.fix_error.as_deref() == Some("locked"));
        let mut once = s(RiskScore::Low).with_deselect_on_failure(true);
        once.record_repair(&Err("no".into()));
        assert!(!once.is_selected && !once.will_repair());
    }

    #[test]
    fn metadata_serde_and_repair_phase_table() {
        let issue = mk("id", "m", RiskScore::Low, false)
            .with_benefit(RepairBenefit::SystemFiles)
            .with_pace(RepairPace::Long)
            .with_frees_unmeasured(true)
            .with_deletes_files(true)
            .with_deselect_on_failure(true)
            .with_repair_phase(RepairPhase::NetworkAndTime)
            .with_fix_kind("explicit_kind");
        let json = serde_json::to_string(&issue).unwrap();
        assert_eq!(serde_json::from_str::<Issue>(&json).unwrap(), issue);
        let mut v = serde_json::to_value(&issue).unwrap();
        for k in [
            "benefit",
            "pace",
            "frees_unmeasured",
            "deletes_files",
            "deselect_on_failure",
            "repair_phase",
            "fix_kind",
        ] {
            v.as_object_mut().unwrap().remove(k);
        }
        let legacy: Issue = serde_json::from_value(v).unwrap();
        assert_eq!(
            (
                legacy.benefit,
                legacy.pace,
                legacy.repair_phase,
                legacy.fix_kind.as_deref()
            ),
            (None, None, None, None)
        );
        assert!(!legacy.frees_unmeasured && !legacy.deletes_files && !legacy.deselect_on_failure);

        use RepairPhase as P;
        assert!(
            P::NetworkAndTime < P::PoliciesAndServices
                && P::PoliciesAndServices < P::StorageAndCleanup
        );
        assert!(P::StorageAndCleanup < P::ComponentStore && P::ComponentStore < P::SystemFiles);
        assert!(P::SystemFiles < P::RebootAndRemaining);
        for (id, m, rb, want) in [
            ("clock_offset", "clock_restart", false, P::NetworkAndTime),
            ("net_dns_failure", "network", false, P::NetworkAndTime),
            ("tweak_svc_dhcp", "tweaks", false, P::NetworkAndTime),
            ("tweak_svc_dhcp", "tweaks", true, P::PoliciesAndServices),
            ("tweak_bcd_safeboot", "tweaks", true, P::PoliciesAndServices),
            (
                "wu_svc_disabled_wuauserv",
                "windows_updates",
                false,
                P::PoliciesAndServices,
            ),
            (
                "offline_bcd_safeboot",
                "offline",
                false,
                P::PoliciesAndServices,
            ),
            (
                "sys_clean_windows_old",
                "system_cleaner",
                false,
                P::StorageAndCleanup,
            ),
            (
                "sys_dism_corrupt",
                "system_integrity",
                false,
                P::ComponentStore,
            ),
            ("sys_sfc_corrupt", "system_integrity", false, P::SystemFiles),
            ("storage_dirty_bit", "storage", true, P::RebootAndRemaining),
        ] {
            assert_eq!(
                mk(id, m, RiskScore::Low, rb).effective_repair_phase(),
                want,
                "{id}"
            );
        }
        assert_eq!(
            mk("x", "u", RiskScore::Low, true)
                .with_repair_phase(P::NetworkAndTime)
                .effective_repair_phase(),
            P::NetworkAndTime
        );
        // Auto-classified phase updates on `with_requires_reboot(true)` without clobbering overrides.
        for (id, want) in [
            ("tweak_svchost_split_threshold", P::RebootAndRemaining),
            ("tweak_svc_dhcp", P::PoliciesAndServices),
        ] {
            assert_eq!(
                mk(id, "tweaks", RiskScore::High, false)
                    .with_classified_metadata()
                    .with_requires_reboot(true)
                    .repair_phase,
                Some(want),
                "{id}"
            );
        }
        assert_eq!(
            mk("x", "u", RiskScore::Low, false)
                .with_repair_phase(P::NetworkAndTime)
                .with_requires_reboot(true)
                .repair_phase,
            Some(P::NetworkAndTime)
        );
        assert_eq!(
            mk("clock_offset", "clock_restart", RiskScore::Low, false).effective_fix_kind(),
            "clock_offset"
        );
        assert_eq!(
            mk("clock_offset", "clock_restart", RiskScore::Low, false)
                .with_fix_kind("explicit_kind")
                .effective_fix_kind(),
            "explicit_kind"
        );
        assert_eq!(slug_ascii("PCI\\VEN_1002&DEV-1"), "pci_ven_1002_dev_1");
        assert_eq!(sha256_short_hex(b"abc"), "ba7816bf");
    }
}
