use crate::modules::Repaired;
use chrono::Local;
use serde::{Deserialize, Serialize};

/// How a step starts that the repair does not take: it is the user's to do,
/// such as a BIOS setting or a look inside the case. The steps of a finding
/// are shown as its "Recommended fix" and listed by a simulation, which
/// counted every one of them among the steps that "would run".
pub const BY_HAND: &str = "By hand: ";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    Critical, // Coral Red (#EF4444)
    Warning,  // Amber (#F59E0B)
    Info,     // Cyan / Slate (#00D2FF)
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

    pub fn short_label(&self) -> &'static str {
        match self {
            Severity::Critical => "CRIT",
            Severity::Warning => "WARN",
            Severity::Info => "INFO",
        }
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
}

impl Issue {
    // Every parameter maps to one required field of a fully-described finding.
    // Bundling them into a builder is worthwhile, but it touches every module's
    // scan path, so it is tracked separately rather than hidden behind a
    // crate-wide lint allow.
    #[allow(clippy::too_many_arguments)]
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
        Self {
            id: id.into(),
            module_id: module_id.into(),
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
}
