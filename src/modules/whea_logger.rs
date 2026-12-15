use crate::engine::issue::{BY_HAND, Issue, RepairPace, RiskScore, Severity};
use crate::modules::event_log::{
    last_passed_memory_test, memory_test_finding, schedule_memory_test,
};
use crate::modules::{DiagnosticModule, FixProgress, ModuleConfig, ModuleProgress, send_progress};
use crate::utils::cmd::{CommandRunner, SystemCommandRunner};
use crate::utils::debug_log::DebugTrace;
use crate::utils::event_xml::{
    EventRecord, logged_at, parse_events, read_events, system_log_query,
};
use chrono::{DateTime, Utc};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::Sender;

/// Parsed WHEA hardware event record.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WheaEventRecord {
    pub event_id: u32,
    pub level: Option<String>,
    /// When it was logged.
    pub logged: Option<DateTime<Utc>>,
    pub error_source: Option<String>,
    pub error_type: Option<String>,
    pub apic_id: Option<u32>,
    pub mca_bank: Option<u32>,
    pub mci_stat: Option<String>,
    pub mci_addr: Option<String>,
    pub mci_misc: Option<String>,
    pub bus_dev_func: Option<String>,
    pub primary_device_name: Option<String>,
    pub raw_snippet: String,
}

pub struct WheaLoggerModule {
    config: ModuleConfig,
    runner: Arc<dyn CommandRunner>,
    /// What the last scan left unchecked, see [`DiagnosticModule::not_checked`].
    not_checked: crate::modules::Unchecked,
}

// What the window says after a scan that gave a part of this check up
// (#338). Until then it was a line of the verbose trace only.
const OLDER_EVENTS_NOT_CHECKED: &str = "Older hardware errors were not checked: Windows logged more than this check reads at once, and the rest could not be read.";

impl WheaLoggerModule {
    pub fn new(config: ModuleConfig) -> Self {
        Self::with_runner(config, Arc::new(SystemCommandRunner::new()))
    }

    pub fn with_runner(config: ModuleConfig, runner: Arc<dyn CommandRunner>) -> Self {
        Self {
            config,
            runner,
            not_checked: Default::default(),
        }
    }

    /// How many hours back the `wevtutil` query looks: the event log
    /// setting, but at least a week. WHEA faults are rare, and this is the
    /// only check that reads them.
    fn window_hours(&self) -> u32 {
        self.config.max_event_log_hours.max(MIN_WINDOW_HOURS)
    }

    fn lookback_ms(&self) -> u64 {
        u64::from(self.window_hours()) * 3_600_000
    }

    /// The fatal, processor and memory events (1, 18, 19, 20, 46, 47, or any
    /// Level 1/2 event) of the window that are not among `events`, for when the
    /// first query came back full.
    ///
    /// A PC with a link power management problem logs event 17 many times a
    /// minute. The newest [`WHEA_EVENT_LIMIT`] events are then all 17, and a
    /// machine check from yesterday was never returned: only the PCIe
    /// finding appeared (#265). Storage asks twice for the same reason. A
    /// second query that fails leaves the first one's events standing.
    async fn older_severe_events(
        &self,
        dbg: &DebugTrace,
        events: &[EventRecord],
    ) -> Vec<EventRecord> {
        let query = system_log_query(
            &format!("Provider[@Name='{WHEA_PROVIDER}'] and ({SEVERE_EVENT_IDS})"),
            self.lookback_ms(),
            WHEA_EVENT_LIMIT,
        );
        let query: Vec<&str> = query.iter().map(String::as_str).collect();
        let out = dbg
            .run(
                &self.runner,
                "wevtutil.exe",
                &query,
                Duration::from_secs(15),
            )
            .await;
        match read_events(out) {
            Ok(severe) => severe.into_iter().filter(|e| !events.contains(e)).collect(),
            Err(err) => {
                self.not_checked.push(OLDER_EVENTS_NOT_CHECKED);
                dbg.warn(format!(
                    "The older fatal, processor and memory events could not be read: {err}"
                ))
                .await;
                Vec::new()
            }
        }
    }
}

#[async_trait::async_trait]
impl DiagnosticModule for WheaLoggerModule {
    fn id(&self) -> &'static str {
        "whea_logger"
    }

    fn name(&self) -> &'static str {
        "WHEA Hardware Error Logger"
    }

    fn description(&self) -> &'static str {
        "Monitors Windows Hardware Error Architecture (WHEA) events: CPU cache hierarchy, PCIe root ports, APIC IDs, and memory bus errors"
    }

    fn icon(&self) -> &'static str {
        "[WHEA]"
    }

    fn not_checked(&self) -> Vec<String> {
        self.not_checked.notes()
    }

    async fn scan(
        &self,
        progress_tx: Option<Sender<ModuleProgress>>,
    ) -> Result<Vec<Issue>, String> {
        let mut issues = Vec::new();
        self.not_checked.clear();
        let dbg = DebugTrace::scan(self.id(), progress_tx.clone(), self.config.verbose_logging);

        // Step 1: Initialise WHEA Query
        let window_hours = self.window_hours();
        send_progress(
            &progress_tx,
            self.id(),
            15,
            &format!(
                "Scanning WHEA hardware errors over the last {}h...",
                window_hours
            ),
            Some("Querying Microsoft-Windows-WHEA-Logger via wevtutil..."),
        )
        .await;

        let query = system_log_query(
            &format!("Provider[@Name='{WHEA_PROVIDER}']"),
            self.lookback_ms(),
            WHEA_EVENT_LIMIT,
        );
        let query: Vec<&str> = query.iter().map(String::as_str).collect();

        dbg.section("WHEA-Logger Query").await;
        dbg.kv("provider", WHEA_PROVIDER).await;
        dbg.kv("lookback_hours", window_hours.to_string()).await;

        let whea_out = dbg
            .run(
                &self.runner,
                "wevtutil.exe",
                &query,
                Duration::from_secs(15),
            )
            .await;

        // Step 2: Parse WHEA Events
        send_progress(
            &progress_tx,
            self.id(),
            50,
            "Analysing WHEA events & hardware fault localization...",
            Some("Parsing APIC-IDs, MCA Banks, and PCIe Root Port addresses..."),
        )
        .await;

        // A refused query is not a clean bill of health (see `read_events`).
        let (parsed_events, capped) = match read_events(whea_out) {
            Ok(mut events) => {
                let capped = events.len() >= WHEA_EVENT_LIMIT;
                if capped {
                    let older = self.older_severe_events(&dbg, &events).await;
                    events.extend(older);
                }
                (whea_records(events), capped)
            }
            Err(err) => {
                dbg.warn(format!("Failed to query WHEA event logs: {}", err))
                    .await;
                return Err(err);
            }
        };
        dbg.kv("total_whea_events", parsed_events.len().to_string())
            .await;

        if parsed_events.is_empty() {
            send_progress(
                &progress_tx,
                self.id(),
                90,
                "WHEA hardware telemetry healthy",
                Some("No WHEA CPU, memory, or PCIe bus errors recorded."),
            )
            .await;
            send_progress(&progress_tx, self.id(), 100, "WHEA analysis complete", None).await;
            return Ok(issues);
        }

        // Step 3: Categorise and Triangulate Errors
        send_progress(
            &progress_tx,
            self.id(),
            80,
            "Classifying CPU, PCIe and memory faults...",
            Some("Triangulating core, bank and bus mappings..."),
        )
        .await;

        // A passed memory test answers the findings that offer one; it is
        // read only when there is such a finding.
        let memory_test = if parsed_events
            .iter()
            .any(|e| matches!(e.event_id, 18 | 19 | 20 | 46 | 47))
        {
            last_passed_memory_test(&*self.runner).await
        } else {
            None
        };

        // 1. CPU / Cache Hierarchy / MCA Errors (Events 18, 19 & 20)
        let cpu_events: Vec<&WheaEventRecord> = parsed_events
            .iter()
            .filter(|e| matches!(e.event_id, 18..=20))
            .collect();

        if !cpu_events.is_empty() {
            let has_fatal = cpu_events.iter().any(|e| matches!(e.event_id, 18 | 20));
            let count = cpu_events.len();

            let mut apic_ids = BTreeMap::new();
            let mut mca_banks = BTreeSet::new();
            let mut fault_addrs = BTreeSet::new();
            let mut mci_stats = BTreeSet::new();

            for e in &cpu_events {
                if let Some(apic) = e.apic_id {
                    *apic_ids.entry(apic).or_insert(0usize) += 1;
                }
                if let Some(bank) = e.mca_bank {
                    mca_banks.insert(bank);
                }
                if let Some(ref addr) = e.mci_addr
                    && addr != "0x0"
                    && addr != "0"
                {
                    fault_addrs.insert(addr.clone());
                }
                if let Some(ref stat) = e.mci_stat {
                    mci_stats.insert(stat.clone());
                }
            }

            let apic_summary = if !apic_ids.is_empty() {
                apic_ids
                    .iter()
                    .map(|(apic, cnt)| {
                        let core_est = apic / 2;
                        format!("APIC ID {} (Core ~#{}, {} events)", apic, core_est, cnt)
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            } else {
                "Unknown Core".to_string()
            };

            let banks_summary = if !mca_banks.is_empty() {
                mca_banks
                    .into_iter()
                    .map(|b| format!("MCABank {}", b))
                    .collect::<Vec<_>>()
                    .join(", ")
            } else {
                "N/A".to_string()
            };

            let addrs_summary = if !fault_addrs.is_empty() {
                format!(
                    "Fault Addresses: {}",
                    fault_addrs
                        .into_iter()
                        .take(4)
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            } else {
                String::new()
            };

            let severity = if has_fatal || count >= 10 {
                Severity::Critical
            } else {
                Severity::Warning
            };

            let mut tech_lines = vec![
                format!(
                    "Detected {} WHEA CPU/Cache Hierarchy error events within {}h window.",
                    count, window_hours
                ),
                format!("Affected Hardware: {}", apic_summary),
                format!("MCA Banks: {}", banks_summary),
            ];
            if !addrs_summary.is_empty() {
                tech_lines.push(addrs_summary);
            }
            if !mci_stats.is_empty() {
                tech_lines.push(format!(
                    "MciStat Signature(s): {}",
                    mci_stats.into_iter().take(3).collect::<Vec<_>>().join(", ")
                ));
            }

            let sample_snippet = cpu_events
                .iter()
                .take(2)
                .map(|e| e.raw_snippet.as_str())
                .collect::<Vec<_>>()
                .join("\n---\n");

            issues.push(memory_test_finding(Issue::new(
                "whea_cpu_cache_error",
                self.id(),
                format!("WHEA CPU & Cache Hierarchy error(s) on {}", apic_summary),
                "Hardware & Stability",
                severity,
                RiskScore::Medium,
                format!(
                    "Windows Hardware Error Architecture (WHEA) logged {} CPU machine check / cache hierarchy warning(s). Typical root causes include unstable CPU undervolt/overclock (Curve Optimizer), degraded CPU silicon, memory controller strain, or outdated motherboard BIOS.",
                    count
                ),
                format!("{}\n\nEvent Log Excerpt:\n{}", tech_lines.join("\n"), sample_snippet),
                "Schedule Windows Memory Diagnostic (mdsched.exe) and review BIOS voltage / XMP / Curve Optimizer settings",
                vec![
                    "Schedule Windows Memory Diagnostic (mdsched.exe) for the next reboot".to_string(),
                    "Update motherboard BIOS/UEFI to latest AGESA/Microcode firmware".to_string(),
                    "Relax aggressive CPU undervolts (Curve Optimizer) or reset overclocking to defaults".to_string(),
                ],
            ), memory_test, cpu_events.iter().map(|e| e.logged)));
        }

        // 2. Corrected PCIe Root Port / Bus Errors (Event 17, or other
        // non-fatal/corrected events with PCIe Bus:Device:Function such as
        // Event 41). Fatal PCIe errors (Event 16, Event 40, or any Level 1/2
        // Critical/Error event) must NEVER be downgraded into corrected PCIe
        // warnings; they are handled in `fatal_events` below.
        let pcie_events: Vec<&WheaEventRecord> = parsed_events
            .iter()
            .filter(|e| {
                e.event_id == 17
                    || (e.bus_dev_func.is_some()
                        && !matches!(e.event_id, 1 | 16 | 18 | 19 | 20 | 40 | 46 | 47)
                        && !matches!(e.level.as_deref(), Some("Critical" | "Error")))
            })
            .collect();

        if !pcie_events.is_empty() {
            let count = pcie_events.len();
            // The query stops at its limit, so a full answer is a floor.
            let counted = if capped {
                format!("{count} or more")
            } else {
                count.to_string()
            };
            let mut devices = BTreeSet::new();
            let mut bdfs = BTreeSet::new();

            for e in &pcie_events {
                if let Some(ref dev) = e.primary_device_name {
                    devices.insert(dev.clone());
                }
                if let Some(ref bdf) = e.bus_dev_func {
                    bdfs.insert(bdf.clone());
                }
            }

            let bdf_str = if !bdfs.is_empty() {
                bdfs.into_iter().collect::<Vec<_>>().join(", ")
            } else {
                "PCIe Root Port".to_string()
            };

            let dev_str = if !devices.is_empty() {
                devices.into_iter().take(3).collect::<Vec<_>>().join("; ")
            } else {
                "Generic PCI Express Device".to_string()
            };

            let severity = if count >= 20 {
                Severity::Critical
            } else {
                Severity::Warning
            };

            let sample_snippet = pcie_events
                .iter()
                .take(2)
                .map(|e| e.raw_snippet.as_str())
                .collect::<Vec<_>>()
                .join("\n---\n");

            let mut issue = Issue::new(
                "whea_pcie_bus_error",
                self.id(),
                format!("WHEA PCI Express Root Port error(s) on {}", bdf_str),
                "Hardware & Stability",
                severity,
                RiskScore::Medium,
                format!(
                    "{} corrected PCIe hardware error(s) logged by WHEA. This typically points to aggressive PCIe Active State Power Management (ASPM) link transitions, GPU/NVMe riser cable issues, or PCIe signal degradation.",
                    counted
                ),
                format!(
                    "Bus:Device:Function: {}\nDevice ID: {}\nTotal Occurrences: {}\n\nEvent Log Excerpt:\n{}",
                    bdf_str, dev_str, counted, sample_snippet
                ),
                "Disable aggressive PCIe Link State Power Management (ASPM) via powercfg and check PCIe riser/seating",
                vec![
                    "Switch PCIe Link State Power Management (ASPM) off on mains and battery (powercfg /setacvalueindex and /setdcvalueindex ... ASPM 0)".to_string(),
                    format!("{BY_HAND}Check GPU / NVMe physical seating and PCIe riser cable integrity"),
                    format!("{BY_HAND}Update motherboard chipset and NVMe / GPU driver firmware"),
                ],
            )
            .with_pace(RepairPace::Quick);
            // Switching ASPM off on DC battery degrades laptop deep C-states /
            // battery life, so the user opts in rather than auto-applying it.
            issue.is_selected = false;

            // The events stay in the window for a week after ASPM is off.
            // With it off already (or unavailable via powercfg, e.g. Modern
            // Standby laptops) the repair cannot or need not change it, so the
            // finding is advice.
            match self.aspm_indices().await {
                Ok((0, 0)) => {
                    issue.description = format!(
                        "{counted} corrected PCIe hardware error(s) logged by WHEA. PCIe Link State Power Management (ASPM) is already off on mains and battery. If it was switched off after these errors, see whether new ones are logged; if they keep coming, the device, its slot or riser cable, or its firmware is the likelier cause."
                    );
                    issue.technical_details = format!(
                        "ASPM: off on mains and battery\n{}",
                        issue.technical_details
                    );
                    issue.recommended_fix =
                        "Check the device's seating and riser cable, and update its firmware"
                            .to_string();
                    issue.fix_steps.remove(0);
                    for step in &mut issue.fix_steps {
                        if let Some(rest) = step.strip_prefix(BY_HAND) {
                            *step = rest.to_string();
                        }
                    }
                    issue.pace = None;
                    issue = issue.with_advice_only();
                }
                Ok(_) => {}
                Err(err) => {
                    dbg.warn(format!("PCIe ASPM not read: {err}")).await;
                    issue.description = format!(
                        "{counted} corrected PCIe hardware error(s) logged by WHEA. Windows powercfg does not expose PCIe Link State Power Management (ASPM) on this PC, so WinMedic cannot toggle it automatically."
                    );
                    issue.recommended_fix =
                        "Check the device's seating and riser cable, and update its firmware"
                            .to_string();
                    issue.fix_steps.remove(0);
                    for step in &mut issue.fix_steps {
                        if let Some(rest) = step.strip_prefix(BY_HAND) {
                            *step = rest.to_string();
                        }
                    }
                    issue.pace = None;
                    issue = issue.with_advice_only();
                }
            }
            issues.push(issue);
        }

        // 3. Memory Integrity Errors (Event 46 fatal/uncorrectable, Event 47 corrected)
        let mem_events: Vec<&WheaEventRecord> = parsed_events
            .iter()
            .filter(|e| matches!(e.event_id, 46 | 47))
            .collect();

        if !mem_events.is_empty() {
            let count = mem_events.len();
            let has_uncorrectable = mem_events.iter().any(|e| e.event_id == 46);
            let mut addrs = BTreeSet::new();

            for e in &mem_events {
                if let Some(ref addr) = e.mci_addr {
                    addrs.insert(addr.clone());
                }
            }

            let sample_snippet = mem_events
                .iter()
                .take(2)
                .map(|e| e.raw_snippet.as_str())
                .collect::<Vec<_>>()
                .join("\n---\n");

            let description = if has_uncorrectable {
                "Windows Hardware Error Architecture logged fatal uncorrectable physical memory errors (Event 46). This strongly indicates a failing DIMM module or unstable RAM timing/voltage (XMP/EXPO)."
            } else {
                "Windows Hardware Error Architecture logged physical memory parity or corrected ECC/RAM errors. This indicates RAM timing/voltage instability (XMP/EXPO) or a failing DIMM module."
            };

            issues.push(memory_test_finding(Issue::new(
                "whea_memory_error",
                self.id(),
                format!("WHEA Memory parity & controller error(s) ({} events)", count),
                "Hardware & Stability",
                Severity::Critical,
                RiskScore::Low,
                description,
                format!("Error count: {}\nAddresses: {}\n\n{}", count, addrs.into_iter().collect::<Vec<_>>().join(", "), sample_snippet),
                "Schedule Windows Memory Diagnostic (mdsched.exe) and relax XMP/EXPO memory timings",
                vec![
                    "Schedule Windows Memory Diagnostic (mdsched.exe) for the next reboot".to_string(),
                    "Lower XMP/EXPO memory frequency by 200-400 MT/s in BIOS or increase DRAM/SOC voltage".to_string(),
                ],
            ), memory_test, mem_events.iter().map(|e| e.logged)));
        }

        // 4. Fatal hardware errors (Event 1 generic fatal, Event 16 fatal PCIe
        // Root Port error, Event 40 fatal PCI/PCIe device error, plus any other
        // unclassified Level 1/2 WHEA event — even when `Bus`/`Device`/`Function`
        // is populated). The specific non-fatal/CPU/memory events (17 for
        // corrected PCIe, 18/19/20 for processor/MCA, 46/47 for memory) are
        // classified in their dedicated buckets above.
        // The id is older than this reading and kept, so earlier reports and
        // the history still match.
        let fatal_events: Vec<&WheaEventRecord> = parsed_events
            .iter()
            .filter(|e| {
                matches!(e.event_id, 1 | 16 | 40)
                    || (!matches!(e.event_id, 17 | 18 | 19 | 20 | 46 | 47)
                        && matches!(e.level.as_deref(), Some("Critical" | "Error")))
            })
            .collect();

        if !fatal_events.is_empty() {
            let count = fatal_events.len();
            let mut fatal_bdfs = BTreeSet::new();
            let mut fatal_devices = BTreeSet::new();
            for e in &fatal_events {
                if let Some(ref bdf) = e.bus_dev_func {
                    fatal_bdfs.insert(bdf.clone());
                }
                if let Some(ref dev) = e.primary_device_name {
                    fatal_devices.insert(dev.clone());
                }
            }
            let sample_snippet = fatal_events
                .iter()
                .take(2)
                .map(|e| e.raw_snippet.as_str())
                .collect::<Vec<_>>()
                .join("\n---\n");

            let (description, technical_details, steps) = if !fatal_bdfs.is_empty() {
                let bdf_str = fatal_bdfs.into_iter().collect::<Vec<_>>().join(", ");
                let mut detail_lines = vec![
                    format!("Total Events: {count}"),
                    format!("Bus:Device:Function: {bdf_str}"),
                ];
                if !fatal_devices.is_empty() {
                    detail_lines.push(format!(
                        "Device ID: {}",
                        fatal_devices
                            .into_iter()
                            .take(3)
                            .collect::<Vec<_>>()
                            .join("; ")
                    ));
                }
                (
                    format!(
                        "Windows logged a fatal, uncorrectable PCIe hardware error (Bus:Device:Function {bdf_str}). Unlike corrected PCIe warnings (Event 17), this indicates a serious device, slot, riser cable, or platform stability fault and often accompanies a WHEA_UNCORRECTABLE_ERROR blue screen."
                    ),
                    format!(
                        "{}\n\nEvent Log Excerpt:\n{}",
                        detail_lines.join("\n"),
                        sample_snippet
                    ),
                    vec![
                        "Check physical seating and riser cable integrity for the affected PCIe device".to_string(),
                        "Reset CPU and memory overclocking, undervolting and XMP/EXPO to the BIOS defaults".to_string(),
                        "Update the motherboard BIOS/UEFI, chipset, and device drivers".to_string(),
                        "Check system temperatures and power delivery under load".to_string(),
                    ],
                )
            } else {
                (
                    "Windows logged a fatal hardware error. The event holds only the raw error record, so it does not say which component failed. It usually comes with a WHEA_UNCORRECTABLE_ERROR blue screen; unstable CPU or memory settings are a common cause, a failing component another.".to_string(),
                    format!("Total Events: {count}\n\nEvent Log Excerpt:\n{sample_snippet}"),
                    vec![
                        "Reset CPU and memory overclocking, undervolting and XMP/EXPO to the BIOS defaults".to_string(),
                        "Update the motherboard BIOS/UEFI".to_string(),
                        "Check CPU temperatures and the power supply under load".to_string(),
                    ],
                )
            };

            issues.push(
                Issue::new(
                    "whea_storage_platform_error",
                    self.id(),
                    format!("WHEA fatal hardware error(s) ({} events)", count),
                    "Hardware & Stability",
                    Severity::Critical,
                    RiskScore::Medium,
                    description,
                    technical_details,
                    "Run the PC at BIOS defaults and see whether the error comes back",
                    steps,
                )
                .with_advice_only(),
            );
        }

        send_progress(
            &progress_tx,
            self.id(),
            100,
            "WHEA hardware diagnosis complete",
            None,
        )
        .await;

        Ok(issues)
    }

    async fn fix(
        &self,
        issue_id: &str,
        progress_tx: Option<Sender<FixProgress>>,
    ) -> Result<String, String> {
        match issue_id {
            "whea_pcie_bus_error" => {
                if let Some(ref tx) = progress_tx {
                    let _ = tx
                        .send(FixProgress {
                            issue_id: issue_id.to_string(),
                            step_description:
                                "Switching PCIe Link State Power Management (ASPM) off..."
                                    .to_string(),
                            is_success: true,
                            error: None,
                            console_line: Some(format!("powercfg {}", ASPM_OFF_AC.join(" "))),
                        })
                        .await;
                }
                self.switch_aspm_off().await
            }
            "whea_cpu_cache_error" | "whea_memory_error" => {
                schedule_memory_test(&*self.runner).await
            }
            // The fatal-error finding is advice: a repair run never asks.
            _ => Err(format!("Unknown WHEA issue id: {}", issue_id)),
        }
    }
}

/// `powercfg` arguments that switch PCIe ASPM off on mains and on battery.
/// `ASPM` is the setting's alias; without it powercfg has three arguments
/// instead of four and exits with "Invalid parameters".
const ASPM_OFF_AC: [&str; 5] = [
    "/setacvalueindex",
    "SCHEME_CURRENT",
    "SUB_PCIEXPRESS",
    "ASPM",
    "0",
];
const ASPM_OFF_DC: [&str; 5] = [
    "/setdcvalueindex",
    "SCHEME_CURRENT",
    "SUB_PCIEXPRESS",
    "ASPM",
    "0",
];
const ASPM_QUERY: [&str; 4] = ["/query", "SCHEME_CURRENT", "SUB_PCIEXPRESS", "ASPM"];

/// The AC and DC index `powercfg /query` prints for one setting.
///
/// The labels are translated ("Index der aktuellen Wechselstromeinstellung");
/// the two indices are the only `0x` numbers of an option setting, AC first.
pub fn powercfg_indices(output: &str) -> Option<(u32, u32)> {
    let values: Vec<u32> = output
        .lines()
        .filter_map(|line| {
            let hex = line.trim().rsplit(' ').next()?.strip_prefix("0x")?;
            u32::from_str_radix(hex, 16).ok()
        })
        .collect();
    match values[..] {
        [.., ac, dc] => Some((ac, dc)),
        _ => None,
    }
}

impl WheaLoggerModule {
    async fn aspm_indices(&self) -> Result<(u32, u32), String> {
        let out = self
            .runner
            .run("powercfg.exe", &ASPM_QUERY, Duration::from_secs(10))
            .await?;
        if !out.success {
            return Err(format!(
                "powercfg /query failed (exit code {:?}): {}",
                out.exit_code,
                out.stderr.trim()
            ));
        }
        powercfg_indices(&out.stdout)
            .ok_or_else(|| "powercfg /query printed no ASPM setting".to_string())
    }

    /// Switch ASPM off, then read the setting back. The message names the
    /// values it had, so they can be set again.
    async fn switch_aspm_off(&self) -> Result<String, String> {
        let (ac, dc) = self.aspm_indices().await?;
        // Off since the scan: nothing to change is no repair, and counted as
        // one it was recorded as a success on every run.
        if (ac, dc) == (0, 0) {
            return Err(
                "PCIe Link State Power Management is already off on mains and battery; nothing was changed."
                    .to_string(),
            );
        }
        for args in [
            &ASPM_OFF_AC[..],
            &ASPM_OFF_DC[..],
            &["/setactive", "SCHEME_CURRENT"],
        ] {
            let out = self
                .runner
                .run("powercfg.exe", args, Duration::from_secs(10))
                .await?;
            if !out.success {
                return Err(format!(
                    "powercfg {} failed (exit code {:?}): {}",
                    args.join(" "),
                    out.exit_code,
                    [out.stdout.trim(), out.stderr.trim()].join(" ").trim()
                ));
            }
        }
        match self.aspm_indices().await? {
            (0, 0) => Ok(format!(
                "PCIe Link State Power Management is off; on battery that costs a little runtime. It was {ac} on mains and {dc} on battery: `powercfg /setacvalueindex SCHEME_CURRENT SUB_PCIEXPRESS ASPM {ac}` and `/setdcvalueindex ... {dc}` put it back."
            )),
            (ac_now, dc_now) => Err(format!(
                "powercfg ran, but ASPM still reads {ac_now} on mains and {dc_now} on battery."
            )),
        }
    }
}

const WHEA_PROVIDER: &str = "Microsoft-Windows-WHEA-Logger";

/// How many events one query returns, the newest first.
const WHEA_EVENT_LIMIT: usize = 50;

/// The events that are no corrected PCIe error: a fatal error of an unknown
/// component (1), a fatal PCIe error (16, 40), a machine check (18, 20), a
/// cache hierarchy error (19), a memory error (46, 47), or any other
/// Critical/Error WHEA event.
const SEVERE_EVENT_IDS: &str = "EventID=1 or EventID=16 or EventID=18 or EventID=19 or EventID=20 or EventID=40 or EventID=46 or EventID=47 or Level=1 or Level=2";

/// A week, see [`WheaLoggerModule::window_hours`].
const MIN_WINDOW_HOURS: u32 = 7 * 24;

/// Parses `wevtutil /f:xml` output into `WheaEventRecord`s.
///
/// Everything is read from the event's named `EventData` fields. The text
/// rendering this used to parse labels them in the display language
/// ("Fehlerquelle", "Prozessor-APIC-ID"), which no parser can keep up with,
/// and its attempt at XML looked for `Name="..."` in double quotes while
/// `wevtutil` writes single ones, so that branch never matched either.
pub fn parse_whea_output(raw_output: &str) -> Vec<WheaEventRecord> {
    whea_records(parse_events(raw_output))
}

/// The WHEA-Logger events among `events`, as `WheaEventRecord`s.
pub fn whea_records(events: Vec<EventRecord>) -> Vec<WheaEventRecord> {
    events
        .into_iter()
        .filter(|event| event.provider == WHEA_PROVIDER)
        .map(|event| {
            let text = |name: &str| event.data(name).map(str::to_string);
            let number = |name: &str| event.data(name).and_then(parse_number);
            let bus_dev_func = match (
                event.data("Bus"),
                event.data("Device"),
                event.data("Function"),
            ) {
                (Some(bus), Some(device), Some(function)) => {
                    Some(format!("{bus}:{device}:{function}"))
                }
                _ => None,
            };
            let primary_device_name = text("PrimaryDeviceName").or_else(|| {
                let vendor = event.data("VendorID").and_then(parse_number)?;
                let device = event.data("DeviceID").and_then(parse_number)?;
                Some(format!(r"PCI\VEN_{vendor:04X}&DEV_{device:04X}"))
            });
            WheaEventRecord {
                event_id: event.event_id,
                level: event.level.map(|level| level_name(level).to_string()),
                logged: logged_at(&event),
                error_source: text("ErrorSource"),
                error_type: text("ErrorType"),
                apic_id: number("ApicId"),
                mca_bank: number("MCABank"),
                mci_stat: text("MciStat"),
                // Memory events (47) carry a physical address instead.
                mci_addr: text("MciAddr").or_else(|| text("PhysicalAddress")),
                mci_misc: text("MciMisc"),
                bus_dev_func,
                primary_device_name,
                raw_snippet: event.details(),
            }
        })
        .collect()
}

/// `0x1c` or `28`.
fn parse_number(value: &str) -> Option<u32> {
    let value = value.trim();
    match value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        Some(hex) => u32::from_str_radix(hex, 16).ok(),
        None => value.parse().ok(),
    }
}

fn level_name(level: u8) -> &'static str {
    match level {
        1 => "Critical",
        2 => "Error",
        3 => "Warning",
        4 => "Information",
        _ => "Verbose",
    }
}

#[cfg(test)]
#[path = "whea_logger_tests.rs"]
mod tests;
