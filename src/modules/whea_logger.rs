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

const WHEA_PROVIDER: &str = "Microsoft-Windows-WHEA-Logger";
const WHEA_EVENT_LIMIT: usize = 50;
const SEVERE_IDS: &str = "EventID=1 or EventID=16 or EventID=18 or EventID=19 or EventID=20 or EventID=40 or EventID=46 or EventID=47 or Level=1 or Level=2";
const MIN_WINDOW_HOURS: u32 = 7 * 24;
const OLDER_EVENTS_NOT_CHECKED: &str = "Older hardware errors were not checked: Windows logged more than this check reads at once, and the rest could not be read.";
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
const CAT: &str = "Hardware & Stability";

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WheaEventRecord {
    pub event_id: u32,
    pub level: Option<String>,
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
    not_checked: crate::modules::Unchecked,
}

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
    fn window_hours(&self) -> u32 {
        self.config.max_event_log_hours.max(MIN_WINDOW_HOURS)
    }

    async fn query_events(
        &self,
        dbg: &DebugTrace,
        extra: &str,
    ) -> Result<Vec<EventRecord>, String> {
        let q = system_log_query(
            &format!("Provider[@Name='{WHEA_PROVIDER}']{extra}"),
            u64::from(self.window_hours()) * 3_600_000,
            WHEA_EVENT_LIMIT,
        );
        let args: Vec<&str> = q.iter().map(String::as_str).collect();
        read_events(
            dbg.run(&self.runner, "wevtutil.exe", &args, Duration::from_secs(15))
                .await,
        )
    }

    /// Re-query fatal/CPU/memory events when high-frequency Event 17 fills the first page.
    async fn older_severe_events(
        &self,
        dbg: &DebugTrace,
        events: &[EventRecord],
    ) -> Vec<EventRecord> {
        match self
            .query_events(dbg, &format!(" and ({SEVERE_IDS})"))
            .await
        {
            Ok(s) => s.into_iter().filter(|e| !events.contains(e)).collect(),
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
        self.not_checked.clear();
        let dbg = DebugTrace::scan(self.id(), progress_tx.clone(), self.config.verbose_logging);
        let prog = async |pct, msg: &str, d: Option<&str>| {
            send_progress(&progress_tx, self.id(), pct, msg, d).await
        };
        let hrs = self.window_hours();
        prog(
            15,
            &format!("Scanning WHEA hardware errors over the last {hrs}h..."),
            Some("Querying Microsoft-Windows-WHEA-Logger via wevtutil..."),
        )
        .await;
        dbg.section("WHEA-Logger Query").await;
        dbg.kv("provider", WHEA_PROVIDER).await;
        dbg.kv("lookback_hours", hrs.to_string()).await;
        let out = self.query_events(&dbg, "").await;
        prog(
            50,
            "Analysing WHEA events & hardware fault localization...",
            Some("Parsing APIC-IDs, MCA Banks, and PCIe Root Port addresses..."),
        )
        .await;
        let (parsed, capped) = match out {
            Ok(mut ev) => {
                let c = ev.len() >= WHEA_EVENT_LIMIT;
                if c {
                    let o = self.older_severe_events(&dbg, &ev).await;
                    ev.extend(o);
                }
                (whea_records(ev), c)
            }
            Err(err) => {
                dbg.warn(format!("Failed to query WHEA event logs: {err}"))
                    .await;
                return Err(err);
            }
        };
        dbg.kv("total_whea_events", parsed.len().to_string()).await;
        if parsed.is_empty() {
            prog(
                90,
                "WHEA hardware telemetry healthy",
                Some("No WHEA CPU, memory, or PCIe bus errors recorded."),
            )
            .await;
            prog(100, "WHEA analysis complete", None).await;
            return Ok(Vec::new());
        }
        prog(
            80,
            "Classifying CPU, PCIe and memory faults...",
            Some("Triangulating core, bank and bus mappings..."),
        )
        .await;
        let mt = if parsed
            .iter()
            .any(|e| matches!(e.event_id, 18 | 19 | 20 | 46 | 47))
        {
            last_passed_memory_test(&*self.runner).await
        } else {
            None
        };
        let mut issues = Vec::new();
        issues.extend(self.build_cpu_cache_issue(&parsed, hrs, mt));
        issues.extend(self.build_pcie_bus_issue(&dbg, &parsed, capped).await);
        issues.extend(self.build_memory_issue(&parsed, mt));
        issues.extend(self.build_fatal_hardware_issue(&parsed));
        prog(100, "WHEA hardware diagnosis complete", None).await;
        Ok(issues)
    }

    async fn fix(
        &self,
        issue_id: &str,
        progress_tx: Option<Sender<FixProgress>>,
    ) -> Result<String, String> {
        match issue_id {
            "whea_pcie_bus_error" => {
                if let Some(tx) = progress_tx {
                    let _ = tx
                        .send(FixProgress {
                            issue_id: issue_id.into(),
                            step_description:
                                "Switching PCIe Link State Power Management (ASPM) off...".into(),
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
            _ => Err(format!("Unknown WHEA issue id: {issue_id}")),
        }
    }
}

/// Extract the AC and DC hex indices from `powercfg /query` (language-neutral).
pub fn powercfg_indices(output: &str) -> Option<(u32, u32)> {
    let v: Vec<u32> = output
        .lines()
        .filter_map(|l| {
            u32::from_str_radix(l.trim().rsplit(' ').next()?.strip_prefix("0x")?, 16).ok()
        })
        .collect();
    match v[..] {
        [.., ac, dc] => Some((ac, dc)),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn whea_issue(
    id: &str,
    mod_id: &str,
    title: String,
    sev: Severity,
    risk: RiskScore,
    desc: impl Into<String>,
    details: String,
    rec: &str,
    steps: &[&str],
) -> Issue {
    let issue = Issue::new(
        id,
        mod_id,
        title,
        CAT,
        sev,
        risk,
        desc,
        details,
        rec,
        steps.iter().map(|s| (*s).to_string()).collect(),
    );
    let kind = crate::utils::usage_data::fix_kind(&issue.id);
    issue
        .with_repair_phase(crate::engine::issue::RepairPhase::RebootAndRemaining)
        .with_fix_kind(kind)
}
fn snippets(ev: &[&WheaEventRecord]) -> String {
    ev.iter()
        .take(2)
        .map(|e| e.raw_snippet.as_str())
        .collect::<Vec<_>>()
        .join("\n---\n")
}
fn join_set(s: BTreeSet<String>, take: usize, sep: &str, fb: &str) -> String {
    if s.is_empty() {
        fb.into()
    } else {
        s.into_iter().take(take).collect::<Vec<_>>().join(sep)
    }
}
fn bdfs_and_devs(ev: &[&WheaEventRecord]) -> (BTreeSet<String>, BTreeSet<String>) {
    let (mut b, mut d) = (BTreeSet::new(), BTreeSet::new());
    for e in ev {
        if let Some(x) = &e.bus_dev_func {
            b.insert(x.clone());
        }
        if let Some(x) = &e.primary_device_name {
            d.insert(x.clone());
        }
    }
    (b, d)
}
fn to_advice(mut issue: Issue, desc: String, prefix: Option<&str>) -> Issue {
    issue.description = desc;
    if let Some(p) = prefix {
        issue.technical_details = format!("{p}\n{}", issue.technical_details);
    }
    issue.recommended_fix =
        "Check the device's seating and riser cable, and update its firmware".into();
    issue.fix_steps.remove(0);
    for s in &mut issue.fix_steps {
        if let Some(r) = s.strip_prefix(BY_HAND) {
            *s = r.into();
        }
    }
    issue.pace = None;
    issue.with_advice_only()
}

impl WheaLoggerModule {
    fn build_cpu_cache_issue(
        &self,
        parsed: &[WheaEventRecord],
        hrs: u32,
        mt: Option<DateTime<Utc>>,
    ) -> Option<Issue> {
        let cpu: Vec<&WheaEventRecord> = parsed
            .iter()
            .filter(|e| matches!(e.event_id, 18..=20))
            .collect();
        if cpu.is_empty() {
            return None;
        }
        let (fatal, count) = (cpu.iter().any(|e| matches!(e.event_id, 18 | 20)), cpu.len());
        let (mut apic, mut banks, mut addrs, mut stats) = (
            BTreeMap::new(),
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::new(),
        );
        for e in &cpu {
            if let Some(a) = e.apic_id {
                *apic.entry(a).or_insert(0usize) += 1;
            }
            if let Some(b) = e.mca_bank {
                banks.insert(format!("MCABank {b}"));
            }
            if let Some(a) = &e.mci_addr
                && a != "0x0"
                && a != "0"
            {
                addrs.insert(a.clone());
            }
            if let Some(s) = &e.mci_stat {
                stats.insert(s.clone());
            }
        }
        let apic_str = if apic.is_empty() {
            "Unknown Core".into()
        } else {
            apic.iter()
                .map(|(a, c)| format!("APIC ID {a} (Core ~#{}, {c} events)", a / 2))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let mut tech = vec![
            format!("Detected {count} WHEA CPU/Cache Hierarchy error events within {hrs}h window."),
            format!("Affected Hardware: {apic_str}"),
            format!("MCA Banks: {}", join_set(banks, usize::MAX, ", ", "N/A")),
        ];
        if !addrs.is_empty() {
            tech.push(format!("Fault Addresses: {}", join_set(addrs, 4, ", ", "")));
        }
        if !stats.is_empty() {
            tech.push(format!(
                "MciStat Signature(s): {}",
                join_set(stats, 3, ", ", "")
            ));
        }
        let sev = if fatal || count >= 10 {
            Severity::Critical
        } else {
            Severity::Warning
        };
        let desc = format!(
            "Windows Hardware Error Architecture (WHEA) logged {count} CPU machine check / cache hierarchy warning(s). Typical root causes include unstable CPU undervolt/overclock (Curve Optimizer), degraded CPU silicon, memory controller strain, or outdated motherboard BIOS."
        );
        let steps = [
            "Schedule Windows Memory Diagnostic (mdsched.exe) for the next reboot",
            "Update motherboard BIOS/UEFI to latest AGESA/Microcode firmware",
            "Relax aggressive CPU undervolts (Curve Optimizer) or reset overclocking to defaults",
        ];
        Some(memory_test_finding(
            whea_issue(
                "whea_cpu_cache_error",
                self.id(),
                format!("WHEA CPU & Cache Hierarchy error(s) on {apic_str}"),
                sev,
                RiskScore::Medium,
                desc,
                format!(
                    "{}\n\nEvent Log Excerpt:\n{}",
                    tech.join("\n"),
                    snippets(&cpu)
                ),
                "Schedule Windows Memory Diagnostic (mdsched.exe) and review BIOS voltage / XMP / Curve Optimizer settings",
                &steps,
            ),
            mt,
            cpu.iter().map(|e| e.logged),
        ))
    }

    async fn build_pcie_bus_issue(
        &self,
        dbg: &DebugTrace,
        parsed: &[WheaEventRecord],
        capped: bool,
    ) -> Option<Issue> {
        // Never downgrade fatal/Error PCIe events into corrected warnings.
        let pcie: Vec<&WheaEventRecord> = parsed
            .iter()
            .filter(|e| {
                e.event_id == 17
                    || (e.bus_dev_func.is_some()
                        && !matches!(e.event_id, 1 | 16 | 18 | 19 | 20 | 40 | 46 | 47)
                        && !matches!(e.level.as_deref(), Some("Critical" | "Error")))
            })
            .collect();
        if pcie.is_empty() {
            return None;
        }
        let count = pcie.len();
        let counted = if capped {
            format!("{count} or more")
        } else {
            count.to_string()
        };
        let (bdfs, devs) = bdfs_and_devs(&pcie);
        let (bdf_str, dev_str) = (
            join_set(bdfs, usize::MAX, ", ", "PCIe Root Port"),
            join_set(devs, 3, "; ", "Generic PCI Express Device"),
        );
        let sev = if count >= 20 {
            Severity::Critical
        } else {
            Severity::Warning
        };
        let desc = format!(
            "{counted} corrected PCIe hardware error(s) logged by WHEA. This typically points to aggressive PCIe Active State Power Management (ASPM) link transitions, GPU/NVMe riser cable issues, or PCIe signal degradation."
        );
        let s2 =
            format!("{BY_HAND}Check GPU / NVMe physical seating and PCIe riser cable integrity");
        let s3 = format!("{BY_HAND}Update motherboard chipset and NVMe / GPU driver firmware");
        let steps = [
            "Switch PCIe Link State Power Management (ASPM) off on mains and battery (powercfg /setacvalueindex and /setdcvalueindex ... ASPM 0)",
            s2.as_str(),
            s3.as_str(),
        ];
        let mut issue = whea_issue("whea_pcie_bus_error", self.id(), format!("WHEA PCI Express Root Port error(s) on {bdf_str}"), sev, RiskScore::Medium, desc, format!("Bus:Device:Function: {bdf_str}\nDevice ID: {dev_str}\nTotal Occurrences: {counted}\n\nEvent Log Excerpt:\n{}", snippets(&pcie)), "Disable aggressive PCIe Link State Power Management (ASPM) via powercfg and check PCIe riser/seating", &steps).with_pace(RepairPace::Quick);
        // Opt-in because disabling ASPM on DC reduces laptop battery runtime.
        issue.is_selected = false;
        match self.aspm_indices().await {
            Ok((0, 0)) => {
                issue = to_advice(
                    issue,
                    format!(
                        "{counted} corrected PCIe hardware error(s) logged by WHEA. PCIe Link State Power Management (ASPM) is already off on mains and battery. If it was switched off after these errors, see whether new ones are logged; if they keep coming, the device, its slot or riser cable, or its firmware is the likelier cause."
                    ),
                    Some("ASPM: off on mains and battery"),
                )
            }
            Ok(_) => {}
            Err(err) => {
                dbg.warn(format!("PCIe ASPM not read: {err}")).await;
                issue = to_advice(
                    issue,
                    format!(
                        "{counted} corrected PCIe hardware error(s) logged by WHEA. Windows powercfg does not expose PCIe Link State Power Management (ASPM) on this PC, so WinMedic cannot toggle it automatically."
                    ),
                    None,
                );
            }
        }
        Some(issue)
    }

    fn build_memory_issue(
        &self,
        parsed: &[WheaEventRecord],
        mt: Option<DateTime<Utc>>,
    ) -> Option<Issue> {
        let mem: Vec<&WheaEventRecord> = parsed
            .iter()
            .filter(|e| matches!(e.event_id, 46 | 47))
            .collect();
        if mem.is_empty() {
            return None;
        }
        let count = mem.len();
        let addrs = mem
            .iter()
            .filter_map(|e| e.mci_addr.as_deref())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
            .join(", ");
        let desc = if mem.iter().any(|e| e.event_id == 46) {
            "Windows Hardware Error Architecture logged fatal uncorrectable physical memory errors (Event 46). This strongly indicates a failing DIMM module or unstable RAM timing/voltage (XMP/EXPO)."
        } else {
            "Windows Hardware Error Architecture logged physical memory parity or corrected ECC/RAM errors. This indicates RAM timing/voltage instability (XMP/EXPO) or a failing DIMM module."
        };
        let steps = [
            "Schedule Windows Memory Diagnostic (mdsched.exe) for the next reboot",
            "Lower XMP/EXPO memory frequency by 200-400 MT/s in BIOS or increase DRAM/SOC voltage",
        ];
        Some(memory_test_finding(
            whea_issue(
                "whea_memory_error",
                self.id(),
                format!("WHEA Memory parity & controller error(s) ({count} events)"),
                Severity::Critical,
                RiskScore::Low,
                desc,
                format!(
                    "Error count: {count}\nAddresses: {addrs}\n\n{}",
                    snippets(&mem)
                ),
                "Schedule Windows Memory Diagnostic (mdsched.exe) and relax XMP/EXPO memory timings",
                &steps,
            ),
            mt,
            mem.iter().map(|e| e.logged),
        ))
    }

    /// Issue ID `whea_storage_platform_error` is preserved for historical report compatibility.
    fn build_fatal_hardware_issue(&self, parsed: &[WheaEventRecord]) -> Option<Issue> {
        let fatal: Vec<&WheaEventRecord> = parsed
            .iter()
            .filter(|e| {
                matches!(e.event_id, 1 | 16 | 40)
                    || (!matches!(e.event_id, 17 | 18 | 19 | 20 | 46 | 47)
                        && matches!(e.level.as_deref(), Some("Critical" | "Error")))
            })
            .collect();
        if fatal.is_empty() {
            return None;
        }
        let (count, (bdfs, devs), snip) = (fatal.len(), bdfs_and_devs(&fatal), snippets(&fatal));
        let (desc, details, steps): (String, String, &[&str]) = if !bdfs.is_empty() {
            let bdf = join_set(bdfs, usize::MAX, ", ", "");
            let mut lines = vec![
                format!("Total Events: {count}"),
                format!("Bus:Device:Function: {bdf}"),
            ];
            if !devs.is_empty() {
                lines.push(format!("Device ID: {}", join_set(devs, 3, "; ", "")));
            }
            (
                format!(
                    "Windows logged a fatal, uncorrectable PCIe hardware error (Bus:Device:Function {bdf}). Unlike corrected PCIe warnings (Event 17), this indicates a serious device, slot, riser cable, or platform stability fault and often accompanies a WHEA_UNCORRECTABLE_ERROR blue screen."
                ),
                format!("{}\n\nEvent Log Excerpt:\n{snip}", lines.join("\n")),
                &[
                    "Check physical seating and riser cable integrity for the affected PCIe device",
                    "Reset CPU and memory overclocking, undervolting and XMP/EXPO to the BIOS defaults",
                    "Update the motherboard BIOS/UEFI, chipset, and device drivers",
                    "Check system temperatures and power delivery under load",
                ],
            )
        } else {
            ("Windows logged a fatal hardware error. The event holds only the raw error record, so it does not say which component failed. It usually comes with a WHEA_UNCORRECTABLE_ERROR blue screen; unstable CPU or memory settings are a common cause, a failing component another.".into(), format!("Total Events: {count}\n\nEvent Log Excerpt:\n{snip}"), &["Reset CPU and memory overclocking, undervolting and XMP/EXPO to the BIOS defaults", "Update the motherboard BIOS/UEFI", "Check CPU temperatures and the power supply under load"])
        };
        Some(
            whea_issue(
                "whea_storage_platform_error",
                self.id(),
                format!("WHEA fatal hardware error(s) ({count} events)"),
                Severity::Critical,
                RiskScore::Medium,
                desc,
                details,
                "Run the PC at BIOS defaults and see whether the error comes back",
                steps,
            )
            .with_advice_only(),
        )
    }

    async fn aspm_indices(&self) -> Result<(u32, u32), String> {
        let out = self
            .runner
            .run("powercfg.exe", &ASPM_QUERY, Duration::from_secs(10))
            .await?;
        if !out.success {
            return Err(format!(
                "powercfg /query failed (exit code {:?}): {}",
                out.exit_code,
                out.error_detail()
            ));
        }
        powercfg_indices(&out.stdout)
            .ok_or_else(|| "powercfg /query printed no ASPM setting".into())
    }

    async fn switch_aspm_off(&self) -> Result<String, String> {
        let (ac, dc) = self.aspm_indices().await?;
        if (ac, dc) == (0, 0) {
            return Err("PCIe Link State Power Management is already off on mains and battery; nothing was changed.".into());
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
            (a, d) => Err(format!(
                "powercfg ran, but ASPM still reads {a} on mains and {d} on battery."
            )),
        }
    }
}

pub fn parse_whea_output(raw_output: &str) -> Vec<WheaEventRecord> {
    whea_records(parse_events(raw_output))
}
pub fn whea_records(events: Vec<EventRecord>) -> Vec<WheaEventRecord> {
    events
        .into_iter()
        .filter(|e| e.provider == WHEA_PROVIDER)
        .map(|e| {
            let ne = |n: &str| e.data(n).map(str::trim).filter(|v| !v.is_empty());
            let txt = |n: &str| ne(n).map(str::to_string);
            let num = |n: &str| e.data(n).and_then(parse_number);
            let bdf = match (ne("Bus"), ne("Device"), ne("Function")) {
                (Some(b), Some(d), Some(f)) => Some(format!("{b}:{d}:{f}")),
                _ => None,
            };
            let dev = txt("PrimaryDeviceName").or_else(|| {
                Some(format!(
                    r"PCI\VEN_{:04X}&DEV_{:04X}",
                    num("VendorID")?,
                    num("DeviceID")?
                ))
            });
            WheaEventRecord {
                event_id: e.event_id,
                level: e.level.map(|l| {
                    match l {
                        1 => "Critical",
                        2 => "Error",
                        3 => "Warning",
                        4 => "Information",
                        _ => "Verbose",
                    }
                    .into()
                }),
                logged: logged_at(&e),
                error_source: txt("ErrorSource"),
                error_type: txt("ErrorType"),
                apic_id: num("ApicId"),
                mca_bank: num("MCABank"),
                mci_stat: txt("MciStat"),
                mci_addr: txt("MciAddr").or_else(|| txt("PhysicalAddress")),
                mci_misc: txt("MciMisc"),
                bus_dev_func: bdf,
                primary_device_name: dev,
                raw_snippet: e.details(),
            }
        })
        .collect()
}
fn parse_number(v: &str) -> Option<u32> {
    let v = v.trim();
    match v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")) {
        Some(h) => u32::from_str_radix(h, 16).ok(),
        None => v.parse().ok(),
    }
}

#[cfg(test)]
#[path = "whea_logger_tests.rs"]
mod tests;
