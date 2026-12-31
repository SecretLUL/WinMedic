//! Page file and virtual memory diagnostics (all findings are High risk and deselected by default).

use crate::engine::issue::{Issue, RepairBenefit, RiskScore, Severity};
use crate::modules::{DiagnosticModule, FixProgress, ModuleProgress, send_progress};
use crate::utils::cmd::{CommandRunner, SystemCommandRunner, ps_single_quoted};
use crate::utils::fs_stats::format_bytes;
use crate::utils::registry::{
    self, InMemoryRegistryStore, RegView, RegistryStore, SafeRegistry, WindowsRegistryStore,
};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::Sender;
use tokio::time::sleep;

const MEMORY_MANAGEMENT_KEY: &str =
    r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management";

pub use crate::utils::system_info::{RamSource, real_ram};

const PAGE_FILE_USAGE_SCRIPT: &str = concat!(
    "Get-CimInstance -ClassName Win32_PageFileUsage -ErrorAction Stop | ForEach-Object { ",
    r#""$($_.Name)|$($_.AllocatedBaseSize)|$($_.CurrentUsage)|$($_.PeakUsage)" }"#,
);
const PAGE_FILE_SETTING_SCRIPT: &str = concat!(
    "Get-CimInstance -ClassName Win32_PageFileSetting -ErrorAction Stop | ForEach-Object { ",
    r#""$($_.Name)|$($_.InitialSize)|$($_.MaximumSize)" }"#,
);
const LOGICAL_DISK_SCRIPT: &str = concat!(
    "Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction Stop | ForEach-Object { ",
    r#""$($_.DeviceID)|$($_.Size)|$($_.FreeSpace)" }"#,
);

const LOW_RAM_MB: u64 = 8192;
const MIN_RECOMMENDED_PAGE_FILE_MB: u64 = 1024;
const CRITICAL_FREE_MB: u64 = 512;
const LOW_FREE_MB: u64 = 2048;
const LOW_FREE_PERCENT: f64 = 10.0;

const CONFIG_UNREADABLE: &str = "The virtual memory configuration could not be read";
const CONFIG_MISSING: &str =
    "PagingFiles is not set - whether this PC has a page file was not judged.";
const NO_DETAIL: &str = "PowerShell reported no detail";
const ENABLED_MESSAGE: &str = "Automatic page file management enabled. Windows creates the page file on the next restart. To go back, untick \"Automatically manage paging file size for all drives\" under System Properties -> Advanced -> Performance -> Virtual memory.";

const PAGE_FILE_NOT_CHECKED: &str =
    "Whether this PC has a page file was not checked: Windows holds no setting for it.";
const USAGE_NOT_CHECKED: &str =
    "The page files in use were not checked: Windows did not report them.";
const LIMITS_NOT_CHECKED: &str =
    "The size limits of the page file were not checked: Windows did not report them.";
const DRIVES_NOT_CHECKED: &str =
    "The free space on the page file's drive was not checked: Windows did not report the drives.";

/// Max managed page file size in MB: max(3 * RAM, 4 GB), capped at 1/8 of the volume.
fn page_file_growth_limit_mb(ram_mb: u64, volume_bytes: u64) -> u64 {
    ram_mb
        .saturating_mul(3)
        .max(4096)
        .min(volume_bytes / (1024 * 1024) / 8)
}

fn mb_to_bytes(mb: u64) -> u64 {
    mb.saturating_mul(1024 * 1024)
}

fn parse_pipe_rows<T>(
    stdout: &str,
    f: impl Fn(&str, &mut dyn Iterator<Item = &str>) -> Option<T>,
) -> Vec<T> {
    stdout
        .lines()
        .filter_map(|line| {
            let mut fields = line.trim().split('|').map(str::trim);
            let first = fields.next()?;
            if first.is_empty() {
                return None;
            }
            f(first, &mut fields)
        })
        .collect()
}

fn next_u64(fields: &mut dyn Iterator<Item = &str>) -> Option<u64> {
    Some(fields.next()?.parse().unwrap_or(0))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PageFileUsage {
    name: String,
    allocated_mb: u64,
    current_mb: u64,
    peak_mb: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PageFileSetting {
    name: String,
    initial_mb: u64,
    maximum_mb: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VolumeSpace {
    device_id: String,
    size_bytes: u64,
    free_bytes: u64,
}

pub struct PageFileModule {
    runner: Arc<dyn CommandRunner>,
    registry: Arc<dyn RegistryStore>,
    ram: RamSource,
    not_checked: crate::modules::Unchecked,
}

impl Default for PageFileModule {
    fn default() -> Self {
        Self::new()
    }
}

impl PageFileModule {
    pub fn new() -> Self {
        let runner: Arc<dyn CommandRunner> = Arc::new(SystemCommandRunner::new());
        let registry: Arc<dyn RegistryStore> = Arc::new(WindowsRegistryStore::live(runner.clone()));
        Self::with_runner(runner).with_registry(registry)
    }

    pub fn with_runner(runner: Arc<dyn CommandRunner>) -> Self {
        Self {
            runner,
            registry: Arc::new(InMemoryRegistryStore::new()),
            ram: real_ram(),
            not_checked: Default::default(),
        }
    }

    pub fn with_registry(mut self, registry: Arc<dyn RegistryStore>) -> Self {
        self.registry = registry;
        self
    }

    pub fn with_ram(mut self, ram: RamSource) -> Self {
        self.ram = ram;
        self
    }

    fn drive_letter(path: &str) -> Option<char> {
        let mut chars = path.trim().chars();
        let letter = chars.next()?;
        (chars.next()? == ':' && letter.is_ascii_alphabetic()).then(|| letter.to_ascii_lowercase())
    }

    fn multi_sz_entries(data: &str) -> Vec<String> {
        data.split(r"\0")
            .map(str::trim)
            .filter(|e| !e.is_empty())
            .map(str::to_string)
            .collect()
    }

    async fn configured_page_files(&self) -> Result<Option<Vec<String>>, String> {
        let Some(keys) = SafeRegistry::new(Arc::clone(&self.registry))
            .query_key(MEMORY_MANAGEMENT_KEY, RegView::Default, false)
            .await
            .map_err(|e| e.to_string())?
        else {
            return Ok(None);
        };
        Ok(registry::find(&keys, MEMORY_MANAGEMENT_KEY, "PagingFiles")
            .map(|v| Self::multi_sz_entries(&v.data)))
    }

    fn parse_usage(stdout: &str) -> Vec<PageFileUsage> {
        parse_pipe_rows(stdout, |name, f| {
            Some(PageFileUsage {
                name: name.to_string(),
                allocated_mb: next_u64(f)?,
                current_mb: next_u64(f)?,
                peak_mb: next_u64(f)?,
            })
        })
    }

    fn parse_settings(stdout: &str) -> Vec<PageFileSetting> {
        parse_pipe_rows(stdout, |name, f| {
            Some(PageFileSetting {
                name: name.to_string(),
                initial_mb: next_u64(f)?,
                maximum_mb: next_u64(f)?,
            })
        })
    }

    fn parse_volumes(stdout: &str) -> Vec<VolumeSpace> {
        parse_pipe_rows(stdout, |device_id, f| {
            let size_bytes = next_u64(f)?;
            let free_bytes = next_u64(f)?;
            (size_bytes > 0).then(|| VolumeSpace {
                device_id: device_id.to_string(),
                size_bytes,
                free_bytes,
            })
        })
    }

    fn recommended_min_page_file_mb(ram_mb: u64) -> u64 {
        (ram_mb / 8).max(MIN_RECOMMENDED_PAGE_FILE_MB)
    }

    async fn probe_or_note(&self, script: &str, note: &str) -> String {
        match self.probe(script).await {
            Ok(answer) => answer,
            Err(_) => {
                self.not_checked.push(note);
                String::new()
            }
        }
    }

    /// Empty stdout is a valid "no instances"; only non-zero exits or spawn errors fail.
    async fn probe(&self, script: &str) -> Result<String, String> {
        let out = self
            .runner
            .query_powershell(script, Duration::from_secs(20))
            .await?;
        if !out.success {
            let detail = out.error_detail();
            return Err(if detail.is_empty() { NO_DETAIL } else { detail }.to_string());
        }
        Ok(out.stdout)
    }

    async fn set_system_managed(&self, drive: char) -> Result<String, String> {
        // Emit WAS/NOW markers so an empty CIM pipeline (exit 0) cannot fake success.
        let script = format!(
            "$drive = {}; $which = {{ $_.Name -like $drive }}; Get-CimInstance -ClassName Win32_PageFileSetting -ErrorAction Stop | Where-Object $which | ForEach-Object {{ 'WAS|{{0}}|{{1}}|{{2}}' -f $_.Name, $_.InitialSize, $_.MaximumSize; Set-CimInstance -InputObject $_ -Property @{{InitialSize=0; MaximumSize=0}} -ErrorAction Stop }}; Get-CimInstance -ClassName Win32_PageFileSetting -ErrorAction Stop | Where-Object $which | ForEach-Object {{ 'NOW|{{0}}|{{1}}|{{2}}' -f $_.Name, $_.InitialSize, $_.MaximumSize }}",
            ps_single_quoted(&format!("{}:*", drive.to_ascii_uppercase()))
        );
        let out = self
            .runner
            .run_powershell(&script, Duration::from_secs(30))
            .await?;
        let drive = drive.to_ascii_uppercase();
        if !out.success {
            let detail = out.error_detail();
            return Err(format!(
                "Could not reset the page file on {drive}: {}",
                if detail.is_empty() { NO_DETAIL } else { detail }
            ));
        }
        let sizes = |marker: &str| -> Vec<(u64, u64)> {
            out.stdout
                .lines()
                .filter_map(|line| line.trim().strip_prefix(marker))
                .filter_map(|rest| {
                    let mut fields = rest.rsplitn(3, '|');
                    let maximum = fields.next()?.trim().parse().ok()?;
                    let initial = fields.next()?.trim().parse().ok()?;
                    Some((initial, maximum))
                })
                .collect()
        };
        let (was, now) = (sizes("WAS|"), sizes("NOW|"));
        if was.is_empty() {
            return Err(format!(
                "No page file with a fixed size is set up on {drive}: any more. Nothing was changed; scan again."
            ));
        }
        if now.is_empty() || now.iter().any(|&s| s != (0, 0)) {
            return Err(format!(
                "The page file on {drive}: was handed back to Windows, but read again it is not system managed. Check it under System Properties -> Advanced -> Performance -> Virtual memory."
            ));
        }
        let was: Vec<String> = was.iter().map(|(i, m)| format!("{i}-{m} MB")).collect();
        Ok(format!(
            "Page file on {drive}: handed back to Windows (system managed). The change takes effect after a restart. It was fixed at {}; to go back, enter that under System Properties -> Advanced -> Performance -> Virtual memory.",
            was.join(" and ")
        ))
    }

    async fn enable_automatic_management(&self) -> Result<String, String> {
        let script = "Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop | ForEach-Object { Set-CimInstance -InputObject $_ -Property @{AutomaticManagedPagefile=$true} -ErrorAction Stop }; Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop | ForEach-Object { 'NOW|{0}' -f $_.AutomaticManagedPagefile }";
        let out = self
            .runner
            .run_powershell(script, Duration::from_secs(30))
            .await?;
        if !out.success {
            let detail = out.error_detail();
            let detail = if detail.is_empty() {
                "PowerShell reported no detail — this change requires Administrator rights"
            } else {
                detail
            };
            return Err(format!(
                "Could not enable automatic page file management: {detail}"
            ));
        }
        let now: Vec<&str> = out
            .stdout
            .lines()
            .filter_map(|l| l.trim().strip_prefix("NOW|"))
            .map(str::trim)
            .collect();
        if now.is_empty() {
            return Err("Win32_ComputerSystem returned no instance; automatic page file management could not be verified.".to_string());
        }
        if !now.iter().all(|v| v.eq_ignore_ascii_case("True")) {
            return Err("Automatic page file management was requested, but read back it is still disabled. Check System Properties -> Advanced -> Performance -> Virtual memory.".to_string());
        }
        Ok(ENABLED_MESSAGE.to_string())
    }

    fn drive_from_issue_id(issue_id: &str, prefix: &str) -> Option<char> {
        let suffix = issue_id.strip_prefix(prefix)?;
        let mut chars = suffix.chars();
        let letter = chars.next()?;
        (chars.next().is_none() && letter.is_ascii_alphabetic()).then_some(letter)
    }
}

#[async_trait::async_trait]
impl DiagnosticModule for PageFileModule {
    fn id(&self) -> &'static str {
        "page_file"
    }

    fn name(&self) -> &'static str {
        "Page File & Memory"
    }

    fn description(&self) -> &'static str {
        "Checks for a disabled page file, a page file on a nearly full drive and undersized fixed page file limits"
    }

    fn icon(&self) -> &'static str {
        "[MEM]"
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
        send_progress(
            &progress_tx,
            self.id(),
            20,
            "Reading the virtual memory configuration...",
            Some("reg query ...\\Session Manager\\Memory Management"),
        )
        .await;
        sleep(Duration::from_millis(150)).await;

        let configured = self
            .configured_page_files()
            .await
            .map_err(|e| format!("{CONFIG_UNREADABLE}: {e}"))?;
        let ram_mb = (self.ram)() / (1024 * 1024);
        let facts_line = match &configured {
            Some(files) if files.is_empty() => format!(
                "{} RAM, page files set up: none",
                format_bytes(mb_to_bytes(ram_mb))
            ),
            Some(files) => format!(
                "{} RAM, page files set up: {}",
                format_bytes(mb_to_bytes(ram_mb)),
                files.join(", ")
            ),
            None => {
                self.not_checked.push(PAGE_FILE_NOT_CHECKED);
                CONFIG_MISSING.to_string()
            }
        };
        send_progress(
            &progress_tx,
            self.id(),
            45,
            "Reading the active page files...",
            Some(&facts_line),
        )
        .await;
        sleep(Duration::from_millis(150)).await;

        let usages = Self::parse_usage(
            &self
                .probe_or_note(PAGE_FILE_USAGE_SCRIPT, USAGE_NOT_CHECKED)
                .await,
        );
        let settings = Self::parse_settings(
            &self
                .probe_or_note(PAGE_FILE_SETTING_SCRIPT, LIMITS_NOT_CHECKED)
                .await,
        );
        let volumes = Self::parse_volumes(
            &self
                .probe_or_note(LOGICAL_DISK_SCRIPT, DRIVES_NOT_CHECKED)
                .await,
        );

        if configured.as_ref().is_some_and(Vec::is_empty) {
            let low_ram = ram_mb > 0 && ram_mb < LOW_RAM_MB;
            let consequence = if low_ram {
                "At this RAM size, programs are terminated outright once physical memory runs out instead of being paged out."
            } else {
                "Memory-hungry programs are terminated outright once physical memory runs out instead of being paged out."
            };
            issues.push(
                Issue::new(
                    "pagefile_disabled",
                    self.id(),
                    "Page file disabled on every drive",
                    "Page File & Memory",
                    if low_ram { Severity::Critical } else { Severity::Warning },
                    RiskScore::High,
                    format!(
                        "This machine has {} of RAM and no page file set up on any drive, so Windows creates none. {} Windows also cannot write a kernel crash dump without one, so the next blue screen leaves nothing to analyse.",
                        format_bytes(mb_to_bytes(ram_mb)),
                        consequence
                    ),
                    format!("{MEMORY_MANAGEMENT_KEY}\nPagingFiles: (empty)\nPhysical memory: {ram_mb} MB"),
                    "Hand virtual memory back to Windows (automatic management); takes effect after a restart",
                    vec![
                        "Set Win32_ComputerSystem.AutomaticManagedPagefile to $true".to_string(),
                        "Restart Windows so the page file is created".to_string(),
                    ],
                )
                .with_requires_reboot(true)
                .with_benefit(RepairBenefit::Memory)
                .with_repair_phase(crate::engine::issue::RepairPhase::RebootAndRemaining)
                .with_fix_kind("pagefile_disabled"),
            );
        }

        send_progress(
            &progress_tx,
            self.id(),
            70,
            "Checking the volumes hosting a page file...",
            Some(&format!("{} active page file(s) found.", usages.len())),
        )
        .await;
        sleep(Duration::from_millis(150)).await;

        for usage in &usages {
            let Some(drive) = Self::drive_letter(&usage.name) else {
                continue;
            };
            let Some(volume) = volumes
                .iter()
                .find(|v| Self::drive_letter(&v.device_id) == Some(drive))
            else {
                continue;
            };
            let free_mb = volume.free_bytes / (1024 * 1024);
            let free_percent = (volume.free_bytes as f64 / volume.size_bytes as f64) * 100.0;
            let critical = free_mb < CRITICAL_FREE_MB;
            let tight = free_percent < LOW_FREE_PERCENT
                && free_mb < page_file_growth_limit_mb(ram_mb, volume.size_bytes);
            if !critical && free_mb >= LOW_FREE_MB && !tight {
                continue;
            }
            let drive_upper = drive.to_ascii_uppercase();
            issues.push(
                Issue::new(
                    format!("pagefile_low_space_{drive}"),
                    self.id(),
                    format!("Page file on a nearly full drive ({drive_upper}:)"),
                    "Page File & Memory",
                    if critical { Severity::Critical } else { Severity::Warning },
                    RiskScore::High,
                    format!(
                        "The page file '{}' sits on a volume with only {} free ({free_percent:.1} %). A page file that cannot grow under load turns into out-of-memory errors, and its peak use has already reached {}.",
                        usage.name,
                        format_bytes(volume.free_bytes),
                        format_bytes(mb_to_bytes(usage.peak_mb))
                    ),
                    format!(
                        "Page file: {}\nAllocated: {} MB, current use: {} MB, peak use: {} MB\nVolume {}: {} of {} free ({free_percent:.1} %)",
                        usage.name, usage.allocated_mb, usage.current_mb, usage.peak_mb,
                        volume.device_id, format_bytes(volume.free_bytes), format_bytes(volume.size_bytes)
                    ),
                    "Free space on this volume, or move the page file to a roomier drive — WinMedic reports this rather than deciding which files to remove",
                    vec![
                        format!("Free space on {drive_upper}: (the System & Cache Cleaner module finds candidates)"),
                        "Or move the page file: System Properties -> Advanced -> Performance -> Virtual memory".to_string(),
                    ],
                )
                .with_advice_only()
                .with_repair_phase(crate::engine::issue::RepairPhase::StorageAndCleanup)
                .with_fix_kind("pagefile_low_space"),
            );
        }

        // Windows commits across all page files together; only flag small limits when the combined total is low.
        let recommended_min = Self::recommended_min_page_file_mb(ram_mb);
        let is_system_managed = |s: &PageFileSetting| s.maximum_mb == 0 && s.initial_mb == 0;
        let together_mb: u64 = settings.iter().map(|s| s.maximum_mb).sum();
        let all_too_small =
            !settings.iter().any(is_system_managed) && together_mb < recommended_min;
        for setting in &settings {
            let Some(drive) = Self::drive_letter(&setting.name) else {
                continue;
            };
            if is_system_managed(setting) {
                continue;
            }
            let inverted = setting.maximum_mb < setting.initial_mb;
            if !inverted && !all_too_small {
                continue;
            }
            let drive_upper = drive.to_ascii_uppercase();
            let with_others = if together_mb == setting.maximum_mb {
                String::new()
            } else {
                format!(", {together_mb} MB with the other page files,")
            };
            let (title, reason) = if inverted {
                (
                    format!("Invalid fixed page file range on {drive_upper}:"),
                    format!(
                        "its maximum ({} MB) is below its initial size ({} MB), which is not a usable range",
                        setting.maximum_mb, setting.initial_mb
                    ),
                )
            } else {
                (
                    format!("Undersized fixed page file limit on {drive_upper}:"),
                    format!(
                        "its maximum of {} MB{with_others} is below the {recommended_min} MB this machine's {} of RAM calls for",
                        setting.maximum_mb,
                        format_bytes(mb_to_bytes(ram_mb))
                    ),
                )
            };
            issues.push(
                Issue::new(
                    format!("pagefile_fixed_size_{drive}"),
                    self.id(),
                    title,
                    "Page File & Memory",
                    Severity::Warning,
                    RiskScore::High,
                    format!("The page file '{}' has a manually fixed size and {reason}. Under load Windows cannot grow it, so allocations fail even though the drive still has room.", setting.name),
                    format!("Win32_PageFileSetting: {}\nInitialSize: {} MB\nMaximumSize: {} MB\nRecommended minimum for {ram_mb} MB of RAM: {recommended_min} MB", setting.name, setting.initial_mb, setting.maximum_mb),
                    "Hand this volume's page file back to Windows (system managed); takes effect after a restart",
                    vec![
                        format!("Set InitialSize and MaximumSize to 0 for the page file on {drive_upper}:"),
                        "Restart Windows so the new size applies".to_string(),
                    ],
                )
                .with_requires_reboot(true)
                .with_benefit(RepairBenefit::Memory)
                .with_repair_phase(crate::engine::issue::RepairPhase::RebootAndRemaining)
                .with_fix_kind("pagefile_fixed_size"),
            );
        }

        send_progress(
            &progress_tx,
            self.id(),
            100,
            "Page file diagnostics complete",
            Some(&format!(
                "{} page file(s) and {} manual size setting(s) checked.",
                usages.len(),
                settings.len()
            )),
        )
        .await;
        Ok(issues)
    }

    async fn fix(
        &self,
        issue_id: &str,
        _progress_tx: Option<Sender<FixProgress>>,
    ) -> Result<String, String> {
        if issue_id == "pagefile_disabled" {
            return self.enable_automatic_management().await;
        }
        if let Some(drive) = Self::drive_from_issue_id(issue_id, "pagefile_fixed_size_") {
            return self.set_system_managed(drive).await;
        }
        Err(format!("Unknown issue id: {issue_id}"))
    }
}

#[cfg(test)]
#[path = "page_file_tests.rs"]
mod tests;
