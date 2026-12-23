//! Page file and virtual memory diagnostics.
//!
//! A page file the user sized deliberately is a legitimate configuration rather
//! than damage, and the changes that would correct one take effect only after a
//! restart. Both point the same way: every finding here is `RiskScore::High`
//! and deselected by default, so `--auto-fix` never rewrites virtual memory
//! settings unattended. The nearly-full-drive finding goes further and changes
//! nothing at all — which files to delete is not WinMedic's decision to make.
//!
//! What every finding is judged against needs no WMI: the page files Windows
//! creates come from the registry and the RAM size from Windows itself. The
//! old source, `Win32_ComputerSystem`, gathers dozens of properties, and on a
//! busy machine it twice took longer than 20 seconds — and busy machines are
//! what WinMedic is for. What the page files look like right now (their use, the
//! disks they live on) still comes from CIM, and each of those queries only
//! costs its own check when it fails.

use crate::engine::issue::{Issue, RepairBenefit, RiskScore, Severity};
use crate::modules::{DiagnosticModule, FixProgress, ModuleProgress, send_progress};
use crate::utils::cmd::{CommandRunner, SystemCommandRunner, ps_single_quoted};
use crate::utils::fs_stats::format_bytes;
use crate::utils::registry::{self, RegView, RegistryStore, SafeRegistry, WindowsRegistryStore};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::Sender;
use tokio::time::sleep;

/// Holds `PagingFiles`, the page files the Session Manager creates at boot:
/// one entry per file, `?:\pagefile.sys` for "Automatically manage paging file
/// size for all drives", and no entry at all when there is to be none.
const MEMORY_MANAGEMENT_KEY: &str =
    r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management";

pub use crate::utils::system_info::{RamSource, real_ram};

/// The page files the running system actually has. Empty output means none.
const PAGE_FILE_USAGE_SCRIPT: &str = concat!(
    "Get-CimInstance -ClassName Win32_PageFileUsage -ErrorAction Stop | ForEach-Object { ",
    r#""$($_.Name)|$($_.AllocatedBaseSize)|$($_.CurrentUsage)|$($_.PeakUsage)" }"#,
);

/// Only page files with a *manually* set size appear here; a system-managed one
/// has no `Win32_PageFileSetting` instance at all.
const PAGE_FILE_SETTING_SCRIPT: &str = concat!(
    "Get-CimInstance -ClassName Win32_PageFileSetting -ErrorAction Stop | ForEach-Object { ",
    r#""$($_.Name)|$($_.InitialSize)|$($_.MaximumSize)" }"#,
);

/// Fixed local disks only (`DriveType=3`); a page file cannot live on a network
/// drive, and removable media is not a case worth reporting on.
const LOGICAL_DISK_SCRIPT: &str = concat!(
    "Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction Stop | ForEach-Object { ",
    r#""$($_.DeviceID)|$($_.Size)|$($_.FreeSpace)" }"#,
);

/// Below this, running without a page file reliably ends in out-of-memory
/// terminations rather than merely losing crash dumps.
const LOW_RAM_MB: u64 = 8192;

/// The floor for a manually sized page file, whatever the RAM size suggests.
const MIN_RECOMMENDED_PAGE_FILE_MB: u64 = 1024;

/// A volume this close to full cannot absorb a page file growing under load.
const CRITICAL_FREE_MB: u64 = 512;
const LOW_FREE_MB: u64 = 2048;
const LOW_FREE_PERCENT: f64 = 10.0;

/// How far Windows lets a page file it manages grow, in MB: three times the
/// RAM or 4 GB, whichever is larger, and no more than an eighth of the
/// volume (Microsoft, "Introduction to page files").
///
/// The percentage alone called a 2 TB drive with 180 GB free "nearly full",
/// for good and with nothing but advice to answer it: with 16 GB of RAM the
/// file stops at 48 GB. Less than [`LOW_FREE_PERCENT`] free is tight only
/// when it is also less than the file can still ask for.
fn page_file_growth_limit_mb(ram_mb: u64, volume_bytes: u64) -> u64 {
    let by_ram = ram_mb.saturating_mul(3).max(4096);
    by_ram.min(volume_bytes / (1024 * 1024) / 8)
}

/// Without the configured page files the main finding cannot be judged, so
/// this is the one probe whose *failure* fails the module.
const CONFIG_UNREADABLE: &str = "The virtual memory configuration could not be read";

/// A missing value is a different case from an empty one, and neither may be
/// reported as a clean bill of health.
const CONFIG_MISSING: &str =
    "PagingFiles is not set - whether this PC has a page file was not judged.";

/// Stands in for a PowerShell failure that carried no stderr of its own.
const NO_DETAIL: &str = "PowerShell reported no detail";

/// Confirmation for the one repair that changes a machine-wide setting.
const ENABLED_MESSAGE: &str = "Automatic page file management enabled. Windows creates the page file on the next restart. To go back, untick \"Automatically manage paging file size for all drives\" under System Properties -> Advanced -> Performance -> Virtual memory.";

fn mb_to_bytes(mb: u64) -> u64 {
    mb.saturating_mul(1024 * 1024)
}

/// An active page file, as the running system reports it. Sizes are megabytes.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PageFileUsage {
    name: String,
    allocated_mb: u64,
    current_mb: u64,
    peak_mb: u64,
}

/// A manually configured page file size. Sizes are megabytes.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PageFileSetting {
    name: String,
    initial_mb: u64,
    maximum_mb: u64,
}

/// A fixed local volume's capacity. Sizes are bytes.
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
    /// What the last scan left unchecked, see [`DiagnosticModule::not_checked`].
    not_checked: crate::modules::Unchecked,
}

// What the window says after a scan that could not tell whether this PC
// has a page file (#338). Until then it was a line of the scan log only.
const PAGE_FILE_NOT_CHECKED: &str =
    "Whether this PC has a page file was not checked: Windows holds no setting for it.";
// These three left no step at all: the probe's answer was taken as empty.
const USAGE_NOT_CHECKED: &str =
    "The page files in use were not checked: Windows did not report them.";
const LIMITS_NOT_CHECKED: &str =
    "The size limits of the page file were not checked: Windows did not report them.";
const DRIVES_NOT_CHECKED: &str =
    "The free space on the page file's drive was not checked: Windows did not report the drives.";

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
        let registry: Arc<dyn RegistryStore> =
            Arc::new(WindowsRegistryStore::via_runner(runner.clone()));
        Self {
            runner,
            registry,
            ram: real_ram(),
            not_checked: Default::default(),
        }
    }

    /// Inject a [`RegistryStore`] (live Win32 adapter or in-memory test adapter).
    pub fn with_registry(mut self, registry: Arc<dyn RegistryStore>) -> Self {
        self.registry = registry;
        self
    }

    /// For tests: a RAM size other than the machine's own.
    pub fn with_ram(mut self, ram: RamSource) -> Self {
        self.ram = ram;
        self
    }

    /// The drive letter a `C:\pagefile.sys` style path lives on, lowercased.
    ///
    /// A path this module cannot attribute to a drive is skipped rather than
    /// guessed at, because the drive letter is what every later lookup and the
    /// repair command key on.
    fn drive_letter(path: &str) -> Option<char> {
        let mut chars = path.trim().chars();
        let letter = chars.next()?;
        if chars.next()? != ':' || !letter.is_ascii_alphabetic() {
            return None;
        }
        Some(letter.to_ascii_lowercase())
    }

    /// The entries of a `REG_MULTI_SZ` as `reg query` prints it: joined by a
    /// literal `\0`, nothing at all for an empty list.
    fn multi_sz_entries(data: &str) -> Vec<String> {
        data.split(r"\0")
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(str::to_string)
            .collect()
    }

    /// The page files Windows is set up to create, or `None` when the key or
    /// the value is missing and nothing can be said.
    async fn configured_page_files(&self) -> Result<Option<Vec<String>>, String> {
        let Some(keys) = SafeRegistry::new(Arc::clone(&self.registry))
            .query_key(MEMORY_MANAGEMENT_KEY, RegView::Default, false)
            .await
            .map_err(|e| e.to_string())?
        else {
            return Ok(None);
        };
        Ok(registry::find(&keys, MEMORY_MANAGEMENT_KEY, "PagingFiles")
            .map(|value| Self::multi_sz_entries(&value.data)))
    }

    fn parse_usage(stdout: &str) -> Vec<PageFileUsage> {
        stdout
            .lines()
            .filter_map(|line| {
                let mut fields = line.trim().splitn(4, '|');
                let name = fields.next()?.trim().to_string();
                if name.is_empty() {
                    return None;
                }
                Some(PageFileUsage {
                    name,
                    allocated_mb: fields.next()?.trim().parse().unwrap_or(0),
                    current_mb: fields.next()?.trim().parse().unwrap_or(0),
                    peak_mb: fields.next()?.trim().parse().unwrap_or(0),
                })
            })
            .collect()
    }

    fn parse_settings(stdout: &str) -> Vec<PageFileSetting> {
        stdout
            .lines()
            .filter_map(|line| {
                let mut fields = line.trim().splitn(3, '|');
                let name = fields.next()?.trim().to_string();
                if name.is_empty() {
                    return None;
                }
                Some(PageFileSetting {
                    initial_mb: fields.next()?.trim().parse().unwrap_or(0),
                    maximum_mb: fields.next()?.trim().parse().unwrap_or(0),
                    name,
                })
            })
            .collect()
    }

    fn parse_volumes(stdout: &str) -> Vec<VolumeSpace> {
        stdout
            .lines()
            .filter_map(|line| {
                let mut fields = line.trim().splitn(3, '|');
                let device_id = fields.next()?.trim().to_string();
                if device_id.is_empty() {
                    return None;
                }
                let size_bytes = fields.next()?.trim().parse().unwrap_or(0);
                let free_bytes = fields.next()?.trim().parse().unwrap_or(0);
                // A volume reporting no capacity says nothing about free space.
                if size_bytes == 0 {
                    return None;
                }
                Some(VolumeSpace {
                    device_id,
                    size_bytes,
                    free_bytes,
                })
            })
            .collect()
    }

    /// The smallest maximum size worth having on a machine with `ram_mb` of RAM.
    ///
    /// An eighth of physical memory is the size Windows itself starts from for
    /// a system-managed file, with a floor so that a low-RAM machine does not
    /// end up with a maximum too small to hold anything.
    fn recommended_min_page_file_mb(ram_mb: u64) -> u64 {
        (ram_mb / 8).max(MIN_RECOMMENDED_PAGE_FILE_MB)
    }

    /// Run one probe and return its stdout.
    ///
    /// A query that *ran* and matched no instances is not an error — that is
    /// exactly how "this machine has no manually sized page file" looks. Only a
    /// query that failed (`!out.success`) or could not be executed at all is
    /// reported as an error, so the caller can tell the two apart instead of
    /// reading partial/failed output as "nothing found".
    /// [`Self::probe`], or nothing and `note` for the window when it failed.
    async fn probe_or_note(&self, script: &str, note: &str) -> String {
        match self.probe(script).await {
            Ok(answer) => answer,
            Err(_) => {
                self.not_checked.push(note);
                String::new()
            }
        }
    }

    async fn probe(&self, script: &str) -> Result<String, String> {
        let out = self
            .runner
            .query_powershell(script, Duration::from_secs(20))
            .await?;

        if !out.success {
            let detail = out.stderr.trim();
            let detail = if detail.is_empty() { NO_DETAIL } else { detail };
            return Err(detail.to_string());
        }
        Ok(out.stdout)
    }

    /// Hand a volume's page file back to Windows by clearing both sizes.
    ///
    /// `InitialSize = MaximumSize = 0` is how Win32_PageFileSetting spells
    /// "system managed". The drive letter is validated by the caller and still
    /// goes through [`ps_single_quoted`], because this runs elevated.
    async fn set_system_managed(&self, drive: char) -> Result<String, String> {
        // Prints `WAS|name|initial|maximum` for each setting before it is
        // changed and `NOW|...` for each one read again afterwards.
        //
        // The script printed nothing and success was the exit code alone.
        // With no setting on that drive (the finding may come from a saved
        // scan; under automatic management the class has no instance at all)
        // the pipeline is empty and ends with 0: "handed back to Windows",
        // with nothing changed. The message named neither the old sizes nor
        // a way back, which the docs say it does.
        let script = format!(
            "$drive = {}; $which = {{ $_.Name -like $drive }}; Get-CimInstance -ClassName Win32_PageFileSetting -ErrorAction Stop | Where-Object $which | ForEach-Object {{ 'WAS|{{0}}|{{1}}|{{2}}' -f $_.Name, $_.InitialSize, $_.MaximumSize; Set-CimInstance -InputObject $_ -Property @{{InitialSize=0; MaximumSize=0}} -ErrorAction Stop }}; Get-CimInstance -ClassName Win32_PageFileSetting -ErrorAction Stop | Where-Object $which | ForEach-Object {{ 'NOW|{{0}}|{{1}}|{{2}}' -f $_.Name, $_.InitialSize, $_.MaximumSize }}",
            ps_single_quoted(&format!("{}:*", drive.to_ascii_uppercase()))
        );

        let out = self
            .runner
            .run_powershell(&script, Duration::from_secs(30))
            .await?;

        if out.success {
            let drive = drive.to_ascii_uppercase();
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
            if now.is_empty() || now.iter().any(|&sizes| sizes != (0, 0)) {
                return Err(format!(
                    "The page file on {drive}: was handed back to Windows, but read again it is not system managed. Check it under System Properties -> Advanced -> Performance -> Virtual memory."
                ));
            }
            let was: Vec<String> = was
                .iter()
                .map(|(initial, maximum)| format!("{initial}-{maximum} MB"))
                .collect();
            return Ok(format!(
                "Page file on {drive}: handed back to Windows (system managed). The change takes effect after a restart. It was fixed at {}; to go back, enter that under System Properties -> Advanced -> Performance -> Virtual memory.",
                was.join(" and ")
            ));
        }

        let detail = out.stderr.trim();
        let detail = if detail.is_empty() { NO_DETAIL } else { detail };
        Err(format!(
            "Could not reset the page file on {}: {}",
            drive.to_ascii_uppercase(),
            detail
        ))
    }

    /// Let Windows manage virtual memory across every volume again, and read
    /// `AutomaticManagedPagefile` back to verify the change actually took hold.
    async fn enable_automatic_management(&self) -> Result<String, String> {
        let script = "Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop | ForEach-Object { Set-CimInstance -InputObject $_ -Property @{AutomaticManagedPagefile=$true} -ErrorAction Stop }; Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop | ForEach-Object { 'NOW|{0}' -f $_.AutomaticManagedPagefile }";

        let out = self
            .runner
            .run_powershell(script, Duration::from_secs(30))
            .await?;

        if out.success {
            let now: Vec<&str> = out
                .stdout
                .lines()
                .filter_map(|line| line.trim().strip_prefix("NOW|"))
                .map(str::trim)
                .collect();
            if now.is_empty() {
                return Err(
                    "Win32_ComputerSystem returned no instance; automatic page file management could not be verified.".to_string(),
                );
            }
            if !now.iter().all(|v| v.eq_ignore_ascii_case("True")) {
                return Err(
                    "Automatic page file management was requested, but read back it is still disabled. Check System Properties -> Advanced -> Performance -> Virtual memory.".to_string(),
                );
            }
            return Ok(ENABLED_MESSAGE.to_string());
        }

        let detail = out.stderr.trim();
        let detail = if detail.is_empty() {
            "PowerShell reported no detail — this change requires Administrator rights"
        } else {
            detail
        };
        Err(format!(
            "Could not enable automatic page file management: {}",
            detail
        ))
    }

    /// The drive letter encoded in an issue id, if it is a well-formed one.
    ///
    /// The suffix reaches [`Self::fix`] as text and ends up in a PowerShell
    /// command, so it is validated to a single ASCII letter before it is used
    /// rather than merely quoted.
    fn drive_from_issue_id(issue_id: &str, prefix: &str) -> Option<char> {
        let suffix = issue_id.strip_prefix(prefix)?;
        let mut chars = suffix.chars();
        let letter = chars.next()?;
        if chars.next().is_some() || !letter.is_ascii_alphabetic() {
            return None;
        }
        Some(letter)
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
            .map_err(|e| format!("{}: {}", CONFIG_UNREADABLE, e))?;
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

        // One unavailable class here costs its own check, not the whole module:
        // an unreadable disk inventory should not hide an undersized limit.
        let raw_usage = self
            .probe_or_note(PAGE_FILE_USAGE_SCRIPT, USAGE_NOT_CHECKED)
            .await;
        let raw_setting = self
            .probe_or_note(PAGE_FILE_SETTING_SCRIPT, LIMITS_NOT_CHECKED)
            .await;
        let raw_disks = self
            .probe_or_note(LOGICAL_DISK_SCRIPT, DRIVES_NOT_CHECKED)
            .await;

        let usages = Self::parse_usage(&raw_usage);
        let settings = Self::parse_settings(&raw_setting);
        let volumes = Self::parse_volumes(&raw_disks);

        // 1. No page file set up on any drive, so Windows creates none at
        //    boot. A missing value says nothing either way and is not read as
        //    an empty one.
        if configured.as_ref().is_some_and(Vec::is_empty) {
            let low_ram = ram_mb > 0 && ram_mb < LOW_RAM_MB;
            let consequence = if low_ram {
                "At this RAM size, programs are terminated outright once physical memory runs out instead of being paged out."
            } else {
                "Memory-hungry programs are terminated outright once physical memory runs out instead of being paged out."
            };

            let issue = Issue::new(
                "pagefile_disabled",
                self.id(),
                "Page file disabled on every drive",
                "Page File & Memory",
                if low_ram {
                    Severity::Critical
                } else {
                    Severity::Warning
                },
                // Nothing takes effect before a restart.
                RiskScore::High,
                format!(
                    "This machine has {} of RAM and no page file set up on any drive, so Windows creates none. {} Windows also cannot write a kernel crash dump without one, so the next blue screen leaves nothing to analyse.",
                    format_bytes(mb_to_bytes(ram_mb)),
                    consequence
                ),
                format!(
                    "{}\nPagingFiles: (empty)\nPhysical memory: {} MB",
                    MEMORY_MANAGEMENT_KEY, ram_mb
                ),
                "Hand virtual memory back to Windows (automatic management); takes effect after a restart",
                vec![
                    "Set Win32_ComputerSystem.AutomaticManagedPagefile to $true".to_string(),
                    "Restart Windows so the page file is created".to_string(),
                ],
            )
            .with_requires_reboot(true)
            .with_benefit(RepairBenefit::Memory);
            issues.push(issue);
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

        // 2. A page file on a volume with no room left to grow into.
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

            issues.push(Issue::new(
                format!("pagefile_low_space_{}", drive),
                self.id(),
                format!(
                    "Page file on a nearly full drive ({}:)",
                    drive.to_ascii_uppercase()
                ),
                "Page File & Memory",
                if critical {
                    Severity::Critical
                } else {
                    Severity::Warning
                },
                // Advisory: freeing space or moving the page file is a decision
                // about the user's own data, so WinMedic does not make it.
                RiskScore::High,
                format!(
                    "The page file '{}' sits on a volume with only {} free ({:.1} %). A page file that cannot grow under load turns into out-of-memory errors, and its peak use has already reached {}.",
                    usage.name,
                    format_bytes(volume.free_bytes),
                    free_percent,
                    format_bytes(mb_to_bytes(usage.peak_mb))
                ),
                format!(
                    "Page file: {}\nAllocated: {} MB, current use: {} MB, peak use: {} MB\nVolume {}: {} of {} free ({:.1} %)",
                    usage.name,
                    usage.allocated_mb,
                    usage.current_mb,
                    usage.peak_mb,
                    volume.device_id,
                    format_bytes(volume.free_bytes),
                    format_bytes(volume.size_bytes),
                    free_percent
                ),
                "Free space on this volume, or move the page file to a roomier drive — WinMedic reports this rather than deciding which files to remove",
                vec![
                    format!(
                        "Free space on {}: (the System & Cache Cleaner module finds candidates)",
                        drive.to_ascii_uppercase()
                    ),
                    "Or move the page file: System Properties -> Advanced -> Performance -> Virtual memory".to_string(),
                ],
            ).with_advice_only());
        }

        // 3. Manually sized page files whose maximum is too small to be
        // useful. What counts is what all of them hold together, which is
        // what Windows can commit: a small fixed file on one drive for crash
        // dumps next to a large one on another is a layout somebody chose,
        // and each file was judged on its own (#275). With a system-managed
        // file among them Windows grows that one as it needs.
        let recommended_min = Self::recommended_min_page_file_mb(ram_mb);
        let system_managed = |s: &PageFileSetting| s.maximum_mb == 0 && s.initial_mb == 0;
        let together_mb: u64 = settings.iter().map(|s| s.maximum_mb).sum();
        let all_too_small = !settings.iter().any(system_managed) && together_mb < recommended_min;
        for setting in &settings {
            let Some(drive) = Self::drive_letter(&setting.name) else {
                continue;
            };
            // Both sizes at zero is how a system-managed file is spelled.
            if system_managed(setting) {
                continue;
            }

            let inverted = setting.maximum_mb < setting.initial_mb;
            if !inverted && !all_too_small {
                continue;
            }
            let with_the_others = if together_mb == setting.maximum_mb {
                String::new()
            } else {
                format!(", {together_mb} MB with the other page files,")
            };

            // An inverted range can still have a generous maximum, so it is not
            // the same finding as one that is merely too small.
            let (title, reason) = if inverted {
                (
                    format!(
                        "Invalid fixed page file range on {}:",
                        drive.to_ascii_uppercase()
                    ),
                    format!(
                        "its maximum ({} MB) is below its initial size ({} MB), which is not a usable range",
                        setting.maximum_mb, setting.initial_mb
                    ),
                )
            } else {
                (
                    format!(
                        "Undersized fixed page file limit on {}:",
                        drive.to_ascii_uppercase()
                    ),
                    format!(
                        "its maximum of {} MB{} is below the {} MB this machine's {} of RAM calls for",
                        setting.maximum_mb,
                        with_the_others,
                        recommended_min,
                        format_bytes(mb_to_bytes(ram_mb))
                    ),
                )
            };

            let issue = Issue::new(
                format!("pagefile_fixed_size_{}", drive),
                self.id(),
                title,
                "Page File & Memory",
                Severity::Warning,
                // Takes effect only after a restart.
                RiskScore::High,
                format!(
                    "The page file '{}' has a manually fixed size and {}. Under load Windows cannot grow it, so allocations fail even though the drive still has room.",
                    setting.name, reason
                ),
                format!(
                    "Win32_PageFileSetting: {}\nInitialSize: {} MB\nMaximumSize: {} MB\nRecommended minimum for {} MB of RAM: {} MB",
                    setting.name,
                    setting.initial_mb,
                    setting.maximum_mb,
                    ram_mb,
                    recommended_min
                ),
                "Hand this volume's page file back to Windows (system managed); takes effect after a restart",
                vec![
                    format!(
                        "Set InitialSize and MaximumSize to 0 for the page file on {}:",
                        drive.to_ascii_uppercase()
                    ),
                    "Restart Windows so the new size applies".to_string(),
                ],
            )
            .with_requires_reboot(true)
            .with_benefit(RepairBenefit::Memory);
            issues.push(issue);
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

        // The nearly-full-drive finding is advice: freeing space means choosing
        // which of the user's files to remove, and moving the page file is a
        // decision about their disk layout. A repair run never asks.
        Err(format!("Unknown issue id: {}", issue_id))
    }
}

#[cfg(test)]
#[path = "page_file_tests.rs"]
mod tests;
