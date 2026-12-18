use crate::engine::issue::{Issue, RepairBenefit, RepairPace, RiskScore, Severity};
use crate::modules::system_cleaner::safe_fs::{self, OpenDirError};
use crate::modules::system_cleaner::{
    CleanStats, TEMP_FILE_MIN_AGE, clean_temp_dir, cleanup_result, scan_temp_dir, sweep_blocking,
};
use crate::modules::{DiagnosticModule, FixProgress, ModuleConfig, ModuleProgress, send_progress};
use crate::utils::cmd::{CommandRunner, SystemCommandRunner, ps_single_quoted};
use crate::utils::debug_log::DebugTrace;
use crate::utils::event_xml::{EventRecord, read_events, system_log_query};
use crate::utils::fs_stats::{format_bytes, measure_dirs};
use crate::utils::known_folders;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::Sender;
use tokio::time::sleep;

pub struct StorageModule {
    config: ModuleConfig,
    runner: Arc<dyn CommandRunner>,
    /// `%TEMP%` and `%SystemRoot%\Temp`.
    temp_dirs: Vec<PathBuf>,
    /// `%LOCALAPPDATA%\Microsoft\Windows\Explorer`, where the icon cache is.
    explorer_dir: Option<PathBuf>,
    /// How long a temp file is left alone after it was written.
    temp_min_age: Duration,
    /// Delay between icon-cache deletion retries while Explorer releases locks.
    icon_cache_retry_delay: Duration,
    /// The drive Windows is on, as `C:`.
    system_drive: String,
    /// What the last scan left unchecked, see [`DiagnosticModule::not_checked`].
    not_checked: crate::modules::Unchecked,
}

// What the window says after a scan that gave a part of this check up
// (#338). Until then each was only a step text, gone when the check finished.
const DIRTY_BIT_NOT_CHECKED: &str =
    "The file system dirty bit was not checked: Windows did not report it.";
const SYSTEM_DRIVE_SPACE_NOT_CHECKED: &str =
    "Free space on the system drive was not checked: Windows did not report it.";
const SPECIAL_PARTITIONS_NOT_CHECKED: &str =
    "EFI and WinRE recovery partition free space was not checked: Windows did not report it.";
const SMART_NOT_CHECKED: &str =
    "The drives' health (SMART) was not checked: Windows did not report it.";
const SSD_TRIM_NOT_CHECKED: &str =
    "SSD TRIM status (DisableDeleteNotify) was not checked: Windows did not report it.";
const STORAGE_ERRORS_NOT_CHECKED: &str =
    "The storage errors Windows logged were not checked: the event log could not be read.";

/// Thresholds for `%SystemDrive%` free space warnings and critical alerts.
const SYSTEM_DRIVE_WARNING_FREE_BYTES: u64 = 10 * 1024 * 1024 * 1024;
const SYSTEM_DRIVE_CRITICAL_FREE_BYTES: u64 = 3 * 1024 * 1024 * 1024;

/// Microsoft requires at least 15 MB free on the EFI System Partition (ESP)
/// for Windows boot and Secure Boot updates (a standard Windows ESP is 100 MB
/// total with ~60 MB free).
const ESP_WARNING_FREE_BYTES: u64 = 15 * 1024 * 1024;
const ESP_CRITICAL_FREE_BYTES: u64 = 5 * 1024 * 1024;

/// Microsoft requires at least 250 MB free on the WinRE recovery partition for
/// WinRE security updates (otherwise Windows Update fails with 0x80070643,
/// 0xc1900104, or 0x800f0922).
const WINRE_MIN_FREE_BYTES: u64 = 250 * 1024 * 1024;

/// Standard GPT partition type GUID for an EFI System Partition (ESP).
const ESP_GPT_TYPE: &str = "{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}";
/// Standard GPT partition type GUID for a Windows Recovery Environment (WinRE)
/// partition.
const WINRE_GPT_TYPE: &str = "{de94bba4-06d1-4d40-a16a-bfd50179d6ac}";
/// Raw WinRE GPT type GUID without braces, as expected by `diskpart`.
const WINRE_GPT_TYPE_DISKPART: &str = "de94bba4-06d1-4d40-a16a-bfd50179d6ac";
/// Recommended free headroom on a resized WinRE partition (double Microsoft's
/// 250 MB minimum so future Windows feature updates do not immediately trip the
/// warning again).
const WINRE_RECOMMENDED_FREE_BYTES: u64 = 512 * 1024 * 1024;
/// Trailing bytes reserved on a GPT disk for the backup GPT header and
/// partition alignment when estimating unallocated space at the end of the disk.
const GPT_TRAILING_OVERHEAD_BYTES: u64 = 2 * 1024 * 1024;
/// Trailing unallocated space at or above this size is flagged as likely
/// intentional SSD over-provisioning (e.g. Samsung Magician).
const OVER_PROVISIONING_HINT_BYTES: u64 = 5 * 1024 * 1024 * 1024;
/// Maximum alignment gap between the OS partition and WinRE still considered
/// contiguous for Microsoft's standard shrink-and-recreate procedure.
const CONTIGUOUS_GAP_MAX_BYTES: u64 = 16 * 1024 * 1024;

/// Queries disks (`MSFT_Disk`), partitions (`MSFT_Partition`), and volumes
/// (`Win32_Volume`) via language-independent numeric enums and GPT GUIDs.
///
/// Joining `MSFT_Partition` against `Win32_Volume` by volume device path
/// (`\\?\Volume{...}\`) reports free space for unmounted system partitions
/// (including FAT32 ESPs and WinRE) without assigning a drive letter. When a
/// WinRE partition has less than 250 MB free, the script also calls
/// `GetSupportedSize` on drive-lettered partitions on that disk (best-effort,
/// since `GetSupportedSize` requires elevation) so the advice can report
/// whether the OS partition can actually be shrunk online.
///
/// Output format:
/// - `DISK|disk_number|partition_style|disk_size`
/// - `PART|disk_number|partition_number|offset|size|drive_letter|gpt_type|free_space|volume_capacity|max_shrink`
const SPECIAL_PARTITIONS_SCRIPT: &str = "$vols = @{}; Get-CimInstance -ClassName Win32_Volume -ErrorAction Stop | ForEach-Object { if ($_.DeviceID) { $vols[$_.DeviceID.TrimEnd('\\').ToLowerInvariant()] = $_ } }; $disks = @(Get-CimInstance -Namespace root\\Microsoft\\Windows\\Storage -ClassName MSFT_Disk -ErrorAction Stop); $parts = @(Get-CimInstance -Namespace root\\Microsoft\\Windows\\Storage -ClassName MSFT_Partition -ErrorAction Stop); $lowWinReDisks = @{}; foreach ($p in $parts) { if ($p.GptType -and $p.GptType.Equals('{de94bba4-06d1-4d40-a16a-bfd50179d6ac}', [System.StringComparison]::OrdinalIgnoreCase)) { $v = $null; foreach ($ap in @($p.AccessPaths)) { if ($ap) { $k = $ap.TrimEnd('\\').ToLowerInvariant(); if ($vols.ContainsKey($k)) { $v = $vols[$k]; break } } }; $isLow = if ($v -and $null -ne $v.FreeSpace) { [int64]$v.FreeSpace -lt 262144000 } else { [int64]$p.Size -gt 0 -and [int64]$p.Size -lt 262144000 }; if ($isLow) { $lowWinReDisks[$p.DiskNumber] = $true } } }; foreach ($d in $disks) { 'DISK|{0}|{1}|{2}' -f $d.Number, $d.PartitionStyle, $d.Size }; foreach ($p in $parts) { $v = $null; foreach ($ap in @($p.AccessPaths)) { if ($ap) { $k = $ap.TrimEnd('\\').ToLowerInvariant(); if ($vols.ContainsKey($k)) { $v = $vols[$k]; break } } }; $dl = if ($p.DriveLetter -and [int]$p.DriveLetter -gt 0) { [string]$p.DriveLetter } else { '' }; $shrink = ''; if ($lowWinReDisks.ContainsKey($p.DiskNumber) -and $dl -ne '') { try { $sr = Invoke-CimMethod -InputObject $p -MethodName GetSupportedSize -ErrorAction Stop; if ($null -ne $sr.SizeMin) { $avail = [int64]$p.Size - [int64]$sr.SizeMin; $shrink = if ($avail -gt 0) { $avail } else { 0 } } } catch {} }; 'PART|{0}|{1}|{2}|{3}|{4}|{5}|{6}|{7}|{8}' -f $p.DiskNumber, $p.PartitionNumber, $p.Offset, $p.Size, $dl, $p.GptType, $(if ($v -and $null -ne $v.FreeSpace) { $v.FreeSpace } else { '' }), $(if ($v -and $null -ne $v.Capacity) { $v.Capacity } else { '' }), $shrink }";

/// Queries physical disk media and bus types via CIM numeric enums (`MediaType`
/// 3=HDD, 4=SSD, 5=SCM; `BusType` 17=NVMe) so SSD detection never depends on
/// display language or product-name heuristics.
const DISK_MEDIA_SCRIPT: &str = "Get-CimInstance -Namespace root\\Microsoft\\Windows\\Storage -ClassName MSFT_PhysicalDisk -ErrorAction Stop | ForEach-Object { '{0}|{1}|{2}' -f $_.MediaType, $_.BusType, $_.FriendlyName }";

/// Reads `HKLM\SYSTEM\CurrentControlSet\Control\FileSystem\NtfsDisableDeleteNotify`
/// as a language-independent fallback when `fsutil` does not answer. Missing
/// value means Windows default (`0`, TRIM enabled); an unreadable key fails.
const TRIM_REGISTRY_SCRIPT: &str = "$k = Get-Item -LiteralPath 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\FileSystem' -ErrorAction Stop; $v = $k.GetValue('NtfsDisableDeleteNotify'); if ($null -eq $v) { '0' } else { $v }";

/// The icon cache files Explorer keeps: `iconcache_16.db`,
/// `iconcache_256.db`, ... A few dozen MB is normal.
const ICON_CACHE_PATTERN: &str = "iconcache_*.db";
/// Above this the icon cache is not just large but broken.
const ICON_CACHE_LIMIT_BYTES: u64 = 256 * 1024 * 1024;
/// How many times to attempt deleting `iconcache_*.db` files after stopping Explorer.
const ICON_CACHE_DELETE_ATTEMPTS: usize = 20;
/// Default pause between icon cache deletion retries while Explorer exits.
const ICON_CACHE_RETRY_DELAY: Duration = Duration::from_millis(250);
/// Stops Explorer so it releases its handles on `iconcache_*.db`.
const STOP_EXPLORER_SCRIPT: &str =
    "Stop-Process -Name explorer -Force -ErrorAction SilentlyContinue";

fn is_icon_cache_file(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.starts_with("iconcache_") && name.ends_with(".db")
}

/// The storage errors Windows logs when a disk, its cable or its controller
/// fails, as warnings or errors: a bad block (disk 7), a paging error (disk
/// 51), a retried I/O (disk 153), file system corruption (Ntfs 55), a reset
/// controller (stornvme and storahci 129). Without `Level<=3` Ntfs' "healthy"
/// events would come along. Named errors only: a generic check of the
/// System log fires on every PC.
const STORAGE_ERRORS: &str = "((Provider[@Name='disk'] and (EventID=7 or EventID=51 or EventID=153)) or (Provider[@Name='Ntfs'] and EventID=55) or ((Provider[@Name='stornvme'] or Provider[@Name='storahci']) and EventID=129)) and Level<=3";
/// The ones among [`STORAGE_ERRORS`] that mean data is being lost: a bad
/// block, a paging error, file system corruption.
const DATA_LOSS_ERRORS: &str = "((Provider[@Name='disk'] and (EventID=7 or EventID=51)) or (Provider[@Name='Ntfs'] and EventID=55)) and Level<=3";
/// How far back storage errors are looked for.
const STORAGE_ERROR_DAYS: u64 = 30;
/// How many events each query reads at most (`wevtutil /c`).
const STORAGE_ERROR_LIMIT: usize = 20;

/// The storage error events of the last [`STORAGE_ERROR_DAYS`], newest first.
pub fn storage_errors_query() -> Vec<String> {
    system_log_query(
        STORAGE_ERRORS,
        STORAGE_ERROR_DAYS * 24 * 3_600_000,
        STORAGE_ERROR_LIMIT,
    )
}

/// Every physical disk as `serial number|unique id|health|status|name`, e.g.
/// `0025_38B3_31B2_867A.|eui.002538B331B2867A|Healthy|OK|Samsung SSD 980 PRO
/// 2TB`. `HealthStatus` and `OperationalStatus` are enum names, the same in
/// every display language. The name comes last, so one with a `|` in it
/// still parses.
const PHYSICAL_DISKS_SCRIPT: &str = "Get-PhysicalDisk -ErrorAction Stop | ForEach-Object { '{0}|{1}|{2}|{3}|{4}' -f $_.SerialNumber, $_.UniqueId, $_.HealthStatus, $_.OperationalStatus, $_.FriendlyName }";

/// One line of [`PHYSICAL_DISKS_SCRIPT`]'s output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhysicalDisk {
    pub serial: String,
    pub unique_id: String,
    pub health: String,
    pub status: String,
    pub name: String,
}

/// The disks [`PHYSICAL_DISKS_SCRIPT`] printed.
pub fn parse_physical_disks(output: &str) -> Vec<PhysicalDisk> {
    output
        .lines()
        .filter_map(|line| {
            let mut fields = line.trim().splitn(5, '|').map(str::trim);
            Some(PhysicalDisk {
                serial: fields.next()?.to_string(),
                unique_id: fields.next()?.to_string(),
                health: fields.next()?.to_string(),
                status: fields.next()?.to_string(),
                name: fields.next()?.to_string(),
            })
        })
        .collect()
}

impl PhysicalDisk {
    /// Windows calls the disk's health `Warning` or `Unhealthy`.
    pub fn degraded(&self) -> bool {
        ["Warning", "Unhealthy"]
            .iter()
            .any(|health| self.health.eq_ignore_ascii_case(health))
    }

    fn summary(&self) -> String {
        format!(
            "{} | Health: {} | Status: {}",
            self.name, self.health, self.status
        )
    }

    /// The finding's id, which names this disk: by its serial number, or
    /// else its unique id, or else its name. With one id for every disk,
    /// archiving the warning of an old data disk hid every later one, the
    /// system drive's included (#266).
    pub fn issue_id(&self) -> String {
        let key = [&self.serial, &self.unique_id, &self.name]
            .into_iter()
            .find(|part| part.chars().any(|c| c.is_ascii_alphanumeric()))
            .map_or("", String::as_str);
        let slug: String = key
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_lowercase()
                } else {
                    '_'
                }
            })
            .collect();
        format!("storage_smart_warning_{}", slug.trim_matches('_'))
    }

    fn finding(&self, module_id: &str) -> Issue {
        Issue::new(
            self.issue_id(),
            module_id,
            format!("SMART hardware warning reported for '{}'", self.name),
            "Storage & File System",
            Severity::Critical,
            RiskScore::High,
            format!(
                "A physical disk reports a degraded health status: {}",
                self.summary()
            ),
            format!("{}\nSerial number: {}", self.summary(), self.serial),
            "Back up important data and run the vendor's drive diagnostics",
            vec!["Back up important data immediately".to_string()],
        )
        .with_advice_only()
    }
}

/// The data-loss events among them, newest first. A disk or controller that
/// keeps resetting logs bursts of 129 and 153, which fill the
/// [`STORAGE_ERROR_LIMIT`] of the first query and push an older bad block out
/// of it; asked for on their own, they still make the finding critical.
pub fn data_loss_errors_query() -> Vec<String> {
    system_log_query(
        DATA_LOSS_ERRORS,
        STORAGE_ERROR_DAYS * 24 * 3_600_000,
        STORAGE_ERROR_LIMIT,
    )
}

/// What a storage error event says, and whether it means data is being lost.
fn storage_error_kind(event: &EventRecord) -> Option<(&'static str, bool)> {
    Some(match (event.provider.as_str(), event.event_id) {
        ("disk", 7) => ("bad block", true),
        ("disk", 51) => ("error while paging", true),
        ("disk", 153) => ("read or write had to be retried", false),
        ("Ntfs", 55) => ("file system structure damaged", true),
        ("stornvme" | "storahci", 129) => ("controller stopped answering and was reset", false),
        _ => return None,
    })
}

/// The finding for storage errors in the event log, or `None` without any.
/// Advice: nothing WinMedic runs repairs a failing disk.
///
/// `events` is what [`storage_errors_query`] returned, `data_loss` what
/// [`data_loss_errors_query`] did; those already among `events` count once.
pub fn storage_errors_finding(
    module_id: &str,
    events: &[EventRecord],
    data_loss: &[EventRecord],
) -> Option<Issue> {
    // The others are older than every one in `events`, so they come last.
    let older = data_loss.iter().filter(|e| !events.contains(e));
    let errors: Vec<(&EventRecord, &'static str, bool)> = events
        .iter()
        .chain(older)
        .filter_map(|e| storage_error_kind(e).map(|(kind, loses)| (e, kind, loses)))
        .collect();
    if errors.is_empty() {
        return None;
    }
    // A full first query means wevtutil stopped reading, not that the log
    // held no more.
    let count = if events.len() >= STORAGE_ERROR_LIMIT {
        format!("{} or more", errors.len())
    } else {
        errors.len().to_string()
    };
    let data_lost = errors.iter().any(|(_, _, loses)| *loses);
    let details = errors
        .iter()
        .map(|(event, kind, _)| {
            // The device, e.g. `\Device\Harddisk1\DR1`, is the first value of
            // these events; they have no field names.
            let device = event
                .data
                .first()
                .map(|(_, value)| value.as_str())
                .unwrap_or("");
            format!("{}  {kind}  {device}", event.summary())
                .trim_end()
                .to_string()
        })
        .collect::<Vec<_>>()
        .join("\n");
    Some(
        Issue::new(
            "storage_disk_errors",
            module_id,
            format!(
                "Windows logged {count} storage error(s) in the last {STORAGE_ERROR_DAYS} days"
            ),
            "Storage & File System",
            if data_lost {
                Severity::Critical
            } else {
                Severity::Warning
            },
            RiskScore::Low,
            "A disk, its cable or its controller reported errors. That causes hangs and damaged files, and reinstalling Windows does not help. Back up what matters first, while the disk still reads.",
            details,
            "Back up your files now, then check the disk and its cable",
            vec![
                "Back up your important files now".to_string(),
                "Check the cable and connector of the disk (SATA) or reseat the SSD (M.2)".to_string(),
                "Test the disk with its maker's tool (e.g. Samsung Magician, WD Dashboard, SeaTools)".to_string(),
            ],
        )
        .with_advice_only(),
    )
}

/// Keeps the first spelling of each folder in `paths` and drops the others.
///
/// For a service account `%TEMP%` is `%SystemRoot%\Temp`, so both entries name
/// one folder. Measured twice, its size was counted twice in the threshold, the
/// issue and the reclaimable bytes, and its locked files were swept twice.
fn distinct_folders(paths: impl IntoIterator<Item = PathBuf>) -> Vec<PathBuf> {
    let mut kept: Vec<PathBuf> = Vec::new();
    for path in paths {
        if !kept.iter().any(|known| same_folder(known, &path)) {
            kept.push(path);
        }
    }
    kept
}

/// Whether `a` and `b` name the same folder.
///
/// When both exist, their canonical paths decide, which also sees through a
/// junction and through a different case on disk. Otherwise the two are compared
/// component by component, case-insensitively and with Unicode lowercasing, so a
/// trailing separator makes no difference.
fn same_folder(a: &Path, b: &Path) -> bool {
    if let (Ok(a), Ok(b)) = (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        return a == b;
    }
    let spelling = |path: &Path| -> Vec<String> {
        path.components()
            .map(|part| part.as_os_str().to_string_lossy().to_lowercase())
            .collect()
    };
    spelling(a) == spelling(b)
}

impl StorageModule {
    pub fn new(config: ModuleConfig) -> Self {
        Self::with_runner(config, Arc::new(SystemCommandRunner::new()))
    }

    pub fn with_runner(config: ModuleConfig, runner: Arc<dyn CommandRunner>) -> Self {
        let temp_dirs = distinct_folders(
            [
                known_folders::validated_temp_dir(),
                Some(crate::utils::cmd::windows_root().join("Temp")),
            ]
            .into_iter()
            .flatten(),
        );
        let explorer_dir =
            known_folders::local_app_data().map(|local| local.join(r"Microsoft\Windows\Explorer"));
        Self::with_paths(config, runner, temp_dirs, explorer_dir)
            .with_temp_min_age(TEMP_FILE_MIN_AGE)
            .with_system_drive(&system_drive())
    }

    /// Build a module that measures and deletes under explicit folders: a
    /// test that cleans `%TEMP%` would empty the temp folder of whoever runs
    /// it.
    pub fn with_paths(
        config: ModuleConfig,
        runner: Arc<dyn CommandRunner>,
        temp_dirs: Vec<PathBuf>,
        explorer_dir: Option<PathBuf>,
    ) -> Self {
        Self {
            config,
            runner,
            temp_dirs,
            explorer_dir,
            // The files under such folders were written a moment ago.
            temp_min_age: Duration::ZERO,
            icon_cache_retry_delay: ICON_CACHE_RETRY_DELAY,
            system_drive: "C:".to_string(),
            not_checked: Default::default(),
        }
    }

    /// The drive whose dirty bit is read and which `chkdsk` checks, a letter
    /// and a colon. Anything else is not taken: it goes into a WMI filter.
    pub fn with_system_drive(mut self, drive: &str) -> Self {
        if let Some(drive) = drive_of(drive).filter(|_| drive.len() == 2) {
            self.system_drive = drive;
        }
        self
    }

    /// Leave alone, and do not count, a temp file written less than
    /// `min_age` ago; [`TEMP_FILE_MIN_AGE`] on the real machine.
    pub fn with_temp_min_age(mut self, min_age: Duration) -> Self {
        self.temp_min_age = min_age;
        self
    }

    #[cfg(test)]
    fn with_icon_cache_retry_delay(mut self, delay: Duration) -> Self {
        self.icon_cache_retry_delay = delay;
        self
    }

    /// The icon cache files and their size together; nothing for a folder
    /// that is a link or lies behind one.
    ///
    /// Opens the folder component-by-component without following reparse points
    /// and inspects entries directly from the directory handle so symlinks and
    /// junctions are never followed or counted.
    fn icon_cache(&self) -> (usize, u64) {
        let Some(dir) = self.explorer_dir.as_ref() else {
            return (0, 0);
        };
        safe_fs::scan_matching_files_in_dir(dir, &is_icon_cache_file)
    }

    /// Waits for Winlogon's `AutoRestartShell` to bring Explorer back, and only
    /// if Explorer is still absent starts it non-elevated
    /// (`runas /trustlevel:0x20000` — never directly from an elevated
    /// PowerShell token, which would break UAC desktop isolation).
    fn restart_explorer_script() -> String {
        let win_root = crate::utils::cmd::windows_root();
        let runas = win_root.join("System32").join("runas.exe");
        let explorer = win_root.join("explorer.exe");
        format!(
            "for ($w = 0; $w -lt 16; $w++) {{ if (Get-Process -Name explorer -ErrorAction SilentlyContinue) {{ break }}; Start-Sleep -Milliseconds 250 }}; if (-not (Get-Process -Name explorer -ErrorAction SilentlyContinue)) {{ $runas = {}; $explorer = {}; Start-Process -FilePath $runas -ArgumentList '/trustlevel:0x20000', $explorer -WindowStyle Hidden -ErrorAction SilentlyContinue }}",
            ps_single_quoted(&runas.to_string_lossy()),
            ps_single_quoted(&explorer.to_string_lossy()),
        )
    }
}

#[async_trait::async_trait]
impl DiagnosticModule for StorageModule {
    fn id(&self) -> &'static str {
        "storage"
    }

    fn name(&self) -> &'static str {
        "Storage & File System"
    }

    fn description(&self) -> &'static str {
        "Checks system drive and special partition free space, VSS shadow storage, SSD TRIM status, SMART drive health, NVMe/SSD reliability counters, BitLocker / Device Encryption status, disk and controller errors, file system dirty bit, junk/temp files and the icon cache"
    }

    fn icon(&self) -> &'static str {
        "[DSK]"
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

        // 1. Filesystem Dirty Bit
        send_progress(
            &progress_tx,
            self.id(),
            15,
            &format!(
                "Checking file system integrity (dirty bit on drive {})...",
                self.system_drive
            ),
            Some(&format!(
                "Reading the dirty bit of {} (WMI, then fsutil)...",
                self.system_drive
            )),
        )
        .await;
        sleep(Duration::from_millis(150)).await;

        let dbg = DebugTrace::scan(self.id(), progress_tx.clone(), self.config.verbose_logging);

        if let Some((verdict, evidence)) = self.dirty_bit(&dbg).await {
            dbg.kv("dirty bit", if verdict { "set" } else { "clear" })
                .await;
            if verdict {
                // chkdsk /scan checks and fixes what it can while Windows
                // runs; the flag itself is cleared by the check Windows makes
                // before it starts, which the flag schedules.
                issues.push(
                    Issue::new(
                        "storage_dirty_bit",
                        self.id(),
                        format!(
                            "File system inconsistency on system drive {} (dirty bit set)",
                            self.system_drive
                        ),
                        "Storage & File System",
                        Severity::Critical,
                        RiskScore::High,
                        format!(
                            "Drive {} has the file system integrity flag ('dirty bit') set. That points to incompletely written sectors or abrupt shutdowns.",
                            self.system_drive
                        ),
                        evidence,
                        format!(
                            "Check the drive with 'chkdsk {} /scan', then restart so Windows checks it before it starts",
                            self.system_drive
                        ),
                        vec![
                            format!("Run chkdsk {} /scan online", self.system_drive),
                            "Restart Windows".to_string(),
                        ],
                    )
                    .with_requires_reboot(true)
                    .with_benefit(RepairBenefit::Disk)
                    .with_pace(RepairPace::Long),
                );
            } else {
                send_progress(
                    &progress_tx,
                    self.id(),
                    35,
                    &format!("File system {} is clean", self.system_drive),
                    Some(&format!(
                        "File system {}: no dirty-bit inconsistencies.",
                        self.system_drive
                    )),
                )
                .await;
            }
        } else {
            // Both need elevation to read the dirty bit. A refused query says
            // nothing about the volume, and treating its error text as a verdict
            // is how a healthy disk ends up scheduled for chkdsk.
            self.not_checked.push(DIRTY_BIT_NOT_CHECKED);
            dbg.warn(
                "neither WMI nor fsutil could read the dirty bit - the volume state is unknown, not bad",
            )
            .await;
            send_progress(
                &progress_tx,
                self.id(),
                35,
                "Dirty bit not checked",
                Some(DIRTY_BIT_NOT_CHECKED),
            )
            .await;
        }

        // 1b. System Drive Free Space (independent of pagefile drive)
        send_progress(
            &progress_tx,
            self.id(),
            28,
            &format!(
                "Checking free space on system drive {}...",
                self.system_drive
            ),
            Some(&format!(
                "Reading free space on {} via Win32_LogicalDisk...",
                self.system_drive
            )),
        )
        .await;

        let mut volume_total_bytes: Option<u64> = None;
        match self.system_drive_space(&dbg).await {
            Ok(space) => {
                volume_total_bytes = Some(space.total_bytes);
                dbg.kv("system_drive_free", format_bytes(space.free_bytes))
                    .await;
                if let Some(issue) = system_drive_space_finding(self.id(), &space) {
                    issues.push(issue);
                }
            }
            Err(err) => {
                self.not_checked.push(SYSTEM_DRIVE_SPACE_NOT_CHECKED);
                dbg.warn(format!("System drive free space could not be read: {err}"))
                    .await;
            }
        }

        // 1b2. VSS Shadow Storage allocation & volsnap Event 36 exhaustion
        send_progress(
            &progress_tx,
            self.id(),
            32,
            &format!("Checking VSS shadow storage on {}...", self.system_drive),
            Some("vssadmin list shadowstorage and System log volsnap Event 36..."),
        )
        .await;
        let vss_scan = crate::modules::storage_vss::scan_vss_shadow_storage(
            &self.runner,
            self.id(),
            &self.system_drive,
            volume_total_bytes,
            &dbg,
        )
        .await;
        if let Some(issue) = vss_scan.issue {
            issues.push(issue);
        }
        for note in vss_scan.not_checked {
            self.not_checked.push(note);
        }

        // 1c. EFI System Partition (ESP) & WinRE Recovery Partition Free Space
        send_progress(
            &progress_tx,
            self.id(),
            36,
            "Checking EFI and WinRE recovery partitions...",
            Some("Querying GPT ESP and WinRE partitions via CIM..."),
        )
        .await;

        match self.partition_layout(&dbg).await {
            Ok(layout) => {
                dbg.kv("special_partitions", layout.special.len().to_string())
                    .await;
                issues.extend(special_partition_findings_with_layout(
                    self.id(),
                    &layout,
                    &self.system_drive,
                ));
            }
            Err(err) => {
                self.not_checked.push(SPECIAL_PARTITIONS_NOT_CHECKED);
                dbg.warn(format!("Special partitions could not be read: {err}"))
                    .await;
            }
        }

        // 2. Physical Disk SMART Health
        send_progress(
            &progress_tx,
            self.id(),
            45,
            "Checking physical drives & SMART status...",
            Some("PowerShell Get-PhysicalDisk..."),
        )
        .await;
        sleep(Duration::from_millis(150)).await;

        // A query that did not answer is "not checked", and says so: at scan
        // start every module asks PowerShell something, and a dying disk is
        // the likeliest to answer late. It used to leave no trace (#266).
        let disks = match self
            .runner
            .query_powershell(PHYSICAL_DISKS_SCRIPT, Duration::from_secs(20))
            .await
        {
            Ok(out) if out.success => Ok(parse_physical_disks(&out.stdout)),
            Ok(out) => Err(format!(
                "Get-PhysicalDisk failed (exit code {:?}): {}",
                out.exit_code,
                out.stderr.lines().next().unwrap_or("").trim()
            )),
            Err(err) => Err(err),
        };
        match disks {
            Ok(disks) => {
                for disk in &disks {
                    send_progress(
                        &progress_tx,
                        self.id(),
                        60,
                        "SMART status checked",
                        Some(&format!("Drive: {}", disk.summary())),
                    )
                    .await;
                    if disk.degraded() {
                        issues.push(disk.finding(self.id()));
                    }
                }
            }
            Err(err) => {
                self.not_checked.push(SMART_NOT_CHECKED);
                send_progress(
                    &progress_tx,
                    self.id(),
                    60,
                    "SMART status not checked",
                    Some(&format!("The drives' health could not be read: {err}")),
                )
                .await;
            }
        }

        // 2b. SSD TRIM Status (checked only when at least one SSD/NVMe is present)
        send_progress(
            &progress_tx,
            self.id(),
            64,
            "Checking SSD TRIM status...",
            Some("Checking disk media types and NTFS DisableDeleteNotify..."),
        )
        .await;

        match self.disk_media(&dbg).await {
            Ok(media) => {
                let ssds: Vec<&DiskMedia> = media.iter().filter(|d| d.is_ssd()).collect();
                dbg.kv("ssds_detected", ssds.len().to_string()).await;
                if !ssds.is_empty() {
                    match self.ntfs_trim_disabled(&dbg).await {
                        Some((true, evidence)) => {
                            issues.push(ssd_trim_disabled_finding(self.id(), &ssds, &evidence));
                        }
                        Some((false, _)) => {
                            dbg.kv("ntfs_trim", "enabled").await;
                        }
                        None => {
                            self.not_checked.push(SSD_TRIM_NOT_CHECKED);
                            dbg.warn("NTFS DisableDeleteNotify could not be read via fsutil or the registry")
                                .await;
                        }
                    }
                }
            }
            Err(err) => {
                self.not_checked.push(SSD_TRIM_NOT_CHECKED);
                dbg.warn(format!(
                    "Physical disk media types could not be read: {err}"
                ))
                .await;
            }
        }

        // 2c. NVMe/SSD reliability counters & BitLocker / Device Encryption status (advice-only)
        send_progress(
            &progress_tx,
            self.id(),
            67,
            "Checking NVMe/SSD reliability counters and BitLocker status...",
            Some("Querying MSFT_StorageReliabilityCounter and Win32_EncryptableVolume..."),
        )
        .await;
        let reliability_scan =
            crate::modules::storage_reliability::scan_storage_reliability_and_bitlocker(
                &self.runner,
                self.id(),
                &dbg,
            )
            .await;
        issues.extend(reliability_scan.issues);
        for note in reliability_scan.not_checked {
            self.not_checked.push(note);
        }

        // Storage errors Windows logged
        let query = storage_errors_query();
        let query: Vec<&str> = query.iter().map(String::as_str).collect();
        match read_events(
            self.runner
                .run("wevtutil.exe", &query, Duration::from_secs(15))
                .await,
        ) {
            Ok(events) => match storage_errors_finding(
                self.id(),
                &events,
                &self.older_data_loss_errors(&events).await,
            ) {
                Some(issue) => issues.push(issue),
                None => {
                    send_progress(
                        &progress_tx,
                        self.id(),
                        70,
                        "No storage errors logged",
                        Some(&format!(
                            "No disk, NTFS or controller error in the last {STORAGE_ERROR_DAYS} days."
                        )),
                    )
                    .await;
                }
            },
            Err(err) => {
                self.not_checked.push(STORAGE_ERRORS_NOT_CHECKED);
                send_progress(
                    &progress_tx,
                    self.id(),
                    70,
                    "Storage errors not checked",
                    Some(&err),
                )
                .await;
            }
        }

        // 3. Junk & Temp Files Size
        send_progress(
            &progress_tx,
            self.id(),
            75,
            "Measuring junk & temp file size...",
            Some("Scanning %TEMP% and Windows\\Temp..."),
        )
        .await;
        sleep(Duration::from_millis(150)).await;

        // Walked on a blocking thread, so that cancelling the scan does not wait
        // for the walk to finish.
        let min_age = self.temp_min_age;
        let temp = measure_dirs(self.temp_dirs.clone(), move |dir| {
            scan_temp_dir(dir, min_age)
        })
        .await;
        let (temp_bytes, temp_files) = (temp.bytes, temp.files);
        let temp_size = format_bytes(temp_bytes);

        if temp_bytes > self.config.temp_clean_threshold_mb * 1024 * 1024 {
            issues.push(
                Issue::new(
                    "storage_temp_bloat",
                    self.id(),
                    format!("Found {temp_size} of temporary files ({temp_files} files)"),
                    "Storage & File System",
                    Severity::Warning,
                    RiskScore::Low,
                    format!(
                        "The temp folders hold {temp_size} of temporary files older than a day, taking up disk space."
                    ),
                    format!(
                        "Temp size: {temp_size} across {temp_files} files\n{}",
                        self.temp_dirs
                            .iter()
                            .map(|d| d.display().to_string())
                            .collect::<Vec<_>>()
                            .join("\n")
                    ),
                    "Clean the temporary files (files in use and files written in the last day are skipped)",
                    self.temp_dirs
                        .iter()
                        .map(|d| format!("Clean {}", d.display()))
                        .collect(),
                )
                .with_reclaimable_bytes(temp_bytes)
                .with_deletes_files(true),
            );
        } else {
            send_progress(
                &progress_tx,
                self.id(),
                88,
                "Temporary files within the normal range",
                Some(&format!(
                    "Temp files: {temp_size} ({temp_files} files), threshold is {} MB.",
                    self.config.temp_clean_threshold_mb
                )),
            )
            .await;
        }

        // 4. Explorer Icon & Thumbnail Cache
        send_progress(
            &progress_tx,
            self.id(),
            92,
            "Checking the Explorer icon & thumbnail cache...",
            Some("IconCache.db integrity..."),
        )
        .await;
        sleep(Duration::from_millis(150)).await;

        // `%LOCALAPPDATA%\IconCache.db`, which this used to measure, is the
        // cache of Windows 7; since Windows 8 it stays a few KB.
        let (icon_files, icon_bytes) = self.icon_cache();
        if icon_bytes > ICON_CACHE_LIMIT_BYTES {
            let mut issue = Issue::new(
                "storage_icon_cache_bloated",
                self.id(),
                format!("The icon cache has grown to {}", format_bytes(icon_bytes)),
                "Storage & File System",
                Severity::Info,
                RiskScore::Low,
                "A few dozen MB is normal for the icon cache; this much usually means it is damaged, which shows as blank or wrong icons. Rebuilding it restarts Explorer: the taskbar disappears for a few seconds.",
                format!(
                    "{} in {} {ICON_CACHE_PATTERN} files",
                    format_bytes(icon_bytes),
                    icon_files
                ),
                "Rebuild the icon cache (restarts Explorer)",
                vec![
                    "Stop Explorer".to_string(),
                    format!("Delete {ICON_CACHE_PATTERN}"),
                    "Start Explorer again".to_string(),
                ],
            )
            .with_benefit(RepairBenefit::WindowsParts)
            .with_frees_unmeasured(true)
            .with_deletes_files(true);
            issue.is_selected = false;
            issues.push(issue);
        }

        send_progress(
            &progress_tx,
            self.id(),
            100,
            "Storage and file system diagnostics complete",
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
        let dbg = DebugTrace::fix(issue_id, progress_tx, self.config.verbose_logging);

        match issue_id {
            "storage_dirty_bit" => {
                dbg.section("preflight for chkdsk").await;
                for candidate in chkdsk_candidates() {
                    dbg.path("chkdsk image", &candidate).await;
                }
                dbg.kv("target volume", &self.system_drive).await;
                dbg.kv("mode", "/scan (online, no dismount, no repair)")
                    .await;

                let out = dbg
                    .run(
                        &self.runner,
                        "chkdsk.exe",
                        &[&self.system_drive, "/scan"],
                        crate::modules::SERVICING_TIMEOUT,
                    )
                    .await
                    .map_err(|err| {
                        // A spawn failure is not chkdsk's verdict on the volume:
                        // the tool never ran, so say so in the message that ends
                        // up in the audit log and the issue list, where the
                        // verbose console is not available.
                        format!(
                            "chkdsk could not be started, the volume was not checked. {}",
                            err
                        )
                    })?;

                // 3 means errors chkdsk cannot fix while Windows runs; any
                // other code is no verdict. Only 0 to 2 are a check that ran.
                let found = match out.exit_code {
                    Some(code @ 0..=2) => chkdsk_exit_meaning(code),
                    Some(code) => {
                        dbg.hint(chkdsk_exit_meaning(code)).await;
                        return Err(format!(
                            "chkdsk /scan finished with exit code {code}: {}. Restart Windows: it checks the drive before it starts.",
                            chkdsk_exit_meaning(code)
                        ));
                    }
                    None => {
                        return Err(
                            "chkdsk /scan ended without an exit code; the drive was not checked."
                                .to_string(),
                        );
                    }
                };
                match self.dirty_bit(&dbg).await {
                    Some((false, _)) => Ok(format!("chkdsk /scan: {found}. The flag is cleared.")),
                    _ => Ok(format!(
                        "chkdsk /scan: {found}. Restart Windows: it checks the drive before it starts and clears the flag."
                    )),
                }
            }
            // Counted in bytes, file by file, through the sweep the cleaner
            // uses. In whole MB per file, everything below 1 MB counted as
            // nothing and the message named a fraction of what was freed.
            "storage_temp_bloat" => {
                dbg.section("sweeping temp directories").await;
                let mut total = CleanStats::default();
                for dir in &self.temp_dirs {
                    dbg.path("directory", dir).await;
                    let dir = dir.clone();
                    let min_age = self.temp_min_age;
                    let stats = sweep_blocking(move || clean_temp_dir(&dir, min_age))
                        .await
                        .ok_or("The temp sweep stopped before it was through.")?;
                    total.freed_bytes += stats.freed_bytes;
                    total.deleted_files += stats.deleted_files;
                    total.skipped_locked += stats.skipped_locked;
                    total.locked_bytes += stats.locked_bytes;
                }
                cleanup_result("Temporary files cleaned", total)
            }
            // Explorer holds the cache open, so it is stopped first; deleting
            // before that, as this used to, deleted nothing. Open and hold the
            // Explorer directory handle without FILE_SHARE_DELETE before
            // stopping Explorer, then delete matching iconcache_*.db regular
            // files directly through relative FILE_OPEN_REPARSE_POINT handles
            // instead of running path-based Remove-Item in PowerShell.
            "storage_icon_cache_bloated" => {
                dbg.section("rebuilding the icon cache").await;
                let Some(dir) = &self.explorer_dir else {
                    return Err(
                        "LOCALAPPDATA is not set, so the icon cache cannot be found.".to_string(),
                    );
                };
                dbg.path("icon cache", dir).await;
                let dir_handle = match safe_fs::open_dir_no_follow(dir, true) {
                    Ok(handle) => handle,
                    Err(OpenDirError::LinkOrReparse) => {
                        return Err(format!(
                            "{} is a link or lies behind one, so nothing in it was deleted.",
                            dir.display()
                        ));
                    }
                    Err(OpenDirError::NotFound) => {
                        return Err(format!(
                            "{} does not exist, so the icon cache cannot be rebuilt.",
                            dir.display()
                        ));
                    }
                    Err(OpenDirError::Other) => {
                        return Err(format!(
                            "{} could not be opened safely, so nothing in it was deleted.",
                            dir.display()
                        ));
                    }
                };
                let stop_out = dbg
                    .run_powershell(&self.runner, STOP_EXPLORER_SCRIPT, Duration::from_secs(15))
                    .await?;
                if !stop_out.success {
                    drop(dir_handle);
                    return Err(format!(
                        "The icon cache could not be rebuilt (exit code {:?}): {}",
                        stop_out.exit_code,
                        stop_out.stderr.trim()
                    ));
                }

                let mut freed: u64 = 0;
                let mut left: usize = 0;
                let mut reparse_tampered = false;
                for attempt in 0..ICON_CACHE_DELETE_ATTEMPTS {
                    if !safe_fs::is_verified_non_reparse_dir(dir_handle.as_raw()) {
                        reparse_tampered = true;
                        break;
                    }
                    let stats =
                        safe_fs::clean_matching_files_in_handle(&dir_handle, &is_icon_cache_file);
                    freed = freed.saturating_add(stats.freed_bytes);
                    left = stats.skipped_locked;
                    if !safe_fs::is_verified_non_reparse_dir(dir_handle.as_raw()) {
                        reparse_tampered = true;
                        break;
                    }
                    if left == 0 {
                        break;
                    }
                    if attempt + 1 < ICON_CACHE_DELETE_ATTEMPTS
                        && !self.icon_cache_retry_delay.is_zero()
                    {
                        sleep(self.icon_cache_retry_delay).await;
                    }
                }
                // Release the directory handle before bringing Explorer back.
                drop(dir_handle);

                let restart_res = dbg
                    .run_powershell(
                        &self.runner,
                        &Self::restart_explorer_script(),
                        Duration::from_secs(15),
                    )
                    .await;
                if let Err(err) = restart_res {
                    return Err(format!(
                        "Icon cache files were processed ({} deleted), but Explorer could not be restarted: {err}",
                        format_bytes(freed)
                    ));
                }

                if reparse_tampered {
                    return Err(format!(
                        "{} became a reparse point while rebuilding the icon cache, so deletion was aborted.",
                        dir.display()
                    ));
                }

                if left == 0 {
                    Ok(format!(
                        "Icon cache rebuilt: {} deleted, Explorer restarted.",
                        format_bytes(freed)
                    ))
                } else {
                    Err(format!(
                        "{left} icon cache file(s) stayed in use and were not deleted. Sign out and in again, then try once more."
                    ))
                }
            }
            "storage_ssd_trim_disabled" => {
                dbg.section("enabling NTFS TRIM (DisableDeleteNotify = 0)")
                    .await;
                let out = dbg
                    .run(
                        &self.runner,
                        "fsutil.exe",
                        &["behavior", "set", "DisableDeleteNotify", "0"],
                        Duration::from_secs(10),
                    )
                    .await
                    .map_err(|err| format!("fsutil could not be started to enable TRIM: {err}"))?;
                if !out.success {
                    let detail = if out.stderr.trim().is_empty() {
                        out.stdout.trim()
                    } else {
                        out.stderr.trim()
                    };
                    return Err(format!(
                        "fsutil failed to enable NTFS TRIM (exit code {:?}): {}",
                        out.exit_code, detail
                    ));
                }
                // Mandatory read-back verification: a repaired finding must stay repaired.
                match self.ntfs_trim_disabled(&dbg).await {
                    Some((false, _)) => {
                        Ok("NTFS TRIM re-enabled (DisableDeleteNotify = 0 verified).".to_string())
                    }
                    Some((true, evidence)) => Err(format!(
                        "fsutil reported success, but NTFS TRIM still reads back as disabled ({evidence})."
                    )),
                    None => Err(
                        "fsutil reported success, but the updated TRIM state could not be verified."
                            .to_string(),
                    ),
                }
            }
            crate::modules::storage_vss::ISSUE_ID => self
                .fix_vss_shadow_storage(&dbg)
                .await
                .map(|repaired| repaired.message()),
            // A SMART warning is hardware wear and advice only: only a drive
            // replacement clears it, so a repair run never asks.
            _ => Err(format!("Unknown issue ID: {}", issue_id)),
        }
    }

    async fn repair(
        &self,
        issue_id: &str,
        progress_tx: Option<Sender<FixProgress>>,
    ) -> Result<crate::modules::Repaired, String> {
        if issue_id == crate::modules::storage_vss::ISSUE_ID {
            let dbg = DebugTrace::fix(issue_id, progress_tx, self.config.verbose_logging);
            self.fix_vss_shadow_storage(&dbg).await
        } else {
            self.fix(issue_id, progress_tx)
                .await
                .map(crate::modules::Repaired::Changed)
        }
    }
}

impl StorageModule {
    /// Query the real system-drive size (matching `scan()`) and delegate to
    /// [`crate::modules::storage_vss::fix_vss_shadow_storage`].
    async fn fix_vss_shadow_storage(
        &self,
        dbg: &DebugTrace,
    ) -> Result<crate::modules::Repaired, String> {
        let volume_total_bytes = match self.system_drive_space(dbg).await {
            Ok(space) => Some(space.total_bytes),
            Err(err) => {
                dbg.warn(format!(
                    "System drive total size could not be read before VSS resize: {err}"
                ))
                .await;
                None
            }
        };
        crate::modules::storage_vss::fix_vss_shadow_storage(
            &self.runner,
            &self.system_drive,
            volume_total_bytes,
            dbg,
        )
        .await
    }
    /// The data-loss events, read on their own when the storage error query
    /// stopped at its limit: below it, every one of them is among `events`
    /// already. Unread, the finding decides on `events` alone.
    async fn older_data_loss_errors(&self, events: &[EventRecord]) -> Vec<EventRecord> {
        if events.len() < STORAGE_ERROR_LIMIT {
            return Vec::new();
        }
        let query = data_loss_errors_query();
        let query: Vec<&str> = query.iter().map(String::as_str).collect();
        read_events(
            self.runner
                .run("wevtutil.exe", &query, Duration::from_secs(15))
                .await,
        )
        .unwrap_or_default()
    }

    /// Whether the system drive's dirty bit is set, and what said so; `None`
    /// when neither WMI nor fsutil would tell.
    ///
    /// WMI first: `DirtyBitSet` is a boolean, the same on every Windows.
    /// fsutil answers in a sentence in the display language, which only the
    /// English and German wordings below can read; it stays as the fallback
    /// for a machine whose WMI does not answer.
    async fn dirty_bit(&self, dbg: &DebugTrace) -> Option<(bool, String)> {
        let wmi_verdict = dbg
            .run_powershell(
                &self.runner,
                &dirty_bit_script(&self.system_drive),
                Duration::from_secs(10),
            )
            .await
            .ok()
            .filter(|out| out.success)
            .and_then(|out| parse_dirty_bit_set(&out.stdout));
        match wmi_verdict {
            Some(dirty) => Some((
                dirty,
                format!(
                    "Win32_Volume {} DirtyBitSet = {}",
                    self.system_drive,
                    if dirty { "True" } else { "False" }
                ),
            )),
            None => match dbg
                .run(
                    &self.runner,
                    "fsutil.exe",
                    &["dirty", "query", &self.system_drive],
                    Duration::from_secs(6),
                )
                .await
            {
                Ok(out) if out.success => Some((volume_is_dirty(&out.stdout), out.stdout)),
                _ => None,
            },
        }
    }

    async fn system_drive_space(&self, _dbg: &DebugTrace) -> Result<SystemDriveSpace, String> {
        let out = self
            .runner
            .query_powershell(
                &system_drive_space_script(&self.system_drive),
                Duration::from_secs(15),
            )
            .await?;
        if !out.success {
            return Err(format!(
                "Win32_LogicalDisk failed (exit code {:?}): {}",
                out.exit_code,
                out.stderr.lines().next().unwrap_or("").trim()
            ));
        }
        parse_system_drive_space(&out.stdout)
            .ok_or_else(|| "Win32_LogicalDisk returned no drive space data".to_string())
    }

    async fn partition_layout(&self, _dbg: &DebugTrace) -> Result<PartitionLayout, String> {
        let out = self
            .runner
            .query_powershell(SPECIAL_PARTITIONS_SCRIPT, Duration::from_secs(20))
            .await?;
        if !out.success {
            return Err(format!(
                "MSFT_Partition / Win32_Volume query failed (exit code {:?}): {}",
                out.exit_code,
                out.stderr.lines().next().unwrap_or("").trim()
            ));
        }
        Ok(parse_partition_layout(&out.stdout))
    }

    async fn disk_media(&self, _dbg: &DebugTrace) -> Result<Vec<DiskMedia>, String> {
        let out = self
            .runner
            .query_powershell(DISK_MEDIA_SCRIPT, Duration::from_secs(20))
            .await?;
        if !out.success {
            return Err(format!(
                "MSFT_PhysicalDisk failed (exit code {:?}): {}",
                out.exit_code,
                out.stderr.lines().next().unwrap_or("").trim()
            ));
        }
        Ok(parse_disk_media(&out.stdout))
    }

    /// Whether NTFS TRIM (`DisableDeleteNotify`) is disabled (`1`) or enabled
    /// (`0`), and what said so. `None` when neither `fsutil` nor the registry
    /// returned a parseable verdict.
    async fn ntfs_trim_disabled(&self, dbg: &DebugTrace) -> Option<(bool, String)> {
        let fsutil = dbg
            .run(
                &self.runner,
                "fsutil.exe",
                &["behavior", "query", "DisableDeleteNotify"],
                Duration::from_secs(6),
            )
            .await
            .ok()
            .filter(|out| out.success)
            .and_then(|out| parse_fsutil_trim_disabled(&out.stdout));
        if let Some(disabled) = fsutil {
            return Some((
                disabled,
                format!("fsutil NTFS DisableDeleteNotify = {}", u8::from(disabled)),
            ));
        }
        let reg = dbg
            .run_powershell(&self.runner, TRIM_REGISTRY_SCRIPT, Duration::from_secs(10))
            .await
            .ok()
            .filter(|out| out.success)
            .and_then(|out| parse_registry_trim_disabled(&out.stdout));
        reg.map(|disabled| {
            (
                disabled,
                format!(
                    r"HKLM\SYSTEM\CurrentControlSet\Control\FileSystem\NtfsDisableDeleteNotify = {}",
                    u8::from(disabled)
                ),
            )
        })
    }
}

/// Asks WMI for the free and total bytes of `drive` (e.g. `C:`), independent
/// of where the pagefile lives.
fn system_drive_space_script(drive: &str) -> String {
    format!(
        "Get-CimInstance -ClassName Win32_LogicalDisk -Filter \"DeviceID='{drive}'\" -ErrorAction Stop | ForEach-Object {{ '{{0}}|{{1}}|{{2}}' -f $_.DeviceID, $_.FreeSpace, $_.Size }}"
    )
}

/// Free and total space reported for the Windows system drive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemDriveSpace {
    pub drive: String,
    pub free_bytes: u64,
    pub total_bytes: u64,
}

/// Parses `C:|free_bytes|total_bytes` from [`system_drive_space_script`].
pub fn parse_system_drive_space(output: &str) -> Option<SystemDriveSpace> {
    output.lines().find_map(|line| {
        let mut fields = line.trim().splitn(3, '|').map(str::trim);
        let drive = drive_of(fields.next()?)?;
        let free_bytes = fields.next()?.parse::<u64>().ok()?;
        let total_bytes = fields.next()?.parse::<u64>().ok().filter(|&s| s > 0)?;
        Some(SystemDriveSpace {
            drive,
            free_bytes,
            total_bytes,
        })
    })
}

/// Advice-only finding when `%SystemDrive%` is low (< 10 GB) or critically low
/// (< 3 GB) on free space.
pub fn system_drive_space_finding(module_id: &str, space: &SystemDriveSpace) -> Option<Issue> {
    if space.free_bytes >= SYSTEM_DRIVE_WARNING_FREE_BYTES {
        return None;
    }
    let critical = space.free_bytes < SYSTEM_DRIVE_CRITICAL_FREE_BYTES;
    let severity = if critical {
        Severity::Critical
    } else {
        Severity::Warning
    };
    let free = format_bytes(space.free_bytes);
    let total = format_bytes(space.total_bytes);
    let free_pct = (space.free_bytes as f64 / space.total_bytes as f64) * 100.0;
    let title = if critical {
        format!(
            "System drive {} is critically low on free space ({free} free)",
            space.drive
        )
    } else {
        format!(
            "System drive {} is low on free space ({free} free)",
            space.drive
        )
    };
    Some(
        Issue::new(
            "storage_system_drive_low_space",
            module_id,
            title,
            "Storage & File System",
            severity,
            RiskScore::Low,
            format!(
                "Windows needs free space on {} for updates, servicing, crash dumps, and temporary files. Running out of space causes failed Windows Updates, slowdowns, and application errors. You can reclaim space safely with WinMedic's cleanup repairs (temporary files, Windows Update cache, Recycle Bin, and Component Store cleanup).",
                space.drive
            ),
            format!(
                "Drive: {}\nFree space: {free} ({free_pct:.1}%)\nTotal size: {total}\nThresholds: warning < {}, critical < {}",
                space.drive,
                format_bytes(SYSTEM_DRIVE_WARNING_FREE_BYTES),
                format_bytes(SYSTEM_DRIVE_CRITICAL_FREE_BYTES),
            ),
            "Free up space on the system drive using WinMedic's cleanup repairs or by removing large unused files",
            vec![
                "Run WinMedic's cleanup repairs (Temporary Files, Windows Update Cache, Recycle Bin, Component Store Cleanup)".to_string(),
                "Move large personal files (videos, games, archives) to another drive or external storage".to_string(),
                "Open Settings -> System -> Storage to identify the largest folders".to_string(),
            ],
        )
        .with_advice_only(),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpecialPartitionKind {
    Esp,
    WinRe,
}

/// Partition table style reported by `MSFT_Disk.PartitionStyle`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskPartitionStyle {
    Mbr,
    Gpt,
    Unknown(u32),
}

/// One disk record (`DISK|disk_number|partition_style|disk_size`) from
/// [`SPECIAL_PARTITIONS_SCRIPT`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskLayoutDisk {
    pub disk_number: u32,
    pub partition_style: DiskPartitionStyle,
    pub size_bytes: u64,
}

/// One partition record (`PART|...`) from [`SPECIAL_PARTITIONS_SCRIPT`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskPartitionEntry {
    pub disk_number: u32,
    pub partition_number: u32,
    pub offset_bytes: u64,
    pub size_bytes: u64,
    pub drive_letter: Option<char>,
    pub gpt_type: Option<String>,
    pub free_bytes: Option<u64>,
    pub volume_bytes: Option<u64>,
    pub max_shrink_bytes: Option<u64>,
}

/// One GPT ESP or WinRE recovery partition from [`SPECIAL_PARTITIONS_SCRIPT`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecialPartition {
    pub disk_number: u32,
    pub partition_number: u32,
    pub kind: SpecialPartitionKind,
    pub partition_bytes: u64,
    pub free_bytes: Option<u64>,
    pub volume_bytes: Option<u64>,
}

/// Full disk and partition layout parsed from [`SPECIAL_PARTITIONS_SCRIPT`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PartitionLayout {
    pub disks: Vec<DiskLayoutDisk>,
    pub partitions: Vec<DiskPartitionEntry>,
    pub special: Vec<SpecialPartition>,
}

fn special_kind_from_gpt_type(gpt_type: &str) -> Option<SpecialPartitionKind> {
    if gpt_type.eq_ignore_ascii_case(ESP_GPT_TYPE) {
        Some(SpecialPartitionKind::Esp)
    } else if gpt_type.eq_ignore_ascii_case(WINRE_GPT_TYPE) {
        Some(SpecialPartitionKind::WinRe)
    } else {
        None
    }
}

fn parse_opt_u64(field: Option<&str>) -> Option<u64> {
    field
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<u64>().ok())
}

/// Parses both the current tagged output (`DISK|...` and `PART|...`) of
/// [`SPECIAL_PARTITIONS_SCRIPT`] and the legacy 6-field special-partition lines
/// (`disk|partition|gpt_type|partition_size|free_bytes|volume_capacity`).
pub fn parse_partition_layout(output: &str) -> PartitionLayout {
    let mut layout = PartitionLayout::default();

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("DISK|") {
            let mut fields = rest.splitn(3, '|').map(str::trim);
            let (Some(disk_s), Some(style_s), Some(size_s)) =
                (fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            let (Ok(disk_number), Ok(style_num), Ok(size_bytes)) = (
                disk_s.parse::<u32>(),
                style_s.parse::<u32>(),
                size_s.parse::<u64>(),
            ) else {
                continue;
            };
            let partition_style = match style_num {
                1 => DiskPartitionStyle::Mbr,
                2 => DiskPartitionStyle::Gpt,
                other => DiskPartitionStyle::Unknown(other),
            };
            layout.disks.push(DiskLayoutDisk {
                disk_number,
                partition_style,
                size_bytes,
            });
            continue;
        }

        if let Some(rest) = line.strip_prefix("PART|") {
            let mut fields = rest.splitn(9, '|').map(str::trim);
            let (Some(disk_s), Some(part_s), Some(offset_s), Some(size_s)) =
                (fields.next(), fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            let (Ok(disk_number), Ok(partition_number), Ok(offset_bytes), Ok(size_bytes)) = (
                disk_s.parse::<u32>(),
                part_s.parse::<u32>(),
                offset_s.parse::<u64>(),
                size_s.parse::<u64>(),
            ) else {
                continue;
            };
            let drive_letter = fields
                .next()
                .and_then(|s| s.chars().next())
                .filter(|c| c.is_ascii_alphabetic())
                .map(|c| c.to_ascii_uppercase());
            let gpt_type = fields
                .next()
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);
            let free_bytes = parse_opt_u64(fields.next());
            let volume_bytes = parse_opt_u64(fields.next());
            let max_shrink_bytes = parse_opt_u64(fields.next());

            if let Some(kind) = gpt_type.as_deref().and_then(special_kind_from_gpt_type) {
                layout.special.push(SpecialPartition {
                    disk_number,
                    partition_number,
                    kind,
                    partition_bytes: size_bytes,
                    free_bytes,
                    volume_bytes,
                });
            }

            layout.partitions.push(DiskPartitionEntry {
                disk_number,
                partition_number,
                offset_bytes,
                size_bytes,
                drive_letter,
                gpt_type,
                free_bytes,
                volume_bytes,
                max_shrink_bytes,
            });
            continue;
        }

        // Legacy 6-field special-partition format:
        // `disk|partition|gpt_type|partition_size|free_bytes|volume_capacity`
        let mut fields = line.splitn(6, '|').map(str::trim);
        let Some(disk_number) = fields.next().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let Some(partition_number) = fields.next().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let Some(kind) = fields.next().and_then(special_kind_from_gpt_type) else {
            continue;
        };
        let Some(partition_bytes) = fields.next().and_then(|s| s.parse::<u64>().ok()) else {
            continue;
        };
        let free_bytes = parse_opt_u64(fields.next());
        let volume_bytes = parse_opt_u64(fields.next());
        layout.special.push(SpecialPartition {
            disk_number,
            partition_number,
            kind,
            partition_bytes,
            free_bytes,
            volume_bytes,
        });
    }

    layout
}

/// Parses ESP and WinRE partitions from [`SPECIAL_PARTITIONS_SCRIPT`] output.
pub fn parse_special_partitions(output: &str) -> Vec<SpecialPartition> {
    parse_partition_layout(output).special
}

/// Recommended target size in MiB for a resized WinRE partition: current used
/// size (or current partition size when free space is unknown) plus 512 MiB of
/// headroom, rounded up to a 512 MiB multiple (minimum 1024 MiB) and always at
/// least 256 MiB larger than the existing partition.
fn recommended_winre_target_mb(winre: &SpecialPartition) -> u64 {
    const MIB: u64 = 1024 * 1024;
    let current_mb = winre.partition_bytes / MIB;
    let total_bytes = winre.volume_bytes.unwrap_or(winre.partition_bytes);
    let desired_bytes = match winre.free_bytes {
        Some(free) => total_bytes
            .saturating_sub(free)
            .saturating_add(WINRE_RECOMMENDED_FREE_BYTES),
        None => winre
            .partition_bytes
            .saturating_add(WINRE_RECOMMENDED_FREE_BYTES),
    };
    let desired_mb = desired_bytes.div_ceil(MIB);
    let min_mb = desired_mb.max(current_mb.saturating_add(256)).max(1024);
    min_mb.div_ceil(512) * 512
}

struct WinReTailoredGuidance {
    layout_details: String,
    recommended_fix: String,
    fix_steps: Vec<String>,
}

fn system_drive_letter(system_drive: &str) -> Option<char> {
    system_drive
        .trim()
        .chars()
        .next()
        .filter(|c| c.is_ascii_alphabetic())
        .map(|c| c.to_ascii_uppercase())
}

fn is_mounted_shrinkable(part: &DiskPartitionEntry) -> bool {
    part.drive_letter.is_some()
        && part
            .gpt_type
            .as_deref()
            .and_then(special_kind_from_gpt_type)
            .is_none()
}

fn format_partition_label(part: &DiskPartitionEntry) -> String {
    match part.drive_letter {
        Some(letter) => format!("Partition {} ({letter}:)", part.partition_number),
        None => format!("Partition {}", part.partition_number),
    }
}

/// Builds layout-specific, copy-ready WinRE resize guidance when full disk and
/// partition topology is available for a single low-space GPT WinRE partition.
fn tailored_winre_guidance(
    winre: &SpecialPartition,
    layout: &PartitionLayout,
    system_drive: &str,
) -> Option<WinReTailoredGuidance> {
    const MIB: u64 = 1024 * 1024;

    let disk = layout
        .disks
        .iter()
        .find(|d| d.disk_number == winre.disk_number);
    if let Some(d) = disk
        && d.partition_style != DiskPartitionStyle::Gpt
    {
        return None;
    }

    let mut disk_parts: Vec<&DiskPartitionEntry> = layout
        .partitions
        .iter()
        .filter(|p| p.disk_number == winre.disk_number)
        .collect();
    if disk_parts.is_empty() {
        return None;
    }
    disk_parts.sort_by_key(|p| p.offset_bytes);

    let winre_idx = disk_parts
        .iter()
        .position(|p| p.partition_number == winre.partition_number)?;
    let winre_entry = disk_parts[winre_idx];
    let d = winre.disk_number;
    let p = winre.partition_number;

    let target_mb = recommended_winre_target_mb(winre);
    let current_mb = winre.partition_bytes / MIB;
    let extra_needed_mb = target_mb.saturating_sub(current_mb).max(250);

    let winre_end = winre_entry
        .offset_bytes
        .saturating_add(winre_entry.size_bytes);
    let is_last_partition = winre_idx + 1 == disk_parts.len();
    let unalloc_after_bytes = if let Some(next_part) = disk_parts.get(winre_idx + 1) {
        next_part.offset_bytes.saturating_sub(winre_end)
    } else if let Some(disk_info) = disk {
        disk_info
            .size_bytes
            .saturating_sub(winre_end)
            .saturating_sub(GPT_TRAILING_OVERHEAD_BYTES)
    } else {
        0
    };
    let unalloc_after_mb = unalloc_after_bytes / MIB;

    let prev = winre_idx
        .checked_sub(1)
        .and_then(|i| disk_parts.get(i))
        .copied();
    let gap_before_bytes = prev
        .map(|pr| {
            let prev_end = pr.offset_bytes.saturating_add(pr.size_bytes);
            winre_entry.offset_bytes.saturating_sub(prev_end)
        })
        .unwrap_or(0);
    let contiguous_prev_shrinkable =
        prev.filter(|pr| gap_before_bytes <= CONTIGUOUS_GAP_MAX_BYTES && is_mounted_shrinkable(pr));

    let os_letter = system_drive_letter(system_drive);
    let backup_step =
        "Back up important data (and save your BitLocker recovery key if enabled) before modifying disk partitions"
            .to_string();
    let disable_step = format!(
        "Open an elevated Command Prompt, run 'reagentc /info' to confirm WinRE points to harddisk{d}\\partition{p}, then run 'reagentc /disable' and verify C:\\Windows\\System32\\Recovery\\winre.wim exists before deleting the partition"
    );
    let enable_step = format!(
        "Run 'reagentc /enable' and 'reagentc /info' to verify WinRE is enabled on harddisk{d}\\partition{p}, then retry Windows Update"
    );

    // Case 1: Enough unallocated space already sits immediately after WinRE.
    if unalloc_after_mb >= extra_needed_mb {
        let unalloc_str = format_bytes(unalloc_after_bytes);
        let mut layout_details = format!(
            "Layout: Disk {d} (GPT) already has {unalloc_str} of unallocated space directly after Partition {p} — enough to recreate Partition {p} at {target_mb} MB without shrinking the OS partition."
        );
        if is_last_partition && unalloc_after_bytes >= OVER_PROVISIONING_HINT_BYTES {
            layout_details.push_str(
                "\nNote: Large unallocated space at the end of an SSD is often intentional over-provisioning (for example Samsung Magician).",
            );
        }

        let mut fix_steps = vec![backup_step, disable_step];
        if unalloc_after_mb > extra_needed_mb.saturating_add(256) {
            let keep_unalloc_hint = match contiguous_prev_shrinkable {
                Some(pr) => format!(
                    " To leave that unallocated space untouched, shrink {} by {extra_needed_mb} MB before deleting Partition {p}.",
                    format_partition_label(pr)
                ),
                None => String::new(),
            };
            fix_steps.push(format!(
                "Important: keep 'size={target_mb}' in diskpart — omitting 'size=' would consume all {unalloc_str} of unallocated space after Partition {p}.{keep_unalloc_hint}"
            ));
        }
        fix_steps.push(format!(
            "Run 'diskpart', then: select disk {d} -> select partition {p} -> delete partition override -> create partition primary size={target_mb} id={WINRE_GPT_TYPE_DISKPART} -> gpt attributes=0x8000000000000001 -> format quick fs=ntfs label=\"Windows RE tools\" -> exit"
        ));
        fix_steps.push(enable_step);

        return Some(WinReTailoredGuidance {
            layout_details,
            recommended_fix: format!(
                "Recreate Disk {d} Partition {p} at {target_mb} MB using existing unallocated space after it (with explicit size={target_mb}), then retry Windows Update"
            ),
            fix_steps,
        });
    }

    // Case 2: Standard GPT layout — mounted Windows partition sits directly
    // before WinRE.
    if let Some(pr) = contiguous_prev_shrinkable {
        let prev_label = format_partition_label(pr);
        let shrink_mb = extra_needed_mb;

        if let Some(max_shrink) = pr.max_shrink_bytes
            && max_shrink < shrink_mb.saturating_mul(MIB)
        {
            let max_shrink_str = format_bytes(max_shrink);
            let layout_details = format!(
                "Layout: Disk {d} (GPT), Partition {p} immediately follows {prev_label} (recommended target WinRE size: {target_mb} MB, shrink needed: {shrink_mb} MB).\nShrink check: {prev_label} currently allows shrinking by only {max_shrink_str} — usually because unmovable files (pagefile.sys, hiberfil.sys, or System Restore shadow copies) sit near the end of the volume or free space is low."
            );
            return Some(WinReTailoredGuidance {
                layout_details,
                recommended_fix: format!(
                    "Free shrinkable space at the end of Disk {d} {prev_label}, then resize WinRE Partition {p} to {target_mb} MB"
                ),
                fix_steps: vec![
                    backup_step,
                    format!(
                        "{prev_label} currently reports only {max_shrink_str} shrinkable ({shrink_mb} MB needed): free disk space and, if needed, temporarily disable hibernation ('powercfg /h off') or clear old shadow copies so Windows can shrink {prev_label}"
                    ),
                    format!(
                        "Once {prev_label} can shrink by at least {shrink_mb} MB, run Microsoft's WinRE resize steps (reagentc /disable, verify C:\\Windows\\System32\\Recovery\\winre.wim, shrink Partition {} by {shrink_mb} MB, recreate Partition {p} with size={target_mb}, then reagentc /enable)",
                        pr.partition_number
                    ),
                    "If Windows still cannot shrink the partition online, resize the partitions with a trusted offline partition tool after a full backup".to_string(),
                ],
            });
        }

        let mut layout_details = format!(
            "Layout: Disk {d} (GPT), Partition {p} immediately follows {prev_label}. Recommended target WinRE size: {target_mb} MB (shrink Partition {} by {shrink_mb} MB).",
            pr.partition_number
        );
        if let Some(max_shrink) = pr.max_shrink_bytes {
            layout_details.push_str(&format!(
                "\nShrink check: {prev_label} can currently be shrunk by up to {}.",
                format_bytes(max_shrink)
            ));
        }

        return Some(WinReTailoredGuidance {
            layout_details,
            recommended_fix: format!(
                "Shrink Disk {d} {prev_label} by {shrink_mb} MB and recreate WinRE Partition {p} at {target_mb} MB, then retry Windows Update"
            ),
            fix_steps: vec![
                backup_step,
                disable_step,
                format!(
                    "Run 'diskpart', then: select disk {d} -> select partition {} -> shrink desired={shrink_mb} minimum={shrink_mb} -> select partition {p} -> delete partition override -> create partition primary size={target_mb} id={WINRE_GPT_TYPE_DISKPART} -> gpt attributes=0x8000000000000001 -> format quick fs=ntfs label=\"Windows RE tools\" -> exit",
                    pr.partition_number
                ),
                enable_step,
            ],
        });
    }

    // Case 3: Non-standard layout — WinRE is not immediately after a shrinkable
    // Windows partition (for example, it sits before C:, after MSR/ESP, after a
    // non-Windows partition, or behind a large gap).
    let os_after = os_letter.and_then(|letter| {
        disk_parts[winre_idx + 1..]
            .iter()
            .find(|part| part.drive_letter == Some(letter))
            .copied()
    });
    let reason = if let Some(os_part) = os_after {
        format!(
            "WinRE Partition {p} sits before OS {} on Disk {d}, not after it",
            format_partition_label(os_part)
        )
    } else if let Some(pr) = prev {
        if gap_before_bytes > CONTIGUOUS_GAP_MAX_BYTES {
            format!(
                "{} of unallocated space sits between {} and WinRE Partition {p} on Disk {d}",
                format_bytes(gap_before_bytes),
                format_partition_label(pr)
            )
        } else {
            format!(
                "{} immediately before WinRE Partition {p} on Disk {d} is not a mounted Windows volume",
                format_partition_label(pr)
            )
        }
    } else {
        format!(
            "WinRE Partition {p} is the first partition on Disk {d}, so there is no preceding OS partition to shrink"
        )
    };

    Some(WinReTailoredGuidance {
        layout_details: format!(
            "Layout: {reason}. Microsoft's standard diskpart shrink-and-recreate procedure (KB5028997) does not apply directly here. Recommended target WinRE size: {target_mb} MB."
        ),
        recommended_fix: format!(
            "Back up data and expand or relocate Disk {d} WinRE Partition {p} to at least {target_mb} MB with a partition tool"
        ),
        fix_steps: vec![
            backup_step,
            format!("Do not run Microsoft's standard KB5028997 shrink steps blindly: {reason}"),
            format!(
                "After a full backup, use a trusted partition tool to expand Partition {p} to at least {target_mb} MB, or create a new {target_mb} MB GPT recovery partition at the end of Disk {d} and re-register WinRE with 'reagentc /disable' and 'reagentc /enable'"
            ),
            "Retry Windows Update after confirming at least 250 MB free on the recovery partition"
                .to_string(),
        ],
    })
}

/// Advice-only findings for full EFI System Partitions (< 15 MB free) and
/// full or undersized WinRE recovery partitions (< 250 MB free).
pub fn special_partition_findings(module_id: &str, partitions: &[SpecialPartition]) -> Vec<Issue> {
    let layout = PartitionLayout {
        special: partitions.to_vec(),
        ..Default::default()
    };
    special_partition_findings_with_layout(module_id, &layout, "C:")
}

/// Layout-aware variant of [`special_partition_findings`] that generates
/// disk- and partition-specific WinRE resize guidance when full partition
/// topology is available.
pub fn special_partition_findings_with_layout(
    module_id: &str,
    layout: &PartitionLayout,
    system_drive: &str,
) -> Vec<Issue> {
    let partitions = &layout.special;
    let mut issues = Vec::new();

    let low_esp: Vec<(&SpecialPartition, u64)> = partitions
        .iter()
        .filter(|p| p.kind == SpecialPartitionKind::Esp)
        .filter_map(|p| {
            p.free_bytes
                .filter(|&f| f < ESP_WARNING_FREE_BYTES)
                .map(|f| (p, f))
        })
        .collect();
    if let Some(min_free) = low_esp.iter().map(|(_, f)| *f).min() {
        let severity = if min_free < ESP_CRITICAL_FREE_BYTES {
            Severity::Critical
        } else {
            Severity::Warning
        };
        let details = low_esp
            .iter()
            .map(|(p, free)| {
                let total = p.volume_bytes.unwrap_or(p.partition_bytes);
                format!(
                    "Disk {} Partition {} (ESP {}): {} free of {}",
                    p.disk_number,
                    p.partition_number,
                    ESP_GPT_TYPE,
                    format_bytes(*free),
                    format_bytes(total),
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        issues.push(
            Issue::new(
                "storage_esp_low_space",
                module_id,
                format!(
                    "EFI System Partition is low on free space ({} free)",
                    format_bytes(min_free)
                ),
                "Storage & File System",
                severity,
                RiskScore::Low,
                "The UEFI EFI System Partition (ESP) stores Windows boot files and firmware updates. When less than 15 MB remains free, Windows boot updates, Secure Boot updates, and feature upgrades can fail (for example with error 0xc1900104 or \"We couldn't update the system reserved partition\").",
                format!(
                    "{details}\nThreshold: warning < {}, critical < {}",
                    format_bytes(ESP_WARNING_FREE_BYTES),
                    format_bytes(ESP_CRITICAL_FREE_BYTES),
                ),
                "Free unused firmware or third-party boot files from the EFI System Partition, or back up and resize it",
                vec![
                    "Back up important data before making any changes to boot partitions".to_string(),
                    "Inspect the EFI System Partition (mountvol S: /S) for leftover OEM BIOS capsules or unused OS bootloaders; do not delete \\EFI\\Microsoft\\Boot".to_string(),
                    "If the partition is genuinely too small, resize it with a trusted partition tool after a full backup".to_string(),
                ],
            )
            .with_advice_only(),
        );
    }

    let low_winre: Vec<&SpecialPartition> = partitions
        .iter()
        .filter(|p| p.kind == SpecialPartitionKind::WinRe)
        .filter(|p| match p.free_bytes {
            Some(free) => free < WINRE_MIN_FREE_BYTES,
            None => p.partition_bytes > 0 && p.partition_bytes < WINRE_MIN_FREE_BYTES,
        })
        .collect();
    if !low_winre.is_empty() {
        let min_free = low_winre.iter().filter_map(|p| p.free_bytes).min();
        let title = match min_free {
            Some(free) => format!(
                "WinRE recovery partition has less than 250 MB free ({} free)",
                format_bytes(free)
            ),
            None => {
                let min_size = low_winre
                    .iter()
                    .map(|p| p.partition_bytes)
                    .min()
                    .unwrap_or(0);
                format!(
                    "WinRE recovery partition is smaller than 250 MB ({})",
                    format_bytes(min_size)
                )
            }
        };
        let details = low_winre
            .iter()
            .map(|p| {
                let total = p.volume_bytes.unwrap_or(p.partition_bytes);
                match p.free_bytes {
                    Some(free) => format!(
                        "Disk {} Partition {} (WinRE {}): {} free of {}",
                        p.disk_number,
                        p.partition_number,
                        WINRE_GPT_TYPE,
                        format_bytes(free),
                        format_bytes(total),
                    ),
                    None => format!(
                        "Disk {} Partition {} (WinRE {}): partition size {} (volume free space unavailable)",
                        p.disk_number,
                        p.partition_number,
                        WINRE_GPT_TYPE,
                        format_bytes(total),
                    ),
                }
            })
            .collect::<Vec<_>>()
            .join("\n");

        let tailored = if low_winre.len() == 1 {
            tailored_winre_guidance(low_winre[0], layout, system_drive)
        } else {
            None
        };

        let (technical_details, recommended_fix, fix_steps) = match tailored {
            Some(g) => (
                format!(
                    "{details}\nMinimum required free space: {}\n{}",
                    format_bytes(WINRE_MIN_FREE_BYTES),
                    g.layout_details,
                ),
                g.recommended_fix,
                g.fix_steps,
            ),
            None => (
                format!(
                    "{details}\nMinimum required free space: {}",
                    format_bytes(WINRE_MIN_FREE_BYTES),
                ),
                "Expand the WinRE recovery partition so at least 250 MB is free, then retry Windows Update"
                    .to_string(),
                vec![
                    "Back up important data before modifying disk partitions".to_string(),
                    "Follow Microsoft's WinRE resize procedure (reagentc /disable, shrink the OS partition by at least 250 MB, recreate the recovery partition, then reagentc /enable)".to_string(),
                    "Retry Windows Update after confirming at least 250 MB free on the recovery partition".to_string(),
                ],
            ),
        };

        issues.push(
            Issue::new(
                "storage_winre_low_space",
                module_id,
                title,
                "Storage & File System",
                Severity::Warning,
                RiskScore::Low,
                "Microsoft requires at least 250 MB of free space in the Windows Recovery Environment (WinRE) partition to install WinRE security updates and Windows upgrades. An undersized or full recovery partition is a classic cause of Windows Update errors 0x80070643, 0xc1900104, and 0x800f0922.",
                technical_details,
                recommended_fix,
                fix_steps,
            )
            .with_advice_only(),
        );
    }

    issues
}

/// Media and bus classification of a physical disk from [`DISK_MEDIA_SCRIPT`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskMedia {
    pub media_type: String,
    pub bus_type: String,
    pub name: String,
}

impl DiskMedia {
    /// Whether CIM reports this disk as solid-state (`MediaType` 4=SSD, 5=SCM,
    /// or `BusType` 17=NVMe). HDD (`3`) and unspecified non-NVMe disks return
    /// `false` so HDD-only systems never trigger SSD TRIM warnings.
    pub fn is_ssd(&self) -> bool {
        let media = self.media_type.trim();
        let bus = self.bus_type.trim();
        matches!(media, "4" | "5")
            || media.eq_ignore_ascii_case("SSD")
            || media.eq_ignore_ascii_case("SCM")
            || media.eq_ignore_ascii_case("Solid State")
            || bus == "17"
            || bus.eq_ignore_ascii_case("NVMe")
    }
}

/// Parses `media_type|bus_type|friendly_name` lines from [`DISK_MEDIA_SCRIPT`].
pub fn parse_disk_media(output: &str) -> Vec<DiskMedia> {
    output
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                return None;
            }
            let mut fields = trimmed.splitn(3, '|').map(str::trim);
            Some(DiskMedia {
                media_type: fields.next()?.to_string(),
                bus_type: fields.next()?.to_string(),
                name: fields.next()?.to_string(),
            })
        })
        .collect()
}

/// Parses `fsutil behavior query DisableDeleteNotify` language-independently.
///
/// Modern Windows prints both `NTFS DisableDeleteNotify = <0|1> (...)` and
/// `ReFS DisableDeleteNotify = <0|1> (...)` with localized parenthetical text;
/// older builds print `DisableDeleteNotify = <0|1>`. Only the NTFS numeric
/// value is read; `ReFS` lines and localized comments are ignored.
pub fn parse_fsutil_trim_disabled(output: &str) -> Option<bool> {
    let parse_value = |rhs: &str| -> Option<bool> {
        let token = rhs.split_whitespace().next()?;
        match token.parse::<u32>().ok()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    };

    let mut generic = None;
    for line in output.lines() {
        let Some((lhs, rhs)) = line.trim().split_once('=') else {
            continue;
        };
        let lhs_lower = lhs.trim().to_ascii_lowercase();
        if !lhs_lower.contains("disabledeletenotify") {
            continue;
        }
        if lhs_lower.starts_with("ntfs") {
            return parse_value(rhs);
        }
        if lhs_lower == "disabledeletenotify" && generic.is_none() {
            generic = parse_value(rhs);
        }
    }
    generic
}

/// Parses the integer printed by [`TRIM_REGISTRY_SCRIPT`] (`0` = enabled,
/// `1` = disabled).
pub fn parse_registry_trim_disabled(output: &str) -> Option<bool> {
    let token = output
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())?;
    match token.parse::<u32>().ok()? {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

fn ssd_trim_disabled_finding(module_id: &str, ssds: &[&DiskMedia], evidence: &str) -> Issue {
    let drives = ssds
        .iter()
        .map(|d| {
            if d.name.is_empty() {
                "SSD".to_string()
            } else {
                d.name.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(", ");
    Issue::new(
        "storage_ssd_trim_disabled",
        module_id,
        "SSD TRIM is disabled for NTFS (DisableDeleteNotify = 1)",
        "Storage & File System",
        Severity::Warning,
        RiskScore::Low,
        "Windows has NTFS TRIM (DisableDeleteNotify) turned off even though this PC has an SSD. Without TRIM, the SSD cannot reclaim deleted blocks in advance, which slows writes over time and increases flash wear.",
        format!("Detected SSD(s): {drives}\nState: {evidence}"),
        "Re-enable NTFS TRIM with 'fsutil behavior set DisableDeleteNotify 0'",
        vec![
            "Run 'fsutil behavior set DisableDeleteNotify 0'".to_string(),
            "Verify that NTFS DisableDeleteNotify reads back as 0 (TRIM enabled)".to_string(),
        ],
    )
    .with_benefit(RepairBenefit::Disk)
    .with_pace(RepairPace::Quick)
}

/// Asks WMI for the dirty bit of `drive`, a letter and a colon. Prints `True`
/// or `False`, or nothing when WMI does not know — which it does not without
/// elevation.
fn dirty_bit_script(drive: &str) -> String {
    format!(
        "Get-CimInstance -ClassName Win32_Volume -Filter \"DriveLetter='{drive}'\" | ForEach-Object {{ $_.DirtyBitSet }}"
    )
}

/// The drive Windows is on, `C:` on nearly every PC, from the Windows
/// folder as Windows reports it. The dirty-bit check, its `fsutil` fallback
/// and `chkdsk` all named `C:`: where Windows is on another letter its
/// volume was never checked, and a `C:` that exists was reported as the
/// system drive (#278).
pub fn system_drive() -> String {
    crate::utils::cmd::windows_dir()
        .and_then(|dir| drive_of(&dir.to_string_lossy()))
        .unwrap_or_else(|| "C:".to_string())
}

/// `D:` for `D:\Windows`; `None` for a path that starts with no drive letter.
fn drive_of(path: &str) -> Option<String> {
    let mut chars = path.chars();
    let letter = chars.next().filter(char::is_ascii_alphabetic)?;
    (chars.next() == Some(':')).then(|| format!("{}:", letter.to_ascii_uppercase()))
}

/// The verdict in [`dirty_bit_script`]'s output, if it gave one.
pub fn parse_dirty_bit_set(output: &str) -> Option<bool> {
    match output.trim() {
        "True" => Some(true),
        "False" => Some(false),
        _ => None,
    }
}

/// Decide whether `fsutil dirty query` reported a volume as dirty.
///
/// The catch is negation. A clean volume answers `Volume - C: is NOT Dirty`, and
/// in German `Volume - C: ist NICHT fehlerhaft.` — both contain the very word
/// that marks a *dirty* volume. Matching the keyword alone therefore reports
/// every healthy disk as damaged, which then schedules a chkdsk run that was
/// never needed.
///
/// So the negation decides: a line carrying the keyword counts as dirty only
/// when no negation precedes it.
///
/// Only the verdict line is considered — every localisation of it names the
/// volume (`Volume - C: ...`), while usage text and error messages do not. A
/// locale that words it differently therefore yields a missed dirty bit rather
/// than a healthy disk sent to chkdsk, which is the safer way to be wrong.
pub fn volume_is_dirty(output: &str) -> bool {
    const DIRTY_WORDS: [&str; 4] = ["dirty", "fehlerhaft", "beschädigt", "beschaedigt"];
    const NEGATIONS: [&str; 3] = ["not", "nicht", "kein"];

    output.to_lowercase().lines().any(|line| {
        let Some(keyword_at) = DIRTY_WORDS.iter().filter_map(|w| line.find(w)).min() else {
            return false;
        };
        // Everything that decides the verdict stands in front of the keyword:
        // the volume being named (`Volume - C: is ...`), and the negation if
        // there is one. Reading only that part keeps `Usage: fsutil dirty ...
        // <volume path>` out, and stops a stray "not" further along the line
        // from flipping a genuinely dirty verdict.
        let before = &line[..keyword_at];
        let words: Vec<&str> = before.split(|c: char| !c.is_alphanumeric()).collect();
        words.contains(&"volume") && !words.iter().any(|w| NEGATIONS.contains(w))
    })
}

/// Where `chkdsk.exe` is expected to live, in resolution order.
///
/// Logged before the call so a spawn failure can be told apart from a missing
/// image without a second run.
fn chkdsk_candidates() -> Vec<PathBuf> {
    let sys_root = crate::utils::cmd::windows_root();
    vec![
        sys_root.join("System32").join("chkdsk.exe"),
        sys_root.join("SysWOW64").join("chkdsk.exe"),
    ]
}

/// Translate a chkdsk exit code into the sentence the log should show.
fn chkdsk_exit_meaning(code: i32) -> &'static str {
    match code {
        0 => "no errors found",
        1 => "errors were found and fixed",
        2 => "cleanup was performed, or a full scan is still needed",
        3 => "errors were found but could not be fixed online - schedule an offline check",
        _ => "unexpected exit code, see the output above",
    }
}

#[cfg(test)]
#[path = "storage_tests.rs"]
mod tests;

#[cfg(test)]
mod vss_resize_regression_tests {
    use super::*;
    use crate::modules::Repaired;
    use crate::utils::cmd::{CmdOutput, MockCommandRunner};
    use std::sync::Arc;

    const FIVE_HUNDRED_GIB: u64 = 500 * 1024 * 1024 * 1024;

    const VSS_TRUNCATED_4_PCT_BEFORE: &str = "\
vssadmin 1.1 - Volume Shadow Copy Service administrative command-line tool
Shadow Copy Storage association
   For volume: (C:)\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\
   Shadow Copy Storage volume: (C:)\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\
   Used Shadow Copy Storage space: 20.00 GB (4%)
   Allocated Shadow Copy Storage space: 22.00 GB (4%)
   Maximum Shadow Copy Storage space: 23.00 GB (4%)
";

    const VSS_RESIZED_10_PCT_AFTER: &str = "\
vssadmin 1.1 - Volume Shadow Copy Service administrative command-line tool
Shadow Copy Storage association
   For volume: (C:)\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\
   Shadow Copy Storage volume: (C:)\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\
   Used Shadow Copy Storage space: 20.00 GB (4%)
   Allocated Shadow Copy Storage space: 22.00 GB (4%)
   Maximum Shadow Copy Storage space: 50.00 GB (10%)
";

    const VSS_NO_PERCENT_50_GB: &str = "\
vssadmin 1.1 - Volume Shadow Copy Service administrative command-line tool
Shadow Copy Storage association
   For volume: (C:)\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\
   Shadow Copy Storage volume: (C:)\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\
   Used Shadow Copy Storage space: 12.00 GB
   Allocated Shadow Copy Storage space: 15.00 GB
   Maximum Shadow Copy Storage space: 50.00 GB
";

    const VSS_NO_PERCENT_75_GB_AFTER: &str = "\
vssadmin 1.1 - Volume Shadow Copy Service administrative command-line tool
Shadow Copy Storage association
   For volume: (C:)\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\
   Shadow Copy Storage volume: (C:)\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\
   Used Shadow Copy Storage space: 12.00 GB
   Allocated Shadow Copy Storage space: 15.00 GB
   Maximum Shadow Copy Storage space: 75.00 GB
";

    #[tokio::test]
    async fn fix_and_repair_pass_volume_total_bytes_for_truncated_percentage() {
        for via_repair in [false, true] {
            let mock = Arc::new(MockCommandRunner::new());
            mock.add_response(
                "Win32_LogicalDisk",
                CmdOutput::ok(format!("C:|200000000000|{FIVE_HUNDRED_GIB}")),
            );
            mock.add_response(
                "list shadowstorage",
                CmdOutput::ok(VSS_TRUNCATED_4_PCT_BEFORE),
            );
            mock.add_response(
                "resize shadowstorage",
                CmdOutput::ok("Successfully resized the shadow copy storage association."),
            );
            mock.add_response_after(
                "resize shadowstorage",
                "list shadowstorage",
                CmdOutput::ok(VSS_RESIZED_10_PCT_AFTER),
            );

            let module = StorageModule::with_runner(
                ModuleConfig::default(),
                mock.clone() as Arc<dyn CommandRunner>,
            )
            .with_system_drive("C:");

            if via_repair {
                let res = module
                    .repair(crate::modules::storage_vss::ISSUE_ID, None)
                    .await
                    .expect("repair should match scan and succeed");
                assert!(matches!(res, Repaired::Changed(_)), "{res:?}");
            } else {
                let msg = module
                    .fix(crate::modules::storage_vss::ISSUE_ID, None)
                    .await
                    .expect("fix should match scan and succeed");
                assert!(msg.contains("verified"), "{msg}");
            }

            let cmds = mock.executed();
            assert!(
                cmds.iter()
                    .any(|c| c.contains("/for=C: /on=C: /maxsize=10%")),
                "expected /maxsize=10% matching scan() for 23 GB (4%) on 500 GiB, got: {cmds:?}"
            );
        }
    }

    #[tokio::test]
    async fn repair_with_omitted_percent_uses_volume_size_and_never_shrinks() {
        // Case 1: Win32_LogicalDisk succeeds -> 50 GiB on 500 GiB (10%) steps up to 15% (75 GiB).
        let mock = Arc::new(MockCommandRunner::new());
        mock.add_response(
            "Win32_LogicalDisk",
            CmdOutput::ok(format!("C:|200000000000|{FIVE_HUNDRED_GIB}")),
        );
        mock.add_response("list shadowstorage", CmdOutput::ok(VSS_NO_PERCENT_50_GB));
        mock.add_response(
            "resize shadowstorage",
            CmdOutput::ok("Successfully resized the shadow copy storage association."),
        );
        mock.add_response_after(
            "resize shadowstorage",
            "list shadowstorage",
            CmdOutput::ok(VSS_NO_PERCENT_75_GB_AFTER),
        );

        let module = StorageModule::with_runner(
            ModuleConfig::default(),
            mock.clone() as Arc<dyn CommandRunner>,
        )
        .with_system_drive("C:");

        let res = module
            .repair(crate::modules::storage_vss::ISSUE_ID, None)
            .await
            .expect("repair with known volume size should expand 50 GB -> 15%");
        assert!(matches!(res, Repaired::Changed(_)), "{res:?}");
        assert!(
            mock.executed()
                .iter()
                .any(|c| c.contains("/for=C: /on=C: /maxsize=15%")),
            "expected /maxsize=15%, got: {:?}",
            mock.executed()
        );

        // Case 2: Win32_LogicalDisk fails AND vssadmin omits "(N%)" -> refuse to resize.
        let mock_fail = Arc::new(MockCommandRunner::new());
        mock_fail.add_response("Win32_LogicalDisk", CmdOutput::failed(1, "WMI unavailable"));
        mock_fail.add_response("list shadowstorage", CmdOutput::ok(VSS_NO_PERCENT_50_GB));

        let module_fail = StorageModule::with_runner(
            ModuleConfig::default(),
            mock_fail.clone() as Arc<dyn CommandRunner>,
        )
        .with_system_drive("C:");

        let err = module_fail
            .repair(crate::modules::storage_vss::ISSUE_ID, None)
            .await
            .unwrap_err();
        assert!(
            err.contains("Could not determine"),
            "expected refusal when both volume size and percent are absent, got: {err}"
        );
        assert!(
            !mock_fail
                .executed()
                .iter()
                .any(|c| c.contains("resize shadowstorage")),
            "must never shrink VSS storage when volume size and percent are unavailable: {:?}",
            mock_fail.executed()
        );
    }
}
