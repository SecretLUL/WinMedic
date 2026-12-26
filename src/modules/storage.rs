use crate::engine::issue::{Issue, RepairBenefit, RepairPace, RiskScore, Severity};
use crate::modules::system_cleaner::safe_fs::{self, OpenDirError};
use crate::modules::system_cleaner::{
    CleanStats, TEMP_FILE_MIN_AGE, clean_temp_dir, cleanup_result, scan_temp_dir, sweep_blocking,
};
use crate::modules::{DiagnosticModule, FixProgress, ModuleConfig, ModuleProgress, send_progress};
use crate::utils::cmd::{CommandRunner, SystemCommandRunner, parse_ps_json, ps_single_quoted};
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
    temp_dirs: Vec<PathBuf>,
    explorer_dir: Option<PathBuf>,
    temp_min_age: Duration,
    icon_cache_retry_delay: Duration,
    system_drive: String,
    not_checked: crate::modules::Unchecked,
}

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

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;
const SYSTEM_DRIVE_WARNING_FREE_BYTES: u64 = 10 * GIB;
const SYSTEM_DRIVE_CRITICAL_FREE_BYTES: u64 = 3 * GIB;
const ESP_WARNING_FREE_BYTES: u64 = 15 * MIB;
const ESP_CRITICAL_FREE_BYTES: u64 = 5 * MIB;
const WINRE_MIN_FREE_BYTES: u64 = 250 * MIB;
const WINRE_RECOMMENDED_FREE_BYTES: u64 = 512 * MIB;
const ESP_GPT_TYPE: &str = "{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}";
const WINRE_GPT_TYPE: &str = "{de94bba4-06d1-4d40-a16a-bfd50179d6ac}";
const WINRE_GPT_TYPE_DISKPART: &str = "de94bba4-06d1-4d40-a16a-bfd50179d6ac";
const ICON_CACHE_PATTERN: &str = "iconcache_*.db";
const ICON_CACHE_LIMIT_BYTES: u64 = 256 * MIB;
const ICON_CACHE_DELETE_ATTEMPTS: usize = 20;
const ICON_CACHE_RETRY_DELAY: Duration = Duration::from_millis(250);

/// Queries disks, partitions, and unmounted volume free space as JSON; calls `GetSupportedSize` only on low-WinRE disks.
const SPECIAL_PARTITIONS_SCRIPT: &str = "$vols = @{}; Get-CimInstance -ClassName Win32_Volume -ErrorAction Stop | ForEach-Object { if ($_.DeviceID) { $vols[$_.DeviceID.TrimEnd('\\').ToLowerInvariant()] = $_ } }; $disks = @(Get-CimInstance -Namespace root\\Microsoft\\Windows\\Storage -ClassName MSFT_Disk -ErrorAction Stop); $parts = @(Get-CimInstance -Namespace root\\Microsoft\\Windows\\Storage -ClassName MSFT_Partition -ErrorAction Stop); $lowWinReDisks = @{}; foreach ($p in $parts) { if ($p.GptType -and $p.GptType.Equals('{de94bba4-06d1-4d40-a16a-bfd50179d6ac}', [System.StringComparison]::OrdinalIgnoreCase)) { $v = $null; foreach ($ap in @($p.AccessPaths)) { if ($ap) { $k = $ap.TrimEnd('\\').ToLowerInvariant(); if ($vols.ContainsKey($k)) { $v = $vols[$k]; break } } }; $isLow = if ($v -and $null -ne $v.FreeSpace) { [int64]$v.FreeSpace -lt 262144000 } else { [int64]$p.Size -gt 0 -and [int64]$p.Size -lt 262144000 }; if ($isLow) { $lowWinReDisks[$p.DiskNumber] = $true } } }; [PSCustomObject]@{ disks = @($disks | ForEach-Object { [PSCustomObject]@{ disk_number = [uint32]$_.Number; partition_style = [uint32]$_.PartitionStyle; size_bytes = [uint64]$_.Size } }); partitions = @($parts | ForEach-Object { $v = $null; foreach ($ap in @($_.AccessPaths)) { if ($ap) { $k = $ap.TrimEnd('\\').ToLowerInvariant(); if ($vols.ContainsKey($k)) { $v = $vols[$k]; break } } }; $dl = if ($_.DriveLetter -and [int]$_.DriveLetter -gt 0) { [string]$_.DriveLetter } else { $null }; $shrink = $null; if ($lowWinReDisks.ContainsKey($_.DiskNumber) -and $dl) { try { $sr = Invoke-CimMethod -InputObject $_ -MethodName GetSupportedSize -ErrorAction Stop; if ($null -ne $sr.SizeMin) { $avail = [int64]$_.Size - [int64]$sr.SizeMin; $shrink = if ($avail -gt 0) { [uint64]$avail } else { 0 } } } catch {} }; [PSCustomObject]@{ disk_number = [uint32]$_.DiskNumber; partition_number = [uint32]$_.PartitionNumber; offset_bytes = [uint64]$_.Offset; size_bytes = [uint64]$_.Size; drive_letter = $dl; gpt_type = if ($_.GptType) { [string]$_.GptType } else { $null }; free_bytes = if ($v -and $null -ne $v.FreeSpace) { [uint64]$v.FreeSpace } else { $null }; volume_bytes = if ($v -and $null -ne $v.Capacity) { [uint64]$v.Capacity } else { $null }; max_shrink_bytes = $shrink } }) }";
const DISK_MEDIA_SCRIPT: &str = "Get-CimInstance -Namespace root\\Microsoft\\Windows\\Storage -ClassName MSFT_PhysicalDisk -ErrorAction Stop | ForEach-Object { [PSCustomObject]@{ media_type = [string]$_.MediaType; bus_type = [string]$_.BusType; name = [string]$_.FriendlyName } }";
const TRIM_REGISTRY_SCRIPT: &str = "$k = Get-Item -LiteralPath 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\FileSystem' -ErrorAction Stop; $v = $k.GetValue('NtfsDisableDeleteNotify'); if ($null -eq $v) { '0' } else { $v }";
const PHYSICAL_DISKS_SCRIPT: &str = "Get-PhysicalDisk -ErrorAction Stop | ForEach-Object { [PSCustomObject]@{ serial = [string]$_.SerialNumber; unique_id = [string]$_.UniqueId; health = [string]$_.HealthStatus; status = [string]$_.OperationalStatus; name = [string]$_.FriendlyName } }";
const STOP_EXPLORER_SCRIPT: &str =
    "Stop-Process -Name explorer -Force -ErrorAction SilentlyContinue";

/// `Level<=3` excludes NTFS "healthy" informational events.
const STORAGE_ERRORS: &str = "((Provider[@Name='disk'] and (EventID=7 or EventID=51 or EventID=153)) or (Provider[@Name='Ntfs'] and EventID=55) or ((Provider[@Name='stornvme'] or Provider[@Name='storahci']) and EventID=129)) and Level<=3";
const DATA_LOSS_ERRORS: &str = "((Provider[@Name='disk'] and (EventID=7 or EventID=51)) or (Provider[@Name='Ntfs'] and EventID=55)) and Level<=3";
const STORAGE_ERROR_DAYS: u64 = 30;
const STORAGE_ERROR_LIMIT: usize = 20;

#[allow(clippy::too_many_arguments)]
fn advice(
    id: impl Into<String>,
    module_id: &str,
    title: impl Into<String>,
    sev: Severity,
    desc: impl Into<String>,
    details: impl Into<String>,
    rec: impl Into<String>,
    steps: Vec<String>,
) -> Issue {
    let issue = Issue::new(
        id,
        module_id,
        title,
        "Storage & File System",
        sev,
        RiskScore::Low,
        desc,
        details,
        rec,
        steps,
    )
    .with_advice_only();
    let kind = crate::utils::usage_data::fix_kind(&issue.id);
    issue
        .with_repair_phase(crate::engine::issue::RepairPhase::StorageAndCleanup)
        .with_fix_kind(kind)
}

fn is_icon_cache_file(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("iconcache_") && lower.ends_with(".db")
}

pub fn storage_errors_query() -> Vec<String> {
    system_log_query(
        STORAGE_ERRORS,
        STORAGE_ERROR_DAYS * 86_400_000,
        STORAGE_ERROR_LIMIT,
    )
}
/// Queried separately so bursts of 129/153 cannot push older data-loss events past `STORAGE_ERROR_LIMIT`.
pub fn data_loss_errors_query() -> Vec<String> {
    system_log_query(
        DATA_LOSS_ERRORS,
        STORAGE_ERROR_DAYS * 86_400_000,
        STORAGE_ERROR_LIMIT,
    )
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(default)]
pub struct PhysicalDisk {
    pub serial: String,
    pub unique_id: String,
    pub health: String,
    pub status: String,
    pub name: String,
}

impl PhysicalDisk {
    pub fn degraded(&self) -> bool {
        ["Warning", "Unhealthy"]
            .iter()
            .any(|h| self.health.eq_ignore_ascii_case(h))
    }
    fn summary(&self) -> String {
        format!(
            "{} | Health: {} | Status: {}",
            self.name, self.health, self.status
        )
    }
    /// Keyed per disk so archiving one warning never hides another disk's alert.
    pub fn issue_id(&self) -> String {
        let key = [&self.serial, &self.unique_id, &self.name]
            .into_iter()
            .find(|p| p.chars().any(|c| c.is_ascii_alphanumeric()))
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
        let s = self.summary();
        Issue::new(
            self.issue_id(),
            module_id,
            format!("SMART hardware warning reported for '{}'", self.name),
            "Storage & File System",
            Severity::Critical,
            RiskScore::High,
            format!("A physical disk reports degraded health: {s}"),
            format!("{s}\nSerial number: {}", self.serial),
            "Back up important data and run the vendor's drive diagnostics",
            vec!["Back up important data immediately".into()],
        )
        .with_advice_only()
        .with_repair_phase(crate::engine::issue::RepairPhase::StorageAndCleanup)
        .with_fix_kind("storage_smart_warning")
    }
}

const ERR_KINDS: &[(&str, u32, &str, bool)] = &[
    ("disk", 7, "bad block", true),
    ("disk", 51, "error while paging", true),
    ("disk", 153, "read or write had to be retried", false),
    ("Ntfs", 55, "file system structure damaged", true),
    (
        "stornvme",
        129,
        "controller stopped answering and was reset",
        false,
    ),
    (
        "storahci",
        129,
        "controller stopped answering and was reset",
        false,
    ),
];

pub fn storage_errors_finding(
    mid: &str,
    events: &[EventRecord],
    data_loss: &[EventRecord],
) -> Option<Issue> {
    let errs: Vec<_> = events
        .iter()
        .chain(data_loss.iter().filter(|e| !events.contains(e)))
        .filter_map(|e| {
            ERR_KINDS
                .iter()
                .find(|&&(p, id, _, _)| p == e.provider && id == e.event_id)
                .map(|&(_, _, k, l)| (e, k, l))
        })
        .collect();
    if errs.is_empty() {
        return None;
    }
    let count = if events.len() >= STORAGE_ERROR_LIMIT {
        format!("{} or more", errs.len())
    } else {
        errs.len().to_string()
    };
    let sev = if errs.iter().any(|(_, _, l)| *l) {
        Severity::Critical
    } else {
        Severity::Warning
    };
    let details = errs
        .iter()
        .map(|(e, k, _)| {
            format!(
                "{}  {k}  {}",
                e.summary(),
                e.data.first().map(|(_, v)| v.as_str()).unwrap_or("")
            )
            .trim_end()
            .to_string()
        })
        .collect::<Vec<_>>()
        .join("\n");
    let steps = vec![
        "Back up your important files now".into(),
        "Check the cable and connector (SATA) or reseat the SSD (M.2)".into(),
        "Test the disk with its maker's tool (Samsung Magician, WD Dashboard, SeaTools)".into(),
    ];
    Some(advice(
        "storage_disk_errors",
        mid,
        format!("Windows logged {count} storage error(s) in the last {STORAGE_ERROR_DAYS} days"),
        sev,
        "A disk, its cable or its controller reported errors. Reinstalling Windows does not help; back up important files first.",
        details,
        "Back up your files now, then check the disk and its cable",
        steps,
    ))
}

fn distinct_folders(paths: impl IntoIterator<Item = PathBuf>) -> Vec<PathBuf> {
    let mut kept: Vec<PathBuf> = Vec::new();
    for path in paths {
        if !kept.iter().any(|k| same_folder(k, &path)) {
            kept.push(path);
        }
    }
    kept
}
fn same_folder(a: &Path, b: &Path) -> bool {
    if let (Ok(a), Ok(b)) = (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        return a == b;
    }
    let key = |p: &Path| {
        p.components()
            .map(|c| c.as_os_str().to_string_lossy().to_lowercase())
            .collect::<Vec<_>>()
    };
    key(a) == key(b)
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
            known_folders::local_app_data().map(|l| l.join(r"Microsoft\Windows\Explorer"));
        Self::with_paths(config, runner, temp_dirs, explorer_dir)
            .with_temp_min_age(TEMP_FILE_MIN_AGE)
            .with_system_drive(&system_drive())
    }
    pub(crate) fn without_the_account(mut self) -> Self {
        self.temp_dirs = vec![crate::utils::cmd::windows_root().join("Temp")];
        self.explorer_dir = None;
        self
    }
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
            temp_min_age: Duration::ZERO,
            icon_cache_retry_delay: ICON_CACHE_RETRY_DELAY,
            system_drive: "C:".into(),
            not_checked: Default::default(),
        }
    }
    /// Accepts only `<letter>:` because this value is interpolated into a WMI filter.
    pub fn with_system_drive(mut self, drive: &str) -> Self {
        if let Some(d) = drive_of(drive).filter(|_| drive.len() == 2) {
            self.system_drive = d;
        }
        self
    }
    pub fn with_temp_min_age(mut self, min_age: Duration) -> Self {
        self.temp_min_age = min_age;
        self
    }
    #[cfg(test)]
    fn with_icon_cache_retry_delay(mut self, delay: Duration) -> Self {
        self.icon_cache_retry_delay = delay;
        self
    }

    /// Uses `runas /trustlevel:0x20000` so UAC desktop isolation stays intact when restarting Explorer.
    fn restart_explorer_script() -> String {
        let root = crate::utils::cmd::windows_root();
        let (runas, explorer) = (
            root.join("System32").join("runas.exe"),
            root.join("explorer.exe"),
        );
        format!(
            "for ($w = 0; $w -lt 16; $w++) {{ if (Get-Process -Name explorer -ErrorAction SilentlyContinue) {{ break }}; Start-Sleep -Milliseconds 250 }}; if (-not (Get-Process -Name explorer -ErrorAction SilentlyContinue)) {{ $runas = {}; $explorer = {}; Start-Process -FilePath $runas -ArgumentList '/trustlevel:0x20000', $explorer -WindowStyle Hidden -ErrorAction SilentlyContinue }}",
            ps_single_quoted(&runas.to_string_lossy()),
            ps_single_quoted(&explorer.to_string_lossy())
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

    async fn scan(&self, tx: Option<Sender<ModuleProgress>>) -> Result<Vec<Issue>, String> {
        let mut issues = Vec::new();
        self.not_checked.clear();
        let dbg = DebugTrace::scan(self.id(), tx.clone(), self.config.verbose_logging);

        send_progress(
            &tx,
            self.id(),
            15,
            &format!("Checking dirty bit on {}...", self.system_drive),
            None,
        )
        .await;
        sleep(Duration::from_millis(150)).await;
        match self.dirty_bit(&dbg).await {
            Some((true, evidence)) => {
                let d = &self.system_drive;
                issues.push(Issue::new("storage_dirty_bit", self.id(), format!("File system inconsistency on system drive {d} (dirty bit set)"), "Storage & File System", Severity::Critical, RiskScore::High, format!("Drive {d} has the dirty bit set, pointing to incomplete writes or abrupt shutdowns."), evidence, format!("Run 'chkdsk {d} /scan' and restart Windows"), vec![format!("Run chkdsk {d} /scan online"), "Restart Windows".into()]).with_requires_reboot(true).with_benefit(RepairBenefit::Disk).with_pace(RepairPace::Long).with_repair_phase(crate::engine::issue::RepairPhase::RebootAndRemaining).with_fix_kind("storage_dirty_bit"));
            }
            Some((false, _)) => {}
            None => self.not_checked.push(DIRTY_BIT_NOT_CHECKED),
        }

        let vol_total = self
            .system_drive_space()
            .await
            .map_err(|_| self.not_checked.push(SYSTEM_DRIVE_SPACE_NOT_CHECKED))
            .ok()
            .map(|s| {
                issues.extend(system_drive_space_finding(self.id(), &s));
                s.total_bytes
            });
        let vss = crate::modules::storage_vss::scan_vss_shadow_storage(
            &self.runner,
            self.id(),
            &self.system_drive,
            vol_total,
            &dbg,
        )
        .await;
        issues.extend(vss.issue);
        vss.not_checked
            .iter()
            .for_each(|n| self.not_checked.push(n));

        match self
            .runner
            .ps_json::<RawPartitionLayout>(SPECIAL_PARTITIONS_SCRIPT, Duration::from_secs(20))
            .await
        {
            Ok(raw) => issues.extend(special_partition_findings_with_layout(
                self.id(),
                &PartitionLayout::from(raw),
                &self.system_drive,
            )),
            Err(_) => self.not_checked.push(SPECIAL_PARTITIONS_NOT_CHECKED),
        }

        send_progress(
            &tx,
            self.id(),
            45,
            "Checking physical drives & SMART status...",
            None,
        )
        .await;
        sleep(Duration::from_millis(150)).await;
        match self
            .runner
            .ps_json::<Vec<PhysicalDisk>>(PHYSICAL_DISKS_SCRIPT, Duration::from_secs(20))
            .await
        {
            Ok(disks) => issues.extend(
                disks
                    .iter()
                    .filter(|d| d.degraded())
                    .map(|d| d.finding(self.id())),
            ),
            Err(_) => self.not_checked.push(SMART_NOT_CHECKED),
        }
        match self
            .runner
            .ps_json::<Vec<DiskMedia>>(DISK_MEDIA_SCRIPT, Duration::from_secs(20))
            .await
        {
            Ok(media) => {
                let ssds: Vec<_> = media.iter().filter(|d| d.is_ssd()).collect();
                if !ssds.is_empty() {
                    match self.ntfs_trim_disabled(&dbg).await {
                        Some((true, ev)) => {
                            issues.push(ssd_trim_disabled_finding(self.id(), &ssds, &ev))
                        }
                        Some((false, _)) => {}
                        None => self.not_checked.push(SSD_TRIM_NOT_CHECKED),
                    }
                }
            }
            Err(_) => self.not_checked.push(SSD_TRIM_NOT_CHECKED),
        }

        let rel = crate::modules::storage_reliability::scan_storage_reliability_and_bitlocker(
            &self.runner,
            self.id(),
            &dbg,
        )
        .await;
        issues.extend(rel.issues);
        rel.not_checked
            .iter()
            .for_each(|n| self.not_checked.push(n));

        match self.read_wevt(storage_errors_query()).await {
            Ok(evs) => {
                let older = if evs.len() < STORAGE_ERROR_LIMIT {
                    Vec::new()
                } else {
                    self.read_wevt(data_loss_errors_query())
                        .await
                        .unwrap_or_default()
                };
                issues.extend(storage_errors_finding(self.id(), &evs, &older));
            }
            Err(_) => self.not_checked.push(STORAGE_ERRORS_NOT_CHECKED),
        }

        send_progress(
            &tx,
            self.id(),
            75,
            "Measuring junk & temp file size...",
            None,
        )
        .await;
        sleep(Duration::from_millis(150)).await;
        let min_age = self.temp_min_age;
        let temp = measure_dirs(self.temp_dirs.clone(), move |d| scan_temp_dir(d, min_age)).await;
        if temp.bytes > self.config.temp_clean_threshold_mb * MIB {
            let (sz, files) = (format_bytes(temp.bytes), temp.files);
            let dirs = self
                .temp_dirs
                .iter()
                .map(|d| d.display().to_string())
                .collect::<Vec<_>>()
                .join("\n");
            let steps = self
                .temp_dirs
                .iter()
                .map(|d| format!("Clean {}", d.display()))
                .collect();
            issues.push(
                Issue::new(
                    "storage_temp_bloat",
                    self.id(),
                    format!("Found {sz} of temporary files ({files} files)"),
                    "Storage & File System",
                    Severity::Warning,
                    RiskScore::Low,
                    format!("The temp folders hold {sz} of temporary files older than a day."),
                    format!("Temp size: {sz} across {files} files\n{dirs}"),
                    "Clean temporary files (locked and recent files are skipped)",
                    steps,
                )
                .with_reclaimable_bytes(temp.bytes)
                .with_deletes_files(true)
                .with_repair_phase(crate::engine::issue::RepairPhase::StorageAndCleanup)
                .with_fix_kind("storage_temp_bloat"),
            );
        }

        let (icon_files, icon_bytes) = self.explorer_dir.as_ref().map_or((0, 0), |d| {
            safe_fs::scan_matching_files_in_dir(d, &is_icon_cache_file)
        });
        if icon_bytes > ICON_CACHE_LIMIT_BYTES {
            let sz = format_bytes(icon_bytes);
            let mut issue = Issue::new(
                "storage_icon_cache_bloated",
                self.id(),
                format!("The icon cache has grown to {sz}"),
                "Storage & File System",
                Severity::Info,
                RiskScore::Low,
                "Rebuilding a bloated icon cache restarts Explorer briefly.",
                format!("{sz} in {icon_files} {ICON_CACHE_PATTERN} files"),
                "Rebuild the icon cache (restarts Explorer)",
                vec![
                    "Stop Explorer".into(),
                    format!("Delete {ICON_CACHE_PATTERN}"),
                    "Start Explorer again".into(),
                ],
            )
            .with_benefit(RepairBenefit::WindowsParts)
            .with_frees_unmeasured(true)
            .with_deletes_files(true)
            .with_repair_phase(crate::engine::issue::RepairPhase::StorageAndCleanup)
            .with_fix_kind("storage_icon_cache_bloated");
            issue.is_selected = false;
            issues.push(issue);
        }
        send_progress(
            &tx,
            self.id(),
            100,
            "Storage and file system diagnostics complete",
            None,
        )
        .await;
        Ok(issues)
    }

    async fn fix(&self, issue_id: &str, tx: Option<Sender<FixProgress>>) -> Result<String, String> {
        let dbg = DebugTrace::fix(issue_id, tx, self.config.verbose_logging);
        match issue_id {
            "storage_dirty_bit" => self.fix_dirty_bit(&dbg).await,
            "storage_temp_bloat" => self.fix_temp_bloat(&dbg).await,
            "storage_icon_cache_bloated" => self.fix_icon_cache(&dbg).await,
            "storage_ssd_trim_disabled" => self.fix_ssd_trim(&dbg).await,
            crate::modules::storage_vss::ISSUE_ID => {
                self.fix_vss_shadow_storage(&dbg).await.map(|r| r.message())
            }
            _ => Err(format!("Unknown issue ID: {issue_id}")),
        }
    }

    async fn repair(
        &self,
        issue_id: &str,
        tx: Option<Sender<FixProgress>>,
    ) -> Result<crate::modules::Repaired, crate::utils::error::OpError> {
        if issue_id == crate::modules::storage_vss::ISSUE_ID {
            self.fix_vss_shadow_storage(&DebugTrace::fix(issue_id, tx, self.config.verbose_logging))
                .await
                .map_err(crate::utils::error::OpError::from_message)
        } else {
            self.fix(issue_id, tx)
                .await
                .map(crate::modules::Repaired::Changed)
                .map_err(crate::utils::error::OpError::from_message)
        }
    }
}

impl StorageModule {
    async fn fix_dirty_bit(&self, dbg: &DebugTrace) -> Result<String, String> {
        for c in chkdsk_candidates() {
            dbg.path("chkdsk image", &c).await;
        }
        let out = dbg
            .run(
                &self.runner,
                "chkdsk.exe",
                &[&self.system_drive, "/scan"],
                crate::modules::SERVICING_TIMEOUT,
            )
            .await
            .map_err(|e| format!("chkdsk could not be started, the volume was not checked. {e}"))?;
        let found = match out.exit_code {
            Some(c @ 0..=2) => chkdsk_exit_meaning(c),
            Some(c) => {
                return Err(format!(
                    "chkdsk /scan finished with exit code {c}: {}. Restart Windows: it checks the drive before it starts.",
                    chkdsk_exit_meaning(c)
                ));
            }
            None => {
                return Err(
                    "chkdsk /scan ended without an exit code; the drive was not checked.".into(),
                );
            }
        };
        Ok(match self.dirty_bit(dbg).await {
            Some((false, _)) => format!("chkdsk /scan: {found}. The flag is cleared."),
            _ => format!(
                "chkdsk /scan: {found}. Restart Windows: it checks the drive before it starts and clears the flag."
            ),
        })
    }

    async fn fix_temp_bloat(&self, dbg: &DebugTrace) -> Result<String, String> {
        let mut total = CleanStats::default();
        for dir in &self.temp_dirs {
            dbg.path("directory", dir).await;
            let (dir, min_age) = (dir.clone(), self.temp_min_age);
            let s = sweep_blocking(move || clean_temp_dir(&dir, min_age))
                .await
                .ok_or("The temp sweep stopped before it was through.")?;
            total.freed_bytes += s.freed_bytes;
            total.deleted_files += s.deleted_files;
            total.skipped_locked += s.skipped_locked;
            total.locked_bytes += s.locked_bytes;
        }
        cleanup_result("Temporary files cleaned", total)
    }

    /// Pins the Explorer directory handle without `FILE_SHARE_DELETE` before stopping Explorer to prevent reparse swaps.
    async fn fix_icon_cache(&self, dbg: &DebugTrace) -> Result<String, String> {
        let dir = self
            .explorer_dir
            .as_ref()
            .ok_or("LOCALAPPDATA is not set, so the icon cache cannot be found.")?;
        let handle = safe_fs::open_dir_no_follow(dir, true).map_err(|e| match e {
            OpenDirError::LinkOrReparse => format!(
                "{} is a link or lies behind one, so nothing in it was deleted.",
                dir.display()
            ),
            OpenDirError::NotFound => format!(
                "{} does not exist, so the icon cache cannot be rebuilt.",
                dir.display()
            ),
            OpenDirError::Other => format!(
                "{} could not be opened safely, so nothing in it was deleted.",
                dir.display()
            ),
        })?;
        let stop = dbg
            .run_powershell(&self.runner, STOP_EXPLORER_SCRIPT, Duration::from_secs(15))
            .await?;
        if !stop.success {
            return Err(format!(
                "The icon cache could not be rebuilt (exit {:?}): {}",
                stop.exit_code,
                stop.error_detail()
            ));
        }
        let (mut freed, mut left, mut tampered) = (0u64, 0usize, false);
        for attempt in 0..ICON_CACHE_DELETE_ATTEMPTS {
            if !safe_fs::is_verified_non_reparse_dir(handle.as_raw()) {
                tampered = true;
                break;
            }
            let s = safe_fs::clean_matching_files_in_handle(&handle, &is_icon_cache_file);
            freed = freed.saturating_add(s.freed_bytes);
            left = s.skipped_locked;
            if !safe_fs::is_verified_non_reparse_dir(handle.as_raw()) {
                tampered = true;
                break;
            }
            if left == 0 {
                break;
            }
            if attempt + 1 < ICON_CACHE_DELETE_ATTEMPTS && !self.icon_cache_retry_delay.is_zero() {
                sleep(self.icon_cache_retry_delay).await;
            }
        }
        drop(handle);
        dbg.run_powershell(
            &self.runner,
            &Self::restart_explorer_script(),
            Duration::from_secs(15),
        )
        .await
        .map_err(|e| {
            format!(
                "Icon cache processed ({} deleted), but Explorer could not be restarted: {e}",
                format_bytes(freed)
            )
        })?;
        if tampered {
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
                "{left} icon cache file(s) stayed in use. Sign out and in again, then retry."
            ))
        }
    }

    async fn fix_ssd_trim(&self, dbg: &DebugTrace) -> Result<String, String> {
        let out = dbg
            .run(
                &self.runner,
                "fsutil.exe",
                &["behavior", "set", "DisableDeleteNotify", "0"],
                Duration::from_secs(10),
            )
            .await
            .map_err(|e| format!("fsutil could not be started to enable TRIM: {e}"))?;
        if !out.success {
            return Err(format!(
                "fsutil failed to enable NTFS TRIM (exit {:?}): {}",
                out.exit_code,
                out.error_detail()
            ));
        }
        match self.ntfs_trim_disabled(dbg).await {
            Some((false, _)) => {
                Ok("NTFS TRIM re-enabled (DisableDeleteNotify = 0 verified).".into())
            }
            Some((true, ev)) => Err(format!(
                "fsutil reported success, but NTFS TRIM still reads back as disabled ({ev})."
            )),
            None => Err(
                "fsutil reported success, but the updated TRIM state could not be verified.".into(),
            ),
        }
    }

    async fn fix_vss_shadow_storage(
        &self,
        dbg: &DebugTrace,
    ) -> Result<crate::modules::Repaired, String> {
        let total = self.system_drive_space().await.ok().map(|s| s.total_bytes);
        crate::modules::storage_vss::fix_vss_shadow_storage(
            &self.runner,
            &self.system_drive,
            total,
            dbg,
        )
        .await
    }

    /// WMI first (language-neutral boolean), falling back to `fsutil` when WMI does not answer.
    async fn dirty_bit(&self, dbg: &DebugTrace) -> Option<(bool, String)> {
        if let Some(dirty) = dbg
            .run_powershell(
                &self.runner,
                &dirty_bit_script(&self.system_drive),
                Duration::from_secs(10),
            )
            .await
            .ok()
            .filter(|o| o.success)
            .and_then(|o| parse_dirty_bit_set(&o.stdout))
        {
            return Some((
                dirty,
                format!(
                    "Win32_Volume {} DirtyBitSet = {}",
                    self.system_drive,
                    if dirty { "True" } else { "False" }
                ),
            ));
        }
        dbg.run(
            &self.runner,
            "fsutil.exe",
            &["dirty", "query", &self.system_drive],
            Duration::from_secs(6),
        )
        .await
        .ok()
        .filter(|o| o.success)
        .map(|o| (volume_is_dirty(&o.stdout), o.stdout))
    }

    async fn read_wevt(&self, args: Vec<String>) -> Result<Vec<EventRecord>, String> {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        read_events(
            self.runner
                .run("wevtutil.exe", &refs, Duration::from_secs(15))
                .await,
        )
    }

    async fn system_drive_space(&self) -> Result<SystemDriveSpace, String> {
        let s = self
            .runner
            .ps_json::<SystemDriveSpace>(
                &system_drive_space_script(&self.system_drive),
                Duration::from_secs(15),
            )
            .await?;
        let drive =
            drive_of(&s.drive).ok_or("Win32_LogicalDisk returned an invalid drive letter")?;
        if s.total_bytes == 0 {
            return Err("Win32_LogicalDisk returned zero total drive size".into());
        }
        Ok(SystemDriveSpace { drive, ..s })
    }

    async fn ntfs_trim_disabled(&self, dbg: &DebugTrace) -> Option<(bool, String)> {
        if let Some(d) = dbg
            .run(
                &self.runner,
                "fsutil.exe",
                &["behavior", "query", "DisableDeleteNotify"],
                Duration::from_secs(6),
            )
            .await
            .ok()
            .filter(|o| o.success)
            .and_then(|o| parse_fsutil_trim_disabled(&o.stdout))
        {
            return Some((
                d,
                format!("fsutil NTFS DisableDeleteNotify = {}", u8::from(d)),
            ));
        }
        dbg.run_powershell(&self.runner, TRIM_REGISTRY_SCRIPT, Duration::from_secs(10)).await.ok().filter(|o| o.success).and_then(|o| parse_registry_trim_disabled(&o.stdout)).map(|d| (d, format!(r"HKLM\SYSTEM\CurrentControlSet\Control\FileSystem\NtfsDisableDeleteNotify = {}", u8::from(d))))
    }
}

fn system_drive_space_script(drive: &str) -> String {
    format!(
        "Get-CimInstance -ClassName Win32_LogicalDisk -Filter \"DeviceID='{drive}'\" -ErrorAction Stop | ForEach-Object {{ [PSCustomObject]@{{ drive = [string]$_.DeviceID; free_bytes = [uint64]$_.FreeSpace; total_bytes = [uint64]$_.Size }} }}"
    )
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct SystemDriveSpace {
    pub drive: String,
    pub free_bytes: u64,
    pub total_bytes: u64,
}

pub fn system_drive_space_finding(module_id: &str, space: &SystemDriveSpace) -> Option<Issue> {
    if space.free_bytes >= SYSTEM_DRIVE_WARNING_FREE_BYTES {
        return None;
    }
    let crit = space.free_bytes < SYSTEM_DRIVE_CRITICAL_FREE_BYTES;
    let (free, total, d) = (
        format_bytes(space.free_bytes),
        format_bytes(space.total_bytes),
        &space.drive,
    );
    let pct = (space.free_bytes as f64 / space.total_bytes as f64) * 100.0;
    let title = format!(
        "System drive {d} is {}low on free space ({free} free)",
        if crit { "critically " } else { "" }
    );
    let details = format!(
        "Drive: {d}\nFree space: {free} ({pct:.1}%)\nTotal size: {total}\nThresholds: warning < {}, critical < {}",
        format_bytes(SYSTEM_DRIVE_WARNING_FREE_BYTES),
        format_bytes(SYSTEM_DRIVE_CRITICAL_FREE_BYTES)
    );
    let steps = vec!["Run WinMedic's cleanup repairs (Temporary Files, Windows Update Cache, Recycle Bin, Component Store Cleanup)".into(), "Move large personal files to another drive".into(), "Open Settings -> System -> Storage to find large folders".into()];
    Some(advice(
        "storage_system_drive_low_space",
        module_id,
        title,
        if crit {
            Severity::Critical
        } else {
            Severity::Warning
        },
        format!(
            "Windows needs free space on {d} for updates, servicing, crash dumps, and temporary files."
        ),
        details,
        "Free up space on the system drive using WinMedic's cleanup repairs",
        steps,
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpecialPartitionKind {
    Esp,
    WinRe,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskPartitionStyle {
    Mbr,
    Gpt,
    Unknown(u32),
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskLayoutDisk {
    pub disk_number: u32,
    pub partition_style: DiskPartitionStyle,
    pub size_bytes: u64,
}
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecialPartition {
    pub disk_number: u32,
    pub partition_number: u32,
    pub kind: SpecialPartitionKind,
    pub partition_bytes: u64,
    pub free_bytes: Option<u64>,
    pub volume_bytes: Option<u64>,
}
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PartitionLayout {
    pub disks: Vec<DiskLayoutDisk>,
    pub partitions: Vec<DiskPartitionEntry>,
    pub special: Vec<SpecialPartition>,
}

fn special_kind(gpt: &str) -> Option<SpecialPartitionKind> {
    if gpt.eq_ignore_ascii_case(ESP_GPT_TYPE) {
        Some(SpecialPartitionKind::Esp)
    } else if gpt.eq_ignore_ascii_case(WINRE_GPT_TYPE) {
        Some(SpecialPartitionKind::WinRe)
    } else {
        None
    }
}

#[derive(Debug, Default, serde::Deserialize)]
#[serde(default)]
struct RawPartitionLayout {
    disks: Vec<RawDisk>,
    partitions: Vec<RawPartition>,
}
#[derive(Debug, serde::Deserialize)]
struct RawDisk {
    disk_number: u32,
    partition_style: u32,
    size_bytes: u64,
}
#[derive(Debug, Default, serde::Deserialize)]
#[serde(default)]
struct RawPartition {
    disk_number: u32,
    partition_number: u32,
    offset_bytes: u64,
    size_bytes: u64,
    drive_letter: Option<String>,
    gpt_type: Option<String>,
    free_bytes: Option<u64>,
    volume_bytes: Option<u64>,
    max_shrink_bytes: Option<u64>,
}

impl From<RawPartitionLayout> for PartitionLayout {
    fn from(raw: RawPartitionLayout) -> Self {
        let mut out = Self::default();
        for d in raw.disks {
            let style = match d.partition_style {
                1 => DiskPartitionStyle::Mbr,
                2 => DiskPartitionStyle::Gpt,
                o => DiskPartitionStyle::Unknown(o),
            };
            out.disks.push(DiskLayoutDisk {
                disk_number: d.disk_number,
                partition_style: style,
                size_bytes: d.size_bytes,
            });
        }
        for p in raw.partitions {
            let dl = p
                .drive_letter
                .as_deref()
                .and_then(|s| s.chars().next())
                .filter(char::is_ascii_alphabetic)
                .map(|c| c.to_ascii_uppercase());
            let gpt = p.gpt_type.filter(|s| !s.is_empty());
            if let Some(kind) = gpt.as_deref().and_then(special_kind) {
                out.special.push(SpecialPartition {
                    disk_number: p.disk_number,
                    partition_number: p.partition_number,
                    kind,
                    partition_bytes: p.size_bytes,
                    free_bytes: p.free_bytes,
                    volume_bytes: p.volume_bytes,
                });
            }
            out.partitions.push(DiskPartitionEntry {
                disk_number: p.disk_number,
                partition_number: p.partition_number,
                offset_bytes: p.offset_bytes,
                size_bytes: p.size_bytes,
                drive_letter: dl,
                gpt_type: gpt,
                free_bytes: p.free_bytes,
                volume_bytes: p.volume_bytes,
                max_shrink_bytes: p.max_shrink_bytes,
            });
        }
        out
    }
}

pub fn parse_partition_layout(output: &str) -> Result<PartitionLayout, String> {
    parse_ps_json::<RawPartitionLayout>(output).map(PartitionLayout::from)
}

fn part_label(p: &DiskPartitionEntry) -> String {
    p.drive_letter.map_or_else(
        || format!("Partition {}", p.partition_number),
        |l| format!("Partition {} ({l}:)", p.partition_number),
    )
}

fn diskpart_step(d: u32, p: u32, target_mb: u64, shrink: Option<(u32, u64)>) -> String {
    let sc = shrink.map_or_else(String::new, |(pr, mb)| {
        format!("select partition {pr} -> shrink desired={mb} minimum={mb} -> ")
    });
    format!(
        "Run 'diskpart', then: select disk {d} -> {sc}select partition {p} -> delete partition override -> create partition primary size={target_mb} id={WINRE_GPT_TYPE_DISKPART} -> gpt attributes=0x8000000000000001 -> format quick fs=ntfs label=\"Windows RE tools\" -> exit"
    )
}

/// Builds layout-specific WinRE resize guidance for a single low-space GPT WinRE partition.
fn tailored_winre_guidance(
    winre: &SpecialPartition,
    layout: &PartitionLayout,
    system_drive: &str,
) -> Option<(String, String, Vec<String>)> {
    let disk = layout
        .disks
        .iter()
        .find(|d| d.disk_number == winre.disk_number);
    if disk.is_some_and(|d| d.partition_style != DiskPartitionStyle::Gpt) {
        return None;
    }
    let mut parts: Vec<_> = layout
        .partitions
        .iter()
        .filter(|p| p.disk_number == winre.disk_number)
        .collect();
    parts.sort_by_key(|p| p.offset_bytes);
    let idx = parts
        .iter()
        .position(|p| p.partition_number == winre.partition_number)?;
    let (e, d, p) = (parts[idx], winre.disk_number, winre.partition_number);
    let total = winre.volume_bytes.unwrap_or(winre.partition_bytes);
    let desired = winre
        .free_bytes
        .map_or(winre.partition_bytes, |f| total.saturating_sub(f))
        .saturating_add(WINRE_RECOMMENDED_FREE_BYTES);
    let target_mb = desired
        .div_ceil(MIB)
        .max((winre.partition_bytes / MIB).saturating_add(256))
        .max(1024)
        .div_ceil(512)
        * 512;
    let need_mb = target_mb
        .saturating_sub(winre.partition_bytes / MIB)
        .max(250);
    let end = e.offset_bytes.saturating_add(e.size_bytes);
    let unalloc = parts.get(idx + 1).map_or_else(
        || {
            disk.map_or(0, |di| {
                di.size_bytes.saturating_sub(end).saturating_sub(2 * MIB)
            })
        },
        |n| n.offset_bytes.saturating_sub(end),
    );
    let prev = idx.checked_sub(1).and_then(|i| parts.get(i)).copied();
    let gap = prev.map_or(0, |pr| {
        e.offset_bytes
            .saturating_sub(pr.offset_bytes.saturating_add(pr.size_bytes))
    });
    let shrink_prev = prev.filter(|pr| {
        gap <= 16 * MIB
            && pr.drive_letter.is_some()
            && pr.gpt_type.as_deref().and_then(special_kind).is_none()
    });
    let os_after = system_drive
        .chars()
        .next()
        .filter(char::is_ascii_alphabetic)
        .map(|c| c.to_ascii_uppercase())
        .and_then(|l| {
            parts[idx + 1..]
                .iter()
                .find(|x| x.drive_letter == Some(l))
                .copied()
        });
    let backup = "Back up important data (and save your BitLocker recovery key if enabled) before modifying disk partitions".to_string();
    let disable = format!(
        "Run 'reagentc /info' to confirm harddisk{d}\\partition{p}, then 'reagentc /disable' and verify C:\\Windows\\System32\\Recovery\\winre.wim exists"
    );
    let enable = format!(
        "Run 'reagentc /enable' and 'reagentc /info' for harddisk{d}\\partition{p}, then retry Windows Update"
    );

    if unalloc / MIB >= need_mb {
        let u = format_bytes(unalloc);
        let note = if idx + 1 == parts.len() && unalloc >= 5 * GIB {
            "\nNote: Large trailing unallocated space on an SSD may be intentional over-provisioning."
        } else {
            ""
        };
        let mut steps = vec![backup, disable];
        if unalloc / MIB > need_mb.saturating_add(256) {
            let keep = shrink_prev.map_or_else(String::new, |pr| {
                format!(
                    " To keep it untouched, shrink {} by {need_mb} MB first.",
                    part_label(pr)
                )
            });
            steps.push(format!(
                "Keep 'size={target_mb}' in diskpart so it does not consume all {u}.{keep}"
            ));
        }
        steps.extend([diskpart_step(d, p, target_mb, None), enable]);
        return Some((
            format!(
                "Layout: Disk {d} (GPT) has {u} unallocated after Partition {p} (target: {target_mb} MB).{note}"
            ),
            format!(
                "Recreate Disk {d} Partition {p} at {target_mb} MB using trailing unallocated space"
            ),
            steps,
        ));
    }
    if let Some(pr) = shrink_prev {
        let (pl, pn) = (part_label(pr), pr.partition_number);
        if let Some(ms) = pr
            .max_shrink_bytes
            .filter(|&ms| ms < need_mb.saturating_mul(MIB))
        {
            let ms_s = format_bytes(ms);
            return Some((
                format!(
                    "Layout: Disk {d} (GPT), Partition {p} follows {pl} (target: {target_mb} MB, shrink needed: {need_mb} MB; shrinkable: {ms_s})."
                ),
                format!(
                    "Free shrinkable space on Disk {d} {pl}, then resize WinRE Partition {p} to {target_mb} MB"
                ),
                vec![
                    backup,
                    format!(
                        "{pl} allows only {ms_s} shrink ({need_mb} MB needed): free space and temporarily disable hibernation ('powercfg /h off') or clear shadow copies"
                    ),
                    format!(
                        "Then follow WinRE resize steps (shrink Partition {pn} by {need_mb} MB, recreate Partition {p} with size={target_mb})"
                    ),
                ],
            ));
        }
        let check = pr
            .max_shrink_bytes
            .map(|ms| format!("\nShrink check: {pl} allows up to {}.", format_bytes(ms)))
            .unwrap_or_default();
        return Some((
            format!(
                "Layout: Disk {d} (GPT), Partition {p} follows {pl}. Target: {target_mb} MB (shrink Partition {pn} by {need_mb} MB).{check}"
            ),
            format!(
                "Shrink Disk {d} {pl} by {need_mb} MB and recreate WinRE Partition {p} at {target_mb} MB"
            ),
            vec![
                backup,
                disable,
                diskpart_step(d, p, target_mb, Some((pn, need_mb))),
                enable,
            ],
        ));
    }
    let reason = if let Some(os) = os_after {
        format!(
            "WinRE Partition {p} sits before OS {} on Disk {d}",
            part_label(os)
        )
    } else if let Some(pr) = prev {
        if gap > 16 * MIB {
            format!(
                "{} unallocated sits between {} and WinRE Partition {p} on Disk {d}",
                format_bytes(gap),
                part_label(pr)
            )
        } else {
            format!(
                "{} before WinRE Partition {p} on Disk {d} is not a mounted Windows volume",
                part_label(pr)
            )
        }
    } else {
        format!("WinRE Partition {p} is the first partition on Disk {d}")
    };
    Some((
        format!(
            "Layout: {reason}. Standard KB5028997 shrink steps do not apply directly. Target: {target_mb} MB."
        ),
        format!("Back up data and expand/relocate Disk {d} WinRE Partition {p} to {target_mb} MB"),
        vec![
            backup,
            format!("Do not run KB5028997 shrink steps blindly: {reason}"),
            format!(
                "Expand Partition {p} to {target_mb} MB with a trusted partition tool, then re-register with 'reagentc /disable' and 'reagentc /enable'"
            ),
        ],
    ))
}

pub fn special_partition_findings(module_id: &str, partitions: &[SpecialPartition]) -> Vec<Issue> {
    special_partition_findings_with_layout(
        module_id,
        &PartitionLayout {
            special: partitions.to_vec(),
            ..Default::default()
        },
        "C:",
    )
}

pub fn special_partition_findings_with_layout(
    module_id: &str,
    layout: &PartitionLayout,
    system_drive: &str,
) -> Vec<Issue> {
    let mut issues = Vec::new();
    let low_esp: Vec<_> = layout
        .special
        .iter()
        .filter(|p| p.kind == SpecialPartitionKind::Esp)
        .filter_map(|p| {
            p.free_bytes
                .filter(|&f| f < ESP_WARNING_FREE_BYTES)
                .map(|f| (p, f))
        })
        .collect();
    if let Some(min) = low_esp.iter().map(|(_, f)| *f).min() {
        let det = low_esp
            .iter()
            .map(|(p, f)| {
                format!(
                    "Disk {} Partition {} (ESP {ESP_GPT_TYPE}): {} free of {}",
                    p.disk_number,
                    p.partition_number,
                    format_bytes(*f),
                    format_bytes(p.volume_bytes.unwrap_or(p.partition_bytes))
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        issues.push(advice("storage_esp_low_space", module_id, format!("EFI System Partition is low on free space ({} free)", format_bytes(min)), if min < ESP_CRITICAL_FREE_BYTES { Severity::Critical } else { Severity::Warning }, "Low ESP free space (<15 MB) can cause boot and feature update failures.", format!("{det}\nThreshold: warning < {}, critical < {}", format_bytes(ESP_WARNING_FREE_BYTES), format_bytes(ESP_CRITICAL_FREE_BYTES)), "Free unused files from the ESP or resize it after backup", vec!["Back up important data first".into(), "Inspect ESP (mountvol S: /S) for OEM leftovers; never delete \\EFI\\Microsoft\\Boot".into(), "Resize with a trusted partition tool if genuinely too small".into()]));
    }
    let low_wr: Vec<_> = layout
        .special
        .iter()
        .filter(|p| p.kind == SpecialPartitionKind::WinRe)
        .filter(|p| {
            p.free_bytes.map_or(
                p.partition_bytes > 0 && p.partition_bytes < WINRE_MIN_FREE_BYTES,
                |f| f < WINRE_MIN_FREE_BYTES,
            )
        })
        .collect();
    if !low_wr.is_empty() {
        let title = match low_wr.iter().filter_map(|p| p.free_bytes).min() {
            Some(f) => format!(
                "WinRE recovery partition has less than 250 MB free ({} free)",
                format_bytes(f)
            ),
            None => format!(
                "WinRE recovery partition is smaller than 250 MB ({})",
                format_bytes(low_wr.iter().map(|p| p.partition_bytes).min().unwrap_or(0))
            ),
        };
        let det = low_wr
            .iter()
            .map(|p| {
                let tot = format_bytes(p.volume_bytes.unwrap_or(p.partition_bytes));
                match p.free_bytes {
                    Some(f) => format!(
                        "Disk {} Partition {} (WinRE {WINRE_GPT_TYPE}): {} free of {tot}",
                        p.disk_number,
                        p.partition_number,
                        format_bytes(f)
                    ),
                    None => format!(
                        "Disk {} Partition {} (WinRE {WINRE_GPT_TYPE}): partition size {tot}",
                        p.disk_number, p.partition_number
                    ),
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        let (details, rec, steps) = if low_wr.len() == 1
            && let Some((ex, r, s)) = tailored_winre_guidance(low_wr[0], layout, system_drive)
        {
            (
                format!(
                    "{det}\nMinimum required free space: {}\n{ex}",
                    format_bytes(WINRE_MIN_FREE_BYTES)
                ),
                r,
                s,
            )
        } else {
            (format!("{det}\nMinimum required free space: {}", format_bytes(WINRE_MIN_FREE_BYTES)), "Expand the WinRE partition to at least 250 MB free".into(), vec!["Back up important data first".into(), "Follow Microsoft's WinRE resize steps (reagentc /disable, shrink OS partition, recreate recovery partition, reagentc /enable)".into()])
        };
        issues.push(advice("storage_winre_low_space", module_id, title, Severity::Warning, "Microsoft requires at least 250 MB free in WinRE for security updates (avoids 0x80070643 / 0xc1900104 / 0x800f0922).", details, rec, steps));
    }
    issues
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(default)]
pub struct DiskMedia {
    pub media_type: String,
    pub bus_type: String,
    pub name: String,
}

impl DiskMedia {
    pub fn is_ssd(&self) -> bool {
        let (m, b) = (self.media_type.trim(), self.bus_type.trim());
        matches!(m, "4" | "5")
            || ["SSD", "SCM", "Solid State"]
                .iter()
                .any(|k| m.eq_ignore_ascii_case(k))
            || b == "17"
            || b.eq_ignore_ascii_case("NVMe")
    }
}

/// Reads only the numeric NTFS `DisableDeleteNotify` value, ignoring `ReFS` and localized comments.
pub fn parse_fsutil_trim_disabled(output: &str) -> Option<bool> {
    let parse = |rhs: &str| match rhs.split_whitespace().next()?.parse::<u32>().ok()? {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    };
    let mut generic = None;
    for line in output.lines() {
        let Some((lhs, rhs)) = line.trim().split_once('=') else {
            continue;
        };
        let l = lhs.trim().to_ascii_lowercase();
        if l.starts_with("ntfs") && l.contains("disabledeletenotify") {
            return parse(rhs);
        }
        if l == "disabledeletenotify" && generic.is_none() {
            generic = parse(rhs);
        }
    }
    generic
}

pub fn parse_registry_trim_disabled(output: &str) -> Option<bool> {
    match output
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())?
        .parse::<u32>()
        .ok()?
    {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

fn ssd_trim_disabled_finding(module_id: &str, ssds: &[&DiskMedia], evidence: &str) -> Issue {
    let drives = ssds
        .iter()
        .map(|d| if d.name.is_empty() { "SSD" } else { &d.name })
        .collect::<Vec<_>>()
        .join(", ");
    Issue::new(
        "storage_ssd_trim_disabled",
        module_id,
        "SSD TRIM is disabled for NTFS (DisableDeleteNotify = 1)",
        "Storage & File System",
        Severity::Warning,
        RiskScore::Low,
        "Without TRIM, the SSD cannot reclaim deleted blocks, slowing writes and increasing wear.",
        format!("Detected SSD(s): {drives}\nState: {evidence}"),
        "Re-enable NTFS TRIM with 'fsutil behavior set DisableDeleteNotify 0'",
        vec![
            "Run 'fsutil behavior set DisableDeleteNotify 0'".into(),
            "Verify NTFS DisableDeleteNotify reads back as 0".into(),
        ],
    )
    .with_benefit(RepairBenefit::Disk)
    .with_pace(RepairPace::Quick)
    .with_repair_phase(crate::engine::issue::RepairPhase::StorageAndCleanup)
    .with_fix_kind("storage_ssd_trim_disabled")
}

fn dirty_bit_script(drive: &str) -> String {
    format!(
        "Get-CimInstance -ClassName Win32_Volume -Filter \"DriveLetter='{drive}'\" | ForEach-Object {{ $_.DirtyBitSet }}"
    )
}
pub fn system_drive() -> String {
    crate::utils::cmd::windows_dir()
        .and_then(|d| drive_of(&d.to_string_lossy()))
        .unwrap_or_else(|| "C:".into())
}
fn drive_of(path: &str) -> Option<String> {
    let mut chars = path.chars();
    let letter = chars.next().filter(char::is_ascii_alphabetic)?;
    (chars.next() == Some(':')).then(|| format!("{}:", letter.to_ascii_uppercase()))
}
pub fn parse_dirty_bit_set(output: &str) -> Option<bool> {
    match output.trim() {
        "True" => Some(true),
        "False" => Some(false),
        _ => None,
    }
}

/// Checks only words preceding the dirty keyword on verdict lines naming `volume` so negation never false-positives.
pub fn volume_is_dirty(output: &str) -> bool {
    output.to_lowercase().lines().any(|line| {
        let Some(at) = ["dirty", "fehlerhaft", "beschädigt", "beschaedigt"]
            .iter()
            .filter_map(|w| line.find(w))
            .min()
        else {
            return false;
        };
        let words: Vec<_> = line[..at].split(|c: char| !c.is_alphanumeric()).collect();
        words.contains(&"volume") && !words.iter().any(|w| matches!(*w, "not" | "nicht" | "kein"))
    })
}

fn chkdsk_candidates() -> Vec<PathBuf> {
    let root = crate::utils::cmd::windows_root();
    vec![
        root.join("System32").join("chkdsk.exe"),
        root.join("SysWOW64").join("chkdsk.exe"),
    ]
}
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
