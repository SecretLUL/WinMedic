//! Online BCD / `msconfig` trap presentation, SMBIOS thread probe, and BitLocker PCR-11 guards.

use crate::engine::issue::{Issue, RepairBenefit, RiskScore, Severity};
use crate::modules::Unchecked;
pub use crate::modules::windows_rules::bcd::{
    BCD_TYPE_NO_INTEGRITY_CHECKS, BCD_TYPE_NUMPROC, BCD_TYPE_REMOVE_MEMORY, BCD_TYPE_SAFE_BOOT,
    BCD_TYPE_TEST_SIGNING, BCD_TYPE_TRUNCATE_MEMORY, BCD_TYPE_USE_PLATFORM_CLOCK, BcdState,
    parse_bcd_wmi_json, parse_bcdedit_enum,
};
use crate::modules::windows_rules::bcd::{
    BcdElement, BcdEvalMode, BcdTrap, evaluate_bcd,
    parse_bcd_wmi_fallback_cpus as shared_parse_bcd_wmi_fallback_cpus,
};
use crate::safety::reg_backup::RegBackupManager;
use crate::utils::cmd::CommandRunner;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

pub(super) const BCD_NOT_CHECKED: &str = "Boot configuration (BCD / msconfig) settings were not checked: neither WMI BcdStore nor bcdedit answered.";

pub const BCD_ID_PREFIX: &str = "tweak_bcd_";
pub const BCD_NUMPROC_ID: &str = "tweak_bcd_numproc";
pub const BCD_TRUNCATE_MEMORY_ID: &str = "tweak_bcd_truncatememory";
pub const BCD_REMOVE_MEMORY_ID: &str = "tweak_bcd_removememory";
pub const BCD_USE_PLATFORM_CLOCK_ID: &str = "tweak_bcd_useplatformclock";
pub const BCD_SAFE_BOOT_ID: &str = "tweak_bcd_safeboot";
pub const BCD_TEST_SIGNING_ID: &str = "tweak_bcd_testsigning";
pub const BCD_NO_INTEGRITY_CHECKS_ID: &str = "tweak_bcd_nointegritychecks";

pub type CpuCountSource = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Parses total hardware threads from raw `RSMB` SMBIOS Type 4 entries (unaffected by `numproc`).
pub fn parse_smbios_type4_threads(raw: &[u8]) -> Option<u64> {
    let table_len = u32::from_le_bytes(raw.get(4..8)?.try_into().ok()?) as usize;
    let table = raw.get(8..8usize.checked_add(table_len)?.min(raw.len()))?;
    let (mut pos, mut total) = (0usize, 0u64);
    while pos + 4 <= table.len() {
        let (kind, len) = (table[pos], table[pos + 1] as usize);
        if len < 4 || pos + len > table.len() || kind == 127 {
            break;
        }
        if kind == 4 {
            let e = &table[pos..pos + len];
            let cpu = len <= 0x05 || e[0x05] == 0x03;
            let pop = len <= 0x18 || (e[0x18] & 0x40) != 0;
            if cpu && pop {
                let read_cnt = |o1, o2| {
                    if len <= o1 {
                        0
                    } else if e[o1] == 0xFF && len > o2 + 1 {
                        u16::from_le_bytes([e[o2], e[o2 + 1]]) as u64
                    } else {
                        e[o1] as u64
                    }
                };
                let t = read_cnt(0x25, 0x2E);
                total = total.saturating_add(if t > 0 { t } else { read_cnt(0x23, 0x2A) });
            }
        }
        let mut cur = pos + len;
        let Some(end) =
            (cur..table.len().saturating_sub(1)).find(|&i| table[i] == 0 && table[i + 1] == 0)
        else {
            break;
        };
        cur = end + 2;
        pos = cur;
    }
    (total > 0).then_some(total)
}

#[cfg(windows)]
fn smbios_hardware_threads() -> Option<u64> {
    use windows_sys::Win32::System::SystemInformation::GetSystemFirmwareTable;
    const RSMB: u32 = u32::from_be_bytes(*b"RSMB");
    // SAFETY: Null buffer with size 0 queries required length per Win32 docs.
    let needed = unsafe { GetSystemFirmwareTable(RSMB, 0, std::ptr::null_mut(), 0) };
    if needed < 8 {
        return None;
    }
    let mut buf = vec![0u8; needed as usize];
    // SAFETY: `buf` length matches the buffer size passed.
    let written =
        unsafe { GetSystemFirmwareTable(RSMB, 0, buf.as_mut_ptr().cast(), buf.len() as u32) };
    (written >= 8 && written as usize <= buf.len())
        .then(|| parse_smbios_type4_threads(&buf[..written as usize]))
        .flatten()
}

#[cfg(not(windows))]
fn smbios_hardware_threads() -> Option<u64> {
    None
}

pub fn real_cpu_count() -> CpuCountSource {
    Arc::new(|| {
        let os = std::thread::available_parallelism()
            .map(|n| n.get() as u64)
            .unwrap_or(0);
        smbios_hardware_threads().unwrap_or(0).max(os)
    })
}

/// Queries CPU thread count before `BcdStore` so `bcdedit` fallback keeps real hardware threads.
pub(super) const BCD_WMI_SCRIPT: &str = r#"$cpus = [uint64][Environment]::ProcessorCount
try {
  $procs = @(Get-CimInstance -ClassName Win32_Processor -ErrorAction Stop)
  $tc = [uint64]0; $lp = [uint64]0
  foreach ($p in $procs) {
    if ($null -ne $p.ThreadCount) { $tc += [uint64]$p.ThreadCount }
    if ($null -ne $p.NumberOfLogicalProcessors) { $lp += [uint64]$p.NumberOfLogicalProcessors }
  }
  if ($tc -gt $cpus) { $cpus = $tc }
  if ($lp -gt $cpus) { $cpus = $lp }
} catch {}
try {
  $cls = Get-CimClass -Namespace 'root/wmi' -ClassName BcdStore -ErrorAction Stop
  $sr = Invoke-CimMethod -CimClass $cls -MethodName OpenStore -Arguments @{ File = '' } -ErrorAction Stop
  if (-not $sr.ReturnValue -or -not $sr.Store) { throw 'OpenStore failed' }
  $or = Invoke-CimMethod -InputObject $sr.Store -MethodName OpenObject -Arguments @{ Id = '{fa926493-6f1c-4193-a414-58f0b2456d1e}' } -ErrorAction Stop
  if (-not $or.ReturnValue -or -not $or.Object) { throw 'OpenObject failed' }
  $er = Invoke-CimMethod -InputObject $or.Object -MethodName EnumerateElements -ErrorAction Stop
  if (-not $er.ReturnValue) { throw 'EnumerateElements failed' }
  $els = @($er.Elements | ForEach-Object {
    $obj = [ordered]@{ type = [uint32]$_.Type }
    if ($null -ne $_.PSObject.Properties['Integer'] -and $null -ne $_.Integer) { $obj['integer'] = [string]$_.Integer }
    if ($null -ne $_.PSObject.Properties['Boolean'] -and $null -ne $_.Boolean) { $obj['boolean'] = [bool]$_.Boolean }
    [PSCustomObject]$obj
  })
  [PSCustomObject]@{ ok = $true; logical_cpus = $cpus; elements = $els } | ConvertTo-Json -Depth 4 -Compress
} catch {
  [PSCustomObject]@{ ok = $false; logical_cpus = $cpus; error = $_.Exception.Message } | ConvertTo-Json -Compress
}"#;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BcdHit {
    pub id: &'static str,
    pub element: &'static str,
    pub title: String,
    pub description: String,
    pub details: String,
    pub recommendation: String,
    pub advisory_only_tone: bool,
}

pub(super) fn parse_bcd_wmi_fallback_cpus(stdout: &str) -> u64 {
    shared_parse_bcd_wmi_fallback_cpus(stdout)
}

fn bcd_element_enum(issue_id: &str) -> Option<BcdElement> {
    use BcdElement::*;
    [
        (BCD_NUMPROC_ID, NumProc),
        (BCD_TRUNCATE_MEMORY_ID, TruncateMemory),
        (BCD_REMOVE_MEMORY_ID, RemoveMemory),
        (BCD_USE_PLATFORM_CLOCK_ID, UsePlatformClock),
        (BCD_SAFE_BOOT_ID, SafeBoot),
        (BCD_TEST_SIGNING_ID, TestSigning),
        (BCD_NO_INTEGRITY_CHECKS_ID, NoIntegrityChecks),
    ]
    .into_iter()
    .find_map(|(id, el)| (id == issue_id).then_some(el))
}

pub fn bcd_hits(state: &BcdState) -> Vec<BcdHit> {
    let hit = |id, el: BcdElement, title, description, details, recommendation, adv| BcdHit {
        id,
        element: el.name(),
        title,
        description,
        details,
        recommendation,
        advisory_only_tone: adv,
    };
    evaluate_bcd(
        state,
        BcdEvalMode::Online {
            logical_cpus: state.logical_cpus,
        },
    )
    .into_iter()
    .map(|trap| match trap {
        BcdTrap::NumProc { cap, logical_cpus } => {
            let cpus = logical_cpus.unwrap_or(state.logical_cpus);
            hit(
                BCD_NUMPROC_ID, BcdElement::NumProc,
                format!("Boot configuration caps CPU cores at {cap} of {cpus}"),
                format!("The Windows boot entry sets 'numproc = {cap}' while this CPU has {cpus} logical processors. Checking 'Number of processors' in msconfig does not speed up booting; it locks Windows to fewer cores and hurts performance."),
                format!("BCD {{current}} element 0x{BCD_TYPE_NUMPROC:08X} (numproc) = {cap}\nDetected logical processors: {cpus}"),
                "Remove the numproc cap from the current boot entry and restart Windows".into(), false,
            )
        }
        BcdTrap::TruncateMemory { limit_bytes } => hit(
            BCD_TRUNCATE_MEMORY_ID, BcdElement::TruncateMemory,
            "Boot configuration restricts usable RAM (truncatememory)".into(),
            format!("The Windows boot entry sets 'truncatememory' ({} MiB / 0x{limit_bytes:X}), usually left behind by 'Maximum memory' in msconfig. Windows ignores physical RAM above that address, leaving installed memory unusable.", limit_bytes / (1024 * 1024)),
            format!("BCD {{current}} element 0x{BCD_TYPE_TRUNCATE_MEMORY:08X} (truncatememory) = 0x{limit_bytes:X} ({limit_bytes} bytes)"),
            "Remove truncatememory from the current boot entry and restart Windows".into(), false,
        ),
        BcdTrap::RemoveMemory { removed_mb } => hit(
            BCD_REMOVE_MEMORY_ID, BcdElement::RemoveMemory,
            format!("Boot configuration removes {removed_mb} MB of usable RAM (removememory)"),
            format!("The Windows boot entry sets 'removememory = {removed_mb}' MB, artificially hiding {removed_mb} MB of physical RAM from Windows."),
            format!("BCD {{current}} element 0x{BCD_TYPE_REMOVE_MEMORY:08X} (removememory) = {removed_mb} MB"),
            "Remove removememory from the current boot entry and restart Windows".into(), false,
        ),
        BcdTrap::UsePlatformClock => hit(
            BCD_USE_PLATFORM_CLOCK_ID, BcdElement::UsePlatformClock,
            "Boot configuration forces HPET platform clock (useplatformclock)".into(),
            "The Windows boot entry sets 'useplatformclock = Yes', forcing the slow High Precision Event Timer (HPET) instead of the modern CPU TSC timer. Old gaming tweak guides set this; it raises timer latency and can cause stuttering or lower frame rates.".into(),
            format!("BCD {{current}} element 0x{BCD_TYPE_USE_PLATFORM_CLOCK:08X} (useplatformclock) = true"),
            "Remove useplatformclock so Windows chooses the optimal system timer after a restart".into(), false,
        ),
        BcdTrap::SafeBoot { mode } => hit(
            BCD_SAFE_BOOT_ID, BcdElement::SafeBoot,
            format!("Boot configuration is locked to Safe Mode ({mode})"),
            "The Windows boot entry has 'safeboot' set, so Windows starts in Safe Mode on every restart until the flag is cleared. Leaving it set breaks drivers, audio, networking, and normal startup.".into(),
            format!("BCD {{current}} element 0x{BCD_TYPE_SAFE_BOOT:08X} (safeboot) = {mode}"),
            "Clear the safeboot flag from the current boot entry and restart into normal Windows".into(), false,
        ),
        BcdTrap::TestSigning => hit(
            BCD_TEST_SIGNING_ID, BcdElement::TestSigning,
            "Driver test-signing mode is enabled (testsigning)".into(),
            "The Windows boot entry enables 'testsigning', allowing self-signed test kernel drivers to load. This weakens driver security and causes many anti-cheat systems and DRM apps to refuse to launch. Leave unticked if you deliberately develop or test unsigned drivers. If BitLocker or Windows Device Encryption is enabled, have your 48-digit recovery key ready before changing BCD boot settings (PCR 11).".into(),
            format!("BCD {{current}} element 0x{BCD_TYPE_TEST_SIGNING:08X} (testsigning) = true"),
            "Back up the BCD store, suspend BitLocker for one reboot if enabled, remove testsigning from the current boot entry, and restart Windows (only if not needed for driver development)".into(), true,
        ),
        BcdTrap::NoIntegrityChecks => hit(
            BCD_NO_INTEGRITY_CHECKS_ID, BcdElement::NoIntegrityChecks,
            "Kernel driver integrity checks are disabled (nointegritychecks)".into(),
            "The Windows boot entry sets 'nointegritychecks = Yes', weakening boot/driver signature verification. This reduces kernel security and breaks anti-cheat or protected apps. Leave unticked only if you intentionally require unsigned kernel drivers. If BitLocker or Windows Device Encryption is enabled, have your 48-digit recovery key ready before changing BCD boot settings (PCR 11).".into(),
            format!("BCD {{current}} element 0x{BCD_TYPE_NO_INTEGRITY_CHECKS:08X} (nointegritychecks) = true"),
            "Back up the BCD store, suspend BitLocker for one reboot if enabled, remove nointegritychecks from the current boot entry, and restart Windows".into(), true,
        ),
    })
    .collect()
}

pub fn bcd_element_for_issue(issue_id: &str) -> Option<&'static str> {
    bcd_element_enum(issue_id).map(BcdElement::name)
}

pub fn bcd_element_still_active(state: &BcdState, issue_id: &str) -> bool {
    bcd_element_enum(issue_id).is_some_and(|el| el.is_active(state))
}

pub(crate) fn system_drive_letter(windows_root: &Path) -> String {
    windows_root
        .to_string_lossy()
        .get(..2)
        .filter(|d| d.as_bytes()[0].is_ascii_alphabetic() && d.as_bytes()[1] == b':')
        .unwrap_or("C:")
        .to_ascii_uppercase()
}

pub(crate) async fn bitlocker_system_volume_protected(
    runner: &dyn CommandRunner,
    drive: &str,
) -> Option<bool> {
    let script = format!(
        "try {{ $v = Get-CimInstance -Namespace root/CIMV2/Security/MicrosoftVolumeEncryption -ClassName Win32_EncryptableVolume -Filter \"DriveLetter='{drive}'\" -ErrorAction Stop; if ($null -eq $v) {{ 'OFF' }} elseif ([int]$v.ProtectionStatus -eq 1) {{ 'PROTECTED' }} else {{ 'OFF' }} }} catch {{ 'UNKNOWN' }}"
    );
    match runner
        .query_powershell(&script, Duration::from_secs(15))
        .await
        .ok()?
        .stdout
        .trim()
    {
        "PROTECTED" => Some(true),
        "OFF" => Some(false),
        _ => None,
    }
}

pub(crate) struct BitLockerSuspension {
    pub note: String,
    pub suspended_drive: Option<String>,
}

impl BitLockerSuspension {
    pub(crate) fn none() -> Self {
        Self {
            note: String::new(),
            suspended_drive: None,
        }
    }

    /// Re-enable only when `bcdedit` itself failed; never after a successful BCD mutation.
    pub(crate) async fn rollback_on_error(
        &self,
        runner: &dyn CommandRunner,
        err: String,
    ) -> String {
        let Some(drive) = self.suspended_drive.as_deref() else {
            return err;
        };
        let warn = |reason: String| {
            format!(
                "{err} WARNING: BitLocker protectors remain suspended on {drive} because re-enabling them failed ({reason}). Run `manage-bde -protectors -enable {drive}` from an elevated prompt to restore BitLocker protection."
            )
        };
        match runner
            .run(
                "manage-bde.exe",
                &["-protectors", "-enable", drive],
                Duration::from_secs(15),
            )
            .await
        {
            Ok(out) if out.success => {
                format!("{err} BitLocker protection on {drive} was re-enabled.")
            }
            Ok(out) => {
                let d = [out.stderr.trim(), out.stdout.trim()]
                    .join(" ")
                    .trim()
                    .to_string();
                warn(if d.is_empty() {
                    format!("exit code {:?}", out.exit_code)
                } else {
                    format!("exit code {:?}: {d}", out.exit_code)
                })
            }
            Err(e) => warn(e),
        }
    }

    /// Keeps `-rc 1` suspension active on verify errors to avoid PCR-11 recovery.
    pub(crate) fn keep_suspended_on_verify_error(&self, err: String) -> String {
        match self.suspended_drive.as_deref() {
            Some(drive) => format!(
                "{err} BitLocker protection on {drive} remains suspended for one reboot because bcdedit already succeeded (re-enabling it after a BCD change can trigger BitLocker recovery)."
            ),
            None => format!("{err}{}", self.note),
        }
    }
}

pub(crate) async fn suspend_bitlocker_for_bcd_change(
    runner: &dyn CommandRunner,
    windows_root: &Path,
    action: &str,
) -> Result<BitLockerSuspension, String> {
    let drive = system_drive_letter(windows_root);
    match bitlocker_system_volume_protected(runner, &drive).await {
        Some(true) => {
            let out = runner
                .run("manage-bde.exe", &["-protectors", "-disable", &drive, "-rc", "1"], Duration::from_secs(15))
                .await
                .map_err(|e| format!("Aborted: BitLocker protection is active on {drive} and could not be suspended for one reboot ({e}). Suspend BitLocker or have your 48-digit recovery key ready before {action}. Nothing was changed."))?;
            if !out.success {
                return Err(format!("Aborted: BitLocker protection is active on {drive} and could not be suspended for one reboot (exit code {:?}): {}. Suspend BitLocker or have your 48-digit recovery key ready before {action}. Nothing was changed.", out.exit_code, [out.stderr.trim(), out.stdout.trim()].join(" ").trim()));
            }
            Ok(BitLockerSuspension {
                note: format!(" BitLocker protection on {drive} was suspended for one reboot."),
                suspended_drive: Some(drive),
            })
        }
        Some(false) => Ok(BitLockerSuspension::none()),
        None => Ok(BitLockerSuspension {
            note: " Note: BitLocker status could not be verified — if BitLocker or Device Encryption is active, keep your 48-digit recovery key handy before restarting.".into(),
            suspended_drive: None,
        }),
    }
}

pub(crate) async fn export_bcd_backup(
    runner: &dyn CommandRunner,
    backup_dir: &Path,
    label: &str,
) -> Result<PathBuf, String> {
    let stamp = chrono::Local::now().format("%Y%m%d_%H%M%S");
    // Keep _folder alive across bcdedit so the backup dir stays pinned without FILE_SHARE_DELETE.
    let (_folder, path) = RegBackupManager::with_dir(backup_dir.to_path_buf())
        .reserve_file_path(&format!("bcd_{stamp}_{label}"), "bak")
        .map_err(|e| {
            format!("Aborted: BCD backup folder could not be prepared ({e}). Nothing was changed.")
        })?;
    let arg = path.to_string_lossy().into_owned();
    let out = runner
        .run("bcdedit.exe", &["/export", &arg], Duration::from_secs(15))
        .await?;
    if !out.success {
        return Err(format!(
            "Aborted: bcdedit /export failed (exit code {:?}): {}. Nothing was changed.",
            out.exit_code,
            [out.stderr.trim(), out.stdout.trim()].join(" ").trim()
        ));
    }
    Ok(path)
}

/// Runs a `bcdedit.exe` mutation with optional PCR-11 suspension and rollback only on `bcdedit` failure.
pub(crate) async fn run_bitlocker_guarded_bcd_mutation<F, Fut>(
    runner: &dyn CommandRunner,
    windows_root: &Path,
    bitlocker_action: Option<&str>,
    bcdedit_args: &[&str],
    verify: F,
) -> Result<BitLockerSuspension, String>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<(), String>>,
{
    let bl = match bitlocker_action {
        Some(action) => suspend_bitlocker_for_bcd_change(runner, windows_root, action).await?,
        None => BitLockerSuspension::none(),
    };
    let res = match runner
        .run("bcdedit.exe", bcdedit_args, Duration::from_secs(15))
        .await
    {
        Ok(out) if out.success => Ok(()),
        Ok(out) => Err(format!(
            "bcdedit {} failed (exit code {:?}): {}",
            bcdedit_args.join(" "),
            out.exit_code,
            [out.stderr.trim(), out.stdout.trim()].join(" ").trim()
        )),
        Err(e) => Err(e),
    };
    if let Err(err) = res {
        return Err(bl.rollback_on_error(runner, err).await);
    }
    if let Err(err) = verify().await {
        return Err(bl.keep_suspended_on_verify_error(err));
    }
    Ok(bl)
}

async fn read_bcd_state(runner: &dyn CommandRunner, cpu_count: u64) -> Result<BcdState, String> {
    let (wmi_err, wmi_cpus) = match runner
        .query_powershell(BCD_WMI_SCRIPT, Duration::from_secs(20))
        .await
    {
        Ok(o) if o.success => match parse_bcd_wmi_json(&o.stdout) {
            Ok(s) => return Ok(s),
            Err(e) => (e, parse_bcd_wmi_fallback_cpus(&o.stdout)),
        },
        Ok(o) => (
            format!(
                "BcdStore WMI failed ({:?}): {}",
                o.exit_code,
                o.stderr.trim()
            ),
            0,
        ),
        Err(e) => (e, 0),
    };
    let o = runner
        .run(
            "bcdedit.exe",
            &["/enum", "{current}"],
            Duration::from_secs(15),
        )
        .await
        .map_err(|e| format!("{wmi_err}; bcdedit: {e}"))?;
    if !o.success {
        return Err(format!("{wmi_err}; bcdedit failed ({:?})", o.exit_code));
    }
    parse_bcdedit_enum(&o.stdout, wmi_cpus.max(cpu_count)).map_err(|e| format!("{wmi_err}; {e}"))
}

pub(super) async fn scan(
    runner: &dyn CommandRunner,
    backup_dir: &Path,
    cpu_count: u64,
    not_checked: &Unchecked,
) -> Vec<Issue> {
    let Ok(state) = read_bcd_state(runner, cpu_count).await else {
        not_checked.push(BCD_NOT_CHECKED);
        return vec![];
    };
    bcd_hits(&state)
        .into_iter()
        .map(|h| {
            let mut steps = vec![format!("Back up the current BCD store via bcdedit /export into {}", backup_dir.display())];
            if matches!(h.id, BCD_TEST_SIGNING_ID | BCD_NO_INTEGRITY_CHECKS_ID) {
                steps.push("Suspend BitLocker protection for one reboot if active (manage-bde -protectors -disable <drive> -rc 1)".into());
            }
            steps.extend([
                format!("bcdedit /deletevalue {{current}} {}", h.element),
                format!("Read {{current}} back and confirm '{}' is cleared", h.element),
                "Restart Windows for the boot configuration change to take effect".into(),
            ]);
            let mut i = super::tweak_issue(
                h.id,
                h.title,
                if h.id == BCD_TEST_SIGNING_ID { Severity::Info } else { Severity::Warning },
                RiskScore::High,
                h.description,
                h.details,
                h.recommendation,
                steps,
            )
            .with_requires_reboot(true);
            if let Some(b) = match h.id {
                BCD_TRUNCATE_MEMORY_ID | BCD_REMOVE_MEMORY_ID => Some(RepairBenefit::Memory),
                BCD_SAFE_BOOT_ID => Some(RepairBenefit::FreshStart),
                BCD_NUMPROC_ID | BCD_USE_PLATFORM_CLOCK_ID => Some(RepairBenefit::WindowsParts),
                _ => None,
            } {
                i = i.with_benefit(b);
            }
            i.is_selected = false;
            i
        })
        .collect()
}

pub(super) async fn fix(
    issue_id: &str,
    runner: &dyn CommandRunner,
    backup_dir: &Path,
    windows_root: &Path,
    cpu_count: u64,
) -> Result<String, String> {
    let element = bcd_element_for_issue(issue_id)
        .ok_or_else(|| format!("Unknown BCD issue id: {issue_id}"))?;
    if !bcd_element_still_active(&read_bcd_state(runner, cpu_count).await?, issue_id) {
        return Ok(format!(
            "'{element}' is no longer active in {{current}} - nothing to change."
        ));
    }
    let bak = export_bcd_backup(runner, backup_dir, element).await?;
    let bl_action = matches!(issue_id, BCD_TEST_SIGNING_ID | BCD_NO_INTEGRITY_CHECKS_ID)
        .then(|| format!("removing '{element}'"));
    let bl = run_bitlocker_guarded_bcd_mutation(
        runner,
        windows_root,
        bl_action.as_deref(),
        &["/deletevalue", "{current}", element],
        || async {
            if bcd_element_still_active(&read_bcd_state(runner, cpu_count).await?, issue_id) {
                return Err(format!(
                    "bcdedit accepted the delete, but '{element}' is still active."
                ));
            }
            Ok(())
        },
    )
    .await?;
    Ok(format!(
        "Removed '{element}' from {{current}}. Backup saved to {}.{} Restart Windows.",
        bak.display(),
        bl.note
    ))
}
