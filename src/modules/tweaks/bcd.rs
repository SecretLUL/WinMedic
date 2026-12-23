//! Boot Configuration Data (BCD) / `msconfig` tweak traps for `{current}`.
//!
//! Pure BCD parsing and trap evaluation live in [`crate::modules::windows_rules::bcd`]
//! so online and offline WinRE checks share one implementation. This module
//! supplies the online WMI script, SMBIOS hardware thread detection, and online
//! `BcdHit` presentation.

pub use crate::modules::windows_rules::bcd::{
    BCD_TYPE_NO_INTEGRITY_CHECKS, BCD_TYPE_NUMPROC, BCD_TYPE_REMOVE_MEMORY, BCD_TYPE_SAFE_BOOT,
    BCD_TYPE_TEST_SIGNING, BCD_TYPE_TRUNCATE_MEMORY, BCD_TYPE_USE_PLATFORM_CLOCK, BcdState,
    parse_bcd_wmi_json, parse_bcdedit_enum,
};
use crate::modules::windows_rules::bcd::{
    BcdElement, BcdEvalMode, BcdTrap, evaluate_bcd,
    parse_bcd_wmi_fallback_cpus as shared_parse_bcd_wmi_fallback_cpus,
};
use std::sync::Arc;

pub const BCD_ID_PREFIX: &str = "tweak_bcd_";
pub const BCD_NUMPROC_ID: &str = "tweak_bcd_numproc";
pub const BCD_TRUNCATE_MEMORY_ID: &str = "tweak_bcd_truncatememory";
pub const BCD_REMOVE_MEMORY_ID: &str = "tweak_bcd_removememory";
pub const BCD_USE_PLATFORM_CLOCK_ID: &str = "tweak_bcd_useplatformclock";
pub const BCD_SAFE_BOOT_ID: &str = "tweak_bcd_safeboot";
pub const BCD_TEST_SIGNING_ID: &str = "tweak_bcd_testsigning";
pub const BCD_NO_INTEGRITY_CHECKS_ID: &str = "tweak_bcd_nointegritychecks";

/// Logical CPU count provider (used as fallback when WMI did not supply one).
/// Returns 0 when unknown so `numproc` never produces a false positive.
pub type CpuCountSource = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Parse the total hardware thread count across all populated central
/// processors from a raw Windows `RSMB` (`GetSystemFirmwareTable`) SMBIOS
/// firmware table.
///
/// SMBIOS Type 4 (`Processor Information`) reports the physical CPU's thread
/// count directly from firmware, so it is unaffected by a BCD `numproc` boot
/// cap (unlike `std::thread::available_parallelism()`). Returns `None` if the
/// table is truncated, has no populated Type 4 central processor entries, or
/// reports zero threads/cores.
pub fn parse_smbios_type4_threads(raw: &[u8]) -> Option<u64> {
    // RawSMBIOSData header: 4 version/method bytes + u32 LE table length.
    let table_len = u32::from_le_bytes(raw.get(4..8)?.try_into().ok()?) as usize;
    let table_end = 8usize.checked_add(table_len)?.min(raw.len());
    let table = raw.get(8..table_end)?;

    let mut pos = 0usize;
    let mut total_threads = 0u64;

    while pos + 4 <= table.len() {
        let struct_type = table[pos];
        let len = table[pos + 1] as usize;
        if len < 4 || pos + len > table.len() {
            break;
        }
        // Type 127 marks End-of-Table.
        if struct_type == 127 {
            break;
        }
        if struct_type == 4 {
            let entry = &table[pos..pos + len];
            // Offset 0x05: Processor Type (0x03 = Central Processor).
            let is_central_cpu = len <= 0x05 || entry[0x05] == 0x03;
            // Offset 0x18: Status bit 6 (0x40) = CPU Socket Populated.
            let is_populated = len <= 0x18 || (entry[0x18] & 0x40) != 0;
            if is_central_cpu && is_populated {
                let threads = if len > 0x25 {
                    let tc = entry[0x25];
                    if tc == 0xFF && len > 0x2F {
                        u16::from_le_bytes([entry[0x2E], entry[0x2F]]) as u64
                    } else {
                        tc as u64
                    }
                } else {
                    0
                };
                let count = if threads > 0 {
                    threads
                } else if len > 0x23 {
                    // Fallback to CoreCount / CoreCount2 when ThreadCount is absent or 0.
                    let cc = entry[0x23];
                    if cc == 0xFF && len > 0x2B {
                        u16::from_le_bytes([entry[0x2A], entry[0x2B]]) as u64
                    } else {
                        cc as u64
                    }
                } else {
                    0
                };
                total_threads = total_threads.saturating_add(count);
            }
        }

        // Advance past the formatted structure and its double-NUL-terminated string set.
        let mut cursor = pos + len;
        let mut found_end = false;
        while cursor + 1 < table.len() {
            if table[cursor] == 0 && table[cursor + 1] == 0 {
                pos = cursor + 2;
                found_end = true;
                break;
            }
            cursor += 1;
        }
        if !found_end {
            break;
        }
    }

    (total_threads > 0).then_some(total_threads)
}

#[cfg(windows)]
fn smbios_hardware_threads() -> Option<u64> {
    use windows_sys::Win32::System::SystemInformation::GetSystemFirmwareTable;
    const RSMB: u32 = u32::from_be_bytes(*b"RSMB");
    // SAFETY: Passing a null buffer with size 0 queries the required byte length per Win32 docs.
    let needed = unsafe { GetSystemFirmwareTable(RSMB, 0, std::ptr::null_mut(), 0) };
    if needed < 8 {
        return None;
    }
    let mut buf = vec![0u8; needed as usize];
    // SAFETY: `buf` is allocated with `needed` bytes and its length matches the size passed.
    let written =
        unsafe { GetSystemFirmwareTable(RSMB, 0, buf.as_mut_ptr().cast(), buf.len() as u32) };
    if written < 8 || written as usize > buf.len() {
        return None;
    }
    parse_smbios_type4_threads(&buf[..written as usize])
}

#[cfg(not(windows))]
fn smbios_hardware_threads() -> Option<u64> {
    None
}

/// Hardware logical CPU count independent of any active BCD `numproc` cap.
///
/// Reads SMBIOS Type 4 `ThreadCount` via `GetSystemFirmwareTable('RSMB')` so a
/// machine already booted with `numproc = N` still reports its real hardware
/// thread count when `bcdedit` fallback runs, taking the max with
/// `std::thread::available_parallelism()`.
pub fn real_cpu_count() -> CpuCountSource {
    Arc::new(|| {
        let os_cpus = std::thread::available_parallelism()
            .map(|n| n.get() as u64)
            .unwrap_or(0);
        smbios_hardware_threads().unwrap_or(0).max(os_cpus)
    })
}

/// Language-independent WMI `ROOT\WMI` `BcdStore` query for `{current}`, plus
/// logical CPU count from `Win32_Processor` (`ThreadCount` from SMBIOS is not
/// capped by `numproc`, so taking the max with `NumberOfLogicalProcessors` and
/// `[Environment]::ProcessorCount` reveals the real hardware thread count).
///
/// The CPU count is queried first so even if `BcdStore` fails and the caller
/// falls back to `bcdedit /enum {current}`, the hardware thread count is still
/// returned in the error JSON.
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

/// One detected BCD tweak trap and the exact `bcdedit /deletevalue` element
/// name that removes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BcdHit {
    pub id: &'static str,
    /// Exact ASCII element name passed to `bcdedit /deletevalue {current} <element>`.
    pub element: &'static str,
    pub title: String,
    pub description: String,
    pub details: String,
    pub recommendation: String,
    /// Security-sensitive or developer-facing switches that may be intentional.
    pub advisory_only_tone: bool,
}

pub(super) fn parse_bcd_wmi_fallback_cpus(stdout: &str) -> u64 {
    shared_parse_bcd_wmi_fallback_cpus(stdout)
}

fn bcd_element_enum(issue_id: &str) -> Option<BcdElement> {
    match issue_id {
        BCD_NUMPROC_ID => Some(BcdElement::NumProc),
        BCD_TRUNCATE_MEMORY_ID => Some(BcdElement::TruncateMemory),
        BCD_REMOVE_MEMORY_ID => Some(BcdElement::RemoveMemory),
        BCD_USE_PLATFORM_CLOCK_ID => Some(BcdElement::UsePlatformClock),
        BCD_SAFE_BOOT_ID => Some(BcdElement::SafeBoot),
        BCD_TEST_SIGNING_ID => Some(BcdElement::TestSigning),
        BCD_NO_INTEGRITY_CHECKS_ID => Some(BcdElement::NoIntegrityChecks),
        _ => None,
    }
}

/// Evaluate `state` using the shared [`evaluate_bcd`] rule engine and map each
/// detected trap to an online [`BcdHit`].
pub fn bcd_hits(state: &BcdState) -> Vec<BcdHit> {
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
            BcdHit {
                id: BCD_NUMPROC_ID,
                element: BcdElement::NumProc.name(),
                title: format!("Boot configuration caps CPU cores at {cap} of {cpus}"),
                description: format!(
                    "The Windows boot entry sets 'numproc = {cap}' while this CPU has {cpus} logical processors. Checking 'Number of processors' in msconfig does not speed up booting; it locks Windows to fewer cores and hurts performance."
                ),
                details: format!(
                    "BCD {{current}} element 0x{BCD_TYPE_NUMPROC:08X} (numproc) = {cap}\nDetected logical processors: {cpus}"
                ),
                recommendation: "Remove the numproc cap from the current boot entry and restart Windows".to_string(),
                advisory_only_tone: false,
            }
        }
        BcdTrap::TruncateMemory { limit_bytes } => {
            let mib = limit_bytes / (1024 * 1024);
            BcdHit {
                id: BCD_TRUNCATE_MEMORY_ID,
                element: BcdElement::TruncateMemory.name(),
                title: "Boot configuration restricts usable RAM (truncatememory)".to_string(),
                description: format!(
                    "The Windows boot entry sets 'truncatememory' ({mib} MiB / 0x{limit_bytes:X}), usually left behind by 'Maximum memory' in msconfig. Windows ignores physical RAM above that address, leaving installed memory unusable."
                ),
                details: format!(
                    "BCD {{current}} element 0x{BCD_TYPE_TRUNCATE_MEMORY:08X} (truncatememory) = 0x{limit_bytes:X} ({limit_bytes} bytes)"
                ),
                recommendation: "Remove truncatememory from the current boot entry and restart Windows".to_string(),
                advisory_only_tone: false,
            }
        }
        BcdTrap::RemoveMemory { removed_mb } => BcdHit {
            id: BCD_REMOVE_MEMORY_ID,
            element: BcdElement::RemoveMemory.name(),
            title: format!("Boot configuration removes {removed_mb} MB of usable RAM (removememory)"),
            description: format!(
                "The Windows boot entry sets 'removememory = {removed_mb}' MB, artificially hiding {removed_mb} MB of physical RAM from Windows."
            ),
            details: format!(
                "BCD {{current}} element 0x{BCD_TYPE_REMOVE_MEMORY:08X} (removememory) = {removed_mb} MB"
            ),
            recommendation: "Remove removememory from the current boot entry and restart Windows".to_string(),
            advisory_only_tone: false,
        },
        BcdTrap::UsePlatformClock => BcdHit {
            id: BCD_USE_PLATFORM_CLOCK_ID,
            element: BcdElement::UsePlatformClock.name(),
            title: "Boot configuration forces HPET platform clock (useplatformclock)".to_string(),
            description: "The Windows boot entry sets 'useplatformclock = Yes', forcing the slow High Precision Event Timer (HPET) instead of the modern CPU TSC timer. Old gaming tweak guides set this; it raises timer latency and can cause stuttering or lower frame rates.".to_string(),
            details: format!(
                "BCD {{current}} element 0x{BCD_TYPE_USE_PLATFORM_CLOCK:08X} (useplatformclock) = true"
            ),
            recommendation: "Remove useplatformclock so Windows chooses the optimal system timer after a restart".to_string(),
            advisory_only_tone: false,
        },
        BcdTrap::SafeBoot { mode } => BcdHit {
            id: BCD_SAFE_BOOT_ID,
            element: BcdElement::SafeBoot.name(),
            title: format!("Boot configuration is locked to Safe Mode ({mode})"),
            description: "The Windows boot entry has 'safeboot' set, so Windows starts in Safe Mode on every restart until the flag is cleared. Leaving it set breaks drivers, audio, networking, and normal startup.".to_string(),
            details: format!(
                "BCD {{current}} element 0x{BCD_TYPE_SAFE_BOOT:08X} (safeboot) = {mode}"
            ),
            recommendation: "Clear the safeboot flag from the current boot entry and restart into normal Windows".to_string(),
            advisory_only_tone: false,
        },
        BcdTrap::TestSigning => BcdHit {
            id: BCD_TEST_SIGNING_ID,
            element: BcdElement::TestSigning.name(),
            title: "Driver test-signing mode is enabled (testsigning)".to_string(),
            description: "The Windows boot entry enables 'testsigning', allowing self-signed test kernel drivers to load. This weakens driver security and causes many anti-cheat systems and DRM apps to refuse to launch. Leave unticked if you deliberately develop or test unsigned drivers. If BitLocker or Windows Device Encryption is enabled, have your 48-digit recovery key ready before changing BCD boot settings (PCR 11).".to_string(),
            details: format!(
                "BCD {{current}} element 0x{BCD_TYPE_TEST_SIGNING:08X} (testsigning) = true"
            ),
            recommendation: "Back up the BCD store, suspend BitLocker for one reboot if enabled, remove testsigning from the current boot entry, and restart Windows (only if not needed for driver development)".to_string(),
            advisory_only_tone: true,
        },
        BcdTrap::NoIntegrityChecks => BcdHit {
            id: BCD_NO_INTEGRITY_CHECKS_ID,
            element: BcdElement::NoIntegrityChecks.name(),
            title: "Kernel driver integrity checks are disabled (nointegritychecks)".to_string(),
            description: "The Windows boot entry sets 'nointegritychecks = Yes', weakening boot/driver signature verification. This reduces kernel security and breaks anti-cheat or protected apps. Leave unticked only if you intentionally require unsigned kernel drivers. If BitLocker or Windows Device Encryption is enabled, have your 48-digit recovery key ready before changing BCD boot settings (PCR 11).".to_string(),
            details: format!(
                "BCD {{current}} element 0x{BCD_TYPE_NO_INTEGRITY_CHECKS:08X} (nointegritychecks) = true"
            ),
            recommendation: "Back up the BCD store, suspend BitLocker for one reboot if enabled, remove nointegritychecks from the current boot entry, and restart Windows".to_string(),
            advisory_only_tone: true,
        },
    })
    .collect()
}

/// Map a `tweak_bcd_*` issue ID to the `bcdedit /deletevalue {current} <element>`
/// name.
pub fn bcd_element_for_issue(issue_id: &str) -> Option<&'static str> {
    bcd_element_enum(issue_id).map(BcdElement::name)
}

/// Whether the element behind `issue_id` is still present/active in `state`
/// after a `bcdedit /deletevalue` repair.
pub fn bcd_element_still_active(state: &BcdState, issue_id: &str) -> bool {
    bcd_element_enum(issue_id).is_some_and(|el| el.is_active(state))
}
