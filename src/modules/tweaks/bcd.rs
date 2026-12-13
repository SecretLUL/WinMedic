//! Boot Configuration Data (BCD) / `msconfig` tweak traps for `{current}`.
//!
//! Tuning guides and `msconfig` -> Boot -> Advanced Options write boot-loader
//! overrides into the `{current}` BCD entry (`numproc`, `truncatememory`,
//! `useplatformclock`, `safeboot`, `testsigning`, `nointegritychecks`).
//! Primary inspection queries WMI `ROOT\WMI` `BcdStore` using official
//! Microsoft `BcdElementType` numeric IDs (100% language-independent). When
//! WMI is unavailable, a read-only `bcdedit.exe /enum {current}` fallback
//! parses unambiguous ASCII element names safely.

use serde::Deserialize;
use std::sync::Arc;

// Official Microsoft `BcdElementType` values (`BcdLibraryElementTypes` = 0x1...,
// `BcdOSLoaderElementTypes` = 0x2...; format nibble 0x5 = Integer, 0x6 = Boolean).
/// `BcdOSLoaderInteger_NumberOfProcessors` (`numproc`).
pub const BCD_TYPE_NUMPROC: u32 = 0x2500_0061;
/// `BcdLibraryInteger_TruncatePhysicalMemory` (`truncatememory`, set by
/// `msconfig` "Maximum memory").
pub const BCD_TYPE_TRUNCATE_MEMORY: u32 = 0x1500_0007;
/// `BcdOSLoaderInteger_RemoveMemory` (`removememory`).
pub const BCD_TYPE_REMOVE_MEMORY: u32 = 0x2500_0031;
/// `BcdOSLoaderBoolean_UsePlatformClock` (`useplatformclock`, forces HPET).
pub const BCD_TYPE_USE_PLATFORM_CLOCK: u32 = 0x2600_00A2;
/// `BcdOSLoaderInteger_SafeBoot` (`safeboot`: 0=Minimal, 1=Network, 2=DsRepair).
pub const BCD_TYPE_SAFE_BOOT: u32 = 0x2500_0080;
/// `BcdLibraryBoolean_AllowPrereleaseSignatures` (`testsigning`).
pub const BCD_TYPE_TEST_SIGNING: u32 = 0x1600_0049;
/// `BcdLibraryBoolean_DisableIntegrityChecks` (`nointegritychecks`).
pub const BCD_TYPE_NO_INTEGRITY_CHECKS: u32 = 0x1600_0048;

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
    let needed = unsafe { GetSystemFirmwareTable(RSMB, 0, std::ptr::null_mut(), 0) };
    if needed < 8 {
        return None;
    }
    let mut buf = vec![0u8; needed as usize];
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

/// Parsed BCD settings of `{current}` relevant to tweak traps.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BcdState {
    /// Hardware logical CPU count reported alongside the query (`0` if unknown).
    pub logical_cpus: u64,
    pub numproc: Option<u64>,
    pub truncatememory: Option<u64>,
    pub removememory: Option<u64>,
    pub useplatformclock: Option<bool>,
    /// SafeBoot mode label or numeric ID when present.
    pub safeboot: Option<String>,
    pub testsigning: Option<bool>,
    pub nointegritychecks: Option<bool>,
}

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

#[derive(Debug, Deserialize)]
struct RawBcdResponse {
    ok: bool,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    logical_cpus: Option<u64>,
    #[serde(default)]
    elements: serde_json::Value,
}

#[derive(Debug, Deserialize)]
struct RawBcdElement {
    #[serde(rename = "type")]
    element_type: u32,
    #[serde(default)]
    integer: Option<serde_json::Value>,
    #[serde(default)]
    boolean: Option<bool>,
}

fn parse_u64_value(val: &serde_json::Value) -> Option<u64> {
    match val {
        serde_json::Value::Number(n) => n.as_u64(),
        serde_json::Value::String(s) => parse_bcd_integer(s),
        _ => None,
    }
}

/// Parse a decimal or `0x`-prefixed hexadecimal BCD integer.
pub fn parse_bcd_integer(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<u64>().ok()
    }
}

fn safeboot_mode_label(code: u64) -> String {
    match code {
        0 => "Minimal (0)".to_string(),
        1 => "Network (1)".to_string(),
        2 => "DsRepair (2)".to_string(),
        other => format!("mode {other}"),
    }
}

/// Parse the JSON emitted by [`BCD_WMI_SCRIPT`].
pub fn parse_bcd_wmi_json(stdout: &str) -> Result<BcdState, String> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Err("BcdStore WMI query returned empty output".to_string());
    }
    let resp: RawBcdResponse =
        serde_json::from_str(trimmed).map_err(|e| format!("Could not parse BcdStore JSON: {e}"))?;
    if !resp.ok {
        return Err(resp
            .error
            .unwrap_or_else(|| "BcdStore WMI query failed".to_string()));
    }

    let raw_elements: Vec<RawBcdElement> = match resp.elements {
        serde_json::Value::Null => Vec::new(),
        serde_json::Value::Array(arr) => serde_json::from_value(serde_json::Value::Array(arr))
            .map_err(|e| format!("Invalid BcdStore elements array: {e}"))?,
        obj @ serde_json::Value::Object(_) => {
            vec![
                serde_json::from_value(obj)
                    .map_err(|e| format!("Invalid BcdStore element object: {e}"))?,
            ]
        }
        other => {
            return Err(format!("Unexpected BcdStore elements payload: {other}"));
        }
    };

    let mut state = BcdState {
        logical_cpus: resp.logical_cpus.unwrap_or(0),
        ..Default::default()
    };

    for el in raw_elements {
        match el.element_type {
            BCD_TYPE_NUMPROC => {
                state.numproc = el.integer.as_ref().and_then(parse_u64_value);
            }
            BCD_TYPE_TRUNCATE_MEMORY => {
                state.truncatememory = el.integer.as_ref().and_then(parse_u64_value);
            }
            BCD_TYPE_REMOVE_MEMORY => {
                state.removememory = el.integer.as_ref().and_then(parse_u64_value);
            }
            BCD_TYPE_USE_PLATFORM_CLOCK => {
                state.useplatformclock = el.boolean;
            }
            BCD_TYPE_SAFE_BOOT => {
                state.safeboot = el
                    .integer
                    .as_ref()
                    .and_then(parse_u64_value)
                    .map(safeboot_mode_label);
            }
            BCD_TYPE_TEST_SIGNING => {
                state.testsigning = el.boolean;
            }
            BCD_TYPE_NO_INTEGRITY_CHECKS => {
                state.nointegritychecks = el.boolean;
            }
            _ => {}
        }
    }

    Ok(state)
}

/// Extract `logical_cpus` reported alongside a failed [`BCD_WMI_SCRIPT`] JSON
/// response so the `bcdedit` fallback can still use `Win32_Processor` hardware
/// thread count when `root/cimv2` succeeded even though `root/wmi` `BcdStore`
/// failed.
pub(super) fn parse_bcd_wmi_fallback_cpus(stdout: &str) -> u64 {
    serde_json::from_str::<RawBcdResponse>(stdout.trim())
        .ok()
        .and_then(|resp| resp.logical_cpus)
        .unwrap_or(0)
}

/// Parse an unambiguous boolean token printed by `bcdedit /enum {current}`.
/// Returns `None` for unrecognized localized text so we fail safe instead of
/// inventing a finding.
fn parse_bcdedit_bool(value: &str) -> Option<bool> {
    match value.trim().to_lowercase().as_str() {
        "yes" | "true" | "on" | "1" | "ja" | "oui" | "sí" | "si" | "sim" | "sì" | "tak" | "да"
        | "da" | "так" | "ano" | "áno" | "evet" | "igen" | "kyllä" | "ναι" | "はい" | "是"
        | "예" => Some(true),
        "no" | "false" | "off" | "0" | "nein" | "nee" | "nej" | "nei" | "non" | "não" | "nao"
        | "nie" | "нет" | "ні" | "ne" | "hayır" | "hayir" | "nem" | "ei" | "nu" | "όχι"
        | "いいえ" | "否" | "아니요" | "아니오" => Some(false),
        _ => None,
    }
}

/// Fallback parser for `bcdedit.exe /enum {current}`.
///
/// BCD tweak element names (`numproc`, `truncatememory`, `useplatformclock`,
/// `safeboot`, `testsigning`, `nointegritychecks`) are language-neutral ASCII
/// across Windows display languages, whereas standard row labels like
/// `identifier` / `device` / `path` are localized (`Bezeichner` / `Gerät` /
/// `Pfad` on German Windows). To recognize a healthy `{current}` dump in any
/// display language, `saw_bcd_entry` checks language-independent values such as
/// `{current}`, `{fa926493-6f1c-4193-a414-58f0b2456d1e}`, `partition=`, `vhd=`,
/// and `\winload.` in addition to ASCII element names.
pub fn parse_bcdedit_enum(stdout: &str, logical_cpus: u64) -> Result<BcdState, String> {
    let mut state = BcdState {
        logical_cpus,
        ..Default::default()
    };
    let mut saw_bcd_entry = false;

    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(name) = parts.next() else {
            continue;
        };
        let rest = line[name.len()..].trim();
        if rest.is_empty() {
            continue;
        }
        let rest_lower = rest.to_ascii_lowercase();
        if rest_lower == "{current}"
            || rest_lower == "{fa926493-6f1c-4193-a414-58f0b2456d1e}"
            || rest_lower.starts_with("partition=")
            || rest_lower.starts_with("vhd=")
            || rest_lower.contains(r"\winload.")
        {
            saw_bcd_entry = true;
        }
        match name.to_ascii_lowercase().as_str() {
            "identifier" | "device" | "path" | "osdevice" | "systemroot" => {
                saw_bcd_entry = true;
            }
            "numproc" => {
                saw_bcd_entry = true;
                state.numproc = parse_bcd_integer(rest);
            }
            "truncatememory" => {
                saw_bcd_entry = true;
                state.truncatememory = parse_bcd_integer(rest);
            }
            "removememory" => {
                saw_bcd_entry = true;
                state.removememory = parse_bcd_integer(rest);
            }
            "useplatformclock" => {
                saw_bcd_entry = true;
                state.useplatformclock = parse_bcdedit_bool(rest);
            }
            "safeboot" => {
                saw_bcd_entry = true;
                state.safeboot = Some(rest.to_string());
            }
            "testsigning" => {
                saw_bcd_entry = true;
                state.testsigning = parse_bcdedit_bool(rest);
            }
            "nointegritychecks" => {
                saw_bcd_entry = true;
                state.nointegritychecks = parse_bcdedit_bool(rest);
            }
            _ => {}
        }
    }

    if !saw_bcd_entry {
        return Err("bcdedit /enum {current} returned no recognizable BCD entry".to_string());
    }
    Ok(state)
}

/// Evaluate `state` and return every BCD tweak trap present on `{current}`.
pub fn bcd_hits(state: &BcdState) -> Vec<BcdHit> {
    let mut hits = Vec::new();

    // Only flag `numproc` when it actually caps logical CPUs below hardware count.
    if let Some(cap) = state.numproc
        && cap > 0
        && state.logical_cpus > 0
        && cap < state.logical_cpus
    {
        hits.push(BcdHit {
            id: BCD_NUMPROC_ID,
            element: "numproc",
            title: format!("Boot configuration caps CPU cores at {cap} of {}", state.logical_cpus),
            description: format!(
                "The Windows boot entry sets 'numproc = {cap}' while this CPU has {} logical processors. Checking 'Number of processors' in msconfig does not speed up booting; it locks Windows to fewer cores and hurts performance.",
                state.logical_cpus
            ),
            details: format!(
                "BCD {{current}} element 0x{BCD_TYPE_NUMPROC:08X} (numproc) = {cap}\nDetected logical processors: {}",
                state.logical_cpus
            ),
            recommendation: "Remove the numproc cap from the current boot entry and restart Windows".to_string(),
            advisory_only_tone: false,
        });
    }

    if let Some(limit) = state.truncatememory {
        let mib = limit / (1024 * 1024);
        hits.push(BcdHit {
            id: BCD_TRUNCATE_MEMORY_ID,
            element: "truncatememory",
            title: "Boot configuration restricts usable RAM (truncatememory)".to_string(),
            description: format!(
                "The Windows boot entry sets 'truncatememory' ({mib} MiB / 0x{limit:X}), usually left behind by 'Maximum memory' in msconfig. Windows ignores physical RAM above that address, leaving installed memory unusable."
            ),
            details: format!(
                "BCD {{current}} element 0x{BCD_TYPE_TRUNCATE_MEMORY:08X} (truncatememory) = 0x{limit:X} ({limit} bytes)"
            ),
            recommendation: "Remove truncatememory from the current boot entry and restart Windows".to_string(),
            advisory_only_tone: false,
        });
    }

    if let Some(removed_mb) = state.removememory
        && removed_mb > 0
    {
        hits.push(BcdHit {
            id: BCD_REMOVE_MEMORY_ID,
            element: "removememory",
            title: format!("Boot configuration removes {removed_mb} MB of usable RAM (removememory)"),
            description: format!(
                "The Windows boot entry sets 'removememory = {removed_mb}' MB, artificially hiding {removed_mb} MB of physical RAM from Windows."
            ),
            details: format!(
                "BCD {{current}} element 0x{BCD_TYPE_REMOVE_MEMORY:08X} (removememory) = {removed_mb} MB"
            ),
            recommendation: "Remove removememory from the current boot entry and restart Windows".to_string(),
            advisory_only_tone: false,
        });
    }

    if state.useplatformclock == Some(true) {
        hits.push(BcdHit {
            id: BCD_USE_PLATFORM_CLOCK_ID,
            element: "useplatformclock",
            title: "Boot configuration forces HPET platform clock (useplatformclock)".to_string(),
            description: "The Windows boot entry sets 'useplatformclock = Yes', forcing the slow High Precision Event Timer (HPET) instead of the modern CPU TSC timer. Old gaming tweak guides set this; it raises timer latency and can cause stuttering or lower frame rates.".to_string(),
            details: format!(
                "BCD {{current}} element 0x{BCD_TYPE_USE_PLATFORM_CLOCK:08X} (useplatformclock) = true"
            ),
            recommendation: "Remove useplatformclock so Windows chooses the optimal system timer after a restart".to_string(),
            advisory_only_tone: false,
        });
    }

    if let Some(mode) = &state.safeboot {
        hits.push(BcdHit {
            id: BCD_SAFE_BOOT_ID,
            element: "safeboot",
            title: format!("Boot configuration is locked to Safe Mode ({mode})"),
            description: "The Windows boot entry has 'safeboot' set, so Windows starts in Safe Mode on every restart until the flag is cleared. Leaving it set breaks drivers, audio, networking, and normal startup.".to_string(),
            details: format!(
                "BCD {{current}} element 0x{BCD_TYPE_SAFE_BOOT:08X} (safeboot) = {mode}"
            ),
            recommendation: "Clear the safeboot flag from the current boot entry and restart into normal Windows".to_string(),
            advisory_only_tone: false,
        });
    }

    if state.testsigning == Some(true) {
        hits.push(BcdHit {
            id: BCD_TEST_SIGNING_ID,
            element: "testsigning",
            title: "Driver test-signing mode is enabled (testsigning)".to_string(),
            description: "The Windows boot entry enables 'testsigning', allowing self-signed test kernel drivers to load. This weakens driver security and causes many anti-cheat systems and DRM apps to refuse to launch. Leave unticked if you deliberately develop or test unsigned drivers. If BitLocker or Windows Device Encryption is enabled, have your 48-digit recovery key ready before changing BCD boot settings (PCR 11).".to_string(),
            details: format!(
                "BCD {{current}} element 0x{BCD_TYPE_TEST_SIGNING:08X} (testsigning) = true"
            ),
            recommendation: "Back up the BCD store, suspend BitLocker for one reboot if enabled, remove testsigning from the current boot entry, and restart Windows (only if not needed for driver development)".to_string(),
            advisory_only_tone: true,
        });
    }

    if state.nointegritychecks == Some(true) {
        hits.push(BcdHit {
            id: BCD_NO_INTEGRITY_CHECKS_ID,
            element: "nointegritychecks",
            title: "Kernel driver integrity checks are disabled (nointegritychecks)".to_string(),
            description: "The Windows boot entry sets 'nointegritychecks = Yes', weakening boot/driver signature verification. This reduces kernel security and breaks anti-cheat or protected apps. Leave unticked only if you intentionally require unsigned kernel drivers. If BitLocker or Windows Device Encryption is enabled, have your 48-digit recovery key ready before changing BCD boot settings (PCR 11).".to_string(),
            details: format!(
                "BCD {{current}} element 0x{BCD_TYPE_NO_INTEGRITY_CHECKS:08X} (nointegritychecks) = true"
            ),
            recommendation: "Back up the BCD store, suspend BitLocker for one reboot if enabled, remove nointegritychecks from the current boot entry, and restart Windows".to_string(),
            advisory_only_tone: true,
        });
    }

    hits
}

/// Map a `tweak_bcd_*` issue ID to the `bcdedit /deletevalue {current} <element>`
/// name.
pub fn bcd_element_for_issue(issue_id: &str) -> Option<&'static str> {
    match issue_id {
        BCD_NUMPROC_ID => Some("numproc"),
        BCD_TRUNCATE_MEMORY_ID => Some("truncatememory"),
        BCD_REMOVE_MEMORY_ID => Some("removememory"),
        BCD_USE_PLATFORM_CLOCK_ID => Some("useplatformclock"),
        BCD_SAFE_BOOT_ID => Some("safeboot"),
        BCD_TEST_SIGNING_ID => Some("testsigning"),
        BCD_NO_INTEGRITY_CHECKS_ID => Some("nointegritychecks"),
        _ => None,
    }
}

/// Whether the element behind `issue_id` is still present/active in `state`
/// after a `bcdedit /deletevalue` repair.
pub fn bcd_element_still_active(state: &BcdState, issue_id: &str) -> bool {
    match issue_id {
        BCD_NUMPROC_ID => state.numproc.is_some(),
        BCD_TRUNCATE_MEMORY_ID => state.truncatememory.is_some(),
        BCD_REMOVE_MEMORY_ID => state.removememory.is_some(),
        BCD_USE_PLATFORM_CLOCK_ID => state.useplatformclock == Some(true),
        BCD_SAFE_BOOT_ID => state.safeboot.is_some(),
        BCD_TEST_SIGNING_ID => state.testsigning == Some(true),
        BCD_NO_INTEGRITY_CHECKS_ID => state.nointegritychecks == Some(true),
        _ => false,
    }
}
