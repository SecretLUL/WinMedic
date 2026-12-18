//! Language-neutral NVMe/SSD reliability counter and BitLocker / Device
//! Encryption advice-only diagnostics for [`crate::modules::storage`].
//!
//! All findings produced by this module are `with_advice_only()` diagnostics
//! with [`BY_HAND`] steps. WinMedic never mutates drive firmware, encryption
//! state, or BitLocker key protectors, and never reads recovery password
//! secrets (`GetKeyProtectorNumericalPassword` is never called).
//!
//! Language-neutral design:
//! - Drive wear, uncorrected read/write errors, and operating temperature vs.
//!   `TemperatureMax` are read from CIM `MSFT_StorageReliabilityCounter` via
//!   `MSFT_PhysicalDiskToStorageReliabilityCounter` as JSON using numeric
//!   `MediaType`, `BusType`, and `HealthStatus` codes.
//! - BitLocker / Device Encryption state is read from CIM
//!   `Win32_EncryptableVolume` (`root\cimv2\security\MicrosoftVolumeEncryption`)
//!   as JSON using numeric `ConversionStatus`, `ProtectionStatus`, `VolumeType`,
//!   and `KeyProtectorType` codes. Missing namespace/class (`InvalidNamespace` /
//!   `InvalidClass`) skips cleanly on editions or VMs without BitLocker.
//! - Both PowerShell scripts are static constants with zero interpolated runtime
//!   values.
//! - Exit codes are checked before inspecting stdout; any failed, refused,
//!   timed-out, empty, or unparseable query records a `not_checked` note rather
//!   than reporting a healthy drive or volume.

use crate::engine::issue::{BY_HAND, Issue, RiskScore, Severity};
use crate::utils::cmd::CommandRunner;
use crate::utils::debug_log::DebugTrace;
use serde::Deserialize;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

/// Finding ID prefix for early NVMe/SSD reliability counter warnings.
pub(crate) const RELIABILITY_ISSUE_PREFIX: &str = "storage_reliability_";

/// Finding ID prefix for BitLocker / Device Encryption protection findings.
pub(crate) const BITLOCKER_ISSUE_PREFIX: &str = "storage_bitlocker_";

/// Shown in `not_checked` when `MSFT_StorageReliabilityCounter` could not be
/// queried for one or more drives.
pub(crate) const NOT_CHECKED_STORAGE_RELIABILITY: &str = "NVMe/SSD reliability counters (wear, uncorrected errors, temperature) were not checked: Windows did not report them.";

/// Shown in `not_checked` when `Win32_EncryptableVolume` failed unexpectedly
/// (distinct from machines where the BitLocker WMI class is absent).
pub(crate) const NOT_CHECKED_BITLOCKER: &str =
    "BitLocker / Device Encryption status was not checked: Windows did not report it.";

/// Wear percentage at or above which an SSD/NVMe drive triggers a warning.
pub(crate) const WEAR_WARNING_PERCENT: u8 = 80;

/// Wear percentage at or above which an SSD/NVMe drive triggers a critical alert.
pub(crate) const WEAR_CRITICAL_PERCENT: u8 = 90;

/// Upper sanity cap on reported `Wear` percentage to ignore bogus firmware values.
const WEAR_MAX_SANE_PERCENT: u8 = 100;

/// Degrees Celsius below `TemperatureMax` at or above which a warning is raised.
pub(crate) const TEMP_WARNING_MARGIN_C: u8 = 5;

/// Sanity bounds for reported drive temperature and `TemperatureMax` in Celsius.
const TEMP_MIN_SANE_MAX_C: u8 = 35;
const TEMP_MAX_SANE_C: u8 = 150;

/// Timeout for CIM reliability and BitLocker PowerShell queries.
const QUERY_TIMEOUT: Duration = Duration::from_secs(20);

/// `MSFT_PhysicalDisk.MediaType` numeric code for HDD (excluded from SSD wear checks).
const MEDIA_TYPE_HDD: i32 = 3;

/// `Win32_EncryptableVolume.ConversionStatus` numeric codes.
const CONVERSION_FULLY_ENCRYPTED: u32 = 1;
const CONVERSION_ENCRYPTION_PAUSED: u32 = 4;

/// `Win32_EncryptableVolume.ProtectionStatus` numeric codes.
const PROTECTION_OFF: u32 = 0;

/// `Win32_EncryptableVolume` `KeyProtectorType` code for a 48-digit Numerical
/// Password (recovery key).
const KEY_PROTECTOR_NUMERICAL_PASSWORD: u32 = 3;

/// Static language-neutral PowerShell CIM query for `MSFT_PhysicalDisk` and
/// associated `MSFT_StorageReliabilityCounter` metrics.
///
/// Per-disk errors (for example `NotSupported` on virtual disks or
/// `AccessDenied` when unelevated) are captured per row with `NativeErrorCode`
/// and `HResult` so readable drives are still evaluated while unexpected
/// failures record `not_checked`.
pub(crate) const STORAGE_RELIABILITY_SCRIPT: &str = r#"try {
  $disks = @(Get-CimInstance -Namespace 'root\Microsoft\Windows\Storage' -ClassName MSFT_PhysicalDisk -ErrorAction Stop)
} catch {
  $ex = $_.Exception
  $code = if ($null -ne $ex.NativeErrorCode) { [string]$ex.NativeErrorCode } else { '' }
  $hr = if ($null -ne $ex.HResult) { '0x{0:x8}' -f [int32]$ex.HResult } else { '' }
  [PSCustomObject]@{ ok = $false; error_code = $code; hresult = $hr; error = [string]$ex.Message; disks = @() } | ConvertTo-Json -Depth 4 -Compress
  exit 0
}
$rows = @()
foreach ($d in $disks) {
  $counterOk = $true
  $hasCounter = $false
  $errCode = ''
  $errHr = ''
  $errMsg = ''
  $c = $null
  try {
    $c = Get-CimAssociatedInstance -InputObject $d -Association MSFT_PhysicalDiskToStorageReliabilityCounter -ErrorAction Stop | Select-Object -First 1
    if ($null -ne $c) { $hasCounter = $true }
  } catch {
    $counterOk = $false
    $ex = $_.Exception
    $errCode = if ($null -ne $ex.NativeErrorCode) { [string]$ex.NativeErrorCode } else { '' }
    $errHr = if ($null -ne $ex.HResult) { '0x{0:x8}' -f [int32]$ex.HResult } else { '' }
    $errMsg = [string]$ex.Message
  }
  $rows += [PSCustomObject]@{
    device_id = [string]$d.DeviceId
    friendly_name = [string]$d.FriendlyName
    serial = [string]$d.SerialNumber
    unique_id = [string]$d.UniqueId
    media_type = if ($null -ne $d.MediaType) { [int]$d.MediaType } else { $null }
    bus_type = if ($null -ne $d.BusType) { [int]$d.BusType } else { $null }
    health_status = if ($null -ne $d.HealthStatus) { [int]$d.HealthStatus } else { $null }
    counter_ok = $counterOk
    has_counter = $hasCounter
    error_code = $errCode
    hresult = $errHr
    error = $errMsg
    wear = if ($hasCounter -and $null -ne $c.Wear) { [int]$c.Wear } else { $null }
    read_errors_uncorrected = if ($hasCounter -and $null -ne $c.ReadErrorsUncorrected) { [uint64]$c.ReadErrorsUncorrected } else { $null }
    write_errors_uncorrected = if ($hasCounter -and $null -ne $c.WriteErrorsUncorrected) { [uint64]$c.WriteErrorsUncorrected } else { $null }
    temperature = if ($hasCounter -and $null -ne $c.Temperature) { [int]$c.Temperature } else { $null }
    temperature_max = if ($hasCounter -and $null -ne $c.TemperatureMax) { [int]$c.TemperatureMax } else { $null }
    power_on_hours = if ($hasCounter -and $null -ne $c.PowerOnHours) { [uint64]$c.PowerOnHours } else { $null }
  }
}
[PSCustomObject]@{ ok = $true; error_code = ''; hresult = ''; error = ''; disks = $rows } | ConvertTo-Json -Depth 4 -Compress"#;

/// Static language-neutral PowerShell CIM query for `Win32_EncryptableVolume`.
///
/// Only numeric status codes and key protector type IDs are queried; actual
/// recovery password secrets are never retrieved. Missing BitLocker namespace
/// or class (`InvalidNamespace` / `0x8004100e`, `InvalidClass` / `0x80041010`)
/// returns `supported = false` so callers skip cleanly.
pub(crate) const BITLOCKER_STATUS_SCRIPT: &str = r#"try {
  $vols = @(Get-CimInstance -Namespace 'root\cimv2\security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -ErrorAction Stop)
} catch {
  $ex = $_.Exception
  $code = if ($null -ne $ex.NativeErrorCode) { [string]$ex.NativeErrorCode } else { '' }
  $hr = if ($null -ne $ex.HResult) { '0x{0:x8}' -f [int32]$ex.HResult } else { '' }
  if ($code -in @('InvalidNamespace', 'InvalidClass') -or $hr -in @('0x8004100e', '0x80041010')) {
    [PSCustomObject]@{ ok = $true; supported = $false; error_code = $code; hresult = $hr; error = ''; volumes = @() } | ConvertTo-Json -Depth 4 -Compress
    exit 0
  }
  [PSCustomObject]@{ ok = $false; supported = $true; error_code = $code; hresult = $hr; error = [string]$ex.Message; volumes = @() } | ConvertTo-Json -Depth 4 -Compress
  exit 0
}
$rows = @()
foreach ($v in $vols) {
  $queryOk = $true
  $errCode = ''
  $errHr = ''
  $errMsg = ''
  $convStatus = $null
  $encPct = $null
  $protStatus = $null
  $protectorsOk = $true
  $protTypes = @()
  try {
    $conv = Invoke-CimMethod -InputObject $v -MethodName GetConversionStatus -ErrorAction Stop
    if ($null -ne $conv.ReturnValue -and [uint32]$conv.ReturnValue -eq 0) {
      if ($null -ne $conv.ConversionStatus) { $convStatus = [uint32]$conv.ConversionStatus }
      if ($null -ne $conv.EncryptionPercentage) { $encPct = [uint32]$conv.EncryptionPercentage }
    } else {
      $queryOk = $false
      $errHr = if ($null -ne $conv.ReturnValue) { '0x{0:x8}' -f [uint32]$conv.ReturnValue } else { '' }
      $errMsg = 'GetConversionStatus failed'
    }
    $prot = Invoke-CimMethod -InputObject $v -MethodName GetProtectionStatus -ErrorAction Stop
    if ($null -ne $prot.ReturnValue -and [uint32]$prot.ReturnValue -eq 0) {
      if ($null -ne $prot.ProtectionStatus) { $protStatus = [uint32]$prot.ProtectionStatus }
    } else {
      $queryOk = $false
      if ($errHr -eq '' -and $null -ne $prot.ReturnValue) { $errHr = '0x{0:x8}' -f [uint32]$prot.ReturnValue }
      if ($errMsg -eq '') { $errMsg = 'GetProtectionStatus failed' }
    }
    if ($queryOk -and ($convStatus -eq 1 -or $convStatus -eq 4) -and $protStatus -eq 0) {
      try {
        $kp = Invoke-CimMethod -InputObject $v -MethodName GetKeyProtectors -Arguments @{ KeyProtectorType = [uint32]0 } -ErrorAction Stop
        if ($null -ne $kp.ReturnValue -and [uint32]$kp.ReturnValue -eq 0) {
          if ($null -ne $kp.VolumeKeyProtectorID) {
            foreach ($id in @($kp.VolumeKeyProtectorID)) {
              if ($id) {
                $kt = Invoke-CimMethod -InputObject $v -MethodName GetKeyProtectorType -Arguments @{ VolumeKeyProtectorID = [string]$id } -ErrorAction Stop
                if ($null -ne $kt.ReturnValue -and [uint32]$kt.ReturnValue -eq 0 -and $null -ne $kt.KeyProtectorType) {
                  $protTypes += [uint32]$kt.KeyProtectorType
                } else {
                  $protectorsOk = $false
                }
              }
            }
          }
        } else {
          $protectorsOk = $false
        }
      } catch {
        $protectorsOk = $false
      }
    }
  } catch {
    $queryOk = $false
    $ex = $_.Exception
    $errCode = if ($null -ne $ex.NativeErrorCode) { [string]$ex.NativeErrorCode } else { '' }
    $errHr = if ($null -ne $ex.HResult) { '0x{0:x8}' -f [int32]$ex.HResult } else { '' }
    $errMsg = [string]$ex.Message
  }
  $rows += [PSCustomObject]@{
    drive_letter = [string]$v.DriveLetter
    device_id = [string]$v.DeviceID
    volume_type = if ($null -ne $v.VolumeType) { [uint32]$v.VolumeType } else { $null }
    initialized_for_protection = if ($null -ne $v.IsVolumeInitializedForProtection) { [bool]$v.IsVolumeInitializedForProtection } else { $null }
    query_ok = $queryOk
    error_code = $errCode
    hresult = $errHr
    error = $errMsg
    conversion_status = $convStatus
    encryption_percentage = $encPct
    protection_status = $protStatus
    protectors_ok = $protectorsOk
    protector_types = @($protTypes)
  }
}
[PSCustomObject]@{ ok = $true; supported = $true; error_code = ''; hresult = ''; error = ''; volumes = $rows } | ConvertTo-Json -Depth 4 -Compress"#;

/// Combined result of storage reliability and/or BitLocker checks.
#[derive(Debug, Clone, Default)]
pub(crate) struct StorageHealthScanResult {
    pub(crate) issues: Vec<Issue>,
    pub(crate) not_checked: Vec<String>,
}

impl StorageHealthScanResult {
    pub(crate) fn extend(&mut self, other: Self) {
        self.issues.extend(other.issues);
        for note in other.not_checked {
            if !self.not_checked.contains(&note) {
                self.not_checked.push(note);
            }
        }
    }
}

/// Parsed JSON payload from [`STORAGE_RELIABILITY_SCRIPT`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct ReliabilitySnapshot {
    pub(crate) ok: bool,
    #[serde(default)]
    pub(crate) error_code: String,
    #[serde(default)]
    pub(crate) hresult: String,
    #[serde(default)]
    pub(crate) error: String,
    #[serde(default)]
    pub(crate) disks: Vec<DiskReliability>,
}

/// One physical disk row with optional `MSFT_StorageReliabilityCounter` values.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct DiskReliability {
    #[serde(default)]
    pub(crate) device_id: String,
    #[serde(default)]
    pub(crate) friendly_name: String,
    #[serde(default)]
    pub(crate) serial: String,
    #[serde(default)]
    pub(crate) unique_id: String,
    #[serde(default)]
    pub(crate) media_type: Option<i32>,
    #[serde(default)]
    pub(crate) bus_type: Option<i32>,
    #[serde(default)]
    pub(crate) health_status: Option<i32>,
    #[serde(default)]
    pub(crate) counter_ok: bool,
    #[serde(default)]
    pub(crate) has_counter: bool,
    #[serde(default)]
    pub(crate) error_code: String,
    #[serde(default)]
    pub(crate) hresult: String,
    #[serde(default)]
    pub(crate) error: String,
    #[serde(default)]
    pub(crate) wear: Option<i32>,
    #[serde(default)]
    pub(crate) read_errors_uncorrected: Option<u64>,
    #[serde(default)]
    pub(crate) write_errors_uncorrected: Option<u64>,
    #[serde(default)]
    pub(crate) temperature: Option<i32>,
    #[serde(default)]
    pub(crate) temperature_max: Option<i32>,
    #[serde(default)]
    pub(crate) power_on_hours: Option<u64>,
}

/// Parsed JSON payload from [`BITLOCKER_STATUS_SCRIPT`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct BitLockerSnapshot {
    pub(crate) ok: bool,
    #[serde(default = "default_true")]
    pub(crate) supported: bool,
    #[serde(default)]
    pub(crate) error_code: String,
    #[serde(default)]
    pub(crate) hresult: String,
    #[serde(default)]
    pub(crate) error: String,
    #[serde(default)]
    pub(crate) volumes: Vec<BitLockerVolume>,
}

fn default_true() -> bool {
    true
}

/// One encryptable volume row from `Win32_EncryptableVolume`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct BitLockerVolume {
    #[serde(default)]
    pub(crate) drive_letter: String,
    #[serde(default)]
    pub(crate) device_id: String,
    #[serde(default)]
    pub(crate) volume_type: Option<u32>,
    #[serde(default)]
    pub(crate) initialized_for_protection: Option<bool>,
    #[serde(default)]
    pub(crate) query_ok: bool,
    #[serde(default)]
    pub(crate) error_code: String,
    #[serde(default)]
    pub(crate) hresult: String,
    #[serde(default)]
    pub(crate) error: String,
    #[serde(default)]
    pub(crate) conversion_status: Option<u32>,
    #[serde(default)]
    pub(crate) encryption_percentage: Option<u32>,
    #[serde(default)]
    pub(crate) protection_status: Option<u32>,
    #[serde(default = "default_true")]
    pub(crate) protectors_ok: bool,
    #[serde(default)]
    pub(crate) protector_types: Vec<u32>,
}

/// Parse JSON output from [`STORAGE_RELIABILITY_SCRIPT`].
pub(crate) fn parse_storage_reliability_json(stdout: &str) -> Result<ReliabilitySnapshot, String> {
    let trimmed = stdout.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err("Storage reliability query returned empty output.".to_string());
    }
    serde_json::from_str(trimmed)
        .map_err(|err| format!("Storage reliability JSON could not be parsed: {err}"))
}

/// Parse JSON output from [`BITLOCKER_STATUS_SCRIPT`].
pub(crate) fn parse_bitlocker_status_json(stdout: &str) -> Result<BitLockerSnapshot, String> {
    let trimmed = stdout.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err("BitLocker status query returned empty output.".to_string());
    }
    serde_json::from_str(trimmed)
        .map_err(|err| format!("BitLocker status JSON could not be parsed: {err}"))
}

/// Evaluate parsed `MSFT_StorageReliabilityCounter` rows into advice-only
/// findings and `not_checked` notes.
pub(crate) fn evaluate_storage_reliability(
    module_id: &str,
    snapshot: &ReliabilitySnapshot,
) -> StorageHealthScanResult {
    let mut result = StorageHealthScanResult::default();
    if !snapshot.ok {
        push_unique(&mut result.not_checked, NOT_CHECKED_STORAGE_RELIABILITY);
        return result;
    }

    let mut used_ids: HashSet<String> = HashSet::new();
    for (idx, disk) in snapshot.disks.iter().enumerate() {
        if !disk.counter_ok {
            if !is_counter_unsupported(&disk.error_code, &disk.hresult) {
                push_unique(&mut result.not_checked, NOT_CHECKED_STORAGE_RELIABILITY);
            }
            continue;
        }
        if !disk.has_counter {
            continue;
        }
        if let Some(issue) = build_reliability_issue(module_id, disk, idx, &mut used_ids) {
            result.issues.push(issue);
        }
    }
    result
}

/// Evaluate parsed `Win32_EncryptableVolume` rows into advice-only findings
/// and `not_checked` notes.
pub(crate) fn evaluate_bitlocker_status(
    module_id: &str,
    snapshot: &BitLockerSnapshot,
) -> StorageHealthScanResult {
    let mut result = StorageHealthScanResult::default();
    if !snapshot.supported {
        return result;
    }
    if !snapshot.ok {
        if !is_bitlocker_class_missing(&snapshot.error_code, &snapshot.hresult) {
            push_unique(&mut result.not_checked, NOT_CHECKED_BITLOCKER);
        }
        return result;
    }

    let mut used_ids: HashSet<String> = HashSet::new();
    for (idx, vol) in snapshot.volumes.iter().enumerate() {
        if !vol.query_ok {
            push_unique(&mut result.not_checked, NOT_CHECKED_BITLOCKER);
            continue;
        }
        let (Some(conv), Some(prot)) = (vol.conversion_status, vol.protection_status) else {
            push_unique(&mut result.not_checked, NOT_CHECKED_BITLOCKER);
            continue;
        };
        if prot != PROTECTION_OFF {
            continue;
        }
        if matches!(
            conv,
            CONVERSION_FULLY_ENCRYPTED | CONVERSION_ENCRYPTION_PAUSED
        ) && !vol.protectors_ok
        {
            push_unique(&mut result.not_checked, NOT_CHECKED_BITLOCKER);
        }
        if let Some(issue) = build_bitlocker_issue(module_id, vol, conv, idx, &mut used_ids) {
            result.issues.push(issue);
        }
    }
    result
}

/// Query CIM `MSFT_StorageReliabilityCounter` and emit advice-only early-warning
/// findings for wear, uncorrected read/write errors, and high temperature.
pub(crate) async fn scan_storage_reliability(
    runner: &Arc<dyn CommandRunner>,
    module_id: &str,
    dbg: &DebugTrace,
) -> StorageHealthScanResult {
    dbg.section("NVMe/SSD reliability counters").await;
    let output = match runner
        .query_powershell(STORAGE_RELIABILITY_SCRIPT, QUERY_TIMEOUT)
        .await
    {
        Ok(out) => out,
        Err(err) => {
            dbg.warn(format!("Storage reliability query failed to run: {err}"))
                .await;
            return StorageHealthScanResult {
                issues: Vec::new(),
                not_checked: vec![NOT_CHECKED_STORAGE_RELIABILITY.to_string()],
            };
        }
    };

    // Always inspect exit status before parsing stdout.
    if !output.success || output.exit_code != Some(0) {
        dbg.warn(format!(
            "Storage reliability query exited with {:?}: {}",
            output.exit_code,
            first_line(&output.stderr)
        ))
        .await;
        return StorageHealthScanResult {
            issues: Vec::new(),
            not_checked: vec![NOT_CHECKED_STORAGE_RELIABILITY.to_string()],
        };
    }

    let snapshot = match parse_storage_reliability_json(&output.stdout) {
        Ok(snap) => snap,
        Err(err) => {
            dbg.warn(err).await;
            return StorageHealthScanResult {
                issues: Vec::new(),
                not_checked: vec![NOT_CHECKED_STORAGE_RELIABILITY.to_string()],
            };
        }
    };

    if !snapshot.ok {
        dbg.warn(format!(
            "MSFT_PhysicalDisk query failed ({} {}): {}",
            snapshot.error_code, snapshot.hresult, snapshot.error
        ))
        .await;
    } else {
        for disk in &snapshot.disks {
            if !disk.counter_ok && !is_counter_unsupported(&disk.error_code, &disk.hresult) {
                dbg.warn(format!(
                    "Reliability counter failed for disk '{}' ({} {}): {}",
                    disk_display_name(disk),
                    disk.error_code,
                    disk.hresult,
                    disk.error
                ))
                .await;
            }
        }
    }

    let result = evaluate_storage_reliability(module_id, &snapshot);
    dbg.kv(
        "reliability_findings",
        format!(
            "{} (not_checked: {})",
            result.issues.len(),
            result.not_checked.len()
        ),
    )
    .await;
    result
}

/// Query CIM `Win32_EncryptableVolume` and emit advice-only findings for drives
/// stuck in `Suspended` protection, `Waiting for Activation`, or paused
/// encryption with protection off.
pub(crate) async fn scan_bitlocker_status(
    runner: &Arc<dyn CommandRunner>,
    module_id: &str,
    dbg: &DebugTrace,
) -> StorageHealthScanResult {
    dbg.section("BitLocker / Device Encryption status").await;
    let output = match runner
        .query_powershell(BITLOCKER_STATUS_SCRIPT, QUERY_TIMEOUT)
        .await
    {
        Ok(out) => out,
        Err(err) => {
            dbg.warn(format!("BitLocker query failed to run: {err}"))
                .await;
            return StorageHealthScanResult {
                issues: Vec::new(),
                not_checked: vec![NOT_CHECKED_BITLOCKER.to_string()],
            };
        }
    };

    // Always inspect exit status before parsing stdout.
    if !output.success || output.exit_code != Some(0) {
        dbg.warn(format!(
            "BitLocker query exited with {:?}: {}",
            output.exit_code,
            first_line(&output.stderr)
        ))
        .await;
        return StorageHealthScanResult {
            issues: Vec::new(),
            not_checked: vec![NOT_CHECKED_BITLOCKER.to_string()],
        };
    }

    let snapshot = match parse_bitlocker_status_json(&output.stdout) {
        Ok(snap) => snap,
        Err(err) => {
            dbg.warn(err).await;
            return StorageHealthScanResult {
                issues: Vec::new(),
                not_checked: vec![NOT_CHECKED_BITLOCKER.to_string()],
            };
        }
    };

    if !snapshot.supported {
        dbg.kv("bitlocker", "not available on this system").await;
        return StorageHealthScanResult::default();
    }
    if !snapshot.ok {
        if is_bitlocker_class_missing(&snapshot.error_code, &snapshot.hresult) {
            dbg.kv("bitlocker", "WMI class absent (skipped)").await;
            return StorageHealthScanResult::default();
        }
        dbg.warn(format!(
            "Win32_EncryptableVolume query failed ({} {}): {}",
            snapshot.error_code, snapshot.hresult, snapshot.error
        ))
        .await;
    } else {
        for vol in &snapshot.volumes {
            if !vol.query_ok {
                dbg.warn(format!(
                    "BitLocker method query failed for '{}' ({} {}): {}",
                    volume_label(vol),
                    vol.error_code,
                    vol.hresult,
                    vol.error
                ))
                .await;
            }
        }
    }

    let result = evaluate_bitlocker_status(module_id, &snapshot);
    dbg.kv(
        "bitlocker_findings",
        format!(
            "{} (not_checked: {})",
            result.issues.len(),
            result.not_checked.len()
        ),
    )
    .await;
    result
}

/// Convenience entrypoint running both [`scan_storage_reliability`] and
/// [`scan_bitlocker_status`] and merging their findings and `not_checked` notes.
pub(crate) async fn scan_storage_reliability_and_bitlocker(
    runner: &Arc<dyn CommandRunner>,
    module_id: &str,
    dbg: &DebugTrace,
) -> StorageHealthScanResult {
    let mut combined = scan_storage_reliability(runner, module_id, dbg).await;
    combined.extend(scan_bitlocker_status(runner, module_id, dbg).await);
    combined
}

fn build_reliability_issue(
    module_id: &str,
    disk: &DiskReliability,
    idx: usize,
    used_ids: &mut HashSet<String>,
) -> Option<Issue> {
    let mut severity: Option<Severity> = None;
    let mut summary_parts: Vec<String> = Vec::new();
    let mut metric_lines: Vec<String> = Vec::new();
    let mut raise = |sev: Severity| {
        severity = Some(match severity {
            Some(existing) if existing <= sev => existing,
            _ => sev,
        });
    };

    if disk.media_type != Some(MEDIA_TYPE_HDD)
        && let Some(wear) = disk
            .wear
            .filter(|&w| (0..=i32::from(WEAR_MAX_SANE_PERCENT)).contains(&w))
            .map(|w| w as u8)
    {
        if wear >= WEAR_CRITICAL_PERCENT {
            raise(Severity::Critical);
            summary_parts.push(format!("{wear}% wear (near endurance limit)"));
            metric_lines.push(format!(
                "Wear: {wear}% (critical >= {WEAR_CRITICAL_PERCENT}%)"
            ));
        } else if wear >= WEAR_WARNING_PERCENT {
            raise(Severity::Warning);
            summary_parts.push(format!("{wear}% wear"));
            metric_lines.push(format!(
                "Wear: {wear}% (warning >= {WEAR_WARNING_PERCENT}%)"
            ));
        }
    }

    if let Some(read_err) = disk.read_errors_uncorrected.filter(|&n| n > 0) {
        raise(Severity::Critical);
        summary_parts.push(format!("{read_err} uncorrected read error(s)"));
        metric_lines.push(format!("Uncorrected read errors: {read_err}"));
    }

    if let Some(write_err) = disk.write_errors_uncorrected.filter(|&n| n > 0) {
        raise(Severity::Critical);
        summary_parts.push(format!("{write_err} uncorrected write error(s)"));
        metric_lines.push(format!("Uncorrected write errors: {write_err}"));
    }

    if let (Some(temp), Some(temp_max)) = (disk.temperature, disk.temperature_max)
        && (1..=i32::from(TEMP_MAX_SANE_C)).contains(&temp)
        && (i32::from(TEMP_MIN_SANE_MAX_C)..=i32::from(TEMP_MAX_SANE_C)).contains(&temp_max)
    {
        let temp = temp as u8;
        let temp_max = temp_max as u8;
        if temp >= temp_max {
            raise(Severity::Critical);
            summary_parts.push(format!("{temp} C (at/above {temp_max} C max)"));
            metric_lines.push(format!(
                "Temperature: {temp} C (rated TemperatureMax: {temp_max} C)"
            ));
        } else if temp_max.saturating_sub(temp) <= TEMP_WARNING_MARGIN_C {
            raise(Severity::Warning);
            summary_parts.push(format!("{temp} C (close to {temp_max} C max)"));
            metric_lines.push(format!(
                "Temperature: {temp} C (within {TEMP_WARNING_MARGIN_C} C of TemperatureMax {temp_max} C)"
            ));
        }
    }

    let severity = severity?;
    let name = disk_display_name(disk);
    let health_label = health_status_label(disk.health_status);
    let base_slug = sanitize_slug(
        [
            &disk.serial,
            &disk.unique_id,
            &disk.device_id,
            &disk.friendly_name,
        ]
        .into_iter()
        .find(|part| part.chars().any(|c| c.is_ascii_alphanumeric()))
        .map_or("", String::as_str),
        &format!("disk_{idx}"),
    );
    let issue_id = unique_issue_id(RELIABILITY_ISSUE_PREFIX, &base_slug, idx, used_ids);

    let mut details = vec![
        format!("Drive: {name}"),
        format!(
            "Device ID: {}",
            if disk.device_id.trim().is_empty() {
                "unknown"
            } else {
                disk.device_id.trim()
            }
        ),
        format!("Media type: {}", media_type_label(disk.media_type)),
        format!("Bus type: {}", bus_type_label(disk.bus_type)),
        format!("Generic SMART HealthStatus: {health_label}"),
    ];
    if !disk.serial.trim().is_empty() {
        details.push(format!("Serial number: {}", disk.serial.trim()));
    }
    details.extend(metric_lines);
    if let Some(hours) = disk.power_on_hours {
        details.push(format!("Power-on hours: {hours}"));
    }

    let smart_note = if disk.health_status == Some(0) {
        " Windows generic SMART still reports Healthy, so this is an early warning before overall drive failure."
    } else {
        ""
    };
    let description = format!(
        "Storage reliability counters for '{name}' report {}.{} Back up important data and check cooling or plan a drive replacement as needed.",
        summary_parts.join(", "),
        smart_note
    );

    let mut steps = vec![format!(
        "{BY_HAND}Back up important data from '{name}' before replacing or servicing the drive"
    )];
    if disk.temperature.is_some()
        && disk.temperature_max.is_some()
        && summary_parts.iter().any(|p| p.contains(" C ("))
    {
        steps.push(format!(
            "{BY_HAND}Check case airflow, dust filters, and M.2 heatsink contact for '{name}'"
        ));
    }
    steps.push(format!(
        "{BY_HAND}Run the drive vendor's diagnostic tool (for example Samsung Magician, WD Dashboard, Crucial Storage Executive, or SeaTools)"
    ));

    Some(
        Issue::new(
            issue_id,
            module_id,
            format!(
                "SSD/NVMe reliability warning for '{name}': {}",
                summary_parts.join(", ")
            ),
            "Storage & File System",
            severity,
            RiskScore::Low,
            description,
            details.join("\n"),
            "Back up important data and inspect the drive with its vendor tool",
            steps,
        )
        .with_advice_only(),
    )
}

fn build_bitlocker_issue(
    module_id: &str,
    vol: &BitLockerVolume,
    conversion_status: u32,
    idx: usize,
    used_ids: &mut HashSet<String>,
) -> Option<Issue> {
    if !matches!(
        conversion_status,
        CONVERSION_FULLY_ENCRYPTED | CONVERSION_ENCRYPTION_PAUSED
    ) {
        return None;
    }

    let label = volume_label(vol);
    let drive_key = if !vol.drive_letter.trim().is_empty() {
        vol.drive_letter.trim()
    } else {
        vol.device_id.trim()
    };
    let slug = sanitize_slug(drive_key, &format!("vol_{idx}"));

    let has_secure_protector = vol.protector_types.iter().any(|&t| (1..=10).contains(&t));
    let has_recovery_password = vol
        .protector_types
        .contains(&KEY_PROTECTOR_NUMERICAL_PASSWORD);

    let mut details = vec![
        format!("Volume: {label}"),
        format!("Volume type: {}", volume_type_label(vol.volume_type)),
        format!(
            "ConversionStatus: {} ({conversion_status})",
            conversion_status_label(conversion_status)
        ),
        "ProtectionStatus: Off (0)".to_string(),
    ];
    if let Some(pct) = vol.encryption_percentage {
        details.push(format!("Encryption percentage: {pct}%"));
    }
    if let Some(init) = vol.initialized_for_protection {
        details.push(format!("Initialized for protection: {init}"));
    }
    if vol.protectors_ok {
        let protector_desc = if vol.protector_types.is_empty() {
            "none".to_string()
        } else {
            vol.protector_types
                .iter()
                .map(|&t| format!("{} ({t})", protector_type_label(t)))
                .collect::<Vec<_>>()
                .join(", ")
        };
        details.push(format!("Key protector types: {protector_desc}"));
    } else {
        details.push("Key protector types: could not be queried".to_string());
    }

    let (id_prefix, title, description, recommended_fix, fix_steps) = if conversion_status
        == CONVERSION_ENCRYPTION_PAUSED
    {
        (
            format!("{BITLOCKER_ISSUE_PREFIX}paused_"),
            format!("BitLocker encryption on {label} is paused"),
            format!(
                "Volume {label} is only partially encrypted with encryption paused and protection turned off. Back up your recovery key and either resume or complete decryption so the drive is not left half-encrypted."
            ),
            format!("Review paused BitLocker encryption on {label} and resume or decrypt"),
            vec![
                format!(
                    "{BY_HAND}Check encryption progress with 'manage-bde -status {label}' in an elevated terminal"
                ),
                format!(
                    "{BY_HAND}Ensure a recovery key is backed up before resuming encryption in BitLocker settings"
                ),
            ],
        )
    } else if !vol.protectors_ok {
        (
            format!("{BITLOCKER_ISSUE_PREFIX}suspended_"),
            format!("BitLocker protection on {label} is off while encrypted"),
            format!(
                "Volume {label} is fully encrypted, but BitLocker protection is turned off (the encryption key is exposed in the clear on disk). Key protector types could not be queried, so WinMedic cannot tell whether a recovery password protector exists."
            ),
            format!(
                "Check BitLocker status on {label}, verify recovery key backup, and resume protection"
            ),
            vec![
                format!(
                    "{BY_HAND}Run 'manage-bde -status {label}' in an elevated terminal to inspect key protectors"
                ),
                format!(
                    "{BY_HAND}Confirm a recovery key is backed up externally, then resume protection if no firmware update is pending"
                ),
            ],
        )
    } else if !has_secure_protector {
        (
            format!("{BITLOCKER_ISSUE_PREFIX}waiting_activation_"),
            format!("BitLocker / Device Encryption on {label} is waiting for activation"),
            format!(
                "Volume {label} is fully encrypted, but protection is off and no active key protector or recovery password is bound. The encryption key is stored in the clear on disk until Device Encryption or BitLocker is activated."
            ),
            format!(
                "Activate Device Encryption / BitLocker on {label} and back up the recovery key"
            ),
            vec![
                format!(
                    "{BY_HAND}On Windows Home, sign in with a Microsoft account and enable Device Encryption in Settings > Privacy & security > Device encryption"
                ),
                format!(
                    "{BY_HAND}On Windows Pro/Enterprise, add a TPM and recovery password protector in BitLocker settings (or 'manage-bde -protectors -add {label} -RecoveryPassword') and save the recovery key externally before turning protection on"
                ),
            ],
        )
    } else if !has_recovery_password {
        (
            format!("{BITLOCKER_ISSUE_PREFIX}suspended_"),
            format!(
                "BitLocker protection on {label} is suspended (no recovery password protector)"
            ),
            format!(
                "Volume {label} is fully encrypted, but BitLocker protection is turned off (the key is exposed in the clear on disk) and no Numerical Password recovery protector was found. Add and back up a recovery key before resuming protection to avoid lockout."
            ),
            format!("Add and back up a recovery key on {label}, then resume BitLocker protection"),
            vec![
                format!(
                    "{BY_HAND}Add a 48-digit recovery password in BitLocker settings (or 'manage-bde -protectors -add {label} -RecoveryPassword') and store it safely outside this PC"
                ),
                format!(
                    "{BY_HAND}Once the recovery key is backed up and no BIOS/firmware update is pending, resume protection with 'Resume-BitLocker -MountPoint {label}' or Control Panel"
                ),
            ],
        )
    } else {
        (
            format!("{BITLOCKER_ISSUE_PREFIX}suspended_"),
            format!("BitLocker protection on {label} is suspended"),
            format!(
                "Volume {label} is fully encrypted and has key protectors configured (including a Numerical Password protector), but protection is currently off — the encryption key is exposed in the clear on disk until resumed. WinMedic cannot verify whether the recovery key is backed up externally (Microsoft account, Entra ID, Active Directory, or printed copy)."
            ),
            format!(
                "Verify your recovery key is backed up, then resume BitLocker protection on {label}"
            ),
            vec![
                format!(
                    "{BY_HAND}Confirm you have a safe external copy of the recovery key for {label} before resuming"
                ),
                format!(
                    "{BY_HAND}If no BIOS or firmware update is currently pending, resume protection in BitLocker settings or with 'Resume-BitLocker -MountPoint {label}'"
                ),
            ],
        )
    };

    let issue_id = unique_issue_id(&id_prefix, &slug, idx, used_ids);
    Some(
        Issue::new(
            issue_id,
            module_id,
            title,
            "Storage & File System",
            Severity::Warning,
            RiskScore::Low,
            description,
            details.join("\n"),
            recommended_fix,
            fix_steps,
        )
        .with_advice_only(),
    )
}

fn is_counter_unsupported(error_code: &str, hresult: &str) -> bool {
    error_code.eq_ignore_ascii_case("NotSupported") || hresult.eq_ignore_ascii_case("0x8004100c")
}

fn is_bitlocker_class_missing(error_code: &str, hresult: &str) -> bool {
    error_code.eq_ignore_ascii_case("InvalidNamespace")
        || error_code.eq_ignore_ascii_case("InvalidClass")
        || hresult.eq_ignore_ascii_case("0x8004100e")
        || hresult.eq_ignore_ascii_case("0x80041010")
}

fn push_unique(list: &mut Vec<String>, note: &str) {
    if !list.iter().any(|existing| existing == note) {
        list.push(note.to_string());
    }
}

fn first_line(text: &str) -> &str {
    text.lines().next().unwrap_or("").trim()
}

fn disk_display_name(disk: &DiskReliability) -> String {
    let name = disk.friendly_name.trim();
    if !name.is_empty() {
        return name.to_string();
    }
    let id = disk.device_id.trim();
    if !id.is_empty() {
        return format!("Disk {id}");
    }
    "Unknown disk".to_string()
}

fn volume_label(vol: &BitLockerVolume) -> String {
    let drive = vol.drive_letter.trim();
    if !drive.is_empty() {
        return drive.to_string();
    }
    let dev = vol.device_id.trim();
    if !dev.is_empty() {
        return dev.to_string();
    }
    "Volume".to_string()
}

fn sanitize_slug(raw: &str, fallback: &str) -> String {
    let slug: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = slug.trim_matches('_');
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.to_string()
    }
}

fn unique_issue_id(prefix: &str, slug: &str, idx: usize, used_ids: &mut HashSet<String>) -> String {
    let candidate = format!("{prefix}{slug}");
    if used_ids.insert(candidate.clone()) {
        return candidate;
    }
    let suffixed = format!("{prefix}{slug}_{idx}");
    if used_ids.insert(suffixed.clone()) {
        return suffixed;
    }
    let mut n = 1usize;
    loop {
        let next = format!("{prefix}{slug}_{idx}_{n}");
        if used_ids.insert(next.clone()) {
            return next;
        }
        n += 1;
    }
}

fn media_type_label(code: Option<i32>) -> &'static str {
    match code {
        Some(0) => "Unspecified (0)",
        Some(3) => "HDD (3)",
        Some(4) => "SSD (4)",
        Some(5) => "SCM (5)",
        Some(_) => "Other",
        None => "unknown",
    }
}

fn bus_type_label(code: Option<i32>) -> &'static str {
    match code {
        Some(3) => "ATA (3)",
        Some(7) => "USB (7)",
        Some(8) => "RAID (8)",
        Some(10) => "SAS (10)",
        Some(11) => "SATA (11)",
        Some(14) => "Virtual (14)",
        Some(15) => "File Backed Virtual (15)",
        Some(16) => "Storage Spaces (16)",
        Some(17) => "NVMe (17)",
        Some(_) => "Other",
        None => "unknown",
    }
}

fn health_status_label(code: Option<i32>) -> String {
    match code {
        Some(0) => "Healthy (0)".to_string(),
        Some(1) => "Warning (1)".to_string(),
        Some(2) => "Unhealthy (2)".to_string(),
        Some(5) => "Unknown (5)".to_string(),
        Some(other) => format!("Unknown ({other})"),
        None => "unknown".to_string(),
    }
}

fn volume_type_label(code: Option<u32>) -> String {
    match code {
        Some(0) => "Operating System (0)".to_string(),
        Some(1) => "Fixed Data (1)".to_string(),
        Some(2) => "Removable Data (2)".to_string(),
        Some(other) => format!("Other ({other})"),
        None => "unknown".to_string(),
    }
}

fn conversion_status_label(code: u32) -> &'static str {
    match code {
        0 => "Fully Decrypted",
        1 => "Fully Encrypted",
        2 => "Encryption In Progress",
        3 => "Decryption In Progress",
        4 => "Encryption Paused",
        5 => "Decryption Paused",
        _ => "Unknown",
    }
}

fn protector_type_label(code: u32) -> &'static str {
    match code {
        0 => "Unknown",
        1 => "TPM",
        2 => "External Key",
        3 => "Numerical Password",
        4 => "TPM and PIN",
        5 => "TPM and Startup Key",
        6 => "TPM and PIN and Startup Key",
        7 => "Public Key",
        8 => "Passphrase",
        9 => "TPM Certificate",
        10 => "SID",
        _ => "Other",
    }
}

#[cfg(test)]
#[path = "storage_reliability_tests.rs"]
mod tests;
