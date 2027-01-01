//! Advice-only NVMe/SSD reliability counter and BitLocker diagnostics (CIM JSON).

use crate::engine::issue::{BY_HAND, Issue, RiskScore, Severity};
use crate::utils::cmd::{CommandRunner, parse_ps_json, ps_vec_or_one};
use crate::utils::debug_log::DebugTrace;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

pub(crate) const RELIABILITY_ISSUE_PREFIX: &str = "storage_reliability_";
pub(crate) const BITLOCKER_ISSUE_PREFIX: &str = "storage_bitlocker_";
pub(crate) const NOT_CHECKED_STORAGE_RELIABILITY: &str = "NVMe/SSD reliability counters (wear, uncorrected errors, temperature) were not checked: Windows did not report them.";
pub(crate) const NOT_CHECKED_BITLOCKER: &str =
    "BitLocker / Device Encryption status was not checked: Windows did not report it.";
pub(crate) const WEAR_WARNING_PERCENT: u8 = 80;
pub(crate) const WEAR_CRITICAL_PERCENT: u8 = 90;
pub(crate) const TEMP_WARNING_MARGIN_C: u8 = 5;
const MEDIA_TYPE_HDD: i32 = 3;
const CONVERSION_FULLY_ENCRYPTED: u32 = 1;
const CONVERSION_ENCRYPTION_PAUSED: u32 = 4;
const KEY_PROTECTOR_NUMERICAL_PASSWORD: u32 = 3;
const QUERY_TIMEOUT: Duration = Duration::from_secs(20);

/// Per-disk CIM query capturing `NativeErrorCode`/`HResult` so virtual disks skip cleanly.
pub(crate) const STORAGE_RELIABILITY_SCRIPT: &str = r#"try { $disks = @(Get-CimInstance -Namespace 'root\Microsoft\Windows\Storage' -ClassName MSFT_PhysicalDisk -ErrorAction Stop) } catch { $ex = $_.Exception; $c = if ($null -ne $ex.NativeErrorCode) { [string]$ex.NativeErrorCode } else { '' }; $h = if ($null -ne $ex.HResult) { '0x{0:x8}' -f [int32]$ex.HResult } else { '' }; [PSCustomObject]@{ ok = $false; error_code = $c; hresult = $h; error = [string]$ex.Message; disks = @() } | ConvertTo-Json -Depth 4 -Compress; exit 0 }; $rows = foreach ($d in $disks) { $ok = $true; $has = $false; $ec = ''; $eh = ''; $em = ''; $c = $null; try { $c = Get-CimAssociatedInstance -InputObject $d -Association MSFT_PhysicalDiskToStorageReliabilityCounter -ErrorAction Stop | Select-Object -First 1; $has = $null -ne $c } catch { $ok = $false; $ex = $_.Exception; $ec = if ($null -ne $ex.NativeErrorCode) { [string]$ex.NativeErrorCode } else { '' }; $eh = if ($null -ne $ex.HResult) { '0x{0:x8}' -f [int32]$ex.HResult } else { '' }; $em = [string]$ex.Message }; [PSCustomObject]@{ device_id = [string]$d.DeviceId; friendly_name = [string]$d.FriendlyName; serial = [string]$d.SerialNumber; unique_id = [string]$d.UniqueId; media_type = if ($null -ne $d.MediaType) { [int]$d.MediaType } else { $null }; bus_type = if ($null -ne $d.BusType) { [int]$d.BusType } else { $null }; health_status = if ($null -ne $d.HealthStatus) { [int]$d.HealthStatus } else { $null }; counter_ok = $ok; has_counter = $has; error_code = $ec; hresult = $eh; error = $em; wear = if ($has -and $null -ne $c.Wear) { [int]$c.Wear } else { $null }; read_errors_uncorrected = if ($has -and $null -ne $c.ReadErrorsUncorrected) { [uint64]$c.ReadErrorsUncorrected } else { $null }; write_errors_uncorrected = if ($has -and $null -ne $c.WriteErrorsUncorrected) { [uint64]$c.WriteErrorsUncorrected } else { $null }; temperature = if ($has -and $null -ne $c.Temperature) { [int]$c.Temperature } else { $null }; temperature_max = if ($has -and $null -ne $c.TemperatureMax) { [int]$c.TemperatureMax } else { $null }; power_on_hours = if ($has -and $null -ne $c.PowerOnHours) { [uint64]$c.PowerOnHours } else { $null } } }; [PSCustomObject]@{ ok = $true; error_code = ''; hresult = ''; error = ''; disks = @($rows) } | ConvertTo-Json -Depth 4 -Compress"#;

/// Reads only numeric status codes and key protector type IDs; never fetches recovery secrets.
pub(crate) const BITLOCKER_STATUS_SCRIPT: &str = r#"try { $vols = @(Get-CimInstance -Namespace 'root\cimv2\security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -ErrorAction Stop) } catch { $ex = $_.Exception; $c = if ($null -ne $ex.NativeErrorCode) { [string]$ex.NativeErrorCode } else { '' }; $h = if ($null -ne $ex.HResult) { '0x{0:x8}' -f [int32]$ex.HResult } else { '' }; $sup = -not ($c -in @('InvalidNamespace','InvalidClass') -or $h -in @('0x8004100e','0x80041010')); [PSCustomObject]@{ ok = (-not $sup); supported = $sup; error_code = $c; hresult = $h; error = if ($sup) { [string]$ex.Message } else { '' }; volumes = @() } | ConvertTo-Json -Depth 4 -Compress; exit 0 }; $rows = foreach ($v in $vols) { $qok = $true; $ec = ''; $eh = ''; $em = ''; $cs = $null; $ep = $null; $ps = $null; $pok = $true; $pts = @(); try { $cv = Invoke-CimMethod -InputObject $v -MethodName GetConversionStatus -ErrorAction Stop; if ($null -ne $cv.ReturnValue -and [uint32]$cv.ReturnValue -eq 0) { if ($null -ne $cv.ConversionStatus) { $cs = [uint32]$cv.ConversionStatus }; if ($null -ne $cv.EncryptionPercentage) { $ep = [uint32]$cv.EncryptionPercentage } } else { $qok = $false; $eh = if ($null -ne $cv.ReturnValue) { '0x{0:x8}' -f [uint32]$cv.ReturnValue } else { '' }; $em = 'GetConversionStatus failed' }; $pr = Invoke-CimMethod -InputObject $v -MethodName GetProtectionStatus -ErrorAction Stop; if ($null -ne $pr.ReturnValue -and [uint32]$pr.ReturnValue -eq 0) { if ($null -ne $pr.ProtectionStatus) { $ps = [uint32]$pr.ProtectionStatus } } else { $qok = $false; if ($eh -eq '' -and $null -ne $pr.ReturnValue) { $eh = '0x{0:x8}' -f [uint32]$pr.ReturnValue }; if ($em -eq '') { $em = 'GetProtectionStatus failed' } }; if ($qok -and ($cs -eq 1 -or $cs -eq 4) -and $ps -eq 0) { try { $kp = Invoke-CimMethod -InputObject $v -MethodName GetKeyProtectors -Arguments @{ KeyProtectorType = [uint32]0 } -ErrorAction Stop; if ($null -ne $kp.ReturnValue -and [uint32]$kp.ReturnValue -eq 0) { foreach ($id in @($kp.VolumeKeyProtectorID)) { if ($id) { $kt = Invoke-CimMethod -InputObject $v -MethodName GetKeyProtectorType -Arguments @{ VolumeKeyProtectorID = [string]$id } -ErrorAction Stop; if ($null -ne $kt.ReturnValue -and [uint32]$kt.ReturnValue -eq 0 -and $null -ne $kt.KeyProtectorType) { $pts += [uint32]$kt.KeyProtectorType } else { $pok = $false } } } } else { $pok = $false } } catch { $pok = $false } } } catch { $qok = $false; $ex = $_.Exception; $ec = if ($null -ne $ex.NativeErrorCode) { [string]$ex.NativeErrorCode } else { '' }; $eh = if ($null -ne $ex.HResult) { '0x{0:x8}' -f [int32]$ex.HResult } else { '' }; $em = [string]$ex.Message }; [PSCustomObject]@{ drive_letter = [string]$v.DriveLetter; device_id = [string]$v.DeviceID; volume_type = if ($null -ne $v.VolumeType) { [uint32]$v.VolumeType } else { $null }; initialized_for_protection = if ($null -ne $v.IsVolumeInitializedForProtection) { [bool]$v.IsVolumeInitializedForProtection } else { $null }; query_ok = $qok; error_code = $ec; hresult = $eh; error = $em; conversion_status = $cs; encryption_percentage = $ep; protection_status = $ps; protectors_ok = $pok; protector_types = @($pts) } }; [PSCustomObject]@{ ok = $true; supported = $true; error_code = ''; hresult = ''; error = ''; volumes = @($rows) } | ConvertTo-Json -Depth 4 -Compress"#;

#[derive(Debug, Clone, Default)]
pub(crate) struct StorageHealthScanResult {
    pub(crate) issues: Vec<Issue>,
    pub(crate) not_checked: Vec<String>,
    pub(crate) physical_disks: Option<Vec<DiskReliability>>,
}

impl StorageHealthScanResult {
    pub(crate) fn extend(&mut self, other: Self) {
        self.issues.extend(other.issues);
        for note in other.not_checked {
            push_unique(&mut self.not_checked, &note);
        }
        if self.physical_disks.is_none() {
            self.physical_disks = other.physical_disks;
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct ReliabilitySnapshot {
    pub(crate) ok: bool,
    #[serde(default)]
    pub(crate) error_code: String,
    #[serde(default)]
    pub(crate) hresult: String,
    #[serde(default)]
    pub(crate) error: String,
    #[serde(default, deserialize_with = "ps_vec_or_one")]
    pub(crate) disks: Vec<DiskReliability>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub(crate) struct DiskReliability {
    pub(crate) device_id: String,
    pub(crate) friendly_name: String,
    pub(crate) serial: String,
    pub(crate) unique_id: String,
    pub(crate) media_type: Option<i32>,
    pub(crate) bus_type: Option<i32>,
    pub(crate) health_status: Option<i32>,
    pub(crate) counter_ok: bool,
    pub(crate) has_counter: bool,
    pub(crate) error_code: String,
    pub(crate) hresult: String,
    pub(crate) error: String,
    pub(crate) wear: Option<i32>,
    pub(crate) read_errors_uncorrected: Option<u64>,
    pub(crate) write_errors_uncorrected: Option<u64>,
    pub(crate) temperature: Option<i32>,
    pub(crate) temperature_max: Option<i32>,
    pub(crate) power_on_hours: Option<u64>,
}

impl DiskReliability {
    /// True for SSD (4), SCM (5), or NVMe bus (17).
    pub(crate) fn is_ssd(&self) -> bool {
        matches!(self.media_type, Some(4 | 5)) || self.bus_type == Some(17)
    }
}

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
    #[serde(default, deserialize_with = "ps_vec_or_one")]
    pub(crate) volumes: Vec<BitLockerVolume>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub(crate) struct BitLockerVolume {
    pub(crate) drive_letter: String,
    pub(crate) device_id: String,
    pub(crate) volume_type: Option<u32>,
    pub(crate) initialized_for_protection: Option<bool>,
    pub(crate) query_ok: bool,
    pub(crate) error_code: String,
    pub(crate) hresult: String,
    pub(crate) error: String,
    pub(crate) conversion_status: Option<u32>,
    pub(crate) encryption_percentage: Option<u32>,
    pub(crate) protection_status: Option<u32>,
    #[serde(default = "default_true")]
    pub(crate) protectors_ok: bool,
    #[serde(default, deserialize_with = "ps_vec_or_one")]
    pub(crate) protector_types: Vec<u32>,
}

impl Default for BitLockerVolume {
    fn default() -> Self {
        Self {
            drive_letter: String::new(),
            device_id: String::new(),
            volume_type: None,
            initialized_for_protection: None,
            query_ok: false,
            error_code: String::new(),
            hresult: String::new(),
            error: String::new(),
            conversion_status: None,
            encryption_percentage: None,
            protection_status: None,
            protectors_ok: true,
            protector_types: Vec::new(),
        }
    }
}

pub(crate) fn evaluate_storage_reliability(
    module_id: &str,
    snap: &ReliabilitySnapshot,
) -> StorageHealthScanResult {
    let mut res = StorageHealthScanResult::default();
    if !snap.ok {
        push_unique(&mut res.not_checked, NOT_CHECKED_STORAGE_RELIABILITY);
        return res;
    }
    let mut used = HashSet::new();
    for (idx, disk) in snap.disks.iter().enumerate() {
        if !disk.counter_ok {
            if !is_counter_unsupported(&disk.error_code, &disk.hresult) {
                push_unique(&mut res.not_checked, NOT_CHECKED_STORAGE_RELIABILITY);
            }
        } else if disk.has_counter
            && let Some(issue) = build_reliability_issue(module_id, disk, idx, &mut used)
        {
            res.issues.push(issue);
        }
    }
    res
}

pub(crate) fn evaluate_bitlocker_status(
    module_id: &str,
    snap: &BitLockerSnapshot,
) -> StorageHealthScanResult {
    let mut res = StorageHealthScanResult::default();
    if !snap.supported {
        return res;
    }
    if !snap.ok {
        if !is_bitlocker_class_missing(&snap.error_code, &snap.hresult) {
            push_unique(&mut res.not_checked, NOT_CHECKED_BITLOCKER);
        }
        return res;
    }
    let mut used = HashSet::new();
    for (idx, vol) in snap.volumes.iter().enumerate() {
        let Some((conv, prot)) = vol
            .query_ok
            .then_some(vol.conversion_status.zip(vol.protection_status))
            .flatten()
        else {
            push_unique(&mut res.not_checked, NOT_CHECKED_BITLOCKER);
            continue;
        };
        if prot != 0 {
            continue;
        }
        if matches!(
            conv,
            CONVERSION_FULLY_ENCRYPTED | CONVERSION_ENCRYPTION_PAUSED
        ) && !vol.protectors_ok
        {
            push_unique(&mut res.not_checked, NOT_CHECKED_BITLOCKER);
        }
        res.issues
            .extend(build_bitlocker_issue(module_id, vol, conv, idx, &mut used));
    }
    res
}

/// Checks exit status before inspecting stdout so partial JSON never masks failure.
async fn query_json_checked<T: DeserializeOwned>(
    runner: &Arc<dyn CommandRunner>,
    script: &str,
    label: &str,
    dbg: &DebugTrace,
) -> Option<T> {
    let out = runner.query_powershell(script, QUERY_TIMEOUT).await.ok()?;
    if !out.success || out.exit_code != Some(0) {
        dbg.warn(format!("{label} exited {:?}", out.exit_code))
            .await;
        return None;
    }
    parse_ps_json(&out.stdout).ok()
}

pub(crate) async fn scan_storage_reliability_and_bitlocker(
    r: &Arc<dyn CommandRunner>,
    mid: &str,
    dbg: &DebugTrace,
) -> StorageHealthScanResult {
    let mut out = match query_json_checked::<ReliabilitySnapshot>(
        r,
        STORAGE_RELIABILITY_SCRIPT,
        "reliability",
        dbg,
    )
    .await
    {
        Some(snap) => {
            if !snap.ok {
                dbg.warn(format!("MSFT_PhysicalDisk failed: {}", snap.hresult))
                    .await;
            }
            let mut res = evaluate_storage_reliability(mid, &snap);
            if snap.ok {
                res.physical_disks = Some(snap.disks);
            }
            res
        }
        None => StorageHealthScanResult {
            issues: Vec::new(),
            not_checked: vec![NOT_CHECKED_STORAGE_RELIABILITY.into()],
            physical_disks: None,
        },
    };
    let bl =
        match query_json_checked::<BitLockerSnapshot>(r, BITLOCKER_STATUS_SCRIPT, "bitlocker", dbg)
            .await
        {
            Some(s)
                if !s.supported
                    || (!s.ok && is_bitlocker_class_missing(&s.error_code, &s.hresult)) =>
            {
                StorageHealthScanResult::default()
            }
            Some(snap) => {
                if !snap.ok {
                    dbg.warn(format!("Win32_EncryptableVolume failed: {}", snap.hresult))
                        .await;
                }
                evaluate_bitlocker_status(mid, &snap)
            }
            None => StorageHealthScanResult {
                issues: Vec::new(),
                not_checked: vec![NOT_CHECKED_BITLOCKER.into()],
                physical_disks: None,
            },
        };
    out.extend(bl);
    out
}

fn build_reliability_issue(
    module_id: &str,
    d: &DiskReliability,
    idx: usize,
    used: &mut HashSet<String>,
) -> Option<Issue> {
    let (mut sev, mut sum, mut extra) = (None::<Severity>, Vec::new(), String::new());
    let mut flag = |s: Severity, msg: String, line: String| {
        sev = Some(sev.map_or(s, |c| if c <= s { c } else { s }));
        sum.push(msg);
        extra.push_str(&format!("\n{line}"));
    };
    if d.media_type != Some(MEDIA_TYPE_HDD)
        && let Some(w) = d.wear.filter(|&w| (0..=100).contains(&w))
    {
        if w >= i32::from(WEAR_CRITICAL_PERCENT) {
            flag(
                Severity::Critical,
                format!("{w}% wear (near endurance limit)"),
                format!("Wear: {w}% (critical >= {WEAR_CRITICAL_PERCENT}%)"),
            );
        } else if w >= i32::from(WEAR_WARNING_PERCENT) {
            flag(
                Severity::Warning,
                format!("{w}% wear"),
                format!("Wear: {w}% (warning >= {WEAR_WARNING_PERCENT}%)"),
            );
        }
    }
    for (val, kind) in [
        (d.read_errors_uncorrected, "read"),
        (d.write_errors_uncorrected, "write"),
    ] {
        if let Some(n) = val.filter(|&n| n > 0) {
            flag(
                Severity::Critical,
                format!("{n} uncorrected {kind} error(s)"),
                format!("Uncorrected {kind} errors: {n}"),
            );
        }
    }
    let hot = matches!((d.temperature, d.temperature_max), (Some(t), Some(tm)) if (1..=150).contains(&t) && (35..=150).contains(&tm) && tm - t <= i32::from(TEMP_WARNING_MARGIN_C));
    if hot && let (Some(t), Some(tm)) = (d.temperature, d.temperature_max) {
        let (s, note, line) = if t >= tm {
            (
                Severity::Critical,
                "at/above",
                format!("Temperature: {t} C (max: {tm} C)"),
            )
        } else {
            (
                Severity::Warning,
                "close to",
                format!("Temperature: {t} C (within {TEMP_WARNING_MARGIN_C} C of {tm} C max)"),
            )
        };
        flag(s, format!("{t} C ({note} {tm} C max)"), line);
    }
    let sev = sev?;
    let name = if !d.friendly_name.trim().is_empty() {
        d.friendly_name.trim().to_string()
    } else if !d.device_id.trim().is_empty() {
        format!("Disk {}", d.device_id.trim())
    } else {
        "Unknown disk".into()
    };
    let key = [&d.serial, &d.unique_id, &d.device_id, &d.friendly_name]
        .into_iter()
        .find(|p| p.chars().any(|c| c.is_ascii_alphanumeric()))
        .map_or("", String::as_str);
    let dev = Some(d.device_id.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown");
    let mut details = format!(
        "Drive: {name}\nDevice ID: {dev}\nMedia type: {}\nBus type: {}\nGeneric SMART HealthStatus: {}",
        code_label(MEDIA_TYPES, d.media_type.map(|v| v as u32), "Other", false),
        code_label(BUS_TYPES, d.bus_type.map(|v| v as u32), "Other", false),
        code_label(
            HEALTH_STATUSES,
            d.health_status.map(|v| v as u32),
            "Unknown",
            true
        )
    );
    if !d.serial.trim().is_empty() {
        details.push_str(&format!("\nSerial number: {}", d.serial.trim()));
    }
    details.push_str(&extra);
    if let Some(h) = d.power_on_hours {
        details.push_str(&format!("\nPower-on hours: {h}"));
    }
    let note = if d.health_status == Some(0) {
        " Windows generic SMART still reports Healthy, so this is an early warning before failure."
    } else {
        ""
    };
    let mut steps = vec![format!(
        "{BY_HAND}Back up important data from '{name}' before servicing the drive"
    )];
    if hot {
        steps.push(format!(
            "{BY_HAND}Check case airflow, dust filters, and M.2 heatsink contact for '{name}'"
        ));
    }
    steps.push(format!("{BY_HAND}Run the drive vendor's diagnostic tool (Samsung Magician, WD Dashboard, Crucial Storage Executive, or SeaTools)"));
    let joined = sum.join(", ");
    let id = unique_id(
        RELIABILITY_ISSUE_PREFIX,
        &sanitize_slug(key, &format!("disk_{idx}")),
        idx,
        used,
    );
    Some(Issue::new(
        id,
        module_id,
        format!("SSD/NVMe reliability warning for '{name}': {joined}"),
        "Storage & File System",
        sev,
        RiskScore::Low,
        format!(
            "Storage reliability counters for '{name}' report {joined}.{note} Back up important data and check cooling or plan a drive replacement as needed."
        ),
        details,
        "Back up important data and inspect the drive with its vendor tool",
        steps,
    ).with_advice_only().with_classified_metadata())
}

const BL_CASES: [&str; 5] = [
    "paused_|BitLocker encryption on {L} is paused|Volume {L} is partially encrypted with encryption paused and protection off. Back up your recovery key and resume or complete decryption.|Review paused BitLocker encryption on {L}|Check progress with 'manage-bde -status {L}'|Back up your recovery key before resuming encryption in BitLocker settings",
    "suspended_|BitLocker protection on {L} is off while encrypted|Volume {L} is fully encrypted, but protection is off (key exposed in the clear on disk) and key protector types could not be queried.|Check BitLocker status on {L} and resume protection|Run 'manage-bde -status {L}' to inspect key protectors|Confirm a recovery key is backed up externally, then resume protection",
    "waiting_activation_|BitLocker / Device Encryption on {L} is waiting for activation|Volume {L} is fully encrypted, but protection is off and no active key protector is bound — the key is stored in the clear on disk until activated.|Activate Device Encryption / BitLocker on {L}|On Windows Home, sign in with a Microsoft account and enable Device Encryption in Settings|On Pro/Enterprise, run 'manage-bde -protectors -add {L} -RecoveryPassword', save the key externally, and enable protection",
    "suspended_|BitLocker protection on {L} is suspended (no recovery password protector)|Volume {L} is fully encrypted, protection is off (key exposed in the clear on disk), and no Numerical Password recovery protector was found.|Add and back up a recovery key on {L}, then resume|Add a 48-digit recovery password ('manage-bde -protectors -add {L} -RecoveryPassword') and store it externally|If no firmware update is pending, resume with 'Resume-BitLocker -MountPoint {L}'",
    "suspended_|BitLocker protection on {L} is suspended|Volume {L} is fully encrypted with key protectors configured, but protection is off (key exposed in the clear on disk). WinMedic cannot verify whether the recovery key is backed up externally.|Verify recovery key backup, then resume BitLocker on {L}|Confirm you have a safe external copy of the recovery key for {L}|If no firmware update is pending, resume with 'Resume-BitLocker -MountPoint {L}'",
];

fn build_bitlocker_issue(
    module_id: &str,
    v: &BitLockerVolume,
    conv: u32,
    idx: usize,
    used: &mut HashSet<String>,
) -> Option<Issue> {
    if !matches!(
        conv,
        CONVERSION_FULLY_ENCRYPTED | CONVERSION_ENCRYPTION_PAUSED
    ) {
        return None;
    }
    let dl = v.drive_letter.trim();
    let label = [dl, v.device_id.trim()]
        .into_iter()
        .find(|s| !s.is_empty())
        .unwrap_or("Volume");
    let slug = sanitize_slug(
        if dl.is_empty() {
            v.device_id.trim()
        } else {
            dl
        },
        &format!("vol_{idx}"),
    );
    let has_secure = v.protector_types.iter().any(|&t| (1..=10).contains(&t));
    let has_recovery = v
        .protector_types
        .contains(&KEY_PROTECTOR_NUMERICAL_PASSWORD);
    let (vtype, cstat) = (
        code_label(VOLUME_TYPES, v.volume_type, "Other", true),
        code_label(CONVERSION_STATUSES, Some(conv), "Unknown", true),
    );
    let mut details = format!(
        "Volume: {label}\nVolume type: {vtype}\nConversionStatus: {cstat}\nProtectionStatus: Off (0)"
    );
    if let Some(p) = v.encryption_percentage {
        details.push_str(&format!("\nEncryption percentage: {p}%"));
    }
    if let Some(i) = v.initialized_for_protection {
        details.push_str(&format!("\nInitialized for protection: {i}"));
    }
    let kp = if !v.protectors_ok {
        "could not be queried".into()
    } else if v.protector_types.is_empty() {
        "none".into()
    } else {
        v.protector_types
            .iter()
            .map(|&t| code_label(PROTECTOR_TYPES, Some(t), "Other", true))
            .collect::<Vec<_>>()
            .join(", ")
    };
    details.push_str(&format!("\nKey protector types: {kp}"));

    let case_idx = if conv == CONVERSION_ENCRYPTION_PAUSED {
        0
    } else if !v.protectors_ok {
        1
    } else if !has_secure {
        2
    } else if !has_recovery {
        3
    } else {
        4
    };
    let f: Vec<&str> = BL_CASES[case_idx].split('|').collect();
    let (kind, title, desc, rec, s1, s2) = (f[0], f[1], f[2], f[3], f[4], f[5]);
    let fill = |t: &str| t.replace("{L}", label);
    let steps = vec![
        format!("{BY_HAND}{}", fill(s1)),
        format!("{BY_HAND}{}", fill(s2)),
    ];
    let id = unique_id(&format!("{BITLOCKER_ISSUE_PREFIX}{kind}"), &slug, idx, used);
    Some(
        Issue::new(
            id,
            module_id,
            fill(title),
            "Storage & File System",
            Severity::Warning,
            RiskScore::Low,
            fill(desc),
            details,
            fill(rec),
            steps,
        )
        .with_advice_only()
        .with_classified_metadata(),
    )
}

fn is_counter_unsupported(code: &str, hr: &str) -> bool {
    code.eq_ignore_ascii_case("NotSupported") || hr.eq_ignore_ascii_case("0x8004100c")
}
fn is_bitlocker_class_missing(code: &str, hr: &str) -> bool {
    code.eq_ignore_ascii_case("InvalidNamespace")
        || code.eq_ignore_ascii_case("InvalidClass")
        || hr.eq_ignore_ascii_case("0x8004100e")
        || hr.eq_ignore_ascii_case("0x80041010")
}
fn push_unique(list: &mut Vec<String>, note: &str) {
    if !list.iter().any(|x| x == note) {
        list.push(note.to_string());
    }
}
fn sanitize_slug(raw: &str, fallback: &str) -> String {
    let s: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    let t = s.trim_matches('_');
    if t.is_empty() {
        fallback.to_string()
    } else {
        t.to_string()
    }
}
fn unique_id(prefix: &str, slug: &str, idx: usize, used: &mut HashSet<String>) -> String {
    [format!("{prefix}{slug}"), format!("{prefix}{slug}_{idx}")]
        .into_iter()
        .chain((1usize..).map(|n| format!("{prefix}{slug}_{idx}_{n}")))
        .find(|id| used.insert(id.clone()))
        .unwrap()
}

const MEDIA_TYPES: &str = "0=Unspecified (0);3=HDD (3);4=SSD (4);5=SCM (5)";
const BUS_TYPES: &str = "3=ATA (3);7=USB (7);8=RAID (8);10=SAS (10);11=SATA (11);14=Virtual (14);15=File Backed Virtual (15);16=Storage Spaces (16);17=NVMe (17)";
const HEALTH_STATUSES: &str = "0=Healthy;1=Warning;2=Unhealthy;5=Unknown";
const VOLUME_TYPES: &str = "0=Operating System;1=Fixed Data;2=Removable Data";
const CONVERSION_STATUSES: &str = "0=Fully Decrypted;1=Fully Encrypted;2=Encryption In Progress;3=Decryption In Progress;4=Encryption Paused;5=Decryption Paused";
const PROTECTOR_TYPES: &str = "0=Unknown;1=TPM;2=External Key;3=Numerical Password;4=TPM and PIN;5=TPM and Startup Key;6=TPM and PIN and Startup Key;7=Public Key;8=Passphrase;9=TPM Certificate;10=SID";

fn code_label(table: &str, code: Option<u32>, other: &str, append_code: bool) -> String {
    let Some(c) = code else {
        return "unknown".into();
    };
    let k = c.to_string();
    let name = table
        .split(';')
        .filter_map(|e| e.split_once('='))
        .find(|&(id, _)| id == k)
        .map_or(other, |(_, v)| v);
    if append_code {
        format!("{name} ({c})")
    } else {
        name.into()
    }
}

#[cfg(test)]
#[path = "storage_reliability_tests.rs"]
mod tests;
