//! Shared Boot Configuration Data (BCD) parsing and trap evaluation rules for
//! both online `{current}` and offline WinRE `{default}` boot entries.

use serde::Deserialize;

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
/// `BcdOSLoaderInteger_HypervisorLaunchType` (`hypervisorlaunchtype`: 0=Off, 1=Auto).
pub const BCD_TYPE_HYPERVISOR_LAUNCH_TYPE: u32 = 0x2500_00F0;

/// Parsed `hypervisorlaunchtype` state on a Windows boot loader entry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum HypervisorLaunchType {
    #[default]
    NotSet,
    Off,
    Auto,
    Unknown,
}

/// A BCD element monitored by WinMedic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BcdElement {
    NumProc,
    TruncateMemory,
    RemoveMemory,
    UsePlatformClock,
    SafeBoot,
    TestSigning,
    NoIntegrityChecks,
}

impl BcdElement {
    /// Exact ASCII element name passed to `bcdedit /deletevalue <id> <element>`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::NumProc => "numproc",
            Self::TruncateMemory => "truncatememory",
            Self::RemoveMemory => "removememory",
            Self::UsePlatformClock => "useplatformclock",
            Self::SafeBoot => "safeboot",
            Self::TestSigning => "testsigning",
            Self::NoIntegrityChecks => "nointegritychecks",
        }
    }

    /// Official Microsoft `BcdElementType` numeric identifier.
    pub const fn element_type(self) -> u32 {
        match self {
            Self::NumProc => BCD_TYPE_NUMPROC,
            Self::TruncateMemory => BCD_TYPE_TRUNCATE_MEMORY,
            Self::RemoveMemory => BCD_TYPE_REMOVE_MEMORY,
            Self::UsePlatformClock => BCD_TYPE_USE_PLATFORM_CLOCK,
            Self::SafeBoot => BCD_TYPE_SAFE_BOOT,
            Self::TestSigning => BCD_TYPE_TEST_SIGNING,
            Self::NoIntegrityChecks => BCD_TYPE_NO_INTEGRITY_CHECKS,
        }
    }

    /// Whether this element is still active in `state` (used for read-back
    /// verification after `bcdedit /deletevalue`).
    pub fn is_active(self, state: &BcdState) -> bool {
        match self {
            Self::NumProc => state.numproc.is_some(),
            Self::TruncateMemory => state.truncatememory.is_some(),
            Self::RemoveMemory => state.removememory.is_some_and(|mb| mb > 0),
            Self::UsePlatformClock => state.useplatformclock == Some(true),
            Self::SafeBoot => state.safeboot.is_some(),
            Self::TestSigning => state.testsigning == Some(true),
            Self::NoIntegrityChecks => state.nointegritychecks == Some(true),
        }
    }
}

/// Parsed BCD settings of a Windows boot loader entry (`{current}` online or
/// `{default}` offline).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BcdState {
    /// Hardware logical CPU count reported alongside an online query (`0` if unknown).
    pub logical_cpus: u64,
    pub numproc: Option<u64>,
    pub truncatememory: Option<u64>,
    pub removememory: Option<u64>,
    pub useplatformclock: Option<bool>,
    /// SafeBoot mode label or numeric ID when present.
    pub safeboot: Option<String>,
    pub testsigning: Option<bool>,
    pub nointegritychecks: Option<bool>,
    pub hypervisorlaunchtype: HypervisorLaunchType,
}

/// Target evaluation mode controlling which BCD traps apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BcdEvalMode {
    /// Online `{current}` evaluation against known hardware logical CPU count.
    Online { logical_cpus: u64 },
    /// Offline WinRE `{default}` evaluation focusing on boot-blocking traps.
    Offline,
}

/// A detected BCD trap independent of online vs. offline presentation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BcdTrap {
    NumProc { cap: u64, logical_cpus: Option<u64> },
    TruncateMemory { limit_bytes: u64 },
    RemoveMemory { removed_mb: u64 },
    UsePlatformClock,
    SafeBoot { mode: String },
    TestSigning,
    NoIntegrityChecks,
}

impl BcdTrap {
    pub const fn element(&self) -> BcdElement {
        match self {
            Self::NumProc { .. } => BcdElement::NumProc,
            Self::TruncateMemory { .. } => BcdElement::TruncateMemory,
            Self::RemoveMemory { .. } => BcdElement::RemoveMemory,
            Self::UsePlatformClock => BcdElement::UsePlatformClock,
            Self::SafeBoot { .. } => BcdElement::SafeBoot,
            Self::TestSigning => BcdElement::TestSigning,
            Self::NoIntegrityChecks => BcdElement::NoIntegrityChecks,
        }
    }
}

/// Evaluate `state` under `mode` and return every active BCD trap.
pub fn evaluate_bcd(state: &BcdState, mode: BcdEvalMode) -> Vec<BcdTrap> {
    let mut traps = Vec::new();
    match mode {
        BcdEvalMode::Online { logical_cpus } => {
            if let Some(cap) = state.numproc
                && cap > 0
                && logical_cpus > 0
                && cap < logical_cpus
            {
                traps.push(BcdTrap::NumProc {
                    cap,
                    logical_cpus: Some(logical_cpus),
                });
            }
            if let Some(limit_bytes) = state.truncatememory {
                traps.push(BcdTrap::TruncateMemory { limit_bytes });
            }
            if let Some(removed_mb) = state.removememory
                && removed_mb > 0
            {
                traps.push(BcdTrap::RemoveMemory { removed_mb });
            }
            if state.useplatformclock == Some(true) {
                traps.push(BcdTrap::UsePlatformClock);
            }
            if let Some(ref mode) = state.safeboot {
                traps.push(BcdTrap::SafeBoot { mode: mode.clone() });
            }
            if state.testsigning == Some(true) {
                traps.push(BcdTrap::TestSigning);
            }
            if state.nointegritychecks == Some(true) {
                traps.push(BcdTrap::NoIntegrityChecks);
            }
        }
        BcdEvalMode::Offline => {
            if let Some(ref mode) = state.safeboot {
                traps.push(BcdTrap::SafeBoot { mode: mode.clone() });
            }
            if let Some(cap) = state.numproc {
                traps.push(BcdTrap::NumProc {
                    cap,
                    logical_cpus: None,
                });
            }
            if let Some(limit_bytes) = state.truncatememory {
                traps.push(BcdTrap::TruncateMemory { limit_bytes });
            }
            if let Some(removed_mb) = state.removememory
                && removed_mb > 0
            {
                traps.push(BcdTrap::RemoveMemory { removed_mb });
            }
        }
    }
    traps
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

/// Parse the JSON emitted by the WMI `ROOT\WMI` `BcdStore` query.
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
            BCD_TYPE_HYPERVISOR_LAUNCH_TYPE => {
                state.hypervisorlaunchtype = match el.integer.as_ref().and_then(parse_u64_value) {
                    Some(0) => HypervisorLaunchType::Off,
                    Some(1) => HypervisorLaunchType::Auto,
                    _ => HypervisorLaunchType::Unknown,
                };
            }
            _ => {}
        }
    }

    Ok(state)
}

/// Extract `logical_cpus` reported alongside a failed WMI `BcdStore` JSON
/// response so the `bcdedit` fallback can still use `Win32_Processor` hardware
/// thread count when `root/cimv2` succeeded even though `root/wmi` failed.
pub fn parse_bcd_wmi_fallback_cpus(stdout: &str) -> u64 {
    serde_json::from_str::<RawBcdResponse>(stdout.trim())
        .ok()
        .and_then(|resp| resp.logical_cpus)
        .unwrap_or(0)
}

fn parse_bcdedit_hypervisor_launch_type(value: &str) -> HypervisorLaunchType {
    match value.trim().to_lowercase().as_str() {
        "off" | "0" | "aus" | "désactivé" | "desactivado" | "disattivato" | "desativado"
        | "uit" | "выкл" | "выкл." => HypervisorLaunchType::Off,
        "auto"
        | "1"
        | "automatisch"
        | "automatique"
        | "automático"
        | "automatico"
        | "авто"
        | "авто."
        | "автоматически"
        | "automatyczny"
        | "automatycznie"
        | "automatisk"
        | "otomatik"
        | "automaticky"
        | "automatický"
        | "automatikus"
        | "automaattinen"
        | "自動"
        | "自动"
        | "자동" => HypervisorLaunchType::Auto,
        _ => HypervisorLaunchType::Unknown,
    }
}

/// Parse an unambiguous boolean token printed by `bcdedit /enum`.
/// Returns `None` for unrecognized localized text so callers fail safe instead
/// of inventing a finding.
pub fn parse_bcdedit_bool(value: &str) -> Option<bool> {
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

/// Whether `token` is a standard braced BCD object GUID
/// (`{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}`).
pub fn looks_like_bcd_guid(token: &str) -> bool {
    let bytes = token.as_bytes();
    bytes.len() == 38
        && bytes[0] == b'{'
        && bytes[37] == b'}'
        && bytes[9] == b'-'
        && bytes[14] == b'-'
        && bytes[19] == b'-'
        && bytes[24] == b'-'
        && bytes[1..37]
            .iter()
            .enumerate()
            .all(|(i, b)| matches!(i, 8 | 13 | 18 | 23) || b.is_ascii_hexdigit())
}

/// Language-neutral parser for `bcdedit.exe /enum {current}` and
/// `bcdedit.exe /store <bcd_path> /enum {default}`.
///
/// BCD element names (`numproc`, `truncatememory`, `removememory`,
/// `useplatformclock`, `safeboot`, `testsigning`, `nointegritychecks`) are
/// language-neutral ASCII across Windows display languages, whereas standard
/// row labels (`identifier`, `device`, `path`, `osdevice`, `systemroot`) are
/// localized (`Bezeichner`, `Gerät`, `Pfad`, etc.). To recognize a healthy
/// dump in any display language, entry detection checks language-independent
/// tokens (`{current}`, `{default}`, braced GUIDs, `partition=`, `vhd=`,
/// `locate=`, `ramdisk=`, and `\winload.`) in addition to ASCII labels.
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
            || rest_lower == "{default}"
            || looks_like_bcd_guid(&rest_lower)
            || rest_lower.starts_with("partition=")
            || rest_lower.starts_with("vhd=")
            || rest_lower.starts_with("locate=")
            || rest_lower.starts_with("ramdisk=")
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
            "hypervisorlaunchtype" => {
                saw_bcd_entry = true;
                state.hypervisorlaunchtype = parse_bcdedit_hypervisor_launch_type(rest);
            }
            _ => {}
        }
    }

    if !saw_bcd_entry {
        return Err("bcdedit /enum returned no recognizable BCD entry".to_string());
    }
    Ok(state)
}
