//! Online Windows Update, Store, and local Group Policy (`Registry.pol`) checks.
//!
//! Pure policy trigger rules and WU/Store evaluation live in
//! [`crate::modules::windows_rules::policies`] so online and offline checks
//! share one rule set. This module adds online benefit mapping and the
//! `[MS-GPREG]` `Registry.pol` binary parser.

use super::defender::DEFENDER_OFF;
use super::shell_tools::{
    POLICY_APP_PRIVACY_CAMERA_ID, POLICY_APP_PRIVACY_MIC_ID, POLICY_DISABLE_CMD_ID,
    POLICY_DISABLE_REGEDIT_ID, POLICY_DISABLE_TASKMGR_ID,
};
use super::tls::POLICY_DISABLE_ROOT_AUTO_UPDATE_ID;
use crate::engine::issue::RepairBenefit;
#[cfg(test)]
pub(super) use crate::modules::windows_rules::policies::{DO_NOT_CONNECT, WU_AU_POLICY_KEY};
pub use crate::modules::windows_rules::policies::{
    PolicyHit, WU_CHECK_HIDDEN, store_policies_apply, wu_and_store_policy_hits as policy_hits,
};
pub(super) use crate::modules::windows_rules::policies::{STORE_POLICY_KEY, is_on};

/// Holds `EditionID`: `Professional`, `Enterprise`, `Education`, ...
pub(super) const CURRENT_VERSION_KEY: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion";

/// Repair benefit for a policy finding. `WU_CHECK_HIDDEN` stops no background
/// updates, so it deliberately carries no benefit.
pub(super) fn policy_benefit(issue_id: &str) -> Option<RepairBenefit> {
    match issue_id {
        "tweak_policy_wsus" | "tweak_policy_wu_blocked" | "tweak_policy_no_auto_update" => {
            Some(RepairBenefit::Updates)
        }
        POLICY_DISABLE_ROOT_AUTO_UPDATE_ID => Some(RepairBenefit::Internet),
        "tweak_policy_store_off"
        | DEFENDER_OFF
        | POLICY_DISABLE_TASKMGR_ID
        | POLICY_DISABLE_REGEDIT_ID
        | POLICY_DISABLE_CMD_ID
        | POLICY_APP_PRIVACY_MIC_ID
        | POLICY_APP_PRIVACY_CAMERA_ID => Some(RepairBenefit::WindowsParts),
        _ => None,
    }
}

/// `[MS-GPREG]` `Registry.pol` header: signature `PReg` + version `1` LE.
const PREG_HEADER: &[u8; 8] = b"PReg\x01\x00\x00\x00";

const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_DWORD: u32 = 4;
const REG_DWORD_BIG_ENDIAN: u32 = 5;
const REG_QWORD: u32 = 11;

/// One parsed `[key;value;type;size;data]` entry from a `Registry.pol` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PRegEntry {
    pub(super) key: String,
    pub(super) value: String,
    pub(super) reg_type: u32,
    pub(super) data: Vec<u8>,
}

fn read_u16_le(bytes: &[u8], pos: &mut usize) -> Option<u16> {
    let slice = bytes.get(*pos..*pos + 2)?;
    *pos += 2;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    let slice = bytes.get(*pos..*pos + 4)?;
    *pos += 4;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_utf16le_z(bytes: &[u8], pos: &mut usize) -> Option<String> {
    let mut units = Vec::new();
    loop {
        let unit = read_u16_le(bytes, pos)?;
        if unit == 0 {
            return Some(String::from_utf16_lossy(&units));
        }
        units.push(unit);
    }
}

fn decode_utf16le_lossy(data: &[u8]) -> String {
    let units: Vec<u16> = data
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| u16::from_le_bytes(pair))
        .collect();
    String::from_utf16_lossy(&units)
        .trim_end_matches('\0')
        .to_string()
}

/// Parse `[MS-GPREG]` `Registry.pol` binary records. Stops safely on invalid
/// header or truncated record without panicking.
pub(super) fn parse_preg(bytes: &[u8]) -> Vec<PRegEntry> {
    if bytes.get(..8) != Some(PREG_HEADER.as_slice()) {
        return Vec::new();
    }
    let mut pos = 8usize;
    let mut entries = Vec::new();
    while pos < bytes.len() {
        if read_u16_le(bytes, &mut pos) != Some(b'[' as u16) {
            break;
        }
        let Some(key) = read_utf16le_z(bytes, &mut pos) else {
            break;
        };
        if read_u16_le(bytes, &mut pos) != Some(b';' as u16) {
            break;
        }
        let Some(value) = read_utf16le_z(bytes, &mut pos) else {
            break;
        };
        if read_u16_le(bytes, &mut pos) != Some(b';' as u16) {
            break;
        }
        let Some(reg_type) = read_u32_le(bytes, &mut pos) else {
            break;
        };
        if read_u16_le(bytes, &mut pos) != Some(b';' as u16) {
            break;
        }
        let Some(size) = read_u32_le(bytes, &mut pos) else {
            break;
        };
        if read_u16_le(bytes, &mut pos) != Some(b';' as u16) {
            break;
        }
        let Some(end) = pos.checked_add(size as usize) else {
            break;
        };
        let Some(data) = bytes.get(pos..end) else {
            break;
        };
        pos = end;
        if read_u16_le(bytes, &mut pos) != Some(b']' as u16) {
            break;
        }
        entries.push(PRegEntry {
            key,
            value,
            reg_type,
            data: data.to_vec(),
        });
    }
    entries
}

fn strip_hive_prefix(key: &str) -> &str {
    for prefix in [
        r"HKLM\",
        r"HKEY_LOCAL_MACHINE\",
        r"HKCU\",
        r"HKEY_CURRENT_USER\",
    ] {
        if key
            .get(..prefix.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(prefix))
        {
            return &key[prefix.len()..];
        }
    }
    key
}

/// Whether `full_key\value_name` is actively enabled/set in a `Registry.pol`
/// binary file. Matches keys and value names case-insensitively, ignores
/// `**del.*` / `**delvals.` / `**deletevalues` deletions, and treats a zero
/// DWORD/QWORD (Disabled) or empty string as not actively set.
pub(super) fn is_value_set_in_preg(bytes: &[u8], full_key: &str, value_name: &str) -> bool {
    let subkey = strip_hive_prefix(full_key);
    let mut active = false;
    for entry in parse_preg(bytes) {
        if !entry.key.eq_ignore_ascii_case(subkey) {
            continue;
        }
        if entry.value.eq_ignore_ascii_case("**delvals.") {
            active = false;
            continue;
        }
        if entry
            .value
            .get(..6)
            .is_some_and(|p| p.eq_ignore_ascii_case("**del."))
            && entry.value[6..].eq_ignore_ascii_case(value_name)
        {
            active = false;
            continue;
        }
        if entry.value.eq_ignore_ascii_case("**deletevalues") {
            let list = decode_utf16le_lossy(&entry.data);
            if list
                .split(';')
                .any(|item| item.trim().eq_ignore_ascii_case(value_name))
            {
                active = false;
            }
            continue;
        }
        if entry.value.eq_ignore_ascii_case(value_name) {
            active = match entry.reg_type {
                REG_DWORD => {
                    entry.data.len() == 4
                        && u32::from_le_bytes(entry.data.as_slice().try_into().unwrap()) != 0
                }
                REG_DWORD_BIG_ENDIAN => {
                    entry.data.len() == 4
                        && u32::from_be_bytes(entry.data.as_slice().try_into().unwrap()) != 0
                }
                REG_QWORD => {
                    entry.data.len() == 8
                        && u64::from_le_bytes(entry.data.as_slice().try_into().unwrap()) != 0
                }
                REG_SZ | REG_EXPAND_SZ => !decode_utf16le_lossy(&entry.data).trim().is_empty(),
                _ => !entry.data.is_empty(),
            };
        }
    }
    active
}
