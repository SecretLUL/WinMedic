use super::defender::DEFENDER_OFF;
use super::shell_tools::{
    POLICY_APP_PRIVACY_CAMERA_ID, POLICY_APP_PRIVACY_MIC_ID, POLICY_DISABLE_CMD_ID,
    POLICY_DISABLE_REGEDIT_ID, POLICY_DISABLE_TASKMGR_ID,
};
use super::tls::POLICY_DISABLE_ROOT_AUTO_UPDATE_ID;
use crate::engine::issue::{RepairBenefit, Severity};
use crate::utils::registry::{self, RegKeyValues, WU_POLICY_KEY};

pub(super) const WU_AU_POLICY_KEY: &str =
    r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU";
pub(super) const STORE_POLICY_KEY: &str = r"HKLM\SOFTWARE\Policies\Microsoft\WindowsStore";
pub(super) const DO_NOT_CONNECT: &str = "DoNotConnectToWindowsUpdateInternetLocations";
pub const WU_CHECK_HIDDEN: &str = "tweak_policy_wu_check_hidden";
/// Holds `EditionID`: `Professional`, `Enterprise`, `Education`, ...
pub(super) const CURRENT_VERSION_KEY: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion";

/// Whether Windows of the edition `edition_id` (`EditionID`) reads the Store
/// policies `RemoveWindowsStore` and `DisableStoreApps`. Microsoft documents
/// both for Enterprise and Education only, IoT Enterprise among the
/// Enterprise editions, and calls their lack of effect on Pro by design
/// (Policy CSP ADMX_WindowsStore and ApplicationManagement, "Can't disable
/// Microsoft Store in Windows Pro"). Pro Education (`ProfessionalEducation`)
/// is not named there, so it is left out.
pub fn store_policies_apply(edition_id: &str) -> bool {
    let edition_id = edition_id.trim();
    ["Enterprise", "Education", "IoTEnterprise"]
        .iter()
        .any(|prefix| {
            edition_id
                .get(..prefix.len())
                .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
        })
}

/// A policy setting that stops part of Windows from working.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyHit {
    pub id: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    pub description: &'static str,
    /// `(key, value name)` of every value this finding is about; the repair
    /// deletes exactly these.
    pub values: Vec<(&'static str, &'static str)>,
}

pub(super) fn is_on(keys: &[RegKeyValues], key: &str, name: &str) -> bool {
    registry::find(keys, key, name).and_then(|v| v.number()) == Some(1)
}

fn has_text(keys: &[RegKeyValues], key: &str, name: &str) -> bool {
    registry::find(keys, key, name).is_some_and(|v| !v.data.trim().is_empty())
}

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

/// The harmful policies among `wu` (the WindowsUpdate key, read with `/s`)
/// and `store`, on Windows of the edition `edition` (`EditionID`, `None` when
/// it was not read).
pub fn policy_hits(
    wu: &[RegKeyValues],
    store: &[RegKeyValues],
    edition: Option<&str>,
) -> Vec<PolicyHit> {
    let mut hits = Vec::new();

    if is_on(wu, WU_AU_POLICY_KEY, "UseWUServer") && has_text(wu, WU_POLICY_KEY, "WUServer") {
        let mut values = vec![
            (WU_POLICY_KEY, "WUServer"),
            (WU_AU_POLICY_KEY, "UseWUServer"),
        ];
        if registry::find(wu, WU_POLICY_KEY, "WUStatusServer").is_some() {
            values.push((WU_POLICY_KEY, "WUStatusServer"));
        }
        // Keeps Windows from Microsoft's update servers, but only while it is
        // pointed at an intranet one: "This policy applies only when the
        // device is configured to connect to an intranet update service"
        // (Microsoft Learn, "Manage additional Windows Update settings").
        // Alone it does nothing, so it is no finding of its own.
        if is_on(wu, WU_POLICY_KEY, DO_NOT_CONNECT) {
            values.push((WU_POLICY_KEY, DO_NOT_CONNECT));
        }
        hits.push(PolicyHit {
            id: "tweak_policy_wsus",
            title: "Windows Update is pointed at a WSUS server",
            severity: Severity::Critical,
            description: "A policy sends Windows Update to a company update server (WSUS) instead of Microsoft. On a PC outside that company, updates, optional features and .NET installs fail because nobody answers.",
            values,
        });
    }

    // "Turn off access to all Windows Update features": no updates at all.
    if is_on(wu, WU_POLICY_KEY, "DisableWindowsUpdateAccess") {
        hits.push(PolicyHit {
            id: "tweak_policy_wu_blocked",
            title: "Windows Update is blocked by policy",
            severity: Severity::Critical,
            description: "A policy turns off access to all Windows Update features. Security updates stop, and so do the repairs DISM downloads from Windows Update.",
            values: vec![(WU_POLICY_KEY, "DisableWindowsUpdateAccess")],
        });
    }

    // "Remove access to use all Windows Update features" only switches the
    // button off: "Any background update scans, downloads, and
    // installations will continue to work as configured" (Microsoft Learn,
    // "Manage additional Windows Update settings"). A hint, whose repair
    // gives the button back.
    if is_on(wu, WU_POLICY_KEY, "SetDisableUXWUAccess") {
        hits.push(PolicyHit {
            id: WU_CHECK_HIDDEN,
            title: "'Check for updates' is switched off by policy",
            severity: Severity::Info,
            description: "A policy switches off 'Check for updates' in Settings, so updates cannot be looked for by hand. Windows still scans for, downloads and installs updates in the background.",
            values: vec![(WU_POLICY_KEY, "SetDisableUXWUAccess")],
        });
    }

    if is_on(wu, WU_AU_POLICY_KEY, "NoAutoUpdate") {
        hits.push(PolicyHit {
            id: "tweak_policy_no_auto_update",
            title: "Automatic updates are switched off by policy",
            severity: Severity::Warning,
            description: "A policy stops Windows from installing updates on its own. Security fixes arrive only when someone remembers to install them by hand.",
            values: vec![(WU_AU_POLICY_KEY, "NoAutoUpdate")],
        });
    }

    // Home and Pro, where debloat tools set these, do not read them, and an
    // edition that was not read raises nothing.
    if edition.is_some_and(store_policies_apply) {
        let remove = is_on(store, STORE_POLICY_KEY, "RemoveWindowsStore");
        let apps = is_on(store, STORE_POLICY_KEY, "DisableStoreApps");
        // Whether Store apps still update with the Store app turned off is
        // contested between Microsoft's own pages, so nothing is said of it.
        let found = match (remove, apps) {
            (false, false) => None,
            (true, false) => Some((
                "The Microsoft Store is switched off by policy",
                "A policy turns the Microsoft Store app off, so apps cannot be installed from it.",
            )),
            (false, true) => Some((
                "Microsoft Store apps are switched off by policy",
                "A policy keeps every app from the Microsoft Store from starting, the ones Windows came with included.",
            )),
            (true, true) => Some((
                "The Microsoft Store is switched off by policy",
                "A policy turns the Microsoft Store app off, so apps cannot be installed from it, and another keeps every app from the Store from starting, the ones Windows came with included.",
            )),
        };
        if let Some((title, description)) = found {
            hits.push(PolicyHit {
                id: "tweak_policy_store_off",
                title,
                severity: Severity::Warning,
                description,
                values: [
                    (remove, (STORE_POLICY_KEY, "RemoveWindowsStore")),
                    (apps, (STORE_POLICY_KEY, "DisableStoreApps")),
                ]
                .into_iter()
                .filter_map(|(on, value)| on.then_some(value))
                .collect(),
            });
        }
    }

    hits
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
