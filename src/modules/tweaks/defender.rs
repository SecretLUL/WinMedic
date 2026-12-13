use super::policies::{PolicyHit, is_on};
use crate::engine::issue::Severity;
use crate::utils::registry::{RegKeyValues, expand_hive};
use serde::Deserialize;

pub const DEFENDER_POLICY_KEY: &str = r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender";
pub(super) const DEFENDER_RTP_POLICY_KEY: &str =
    r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection";
pub(super) const DEFENDER_POLICY_EXCLUSION_PATHS_KEY: &str =
    r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths";
pub(super) const DEFENDER_POLICY_EXCLUSION_EXTS_KEY: &str =
    r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Extensions";
pub const DEFENDER_OFF: &str = "tweak_policy_defender_off";
pub const DEFENDER_BROAD_EXCLUSIONS_ID: &str = "tweak_defender_broad_exclusions";
/// What `gpupdate.exe` is given to have Windows announce a refresh of the
/// computer's policies, as it was run when Defender came back on (#296).
pub(super) const POLICY_REFRESH_ARGS: &[&str] = &["/target:computer", "/force"];

/// The policy values debloat tools set to switch Microsoft Defender off,
/// among `defender` (its policy key, read with `/s`).
pub fn defender_policy_hit(defender: &[RegKeyValues]) -> Option<PolicyHit> {
    let values: Vec<(&'static str, &'static str)> = [
        (DEFENDER_POLICY_KEY, "DisableAntiSpyware"),
        (DEFENDER_POLICY_KEY, "DisableAntiVirus"),
        (DEFENDER_RTP_POLICY_KEY, "DisableRealtimeMonitoring"),
        (DEFENDER_RTP_POLICY_KEY, "DisableBehaviorMonitoring"),
        (DEFENDER_RTP_POLICY_KEY, "DisableOnAccessProtection"),
        (DEFENDER_RTP_POLICY_KEY, "DisableIOAVProtection"),
        (DEFENDER_RTP_POLICY_KEY, "DisableScanOnRealtimeEnable"),
    ]
    .into_iter()
    .filter(|(key, name)| is_on(defender, key, name))
    .collect();
    (!values.is_empty()).then_some(PolicyHit {
        id: DEFENDER_OFF,
        title: "Microsoft Defender is switched off by policy",
        severity: Severity::Critical,
        description: "A policy switches Microsoft Defender's protection off, and no other antivirus is active. Debloat tools set it; this PC is unprotected against malware.",
        values,
    })
}

/// Whether Defender's real-time protection runs (`MP|True`), and every
/// antivirus Windows Security knows as `AV|productState|instanceGuid|name`.
/// `True`, the state number and the GUID are the same in every language.
/// A query that fails prints `MP|FAILED|...` or `AV|FAILED|...`: the list of
/// products was read with `SilentlyContinue`, so "Windows Security did not
/// answer" and "no antivirus" looked the same.
pub(super) const DEFENDER_STATUS_SCRIPT: &str = "try { 'MP|{0}' -f (Get-MpComputerStatus -ErrorAction Stop).RealTimeProtectionEnabled } catch { 'MP|FAILED|' + $_.FullyQualifiedErrorId }; try { Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop | ForEach-Object { 'AV|{0}|{1}|{2}' -f $_.productState, $_.instanceGuid, $_.displayName } } catch { 'AV|FAILED|' + $_.FullyQualifiedErrorId }";

/// Whether `dsregcmd /status` says the device is joined to Entra ID
/// (`AzureAdJoined : YES`) or to an on-premises registration service
/// (`EnterpriseJoined : YES`). Returns `Some(true)` if joined, `Some(false)` if
/// the status explicitly reports `NO`, or `None` when neither field was found or
/// carried an unrecognized value. The tool prints English on every Windows.
/// `WorkplaceJoined`, a work account added to a private PC, is no join.
pub fn parse_entra_joined(dsregcmd_status: &str) -> Option<bool> {
    let mut saw_no = false;
    let mut saw_unknown = false;
    for line in dsregcmd_status.lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if matches!(name.trim(), "AzureAdJoined" | "EnterpriseJoined") {
            match value.trim() {
                "YES" => return Some(true),
                "NO" => saw_no = true,
                _ => saw_unknown = true,
            }
        }
    }
    (saw_no && !saw_unknown).then_some(false)
}

/// Microsoft Defender's `instanceGuid` in Windows Security.
const DEFENDER_GUID: &str = "{D68DDC3A-831F-4fae-9E44-DA132C1ACF46}";

/// What [`DEFENDER_STATUS_SCRIPT`] printed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DefenderStatus {
    /// Real-time protection on; `false` also when Defender does not answer.
    pub realtime_on: bool,
    /// Other antivirus products Windows Security reports switched on.
    pub other_antivirus: Vec<String>,
    /// Defender did not say whether its protection runs. A Defender that
    /// is switched off does not answer either, so this alone still counts
    /// as off.
    pub realtime_failed: bool,
    /// Windows Security did not list the antivirus products: whether
    /// another one protects this PC is not known.
    pub antivirus_failed: bool,
}

pub fn parse_defender_status(output: &str) -> DefenderStatus {
    let mut status = DefenderStatus::default();
    for line in output.lines().map(str::trim) {
        if let Some(rest) = line.strip_prefix("MP|") {
            status.realtime_on = rest.eq_ignore_ascii_case("True");
            status.realtime_failed = rest.starts_with("FAILED");
        } else if line.starts_with("AV|FAILED") {
            status.antivirus_failed = true;
        } else if let Some(rest) = line.strip_prefix("AV|") {
            let mut fields = rest.splitn(3, '|');
            let (Some(state), Some(guid), Some(name)) =
                (fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            // Bits 12-15 of productState: 1 is switched on.
            let on = state.parse::<u32>().is_ok_and(|s| (s >> 12) & 0xF == 1);
            if on && !guid.eq_ignore_ascii_case(DEFENDER_GUID) {
                status.other_antivirus.push(name.to_string());
            }
        }
    }
    status
}

/// Query Windows Defender exclusions (`ExclusionPath` and `ExclusionExtension`)
/// as language-independent JSON. Checks Administrator elevation first because
/// unelevated `Get-MpPreference` returns a placeholder `"N/A: Must be an
/// administrator..."` string since KB5007651.
pub(super) const DEFENDER_EXCLUSIONS_SCRIPT: &str = r#"try {
  $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
  if (-not $isAdmin) {
    [PSCustomObject]@{ ok = $false; error = 'requires_admin' } | ConvertTo-Json -Compress
  } else {
    $p = Get-MpPreference -ErrorAction Stop
    [PSCustomObject]@{
      ok = $true
      paths = @($p.ExclusionPath | Where-Object { $_ })
      extensions = @($p.ExclusionExtension | Where-Object { $_ })
    } | ConvertTo-Json -Depth 3 -Compress
  }
} catch {
  [PSCustomObject]@{ ok = $false; error = $_.Exception.Message } | ConvertTo-Json -Compress
}"#;

/// Raw exclusions returned by `Get-MpPreference` and/or Defender policy keys.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DefenderExclusions {
    pub paths: Vec<String>,
    pub extensions: Vec<String>,
}

/// Only the obviously dangerous, overly broad exclusions worth warning about.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BroadDefenderExclusions {
    pub paths: Vec<String>,
    pub extensions: Vec<String>,
}

impl BroadDefenderExclusions {
    pub fn is_empty(&self) -> bool {
        self.paths.is_empty() && self.extensions.is_empty()
    }
}

#[derive(Debug, Deserialize)]
struct RawDefenderExclusions {
    ok: bool,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    paths: serde_json::Value,
    #[serde(default)]
    extensions: serde_json::Value,
}

fn json_string_list(val: &serde_json::Value) -> Vec<String> {
    match val {
        serde_json::Value::Array(items) => items
            .iter()
            .filter_map(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect(),
        serde_json::Value::String(s) if !s.trim().is_empty() => vec![s.trim().to_string()],
        _ => Vec::new(),
    }
}

fn looks_like_unprivileged_placeholder(item: &str) -> bool {
    let trimmed = item.trim();
    trimmed
        .get(..4)
        .is_some_and(|p| p.eq_ignore_ascii_case("N/A:"))
        && trimmed.to_ascii_lowercase().contains("administrator")
}

/// Parse the JSON emitted by [`DEFENDER_EXCLUSIONS_SCRIPT`].
pub fn parse_defender_exclusions_json(stdout: &str) -> Result<DefenderExclusions, String> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Err("Defender exclusions query returned empty output".to_string());
    }
    let resp: RawDefenderExclusions = serde_json::from_str(trimmed)
        .map_err(|e| format!("Could not parse Defender exclusions JSON: {e}"))?;
    if !resp.ok {
        return Err(resp
            .error
            .unwrap_or_else(|| "Defender exclusions query failed".to_string()));
    }
    let paths = json_string_list(&resp.paths);
    let extensions = json_string_list(&resp.extensions);
    if paths.iter().any(|p| looks_like_unprivileged_placeholder(p))
        || extensions
            .iter()
            .any(|e| looks_like_unprivileged_placeholder(e))
    {
        return Err("Defender exclusions require Administrator privileges to inspect".to_string());
    }
    Ok(DefenderExclusions { paths, extensions })
}

/// Extract exclusions configured via Defender Group Policy keys
/// (`...\Windows Defender\Exclusions\Paths` and `...\Extensions`), where each
/// value name is an excluded path or extension.
pub fn policy_defender_exclusions(defender_policy: &[RegKeyValues]) -> DefenderExclusions {
    let paths_key = expand_hive(DEFENDER_POLICY_EXCLUSION_PATHS_KEY);
    let exts_key = expand_hive(DEFENDER_POLICY_EXCLUSION_EXTS_KEY);
    let mut out = DefenderExclusions::default();
    for entry in defender_policy {
        let full = expand_hive(&entry.key);
        if full.eq_ignore_ascii_case(&paths_key) {
            out.paths.extend(
                entry
                    .values
                    .iter()
                    .map(|v| v.name.trim())
                    .filter(|n| !n.is_empty() && !(n.starts_with('(') && n.ends_with(')')))
                    .map(ToString::to_string),
            );
        } else if full.eq_ignore_ascii_case(&exts_key) {
            out.extensions.extend(
                entry
                    .values
                    .iter()
                    .map(|v| v.name.trim())
                    .filter(|n| !n.is_empty() && !(n.starts_with('(') && n.ends_with(')')))
                    .map(ToString::to_string),
            );
        }
    }
    out
}

/// Whether `raw` is an obviously dangerous, system-wide Defender path exclusion.
///
/// Matches ONLY:
/// - Global wildcards (`*`, `*.*`, `*\`, `\*`, `?:`, `?:\`, `?:\*`)
/// - Whole drive roots (`C:`, `C:\`, `C:\*`, `D:\`, ...)
/// - Top-level system/user roots (`<Drive>:\Windows`, `<Drive>:\Users`,
///   `<Drive>:\ProgramData`, plus `%SystemRoot%`, `%windir%`, `%ProgramData%`,
///   `%ALLUSERSPROFILE%`, `%SystemDrive%\Windows|Users|ProgramData`, with
///   optional trailing `\` or `\*`).
///
/// Normal project, game, or user subfolders (`C:\Users\Alice\Projects`,
/// `C:\ProgramData\MyApp`, `D:\Games`) are NEVER matched.
pub fn is_broad_exclusion_path(raw: &str) -> bool {
    let cleaned = raw.trim().trim_matches('"').trim().replace('/', "\\");
    if cleaned.is_empty() {
        return false;
    }

    // Strip a single trailing `\*` or trailing backslashes for root comparison.
    let without_wildcard = cleaned
        .strip_suffix(r"\*")
        .unwrap_or(&cleaned)
        .trim_end_matches('\\');

    // Global wildcard exclusions (`*`, `*.*`, `*\`, `\*`, `?:`, `?:\`, `?:\*`).
    if matches!(without_wildcard, "" | "*" | "*.*" | "?" | "?:") {
        return true;
    }

    let bytes = without_wildcard.as_bytes();
    // Whole drive root: `C:`, `D:`, etc. (originally `C:`, `C:\`, `C:\*`).
    if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return true;
    }

    let lower = without_wildcard.to_ascii_lowercase();
    // Direct environment-variable roots.
    if matches!(
        lower.as_str(),
        "%systemdrive%" | "%systemroot%" | "%windir%" | "%programdata%" | "%allusersprofile%"
    ) {
        return true;
    }

    // `<Drive>:\Windows|Users|ProgramData` or `%SystemDrive%\Windows|Users|ProgramData`.
    let rest = if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'\\'
    {
        Some(&lower[3..])
    } else {
        lower.strip_prefix(r"%systemdrive%\")
    };

    matches!(rest, Some("windows" | "users" | "programdata"))
}

/// High-risk executable/script file extensions that should never be excluded
/// globally from antivirus scanning.
const DANGEROUS_GLOBAL_EXTENSIONS: &[&str] = &["exe", "dll", "ps1", "bat", "cmd", "vbs", "scr"];

/// Whether `raw` is a dangerous global Defender extension exclusion (`*`, `.exe`,
/// `.dll`, `.ps1`, `.bat`, `.cmd`, `.vbs`, `.scr`).
pub fn is_broad_exclusion_extension(raw: &str) -> bool {
    let cleaned = raw.trim().trim_matches('"').trim();
    if cleaned.is_empty() {
        return false;
    }
    if matches!(cleaned, "*" | "*.*" | ".*") {
        return true;
    }
    let ext = cleaned
        .trim_start_matches('*')
        .trim_start_matches('.')
        .to_ascii_lowercase();
    DANGEROUS_GLOBAL_EXTENSIONS.contains(&ext.as_str())
}

/// Filter `exclusions` down to only the obviously dangerous broad entries,
/// deduplicating case-insensitively while preserving order.
pub fn broad_defender_exclusions(exclusions: &DefenderExclusions) -> BroadDefenderExclusions {
    let mut paths: Vec<String> = Vec::new();
    for p in &exclusions.paths {
        if is_broad_exclusion_path(p)
            && !paths
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(p))
        {
            paths.push(p.clone());
        }
    }
    let mut extensions: Vec<String> = Vec::new();
    for e in &exclusions.extensions {
        if is_broad_exclusion_extension(e)
            && !extensions
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(e))
        {
            extensions.push(e.clone());
        }
    }
    BroadDefenderExclusions { paths, extensions }
}
