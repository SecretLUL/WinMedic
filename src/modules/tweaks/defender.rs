use super::policies::{PolicyHit, is_on};
use crate::engine::issue::{Issue, RiskScore, Severity};
use crate::modules::Unchecked;
use crate::utils::cmd::CommandRunner;
use crate::utils::registry::{RegKeyValues, RegView, SafeRegistry, expand_hive};
use serde::Deserialize;
use std::time::Duration;

pub(super) const DEFENDER_EXCLUSIONS_NOT_CHECKED: &str =
    "Windows Defender exclusions were not checked: Defender preferences could not be read.";

pub(super) async fn defender_status(runner: &dyn CommandRunner) -> Option<DefenderStatus> {
    let out = runner
        .query_powershell(DEFENDER_STATUS_SCRIPT, Duration::from_secs(30))
        .await
        .ok()?;
    out.stdout
        .contains("MP|")
        .then(|| parse_defender_status(&out.stdout))
}

/// Runs `gpupdate` first because Defender ignores deleted policy values until notified.
pub(super) async fn defender_came_on(runner: &dyn CommandRunner, wait: Duration) -> bool {
    let _ = runner
        .run("gpupdate.exe", POLICY_REFRESH_ARGS, Duration::from_secs(60))
        .await;
    for _ in 0..3 {
        tokio::time::sleep(wait).await;
        if defender_status(runner).await.is_some_and(|s| s.realtime_on) {
            return true;
        }
    }
    false
}

pub(super) async fn scan_exclusions(
    runner: &dyn CommandRunner,
    safe: &SafeRegistry,
    not_checked: &Unchecked,
) -> Vec<Issue> {
    let mut combined = DefenderExclusions::default();
    let mp = match runner
        .query_powershell(DEFENDER_EXCLUSIONS_SCRIPT, Duration::from_secs(20))
        .await
    {
        Ok(o) if o.success => parse_defender_exclusions_json(&o.stdout),
        Ok(o) => Err(format!("exit {:?}", o.exit_code)),
        Err(e) => Err(e.into()),
    };
    if let Ok(m) = &mp {
        combined.paths.extend(m.paths.iter().cloned());
        combined.extensions.extend(m.extensions.iter().cloned());
    }
    if let Ok(Some(pol)) = safe
        .query_key(
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions",
            RegView::Default,
            true,
        )
        .await
    {
        let p = policy_defender_exclusions(&pol);
        combined.paths.extend(p.paths);
        combined.extensions.extend(p.extensions);
    }
    let broad = broad_defender_exclusions(&combined);
    if broad.is_empty() {
        if mp.is_err() {
            not_checked.push(DEFENDER_EXCLUSIONS_NOT_CHECKED);
        }
        return vec![];
    }
    let mut details = Vec::new();
    if !broad.paths.is_empty() {
        details.push(format!("Excluded paths: {}", broad.paths.join(", ")));
    }
    if !broad.extensions.is_empty() {
        details.push(format!(
            "Excluded extensions: {}",
            broad.extensions.join(", ")
        ));
    }
    vec![
        super::tweak_issue(
            DEFENDER_BROAD_EXCLUSIONS_ID,
            "Microsoft Defender has overly broad exclusions",
            Severity::Warning,
            RiskScore::Low,
            "Microsoft Defender skips scanning entire drives, core Windows folders, or high-risk executable/script extensions.",
            details.join("\n"),
            "Review and remove overly broad exclusions in Windows Security -> Exclusions",
            vec![
                "By hand: Open Windows Security -> Virus & threat protection -> Manage settings -> Exclusions.".into(),
                "By hand: Remove whole-drive, system-folder, or global executable extension exclusions.".into(),
                "By hand: Run a Microsoft Defender Full Scan if you did not add these yourself.".into(),
            ],
        )
        .with_advice_only(),
    ]
}

pub const DEFENDER_POLICY_KEY: &str = r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender";
pub(super) const DEFENDER_RTP_POLICY_KEY: &str =
    r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection";
pub(super) const DEFENDER_POLICY_EXCLUSION_PATHS_KEY: &str =
    r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths";
pub(super) const DEFENDER_POLICY_EXCLUSION_EXTS_KEY: &str =
    r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Extensions";
pub const DEFENDER_OFF: &str = "tweak_policy_defender_off";
pub const DEFENDER_BROAD_EXCLUSIONS_ID: &str = "tweak_defender_broad_exclusions";
/// Forces Windows to notify Defender of removed registry policies.
pub(super) const POLICY_REFRESH_ARGS: &[&str] = &["/target:computer", "/force"];

pub fn defender_policy_hit(defender: &[RegKeyValues]) -> Option<PolicyHit> {
    let values: Vec<_> = [
        (DEFENDER_POLICY_KEY, "DisableAntiSpyware"),
        (DEFENDER_POLICY_KEY, "DisableAntiVirus"),
        (DEFENDER_RTP_POLICY_KEY, "DisableRealtimeMonitoring"),
        (DEFENDER_RTP_POLICY_KEY, "DisableBehaviorMonitoring"),
        (DEFENDER_RTP_POLICY_KEY, "DisableOnAccessProtection"),
        (DEFENDER_RTP_POLICY_KEY, "DisableIOAVProtection"),
        (DEFENDER_RTP_POLICY_KEY, "DisableScanOnRealtimeEnable"),
    ]
    .into_iter()
    .filter(|(k, n)| is_on(defender, k, n))
    .collect();
    (!values.is_empty()).then_some(PolicyHit {
        id: DEFENDER_OFF,
        title: "Microsoft Defender is switched off by policy",
        severity: Severity::Critical,
        description: "A policy switches Microsoft Defender's protection off, and no other antivirus is active. Debloat tools set it; this PC is unprotected against malware.",
        values,
    })
}

/// Emits `MP|FAILED|...` / `AV|FAILED|...` so query failure is distinct from "no AV".
pub(super) const DEFENDER_STATUS_SCRIPT: &str = "try { 'MP|{0}' -f (Get-MpComputerStatus -ErrorAction Stop).RealTimeProtectionEnabled } catch { 'MP|FAILED|' + $_.FullyQualifiedErrorId }; try { Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop | ForEach-Object { 'AV|{0}|{1}|{2}' -f $_.productState, $_.instanceGuid, $_.displayName } } catch { 'AV|FAILED|' + $_.FullyQualifiedErrorId }";

/// `WorkplaceJoined` (personal PC work account) does not count as managed.
pub fn parse_entra_joined(dsregcmd_status: &str) -> Option<bool> {
    let (mut saw_no, mut saw_unknown) = (false, false);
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

const DEFENDER_GUID: &str = "{D68DDC3A-831F-4fae-9E44-DA132C1ACF46}";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DefenderStatus {
    pub realtime_on: bool,
    pub other_antivirus: Vec<String>,
    pub realtime_failed: bool,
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
            let mut f = rest.splitn(3, '|');
            if let (Some(state), Some(guid), Some(name)) = (f.next(), f.next(), f.next())
                && state.parse::<u32>().is_ok_and(|s| (s >> 12) & 0xF == 1)
                && !guid.eq_ignore_ascii_case(DEFENDER_GUID)
            {
                status.other_antivirus.push(name.to_string());
            }
        }
    }
    status
}

/// Checks elevation first because unelevated `Get-MpPreference` returns a placeholder string.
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

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DefenderExclusions {
    pub paths: Vec<String>,
    pub extensions: Vec<String>,
}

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
            .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
            .map(ToString::to_string)
            .collect(),
        serde_json::Value::String(s) if !s.trim().is_empty() => vec![s.trim().to_string()],
        _ => Vec::new(),
    }
}

fn looks_like_unprivileged_placeholder(item: &str) -> bool {
    let t = item.trim();
    t.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("N/A:"))
        && t.to_ascii_lowercase().contains("administrator")
}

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
    if paths
        .iter()
        .chain(&extensions)
        .any(|s| looks_like_unprivileged_placeholder(s))
    {
        return Err("Defender exclusions require Administrator privileges to inspect".to_string());
    }
    Ok(DefenderExclusions { paths, extensions })
}

pub fn policy_defender_exclusions(defender_policy: &[RegKeyValues]) -> DefenderExclusions {
    let paths_key = expand_hive(DEFENDER_POLICY_EXCLUSION_PATHS_KEY);
    let exts_key = expand_hive(DEFENDER_POLICY_EXCLUSION_EXTS_KEY);
    let names = |e: &RegKeyValues| -> Vec<String> {
        e.values
            .iter()
            .map(|v| v.name.trim())
            .filter(|n| !n.is_empty() && !(n.starts_with('(') && n.ends_with(')')))
            .map(ToString::to_string)
            .collect()
    };
    let mut out = DefenderExclusions::default();
    for entry in defender_policy {
        let full = expand_hive(&entry.key);
        if full.eq_ignore_ascii_case(&paths_key) {
            out.paths.extend(names(entry));
        } else if full.eq_ignore_ascii_case(&exts_key) {
            out.extensions.extend(names(entry));
        }
    }
    out
}

/// Matches only global wildcards, drive roots, or top-level Windows/Users/ProgramData roots.
pub fn is_broad_exclusion_path(raw: &str) -> bool {
    let cleaned = raw.trim().trim_matches('"').trim().replace('/', "\\");
    if cleaned.is_empty() {
        return false;
    }
    let base = cleaned
        .strip_suffix(r"\*")
        .unwrap_or(&cleaned)
        .trim_end_matches('\\');
    if matches!(base, "" | "*" | "*.*" | "?" | "?:") {
        return true;
    }
    let b = base.as_bytes();
    if b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        return true;
    }
    let lower = base.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "%systemdrive%" | "%systemroot%" | "%windir%" | "%programdata%" | "%allusersprofile%"
    ) {
        return true;
    }
    let rest = if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\' {
        Some(&lower[3..])
    } else {
        lower.strip_prefix(r"%systemdrive%\")
    };
    matches!(rest, Some("windows" | "users" | "programdata"))
}

const DANGEROUS_GLOBAL_EXTENSIONS: &[&str] = &["exe", "dll", "ps1", "bat", "cmd", "vbs", "scr"];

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

fn dedup_matching(items: &[String], pred: fn(&str) -> bool) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for s in items {
        if pred(s) && !out.iter().any(|e| e.eq_ignore_ascii_case(s)) {
            out.push(s.clone());
        }
    }
    out
}

pub fn broad_defender_exclusions(exclusions: &DefenderExclusions) -> BroadDefenderExclusions {
    BroadDefenderExclusions {
        paths: dedup_matching(&exclusions.paths, is_broad_exclusion_path),
        extensions: dedup_matching(&exclusions.extensions, is_broad_exclusion_extension),
    }
}
