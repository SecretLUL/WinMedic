use crate::utils::cmd::CommandRunner;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::time::Duration;

/// GitHub API endpoint for the latest published stable release.
pub const GITHUB_LATEST_RELEASE_URL: &str =
    "https://api.github.com/repos/SecretLUL/WinMedic/releases/latest";

/// GitHub API endpoint listing recent published releases (including pre-releases).
pub const GITHUB_RELEASES_URL: &str =
    "https://api.github.com/repos/SecretLUL/WinMedic/releases?per_page=10";

/// User-Agent header required by the GitHub API.
pub const GITHUB_USER_AGENT: &str = "WinMedic";

/// Only HTTPS release pages on this host may be passed to [`launch_browser`].
pub const GITHUB_RELEASE_URL_PREFIX: &str = "https://github.com/";

/// First curl argument so user `.curlrc`/`_curlrc` files cannot hijack requests.
pub const CURL_NO_CONFIG: &str = "-q";

/// Minimal SemVer supporting `major[.minor[.patch]][-pre][+build]` and `v`/`V` prefixes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
    pub pre: Option<String>,
}

impl SemVer {
    /// Parse a semantic version string, dropping build metadata.
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim().trim_start_matches(['v', 'V']);
        if s.is_empty() {
            return None;
        }
        let without_build = s.split('+').next()?;
        let (core, pre) = match without_build.split_once('-') {
            Some((core, pre)) if !pre.is_empty() => (core, Some(pre.to_string())),
            _ => (without_build, None),
        };
        let parts: Vec<&str> = core.split('.').collect();
        if parts.is_empty() || parts.len() > 3 {
            return None;
        }
        let parse_opt = |idx: usize| parts.get(idx).map_or(Some(0), |p| p.parse::<u32>().ok());
        Some(Self {
            major: parts[0].parse::<u32>().ok()?,
            minor: parse_opt(1)?,
            patch: parse_opt(2)?,
            pre,
        })
    }

    pub fn is_newer_than(&self, other: &Self) -> bool {
        self > other
    }
}

impl Ord for SemVer {
    /// Final releases outrank pre-releases; dot-separated numeric tags compare numerically.
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (&self.pre, &other.pre) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => compare_prerelease(a, b),
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn compare_prerelease(a: &str, b: &str) -> Ordering {
    let numeric = |s: &str| {
        (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            .then(|| s.parse::<u64>().ok())
            .flatten()
    };
    let (mut ai, mut bi) = (a.split('.'), b.split('.'));
    loop {
        match (ai.next(), bi.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(x), Some(y)) => {
                let ord = match (numeric(x), numeric(y)) {
                    (Some(xn), Some(yn)) => xn.cmp(&yn),
                    (Some(_), None) => Ordering::Less,
                    (None, Some(_)) => Ordering::Greater,
                    (None, None) => x.cmp(y),
                };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

/// True when `latest_tag` parses as strictly newer than `current_version`.
pub fn is_update_available(current_version: &str, latest_tag: &str) -> bool {
    matches!(
        (SemVer::parse(current_version), SemVer::parse(latest_tag)),
        (Some(curr), Some(latest)) if latest.is_newer_than(&curr)
    )
}

/// GitHub releases API payload subset used by the update checker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitHubRelease {
    pub tag_name: String,
    pub html_url: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub draft: bool,
    #[serde(default)]
    pub prerelease: bool,
}

/// Summary information for an available update opened in the browser.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateInfo {
    pub current_version: String,
    pub latest_version: String,
    pub release_url: String,
    pub release_name: Option<String>,
    pub release_body: Option<String>,
}

/// Outcome of checking GitHub for a newer release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateCheckOutcome {
    UpdateAvailable(UpdateInfo),
    UpToDate,
    Failed,
}

fn update_info_from_release(
    release: GitHubRelease,
    current_version: &str,
    include_prereleases: bool,
) -> Option<UpdateInfo> {
    if release.draft || (!include_prereleases && release.prerelease) {
        return None;
    }
    // Also guard against pre-release tags whose JSON `prerelease` flag is false/omitted.
    let parsed = SemVer::parse(&release.tag_name)?;
    if !include_prereleases && parsed.pre.is_some() {
        return None;
    }
    if !is_safe_release_url(&release.html_url)
        || !is_update_available(current_version, &release.tag_name)
    {
        return None;
    }
    Some(UpdateInfo {
        current_version: current_version.to_string(),
        latest_version: release.tag_name,
        release_url: release.html_url,
        release_name: release.name,
        release_body: release.body,
    })
}

fn pick_best_release(
    releases: Vec<GitHubRelease>,
    current_version: &str,
    include_prereleases: bool,
) -> Option<UpdateInfo> {
    let mut best: Option<(SemVer, UpdateInfo)> = None;
    for release in releases {
        let Some(ver) = SemVer::parse(&release.tag_name) else {
            continue;
        };
        let Some(info) = update_info_from_release(release, current_version, include_prereleases)
        else {
            continue;
        };
        if best
            .as_ref()
            .is_none_or(|(best_ver, _)| ver.is_newer_than(best_ver))
        {
            best = Some((ver, info));
        }
    }
    best.map(|(_, info)| info)
}

/// Select the highest-version eligible release from a GitHub `/releases` JSON array.
pub fn parse_release_list(
    json: &str,
    current_version: &str,
    include_prereleases: bool,
) -> Option<UpdateInfo> {
    let releases: Vec<GitHubRelease> = serde_json::from_str(json).ok()?;
    pick_best_release(releases, current_version, include_prereleases)
}

/// Query GitHub for the latest stable release via `curl.exe`.
pub async fn check_for_update(
    runner: &dyn CommandRunner,
    current_version: &str,
    timeout_dur: Duration,
) -> Option<UpdateInfo> {
    check_for_update_with_prereleases(runner, current_version, timeout_dur, false).await
}

/// Query GitHub for the newest eligible release, reporting availability vs failure.
pub async fn check_for_update_outcome(
    runner: &dyn CommandRunner,
    current_version: &str,
    timeout_dur: Duration,
    include_prereleases: bool,
) -> UpdateCheckOutcome {
    let max_time = timeout_dur.as_secs().max(1).to_string();
    let user_agent = format!("User-Agent: {GITHUB_USER_AGENT}");
    let url = if include_prereleases {
        GITHUB_RELEASES_URL
    } else {
        GITHUB_LATEST_RELEASE_URL
    };
    let args = [
        CURL_NO_CONFIG,
        "-s",
        "-g",
        "--max-time",
        &max_time,
        "-H",
        &user_agent,
        "-H",
        "Accept: application/vnd.github.v3+json",
        "--",
        url,
    ];
    let Ok(output) = runner.run("curl.exe", &args, timeout_dur).await else {
        return UpdateCheckOutcome::Failed;
    };
    if !output.success {
        return UpdateCheckOutcome::Failed;
    }
    let found = if include_prereleases {
        let Ok(releases) = serde_json::from_str::<Vec<GitHubRelease>>(&output.stdout) else {
            return UpdateCheckOutcome::Failed;
        };
        pick_best_release(releases, current_version, true)
    } else {
        let Ok(release) = serde_json::from_str::<GitHubRelease>(&output.stdout) else {
            return UpdateCheckOutcome::Failed;
        };
        update_info_from_release(release, current_version, false)
    };
    found.map_or(
        UpdateCheckOutcome::UpToDate,
        UpdateCheckOutcome::UpdateAvailable,
    )
}

/// Query GitHub for the newest eligible release, optionally including pre-releases.
pub async fn check_for_update_with_prereleases(
    runner: &dyn CommandRunner,
    current_version: &str,
    timeout_dur: Duration,
    include_prereleases: bool,
) -> Option<UpdateInfo> {
    match check_for_update_outcome(runner, current_version, timeout_dur, include_prereleases).await
    {
        UpdateCheckOutcome::UpdateAvailable(info) => Some(info),
        UpdateCheckOutcome::UpToDate | UpdateCheckOutcome::Failed => None,
    }
}

/// True only for plain HTTPS `github.com` URLs without dot segments or shell characters.
pub fn is_safe_release_url(url: &str) -> bool {
    if !url.starts_with(GITHUB_RELEASE_URL_PREFIX) || url.len() > 2048 {
        return false;
    }
    let path = url[GITHUB_RELEASE_URL_PREFIX.len()..]
        .split(['?', '#'])
        .next()
        .unwrap_or_default();
    if path.split('/').any(|seg| seg == "." || seg == "..") {
        return false;
    }
    !url.chars().any(|c| {
        c.is_whitespace()
            || c.is_control()
            || matches!(c, '&' | '|' | '^' | '<' | '>' | '"' | '%' | '\\')
    })
}

/// Validate a URL with [`is_safe_release_url`] without opening a browser.
pub fn validate_release_url(url: &str) -> Result<(), String> {
    if url.is_empty() {
        return Err("The URL must not be empty".to_string());
    }
    if !is_safe_release_url(url) {
        return Err(format!(
            "URL rejected (only {GITHUB_RELEASE_URL_PREFIX}... is allowed): {url}"
        ));
    }
    Ok(())
}

/// Open a validated GitHub release URL directly via `explorer.exe` (no shell).
///
/// Tests must call [`validate_release_url`] instead of launching a real browser.
pub fn launch_browser(url: &str) -> Result<(), String> {
    validate_release_url(url)?;
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let mut cmd = Command::new(crate::utils::cmd::system_program("explorer.exe")?);
        cmd.arg(url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW);
        cmd.spawn()
            .map_err(|e| format!("Could not launch the default browser: {e}"))?;
    }
    Ok(())
}

/// Remove plain (non-reparse) `.old-*` / `.new-*` leftovers left beside `exe` by older in-place updaters.
pub fn sweep_legacy_update_leftovers(exe: &std::path::Path) -> usize {
    let (Some(dir), Some(own_name)) = (exe.parent(), exe.file_name().and_then(|n| n.to_str()))
    else {
        return 0;
    };
    let Ok((_pinned_dir, canonical_dir)) = crate::utils::fs_stats::open_pinned_dir(dir, false)
    else {
        return 0;
    };
    let own_lower = own_name.to_ascii_lowercase();
    let old_prefix = format!("{own_lower}.old-");
    let new_prefix = format!("{own_lower}.new-");
    let Ok(entries) = std::fs::read_dir(&canonical_dir) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };
        let lower = name_str.to_ascii_lowercase();
        let matched = lower
            .strip_prefix(&old_prefix)
            .or_else(|| lower.strip_prefix(&new_prefix))
            .is_some_and(|suffix| !suffix.is_empty());
        if !matched {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                continue;
            }
        }
        if crate::utils::fs_stats::remove_verified_file(&canonical_dir, &file_name).is_ok() {
            removed += 1;
        }
    }
    removed
}

#[cfg(test)]
#[path = "updater_tests.rs"]
mod tests;
