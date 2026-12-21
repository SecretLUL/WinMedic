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

/// Only release pages on this host are ever handed to the shell — see
/// [`launch_browser`].
pub const GITHUB_RELEASE_URL_PREFIX: &str = "https://github.com/";

/// Release assets are downloaded from this prefix and from nowhere else.
///
/// `/releases/download/` is the only path GitHub serves uploaded release assets
/// from, so pinning it means a tampered API response cannot aim the downloader
/// at an arbitrary attacker-controlled file that merely happens to live on
/// github.com — a gist, a raw blob, another account's repository. A `..` after
/// the prefix would walk out of it again, so [`is_safe_release_url`] refuses
/// dot segments.
pub const GITHUB_RELEASE_DOWNLOAD_PREFIX: &str =
    "https://github.com/SecretLUL/WinMedic/releases/download/";

/// Refuse to download anything larger than this.
///
/// WinMedic's release binary is a few megabytes. A release advertising an asset
/// far past that is not describing the artifact the release workflow builds, and
/// the download would be landing next to the executable the user runs.
pub const MAX_UPDATE_BYTES: u64 = 64 * 1024 * 1024;

/// Minimal SemVer parser supporting standard `major.minor.patch` version strings,
/// optional `v` or `V` prefixes, and pre-release or build metadata suffixes (e.g. `v0.2.0-rc1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
    /// Pre-release tag without the leading `-` (`rc1` for `v1.0.0-rc1`).
    ///
    /// Build metadata (`+2026814`) is dropped, but the pre-release tag has to be
    /// kept: SemVer precedence puts `1.0.0-rc1` *below* `1.0.0`, so a user
    /// running a release candidate must still be offered the final build.
    pub pre: Option<String>,
}

impl SemVer {
    /// Parse a semantic version string.
    ///
    /// Examples:
    /// - `"v1.2.3"` -> `1.2.3`
    /// - `"V0.2.0-rc1"` -> `0.2.0` with pre-release `rc1`
    /// - `"1.0"` -> `1.0.0`
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim().trim_start_matches(['v', 'V']);
        if s.is_empty() {
            return None;
        }

        // Build metadata never affects precedence, so it goes first.
        let without_build = s.split('+').next()?;
        // Separate the core version from the pre-release tag ("0.2.0-rc1").
        let (core, pre) = match without_build.split_once('-') {
            Some((core, pre)) if !pre.is_empty() => (core, Some(pre.to_string())),
            _ => (without_build, None),
        };
        let parts: Vec<&str> = core.split('.').collect();
        if parts.is_empty() || parts.len() > 3 {
            return None;
        }

        let major = parts[0].parse::<u32>().ok()?;
        let minor = match parts.get(1) {
            Some(p) => p.parse::<u32>().ok()?,
            None => 0,
        };
        let patch = match parts.get(2) {
            Some(p) => p.parse::<u32>().ok()?,
            None => 0,
        };

        Some(Self {
            major,
            minor,
            patch,
            pre,
        })
    }

    /// Check whether this version is strictly newer than `other`.
    pub fn is_newer_than(&self, other: &Self) -> bool {
        self > other
    }
}

impl Ord for SemVer {
    /// SemVer precedence: compare the core triple, then let a version *without*
    /// a pre-release tag outrank the same core version *with* one. Pre-release
    /// identifiers separated by `.` are compared numerically when both consist
    /// solely of ASCII digits (`pre.2 < pre.10`).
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

/// SemVer 2.0.0 §11.4 pre-release comparison.
fn compare_prerelease(a: &str, b: &str) -> Ordering {
    let mut a_parts = a.split('.');
    let mut b_parts = b.split('.');
    loop {
        match (a_parts.next(), b_parts.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(ai), Some(bi)) => {
                let ord = match (parse_numeric_ident(ai), parse_numeric_ident(bi)) {
                    (Some(an), Some(bn)) => an.cmp(&bn),
                    (Some(_), None) => Ordering::Less,
                    (None, Some(_)) => Ordering::Greater,
                    (None, None) => ai.cmp(bi),
                };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

fn parse_numeric_ident(part: &str) -> Option<u64> {
    (!part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        .then(|| part.parse::<u64>().ok())
        .flatten()
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Compare a current version against a latest tag to determine if an update is available.
pub fn is_update_available(current_version: &str, latest_tag: &str) -> bool {
    match (SemVer::parse(current_version), SemVer::parse(latest_tag)) {
        (Some(curr), Some(latest)) => latest.is_newer_than(&curr),
        _ => false,
    }
}

/// One file attached to a GitHub release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseAsset {
    pub name: String,
    pub browser_download_url: String,
    /// Size GitHub reports for the asset, or `0` when the payload omitted it.
    #[serde(default)]
    pub size: u64,
}

/// JSON payload structure returned by GitHub's `/releases/latest` endpoint.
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
    #[serde(default)]
    pub assets: Vec<ReleaseAsset>,
}

/// The pair of assets an in-place update needs: the binary, and the checksum
/// that vouches for it.
///
/// Both URLs have already passed [`is_safe_download_url`] by the time one of
/// these exists — [`pick_update_download`] is the only constructor — so the
/// downloader inherits the allow-list instead of re-deriving it. The two travel
/// together because neither is any use alone: a binary with no checksum cannot
/// be verified, and a checksum with no binary has nothing to vouch for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateDownload {
    /// File name of the release binary, e.g. `winmedic-v0.3.3.exe`. The
    /// checksum manifest has to name this exact file.
    pub binary_name: String,
    pub binary_url: String,
    pub checksum_url: String,
    /// Size GitHub reports for the binary, or `0` when it is unknown.
    pub size: u64,
}

/// Summary information for an available update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateInfo {
    pub current_version: String,
    pub latest_version: String,
    pub release_url: String,
    pub release_name: Option<String>,
    pub release_body: Option<String>,
    /// The verifiable download pair for this release, when it publishes one.
    ///
    /// `None` means the release cannot be installed in place — there is no
    /// checksum to hold the download to — so the browser flow is all that is
    /// offered for it.
    pub download: Option<UpdateDownload>,
}

/// curl's `-q`, which has to be its first argument: no config file is read.
///
/// Without it curl reads `.curlrc` or `_curlrc` from `%USERPROFILE%`,
/// `%APPDATA%` and a few more places any program of the user can write. An
/// `output` line there makes the elevated curl write a file wherever it says,
/// and `proxy` with `insecure` sends the update check and the download
/// somewhere else.
pub const CURL_NO_CONFIG: &str = "-q";

/// Convert a single GitHub release payload into [`UpdateInfo`] if it is newer
/// than `current_version`, safe, and allowed by `include_prereleases`.
fn update_info_from_release(
    release: GitHubRelease,
    current_version: &str,
    include_prereleases: bool,
) -> Option<UpdateInfo> {
    // Drafts are never offered; pre-releases only when opted in.
    if release.draft || (!include_prereleases && release.prerelease) {
        return None;
    }

    // Also guard against a pre-release SemVer tag whose JSON `prerelease`
    // flag was omitted or false when pre-releases are disabled.
    let parsed = SemVer::parse(&release.tag_name)?;
    if !include_prereleases && parsed.pre.is_some() {
        return None;
    }

    // The URL is about to reach the shell, so anything that is not a plain
    // github.com release page is dropped rather than launched.
    if !is_safe_release_url(&release.html_url) {
        return None;
    }

    if is_update_available(current_version, &release.tag_name) {
        Some(UpdateInfo {
            current_version: current_version.to_string(),
            latest_version: release.tag_name,
            release_url: release.html_url,
            release_name: release.name,
            release_body: release.body,
            download: pick_update_download(&release.assets),
        })
    } else {
        None
    }
}

/// Outcome of checking GitHub for a newer release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateCheckOutcome {
    /// A newer eligible release was found.
    UpdateAvailable(UpdateInfo),
    /// GitHub responded with valid release data and this build is already current.
    UpToDate,
    /// Network request failed, timed out, or returned malformed data.
    Failed,
}

/// Select the highest-version eligible release from a parsed list of GitHub
/// releases.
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

/// Select the highest-version eligible release from a GitHub `/releases` JSON
/// array payload.
pub fn parse_release_list(
    json: &str,
    current_version: &str,
    include_prereleases: bool,
) -> Option<UpdateInfo> {
    let releases: Vec<GitHubRelease> = serde_json::from_str(json).ok()?;
    pick_best_release(releases, current_version, include_prereleases)
}

/// Query GitHub for the latest stable release and determine if a newer version is available.
///
/// Uses `curl.exe` through `CommandRunner` with timeout and required GitHub API headers.
pub async fn check_for_update(
    runner: &dyn CommandRunner,
    current_version: &str,
    timeout_dur: Duration,
) -> Option<UpdateInfo> {
    check_for_update_with_prereleases(runner, current_version, timeout_dur, false).await
}

/// Query GitHub for the newest eligible release, distinguishing between an
/// available update, already being up to date, and a check failure.
pub async fn check_for_update_outcome(
    runner: &dyn CommandRunner,
    current_version: &str,
    timeout_dur: Duration,
    include_prereleases: bool,
) -> UpdateCheckOutcome {
    let max_time_str = timeout_dur.as_secs().max(1).to_string();
    let user_agent_header = format!("User-Agent: {}", GITHUB_USER_AGENT);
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
        &max_time_str,
        "-H",
        &user_agent_header,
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

    if include_prereleases {
        let Ok(releases) = serde_json::from_str::<Vec<GitHubRelease>>(&output.stdout) else {
            return UpdateCheckOutcome::Failed;
        };
        return match pick_best_release(releases, current_version, true) {
            Some(info) => UpdateCheckOutcome::UpdateAvailable(info),
            None => UpdateCheckOutcome::UpToDate,
        };
    }

    let Ok(release) = serde_json::from_str::<GitHubRelease>(&output.stdout) else {
        return UpdateCheckOutcome::Failed;
    };
    match update_info_from_release(release, current_version, false) {
        Some(info) => UpdateCheckOutcome::UpdateAvailable(info),
        None => UpdateCheckOutcome::UpToDate,
    }
}

/// Query GitHub for the newest eligible release, optionally including pre-releases.
///
/// When `include_prereleases` is `false`, queries `/releases/latest` (stable only).
/// When `include_prereleases` is `true`, queries `/releases?per_page=10` and picks
/// the highest SemVer non-draft release strictly newer than `current_version`.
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

/// Find the release binary and its `.sha256` manifest among a release's assets.
///
/// Returns `None` unless *both* exist, both are served from
/// [`GITHUB_RELEASE_DOWNLOAD_PREFIX`], and both carry a file name that is safe
/// to write next to the running executable. A missing checksum is not a detail
/// to work around: it is the entire reason the caller may replace a binary that
/// will later run as Administrator, so its absence downgrades the release to the
/// browser flow rather than relaxing the requirement.
pub fn pick_update_download(assets: &[ReleaseAsset]) -> Option<UpdateDownload> {
    let binary = assets.iter().find(|a| is_release_binary_name(&a.name))?;
    let checksum_name = format!("{}.sha256", binary.name);
    let checksum = assets.iter().find(|a| a.name == checksum_name)?;

    if !is_safe_download_url(&binary.browser_download_url)
        || !is_safe_download_url(&checksum.browser_download_url)
    {
        return None;
    }
    if binary.size > MAX_UPDATE_BYTES {
        return None;
    }

    Some(UpdateDownload {
        binary_name: binary.name.clone(),
        binary_url: binary.browser_download_url.clone(),
        checksum_url: checksum.browser_download_url.clone(),
        size: binary.size,
    })
}

/// Whether an asset name is the release's Windows binary.
///
/// The release workflow uploads exactly one `.exe` (`winmedic-<tag>.exe`); the
/// only other asset is its `.sha256`, which the `.exe` suffix rejects.
fn is_release_binary_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    is_safe_asset_name(name) && lower.starts_with("winmedic") && lower.ends_with(".exe")
}

/// Whether `name` is safe to use as a file name next to the running binary.
///
/// The name arrives from the network and is then joined onto a directory path,
/// so a separator, a drive letter or a `..` in it would let the release response
/// choose *where* the download lands. Only a flat name built from unremarkable
/// characters is accepted — including no leading `.`, which is what the staging
/// files this crate writes itself are never confused with.
pub fn is_safe_asset_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.contains("..")
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

/// Whether `url` is a release *asset* download that may be fetched to disk.
///
/// Stricter than [`is_safe_release_url`] and built on top of it, so the
/// shell-metacharacter, backslash, dot-segment, scheme and length rules cover
/// the download URL too — the release page is not the only URL in this flow
/// that arrives off the wire.
pub fn is_safe_download_url(url: &str) -> bool {
    is_safe_release_url(url) && url.starts_with(GITHUB_RELEASE_DOWNLOAD_PREFIX)
}

/// Whether `s` is a 64-character SHA256 digest in hex.
pub fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// Read the expected SHA256 out of a `sha256sum`-style manifest.
///
/// The release workflow writes a single `"<hash>  <filename>"` line. A manifest
/// naming a *different* file is rejected rather than used: it would mean the
/// digest being compared against belongs to some other artifact, which is
/// exactly the confusion someone able to shuffle release assets would want.
pub fn parse_sha256_manifest(content: &str, expected_name: &str) -> Result<String, String> {
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let mut fields = line.split_whitespace();
        let Some(hash) = fields.next() else {
            continue;
        };
        if !is_sha256_hex(hash) {
            return Err("the checksum file does not start with a SHA256 digest".to_string());
        }

        // `sha256sum` marks binary mode with a `*` in front of the name.
        if let Some(name) = fields.next() {
            let name = name.trim_start_matches('*');
            if !name.eq_ignore_ascii_case(expected_name) {
                return Err(format!(
                    "the checksum file covers '{}', not '{}'",
                    name, expected_name
                ));
            }
        }

        return Ok(hash.to_ascii_lowercase());
    }

    Err("the checksum file contained no digest".to_string())
}

/// Whether `url` is a plain GitHub release page that is safe to hand to the OS.
///
/// The URL arrives from a network response, so it is treated as untrusted input:
/// only `https://github.com/` targets are accepted, and any whitespace, control
/// character or shell metacharacter disqualifies it outright. So does a
/// backslash, which some clients read as a path separator, and a `.` or `..`
/// path segment, which curl and browsers remove before they send the request.
pub fn is_safe_release_url(url: &str) -> bool {
    if !url.starts_with(GITHUB_RELEASE_URL_PREFIX) || url.len() > 2048 {
        return false;
    }
    // Only the path is checked for dot segments, since a query or fragment is
    // never normalized. A percent-encoded dot (`%2e`) is not a `.` segment here,
    // but it does not need to be: `%` is refused by the character rule below.
    let path = url[GITHUB_RELEASE_URL_PREFIX.len()..]
        .split(['?', '#'])
        .next()
        .unwrap_or_default();
    if path
        .split('/')
        .any(|segment| segment == "." || segment == "..")
    {
        return false;
    }
    !url.chars().any(|c| {
        c.is_whitespace()
            || c.is_control()
            || matches!(c, '&' | '|' | '^' | '<' | '>' | '"' | '%' | '\\')
    })
}

/// Check whether [`launch_browser`] would accept `url`, without launching it.
///
/// Exists so the acceptance rules can be tested directly. Asserting them through
/// `launch_browser` means every run of the suite really does open the release
/// page in the developer's browser — once per test, across parallel test
/// binaries — which is exactly as disruptive as it sounds.
pub fn validate_release_url(url: &str) -> Result<(), String> {
    if url.is_empty() {
        return Err("The URL must not be empty".to_string());
    }
    if !is_safe_release_url(url) {
        return Err(format!(
            "URL rejected (only {}... is allowed): {}",
            GITHUB_RELEASE_URL_PREFIX, url
        ));
    }
    Ok(())
}

/// Launch the user's default browser targeting the given URL.
///
/// The URL is validated by [`validate_release_url`] first and then handed to
/// `explorer.exe`, which resolves the default handler *without* going through a
/// command interpreter. The previous `cmd /c start "" <url>` form was unsafe:
/// Rust only quotes arguments containing whitespace, so a `&` in the URL would
/// have been parsed by cmd.exe as a command separator.
///
/// Tests must assert against [`validate_release_url`] instead: this function
/// opens a real browser window on the machine running it.
pub fn launch_browser(url: &str) -> Result<(), String> {
    validate_release_url(url)?;

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};
        const CREATE_NO_WINDOW: u32 = 0x08000000;

        let mut cmd = Command::new(crate::utils::cmd::system_program("explorer.exe")?);
        cmd.arg(url);
        // The window gave its console back; there is no stdio to pass on.
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        cmd.creation_flags(CREATE_NO_WINDOW);

        cmd.spawn()
            .map_err(|e| format!("Could not launch the default browser: {}", e))?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        Ok(())
    }
}

#[cfg(test)]
#[path = "updater_tests.rs"]
mod tests;
