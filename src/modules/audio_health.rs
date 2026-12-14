//! Windows Audio APO crash diagnostics and core audio service health.
//!
//! Windows runs Audio Processing Objects (APOs) — equalizer, spatial sound,
//! noise-cancellation and vendor DSP DLLs — inside `audiodg.exe` (Windows Audio
//! Device Graph Isolation). When a third-party APO crashes repeatedly, audio
//! drops out, crackles, or `audiodg.exe` spikes CPU, and Windows logs
//! Application Error 1000 events naming `audiodg.exe` and the faulting DLL.
//!
//! Unlike Explorer shell extensions, many vendor APOs (Realtek, Nahimic, Dolby,
//! DTS, Waves) install directly under `%SystemRoot%\System32` or
//! `System32\DriverStore\FileRepository`. We therefore exclude known Windows
//! inbox audio/OS binaries and Microsoft OS-signed files under `System32` /
//! `SysWOW64` while keeping third-party (including WHQL-signed) APO DLLs.
//! Every candidate is checked against the file currently on disk via an
//! injectable [`BinaryInspector`] seam so uninstalled or updated APO binaries
//! are never reported again (a repaired issue stays repaired).
//!
//! This module also checks the two core Windows audio services (`Audiosrv` and
//! `AudioEndpointBuilder`) via language-neutral `sc qc` / `sc query` numeric
//! codes, detecting stopped auto-start services or failed services (while
//! leaving disabled services to `TweaksModule` so intentional disables are
//! respected and findings are never duplicated) and offering a safe restart
//! that respects `auto_restart_services` and verifies state via `sc query`.

use crate::engine::issue::{
    BY_HAND, Issue, RepairBenefit, RepairPace, RepairPhase, RiskScore, Severity,
};
use crate::modules::Repaired;
use crate::utils::cmd::{CommandRunner, ps_single_quoted};
use crate::utils::event_xml::{EventRecord, event_query, read_events};
use crate::utils::service::{
    self, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_NEVER_STARTED, SERVICE_AUTO_START,
    SERVICE_DISABLED, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STOPPED, ServiceStatus,
};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::Duration;

const APP_ERROR_PROVIDER: &str = "Application Error";
const AUDIODG_EXE: &str = "audiodg.exe";
/// How far back `audiodg.exe` crashes are looked for.
pub const CRASH_DAYS: u64 = 30;
/// One isolated crash may be transient; require at least two.
pub const MIN_CRASHES: usize = 2;

/// `START_TYPE` 3 (`SERVICE_DEMAND_START`): Manual start.
pub const SERVICE_DEMAND_START: u32 = 3;

/// Finding ID prefix for third-party Audio APO crashes inside `audiodg.exe`.
pub const APO_ID_PREFIX: &str = "audio_apo_crash_";

/// Finding ID prefix for stopped/failed core Windows audio services.
pub const AUDIO_SVC_ID_PREFIX: &str = "audio_svc_stopped_";

/// Core Windows audio services monitored for unexpected stop or failure.
pub const AUDIO_SERVICES: [(&str, &str); 2] = [
    ("Audiosrv", "Windows Audio"),
    ("AudioEndpointBuilder", "Windows Audio Endpoint Builder"),
];

/// Unchecked note emitted when `audiodg.exe` Application Error 1000 events
/// cannot be read.
pub const APO_NOT_CHECKED: &str = "Windows Audio (audiodg.exe) APO crashes were not checked: the Application event log could not be read.";

/// Unchecked note emitted when core audio services cannot be queried.
pub const AUDIO_SERVICES_NOT_CHECKED: &str = "Windows Audio services (Audiosrv / AudioEndpointBuilder) were not checked: service status could not be read.";

/// Known Windows inbox system and audio binaries under `%SystemRoot%` (outside
/// `DriverStore\FileRepository`) that are never third-party APOs.
const WINDOWS_INBOX_AUDIO_BINARIES: &[&str] = &[
    // Windows Audio host & inbox audio stack
    "audiodg.exe",
    "audioeng.dll",
    "audiokse.dll",
    "audioses.dll",
    "audiosrv.dll",
    "audioendpointbuilder.dll",
    "mmdevapi.dll",
    "mmres.dll",
    "wdmaud.drv",
    "winmm.dll",
    "winmmbase.dll",
    "avrt.dll",
    "ksuser.dll",
    "msacm32.dll",
    "msacm32.drv",
    "midimap.dll",
    "wmalfxgfxdsp.dll",
    "sysfxui.dll",
    "msapo.dll",
    "msapofx.dll",
    "hrtfapo.dll",
    "spatializerapo.dll",
    "spatialaudiolicensesrv.dll",
    "windows.media.audio.dll",
    "microsoft.windows.audio.apo.dll",
    "mfplat.dll",
    "mf.dll",
    "mfcore.dll",
    "mfreadwrite.dll",
    "mfsensorgroup.dll",
    "rtworkq.dll",
    "msauddecmft.dll",
    "msaacdec.dll",
    "ac3enc.dll",
    "dolbydecmft.dll",
    "evr.dll",
    "dxgi.dll",
    "d3d11.dll",
    // Core Windows OS & C/C++ runtime binaries
    "ntdll.dll",
    "kernelbase.dll",
    "kernel32.dll",
    "ucrtbase.dll",
    "msvcrt.dll",
    "msvcp_win.dll",
    "combase.dll",
    "rpcrt4.dll",
    "ole32.dll",
    "oleaut32.dll",
    "sechost.dll",
    "advapi32.dll",
    "user32.dll",
    "gdi32.dll",
    "gdi32full.dll",
    "shlwapi.dll",
    "shell32.dll",
    "cfgmgr32.dll",
    "setupapi.dll",
    "devobj.dll",
    "bcrypt.dll",
    "bcryptprimitives.dll",
    "crypt32.dll",
    "wintrust.dll",
    "powrprof.dll",
    "coremessaging.dll",
    "resourcepolicyclient.dll",
    "twinapi.appcore.dll",
    "windows.storage.dll",
    "vcruntime140.dll",
    "vcruntime140_1.dll",
    "msvcp140.dll",
];

/// `wevtutil` arguments for the newest Application Error 1000 events of the
/// last [`CRASH_DAYS`] days.
pub fn app_crashes_query() -> Vec<String> {
    event_query(
        "Application",
        &format!(
            "Provider[@Name='{APP_ERROR_PROVIDER}'] and EventID=1000 and TimeCreated[timediff(@SystemTime) <= {}]",
            CRASH_DAYS * 86_400_000
        ),
        300,
    )
}

/// Metadata about a crashing APO DLL currently on disk.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BinaryInfo {
    /// Four-part numeric file version (`FileMajor.FileMinor.FileBuild.FilePrivate`),
    /// matching Event 1000 `ModuleVersion`. `None` when absent or `0.0.0.0`.
    pub file_version: Option<String>,
    /// `VersionInfo.CompanyName`, if present and non-empty.
    pub company_name: Option<String>,
    /// `VersionInfo.ProductName`, if present and non-empty.
    pub product_name: Option<String>,
    /// `true` when the binary carries a valid Microsoft OS/inbox Authenticode
    /// signature (`IsOSBinary` or signer `CN=Microsoft Windows` / `CN=Microsoft
    /// Corporation`, explicitly excluding third-party WHQL `Microsoft Windows
    /// Hardware Compatibility Publisher`).
    pub signed_by_microsoft: bool,
}

impl BinaryInfo {
    /// Human-readable vendor / product label derived from version resource
    /// fields, or `None` when neither is populated.
    pub fn vendor_label(&self) -> Option<String> {
        let company = self
            .company_name
            .as_deref()
            .map(str::trim)
            .unwrap_or_default();
        let product = self
            .product_name
            .as_deref()
            .map(str::trim)
            .unwrap_or_default();
        if product.is_empty() {
            return (!company.is_empty()).then(|| company.to_string());
        }
        if company.is_empty() || product.contains(company) {
            return Some(product.to_string());
        }
        Some(format!("{product} ({company})"))
    }
}

/// Result of inspecting a crashing module on disk through [`BinaryInspector`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BinaryState {
    /// The file provably does not exist on disk (e.g. driver/app uninstalled).
    Missing,
    /// The file exists on disk with the inspected version and signature info.
    Present(BinaryInfo),
    /// The file could not be probed (e.g. unplugged drive, access denied, or
    /// query error). Leaves the finding standing unless already excluded as a
    /// known Windows inbox binary.
    Unknown,
}

/// Injectable seam for checking whether a crashing APO binary still exists on
/// disk, its current file version, vendor metadata, and Microsoft OS signature.
#[async_trait::async_trait]
pub trait BinaryInspector: Send + Sync {
    async fn inspect(&self, path: &str) -> BinaryState;
}

/// Production [`BinaryInspector`] backed by [`CommandRunner::run_powershell`].
pub struct RunnerBinaryInspector<'a> {
    runner: &'a dyn CommandRunner,
}

impl<'a> RunnerBinaryInspector<'a> {
    pub fn new(runner: &'a dyn CommandRunner) -> Self {
        Self { runner }
    }
}

#[async_trait::async_trait]
impl BinaryInspector for RunnerBinaryInspector<'_> {
    async fn inspect(&self, path: &str) -> BinaryState {
        let script = binary_info_script(path);
        match self
            .runner
            .query_powershell(&script, Duration::from_secs(15))
            .await
        {
            Ok(out) if out.success => parse_binary_probe(&out.stdout),
            _ => BinaryState::Unknown,
        }
    }
}

/// PowerShell probe script returning a compact JSON object describing whether
/// `path` is present (with `VersionInfo` and Microsoft OS signature check),
/// provably missing on a mounted volume, or unknown.
///
/// Uses [`ps_single_quoted`] so untrusted event-log paths can never break out
/// of the string literal.
pub fn binary_info_script(path: &str) -> String {
    format!(
        "$p = {0}; \
         try {{ \
           $item = Get-Item -LiteralPath $p -ErrorAction Stop; \
           if ($item.PSIsContainer) {{ '{{\"state\":\"unknown\"}}'; exit 0 }}; \
           $v = $item.VersionInfo; \
           $sig = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction SilentlyContinue; \
           $ms = $false; \
           if ($null -ne $sig -and $sig.Status -eq 'Valid') {{ \
             if ($sig.IsOSBinary -eq $true) {{ $ms = $true }} \
             elseif ($null -ne $sig.SignerCertificate) {{ \
               $subj = [string]$sig.SignerCertificate.Subject; \
               if ($subj -match 'CN=Microsoft Windows(,|$)' -or $subj -match 'CN=Microsoft Corporation(,|$)') {{ $ms = $true }} \
             }} \
           }}; \
           [PSCustomObject]@{{ \
             state = 'present'; \
             company = [string]$v.CompanyName; \
             product = [string]$v.ProductName; \
             version = '{{0}}.{{1}}.{{2}}.{{3}}' -f $v.FileMajorPart, $v.FileMinorPart, $v.FileBuildPart, $v.FilePrivatePart; \
             microsoft_signed = $ms \
           }} | ConvertTo-Json -Compress \
         }} catch [System.Management.Automation.ItemNotFoundException] {{ \
           $root = [System.IO.Path]::GetPathRoot($p); \
           if ($root -and (Test-Path -LiteralPath $root -ErrorAction SilentlyContinue)) {{ '{{\"state\":\"missing\"}}' }} else {{ '{{\"state\":\"unknown\"}}' }} \
         }} catch {{ \
           '{{\"state\":\"unknown\"}}' \
         }}",
        ps_single_quoted(path)
    )
}

#[derive(serde::Deserialize)]
struct RawBinaryProbe {
    state: String,
    #[serde(default)]
    company: String,
    #[serde(default)]
    product: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    microsoft_signed: bool,
}

/// Normalize a 4-part numeric version string; `None` if malformed or `0.0.0.0`.
fn normalize_version(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() != 4 || !parts.iter().all(|p| p.parse::<u32>().is_ok()) || trimmed == "0.0.0.0" {
        return None;
    }
    Some(trimmed.to_string())
}

/// Parse JSON output from [`binary_info_script`].
pub fn parse_binary_probe(output: &str) -> BinaryState {
    let Some(json_line) = output
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with('{') && line.ends_with('}'))
    else {
        return BinaryState::Unknown;
    };
    let Ok(parsed) = serde_json::from_str::<RawBinaryProbe>(json_line) else {
        return BinaryState::Unknown;
    };
    match parsed.state.as_str() {
        "missing" => BinaryState::Missing,
        "present" => BinaryState::Present(BinaryInfo {
            file_version: normalize_version(&parsed.version),
            company_name: (!parsed.company.trim().is_empty())
                .then(|| parsed.company.trim().to_string()),
            product_name: (!parsed.product.trim().is_empty())
                .then(|| parsed.product.trim().to_string()),
            signed_by_microsoft: parsed.microsoft_signed,
        }),
        _ => BinaryState::Unknown,
    }
}

/// A recurring `audiodg.exe` crash inside a candidate third-party APO DLL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudioApoCrash {
    pub module_path: String,
    pub crashes: usize,
    /// `ModuleVersion` recorded at each crash.
    pub versions: Vec<String>,
    /// Distinct hex `ExceptionCode` values seen across these crashes.
    pub exceptions: Vec<String>,
}

impl AudioApoCrash {
    /// File name of the crashing module, e.g. `RtkAPO64.dll`.
    pub fn file_name(&self) -> &str {
        file_name(&self.module_path)
    }

    /// How many logged crashes occurred in `version` of the module.
    pub fn crashes_of(&self, version: &str) -> usize {
        self.versions
            .iter()
            .filter(|v| v.trim() == version.trim())
            .count()
    }

    /// Most recently logged non-empty `ModuleVersion`, if any.
    pub fn latest_version(&self) -> Option<&str> {
        self.versions
            .iter()
            .map(String::as_str)
            .map(str::trim)
            .find(|v| !v.is_empty() && *v != "0.0.0.0")
    }

    /// Stable, collision-resistant finding ID derived from the DLL name and a
    /// short SHA-256 hash of its lowercased full path.
    pub fn issue_id(&self) -> String {
        let slug: String = self
            .file_name()
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_lowercase()
                } else {
                    '_'
                }
            })
            .collect();
        let digest = Sha256::digest(self.module_path.to_lowercase().as_bytes());
        let short_hash: String = digest[..4].iter().map(|b| format!("{b:02x}")).collect();
        format!("{APO_ID_PREFIX}{slug}_{short_hash}")
    }
}

fn file_name(path: &str) -> &str {
    path.trim_matches('"')
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(path)
}

fn is_rooted_drive_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() > 3 && bytes[0].is_ascii_alphabetic() && &bytes[1..3] == b":\\"
}

/// Whether `path` resides under `<windows_dir>\System32\` or
/// `<windows_dir>\SysWOW64\` (including subfolders such as `DriverStore`).
pub fn is_under_windows_system_dir(path: &str, windows_dir: &str) -> bool {
    let root = windows_dir.trim_end_matches('\\').to_ascii_lowercase();
    let lower = path.to_ascii_lowercase();
    let sys32 = format!(r"{root}\system32\");
    let syswow = format!(r"{root}\syswow64\");
    lower.starts_with(&sys32) || lower.starts_with(&syswow)
}

/// Whether `path` resides inside `<windows_dir>\System32\DriverStore\FileRepository\`.
fn is_in_driver_store(path: &str, windows_dir: &str) -> bool {
    let root = windows_dir.trim_end_matches('\\').to_ascii_lowercase();
    let lower = path.to_ascii_lowercase();
    lower.starts_with(&format!(r"{root}\system32\driverstore\filerepository\"))
}

/// Whether `module_path` matches a known Windows inbox system or audio binary
/// under `%SystemRoot%` (outside third-party `DriverStore\FileRepository`
/// packages).
pub fn is_windows_inbox_binary(module_path: &str, windows_dir: &str) -> bool {
    let root = format!(
        r"{}\",
        windows_dir.trim_end_matches('\\').to_ascii_lowercase()
    );
    let lower = module_path.to_ascii_lowercase();
    if !lower.starts_with(&root) || is_in_driver_store(module_path, windows_dir) {
        return false;
    }
    let name = file_name(module_path).to_ascii_lowercase();
    WINDOWS_INBOX_AUDIO_BINARIES.contains(&name.as_str())
}

/// Extract candidate third-party APO crashes from Application Error 1000 events
/// where `AppName` is `audiodg.exe` and the module crashed at least
/// [`MIN_CRASHES`] times.
///
/// Known Windows inbox audio/OS binaries under `%SystemRoot%` and bare
/// non-rooted module names are filtered out here; signature and current
/// on-disk file version checks happen in [`apo_findings_from_events`].
pub fn audio_apo_crashes(events: &[EventRecord], windows_dir: &str) -> Vec<AudioApoCrash> {
    let mut found: Vec<AudioApoCrash> = Vec::new();
    for crash in events
        .iter()
        .filter(|e| e.provider == APP_ERROR_PROVIDER && e.event_id == 1000)
        .filter_map(EventRecord::app_crash)
        .filter(|crash| crash.app.eq_ignore_ascii_case(AUDIODG_EXE))
    {
        let Some(path) = crash.module_path.map(str::trim) else {
            continue;
        };
        if !is_rooted_drive_path(path) || is_windows_inbox_binary(path, windows_dir) {
            continue;
        }
        let exception = crash.exception.trim();
        match found
            .iter_mut()
            .find(|c| c.module_path.eq_ignore_ascii_case(path))
        {
            Some(known) => {
                known.crashes += 1;
                known.versions.push(crash.module_version.trim().to_string());
                if !exception.is_empty()
                    && !known
                        .exceptions
                        .iter()
                        .any(|e| e.eq_ignore_ascii_case(exception))
                {
                    known.exceptions.push(exception.to_string());
                }
            }
            None => found.push(AudioApoCrash {
                module_path: path.to_string(),
                crashes: 1,
                versions: vec![crash.module_version.trim().to_string()],
                exceptions: if exception.is_empty() {
                    Vec::new()
                } else {
                    vec![exception.to_string()]
                },
            }),
        }
    }
    found.retain(|c| c.crashes >= MIN_CRASHES);
    found
}

fn fallback_vendor(module_path: &str) -> String {
    Path::new(module_path)
        .parent()
        .and_then(Path::file_name)
        .map(|folder| folder.to_string_lossy().into_owned())
        .filter(|name| {
            !name.is_empty()
                && !name.eq_ignore_ascii_case("system32")
                && !name.eq_ignore_ascii_case("syswow64")
        })
        .unwrap_or_else(|| "a third-party audio driver".to_string())
}

fn apo_finding(
    module_id: &str,
    crash: &AudioApoCrash,
    vendor: &str,
    active_version: Option<&str>,
    matching_crashes: usize,
) -> Issue {
    let dll = crash.file_name();
    let version_str = active_version
        .or_else(|| crash.latest_version())
        .unwrap_or("unknown version");
    let mut details = format!(
        "Application Error 1000, AppName {AUDIODG_EXE}\n\
         ModulePath: {}\n\
         ModuleVersion: {version_str}\n\
         Vendor/Product: {vendor}\n\
         Crashes (last {CRASH_DAYS} days): {matching_crashes}",
        crash.module_path
    );
    if matching_crashes != crash.crashes {
        details.push_str(&format!(" ({} total across all versions)", crash.crashes));
    }
    if !crash.exceptions.is_empty() {
        details.push_str(&format!(
            "\nExceptionCode(s): {}",
            crash.exceptions.join(", ")
        ));
    }

    Issue::new(
        crash.issue_id(),
        module_id,
        format!("Windows Audio keeps crashing in {dll} ({vendor})"),
        "Hardware & Stability",
        Severity::Warning,
        RiskScore::Low,
        format!(
            "Windows Audio Device Graph Isolation (audiodg.exe) crashed {matching_crashes} times in the last {CRASH_DAYS} days inside {dll} (version {version_str}), a third-party Audio Processing Object (APO) from {vendor}. Faulty APO enhancements cause audio dropouts, crackling, silence, or high CPU usage."
        ),
        details,
        format!(
            "Update the {vendor} audio driver or disable Audio Enhancements for your audio device"
        ),
        vec![
            format!(
                "{BY_HAND}Update or reinstall the audio driver/software from {vendor} (installed {dll} version {version_str} is crashing)"
            ),
            format!(
                "{BY_HAND}Or disable Audio Enhancements: Settings -> System -> Sound -> select your output/input device -> Audio enhancements -> Off (or run mmsys.cpl -> Properties -> Advanced -> uncheck 'Enable audio enhancements')"
            ),
            format!("{BY_HAND}Restart Windows after updating the driver or disabling Audio Enhancements"),
        ],
    )
    .with_advice_only()
}

/// Evaluate parsed Application Error 1000 events for recurring `audiodg.exe`
/// APO crashes using `inspector` to filter out uninstalled, updated, and
/// Microsoft OS-signed inbox binaries.
pub async fn apo_findings_from_events(
    events: &[EventRecord],
    inspector: &dyn BinaryInspector,
    module_id: &str,
    windows_dir: &str,
) -> Vec<Issue> {
    let mut issues = Vec::new();
    for crash in audio_apo_crashes(events, windows_dir) {
        let state = inspector.inspect(&crash.module_path).await;
        match state {
            BinaryState::Missing => {
                // Binary was uninstalled/removed since the crashes were logged:
                // a repaired/uninstalled APO stays repaired.
                continue;
            }
            BinaryState::Present(info) => {
                if is_under_windows_system_dir(&crash.module_path, windows_dir)
                    && info.signed_by_microsoft
                {
                    continue;
                }
                let matching_crashes = if let Some(ref current_ver) = info.file_version {
                    let count = crash.crashes_of(current_ver);
                    if count < MIN_CRASHES {
                        // The APO DLL has been updated since those crashes.
                        continue;
                    }
                    count
                } else {
                    crash.crashes
                };
                let vendor = info
                    .vendor_label()
                    .unwrap_or_else(|| fallback_vendor(&crash.module_path));
                issues.push(apo_finding(
                    module_id,
                    &crash,
                    &vendor,
                    info.file_version.as_deref(),
                    matching_crashes,
                ));
            }
            BinaryState::Unknown => {
                let vendor = fallback_vendor(&crash.module_path);
                issues.push(apo_finding(
                    module_id,
                    &crash,
                    &vendor,
                    crash.latest_version(),
                    crash.crashes,
                ));
            }
        }
    }
    issues
}

/// Query the Application event log for `audiodg.exe` crashes and check each
/// candidate APO binary via `inspector`.
pub async fn apo_findings_with_inspector(
    runner: &dyn CommandRunner,
    inspector: &dyn BinaryInspector,
    module_id: &str,
    windows_dir: &str,
) -> Result<Vec<Issue>, String> {
    let query = app_crashes_query();
    let args: Vec<&str> = query.iter().map(String::as_str).collect();
    let events = read_events(
        runner
            .run("wevtutil.exe", &args, Duration::from_secs(20))
            .await,
    )?;
    Ok(apo_findings_from_events(&events, inspector, module_id, windows_dir).await)
}

/// Production entrypoint for scanning recurring third-party Audio APO crashes.
pub async fn apo_findings(
    runner: &dyn CommandRunner,
    module_id: &str,
    windows_dir: &str,
) -> Result<Vec<Issue>, String> {
    let inspector = RunnerBinaryInspector::new(runner);
    apo_findings_with_inspector(runner, &inspector, module_id, windows_dir).await
}

// ---------------------------------------------------------------------------
// Core Windows Audio Service Health (`Audiosrv`, `AudioEndpointBuilder`)
// ---------------------------------------------------------------------------

/// Finding ID for a stopped/failed core audio service.
pub fn service_issue_id(service_name: &str) -> String {
    format!("{AUDIO_SVC_ID_PREFIX}{}", service_name.to_ascii_lowercase())
}

/// Resolve a `audio_svc_stopped_*` finding ID back to its canonical Windows
/// service name and display label.
pub fn service_for_issue(issue_id: &str) -> Option<(&'static str, &'static str)> {
    AUDIO_SERVICES
        .iter()
        .copied()
        .find(|(name, _)| service_issue_id(name) == issue_id)
}

/// Outcome of scanning [`AUDIO_SERVICES`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServiceScanResult {
    pub issues: Vec<Issue>,
    /// Language-neutral unchecked notes whenever `sc qc` / `sc query` failed
    /// or was refused (never silently treated as healthy).
    pub unchecked: Vec<String>,
}

/// Query a single service's numeric state and `WIN32_EXIT_CODE` via
/// `sc.exe query <service>`. Returns `Ok(None)` only when the service does not
/// exist (exit code 1060).
async fn query_service_status(
    runner: &dyn CommandRunner,
    service_name: &str,
) -> Result<Option<ServiceStatus>, String> {
    let out = runner
        .run("sc.exe", &["query", service_name], Duration::from_secs(8))
        .await?;
    if !out.success {
        if out.exit_code == Some(ERROR_SERVICE_DOES_NOT_EXIST) {
            return Ok(None);
        }
        let detail = [out.stdout.trim(), out.stderr.trim()]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        return Err(if detail.is_empty() {
            format!(
                "sc query '{service_name}' failed (exit code {:?})",
                out.exit_code
            )
        } else {
            format!(
                "sc query '{service_name}' failed (exit code {:?}): {detail}",
                out.exit_code
            )
        });
    }
    if let Some(status) = service::parse_status_list(&out.stdout)
        .into_iter()
        .find(|s| s.state != 0)
    {
        return Ok(Some(status));
    }
    if let Some(state) = service::parse_state(&out.stdout) {
        return Ok(Some(ServiceStatus {
            name: service_name.to_string(),
            display_name: String::new(),
            state,
            exit_code: 0,
        }));
    }
    Err(format!(
        "sc query '{service_name}' succeeded but reported no STATE"
    ))
}

/// Whether a non-disabled audio service is unexpectedly stopped or failed.
fn is_unhealthy_audio_service(start_type: u32, status: &ServiceStatus) -> bool {
    if start_type == SERVICE_DISABLED {
        // Disabled services are intentionally off or handled by TweaksModule.
        return false;
    }
    if status.state != SERVICE_STOPPED {
        return false;
    }
    let failed_exit = !matches!(status.exit_code, 0 | ERROR_SERVICE_NEVER_STARTED);
    start_type == SERVICE_AUTO_START || (start_type == SERVICE_DEMAND_START && failed_exit)
}

fn audio_service_finding(
    module_id: &str,
    service_name: &str,
    display_name: &str,
    start_type: u32,
    status: &ServiceStatus,
) -> Issue {
    let failed_exit = !matches!(status.exit_code, 0 | ERROR_SERVICE_NEVER_STARTED);
    let title = if failed_exit {
        format!("{display_name} ({service_name}) stopped with an error")
    } else {
        format!("{display_name} ({service_name}) is not running")
    };
    let mut description = format!(
        "The {display_name} service ({service_name}) is currently stopped even though it is not disabled"
    );
    if failed_exit {
        description.push_str(&format!(" (WIN32_EXIT_CODE {}).", status.exit_code));
    } else {
        description.push('.');
    }
    description.push_str(
        " While this service is stopped, Windows has no sound or cannot detect playback and recording devices.",
    );

    Issue::new(
        service_issue_id(service_name),
        module_id,
        title,
        "Devices & Drivers",
        Severity::Warning,
        RiskScore::Medium,
        description,
        format!(
            "Service: {service_name} ({display_name})\n\
             sc qc {service_name}: START_TYPE {start_type}\n\
             sc query {service_name}: STATE {} (STOPPED), WIN32_EXIT_CODE {}",
            status.state, status.exit_code
        ),
        format!("Start the {display_name} service and verify it stays running"),
        vec![
            format!("Start {display_name} (net start {service_name})"),
            format!("Verify {service_name} is running via sc query {service_name}"),
        ],
    )
    .with_repair_phase(RepairPhase::PoliciesAndServices)
    .with_benefit(RepairBenefit::WindowsParts)
    .with_pace(RepairPace::Quick)
}

/// Check `Audiosrv` and `AudioEndpointBuilder` for unexpectedly stopped or
/// failed states. Refused/failed `sc` queries are recorded in `unchecked`
/// rather than treated as healthy.
pub async fn service_findings(runner: &dyn CommandRunner, module_id: &str) -> ServiceScanResult {
    let mut result = ServiceScanResult::default();
    for (service_name, display_name) in AUDIO_SERVICES {
        let start_type = match service::start_type(runner, service_name).await {
            Ok(Some(st)) => st,
            Ok(None) => continue,
            Err(_) => {
                if !result
                    .unchecked
                    .iter()
                    .any(|n| n == AUDIO_SERVICES_NOT_CHECKED)
                {
                    result
                        .unchecked
                        .push(AUDIO_SERVICES_NOT_CHECKED.to_string());
                }
                continue;
            }
        };
        if start_type == SERVICE_DISABLED {
            continue;
        }
        let status = match query_service_status(runner, service_name).await {
            Ok(Some(st)) => st,
            Ok(None) => continue,
            Err(_) => {
                if !result
                    .unchecked
                    .iter()
                    .any(|n| n == AUDIO_SERVICES_NOT_CHECKED)
                {
                    result
                        .unchecked
                        .push(AUDIO_SERVICES_NOT_CHECKED.to_string());
                }
                continue;
            }
        };
        if is_unhealthy_audio_service(start_type, &status) {
            result.issues.push(audio_service_finding(
                module_id,
                service_name,
                display_name,
                start_type,
                &status,
            ));
        }
    }
    result
}

/// Start a stopped/failed core audio service, respecting
/// `auto_restart_services` and verifying the resulting state with `sc query`.
pub async fn repair_service_status(
    runner: &dyn CommandRunner,
    issue_id: &str,
    auto_restart_services: bool,
) -> Result<Repaired, String> {
    let Some((service_name, display_name)) = service_for_issue(issue_id) else {
        return Err(format!("Unknown audio service issue id: {issue_id}"));
    };
    if !auto_restart_services {
        return Err(format!(
            "Skipped: starting {display_name} ({service_name}) requires 'Restart services automatically' to be enabled in Settings. Turn on 'Restart services automatically' or start {service_name} manually in services.msc."
        ));
    }

    let start_type = service::start_type(runner, service_name)
        .await?
        .ok_or_else(|| {
            format!("Service '{service_name}' is not installed - nothing was changed.")
        })?;
    if start_type == SERVICE_DISABLED {
        return Err(format!(
            "{display_name} ({service_name}) is disabled (START_TYPE {SERVICE_DISABLED}) and cannot be started. Enable it first (or repair it under Tweaks & Policies). Nothing was changed."
        ));
    }

    let before = query_service_status(runner, service_name)
        .await?
        .ok_or_else(|| {
            format!("Service '{service_name}' is not installed - nothing was changed.")
        })?;
    if matches!(before.state, SERVICE_RUNNING | SERVICE_START_PENDING) {
        return Ok(Repaired::NothingToRemove(format!(
            "{display_name} ({service_name}) is already running - nothing was changed."
        )));
    }

    let start_out = runner
        .run("net.exe", &["start", service_name], Duration::from_secs(60))
        .await?;

    let after = query_service_status(runner, service_name)
        .await
        .map_err(|e| {
            format!(
                "Attempted to start {display_name} ({service_name}), but its state could not be verified: {e}"
            )
        })?
        .ok_or_else(|| {
            format!(
                "Attempted to start {display_name} ({service_name}), but the service disappeared."
            )
        })?;

    if matches!(after.state, SERVICE_RUNNING | SERVICE_START_PENDING) {
        Ok(Repaired::Changed(format!(
            "Started {display_name} ({service_name}) and verified it is running (STATE {}).",
            after.state
        )))
    } else {
        let start_detail = if start_out.success {
            String::new()
        } else {
            let msg = [start_out.stderr.trim(), start_out.stdout.trim()]
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" ");
            if msg.is_empty() {
                format!(" (net start exit code {:?})", start_out.exit_code)
            } else {
                format!(
                    " (net start exit code {:?}: {})",
                    start_out.exit_code,
                    msg.lines().next().unwrap_or("")
                )
            }
        };
        Err(format!(
            "{display_name} ({service_name}) did not start (STATE {}, WIN32_EXIT_CODE {}){start_detail}. Check its dependencies and audio driver.",
            after.state, after.exit_code
        ))
    }
}

/// Convenience wrapper around [`repair_service_status`] returning `Result<String, String>`.
pub async fn repair_service(
    runner: &dyn CommandRunner,
    issue_id: &str,
    auto_restart_services: bool,
) -> Result<String, String> {
    repair_service_status(runner, issue_id, auto_restart_services)
        .await
        .map(|repaired| match repaired {
            Repaired::Changed(msg) | Repaired::NothingToRemove(msg) => msg,
        })
}

#[cfg(test)]
#[path = "audio_health_tests.rs"]
mod tests;
