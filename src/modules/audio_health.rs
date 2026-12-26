//! Windows Audio APO crash diagnostics and core audio service health.

use crate::engine::issue::{
    BY_HAND, Issue, RepairBenefit, RepairPace, RepairPhase, RiskScore, Severity,
};
use crate::modules::{Repaired, shell_extensions};
use crate::utils::cmd::{CommandRunner, ps_single_quoted};
use crate::utils::event_xml::EventRecord;
pub use crate::utils::service::SERVICE_DEMAND_START;
use crate::utils::service::{
    self, ERROR_SERVICE_NEVER_STARTED, EnsureRunningError, EnsureRunningOptions,
    EnsureRunningOutcome, RestartPolicy, SERVICE_AUTO_START, SERVICE_DISABLED, SERVICE_STOPPED,
    ServiceStatus, StartPoll,
};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::Duration;

const AUDIODG_EXE: &str = "audiodg.exe";
pub const CRASH_DAYS: u64 = 30;
pub const MIN_CRASHES: usize = 2;
pub const APO_ID_PREFIX: &str = "audio_apo_crash_";
pub const AUDIO_SVC_ID_PREFIX: &str = "audio_svc_stopped_";
pub const AUDIO_SERVICES: [(&str, &str); 2] = [
    ("Audiosrv", "Windows Audio"),
    ("AudioEndpointBuilder", "Windows Audio Endpoint Builder"),
];
pub const APO_NOT_CHECKED: &str = "Windows Audio (audiodg.exe) APO crashes were not checked: the Application event log could not be read.";
pub const AUDIO_SERVICES_NOT_CHECKED: &str = "Windows Audio services (Audiosrv / AudioEndpointBuilder) were not checked: service status could not be read.";
const INBOX_BINARIES: &str = "|audiodg.exe|audioeng.dll|audiokse.dll|audioses.dll|audiosrv.dll|audioendpointbuilder.dll|mmdevapi.dll|mmres.dll|wdmaud.drv|winmm.dll|winmmbase.dll|avrt.dll|ksuser.dll|msacm32.dll|msacm32.drv|midimap.dll|wmalfxgfxdsp.dll|sysfxui.dll|msapo.dll|msapofx.dll|hrtfapo.dll|spatializerapo.dll|spatialaudiolicensesrv.dll|windows.media.audio.dll|microsoft.windows.audio.apo.dll|mfplat.dll|mf.dll|mfcore.dll|mfreadwrite.dll|mfsensorgroup.dll|rtworkq.dll|msauddecmft.dll|msaacdec.dll|ac3enc.dll|dolbydecmft.dll|evr.dll|dxgi.dll|d3d11.dll|ntdll.dll|kernelbase.dll|kernel32.dll|ucrtbase.dll|msvcrt.dll|msvcp_win.dll|combase.dll|rpcrt4.dll|ole32.dll|oleaut32.dll|sechost.dll|advapi32.dll|user32.dll|gdi32.dll|gdi32full.dll|shlwapi.dll|shell32.dll|cfgmgr32.dll|setupapi.dll|devobj.dll|bcrypt.dll|bcryptprimitives.dll|crypt32.dll|wintrust.dll|powrprof.dll|coremessaging.dll|resourcepolicyclient.dll|twinapi.appcore.dll|windows.storage.dll|vcruntime140.dll|vcruntime140_1.dll|msvcp140.dll|";

pub fn app_crashes_query() -> Vec<String> {
    shell_extensions::app_crashes_query_for_days(CRASH_DAYS)
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BinaryInfo {
    pub file_version: Option<String>,
    pub company_name: Option<String>,
    pub product_name: Option<String>,
    /// True only for valid Microsoft OS/inbox signatures (excludes third-party WHQL).
    pub signed_by_microsoft: bool,
}
impl BinaryInfo {
    pub fn vendor_label(&self) -> Option<String> {
        shell_extensions::format_vendor_label(
            self.company_name.as_deref().unwrap_or_default(),
            self.product_name.as_deref().unwrap_or_default(),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BinaryState {
    Missing,
    Present(BinaryInfo),
    Unknown,
}
#[async_trait::async_trait]
pub trait BinaryInspector: Send + Sync {
    async fn inspect(&self, path: &str) -> BinaryState;
}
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
        match self
            .runner
            .query_powershell(&binary_info_script(path), Duration::from_secs(15))
            .await
        {
            Ok(out) if out.success => parse_binary_probe(&out.stdout),
            _ => BinaryState::Unknown,
        }
    }
}

/// PowerShell probe using `ps_single_quoted` so untrusted paths cannot break out of literals.
pub fn binary_info_script(path: &str) -> String {
    format!(
        "$p = {0}; try {{ $item = Get-Item -LiteralPath $p -ErrorAction Stop; if ($item.PSIsContainer) {{ '{{\"state\":\"unknown\"}}'; exit 0 }}; $v = $item.VersionInfo; $sig = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction SilentlyContinue; $ms = $false; if ($null -ne $sig -and $sig.Status -eq 'Valid') {{ if ($sig.IsOSBinary -eq $true) {{ $ms = $true }} elseif ($null -ne $sig.SignerCertificate) {{ $subj = [string]$sig.SignerCertificate.Subject; if ($subj -match 'CN=Microsoft Windows(,|$)' -or $subj -match 'CN=Microsoft Corporation(,|$)') {{ $ms = $true }} }} }}; [PSCustomObject]@{{ state = 'present'; company = [string]$v.CompanyName; product = [string]$v.ProductName; version = '{{0}}.{{1}}.{{2}}.{{3}}' -f $v.FileMajorPart, $v.FileMinorPart, $v.FileBuildPart, $v.FilePrivatePart; microsoft_signed = $ms }} | ConvertTo-Json -Compress }} catch [System.Management.Automation.ItemNotFoundException] {{ $root = [System.IO.Path]::GetPathRoot($p); if ($root -and (Test-Path -LiteralPath $root -ErrorAction SilentlyContinue)) {{ '{{\"state\":\"missing\"}}' }} else {{ '{{\"state\":\"unknown\"}}' }} }} catch {{ '{{\"state\":\"unknown\"}}' }}",
        ps_single_quoted(path)
    )
}

#[derive(serde::Deserialize)]
struct RawProbe {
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
fn norm_ver(raw: &str) -> Option<String> {
    let t = raw.trim();
    let p: Vec<&str> = t.split('.').collect();
    (p.len() == 4 && t != "0.0.0.0" && p.iter().all(|s| s.parse::<u32>().is_ok())).then(|| t.into())
}
pub fn parse_binary_probe(output: &str) -> BinaryState {
    let Some(line) = output
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with('{') && l.ends_with('}'))
    else {
        return BinaryState::Unknown;
    };
    let Ok(p) = serde_json::from_str::<RawProbe>(line) else {
        return BinaryState::Unknown;
    };
    let opt = |s: &str| (!s.trim().is_empty()).then(|| s.trim().to_string());
    match p.state.as_str() {
        "missing" => BinaryState::Missing,
        "present" => BinaryState::Present(BinaryInfo {
            file_version: norm_ver(&p.version),
            company_name: opt(&p.company),
            product_name: opt(&p.product),
            signed_by_microsoft: p.microsoft_signed,
        }),
        _ => BinaryState::Unknown,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudioApoCrash {
    pub module_path: String,
    pub crashes: usize,
    pub versions: Vec<String>,
    pub exceptions: Vec<String>,
}
impl AudioApoCrash {
    pub fn file_name(&self) -> &str {
        shell_extensions::file_name(&self.module_path)
    }
    pub fn crashes_of(&self, ver: &str) -> usize {
        shell_extensions::crashes_of_version(&self.versions, ver)
    }
    pub fn latest_version(&self) -> Option<&str> {
        self.versions
            .iter()
            .map(|v| v.trim())
            .find(|v| !v.is_empty() && *v != "0.0.0.0")
    }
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
        let hash: String = Sha256::digest(self.module_path.to_lowercase().as_bytes())[..4]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        crate::engine::issue::hashed_issue_id(APO_ID_PREFIX, &slug, &hash)
    }
}

pub fn is_under_windows_system_dir(path: &str, win: &str) -> bool {
    let (r, l) = (
        win.trim_end_matches('\\').to_ascii_lowercase(),
        path.to_ascii_lowercase(),
    );
    l.starts_with(&format!(r"{r}\system32\")) || l.starts_with(&format!(r"{r}\syswow64\"))
}
/// Excludes inbox audio/OS DLLs under `%SystemRoot%`, keeping third-party `DriverStore` APOs.
pub fn is_windows_inbox_binary(module_path: &str, win: &str) -> bool {
    let (r, l) = (
        win.trim_end_matches('\\').to_ascii_lowercase(),
        module_path.to_ascii_lowercase(),
    );
    if !l.starts_with(&format!(r"{r}\"))
        || l.starts_with(&format!(r"{r}\system32\driverstore\filerepository\"))
    {
        return false;
    }
    INBOX_BINARIES.contains(&format!(
        "|{}|",
        shell_extensions::file_name(module_path).to_ascii_lowercase()
    ))
}

pub fn audio_apo_crashes(events: &[EventRecord], windows_dir: &str) -> Vec<AudioApoCrash> {
    let mut found: Vec<AudioApoCrash> = Vec::new();
    for c in events
        .iter()
        .filter(|e| e.provider == shell_extensions::APP_ERROR_PROVIDER && e.event_id == 1000)
        .filter_map(EventRecord::app_crash)
        .filter(|c| c.app.eq_ignore_ascii_case(AUDIODG_EXE))
    {
        let Some(path) = c.module_path.map(str::trim) else {
            continue;
        };
        if !shell_extensions::is_rooted_drive_path(path)
            || is_windows_inbox_binary(path, windows_dir)
        {
            continue;
        }
        let (exc, ver) = (c.exception.trim(), c.module_version.trim().to_string());
        match found
            .iter_mut()
            .find(|k| k.module_path.eq_ignore_ascii_case(path))
        {
            Some(k) => {
                k.crashes += 1;
                k.versions.push(ver);
                if !exc.is_empty() && !k.exceptions.iter().any(|e| e.eq_ignore_ascii_case(exc)) {
                    k.exceptions.push(exc.into());
                }
            }
            None => found.push(AudioApoCrash {
                module_path: path.into(),
                crashes: 1,
                versions: vec![ver],
                exceptions: if !exc.is_empty() {
                    vec![exc.into()]
                } else {
                    Vec::new()
                },
            }),
        }
    }
    found.retain(|c| c.crashes >= MIN_CRASHES);
    found
}

fn fallback_vendor(path: &str) -> String {
    Path::new(path)
        .parent()
        .and_then(Path::file_name)
        .map(|f| f.to_string_lossy().into_owned())
        .filter(|n| {
            !n.is_empty()
                && !n.eq_ignore_ascii_case("system32")
                && !n.eq_ignore_ascii_case("syswow64")
        })
        .unwrap_or_else(|| "a third-party audio driver".into())
}

fn apo_finding(
    mod_id: &str,
    c: &AudioApoCrash,
    vendor: &str,
    active_ver: Option<&str>,
    count: usize,
) -> Issue {
    let (dll, ver) = (
        c.file_name(),
        active_ver
            .or_else(|| c.latest_version())
            .unwrap_or("unknown version"),
    );
    let mut det = format!(
        "Application Error 1000, AppName {AUDIODG_EXE}\nModulePath: {}\nModuleVersion: {ver}\nVendor/Product: {vendor}\nCrashes (last {CRASH_DAYS} days): {count}",
        c.module_path
    );
    if count != c.crashes {
        det.push_str(&format!(" ({} total across all versions)", c.crashes));
    }
    if !c.exceptions.is_empty() {
        det.push_str(&format!("\nExceptionCode(s): {}", c.exceptions.join(", ")));
    }
    let desc = format!(
        "Windows Audio Device Graph Isolation (audiodg.exe) crashed {count} times in the last {CRASH_DAYS} days inside {dll} (version {ver}), a third-party Audio Processing Object (APO) from {vendor}. Faulty APO enhancements cause audio dropouts, crackling, silence, or high CPU usage."
    );
    let steps = vec![
        format!(
            "{BY_HAND}Update or reinstall the audio driver/software from {vendor} (installed {dll} version {ver} is crashing)"
        ),
        format!(
            "{BY_HAND}Or disable Audio Enhancements: Settings -> System -> Sound -> select your output/input device -> Audio enhancements -> Off (or run mmsys.cpl -> Properties -> Advanced -> uncheck 'Enable audio enhancements')"
        ),
        format!(
            "{BY_HAND}Restart Windows after updating the driver or disabling Audio Enhancements"
        ),
    ];
    Issue::new(
        c.issue_id(),
        mod_id,
        format!("Windows Audio keeps crashing in {dll} ({vendor})"),
        "Hardware & Stability",
        Severity::Warning,
        RiskScore::Low,
        desc,
        det,
        format!(
            "Update the {vendor} audio driver or disable Audio Enhancements for your audio device"
        ),
        steps,
    )
    .with_advice_only()
    .with_repair_phase(RepairPhase::RebootAndRemaining)
    .with_fix_kind("audio_apo_crash")
}

pub async fn apo_findings_from_events(
    ev: &[EventRecord],
    insp: &dyn BinaryInspector,
    mod_id: &str,
    win: &str,
) -> Vec<Issue> {
    let mut issues = Vec::new();
    for c in audio_apo_crashes(ev, win) {
        match insp.inspect(&c.module_path).await {
            BinaryState::Missing => continue,
            BinaryState::Present(i) => {
                if is_under_windows_system_dir(&c.module_path, win) && i.signed_by_microsoft {
                    continue;
                }
                let count = match &i.file_version {
                    Some(v) => {
                        let n = c.crashes_of(v);
                        if n < MIN_CRASHES {
                            continue;
                        }
                        n
                    }
                    None => c.crashes,
                };
                issues.push(apo_finding(
                    mod_id,
                    &c,
                    &i.vendor_label()
                        .unwrap_or_else(|| fallback_vendor(&c.module_path)),
                    i.file_version.as_deref(),
                    count,
                ));
            }
            BinaryState::Unknown => issues.push(apo_finding(
                mod_id,
                &c,
                &fallback_vendor(&c.module_path),
                c.latest_version(),
                c.crashes,
            )),
        }
    }
    issues
}
pub async fn apo_findings_with_inspector(
    runner: &dyn CommandRunner,
    insp: &dyn BinaryInspector,
    mod_id: &str,
    win: &str,
) -> Result<Vec<Issue>, String> {
    Ok(apo_findings_from_events(
        &shell_extensions::query_app_crash_events(runner, CRASH_DAYS).await?,
        insp,
        mod_id,
        win,
    )
    .await)
}
pub async fn apo_findings(
    runner: &dyn CommandRunner,
    mod_id: &str,
    win: &str,
) -> Result<Vec<Issue>, String> {
    apo_findings_with_inspector(runner, &RunnerBinaryInspector::new(runner), mod_id, win).await
}

pub fn service_issue_id(name: &str) -> String {
    format!("{AUDIO_SVC_ID_PREFIX}{}", name.to_ascii_lowercase())
}
pub fn service_for_issue(id: &str) -> Option<(&'static str, &'static str)> {
    AUDIO_SERVICES
        .iter()
        .copied()
        .find(|(n, _)| service_issue_id(n) == id)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServiceScanResult {
    pub issues: Vec<Issue>,
    pub unchecked: Vec<String>,
}
impl ServiceScanResult {
    fn record_unchecked(&mut self, note: &str) {
        if !self.unchecked.iter().any(|n| n == note) {
            self.unchecked.push(note.into());
        }
    }
}

fn audio_service_finding(
    mod_id: &str,
    svc: &str,
    disp: &str,
    start: u32,
    st: &ServiceStatus,
) -> Issue {
    let failed = !matches!(st.exit_code, 0 | ERROR_SERVICE_NEVER_STARTED);
    let title = if failed {
        format!("{disp} ({svc}) stopped with an error")
    } else {
        format!("{disp} ({svc}) is not running")
    };
    let note = if failed {
        format!(" (WIN32_EXIT_CODE {}).", st.exit_code)
    } else {
        ".".into()
    };
    let desc = format!(
        "The {disp} service ({svc}) is currently stopped even though it is not disabled{note} While this service is stopped, Windows has no sound or cannot detect playback and recording devices."
    );
    let det = format!(
        "Service: {svc} ({disp})\nsc qc {svc}: START_TYPE {start}\nsc query {svc}: STATE {} (STOPPED), WIN32_EXIT_CODE {}",
        st.state, st.exit_code
    );
    let steps = vec![
        format!("Start {disp} (net start {svc})"),
        format!("Verify {svc} is running via sc query {svc}"),
    ];
    Issue::new(
        service_issue_id(svc),
        mod_id,
        title,
        "Devices & Drivers",
        Severity::Warning,
        RiskScore::Medium,
        desc,
        det,
        format!("Start the {disp} service and verify it stays running"),
        steps,
    )
    .with_repair_phase(RepairPhase::PoliciesAndServices)
    .with_fix_kind("audio_svc_stopped")
    .with_benefit(RepairBenefit::WindowsParts)
    .with_pace(RepairPace::Quick)
}

pub async fn service_findings(runner: &dyn CommandRunner, mod_id: &str) -> ServiceScanResult {
    let mut res = ServiceScanResult::default();
    for (name, disp) in AUDIO_SERVICES {
        let start = match service::start_type(runner, name).await {
            Ok(Some(s)) => s,
            Ok(None) => continue,
            Err(_) => {
                res.record_unchecked(AUDIO_SERVICES_NOT_CHECKED);
                continue;
            }
        };
        if start == SERVICE_DISABLED {
            continue;
        }
        let st = match service::status(runner, name).await {
            Ok(Some(s)) => s,
            Ok(None) => continue,
            Err(_) => {
                res.record_unchecked(AUDIO_SERVICES_NOT_CHECKED);
                continue;
            }
        };
        let failed = !matches!(st.exit_code, 0 | ERROR_SERVICE_NEVER_STARTED);
        if st.state == SERVICE_STOPPED
            && (start == SERVICE_AUTO_START || (start == SERVICE_DEMAND_START && failed))
        {
            res.issues
                .push(audio_service_finding(mod_id, name, disp, start, &st));
        }
    }
    res
}

pub async fn repair_service_status(
    runner: &dyn CommandRunner,
    issue_id: &str,
    auto_restart: bool,
) -> Result<Repaired, String> {
    let Some((svc, disp)) = service_for_issue(issue_id) else {
        return Err(format!("Unknown audio service issue id: {issue_id}"));
    };
    let policy = if auto_restart {
        RestartPolicy::AllowStart
    } else {
        RestartPolicy::DisallowImmediate
    };
    match service::ensure_running(
        runner,
        svc,
        EnsureRunningOptions {
            policy,
            poll: StartPoll::IMMEDIATE,
        },
    )
    .await
    {
        Ok(EnsureRunningOutcome::AlreadyRunning(_)) => Ok(Repaired::NothingToRemove(format!(
            "{disp} ({svc}) is already running - nothing was changed."
        ))),
        Ok(EnsureRunningOutcome::Started(a)) => Ok(Repaired::Changed(format!(
            "Started {disp} ({svc}) and verified it is running (STATE {}).",
            a.state
        ))),
        Err(EnsureRunningError::RestartDisallowed) => Err(format!(
            "Skipped: starting {disp} ({svc}) requires 'Restart services automatically' to be enabled in Settings. Turn on 'Restart services automatically' or start {svc} manually in services.msc."
        )),
        Err(EnsureRunningError::NotInstalled) => Err(format!(
            "Service '{svc}' is not installed - nothing was changed."
        )),
        Err(EnsureRunningError::Disabled) => Err(format!(
            "{disp} ({svc}) is disabled (START_TYPE {SERVICE_DISABLED}) and cannot be started. Enable it first (or repair it under Tweaks & Policies). Nothing was changed."
        )),
        Err(EnsureRunningError::QueryFailed(e) | EnsureRunningError::StartCommandError(e)) => {
            Err(e)
        }
        Err(EnsureRunningError::VerifyFailed(e)) => Err(format!(
            "Attempted to start {disp} ({svc}), but its state could not be verified: {e}"
        )),
        Err(EnsureRunningError::Disappeared) => Err(format!(
            "Attempted to start {disp} ({svc}), but the service disappeared."
        )),
        Err(EnsureRunningError::DidNotStart {
            status: a,
            start_output,
        }) => Err(format!(
            "{disp} ({svc}) did not start (STATE {}, WIN32_EXIT_CODE {}){}. Check its dependencies and audio driver.",
            a.state,
            a.exit_code,
            service::format_start_output_detail(&start_output)
        )),
    }
}
pub async fn repair_service(
    runner: &dyn CommandRunner,
    issue_id: &str,
    auto_restart: bool,
) -> Result<String, String> {
    repair_service_status(runner, issue_id, auto_restart)
        .await
        .map(|r| match r {
            Repaired::Changed(m) | Repaired::NothingToRemove(m) => m,
        })
}

#[cfg(test)]
#[path = "audio_health_tests.rs"]
mod tests;
