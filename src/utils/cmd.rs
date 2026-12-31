use crate::utils::decode::{CodePage, LineDecoder, decode_output_in};
use crate::utils::error::OpError;
use crate::utils::job::Job;
use crate::utils::pnp::PnpDevice;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use std::ffi::OsString;
use std::io::{PipeReader, Read};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::process::Command as TokioCommand;
use tokio::sync::mpsc::Sender;
use tokio::time::timeout;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmdOutput {
    pub success: bool,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl CmdOutput {
    pub fn ok(stdout: impl Into<String>) -> Self {
        Self {
            success: true,
            exit_code: Some(0),
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    pub fn failed(exit_code: i32, stderr: impl Into<String>) -> Self {
        Self {
            success: false,
            exit_code: Some(exit_code),
            stdout: String::new(),
            stderr: stderr.into(),
        }
    }

    pub fn with_output(
        exit_code: i32,
        stdout: impl Into<String>,
        stderr: impl Into<String>,
    ) -> Self {
        Self {
            success: exit_code == 0,
            exit_code: Some(exit_code),
            stdout: stdout.into(),
            stderr: stderr.into(),
        }
    }

    /// Return trimmed `stderr`, falling back to trimmed `stdout` (many Windows tools write errors to `stdout`).
    pub fn error_detail(&self) -> &str {
        let err = self.stderr.trim();
        if err.is_empty() {
            self.stdout.trim()
        } else {
            err
        }
    }

    /// Return the first non-empty line from [`Self::error_detail`], trimmed.
    pub fn error_line(&self) -> &str {
        self.error_detail()
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .unwrap_or("")
    }
}

/// Abstract runner for executing system commands and mocking them in tests.
#[async_trait::async_trait]
pub trait CommandRunner: Send + Sync {
    async fn run(
        &self,
        program: &str,
        args: &[&str],
        timeout_duration: Duration,
    ) -> Result<CmdOutput, OpError>;

    async fn run_streaming(
        &self,
        program: &str,
        args: &[&str],
        log_tx: Option<Sender<String>>,
        timeout_duration: Duration,
    ) -> Result<CmdOutput, OpError>;

    async fn run_powershell(
        &self,
        command_str: &str,
        timeout_duration: Duration,
    ) -> Result<CmdOutput, OpError> {
        let script = powershell_script(command_str);
        self.run(
            "powershell",
            &["-NoProfile", "-NonInteractive", "-Command", &script],
            timeout_duration,
        )
        .await
    }

    async fn connected_devices(&self) -> Result<Vec<PnpDevice>, String> {
        Ok(Vec::new())
    }

    /// Wait until in-flight PowerShell calls complete (e.g. before heavy disk scans like DISM).
    async fn after_pending_powershell(&self) {}

    /// Read-only PowerShell wrapper that retries once on timeout.
    async fn query_powershell(
        &self,
        command_str: &str,
        timeout_duration: Duration,
    ) -> Result<CmdOutput, OpError> {
        match self.run_powershell(command_str, timeout_duration).await {
            Err(err) if err.is_timeout() => self
                .run_powershell(command_str, timeout_duration)
                .await
                .map_err(|again| again.with_suffix(" (on the second attempt too)")),
            result => result,
        }
    }
}

impl dyn CommandRunner + '_ {
    /// Execute a PowerShell script with UTF-8 + `ConvertTo-Json -Compress` and deserialize JSON.
    pub async fn ps_json<T: DeserializeOwned>(
        &self,
        script: &str,
        timeout_duration: Duration,
    ) -> Result<T, String> {
        ps_json_via(self, script, timeout_duration).await
    }
}

pub(crate) fn timed_out(program: &str, timeout_duration: Duration) -> OpError {
    OpError::timeout(format!(
        "Command '{program}' timed out after {timeout_duration:?}"
    ))
}

pub fn is_timeout(err: &str) -> bool {
    err.starts_with("Command '") && err.contains("' timed out after ")
}

// Cap concurrent PowerShell/WMI spawns so busy machines do not thrash.
const POWERSHELL_SLOTS: usize = 4;

fn powershell_slots() -> &'static tokio::sync::Semaphore {
    static SLOTS: std::sync::OnceLock<tokio::sync::Semaphore> = std::sync::OnceLock::new();
    SLOTS.get_or_init(|| tokio::sync::Semaphore::new(POWERSHELL_SLOTS))
}

async fn after_every_slot(slots: &tokio::sync::Semaphore, count: usize) {
    let _ = slots.acquire_many(count as u32).await;
}

/// Prefix a PowerShell script so pipe output is UTF-8 without a BOM.
pub fn powershell_script(command_str: &str) -> String {
    format!(
        "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); {}",
        command_str
    )
}

/// Wrap a PowerShell script to emit compact JSON (depth 4).
pub fn ps_json_script(script: &str) -> String {
    format!("& {{ {script} }} | ConvertTo-Json -Compress -Depth 4")
}

/// Parse PowerShell JSON output, handling single-object vs array quirks and empty/null output.
pub fn parse_ps_json<T: DeserializeOwned>(stdout: &str) -> Result<T, String> {
    let trimmed = stdout.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() || trimmed == "null" {
        return serde_json::from_str("null")
            .or_else(|_| serde_json::from_str("[]"))
            .map_err(|_| "PowerShell JSON query returned empty output".to_string());
    }
    let primary_err = match serde_json::from_str::<T>(trimmed) {
        Ok(val) => return Ok(val),
        Err(err) => err,
    };
    // PowerShell 5.1 emits a bare object instead of a 1-element array.
    if trimmed.starts_with('{')
        && let Ok(val) = serde_json::from_str::<T>(&format!("[{trimmed}]"))
    {
        return Ok(val);
    }
    if trimmed.starts_with('[')
        && let Ok(serde_json::Value::Array(mut items)) = serde_json::from_str(trimmed)
    {
        if items.len() == 1
            && let Ok(val) = serde_json::from_value::<T>(items.remove(0))
        {
            return Ok(val);
        }
        if items.is_empty()
            && let Ok(val) = serde_json::from_str::<T>("null")
        {
            return Ok(val);
        }
    }
    Err(format!("Failed to parse PowerShell JSON: {primary_err}"))
}

/// PowerShell 5.1 collapses 1-element nested arrays into a bare JSON object.
pub fn ps_vec_or_one<'de, D, T>(de: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: DeserializeOwned,
{
    match serde_json::Value::deserialize(de)? {
        serde_json::Value::Null => Ok(Vec::new()),
        serde_json::Value::Array(items) => items.into_iter().map(serde_json::from_value).collect(),
        other => serde_json::from_value(other).map(|one| vec![one]),
    }
    .map_err(serde::de::Error::custom)
}

async fn ps_json_via<T: DeserializeOwned>(
    runner: &dyn CommandRunner,
    script: &str,
    timeout_duration: Duration,
) -> Result<T, String> {
    let out = runner
        .query_powershell(&ps_json_script(script), timeout_duration)
        .await?;
    if !out.success {
        return Err(format!(
            "PowerShell query failed (exit code {:?}): {}",
            out.exit_code,
            out.error_line()
        ));
    }
    parse_ps_json(&out.stdout)
}

/// Production runner executing actual OS processes via tokio::process::Command.
#[derive(Debug, Default, Clone)]
pub struct SystemCommandRunner;

impl SystemCommandRunner {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait::async_trait]
impl CommandRunner for SystemCommandRunner {
    async fn run(
        &self,
        program: &str,
        args: &[&str],
        timeout_duration: Duration,
    ) -> Result<CmdOutput, OpError> {
        run_cmd(program, args, timeout_duration).await
    }

    async fn run_streaming(
        &self,
        program: &str,
        args: &[&str],
        log_tx: Option<Sender<String>>,
        timeout_duration: Duration,
    ) -> Result<CmdOutput, OpError> {
        run_cmd_streaming(program, args, log_tx, timeout_duration).await
    }

    async fn run_powershell(
        &self,
        command_str: &str,
        timeout_duration: Duration,
    ) -> Result<CmdOutput, OpError> {
        let _slot = powershell_slots()
            .acquire()
            .await
            .map_err(|e| OpError::other(format!("PowerShell could not be started: {e}")))?;
        let script = powershell_script(command_str);
        run_cmd(
            "powershell",
            &["-NoProfile", "-NonInteractive", "-Command", &script],
            timeout_duration,
        )
        .await
    }

    async fn after_pending_powershell(&self) {
        after_every_slot(powershell_slots(), POWERSHELL_SLOTS).await;
    }

    async fn connected_devices(&self) -> Result<Vec<PnpDevice>, String> {
        tokio::task::spawn_blocking(crate::utils::pnp::connected_devices)
            .await
            .map_err(|e| format!("The device list could not be read: {e}"))?
    }
}

pub use crate::utils::cmd_mock::MockCommandRunner;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OsErrorDescription {
    pub name: &'static str,
    pub meaning: &'static str,
    pub likely_causes: &'static [&'static str],
}

/// Explain a Windows `CreateProcess` error code.
pub fn describe_os_error(code: i32) -> Option<OsErrorDescription> {
    let desc = match code {
        2 => OsErrorDescription {
            name: "FILE_NOT_FOUND",
            meaning: "the executable was not found under that name",
            likely_causes: &[
                "the tool is not installed, or not on PATH for this process",
                "a 32-bit build looking into System32, which WOW64 redirects to SysWOW64",
            ],
        },
        3 => OsErrorDescription {
            name: "PATH_NOT_FOUND",
            meaning: "a directory in the given path does not exist",
            likely_causes: &["a stale or mistyped directory in the command path"],
        },
        5 => OsErrorDescription {
            name: "ACCESS_DENIED",
            meaning: "Windows refused to create the process; the program never started, so this is not the tool's own output",
            likely_causes: &[
                "a kernel-mode security driver (anti-cheat, antivirus, EDR) blocking that image name",
                "an execution policy: AppLocker, Software Restriction Policies or WDAC",
                "the file's ACL not granting execute permission to this account",
            ],
        },
        216 => OsErrorDescription {
            name: "EXE_MACHINE_TYPE_MISMATCH",
            meaning: "the image was built for a different processor architecture",
            likely_causes: &["an x86/x64/ARM64 mismatch between WinMedic and the tool"],
        },
        577 => OsErrorDescription {
            name: "INVALID_IMAGE_HASH",
            meaning: "code integrity rejected the image signature",
            likely_causes: &[
                "a modified or corrupted system file",
                "a code integrity policy demanding a signature the file does not carry",
            ],
        },
        740 => OsErrorDescription {
            name: "ELEVATION_REQUIRED",
            meaning: "the tool demands Administrator rights and WinMedic is not elevated",
            likely_causes: &["WinMedic was started without Administrator rights"],
        },
        1260 => OsErrorDescription {
            name: "ACCESS_DISABLED_BY_POLICY",
            meaning: "a group policy forbids running this program",
            likely_causes: &["a Software Restriction Policy or AppLocker rule set by the domain"],
        },
        _ => return None,
    };
    Some(desc)
}

fn describe_spawn_failure(program: &str, err: &std::io::Error) -> OpError {
    let base = format!("Failed to spawn command '{}': {}", program, err);
    let msg = match err.raw_os_error().and_then(describe_os_error) {
        Some(desc) => format!("{} [{}: {}]", base, desc.name, desc.meaning),
        None => base,
    };
    OpError::from_io(msg, err)
}

/// Resolve a bare Windows tool name to its Win32 system path so CWD/`PATH` cannot hijack it.
pub fn system_program(program: &str) -> Result<PathBuf, String> {
    if program.contains(['\\', '/']) {
        return Ok(PathBuf::from(program));
    }
    let file = if Path::new(program).extension().is_some() {
        program.to_string()
    } else {
        format!("{program}.exe")
    };
    let folder = |dir: Option<&'static Path>| {
        dir.ok_or_else(|| {
            format!("'{program}' was not started: Windows did not say where its system folder is")
        })
    };
    Ok(match file.to_ascii_lowercase().as_str() {
        "powershell.exe" => folder(system_dir())?.join(r"WindowsPowerShell\v1.0\powershell.exe"),
        "winmgmt.exe" => folder(system_dir())?.join(r"wbem\winmgmt.exe"),
        "explorer.exe" => folder(windows_dir())?.join(file),
        _ => folder(system_dir())?.join(file),
    })
}

pub(crate) fn system_dir() -> Option<&'static Path> {
    static DIR: std::sync::OnceLock<Option<PathBuf>> = std::sync::OnceLock::new();
    let dir = DIR.get_or_init(|| {
        windows_folder(windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW)
    });
    dir.as_deref()
}

pub(crate) fn windows_dir() -> Option<&'static Path> {
    static DIR: std::sync::OnceLock<Option<PathBuf>> = std::sync::OnceLock::new();
    let dir = DIR.get_or_init(|| {
        windows_folder(windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW)
    });
    dir.as_deref()
}

// Trailing `\` prevents PowerShell from prepending the user's `Documents\WindowsPowerShell\Modules`.
pub(crate) fn powershell_module_path(program: &Path) -> Option<std::ffi::OsString> {
    let name = program.file_name()?.to_str()?;
    if !name.eq_ignore_ascii_case("powershell.exe") {
        return None;
    }
    let mut modules = system_dir()?
        .join(r"WindowsPowerShell\v1.0\Modules")
        .into_os_string();
    modules.push("\\");
    Some(modules)
}

// Scrubbed at startup so user-set Slint/WGPU/.NET profiler vars cannot inject into elevated PowerShell.
const SCRUBBED_ENV_PREFIXES: &[&str] =
    &["SLINT_", "WGPU_", "COR_", "CORECLR_", "COMPLUS_", "DOTNET_"];

pub fn is_scrubbed_env_var(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    SCRUBBED_ENV_PREFIXES
        .iter()
        .any(|prefix| upper.starts_with(prefix))
}

// Only non-path identity variables are inherited; all paths are derived from Win32 APIs.
const ALLOWED_INHERITED_ENV_VARS: &[&str] = &[
    "COMPUTERNAME",
    "LOGONSERVER",
    "NUMBER_OF_PROCESSORS",
    "OS",
    "PROCESSOR_ARCHITECTURE",
    "PROCESSOR_ARCHITEW6432",
    "PROCESSOR_IDENTIFIER",
    "PROCESSOR_LEVEL",
    "PROCESSOR_REVISION",
    "SESSIONNAME",
    "USERDOMAIN",
    "USERDOMAIN_ROAMINGPROFILE",
    "USERNAME",
];
const DEFAULT_PATHEXT: &str = ".COM;.EXE;.BAT;.CMD";

pub fn is_allowlisted_child_env_var(name: &str) -> bool {
    ALLOWED_INHERITED_ENV_VARS
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(name))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChildTempPolicy {
    Standard,
    #[cfg(test)]
    NoCreateAppTmp,
}

#[derive(Debug)]
pub(crate) struct ChildEnv {
    vars: Vec<(OsString, OsString)>,
    pinned_tmp: Option<crate::utils::acl::PinnedDir>,
}

impl ChildEnv {
    #[cfg(test)]
    pub(crate) fn apply_std(&self, cmd: &mut std::process::Command) {
        cmd.env_clear();
        for (key, value) in &self.vars {
            cmd.env(key, value);
        }
    }

    pub(crate) fn apply_tokio(&self, cmd: &mut TokioCommand) {
        cmd.env_clear();
        for (key, value) in &self.vars {
            cmd.env(key, value);
        }
    }

    pub(crate) fn into_pinned_tmp(self) -> Option<crate::utils::acl::PinnedDir> {
        self.pinned_tmp
    }
}

#[derive(Debug, Default)]
struct SystemEnvContext {
    windows_root: Option<PathBuf>,
    system_dir: Option<PathBuf>,
    program_data: Option<PathBuf>,
    program_files: Option<PathBuf>,
    program_files_x86: Option<PathBuf>,
    program_w6432: Option<PathBuf>,
    common_program_files: Option<PathBuf>,
    common_program_files_x86: Option<PathBuf>,
    common_program_w6432: Option<PathBuf>,
    public_dir: Option<PathBuf>,
    user_profile: Option<PathBuf>,
    local_app_data: Option<PathBuf>,
    roaming_app_data: Option<PathBuf>,
    temp_dir: Option<PathBuf>,
    ps_module_path: Option<OsString>,
}

#[derive(Debug)]
struct ResolvedChildTemp {
    path: PathBuf,
    pinned: Option<crate::utils::acl::PinnedDir>,
}

#[cfg(windows)]
fn known_folder_path(id: &windows_sys::core::GUID) -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::SHGetKnownFolderPath;

    let mut path: *mut u16 = std::ptr::null_mut();
    // SAFETY: `id` is a valid static GUID and `path` receives an allocated
    // wide string freed unconditionally below with `CoTaskMemFree`.
    let status = unsafe { SHGetKnownFolderPath(id, 0, std::ptr::null_mut(), &mut path) };
    let found = (status >= 0 && !path.is_null()).then(|| {
        let len = (0..).take_while(|&i| unsafe { *path.add(i) } != 0).count();
        PathBuf::from(OsString::from_wide(unsafe {
            std::slice::from_raw_parts(path, len)
        }))
    });
    unsafe { CoTaskMemFree(path.cast()) };
    found
}

fn is_process_elevated() -> bool {
    crate::utils::admin::is_admin()
}

fn drive_prefix(path: &Path) -> Option<String> {
    let text = path.to_str()?;
    let bytes = text.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        Some(format!("{}:", (bytes[0] as char).to_ascii_uppercase()))
    } else {
        None
    }
}

/// Split a rooted local drive path (`C:\Users\Alice`) into `("C:", "\Users\Alice")`
/// for deriving `HOMEDRIVE` and `HOMEPATH` from Win32 `USERPROFILE`.
fn split_home_drive_path(profile: &Path) -> Option<(String, String)> {
    let text = profile.to_str()?;
    let bytes = text.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' {
        let drive = format!("{}:", (bytes[0] as char).to_ascii_uppercase());
        let rest = text[2..].to_string();
        Some((drive, rest))
    } else {
        None
    }
}

/// Lexical local-drive pre-filter run before any filesystem call so spoofed
/// UNC (`\\attacker\share`) or device (`\\.\...`) temp candidates never trigger
/// outbound SMB/NTLM resolution during validation.
fn is_local_drive_temp_candidate(path: &Path) -> bool {
    let Some(text) = path.to_str() else {
        return false;
    };
    if text.chars().any(char::is_control) {
        return false;
    }
    let bytes = text.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

/// Curated system-only `PATH` derived from Win32 system folders so elevated
/// child processes never resolve bare executables from user-writable `PATH`
/// entries.
fn curated_system_path(windows_root: Option<&Path>, system_dir: Option<&Path>) -> Option<OsString> {
    let mut entries: Vec<PathBuf> = Vec::with_capacity(4);
    if let Some(sys32) = system_dir {
        entries.push(sys32.to_path_buf());
    }
    if let Some(win) = windows_root {
        entries.push(win.to_path_buf());
    }
    if let Some(sys32) = system_dir {
        entries.push(sys32.join("Wbem"));
        entries.push(sys32.join(r"WindowsPowerShell\v1.0\"));
    }
    if entries.is_empty() {
        return None;
    }
    std::env::join_paths(entries)
        .ok()
        .or_else(|| system_dir.map(|p| p.as_os_str().to_os_string()))
}

/// Choose a validated local fallback temp directory when an admin-only temp
/// directory is not used (unelevated runs, tests, or Windows 10 `NoCreateAppTmp`
/// fallback). Rejects UNC paths, junctions, and forbidden system/profile roots
/// before falling back to Win32 `%LOCALAPPDATA%\Temp`, `validated_temp_dir()`,
/// or `%SystemRoot%\Temp`.
fn safe_fallback_temp_dir_with(
    inherited: &[(OsString, OsString)],
    local_app_data_temp: Option<&Path>,
    windows_temp: Option<&Path>,
    validate: impl Fn(&Path) -> Option<PathBuf>,
) -> Option<PathBuf> {
    let try_candidate = |candidate: &Path| -> Option<PathBuf> {
        if !is_local_drive_temp_candidate(candidate) {
            return None;
        }
        validate(candidate)
    };

    for name in ["TEMP", "TMP"] {
        if let Some((_, val)) = inherited
            .iter()
            .find(|(k, v)| !v.is_empty() && k.to_string_lossy().eq_ignore_ascii_case(name))
            && let Some(valid) = try_candidate(Path::new(val))
        {
            return Some(valid);
        }
    }
    if let Some(local_tmp) = local_app_data_temp
        && let Some(valid) = try_candidate(local_tmp)
    {
        return Some(valid);
    }
    if let Some(win_tmp) = windows_temp
        && let Some(valid) = try_candidate(win_tmp)
    {
        return Some(valid);
    }
    None
}

fn safe_fallback_temp_dir(inherited: &[(OsString, OsString)]) -> Option<PathBuf> {
    let local_tmp = crate::utils::known_folders::local_app_data().map(|p| p.join("Temp"));
    let win_tmp = windows_dir().map(|w| w.join("Temp"));
    safe_fallback_temp_dir_with(
        inherited,
        local_tmp.as_deref(),
        win_tmp.as_deref(),
        crate::utils::known_folders::validate_temp_dir,
    )
    .or_else(crate::utils::known_folders::validated_temp_dir)
}

fn set_env_var(vars: &mut Vec<(OsString, OsString)>, key: &str, value: OsString) {
    if value.is_empty() {
        return;
    }
    if let Some((_, existing)) = vars
        .iter_mut()
        .find(|(k, _)| k.to_string_lossy().eq_ignore_ascii_case(key))
    {
        *existing = value;
    } else {
        vars.push((OsString::from(key), value));
    }
}

/// Resolve the `TEMP`/`TMP` directory for a child process using injectable
/// directory paths and elevation/ACL flags so tests never touch real
/// `%ProgramData%\WinMedic` or `%SystemRoot%\SystemTemp`.
fn resolve_child_temp_dir_at(
    app_root: Option<&Path>,
    system_temp: Option<&Path>,
    fallback: Option<PathBuf>,
    policy: ChildTempPolicy,
    elevated: bool,
    require_admin_acl: bool,
) -> Option<ResolvedChildTemp> {
    if elevated {
        match policy {
            ChildTempPolicy::Standard => {
                if let Some(root) = app_root
                    && let Ok(pinned) =
                        crate::utils::acl::open_app_tmp_dir_at(root, true, require_admin_acl)
                {
                    return Some(ResolvedChildTemp {
                        path: pinned.path().to_path_buf(),
                        pinned: Some(pinned),
                    });
                }
                if let Some(sys_tmp) = system_temp
                    && let Ok(pinned) = crate::utils::acl::pin_dir(
                        sys_tmp,
                        false,
                        crate::utils::acl::DirAccess::AdminOnly,
                        require_admin_acl,
                    )
                {
                    return Some(ResolvedChildTemp {
                        path: pinned.path().to_path_buf(),
                        pinned: Some(pinned),
                    });
                }
            }
            #[cfg(test)]
            ChildTempPolicy::NoCreateAppTmp => {
                if let Some(sys_tmp) = system_temp
                    && let Ok(pinned) = crate::utils::acl::pin_dir(
                        sys_tmp,
                        false,
                        crate::utils::acl::DirAccess::AdminOnly,
                        require_admin_acl,
                    )
                {
                    return Some(ResolvedChildTemp {
                        path: pinned.path().to_path_buf(),
                        pinned: Some(pinned),
                    });
                }
                if let Some(root) = app_root
                    && let Ok(pinned) =
                        crate::utils::acl::open_app_tmp_dir_at(root, false, require_admin_acl)
                {
                    return Some(ResolvedChildTemp {
                        path: pinned.path().to_path_buf(),
                        pinned: Some(pinned),
                    });
                }
            }
        }
    }
    fallback.map(|path| ResolvedChildTemp { path, pinned: None })
}

fn build_curated_env(
    inherited: &[(OsString, OsString)],
    ctx: &SystemEnvContext,
) -> Vec<(OsString, OsString)> {
    let mut vars: Vec<(OsString, OsString)> = Vec::with_capacity(ALLOWED_INHERITED_ENV_VARS.len());
    for (key, value) in inherited {
        if value.is_empty() {
            continue;
        }
        let key_str = key.to_string_lossy();
        if let Some(&canonical) = ALLOWED_INHERITED_ENV_VARS
            .iter()
            .find(|allowed| allowed.eq_ignore_ascii_case(&key_str))
        {
            set_env_var(&mut vars, canonical, value.clone());
        }
    }
    let set_path = |vars: &mut Vec<(OsString, OsString)>, key: &str, p: &Option<PathBuf>| {
        if let Some(path) = p {
            set_env_var(vars, key, path.as_os_str().to_os_string());
        }
    };
    set_path(&mut vars, "SystemRoot", &ctx.windows_root);
    set_path(&mut vars, "WINDIR", &ctx.windows_root);
    if let Some(drive) = ctx.windows_root.as_deref().and_then(drive_prefix) {
        set_env_var(&mut vars, "SystemDrive", OsString::from(drive));
    }
    if let Some(sys32) = &ctx.system_dir {
        set_env_var(&mut vars, "ComSpec", sys32.join("cmd.exe").into_os_string());
        set_env_var(
            &mut vars,
            "DriverData",
            sys32.join(r"Drivers\DriverData").into_os_string(),
        );
    }
    if let Some(path) = curated_system_path(ctx.windows_root.as_deref(), ctx.system_dir.as_deref())
    {
        set_env_var(&mut vars, "PATH", path);
    }
    set_env_var(&mut vars, "PATHEXT", OsString::from(DEFAULT_PATHEXT));
    for (key, val) in [
        ("ProgramData", &ctx.program_data),
        ("ALLUSERSPROFILE", &ctx.program_data),
        ("ProgramFiles", &ctx.program_files),
        ("ProgramFiles(x86)", &ctx.program_files_x86),
        ("ProgramW6432", &ctx.program_w6432),
        ("CommonProgramFiles", &ctx.common_program_files),
        ("CommonProgramFiles(x86)", &ctx.common_program_files_x86),
        ("CommonProgramW6432", &ctx.common_program_w6432),
        ("PUBLIC", &ctx.public_dir),
        ("USERPROFILE", &ctx.user_profile),
        ("LOCALAPPDATA", &ctx.local_app_data),
        ("APPDATA", &ctx.roaming_app_data),
        ("TEMP", &ctx.temp_dir),
        ("TMP", &ctx.temp_dir),
    ] {
        set_path(&mut vars, key, val);
    }
    if let Some((home_drive, home_path)) =
        ctx.user_profile.as_deref().and_then(split_home_drive_path)
    {
        set_env_var(&mut vars, "HOMEDRIVE", OsString::from(home_drive));
        set_env_var(&mut vars, "HOMEPATH", OsString::from(home_path));
    }
    if let Some(modules) = &ctx.ps_module_path {
        set_env_var(&mut vars, "PSModulePath", modules.clone());
    }
    vars
}

fn live_system_env_context(program: &Path, temp_dir: Option<PathBuf>) -> SystemEnvContext {
    #[cfg(windows)]
    let (
        program_files,
        program_files_x86,
        program_w6432,
        common_program_files,
        common_program_files_x86,
        common_program_w6432,
        public_dir,
    ) = {
        use windows_sys::Win32::UI::Shell::{
            FOLDERID_ProgramFiles, FOLDERID_ProgramFilesCommon, FOLDERID_ProgramFilesCommonX64,
            FOLDERID_ProgramFilesCommonX86, FOLDERID_ProgramFilesX64, FOLDERID_ProgramFilesX86,
            FOLDERID_Public,
        };
        let pf = known_folder_path(&FOLDERID_ProgramFiles);
        let pf86 = known_folder_path(&FOLDERID_ProgramFilesX86);
        let pw64 = known_folder_path(&FOLDERID_ProgramFilesX64).or_else(|| {
            cfg!(target_pointer_width = "64")
                .then(|| pf.clone())
                .flatten()
        });
        let cpf = known_folder_path(&FOLDERID_ProgramFilesCommon);
        let cpf86 = known_folder_path(&FOLDERID_ProgramFilesCommonX86);
        let cpw64 = known_folder_path(&FOLDERID_ProgramFilesCommonX64).or_else(|| {
            cfg!(target_pointer_width = "64")
                .then(|| cpf.clone())
                .flatten()
        });
        let public = known_folder_path(&FOLDERID_Public);
        (pf, pf86, pw64, cpf, cpf86, cpw64, public)
    };

    SystemEnvContext {
        windows_root: windows_dir().map(Path::to_path_buf),
        system_dir: system_dir().map(Path::to_path_buf),
        program_data: crate::utils::known_folders::program_data(),
        program_files,
        program_files_x86,
        program_w6432,
        common_program_files,
        common_program_files_x86,
        common_program_w6432,
        public_dir,
        user_profile: crate::utils::known_folders::user_profile(),
        local_app_data: crate::utils::known_folders::local_app_data(),
        roaming_app_data: crate::utils::known_folders::roaming_app_data(),
        temp_dir,
        ps_module_path: powershell_module_path(program),
    }
}

pub(crate) fn curated_child_env(program: &Path, policy: ChildTempPolicy) -> ChildEnv {
    let inherited: Vec<(OsString, OsString)> = std::env::vars_os().collect();
    // Tests run on the maintainer's desktop and must never touch real admin-only temp dirs.
    let elevated = !cfg!(test) && is_process_elevated();
    let app_root = elevated.then(crate::utils::known_folders::app_data_dir);
    let system_temp = elevated.then(|| windows_root().join("SystemTemp"));
    let fallback_temp = safe_fallback_temp_dir(&inherited);
    let (temp_dir, pinned_tmp) = match resolve_child_temp_dir_at(
        app_root.as_deref(),
        system_temp.as_deref(),
        fallback_temp,
        policy,
        elevated,
        true,
    ) {
        Some(resolved) => (Some(resolved.path), resolved.pinned),
        None => (None, None),
    };
    let ctx = live_system_env_context(program, temp_dir);
    ChildEnv {
        vars: build_curated_env(&inherited, &ctx),
        pinned_tmp,
    }
}

pub fn windows_root() -> PathBuf {
    windows_dir().map_or_else(|| PathBuf::from(r"C:\Windows"), Path::to_path_buf)
}

#[cfg(windows)]
fn windows_folder(get: unsafe extern "system" fn(*mut u16, u32) -> u32) -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt;

    let mut buffer = vec![0u16; 260];
    loop {
        let len = unsafe { get(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
        if len == 0 {
            return None;
        }
        if len < buffer.len() {
            buffer.truncate(len);
            return Some(PathBuf::from(std::ffi::OsString::from_wide(&buffer)));
        }
        buffer.resize(len, 0);
    }
}

// Descendant processes can keep inherited pipes open after the parent exits.
const PIPE_DRAIN_LIMIT: Duration = Duration::from_secs(10);

/// Run `fut` on a fresh Tokio runtime and shut down within `shutdown_grace`.
pub fn block_on_bounded_shutdown<F, T>(
    fut: F,
    shutdown_grace: Duration,
) -> Result<T, std::io::Error>
where
    F: std::future::Future<Output = T>,
{
    let runtime = tokio::runtime::Runtime::new()?;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| runtime.block_on(fut)));
    runtime.shutdown_timeout(shutdown_grace);
    match result {
        Ok(value) => Ok(value),
        Err(payload) => std::panic::resume_unwind(payload),
    }
}

async fn drain_readers<T>(
    stdout: tokio::task::JoinHandle<T>,
    stderr: tokio::task::JoinHandle<T>,
    limit: Duration,
) {
    let (stop_stdout, stop_stderr) = (stdout.abort_handle(), stderr.abort_handle());
    if timeout(limit, async {
        let _ = tokio::join!(stdout, stderr);
    })
    .await
    .is_err()
    {
        stop_stdout.abort();
        stop_stderr.abort();
    }
}

// Synchronous `std::io::pipe()` avoids tokio's overlapped-handle abort on Windows during silent waits.
fn output_pipe() -> Result<(PipeReader, Stdio), String> {
    let (reader, writer) =
        std::io::pipe().map_err(|e| format!("The command's output could not be piped: {e}"))?;
    Ok((reader, writer.into()))
}

struct Started {
    child: tokio::process::Child,
    stdout: PipeReader,
    stderr: PipeReader,
    job: Option<Job>,
    _pinned_tmp: Option<crate::utils::acl::PinnedDir>,
}

fn start(program: &str, args: &[&str]) -> Result<Started, OpError> {
    let path = system_program(program).map_err(OpError::other)?;
    let mut cmd = TokioCommand::new(&path);
    let child_env = curated_child_env(&path, ChildTempPolicy::Standard);
    child_env.apply_tokio(&mut cmd);
    cmd.args(args);
    cmd.stdin(Stdio::null());
    let (stdout, stdout_end) = output_pipe().map_err(OpError::other)?;
    let (stderr, stderr_end) = output_pipe().map_err(OpError::other)?;
    cmd.stdout(stdout_end);
    cmd.stderr(stderr_end);
    cmd.kill_on_drop(true);
    let job = Job::new().ok();

    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        let suspended = if job.is_some() {
            crate::utils::job::CREATE_SUSPENDED
        } else {
            0
        };
        cmd.creation_flags(CREATE_NO_WINDOW | suspended);
    }

    let child = cmd
        .spawn()
        .map_err(|e| describe_spawn_failure(program, &e))?;
    // Drop write ends in the parent immediately so EOF arrives when the child exits.
    drop(cmd);
    #[cfg(windows)]
    let job = match (job, child.raw_handle()) {
        (Some(job), Some(process)) => {
            let process = unsafe { std::os::windows::io::BorrowedHandle::borrow_raw(process) };
            match job.adopt(process) {
                Ok(adopted) => adopted.then_some(job),
                Err(e) => {
                    return Err(OpError::from_io(
                        format!("'{program}' was started but could not run: {e}"),
                        &e,
                    ));
                }
            }
        }
        _ => None,
    };
    Ok(Started {
        child,
        stdout,
        stderr,
        job,
        _pinned_tmp: child_env.into_pinned_tmp(),
    })
}

fn ended(job: &Option<Job>) {
    if let Some(job) = job {
        let _ = job.let_go();
    }
}

/// Read `pipe` to the end into `out`, a piece at a time, so that what has
/// arrived is kept when nobody waits for the rest. Blocks: for a blocking
/// thread. Stops promptly if `stopped` is set after the caller stops waiting.
fn read_into(mut pipe: PipeReader, out: &Mutex<Vec<u8>>, stopped: &AtomicBool) {
    let mut buf = [0u8; 4096];
    loop {
        if stopped.load(Ordering::Acquire) {
            break;
        }
        match pipe.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(read) => {
                if stopped.load(Ordering::Acquire) {
                    break;
                }
                if let Ok(mut out) = out.lock() {
                    out.extend_from_slice(&buf[..read]);
                }
            }
        }
    }
}

/// Revocable shared `log_tx` holder for streaming pipe-reader threads.
///
/// A blocking `pipe.read()` thread cannot be interrupted by Tokio task abort if
/// a descendant process keeps the write end of stdout/stderr open past
/// [`PIPE_DRAIN_LIMIT`]. Storing the caller's `Sender<String>` inside this
/// guard ensures that as soon as [`run_cmd_streaming`] finishes draining (or
/// returns early on timeout, error, or cancellation), the `Sender` is dropped
/// immediately — closing downstream receivers such as `console_lines` so
/// repair completion can never deadlock waiting on a leaked pipe reader.
type SharedLogSender = Arc<Mutex<Option<Sender<String>>>>;

struct StreamingLogGate {
    tx: SharedLogSender,
    stopped: Arc<AtomicBool>,
}

impl StreamingLogGate {
    fn new(log_tx: Option<Sender<String>>) -> Self {
        Self {
            tx: Arc::new(Mutex::new(log_tx)),
            stopped: Arc::new(AtomicBool::new(false)),
        }
    }

    fn reader_handles(&self) -> (SharedLogSender, Arc<AtomicBool>) {
        (Arc::clone(&self.tx), Arc::clone(&self.stopped))
    }

    fn close(&self) {
        self.stopped.store(true, Ordering::Release);
        if let Ok(mut slot) = self.tx.lock() {
            *slot = None;
        }
    }
}

impl Drop for StreamingLogGate {
    fn drop(&mut self) {
        self.close();
    }
}

/// Signals blocking pipe readers in [`run_cmd`] to stop storing bytes once the
/// caller stops waiting.
struct StopOnDrop(Arc<AtomicBool>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

/// What a reader collected, taken out of its shared buffer.
fn take_collected<T: Default>(collected: &Mutex<T>) -> T {
    collected
        .lock()
        .map(|mut collected| std::mem::take(&mut *collected))
        .unwrap_or_default()
}

/// Execute a system command with timeout and return the complete output.
pub async fn run_cmd(
    program: &str,
    args: &[&str],
    timeout_duration: Duration,
) -> Result<CmdOutput, OpError> {
    let Started {
        mut child,
        stdout,
        stderr,
        job,
        _pinned_tmp,
    } = start(program, args)?;

    let stdout_bytes = Arc::new(Mutex::new(Vec::new()));
    let stderr_bytes = Arc::new(Mutex::new(Vec::new()));
    let stopped = Arc::new(AtomicBool::new(false));
    let _stop_guard = StopOnDrop(Arc::clone(&stopped));
    let stdout_handle = {
        let (sink, stopped) = (stdout_bytes.clone(), Arc::clone(&stopped));
        tokio::task::spawn_blocking(move || read_into(stdout, &sink, &stopped))
    };
    let stderr_handle = {
        let (sink, stopped) = (stderr_bytes.clone(), Arc::clone(&stopped));
        tokio::task::spawn_blocking(move || read_into(stderr, &sink, &stopped))
    };

    let status_res = timeout(timeout_duration, child.wait()).await;
    match status_res {
        Ok(Ok(status)) => {
            ended(&job);
            drain_readers(stdout_handle, stderr_handle, PIPE_DRAIN_LIMIT).await;
            stopped.store(true, Ordering::Release);
            Ok(CmdOutput {
                success: status.success(),
                exit_code: status.code(),
                stdout: decode_output_in(&take_collected(&stdout_bytes), CodePage::of(program)),
                stderr: decode_output_in(&take_collected(&stderr_bytes), CodePage::of(program)),
            })
        }
        Ok(Err(e)) => Err(OpError::from_io(
            format!("Command execution error: {e}"),
            &e,
        )),
        Err(_) => {
            let _ = child.kill().await;
            Err(timed_out(program, timeout_duration))
        }
    }
}

/// Execute a command and stream each output line to a Tokio channel in real-time.
pub async fn run_cmd_streaming(
    program: &str,
    args: &[&str],
    log_tx: Option<Sender<String>>,
    timeout_duration: Duration,
) -> Result<CmdOutput, OpError> {
    run_cmd_streaming_with_drain_limit(program, args, log_tx, timeout_duration, PIPE_DRAIN_LIMIT)
        .await
}

async fn run_cmd_streaming_with_drain_limit(
    program: &str,
    args: &[&str],
    log_tx: Option<Sender<String>>,
    timeout_duration: Duration,
    drain_limit: Duration,
) -> Result<CmdOutput, OpError> {
    let Started {
        mut child,
        stdout,
        stderr,
        job,
        _pinned_tmp,
    } = start(program, args)?;

    let page = CodePage::of(program);
    let stdout_lines = Arc::new(Mutex::new(Vec::new()));
    let stderr_lines = Arc::new(Mutex::new(Vec::new()));
    let gate = StreamingLogGate::new(log_tx);
    let stdout_handle = {
        let (tx, stopped) = gate.reader_handles();
        let sink = stdout_lines.clone();
        tokio::task::spawn_blocking(move || {
            forward_lines_stoppable(
                stdout,
                page,
                |line| send_shared(&tx, line),
                "",
                &sink,
                &stopped,
            )
        })
    };
    let stderr_handle = {
        let (tx, stopped) = gate.reader_handles();
        let sink = stderr_lines.clone();
        tokio::task::spawn_blocking(move || {
            forward_lines_stoppable(
                stderr,
                page,
                |line| send_shared(&tx, line),
                "[STDERR] ",
                &sink,
                &stopped,
            )
        })
    };

    // The readers end when the pipes close, which is when the process has
    // ended. Waiting for them before killing a process that ran out of time
    // waited for it to finish after all: a DISM run past its limit went on to
    // the end and was then reported as timed out, whatever it had achieved.
    // They are not waited for at all then, in case something the process
    // started still holds its pipes; `gate`'s Drop immediately releases
    // `log_tx` so downstream consumers never hang waiting for a stuck reader.
    let status = match timeout(timeout_duration, child.wait()).await {
        Ok(Ok(status)) => status,
        Ok(Err(e)) => return Err(OpError::from_io(format!("Command error: {e}"), &e)),
        Err(_) => {
            let _ = child.kill().await;
            return Err(timed_out(program, timeout_duration));
        }
    };

    ended(&job);
    drain_readers(stdout_handle, stderr_handle, drain_limit).await;
    // Immediately detach and drop `log_tx` even if a background reader thread
    // is still blocked in kernel `ReadFile` on a descendant-held pipe.
    gate.close();
    Ok(CmdOutput {
        success: status.success(),
        exit_code: status.code(),
        stdout: take_collected(&stdout_lines).join("\n"),
        stderr: take_collected(&stderr_lines).join("\n"),
    })
}

/// Read `pipe` to the end, decoding it line by line, and hand each line to
/// `send` as it arrives. Blocks: for a blocking thread.
///
/// Reads raw bytes rather than `lines()`: that reader stops at the first line
/// that is not UTF-8, and German DISM or SFC output has one within the first
/// few lines — everything after it, the verdict included, was lost.
///
/// A progress bar the tool is still redrawing goes to `send` as well, each
/// time it changes; only finished lines become the command's output.
#[cfg(test)]
fn forward_lines(
    pipe: impl Read,
    page: CodePage,
    send: impl FnMut(String),
    prefix: &str,
    lines: &Mutex<Vec<String>>,
) {
    let never = AtomicBool::new(false);
    forward_lines_stoppable(pipe, page, send, prefix, lines, &never);
}

fn forward_lines_stoppable(
    mut pipe: impl Read,
    page: CodePage,
    mut send: impl FnMut(String),
    prefix: &str,
    lines: &Mutex<Vec<String>>,
    stopped: &AtomicBool,
) {
    let mut decoder = LineDecoder::with_code_page(page);
    let mut buf = [0u8; 4096];
    let mut sent_progress = None;
    loop {
        if stopped.load(Ordering::Acquire) {
            return;
        }
        let read = match pipe.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(read) => read,
        };
        if stopped.load(Ordering::Acquire) {
            return;
        }
        for line in decoder.push(&buf[..read]) {
            send(format!("{prefix}{line}"));
            keep(lines, line);
            sent_progress = None;
        }
        let progress = decoder.progress();
        if progress.is_some() && progress != sent_progress {
            if let Some(text) = &progress {
                send(format!("{prefix}{text}"));
            }
            sent_progress = progress;
        }
    }
    if !stopped.load(Ordering::Acquire)
        && let Some(line) = decoder.finish()
    {
        send(format!("{prefix}{line}"));
        keep(lines, line);
    }
}

/// Hand a line to the shared log channel, if it is still open. Clones the
/// sender out of the mutex before `blocking_send` so [`StreamingLogGate::close`]
/// can never block on a full channel.
fn send_shared(slot: &Mutex<Option<Sender<String>>>, line: String) {
    let tx = slot.lock().ok().and_then(|guard| guard.clone());
    if let Some(tx) = tx {
        let _ = tx.blocking_send(line);
    }
}

fn keep(lines: &Mutex<Vec<String>>, line: String) {
    if let Ok(mut lines) = lines.lock() {
        lines.push(line);
    }
}

/// Run `command_str` via `powershell.exe -NoProfile -NonInteractive` with UTF-8
/// output encoding. Callers must quote untrusted values with [`ps_single_quoted`].
pub async fn run_powershell(
    command_str: &str,
    timeout_dur: Duration,
) -> Result<CmdOutput, OpError> {
    let script = powershell_script(command_str);
    run_cmd(
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", &script],
        timeout_dur,
    )
    .await
}

/// Quote a runtime value for embedding in a PowerShell single-quoted string.
/// Doubles ASCII and typographic single quotes that PowerShell treats as delimiters.
pub fn ps_single_quoted(value: &str) -> String {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('\'');
    for c in value.chars() {
        if is_ps_single_quote(c) {
            quoted.push(c);
        }
        quoted.push(c);
    }
    quoted.push('\'');
    quoted
}

pub fn is_ps_single_quote(c: char) -> bool {
    matches!(c, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}')
}

/// How many syntax errors PowerShell's parser finds in `script`, which it
/// only parses, never runs. For the tests of scripts that change the
/// machine and so cannot be run by a test.
///
/// Reuses one windowless background `powershell.exe` worker across all test
/// calls so parsing dozens of scripts pays the .NET / PowerShell startup cost
/// once instead of on every assertion.
#[cfg(test)]
pub(crate) async fn powershell_parse_errors(script: &str) -> usize {
    let encoded = base64_encode(script.as_bytes());
    tokio::task::spawn_blocking(move || ps_parser::parse_errors(&encoded))
        .await
        .expect("PowerShell parser worker task")
}

#[cfg(test)]
fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod ps_parser {
    use super::{ChildTempPolicy, Job, curated_child_env, system_program};
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
    use std::sync::{Mutex, OnceLock};

    const WORKER_SCRIPT: &str = concat!(
        "[Console]::InputEncoding = [System.Text.Encoding]::ASCII; ",
        "[Console]::OutputEncoding = [System.Text.Encoding]::ASCII; ",
        "while ($null -ne ($line = [Console]::In.ReadLine())) { ",
        "$script = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($line)); ",
        "$errors = $null; ",
        "[void][System.Management.Automation.Language.Parser]::ParseInput($script, [ref]$null, [ref]$errors); ",
        "[Console]::Out.WriteLine($errors.Count); ",
        "[Console]::Out.Flush() ",
        "}"
    );

    struct Worker {
        child: Child,
        stdin: ChildStdin,
        stdout: BufReader<ChildStdout>,
        _job: Option<Job>,
    }

    impl Worker {
        fn spawn() -> Result<Self, String> {
            let path = system_program("powershell")?;
            let mut cmd = Command::new(&path);
            let child_env = curated_child_env(&path, ChildTempPolicy::NoCreateAppTmp);
            child_env.apply_std(&mut cmd);
            cmd.args(["-NoProfile", "-NonInteractive", "-Command", WORKER_SCRIPT]);
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null());

            let job = Job::new().ok();
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                let suspended = if job.is_some() {
                    crate::utils::job::CREATE_SUSPENDED
                } else {
                    0
                };
                cmd.creation_flags(CREATE_NO_WINDOW | suspended);
            }

            let mut child = cmd
                .spawn()
                .map_err(|e| format!("PowerShell parser worker failed to start: {e}"))?;

            #[cfg(windows)]
            let job = {
                use std::os::windows::io::{AsRawHandle, BorrowedHandle};
                match job {
                    Some(job) => {
                        // SAFETY: `child` is alive and owns this process handle.
                        let process = unsafe { BorrowedHandle::borrow_raw(child.as_raw_handle()) };
                        match job.adopt(process) {
                            Ok(adopted) => adopted.then_some(job),
                            Err(e) => {
                                let _ = child.kill();
                                let _ = child.wait();
                                return Err(format!(
                                    "PowerShell parser worker could not join job: {e}"
                                ));
                            }
                        }
                    }
                    None => None,
                }
            };

            let stdin = child
                .stdin
                .take()
                .ok_or_else(|| "PowerShell parser worker stdin unavailable".to_string())?;
            let stdout = child
                .stdout
                .take()
                .ok_or_else(|| "PowerShell parser worker stdout unavailable".to_string())?;

            Ok(Self {
                child,
                stdin,
                stdout: BufReader::new(stdout),
                _job: job,
            })
        }

        fn query(&mut self, encoded_script: &str) -> Result<usize, String> {
            writeln!(self.stdin, "{encoded_script}")
                .and_then(|()| self.stdin.flush())
                .map_err(|e| format!("Failed writing to PowerShell parser worker: {e}"))?;

            let mut line = String::new();
            let read = self
                .stdout
                .read_line(&mut line)
                .map_err(|e| format!("Failed reading from PowerShell parser worker: {e}"))?;
            if read == 0 {
                return Err("PowerShell parser worker closed stdout unexpectedly".to_string());
            }
            line.trim()
                .parse::<usize>()
                .map_err(|e| format!("Unexpected PowerShell parser count {line:?}: {e}"))
        }
    }

    impl Drop for Worker {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    static WORKER: OnceLock<Mutex<Option<Worker>>> = OnceLock::new();

    pub(super) fn parse_errors(encoded_script: &str) -> usize {
        let slot = WORKER.get_or_init(|| Mutex::new(None));
        let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
        for attempt in 0..2 {
            if guard.is_none() {
                *guard = Some(Worker::spawn().expect("PowerShell parser worker starts"));
            }
            match guard.as_mut().unwrap().query(encoded_script) {
                Ok(count) => return count,
                Err(err) if attempt == 0 => {
                    // Respawn once if the worker died mid-suite.
                    *guard = None;
                    let _ = err;
                }
                Err(err) => panic!("{err}"),
            }
        }
        unreachable!()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

    struct Scripted {
        answers: Mutex<Vec<Result<CmdOutput, OpError>>>,
        calls: Mutex<usize>,
    }
    #[async_trait::async_trait]
    impl CommandRunner for Scripted {
        async fn run(&self, _: &str, _: &[&str], _: Duration) -> Result<CmdOutput, OpError> {
            *self.calls.lock().unwrap() += 1;
            self.answers.lock().unwrap().remove(0)
        }
        async fn run_streaming(
            &self,
            p: &str,
            a: &[&str],
            _: Option<Sender<String>>,
            t: Duration,
        ) -> Result<CmdOutput, OpError> {
            self.run(p, a, t).await
        }
    }

    #[test]
    fn env_scrub_allowlist_and_curation() {
        for (n, want) in [
            ("COR_ENABLE_PROFILING", true),
            ("CORECLR_PROFILER_PATH_64", true),
            ("DOTNET_STARTUP_HOOKS", true),
            ("Slint_Backend", true),
            ("SystemRoot", false),
            ("PATH", false),
        ] {
            assert_eq!(is_scrubbed_env_var(n), want, "{n}");
        }
        for (n, want) in [
            ("OS", true),
            ("COMPUTERNAME", true),
            ("SystemRoot", false),
            ("PATH", false),
            ("PATHEXT", false),
            ("TEMP", false),
            ("PSModulePath", false),
            ("COR_ENABLE_PROFILING", false),
            ("CUSTOM_VAR", false),
        ] {
            assert_eq!(is_allowlisted_child_env_var(n), want, "{n}");
        }
        let inh: Vec<_> = [
            ("systemroot", r"C:\Evil"),
            ("path", r"C:\Evil\bin"),
            ("pathext", ".VBS"),
            ("TEMP", r"\\evil\s"),
            ("PSModulePath", r"C:\EvilM"),
            ("COR_ENABLE_PROFILING", "1"),
            ("SECRET", "x"),
            ("os", "Windows_NT"),
        ]
        .into_iter()
        .map(|(k, v)| (OsString::from(k), OsString::from(v)))
        .collect();
        let ctx = SystemEnvContext {
            windows_root: Some(r"C:\Windows".into()),
            system_dir: Some(r"C:\Windows\System32".into()),
            program_data: Some(r"C:\ProgramData".into()),
            program_files: Some(r"C:\Program Files".into()),
            program_files_x86: None,
            program_w6432: None,
            common_program_files: None,
            common_program_files_x86: None,
            common_program_w6432: None,
            public_dir: None,
            user_profile: Some(r"C:\Users\A".into()),
            local_app_data: None,
            roaming_app_data: None,
            temp_dir: Some(r"C:\ProgramData\WinMedic\tmp".into()),
            ps_module_path: Some(r"C:\Windows\System32\WindowsPowerShell\v1.0\Modules\".into()),
        };
        let vars = build_curated_env(&inh, &ctx);
        let get = |k: &str| {
            vars.iter()
                .find(|(n, _)| n.to_string_lossy().eq_ignore_ascii_case(k))
                .map(|(_, v)| v.to_string_lossy().into_owned())
        };
        assert_eq!(get("SystemRoot").as_deref(), Some(r"C:\Windows"));
        assert_eq!(get("PATHEXT").as_deref(), Some(DEFAULT_PATHEXT));
        assert_eq!(get("TEMP").as_deref(), Some(r"C:\ProgramData\WinMedic\tmp"));
        assert_eq!(get("OS").as_deref(), Some("Windows_NT"));
        assert_eq!(get("COR_ENABLE_PROFILING"), None);
        assert_eq!(get("SECRET"), None);
        assert_eq!(get("ProgramFiles(x86)"), None);
    }

    #[tokio::test]
    async fn ps_json_mock_retry_and_parse_check() {
        #[derive(Debug, PartialEq, Eq, serde::Deserialize)]
        struct Item {
            name: String,
        }
        let t = Duration::from_secs(1);
        for (out, want) in [
            (r#"{"name":"a"}"#, Some(vec![Item { name: "a".into() }])),
            ("  ", Some(vec![])),
            ("\u{feff}null", Some(vec![])),
            ("bad", None),
        ] {
            let m = MockCommandRunner::new();
            m.add_response("Get-Item", CmdOutput::ok(out));
            let r: Arc<dyn CommandRunner> = Arc::new(m);
            assert_eq!(r.ps_json::<Vec<Item>>("Get-Item", t).await.ok(), want);
        }
        assert_eq!(
            powershell_parse_errors(&ps_json_script("Get-Date")).await,
            0
        );
        assert!(powershell_parse_errors("foreach ($x in @(1) { $x").await > 0);
        for (out, want_detail, want_line) in [
            (
                CmdOutput::with_output(1, " out ", " err \nsecond "),
                "err \nsecond",
                "err",
            ),
            (
                CmdOutput::with_output(1, "  out1 \r\nout2 ", "   "),
                "out1 \r\nout2",
                "out1",
            ),
            (CmdOutput::with_output(1, "", ""), "", ""),
        ] {
            assert_eq!(out.error_detail(), want_detail);
            assert_eq!(out.error_line(), want_line);
        }
        // Stdout-only failure detail must not be swallowed by `ps_json`.
        let m_err = MockCommandRunner::new();
        m_err.add_response(
            "Fail-Item",
            CmdOutput::with_output(1, "stdout boom\nmore", ""),
        );
        let r_err: Arc<dyn CommandRunner> = Arc::new(m_err);
        let err = r_err
            .ps_json::<Vec<Item>>("Fail-Item", t)
            .await
            .unwrap_err();
        assert!(err.contains("stdout boom"), "{err}");

        #[derive(Debug, PartialEq, Eq, serde::Deserialize)]
        struct Boxed {
            #[serde(default, deserialize_with = "ps_vec_or_one")]
            items: Vec<Item>,
        }
        for (raw, want) in [
            (
                r#"{"items":{"name":"one"}}"#,
                vec![Item { name: "one".into() }],
            ),
            (
                r#"{"items":[{"name":"a"},{"name":"b"}]}"#,
                vec![Item { name: "a".into() }, Item { name: "b".into() }],
            ),
            (r#"{"items":null}"#, vec![]),
            (r#"{}"#, vec![]),
        ] {
            assert_eq!(parse_ps_json::<Boxed>(raw).unwrap().items, want);
        }

        let qt = Duration::from_secs(20);
        let s = Scripted {
            answers: Mutex::new(vec![Err(timed_out("ps", qt)), Ok(CmdOutput::ok("ok"))]),
            calls: Mutex::new(0),
        };
        assert_eq!(s.query_powershell("q", qt).await.unwrap().stdout, "ok");
        assert_eq!(*s.calls.lock().unwrap(), 2);
        let n = Scripted {
            answers: Mutex::new(vec![Err("denied".into())]),
            calls: Mutex::new(0),
        };
        assert!(n.query_powershell("q", qt).await.is_err() && *n.calls.lock().unwrap() == 1);
        assert!(timed_out("x", qt).is_timeout() && is_timeout(timed_out("x", qt).as_str()));
        assert!(!is_timeout("denied"));
    }

    #[tokio::test]
    async fn ps_quoting_errors_and_sfc_forwarding() {
        for q in ['\'', '\u{2018}', '\u{2019}', '\u{201A}', '\u{201B}'] {
            let v = format!("a{q}b");
            let quoted = ps_single_quoted(&v);
            assert!(quoted.starts_with('\'') && quoted.contains(&format!("{q}{q}")));
        }
        let val = "Bob's \u{2018}B\u{2019} $(Get-Date) `n";
        let ps = format!("[Console]::Out.Write({})", ps_single_quoted(val));
        assert_eq!(
            run_powershell(&ps, Duration::from_secs(60))
                .await
                .unwrap()
                .stdout,
            val
        );
        assert!(!describe_os_error(5).unwrap().likely_causes.is_empty());
        assert_eq!(describe_os_error(0), None);
        let spawn_err = describe_spawn_failure("x.exe", &std::io::Error::from_raw_os_error(5));
        assert_eq!(spawn_err.kind, crate::utils::error::ErrorKind::AccessDenied);
        assert!(spawn_err.as_str().contains("ACCESS_DENIED"));

        let cap: &[u8] =
            include_bytes!("../../tests/fixtures/console/sfc_verifyonly_progress_de.bin");
        let (mut fwd, lines) = (Vec::new(), Mutex::new(Vec::new()));
        forward_lines(cap, CodePage::Oem, |l| fwd.push(l), "", &lines);
        assert!(
            fwd.iter()
                .position(|l| l == "Überprüfung 100 % abgeschlossen.")
                .unwrap()
                >= 3
        );
        assert_eq!(
            lines
                .into_inner()
                .unwrap()
                .iter()
                .filter(|l| l.contains('%'))
                .count(),
            1
        );

        let sys32 = system_dir().unwrap();
        assert_eq!(system_program("reg").unwrap(), sys32.join("reg.exe"));
        assert_eq!(
            system_program("explorer.exe").unwrap(),
            windows_dir().unwrap().join("explorer.exe")
        );
        let p = system_program("powershell").unwrap();
        assert!(p.is_file() && powershell_module_path(&p).is_some());
        assert_eq!(
            powershell_module_path(&system_program("cmd.exe").unwrap()),
            None
        );
    }

    #[tokio::test]
    async fn streaming_timeout_drain_and_slot_ordering() {
        let res = run_cmd_streaming(
            "ping.exe",
            &["-n", "30", "127.0.0.1"],
            None,
            Duration::from_secs(1),
        )
        .await;
        assert!(res.is_err_and(|e| e.is_timeout()));
        let slots = tokio::sync::Semaphore::new(4);
        let run = slots.acquire().await.unwrap();
        let heavy = after_every_slot(&slots, 4);
        tokio::pin!(heavy);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut heavy)
                .await
                .is_err()
        );
        assert!(slots.try_acquire().is_err());
        drop(run);
        tokio::time::timeout(Duration::from_secs(5), heavy)
            .await
            .unwrap();
        assert_eq!(slots.available_permits(), 4);
    }

    #[test]
    fn drained_log_tx_closes_and_bounded_shutdown_exits() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(32);
        let out = rt.block_on(async {
            let out = run_cmd_streaming_with_drain_limit(
                "cmd.exe",
                &["/c", "echo verdict& start /b ping -n 4 127.0.0.1 >nul"],
                Some(tx),
                Duration::from_secs(30),
                Duration::from_millis(250),
            )
            .await
            .unwrap();
            assert!(
                tokio::time::timeout(Duration::from_secs(1), async {
                    while rx.recv().await.is_some() {}
                })
                .await
                .is_ok()
            );
            out
        });
        rt.shutdown_background();
        assert_eq!(out.stdout.trim(), "verdict");

        let (rtx, rrx) = std::sync::mpsc::channel::<()>();
        let val = block_on_bounded_shutdown(
            async move {
                let _s = tokio::task::spawn_blocking(move || {
                    let _ = rrx.recv();
                });
                42u8
            },
            Duration::from_millis(100),
        )
        .unwrap();
        let _ = rtx.send(());
        assert_eq!(val, 42);
    }

    fn open_process(pid: u32) -> OwnedHandle {
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
        };
        let h = unsafe { OpenProcess(PROCESS_SYNCHRONIZE | PROCESS_TERMINATE, 0, pid) };
        assert!(!h.is_null());
        unsafe { OwnedHandle::from_raw_handle(h) }
    }
    const PING_REPORT: &str = "WINMEDIC_PING_REPORT";

    #[test]
    fn a_command_ends_with_the_process_that_started_it() {
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
        use windows_sys::Win32::System::Threading::{TerminateProcess, WaitForSingleObject};
        let report = std::env::temp_dir().join(format!("winmedic_ping_{}.txt", std::process::id()));
        let _ = std::fs::remove_file(&report);
        let (_, m) = module_path!().split_once("::").unwrap();
        let mut w = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                &format!("{m}::starts_a_ping_and_waits"),
                "--ignored",
                "--test-threads=1",
                "-q",
            ])
            .env(PING_REPORT, &report)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(0x0800_0000)
            .spawn()
            .unwrap();
        let asked = std::time::Instant::now();
        let pid = loop {
            if let Some(p) = std::fs::read_to_string(&report)
                .ok()
                .and_then(|s| s.trim().parse().ok())
            {
                break p;
            }
            assert!(asked.elapsed() < Duration::from_secs(60));
            std::thread::sleep(Duration::from_millis(50));
        };
        let _ = std::fs::remove_file(&report);
        let ping = open_process(pid);
        w.kill().unwrap();
        let _ = w.wait();
        let ended = unsafe { WaitForSingleObject(ping.as_raw_handle(), 10_000) == WAIT_OBJECT_0 };
        if !ended {
            unsafe { TerminateProcess(ping.as_raw_handle(), 1) };
        }
        assert!(ended, "ping outlived parent");
    }

    #[test]
    #[ignore = "started by a_command_ends_with_the_process_that_started_it"]
    fn starts_a_ping_and_waits() {
        let Some(r) = std::env::var_os(PING_REPORT).map(PathBuf::from) else {
            return;
        };
        let rt = tokio::runtime::Runtime::new().unwrap();
        let _e = rt.enter();
        let s = start("ping.exe", &["-n", "60", "127.0.0.1"]).unwrap();
        let t = r.with_extension("tmp");
        std::fs::write(&t, s.child.id().unwrap().to_string()).unwrap();
        std::fs::rename(&t, &r).unwrap();
        std::thread::sleep(Duration::from_secs(60));
    }

    #[cfg(windows)]
    #[test]
    fn zone_a_temp_dir_validation_and_pipe_mode() {
        use std::os::windows::process::CommandExt;
        let base = crate::utils::test_tmp::TempDir::new("cmd_temp_guards");
        let (local, user, sys, victim) = (
            base.create_dir("l"),
            base.create_dir("u"),
            base.create_dir("s"),
            base.create_dir("v"),
        );
        let junc = base.join("j");
        assert!(
            std::process::Command::new(system_program("cmd.exe").unwrap())
                .args(["/d", "/c", "mklink", "/J"])
                .arg(&junc)
                .arg(&victim)
                .creation_flags(0x0800_0000)
                .status()
                .unwrap()
                .success()
        );
        let el = crate::utils::acl::plain(&std::fs::canonicalize(&local).unwrap());
        for (tv, tmpv) in [
            (r"\\evil\s", r"C:\Windows\System32"),
            (junc.to_str().unwrap(), r"C:\Program Files"),
        ] {
            let inh = vec![
                (OsString::from("TEMP"), OsString::from(tv)),
                (OsString::from("TMP"), OsString::from(tmpv)),
            ];
            assert_eq!(
                safe_fallback_temp_dir_with(
                    &inh,
                    Some(&local),
                    None,
                    crate::utils::known_folders::validate_temp_dir
                ),
                Some(el.clone())
            );
        }
        let _ = user;
        let sb = base.join("sb");
        let r1 = resolve_child_temp_dir_at(
            Some(&sb),
            Some(&sys),
            Some(local.clone()),
            ChildTempPolicy::Standard,
            true,
            false,
        )
        .unwrap();
        assert!(
            crate::utils::acl::same_final_path(&sb.join("tmp"), &r1.path)
                && std::fs::rename(sb.join("tmp"), sb.join("m")).is_err()
        );
        drop(r1);
        let r2 = resolve_child_temp_dir_at(
            Some(&junc),
            Some(&sys),
            Some(local.clone()),
            ChildTempPolicy::Standard,
            true,
            false,
        )
        .unwrap();
        assert!(crate::utils::acl::same_final_path(&sys, &r2.path) && !victim.join("tmp").exists());
        drop(r2);
        let r3 = resolve_child_temp_dir_at(
            Some(&base.create_dir("ur")),
            Some(&sys),
            Some(local.clone()),
            ChildTempPolicy::Standard,
            true,
            true,
        )
        .unwrap();
        assert!(r3.path == local && r3.pinned.is_none());
        let _ = std::fs::remove_dir(&junc);

        #[link(name = "ntdll", kind = "raw-dylib")]
        unsafe extern "system" {
            fn NtQueryInformationFile(
                f: *mut std::ffi::c_void,
                ios: *mut [usize; 2],
                info: *mut std::ffi::c_void,
                len: u32,
                class: i32,
            ) -> i32;
        }
        let (reader, _w) = output_pipe().unwrap();
        let (mut ios, mut mode) = ([0usize; 2], 0u32);
        let st = unsafe {
            NtQueryInformationFile(
                reader.as_raw_handle().cast(),
                &mut ios,
                (&raw mut mode).cast(),
                4,
                16,
            )
        };
        assert!(st >= 0 && (mode & 0x30) != 0);
    }
}
