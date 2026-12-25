use crate::utils::decode::{CodePage, LineDecoder, decode_output_in};
use crate::utils::job::Job;
use crate::utils::pnp::PnpDevice;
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
}

/// Abstract runner for executing system commands, enabling deterministic unit testing
/// of diagnostic detection and repair parsing logic without real system execution.
#[async_trait::async_trait]
pub trait CommandRunner: Send + Sync {
    async fn run(
        &self,
        program: &str,
        args: &[&str],
        timeout_duration: Duration,
    ) -> Result<CmdOutput, String>;

    async fn run_streaming(
        &self,
        program: &str,
        args: &[&str],
        log_tx: Option<Sender<String>>,
        timeout_duration: Duration,
    ) -> Result<CmdOutput, String>;

    async fn run_powershell(
        &self,
        command_str: &str,
        timeout_duration: Duration,
    ) -> Result<CmdOutput, String> {
        let script = powershell_script(command_str);
        self.run(
            "powershell",
            &["-NoProfile", "-NonInteractive", "-Command", &script],
            timeout_duration,
        )
        .await
    }

    /// Every device connected now, with the problem code Device Manager
    /// shows. Only the real runner asks Windows; any other knows no devices
    /// unless a test gives it some.
    async fn connected_devices(&self) -> Result<Vec<PnpDevice>, String> {
        Ok(Vec::new())
    }

    /// Waits until the PowerShell calls asked for so far have finished, for a
    /// command that keeps the disk busy for minutes.
    ///
    /// Started next to them, `DISM /AnalyzeComponentStore` made other
    /// modules' PowerShell calls time out twice over on CI runners: it reads
    /// the component store in small pieces, and the disk's latency went from
    /// 3 ms to 52 ms on average while CPU stayed at a few percent. Only the
    /// real runner waits.
    async fn after_pending_powershell(&self) {}

    /// [`Self::run_powershell`] for a script that only reads: a timeout is
    /// retried once.
    ///
    /// At scan start every module asks WMI something at the same moment, and
    /// on a busy machine (seen on CI runners) the first query of a module
    /// sometimes stalls past its timeout while the same query answers at
    /// once a little later. A second timeout is reported as before.
    async fn query_powershell(
        &self,
        command_str: &str,
        timeout_duration: Duration,
    ) -> Result<CmdOutput, String> {
        match self.run_powershell(command_str, timeout_duration).await {
            Err(err) if is_timeout(&err) => self
                .run_powershell(command_str, timeout_duration)
                .await
                .map_err(|again| format!("{again} (on the second attempt too)")),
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

/// The error [`run_cmd`] and [`run_cmd_streaming`] return when a command did
/// not finish in time.
pub(crate) fn timed_out(program: &str, timeout_duration: Duration) -> String {
    format!("Command '{program}' timed out after {timeout_duration:?}")
}

/// Whether an error from a [`CommandRunner`] is a timeout.
pub fn is_timeout(err: &str) -> bool {
    err.starts_with("Command '") && err.contains("' timed out after ")
}

/// How many PowerShell processes the real runner starts at once.
///
/// Every module of a scan starts at the same time, and most ask PowerShell
/// and WMI something first: a dozen processes loading CIM together. Capping
/// them costs a couple of seconds on a fast PC and keeps WMI from being
/// swamped on a slow one. Waiting for a slot does not count against a
/// command's timeout.
const POWERSHELL_SLOTS: usize = 4;

fn powershell_slots() -> &'static tokio::sync::Semaphore {
    static SLOTS: std::sync::OnceLock<tokio::sync::Semaphore> = std::sync::OnceLock::new();
    SLOTS.get_or_init(|| tokio::sync::Semaphore::new(POWERSHELL_SLOTS))
}

/// Waits until all `count` slots are free at once. The semaphore is fair: this
/// queues behind the calls that asked before it, and the ones that ask later
/// wait only for the moment it holds every slot.
async fn after_every_slot(slots: &tokio::sync::Semaphore, count: usize) {
    let _ = slots.acquire_many(count as u32).await;
}

/// Prefix a script with the switch that makes PowerShell write UTF-8.
///
/// Left alone, PowerShell writes into a pipe in the OEM code page, which cannot
/// hold every character a device name, a path or a task description may carry.
/// UTF-8 can, and [`crate::utils::decode`] takes UTF-8 as it is. No byte order
/// mark: the output would otherwise start with one.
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
            out.stderr.lines().next().unwrap_or("").trim()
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
    ) -> Result<CmdOutput, String> {
        run_cmd(program, args, timeout_duration).await
    }

    async fn run_streaming(
        &self,
        program: &str,
        args: &[&str],
        log_tx: Option<Sender<String>>,
        timeout_duration: Duration,
    ) -> Result<CmdOutput, String> {
        run_cmd_streaming(program, args, log_tx, timeout_duration).await
    }

    async fn run_powershell(
        &self,
        command_str: &str,
        timeout_duration: Duration,
    ) -> Result<CmdOutput, String> {
        let _slot = powershell_slots()
            .acquire()
            .await
            .map_err(|e| format!("PowerShell could not be started: {e}"))?;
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

/// What a process-creation error code means, in the terms the log needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OsErrorDescription {
    /// The Windows symbolic name, e.g. `ACCESS_DENIED`.
    pub name: &'static str,
    /// What the code says about the attempt itself.
    pub meaning: &'static str,
    /// The explanations worth checking first, most likely one first.
    pub likely_causes: &'static [&'static str],
}

/// Explain a Windows error code returned while starting a process.
///
/// `CreateProcess` failing is categorically different from the tool running and
/// reporting a problem: nothing executed, so no exit code and no output exist to
/// look at. Without this the log shows only a number, and "os error 5" reads as
/// "chkdsk said access denied" when it actually means "chkdsk never started".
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

/// Render a spawn failure with the explanation attached.
///
/// Keeps Rust's own message intact — including the `(os error N)` suffix that
/// [`crate::utils::debug_log::extract_os_error_code`] reads back out — and adds
/// what that number means for the repair the user just watched fail.
fn describe_spawn_failure(program: &str, err: &std::io::Error) -> String {
    let base = format!("Failed to spawn command '{}': {}", program, err);
    match err.raw_os_error().and_then(describe_os_error) {
        Some(desc) => format!("{} [{}: {}]", base, desc.name, desc.meaning),
        None => base,
    }
}

/// The full path of a Windows tool WinMedic starts by name, such as
/// `reg.exe`, `powershell` or `explorer.exe`. A name with a folder in it is
/// taken as it is.
///
/// Given a bare name, Rust looks in the folder of the running executable
/// before System32, and winmedic.exe usually sits in Downloads or in WinGet's
/// package folder under %LOCALAPPDATA%, both writable without Administrator
/// rights: a `reg.exe` put next to it would run in the elevated WinMedic
/// process. So every tool is started from the Windows folders, as Windows
/// reports them, never as the environment (`%SystemRoot%`, `PATH`) says.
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

/// System32, from `GetSystemDirectoryW`.
pub(crate) fn system_dir() -> Option<&'static Path> {
    static DIR: std::sync::OnceLock<Option<PathBuf>> = std::sync::OnceLock::new();
    #[cfg(windows)]
    let dir = DIR.get_or_init(|| {
        windows_folder(windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW)
    });
    #[cfg(not(windows))]
    let dir = DIR.get_or_init(|| None);
    dir.as_deref()
}

/// The Windows folder, from `GetSystemWindowsDirectoryW`, which unlike
/// `GetWindowsDirectoryW` is the shared one on a terminal server too.
pub(crate) fn windows_dir() -> Option<&'static Path> {
    static DIR: std::sync::OnceLock<Option<PathBuf>> = std::sync::OnceLock::new();
    #[cfg(windows)]
    let dir = DIR.get_or_init(|| {
        windows_folder(windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW)
    });
    #[cfg(not(windows))]
    let dir = DIR.get_or_init(|| None);
    dir.as_deref()
}

/// The `PSModulePath` for a Windows PowerShell started from `program`; `None`
/// for any other program.
///
/// Left with the one it inherits, or with none, PowerShell searches
/// `<Documents>\WindowsPowerShell\Modules` first and loads the first module
/// there that exports a command the script calls: a `Get-NetAdapter` put
/// there by any program of the user would run in the elevated WinMedic.
/// `-NoProfile` does not turn that off. Given its own folder under System32
/// alone, PowerShell adds the one under Program Files by itself and leaves
/// the user's out (seen on Windows 11 with Windows PowerShell 5.1).
///
/// The separator at the end is deliberate. PowerShell puts the user's folder
/// in front of a value that equals the machine's own `PSModulePath`, which is
/// never spelled like this.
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

/// Beginnings of the environment variables WinMedic removes from its own
/// process at startup, in upper case.
///
/// `SLINT_` and `WGPU_` steer its window. The others steer the .NET runtime,
/// which Windows PowerShell runs on: with `COR_ENABLE_PROFILING=1` and
/// `COR_PROFILER_PATH` it loads any DLL into the process it starts in. Each
/// user can set those for their own account without Administrator rights, and
/// the elevated WinMedic would hand them on to an elevated PowerShell.
const SCRUBBED_ENV_PREFIXES: &[&str] =
    &["SLINT_", "WGPU_", "COR_", "CORECLR_", "COMPLUS_", "DOTNET_"];

/// Whether WinMedic drops the inherited environment variable `name` at
/// startup. Windows ignores the case of these names, so this does too.
pub fn is_scrubbed_env_var(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    SCRUBBED_ENV_PREFIXES
        .iter()
        .any(|prefix| upper.starts_with(prefix))
}

/// Inherited environment variable names allowed through to child processes.
///
/// Only non-path host/processor/session identity variables are inherited from
/// the parent process. Every filesystem path and execution-search variable
/// (`SystemRoot`, `WINDIR`, `SystemDrive`, `ComSpec`, `PATH`, `PATHEXT`,
/// `ProgramData`, `ALLUSERSPROFILE`, `ProgramFiles*`, `CommonProgramFiles*`,
/// `PUBLIC`, `DriverData`, `USERPROFILE`, `HOMEDRIVE`, `HOMEPATH`,
/// `LOCALAPPDATA`, `APPDATA`, `TEMP`, `TMP`, `PSModulePath`) is derived from
/// Win32 APIs or pinned rather than trusting the caller environment.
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

/// Pinned `PATHEXT` for curated child processes so a caller cannot inject
/// scripting extensions (such as `.VBS`, `.JS`, or custom handlers).
const DEFAULT_PATHEXT: &str = ".COM;.EXE;.BAT;.CMD";

/// Whether `name` is on the allowlist of directly inherited environment
/// variables for curated child processes (matched ASCII case-insensitively as
/// Windows does).
pub fn is_allowlisted_child_env_var(name: &str) -> bool {
    ALLOWED_INHERITED_ENV_VARS
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(name))
}

/// Policy controlling how a child process's `TEMP` and `TMP` directory is
/// resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChildTempPolicy {
    /// Normal elevated operations: prefer (creating if needed) the verified
    /// admin-only `%ProgramData%\WinMedic\tmp`, falling back to existing
    /// verified admin-only `%SystemRoot%\SystemTemp` and then to inherited
    /// `TEMP`/`TMP` when unelevated, in tests, or when admin-only directories
    /// are unavailable.
    Standard,
    #[cfg(test)]
    NoCreateAppTmp,
}

/// Curated environment block for a spawned child process, optionally holding a
/// pinned handle to the verified admin-only `TEMP`/`TMP` directory so it
/// cannot be renamed or junction-swapped while the child starts or runs.
#[derive(Debug)]
pub(crate) struct ChildEnv {
    vars: Vec<(OsString, OsString)>,
    pinned_tmp: Option<crate::utils::acl::PinnedDir>,
}

impl ChildEnv {
    /// Clear the inherited environment of `cmd` and install only the curated
    /// variables.
    #[cfg(test)]
    pub(crate) fn apply_std(&self, cmd: &mut std::process::Command) {
        cmd.env_clear();
        for (key, value) in &self.vars {
            cmd.env(key, value);
        }
    }

    /// Clear the inherited environment of `cmd` and install only the curated
    /// variables.
    pub(crate) fn apply_tokio(&self, cmd: &mut TokioCommand) {
        cmd.env_clear();
        for (key, value) in &self.vars {
            cmd.env(key, value);
        }
    }

    /// Extract the pinned `TEMP`/`TMP` directory handle so callers can keep it
    /// alive for the lifetime of the child process.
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
    #[cfg(windows)]
    {
        crate::utils::admin::is_admin()
    }
    #[cfg(not(windows))]
    {
        false
    }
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

/// Pure assembly of a curated child-process environment from `inherited`
/// variables and Win32-derived [`SystemEnvContext`] values.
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

    if let Some(win) = &ctx.windows_root {
        set_env_var(&mut vars, "SystemRoot", win.as_os_str().to_os_string());
        set_env_var(&mut vars, "WINDIR", win.as_os_str().to_os_string());
        if let Some(drive) = drive_prefix(win) {
            set_env_var(&mut vars, "SystemDrive", OsString::from(drive));
        }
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
    // Always pin PATHEXT rather than inheriting caller-controlled extensions.
    set_env_var(&mut vars, "PATHEXT", OsString::from(DEFAULT_PATHEXT));
    if let Some(pd) = &ctx.program_data {
        set_env_var(&mut vars, "ProgramData", pd.as_os_str().to_os_string());
        set_env_var(&mut vars, "ALLUSERSPROFILE", pd.as_os_str().to_os_string());
    }
    if let Some(pf) = &ctx.program_files {
        set_env_var(&mut vars, "ProgramFiles", pf.as_os_str().to_os_string());
    }
    if let Some(pf86) = &ctx.program_files_x86 {
        set_env_var(
            &mut vars,
            "ProgramFiles(x86)",
            pf86.as_os_str().to_os_string(),
        );
    }
    if let Some(pw64) = &ctx.program_w6432 {
        set_env_var(&mut vars, "ProgramW6432", pw64.as_os_str().to_os_string());
    }
    if let Some(cpf) = &ctx.common_program_files {
        set_env_var(
            &mut vars,
            "CommonProgramFiles",
            cpf.as_os_str().to_os_string(),
        );
    }
    if let Some(cpf86) = &ctx.common_program_files_x86 {
        set_env_var(
            &mut vars,
            "CommonProgramFiles(x86)",
            cpf86.as_os_str().to_os_string(),
        );
    }
    if let Some(cpw64) = &ctx.common_program_w6432 {
        set_env_var(
            &mut vars,
            "CommonProgramW6432",
            cpw64.as_os_str().to_os_string(),
        );
    }
    if let Some(public) = &ctx.public_dir {
        set_env_var(&mut vars, "PUBLIC", public.as_os_str().to_os_string());
    }
    if let Some(profile) = &ctx.user_profile {
        set_env_var(&mut vars, "USERPROFILE", profile.as_os_str().to_os_string());
        if let Some((home_drive, home_path)) = split_home_drive_path(profile) {
            set_env_var(&mut vars, "HOMEDRIVE", OsString::from(home_drive));
            set_env_var(&mut vars, "HOMEPATH", OsString::from(home_path));
        }
    }
    if let Some(local) = &ctx.local_app_data {
        set_env_var(&mut vars, "LOCALAPPDATA", local.as_os_str().to_os_string());
    }
    if let Some(roaming) = &ctx.roaming_app_data {
        set_env_var(&mut vars, "APPDATA", roaming.as_os_str().to_os_string());
    }
    if let Some(temp) = &ctx.temp_dir {
        set_env_var(&mut vars, "TEMP", temp.as_os_str().to_os_string());
        set_env_var(&mut vars, "TMP", temp.as_os_str().to_os_string());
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
    #[cfg(not(windows))]
    let (
        program_files,
        program_files_x86,
        program_w6432,
        common_program_files,
        common_program_files_x86,
        common_program_w6432,
        public_dir,
    ) = (None, None, None, None, None, None, None);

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

/// Build the curated environment for spawning `program` under `policy`.
///
/// Clears all unallowlisted inherited variables, derives all system/program/
/// user directory variables from Win32 APIs, pins `PATHEXT` and `PSModulePath`
/// (for `powershell.exe` only), and routes `TEMP`/`TMP` to the verified
/// admin-only `%ProgramData%\WinMedic\tmp` (or `%SystemRoot%\SystemTemp`
/// fallback) when running elevated outside tests.
pub(crate) fn curated_child_env(program: &Path, policy: ChildTempPolicy) -> ChildEnv {
    let inherited: Vec<(OsString, OsString)> = std::env::vars_os().collect();

    // Unit tests run directly on the maintainer's desktop and MUST NEVER touch
    // real `%ProgramData%\WinMedic` or `%SystemRoot%\SystemTemp`. Production
    // runs only use the admin-only temp directory when actually elevated.
    let elevated = !cfg!(test) && is_process_elevated();
    let app_root = elevated.then(crate::utils::known_folders::app_data_dir);
    let system_temp = elevated.then(|| windows_root().join("SystemTemp"));
    let fallback_temp = safe_fallback_temp_dir(&inherited);
    let resolved_tmp = resolve_child_temp_dir_at(
        app_root.as_deref(),
        system_temp.as_deref(),
        fallback_temp,
        policy,
        elevated,
        true,
    );
    let (temp_dir, pinned_tmp) = match resolved_tmp {
        Some(resolved) => (Some(resolved.path), resolved.pinned),
        None => (None, None),
    };

    let ctx = live_system_env_context(program, temp_dir);
    let vars = build_curated_env(&inherited, &ctx);
    ChildEnv { vars, pinned_tmp }
}

/// The Windows folder as Windows reports it, for every path WinMedic deletes,
/// renames or writes under. `%SystemRoot%` is only what the environment calls
/// it, and a program of the user can set that for the elevated WinMedic.
pub fn windows_root() -> PathBuf {
    windows_dir().map_or_else(|| PathBuf::from(r"C:\Windows"), Path::to_path_buf)
}

/// Ask one of the `Get...DirectoryW` functions for its folder. They return
/// the length without the terminating null, or the size needed with it when
/// the buffer was too small, or 0 on failure.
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

/// How long the output readers get to finish once the process has exited.
///
/// They end when the pipes close, and a process the command started can hold
/// them open after the command itself has ended: waiting for the readers
/// without a limit then waited for that process, however long it ran. The
/// command's own output is in the pipe by the time it exits, so reading the
/// rest takes milliseconds; whatever arrived by the limit is kept.
const PIPE_DRAIN_LIMIT: Duration = Duration::from_secs(10);

/// Run `fut` on a fresh Tokio runtime and shut the runtime down with a bounded
/// grace period instead of blocking indefinitely in `Runtime::drop`.
///
/// Headless invocations (`--scan`, `--auto-fix`, `--offline`) can
/// leave `spawn_blocking` threads running past exit — for example a cancelled
/// directory walk after `Ctrl+C` or a pipe-reader thread left behind after
/// `PIPE_DRAIN_LIMIT`. Shutting down with a short grace period mirrors
/// `run_gui`'s non-blocking shutdown so the CLI never hangs on exit.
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

/// Wait up to `limit` ([`PIPE_DRAIN_LIMIT`]) for both readers. A reader that
/// is still reading then goes on in the background until its pipe closes;
/// the caller takes what it has collected so far.
async fn drain_readers<T>(
    stdout: tokio::task::JoinHandle<T>,
    stderr: tokio::task::JoinHandle<T>,
    limit: Duration,
) {
    let (stop_stdout, stop_stderr) = (stdout.abort_handle(), stderr.abort_handle());
    let both = async {
        let _ = tokio::join!(stdout, stderr);
    };
    if timeout(limit, both).await.is_err() {
        stop_stdout.abort();
        stop_stderr.abort();
    }
}

/// A pipe for one of a command's outputs: the end this process reads, and the
/// end for the command to write to.
///
/// Not `Stdio::piped()`. tokio reads that on Windows with blocking reads on
/// the handle the standard library opens for overlapped I/O. Such a read
/// waits for the handle to be signalled, and when that wait ends with the
/// read still pending, the standard library ends the whole process: "fatal
/// runtime error: I/O error: operation failed to complete synchronously".
/// 0.10.0 ended so in the middle of the scan, while DISM analysed the
/// component store and wrote nothing (two minidumps of 2026-10-10). Both ends
/// of a pipe from `std::io::pipe` are synchronous: a read waits in the kernel
/// until it is done, and that abort cannot be reached.
fn output_pipe() -> Result<(PipeReader, Stdio), String> {
    let (reader, writer) =
        std::io::pipe().map_err(|e| format!("The command's output could not be piped: {e}"))?;
    Ok((reader, writer.into()))
}

/// A command started by [`start`], and the ends of its output pipes.
struct Started {
    child: tokio::process::Child,
    stdout: PipeReader,
    stderr: PipeReader,
    /// The job the command runs in, `None` when Windows gave it none.
    job: Option<Job>,
    /// Pinned handle to the verified admin-only `TEMP`/`TMP` directory, held
    /// across the child's lifetime when running elevated.
    _pinned_tmp: Option<crate::utils::acl::PinnedDir>,
}

/// Start `program` without a window, its input empty and its output in two
/// pipes of [`output_pipe`], in a [`Job`] of its own with a curated
/// child-process environment.
fn start(program: &str, args: &[&str]) -> Result<Started, String> {
    let path = system_program(program)?;
    let mut cmd = TokioCommand::new(&path);
    let child_env = curated_child_env(&path, ChildTempPolicy::Standard);
    child_env.apply_tokio(&mut cmd);
    cmd.args(args);
    // No command reads its input. Inherited, a command run from the command
    // line would read the terminal.
    cmd.stdin(Stdio::null());
    let (stdout, stdout_end) = output_pipe()?;
    let (stderr, stderr_end) = output_pipe()?;
    cmd.stdout(stdout_end);
    cmd.stderr(stderr_end);
    // Dropping the future (e.g. when the user cancels a running scan) must take
    // the child process with it, otherwise a DISM or chkdsk run keeps going.
    // When WinMedic ends without dropping it, the job takes it.
    cmd.kill_on_drop(true);
    // Without one the command runs as every command did before #223.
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
    // `cmd` still holds this process's copies of the ends the command writes
    // to, and an output does not end while one of them is open: every read
    // would wait out PIPE_DRAIN_LIMIT.
    drop(cmd);
    #[cfg(windows)]
    let job = match (job, child.raw_handle()) {
        (Some(job), Some(process)) => {
            // SAFETY: the child's handle, which lives as long as `child`.
            let process = unsafe { std::os::windows::io::BorrowedHandle::borrow_raw(process) };
            match job.adopt(process) {
                Ok(adopted) => adopted.then_some(job),
                // Dropped, the suspended process is ended.
                Err(e) => return Err(format!("'{program}' was started but could not run: {e}")),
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

/// For a command that has ended by itself: what it left running, if anything,
/// runs on (the icon cache repair starts Explorer so), once its job is closed.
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
) -> Result<CmdOutput, String> {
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
        Ok(Err(e)) => Err(format!("Command execution error: {}", e)),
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
) -> Result<CmdOutput, String> {
    run_cmd_streaming_with_drain_limit(program, args, log_tx, timeout_duration, PIPE_DRAIN_LIMIT)
        .await
}

async fn run_cmd_streaming_with_drain_limit(
    program: &str,
    args: &[&str],
    log_tx: Option<Sender<String>>,
    timeout_duration: Duration,
    drain_limit: Duration,
) -> Result<CmdOutput, String> {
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
        Ok(Err(e)) => return Err(format!("Command error: {}", e)),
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
pub async fn run_powershell(command_str: &str, timeout_dur: Duration) -> Result<CmdOutput, String> {
    let script = powershell_script(command_str);
    run_cmd(
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", &script],
        timeout_dur,
    )
    .await
}

/// Quote a runtime value for embedding in a PowerShell script.
///
/// This is the **one supported way** to put a value WinMedic did not write
/// itself — a path, a service name, a device id, a restore point description,
/// anything read back from the system, a config file or the network — into a
/// script handed to [`run_powershell`]. Interpolating such a value directly
/// lets it end the surrounding string and continue as code, in a process that
/// is very often running as Administrator.
///
/// The returned string *includes* its quotes, so a caller cannot forget them:
///
/// ```
/// use winmedic::utils::cmd::ps_single_quoted;
///
/// let name = "My Service";
/// let script = format!("Get-Service -Name {}", ps_single_quoted(name));
/// assert_eq!(script, "Get-Service -Name 'My Service'");
/// ```
///
/// PowerShell performs no interpolation inside single-quoted strings, so
/// `$var`, `$(...)`, `@(...)` and backtick escapes are all inert there. That
/// leaves the single quote as the only metacharacter, and it is escaped by
/// doubling it — which is why this needs no allow-list.
///
/// PowerShell knows five single quotes, not one: besides `'` it ends a
/// single-quoted string at `‘`, `’`, `‚` and `‛` as well (see
/// [`is_ps_single_quote`]). A task called "Bob’s Backup", with the apostrophe
/// Word and most keyboards on phones type, closed the literal early. All five
/// are doubled, as PowerShell's own
/// `CodeGeneration.EscapeSingleQuotedStringContent` does.
///
/// This protects a *value*. It does not make an arbitrary script safe: command
/// names, parameter names and script structure must always be literals in the
/// source, never assembled from external input.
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

/// Whether PowerShell's tokenizer treats `c` as a single quote: the ASCII
/// apostrophe and the four typographic ones (`CharExtensions.IsSingleQuote`).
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

    /// A profiler named in the user's environment would be loaded into the
    /// elevated PowerShell; what the Windows tools need has to stay.
    #[test]
    fn variables_that_load_code_into_dotnet_are_scrubbed() {
        for (name, scrubbed) in [
            ("COR_ENABLE_PROFILING", true),
            ("COR_PROFILER", true),
            ("cor_profiler_path", true),
            ("CORECLR_PROFILER_PATH_64", true),
            ("COMPlus_Version", true),
            ("DOTNET_STARTUP_HOOKS", true),
            ("Slint_Backend", true),
            ("WGPU_BACKEND", true),
            ("SystemRoot", false),
            ("PATH", false),
            ("TEMP", false),
            ("PSModulePath", false),
            ("COMPUTERNAME", false),
            ("ComSpec", false),
        ] {
            assert_eq!(is_scrubbed_env_var(name), scrubbed, "{name}");
        }
    }

    #[tokio::test]
    async fn ps_json_handles_single_object_array_empty_and_errors() {
        #[derive(Debug, PartialEq, Eq, serde::Deserialize)]
        struct Item {
            name: String,
        }

        let t = Duration::from_secs(1);
        for (case, stdout, want_vec, want_one) in [
            (
                "single_obj",
                r#"{"name":"a"}"#,
                Some(vec![Item { name: "a".into() }]),
                Some(Item { name: "a".into() }),
            ),
            (
                "array_one",
                r#"[{"name":"a"}]"#,
                Some(vec![Item { name: "a".into() }]),
                Some(Item { name: "a".into() }),
            ),
            (
                "array_two",
                r#"[{"name":"a"},{"name":"b"}]"#,
                Some(vec![Item { name: "a".into() }, Item { name: "b".into() }]),
                None,
            ),
            ("empty", "  ", Some(vec![]), None),
            ("null", "\u{feff}null\r\n", Some(vec![]), None),
            (
                "bom_obj",
                "\u{feff}{\"name\":\"x\"}",
                Some(vec![Item { name: "x".into() }]),
                Some(Item { name: "x".into() }),
            ),
            ("invalid", "not json", None, None),
        ] {
            let m = MockCommandRunner::new();
            m.add_response("Get-Item", CmdOutput::ok(stdout));
            let dyn_r: Arc<dyn CommandRunner> = Arc::new(m.clone());
            assert_eq!(
                dyn_r.ps_json::<Vec<Item>>("Get-Item", t).await.ok(),
                want_vec,
                "vec {case}"
            );
            assert_eq!(
                dyn_r.ps_json::<Item>("Get-Item", t).await.ok(),
                want_one,
                "one {case}"
            );
        }

        let m_empty = MockCommandRunner::new();
        m_empty.add_response("Get-Item", CmdOutput::ok(""));
        let r_empty: Arc<dyn CommandRunner> = Arc::new(m_empty);
        assert_eq!(
            r_empty.ps_json::<Option<Item>>("Get-Item", t).await,
            Ok(None)
        );
        let m_fail = MockCommandRunner::new();
        m_fail.add_response("Get-Item", CmdOutput::failed(1, "boom\nline2"));
        let r_fail: Arc<dyn CommandRunner> = Arc::new(m_fail);
        assert!(r_fail.ps_json::<Vec<Item>>("Get-Item", t).await.is_err());
        assert_eq!(
            powershell_parse_errors(&ps_json_script("Get-Date")).await,
            0
        );
    }

    #[tokio::test]
    async fn the_parse_check_finds_a_broken_script() {
        for (case, script, expect_ok) in [
            ("simple", "Get-Date; '{0}' -f 1", true),
            ("empty", "", true),
            (
                "multiline_utf8",
                "$a = 'Bob\u{2019}\u{2019}s'\r\nGet-Date",
                true,
            ),
            ("broken", "foreach ($x in @(1) { $x", false),
        ] {
            let errors = powershell_parse_errors(script).await;
            assert_eq!(errors == 0, expect_ok, "case={case} errors={errors}");
        }
    }

    #[tokio::test]
    async fn test_mock_command_runner() {
        let mock = MockCommandRunner::new();
        mock.add_response(
            "dism.exe",
            CmdOutput::ok("The component store is repairable."),
        );
        mock.add_response("sfc.exe", CmdOutput::failed(1, "Corrupted files"));

        let out1 = mock
            .run(
                "dism.exe",
                &["/Online", "/Cleanup-Image", "/CheckHealth"],
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert!(out1.success);
        assert_eq!(out1.stdout, "The component store is repairable.");

        let out2 = mock
            .run("sfc.exe", &["/verifyonly"], Duration::from_secs(5))
            .await
            .unwrap();
        assert!(!out2.success);
        assert_eq!(out2.stderr, "Corrupted files");

        let executed = mock.executed();
        assert_eq!(executed.len(), 2);
        assert!(executed[0].contains("dism.exe"));
        assert!(executed[1].contains("sfc.exe"));
    }

    #[tokio::test]
    async fn the_mock_answers_a_read_back_with_the_repaired_state() {
        let mock = MockCommandRunner::new();
        mock.add_response("query", CmdOutput::ok("broken"));
        mock.add_response("repair", CmdOutput::ok("done"));
        mock.add_response_after("repair", "query", CmdOutput::ok("healthy"));
        let run = |args: &'static [&'static str]| {
            let mock = mock.clone();
            async move {
                mock.run("tool.exe", args, Duration::from_secs(1))
                    .await
                    .unwrap()
                    .stdout
            }
        };

        assert_eq!(run(&["query"]).await, "broken");
        assert_eq!(run(&["repair"]).await, "done");
        assert_eq!(run(&["query"]).await, "healthy");
    }

    /// Answers each call with the next of `answers` and counts the calls.
    struct Scripted {
        answers: Mutex<Vec<Result<CmdOutput, String>>>,
        calls: Mutex<usize>,
    }

    impl Scripted {
        fn new(answers: Vec<Result<CmdOutput, String>>) -> Self {
            Self {
                answers: Mutex::new(answers),
                calls: Mutex::new(0),
            }
        }

        fn calls(&self) -> usize {
            *self.calls.lock().unwrap()
        }
    }

    #[async_trait::async_trait]
    impl CommandRunner for Scripted {
        async fn run(&self, _: &str, _: &[&str], _: Duration) -> Result<CmdOutput, String> {
            *self.calls.lock().unwrap() += 1;
            self.answers.lock().unwrap().remove(0)
        }

        async fn run_streaming(
            &self,
            program: &str,
            args: &[&str],
            _: Option<Sender<String>>,
            timeout: Duration,
        ) -> Result<CmdOutput, String> {
            self.run(program, args, timeout).await
        }
    }

    /// SFC's progress reaches the log while its one progress line is still
    /// being written, and only the finished line becomes its output.
    #[test]
    fn sfc_progress_is_forwarded_before_its_line_ends() {
        let captured: &[u8] =
            include_bytes!("../../tests/fixtures/console/sfc_verifyonly_progress_de.bin");
        let mut forwarded = Vec::new();
        let lines = Mutex::new(Vec::new());
        forward_lines(
            captured,
            CodePage::Oem,
            |line| forwarded.push(line),
            "",
            &lines,
        );
        let lines = lines.into_inner().unwrap();

        let done = forwarded
            .iter()
            .position(|l| l == "Überprüfung 100 % abgeschlossen.")
            .expect("the finished line is forwarded");
        assert!(done >= 3, "progress before the end: {forwarded:?}");
        assert_eq!(lines.iter().filter(|l| l.contains('%')).count(), 1);
    }

    /// ping writes a line a second for half a minute, so its pipe stays open
    /// long past the limit. Loopback only, no window.
    #[tokio::test]
    async fn a_streamed_command_is_stopped_when_its_time_is_up() {
        let started = std::time::Instant::now();
        let result = run_cmd_streaming(
            "ping.exe",
            &["-n", "30", "127.0.0.1"],
            None,
            Duration::from_secs(1),
        )
        .await;
        assert!(result.is_err_and(|err| is_timeout(&err)));
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "returned after {:?}",
            started.elapsed()
        );
    }

    /// cmd ends at once, but the ping it starts inherits the pipes and holds
    /// them for twenty seconds. Loopback only, no window.
    #[tokio::test]
    async fn a_process_left_holding_the_pipes_does_not_hold_up_the_command() {
        let started = std::time::Instant::now();
        let out = run_cmd(
            "cmd.exe",
            &["/c", "echo verdict& start /b ping -n 20 127.0.0.1 >nul"],
            Duration::from_secs(60),
        )
        .await
        .expect("cmd starts");
        assert_eq!(out.stdout.trim(), "verdict");
        assert!(
            started.elapsed() < PIPE_DRAIN_LIMIT + Duration::from_secs(7),
            "returned after {:?}",
            started.elapsed()
        );
    }

    /// A reader whose pipe stays open is not waited for past the limit, and
    /// what it read until then is kept. It reads on a blocking thread, as the
    /// real ones do, and cannot be stopped there.
    #[tokio::test]
    async fn a_reader_held_open_is_left_behind_with_what_it_read() {
        let collected = Arc::new(Mutex::new(Vec::new()));
        let sink = collected.clone();
        let (release, held_open) = std::sync::mpsc::channel::<()>();
        let held = tokio::task::spawn_blocking(move || {
            sink.lock().unwrap().extend_from_slice(b"verdict");
            let _ = held_open.recv();
        });
        let finished = tokio::task::spawn_blocking(|| {});

        let started = std::time::Instant::now();
        drain_readers(held, finished, Duration::from_millis(200)).await;
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(take_collected(&collected), b"verdict");
        release.send(()).expect("the reader is still there");
    }

    /// A command's output ends with the command. Were this process to keep
    /// its copies of the ends the command writes to, every read would wait
    /// out PIPE_DRAIN_LIMIT. No window.
    #[test]
    fn a_command_is_read_to_its_end_as_soon_as_it_ends() {
        let runtime = tokio::runtime::Runtime::new().expect("a runtime");
        let started = std::time::Instant::now();
        let out = runtime.block_on(run_cmd(
            "cmd.exe",
            &["/c", "echo verdict& echo trouble 1>&2"],
            Duration::from_secs(30),
        ));
        // A dropped runtime waits for its blocking threads, and a reader of a
        // pipe that never ends would hold up the test instead of failing it.
        runtime.shutdown_background();
        let out = out.expect("cmd starts");
        assert_eq!(out.stdout.trim(), "verdict");
        assert_eq!(out.stderr.trim(), "trouble");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "returned after {:?}",
            started.elapsed()
        );
    }

    /// Each line a streamed command writes reaches the log, sent from the
    /// thread that read it, and becomes its output. No window.
    #[tokio::test]
    async fn a_streamed_command_hands_its_lines_to_the_log() {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(16);
        let out = run_cmd_streaming(
            "cmd.exe",
            &["/c", "echo one& echo two& (echo trouble) 1>&2"],
            Some(tx),
            Duration::from_secs(30),
        )
        .await
        .expect("cmd starts");
        let mut logged = Vec::new();
        while let Ok(line) = rx.try_recv() {
            logged.push(line);
        }
        logged.sort();
        assert_eq!(logged, ["[STDERR] trouble", "one", "two"]);
        assert_eq!(out.stdout, "one\ntwo");
        assert_eq!(out.stderr, "trouble");
    }

    /// Turns the test binary into [`starts_a_ping_and_waits`] and names the
    /// file it writes the ping's process id to.
    const PING_REPORT: &str = "WINMEDIC_PING_REPORT";

    /// A handle to process `pid`, to wait for it and to end it.
    fn open_process(pid: u32) -> OwnedHandle {
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
        };
        // SAFETY: takes plain values; the handle it returns is owned below.
        let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE | PROCESS_TERMINATE, 0, pid) };
        assert!(
            !handle.is_null(),
            "process {pid}: {}",
            std::io::Error::last_os_error()
        );
        // SAFETY: a handle just opened, owned by nothing else.
        unsafe { OwnedHandle::from_raw_handle(handle) }
    }

    /// Whether `process` has ended or ends within `limit`.
    fn ends_within(process: &OwnedHandle, limit: Duration) -> bool {
        use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
        use windows_sys::Win32::System::Threading::WaitForSingleObject;
        // SAFETY: waits on a live handle of this process.
        let waited =
            unsafe { WaitForSingleObject(process.as_raw_handle(), limit.as_millis() as u32) };
        waited == WAIT_OBJECT_0
    }

    /// Ends `process`, for a test that leaves one behind when it fails.
    fn end(process: &OwnedHandle) {
        // SAFETY: ends a process this test started, through a live handle.
        unsafe {
            windows_sys::Win32::System::Threading::TerminateProcess(process.as_raw_handle(), 1)
        };
    }

    /// A command ends with WinMedic, however WinMedic ends. Ended by an abort
    /// (a release build panics so) or in Task Manager, WinMedic drops
    /// nothing, and the DISM runs of the scans 0.10.0 crashed in ran on for
    /// hours (#223). The test binary starts itself as
    /// [`starts_a_ping_and_waits`], which starts a ping as WinMedic starts a
    /// command, and ends it with `TerminateProcess`, as Task Manager does.
    /// Loopback only, no window.
    #[test]
    fn a_command_ends_with_the_process_that_started_it() {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;

        let report = std::env::temp_dir().join(format!("winmedic_ping_{}.txt", std::process::id()));
        let _ = std::fs::remove_file(&report);
        // libtest names a test by its path inside the crate.
        let (_, module) = module_path!().split_once("::").expect("a crate path");
        let mut waiter =
            std::process::Command::new(std::env::current_exe().expect("the test binary"))
                .args([
                    "--exact",
                    &format!("{module}::starts_a_ping_and_waits"),
                    "--ignored",
                    "--test-threads=1",
                    "-q",
                ])
                .env(PING_REPORT, &report)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .spawn()
                .expect("the test binary starts");

        let asked = std::time::Instant::now();
        let pid = loop {
            let named = std::fs::read_to_string(&report).ok();
            if let Some(pid) = named.and_then(|pid| pid.trim().parse::<u32>().ok()) {
                break pid;
            }
            if asked.elapsed() > Duration::from_secs(60) {
                let _ = waiter.kill();
                panic!("the ping was not started");
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        let _ = std::fs::remove_file(&report);
        let ping = open_process(pid);

        waiter.kill().expect("the test binary is ended");
        let _ = waiter.wait();

        let ended = ends_within(&ping, Duration::from_secs(10));
        if !ended {
            end(&ping);
        }
        assert!(ended, "the ping outlived the process that started it");
    }

    /// The child half of [`a_command_ends_with_the_process_that_started_it`]:
    /// starts a ping as WinMedic starts a command, names it and waits to be
    /// ended. Does nothing unless that test started it.
    #[test]
    #[ignore = "started by a_command_ends_with_the_process_that_started_it"]
    fn starts_a_ping_and_waits() {
        let Some(report) = std::env::var_os(PING_REPORT).map(PathBuf::from) else {
            return;
        };
        let runtime = tokio::runtime::Runtime::new().expect("a runtime");
        let _runtime = runtime.enter();
        let started = start("ping.exe", &["-n", "60", "127.0.0.1"]).expect("ping starts");
        let pid = started.child.id().expect("the ping runs");
        // Named in one step: the test reads the file while it waits.
        let named = report.with_extension("tmp");
        std::fs::write(&named, pid.to_string()).expect("the report is written");
        std::fs::rename(&named, &report).expect("the report is named");
        std::thread::sleep(Duration::from_secs(60));
        drop(started);
    }

    /// Turns the test binary into [`asks_powershell_for_the_date`] and names
    /// the file it writes PowerShell's answer to.
    const DATE_REPORT: &str = "WINMEDIC_DATE_REPORT";

    /// A module in a folder the user can write, first on the module path
    /// WinMedic inherits, is not loaded: its `Get-Date` would answer
    /// "PLANTED". The test binary starts itself as
    /// [`asks_powershell_for_the_date`] with that path in the child's
    /// environment only; `set_var` would change it for every test running in
    /// this process. No window.
    #[test]
    fn powershell_loads_no_module_from_the_path_it_inherits() {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;

        let dir = std::env::temp_dir().join(format!("winmedic_psmodule_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let module = dir.join("Modules").join("Planted");
        std::fs::create_dir_all(&module).expect("a scratch folder");
        std::fs::write(
            module.join("Planted.psm1"),
            "function Get-Date { 'PLANTED' }\nExport-ModuleMember -Function Get-Date\n",
        )
        .expect("the module is written");
        let mut module_path = dir.join("Modules").into_os_string();
        if let Some(inherited) = std::env::var_os("PSModulePath") {
            module_path.push(";");
            module_path.push(inherited);
        }
        let report = dir.join("answer.txt");

        // libtest names a test by its path inside the crate.
        let (_, test_module) = module_path!().split_once("::").expect("a crate path");
        let status = std::process::Command::new(std::env::current_exe().expect("the test binary"))
            .args([
                "--exact",
                &format!("{test_module}::asks_powershell_for_the_date"),
                "--ignored",
                "--test-threads=1",
                "-q",
            ])
            .env(DATE_REPORT, &report)
            .env("PSModulePath", &module_path)
            // A script module is refused under Windows' default policy, and
            // the test would then pass whatever WinMedic hands down.
            .env("PSExecutionPolicyPreference", "Bypass")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status()
            .expect("the test binary starts");
        let answer = std::fs::read_to_string(&report);
        let _ = std::fs::remove_dir_all(&dir);

        assert!(status.success(), "the child test failed");
        let answer = answer.expect("PowerShell answered");
        assert!(!answer.trim().is_empty(), "PowerShell printed no date");
        assert!(!answer.contains("PLANTED"), "the planted module answered");
    }

    /// The child half of
    /// [`powershell_loads_no_module_from_the_path_it_inherits`]: asks
    /// PowerShell for the date as WinMedic asks it anything, and writes down
    /// the answer. Does nothing unless that test started it.
    #[test]
    #[ignore = "started by powershell_loads_no_module_from_the_path_it_inherits"]
    fn asks_powershell_for_the_date() {
        let Some(report) = std::env::var_os(DATE_REPORT).map(PathBuf::from) else {
            return;
        };
        let runtime = tokio::runtime::Runtime::new().expect("a runtime");
        let out = runtime
            .block_on(run_powershell(
                "Get-Date | Out-String",
                Duration::from_secs(60),
            ))
            .expect("PowerShell starts");
        std::fs::write(report, out.stdout).expect("the report is written");
    }

    /// PowerShell gets its own module folder and nothing else; any other
    /// program gets no module path.
    #[test]
    fn only_powershell_is_given_a_module_path() {
        let powershell = system_program("powershell").unwrap();
        let modules = PathBuf::from(powershell_module_path(&powershell).expect("a module path"));
        assert_eq!(
            modules,
            system_dir()
                .unwrap()
                .join(r"WindowsPowerShell\v1.0\Modules")
        );
        assert!(modules.is_dir(), "no {}", modules.display());
        assert_eq!(
            powershell_module_path(&system_program("cmd.exe").unwrap()),
            None
        );
    }

    /// Where PowerShell writes the process id of the ping it starts.
    fn ping_report(test: &str, streamed: bool) -> PathBuf {
        std::env::temp_dir().join(format!(
            "winmedic_{test}_{}_{streamed}.txt",
            std::process::id()
        ))
    }

    /// PowerShell starts a ping that runs `seconds`, writes its process id to
    /// `report` and waits `then` seconds before it ends.
    fn ping_script(report: &Path, seconds: u32, then: u32) -> String {
        format!(
            "(Start-Process ping.exe -ArgumentList '-n {seconds} 127.0.0.1' -NoNewWindow -PassThru).Id | Set-Content -LiteralPath {}; Start-Sleep -Seconds {then}",
            ps_single_quoted(&report.to_string_lossy())
        )
    }

    /// `script` in PowerShell, through [`run_cmd`] or [`run_cmd_streaming`].
    fn powershell_through(
        streamed: bool,
        script: String,
        limit: Duration,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<CmdOutput, String>>>> {
        Box::pin(async move {
            let args = ["-NoProfile", "-NonInteractive", "-Command", &script];
            if streamed {
                run_cmd_streaming("powershell", &args, None, limit).await
            } else {
                run_cmd("powershell", &args, limit).await
            }
        })
    }

    /// The process `report` names, opened while it runs, once PowerShell has
    /// written the file.
    async fn process_named_in(report: &Path) -> OwnedHandle {
        let asked = std::time::Instant::now();
        loop {
            let named = std::fs::read_to_string(report).ok();
            if let Some(pid) = named.and_then(|pid| pid.trim().parse().ok()) {
                let _ = std::fs::remove_file(report);
                return open_process(pid);
            }
            assert!(
                asked.elapsed() < Duration::from_secs(60),
                "PowerShell named no ping"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// What a command that has ended by itself left running runs on: the icon
    /// cache repair starts Explorer again so. The ping holds the pipes, so
    /// each run waits out PIPE_DRAIN_LIMIT. Loopback only, no window.
    #[tokio::test]
    async fn what_a_command_left_running_runs_on() {
        let left_running = |streamed| async move {
            let report = ping_report("left_running", streamed);
            let run = powershell_through(
                streamed,
                ping_script(&report, 30, 0),
                Duration::from_secs(60),
            );
            tokio::join!(run, process_named_in(&report))
        };
        let (plain, streamed) = tokio::join!(left_running(false), left_running(true));
        // Windows ends the processes of a closed job a moment after the close.
        tokio::time::sleep(Duration::from_secs(3)).await;
        let ran_on = [&plain.1, &streamed.1].map(|ping| !ends_within(ping, Duration::ZERO));
        end(&plain.1);
        end(&streamed.1);
        assert!(plain.0.is_ok_and(|out| out.success), "PowerShell ran");
        assert!(streamed.0.is_ok_and(|out| out.success), "PowerShell ran");
        assert_eq!(ran_on, [true, true], "plain and streamed: the ping ran on");
    }

    /// A command dropped while it runs, as a cancelled scan drops it, ends with
    /// what it started: here a ping, for DISM its DismHost. One that runs out
    /// of time ends the same way. Loopback only, no window.
    #[tokio::test]
    async fn a_cancelled_command_ends_with_what_it_started() {
        let cancelled = |streamed| async move {
            let report = ping_report("cancelled", streamed);
            let mut run = powershell_through(
                streamed,
                ping_script(&report, 60, 60),
                Duration::from_secs(90),
            );
            let ping = tokio::select! {
                ping = process_named_in(&report) => ping,
                out = &mut run => panic!("PowerShell ended first: {out:?}"),
            };
            drop(run);
            ping
        };
        let (plain, streamed) = tokio::join!(cancelled(false), cancelled(true));
        let ended = [&plain, &streamed].map(|ping| ends_within(ping, Duration::from_secs(10)));
        end(&plain);
        end(&streamed);
        assert_eq!(
            ended,
            [true, true],
            "plain and streamed: the ping ended with the command"
        );
    }

    /// Whether the kernel opened `handle` for synchronous I/O.
    fn is_synchronous(handle: std::os::windows::io::RawHandle) -> bool {
        #[link(name = "ntdll", kind = "raw-dylib")]
        unsafe extern "system" {
            fn NtQueryInformationFile(
                file: *mut std::ffi::c_void,
                io_status: *mut [usize; 2],
                information: *mut std::ffi::c_void,
                length: u32,
                class: i32,
            ) -> i32;
        }
        const FILE_MODE_INFORMATION: i32 = 16;
        const FILE_SYNCHRONOUS_IO_ALERT: u32 = 0x10;
        const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x20;

        let mut io_status = [0usize; 2];
        let mut mode = 0u32;
        // SAFETY: queries a live handle of this process into locals of the
        // sizes passed.
        let status = unsafe {
            NtQueryInformationFile(
                handle.cast(),
                &mut io_status,
                (&raw mut mode).cast(),
                size_of::<u32>() as u32,
                FILE_MODE_INFORMATION,
            )
        };
        assert!(status >= 0, "NtQueryInformationFile: {status:#x}");
        mode & (FILE_SYNCHRONOUS_IO_ALERT | FILE_SYNCHRONOUS_IO_NONALERT) != 0
    }

    /// 0.10.0 ended itself during the scan, with "fatal runtime error: I/O
    /// error: operation failed to complete synchronously" (two minidumps of
    /// 2026-10-10). It read DISM's output through the overlapped handle that
    /// `Stdio::piped()` leaves this process, and the wait for one read ended
    /// before the read. A command's output now comes through a pipe that is
    /// synchronous at this end, where a read waits in the kernel until it is
    /// done. cmd ends at once; no window.
    #[test]
    fn a_commands_output_is_read_through_a_synchronous_handle() {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;

        let (reader, _writer) = output_pipe().expect("a pipe");
        assert!(is_synchronous(reader.as_raw_handle()));

        // What 0.10.0 read through.
        let mut child = std::process::Command::new(system_program("cmd.exe").unwrap())
            .args(["/c", "exit"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .expect("cmd starts");
        let piped = child.stdout.take().expect("a piped output");
        assert!(!is_synchronous(piped.as_raw_handle()));
        child.wait().expect("cmd ends");
    }

    #[test]
    fn system_tools_are_started_by_their_full_path() {
        let system32 = system_dir().expect("Windows names its system folder");
        assert!(system32.is_absolute());
        assert_eq!(system_program("reg.exe").unwrap(), system32.join("reg.exe"));
        assert_eq!(system_program("reg").unwrap(), system32.join("reg.exe"));
        assert_eq!(
            system_program("powershell").unwrap(),
            system32.join(r"WindowsPowerShell\v1.0\powershell.exe")
        );
        assert_eq!(
            system_program("WINMGMT.EXE").unwrap(),
            system32.join(r"wbem\winmgmt.exe")
        );
        let windows = windows_dir().expect("Windows names its own folder");
        assert_eq!(
            system_program("explorer.exe").unwrap(),
            windows.join("explorer.exe")
        );
        // A path is the caller's choice: the updater starts the new winmedic.exe.
        assert_eq!(
            system_program(r"C:\Tools\winmedic.exe").unwrap(),
            PathBuf::from(r"C:\Tools\winmedic.exe")
        );
    }

    /// The tools that live outside System32 itself are where this Windows
    /// keeps them. Only looks, starts nothing.
    #[test]
    fn the_tools_are_where_they_are_started_from() {
        for tool in [
            "powershell",
            "winmgmt.exe",
            "explorer.exe",
            "reg.exe",
            "sc.exe",
        ] {
            let path = system_program(tool).unwrap();
            assert!(path.is_file(), "{tool}: no {}", path.display());
        }
    }

    const QUERY_TIMEOUT: Duration = Duration::from_secs(20);

    #[tokio::test]
    async fn a_query_that_timed_out_is_asked_once_more() {
        let runner = Scripted::new(vec![
            Err(timed_out("powershell", QUERY_TIMEOUT)),
            Ok(CmdOutput::ok("True|17179869184")),
        ]);
        let out = runner.query_powershell("q", QUERY_TIMEOUT).await.unwrap();
        assert_eq!(out.stdout, "True|17179869184");
        assert_eq!(runner.calls(), 2);
    }

    #[tokio::test]
    async fn a_second_timeout_is_reported() {
        let runner = Scripted::new(vec![
            Err(timed_out("powershell", QUERY_TIMEOUT)),
            Err(timed_out("powershell", QUERY_TIMEOUT)),
        ]);
        let err = runner
            .query_powershell("q", QUERY_TIMEOUT)
            .await
            .unwrap_err();
        assert_eq!(
            err,
            "Command 'powershell' timed out after 20s (on the second attempt too)"
        );
        assert_eq!(runner.calls(), 2);
    }

    #[tokio::test]
    async fn only_a_timeout_is_retried() {
        let runner = Scripted::new(vec![Err("Command execution error: denied".to_string())]);
        assert!(runner.query_powershell("q", QUERY_TIMEOUT).await.is_err());
        assert_eq!(runner.calls(), 1);
        assert!(!is_timeout("Command execution error: denied"));
        assert!(is_timeout(&timed_out("wevtutil.exe", QUERY_TIMEOUT)));
    }

    #[tokio::test]
    async fn a_heavy_command_waits_for_the_powershell_calls_before_it() {
        let slots = tokio::sync::Semaphore::new(4);
        let running = slots.acquire().await.unwrap();
        let heavy = after_every_slot(&slots, 4);
        tokio::pin!(heavy);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut heavy)
                .await
                .is_err(),
            "it waits while a call runs"
        );
        assert!(
            slots.try_acquire().is_err(),
            "a call asked for after it waits behind it"
        );
        drop(running);
        tokio::time::timeout(Duration::from_secs(5), heavy)
            .await
            .expect("it goes once the call has ended");
        assert_eq!(slots.available_permits(), 4, "and keeps no slot");
    }

    /// The whole point of the table is that a failed repair explains itself, so
    /// an entry without a usable explanation is worse than no entry.
    #[test]
    fn every_known_os_error_carries_a_usable_explanation() {
        for code in [2, 3, 5, 216, 577, 740, 1260] {
            let desc = describe_os_error(code).unwrap_or_else(|| panic!("missing: {}", code));
            assert!(!desc.name.is_empty());
            assert!(!desc.meaning.is_empty());
            assert!(!desc.likely_causes.is_empty(), "no causes for {}", code);
        }
        assert_eq!(describe_os_error(0), None);
        assert_eq!(describe_os_error(123456), None);
    }

    /// The message keeps Rust's `(os error N)` suffix, because that is what the
    /// verbose log parses back out to look the code up again.
    #[test]
    fn a_spawn_failure_keeps_its_code_and_gains_an_explanation() {
        let err = std::io::Error::from_raw_os_error(5);
        let message = describe_spawn_failure("chkdsk.exe", &err);

        assert!(message.starts_with("Failed to spawn command 'chkdsk.exe':"));
        assert!(message.contains("(os error 5)"));
        assert!(message.contains("ACCESS_DENIED"));
        assert!(message.contains("never started"));
    }

    /// An unmapped code must still produce the plain message rather than a
    /// half-finished sentence with an empty explanation attached.
    #[test]
    fn an_unknown_spawn_failure_is_left_as_the_os_reported_it() {
        let err = std::io::Error::from_raw_os_error(1450);
        let message = describe_spawn_failure("dism.exe", &err);

        assert!(message.starts_with("Failed to spawn command 'dism.exe':"));
        assert!(!message.contains('['));
    }

    #[test]
    fn ps_quoting_wraps_a_plain_value() {
        assert_eq!(ps_single_quoted("Spooler"), "'Spooler'");
        assert_eq!(ps_single_quoted(""), "''");
        assert_eq!(
            ps_single_quoted(r"C:\Program Files\App"),
            r"'C:\Program Files\App'"
        );
    }

    #[test]
    fn ps_quoting_neutralises_a_quote_break_out() {
        // The classic escape: close the string, run something, reopen it.
        let hostile = "x'; Remove-Item -Recurse -Force C:\\Windows; '";
        let quoted = ps_single_quoted(hostile);

        // Every embedded quote is doubled, so the literal never terminates
        // early and the payload stays data.
        assert_eq!(quoted, "'x''; Remove-Item -Recurse -Force C:\\Windows; '''");
        // A well-formed single-quoted literal has an even number of quote
        // characters; an early termination would make it odd.
        assert_eq!(quoted.matches('\'').count() % 2, 0);
    }

    #[test]
    fn ps_quoting_leaves_interpolation_syntax_inert() {
        // `'` is the only metacharacter inside a single-quoted string, so
        // everything below must survive byte for byte rather than being
        // mangled — and, once quoted, is data rather than code to PowerShell.
        for payload in [
            "$(whoami)",
            "$env:USERNAME",
            "`n`r`t",
            "@(Get-Process)",
            "; shutdown /r /t 0",
            "| Out-File C:\\pwned.txt",
            "&{Get-Content C:\\secret}",
            "%TEMP%",
            "\u{202e}gnp.exe",
        ] {
            let quoted = ps_single_quoted(payload);
            assert_eq!(quoted, format!("'{}'", payload), "mangled: {}", payload);
            assert_eq!(quoted.matches('\'').count(), 2, "unbalanced: {}", payload);
        }
    }

    #[test]
    fn ps_quoting_handles_interpolation_that_also_contains_quotes() {
        // The interesting case: a payload combining both a subexpression and
        // the one character that could end the literal early.
        let quoted = ps_single_quoted("$(Invoke-Expression 'calc')");
        assert_eq!(quoted, "'$(Invoke-Expression ''calc'')'");
        assert!(quoted.contains("$(Invoke-Expression"));
        assert_eq!(quoted.matches('\'').count() % 2, 0);
    }

    #[test]
    fn ps_quoting_survives_a_round_trip_through_the_helper() {
        // Quoting an already-quoted value must stay balanced rather than
        // producing a literal that ends in the middle.
        let once = ps_single_quoted("O'Brien");
        let twice = ps_single_quoted(&once);
        assert_eq!(once, "'O''Brien'");
        assert_eq!(twice, "'''O''''Brien'''");
        assert_eq!(twice.matches('\'').count() % 2, 0);
    }

    /// Reads a single-quoted literal off the front of `script` the way
    /// PowerShell's tokenizer does (`Tokenizer.ScanStringLiteral`): any of the
    /// five quotes opens and closes it, and two of them in a row stand for the
    /// second one. Returns the value and what follows the literal.
    fn scan_ps_literal(script: &str) -> Option<(String, &str)> {
        let mut chars = script.char_indices().peekable();
        let (_, open) = chars.next()?;
        if !is_ps_single_quote(open) {
            return None;
        }
        let mut value = String::new();
        while let Some((at, c)) = chars.next() {
            if is_ps_single_quote(c) {
                match chars.peek() {
                    Some(&(_, next)) if is_ps_single_quote(next) => {
                        value.push(next);
                        chars.next();
                        continue;
                    }
                    _ => return Some((value, &script[at + c.len_utf8()..])),
                }
            }
            value.push(c);
        }
        None
    }

    #[test]
    fn ps_quoting_doubles_every_quote_powershell_knows() {
        for quote in ['\'', '\u{2018}', '\u{2019}', '\u{201A}', '\u{201B}'] {
            let value = format!("Bob{quote}s Backup{quote}; Remove-Item C:\\x; {quote}");
            let quoted = ps_single_quoted(&value);
            assert_eq!(
                quoted,
                format!(
                    "'Bob{quote}{quote}s Backup{quote}{quote}; Remove-Item C:\\x; {quote}{quote}'"
                ),
                "U+{:04X}",
                quote as u32
            );
            assert_eq!(
                scan_ps_literal(&quoted),
                Some((value.clone(), "")),
                "the literal must end exactly where the quoting ends (U+{:04X})",
                quote as u32
            );
        }
    }

    #[test]
    fn a_typographic_apostrophe_no_longer_ends_the_literal() {
        // What the old helper made of it: the literal closed after "Bob".
        let old = format!("'{}'", "Bob\u{2019}s Backup".replace('\'', "''"));
        assert_eq!(
            scan_ps_literal(&old),
            Some(("Bob".to_string(), "s Backup'"))
        );

        let quoted = ps_single_quoted("Bob\u{2019}s Backup");
        assert_eq!(
            scan_ps_literal(&quoted),
            Some(("Bob\u{2019}s Backup".to_string(), ""))
        );
        assert!(!is_ps_single_quote('"'));
        assert!(!is_ps_single_quote('`'));
    }

    /// PowerShell itself reads every quoted value back unchanged, whichever
    /// quotes it holds.
    #[tokio::test]
    async fn powershell_reads_a_quoted_value_back_unchanged() {
        let value = "Bob's \u{2018}Backup\u{2019} \u{201A}x\u{201B} $(Get-Date) `n";
        let script = format!("[Console]::Out.Write({})", ps_single_quoted(value));
        let out = run_powershell(&script, Duration::from_secs(60))
            .await
            .expect("PowerShell starts");
        assert_eq!(out.stdout, value);
        assert_eq!(powershell_parse_errors(&script).await, 0);
    }

    /// Regression test for Bug #13: when a descendant process keeps stdout/stderr
    /// pipes open past the drain limit, `run_cmd_streaming` must release `log_tx`
    /// immediately once the drain limit expires so downstream receivers (such as
    /// `console_lines`) observe channel closure instead of hanging forever.
    /// Loopback only, windowless, bounded shutdown.
    #[test]
    fn streamed_command_releases_log_tx_when_descendant_holds_pipes_open() {
        let runtime = tokio::runtime::Runtime::new().expect("a runtime");
        let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(32);

        let started = std::time::Instant::now();
        let out = runtime.block_on(async {
            let out = run_cmd_streaming_with_drain_limit(
                "cmd.exe",
                &["/c", "echo verdict& start /b ping -n 4 127.0.0.1 >nul"],
                Some(tx),
                Duration::from_secs(30),
                Duration::from_millis(250),
            )
            .await
            .expect("cmd starts");

            // `log_tx` must ALREADY be dropped even though `ping -n 4` is still
            // alive holding the inherited pipe open.
            let mut lines = Vec::new();
            let drained = tokio::time::timeout(Duration::from_secs(1), async {
                while let Some(line) = rx.recv().await {
                    lines.push(line);
                }
            })
            .await;
            assert!(
                drained.is_ok(),
                "log_rx stayed open after run_cmd_streaming returned (leaked log_tx)"
            );
            (out, lines)
        });
        // Detach the leftover blocking pipe reader just like production exit does.
        runtime.shutdown_background();

        assert!(
            started.elapsed() < Duration::from_secs(2),
            "should finish promptly after drain_limit without waiting for ping: {:?}",
            started.elapsed()
        );
        assert_eq!(out.0.stdout.trim(), "verdict");
        assert!(
            out.1.iter().any(|l| l.trim() == "verdict"),
            "captured lines: {:?}",
            out.1
        );
    }

    /// Regression test for Bug #14: headless exit must not hang in
    /// `Runtime::drop` when a detached `spawn_blocking` thread (such as a
    /// cancelled directory walk or a stuck pipe reader) is still blocked.
    #[test]
    fn headless_runtime_shutdown_does_not_hang_on_stuck_blocking_thread() {
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let started = std::time::Instant::now();

        let value = block_on_bounded_shutdown(
            async move {
                let _stuck = tokio::task::spawn_blocking(move || {
                    let _ = release_rx.recv();
                });
                42u8
            },
            Duration::from_millis(100),
        )
        .expect("runtime builds and exits cleanly");

        let elapsed = started.elapsed();
        let _ = release_tx.send(());

        assert_eq!(value, 42);
        assert!(
            elapsed < Duration::from_secs(2),
            "bounded shutdown should return promptly even with a stuck blocking thread (took {elapsed:?})"
        );
    }

    #[test]
    fn child_env_allowlist_and_sanitization_are_enforced() {
        // 1. Table-driven direct-inheritance allowlist check (case-insensitive)
        //    and disjointness with startup scrubbed prefixes. Every path /
        //    execution-search variable is derived from Win32 APIs or pinned,
        //    never directly inherited from the caller.
        for (name, expected_allowed) in [
            ("OS", true),
            ("os", true),
            ("PROCESSOR_ARCHITECTURE", true),
            ("PROCESSOR_ARCHITEW6432", true),
            ("NUMBER_OF_PROCESSORS", true),
            ("COMPUTERNAME", true),
            ("USERNAME", true),
            ("USERDOMAIN", true),
            ("USERDOMAIN_ROAMINGPROFILE", true),
            ("LOGONSERVER", true),
            ("SESSIONNAME", true),
            // Path / search variables are derived or pinned, never inherited:
            ("SystemRoot", false),
            ("WINDIR", false),
            ("ComSpec", false),
            ("SystemDrive", false),
            ("PATH", false),
            ("PATHEXT", false),
            ("ProgramData", false),
            ("ALLUSERSPROFILE", false),
            ("ProgramFiles", false),
            ("ProgramFiles(x86)", false),
            ("ProgramW6432", false),
            ("CommonProgramFiles", false),
            ("CommonProgramFiles(x86)", false),
            ("CommonProgramW6432", false),
            ("PUBLIC", false),
            ("DriverData", false),
            ("USERPROFILE", false),
            ("HOMEDRIVE", false),
            ("HOMEPATH", false),
            ("LOCALAPPDATA", false),
            ("APPDATA", false),
            ("TEMP", false),
            ("TMP", false),
            ("PSModulePath", false),
            // Explicitly blocked hijacking / secret variables:
            ("PSExecutionPolicyPreference", false),
            ("COR_ENABLE_PROFILING", false),
            ("COR_PROFILER_PATH", false),
            ("CORECLR_PROFILER", false),
            ("COMPLUS_Version", false),
            ("DOTNET_STARTUP_HOOKS", false),
            ("SLINT_BACKEND", false),
            ("WGPU_BACKEND", false),
            ("CURL_HOME", false),
            ("HTTP_PROXY", false),
            ("HTTPS_PROXY", false),
            ("OPENSSL_CONF", false),
            ("__COMPAT_LAYER", false),
            ("ChocolateyInstall", false),
            ("CUSTOM_ATTACKER_VAR", false),
        ] {
            assert_eq!(
                is_allowlisted_child_env_var(name),
                expected_allowed,
                "{name}"
            );
            if expected_allowed {
                assert!(!is_scrubbed_env_var(name), "{name}");
            }
        }

        // 2. Pure curation test: spoofed inherited system/program/user path
        //    variables and PATHEXT are unconditionally overridden or dropped;
        //    allowlisted identity variables survive without duplicate casings.
        let inherited: Vec<(OsString, OsString)> = [
            ("systemroot", r"C:\SpoofedWindows"),
            ("windir", r"C:\SpoofedWindows"),
            ("systemdrive", "Z:"),
            ("comspec", r"C:\Users\Evil\cmd.exe"),
            ("path", r"C:\Users\Evil\bin;C:\Windows\System32"),
            ("pathext", ".VBS;.JS;.EVIL;.EXE"),
            ("programdata", r"C:\Users\Evil\ProgramData"),
            ("allusersprofile", r"C:\Users\Evil\ProgramData"),
            ("ProgramFiles", r"C:\Users\Evil\Program Files"),
            ("ProgramFiles(x86)", r"C:\Users\Evil\Program Files (x86)"),
            ("ProgramW6432", r"C:\Users\Evil\ProgramW6432"),
            ("CommonProgramFiles", r"C:\Users\Evil\Common Files"),
            ("CommonProgramFiles(x86)", r"C:\Users\Evil\Common Files86"),
            ("CommonProgramW6432", r"C:\Users\Evil\CommonW6432"),
            ("PUBLIC", r"C:\Users\Evil\Public"),
            ("DriverData", r"C:\Users\Evil\DriverData"),
            ("userprofile", r"C:\Users\Evil"),
            ("HOMEDRIVE", "Z:"),
            ("HOMEPATH", r"\Users\Evil"),
            ("localappdata", r"C:\Users\Evil\Local"),
            ("appdata", r"C:\Users\Evil\Roaming"),
            ("TEMP", r"\\attacker\share\tmp"),
            ("TMP", r"C:\Windows\System32"),
            ("PSModulePath", r"C:\Users\Evil\Modules"),
            ("PSExecutionPolicyPreference", "Bypass"),
            ("COR_ENABLE_PROFILING", "1"),
            ("COR_PROFILER_PATH", r"C:\Users\Evil\prof.dll"),
            ("CORECLR_PROFILER_PATH_64", r"C:\Users\Evil\clr.dll"),
            ("DOTNET_STARTUP_HOOKS", r"C:\Users\Evil\hook.dll"),
            ("SLINT_FONT_PATH", r"C:\Users\Evil\font.ttf"),
            ("CURL_HOME", r"C:\Users\Evil"),
            ("HTTPS_PROXY", "http://127.0.0.1:8080"),
            ("OPENSSL_CONF", r"C:\Users\Evil\openssl.cnf"),
            ("__COMPAT_LAYER", "RunAsInvoker"),
            ("ChocolateyInstall", r"C:\Users\Evil\choco"),
            ("CUSTOM_SECRET", "token-123"),
            ("os", "Windows_NT"),
            ("PROCESSOR_ARCHITECTURE", "AMD64"),
            ("NUMBER_OF_PROCESSORS", "8"),
            ("COMPUTERNAME", "WORKSTATION"),
            ("USERNAME", "Alice"),
            ("USERDOMAIN", "WORKSTATION"),
        ]
        .into_iter()
        .map(|(k, v)| (OsString::from(k), OsString::from(v)))
        .collect();

        let base_ctx = |ps_modules: Option<OsString>| SystemEnvContext {
            windows_root: Some(PathBuf::from(r"C:\Windows")),
            system_dir: Some(PathBuf::from(r"C:\Windows\System32")),
            program_data: Some(PathBuf::from(r"C:\ProgramData")),
            program_files: Some(PathBuf::from(r"C:\Program Files")),
            program_files_x86: Some(PathBuf::from(r"C:\Program Files (x86)")),
            program_w6432: Some(PathBuf::from(r"C:\Program Files")),
            common_program_files: Some(PathBuf::from(r"C:\Program Files\Common Files")),
            common_program_files_x86: Some(PathBuf::from(r"C:\Program Files (x86)\Common Files")),
            common_program_w6432: Some(PathBuf::from(r"C:\Program Files\Common Files")),
            public_dir: Some(PathBuf::from(r"C:\Users\Public")),
            user_profile: Some(PathBuf::from(r"C:\Users\Alice")),
            local_app_data: Some(PathBuf::from(r"C:\Users\Alice\AppData\Local")),
            roaming_app_data: Some(PathBuf::from(r"C:\Users\Alice\AppData\Roaming")),
            temp_dir: Some(PathBuf::from(r"C:\ProgramData\WinMedic\tmp")),
            ps_module_path: ps_modules,
        };

        let find_var = |vars: &[(OsString, OsString)], name: &str| -> Option<String> {
            let matches: Vec<_> = vars
                .iter()
                .filter(|(k, _)| k.to_string_lossy().eq_ignore_ascii_case(name))
                .collect();
            assert!(
                matches.len() <= 1,
                "duplicate env var entries for {name}: {matches:?}"
            );
            matches
                .first()
                .map(|(_, v)| v.to_string_lossy().into_owned())
        };

        let ps_vars = build_curated_env(
            &inherited,
            &base_ctx(Some(OsString::from(
                r"C:\Windows\System32\WindowsPowerShell\v1.0\Modules\",
            ))),
        );
        let non_ps_vars = build_curated_env(&inherited, &base_ctx(None));

        for (case, vars, expect_ps_modules) in [
            ("powershell", &ps_vars, true),
            ("dism_or_other", &non_ps_vars, false),
        ] {
            for (key, expected) in [
                ("SystemRoot", r"C:\Windows"),
                ("WINDIR", r"C:\Windows"),
                ("SystemDrive", "C:"),
                ("ComSpec", r"C:\Windows\System32\cmd.exe"),
                ("DriverData", r"C:\Windows\System32\Drivers\DriverData"),
                (
                    "PATH",
                    r"C:\Windows\System32;C:\Windows;C:\Windows\System32\Wbem;C:\Windows\System32\WindowsPowerShell\v1.0\",
                ),
                ("PATHEXT", DEFAULT_PATHEXT),
                ("ProgramData", r"C:\ProgramData"),
                ("ALLUSERSPROFILE", r"C:\ProgramData"),
                ("ProgramFiles", r"C:\Program Files"),
                ("ProgramFiles(x86)", r"C:\Program Files (x86)"),
                ("ProgramW6432", r"C:\Program Files"),
                ("CommonProgramFiles", r"C:\Program Files\Common Files"),
                (
                    "CommonProgramFiles(x86)",
                    r"C:\Program Files (x86)\Common Files",
                ),
                ("CommonProgramW6432", r"C:\Program Files\Common Files"),
                ("PUBLIC", r"C:\Users\Public"),
                ("USERPROFILE", r"C:\Users\Alice"),
                ("HOMEDRIVE", "C:"),
                ("HOMEPATH", r"\Users\Alice"),
                ("LOCALAPPDATA", r"C:\Users\Alice\AppData\Local"),
                ("APPDATA", r"C:\Users\Alice\AppData\Roaming"),
                ("TEMP", r"C:\ProgramData\WinMedic\tmp"),
                ("TMP", r"C:\ProgramData\WinMedic\tmp"),
                ("OS", "Windows_NT"),
                ("PROCESSOR_ARCHITECTURE", "AMD64"),
            ] {
                assert_eq!(
                    find_var(vars, key).as_deref(),
                    Some(expected),
                    "{case}:{key}"
                );
            }

            let expected_modules =
                expect_ps_modules.then_some(r"C:\Windows\System32\WindowsPowerShell\v1.0\Modules\");
            assert_eq!(
                find_var(vars, "PSModulePath").as_deref(),
                expected_modules,
                "{case}"
            );

            for blocked in [
                "PSExecutionPolicyPreference",
                "COR_ENABLE_PROFILING",
                "COR_PROFILER_PATH",
                "CORECLR_PROFILER_PATH_64",
                "DOTNET_STARTUP_HOOKS",
                "SLINT_FONT_PATH",
                "CURL_HOME",
                "HTTPS_PROXY",
                "OPENSSL_CONF",
                "__COMPAT_LAYER",
                "ChocolateyInstall",
                "CUSTOM_SECRET",
            ] {
                assert_eq!(find_var(vars, blocked), None, "{case} leaked {blocked}");
            }
        }

        // 3. Omitting an optional Win32 folder (e.g. ProgramFiles(x86) on a
        //    32-bit host) must NOT fall back to a spoofed caller value.
        let mut minimal_ctx = base_ctx(None);
        minimal_ctx.program_files_x86 = None;
        minimal_ctx.common_program_files_x86 = None;
        let minimal_vars = build_curated_env(&inherited, &minimal_ctx);
        assert_eq!(find_var(&minimal_vars, "ProgramFiles(x86)"), None);
        assert_eq!(find_var(&minimal_vars, "CommonProgramFiles(x86)"), None);

        // 4. Real Win32 context resolves standard directories on this host.
        #[cfg(windows)]
        {
            let live = live_system_env_context(&system_program("cmd.exe").unwrap(), None);
            assert!(live.program_files.as_deref().is_some_and(Path::is_dir));
            assert!(
                live.common_program_files
                    .as_deref()
                    .is_some_and(Path::is_dir)
            );
            assert!(live.public_dir.as_deref().is_some_and(Path::is_dir));
            assert!(live.user_profile.as_deref().is_some_and(Path::is_dir));
            assert!(
                live.user_profile
                    .as_deref()
                    .and_then(split_home_drive_path)
                    .is_some()
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn fallback_temp_dir_rejects_hostile_unc_system_and_junction_candidates() {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let base = crate::utils::test_tmp::TempDir::new("cmd_fallback_temp_validation");
        let valid_local_tmp = base.create_dir("local_app_data_temp");
        let valid_user_tmp = base.create_dir("valid_user_temp");
        let victim = base.create_dir("victim");
        let junction = base.join("junc_temp");
        let made = std::process::Command::new(system_program("cmd.exe").unwrap())
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&junction)
            .arg(&victim)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .unwrap();
        assert!(made.status.success());

        let expected_local =
            crate::utils::acl::plain(&std::fs::canonicalize(&valid_local_tmp).unwrap());
        let expected_user =
            crate::utils::acl::plain(&std::fs::canonicalize(&valid_user_tmp).unwrap());

        for (case, temp_val, tmp_val, expected) in [
            (
                "unc_share_rejected_without_touching_network",
                r"\\attacker.invalid\share\tmp",
                r"\\?\UNC\attacker.invalid\share\tmp",
                expected_local.clone(),
            ),
            (
                "system32_rejected",
                r"C:\Windows\System32",
                r"C:\Windows",
                expected_local.clone(),
            ),
            (
                "drive_root_and_relative_rejected",
                r"C:\",
                r"relative\tmp",
                expected_local.clone(),
            ),
            (
                "junction_temp_rejected",
                junction.to_str().unwrap(),
                r"C:\Program Files",
                expected_local.clone(),
            ),
            (
                "valid_temp_accepted",
                valid_user_tmp.to_str().unwrap(),
                r"\\attacker.invalid\share",
                expected_user.clone(),
            ),
            (
                "hostile_temp_falls_back_to_valid_tmp",
                r"\\attacker.invalid\share",
                valid_user_tmp.to_str().unwrap(),
                expected_user,
            ),
        ] {
            let inherited = vec![
                (OsString::from("TEMP"), OsString::from(temp_val)),
                (OsString::from("TMP"), OsString::from(tmp_val)),
            ];
            let chosen = safe_fallback_temp_dir_with(
                &inherited,
                Some(&valid_local_tmp),
                None,
                crate::utils::known_folders::validate_temp_dir,
            )
            .expect("validated fallback must resolve");
            assert_eq!(chosen, expected, "case={case}");
        }

        let _ = std::fs::remove_dir(&junction);
    }

    #[cfg(windows)]
    #[test]
    fn resolve_child_temp_dir_seam_respects_policy_elevation_acl_and_junctions() {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let base = crate::utils::test_tmp::TempDir::new("cmd_child_temp_seam");
        let fallback = base.create_dir("fallback_tmp");
        let sys_temp = base.create_dir("sim_system_temp");
        let victim = base.create_dir("victim");

        // 1. Standard + elevated + sandbox root creates and pins `<root>\tmp`.
        let sandbox_root = base.join("WinMedic_standard");
        {
            let resolved = resolve_child_temp_dir_at(
                Some(&sandbox_root),
                Some(&sys_temp),
                Some(fallback.clone()),
                ChildTempPolicy::Standard,
                true,
                false,
            )
            .expect("standard sandbox temp resolves");
            assert!(crate::utils::acl::same_final_path(
                &sandbox_root.join("tmp"),
                &resolved.path
            ));
            assert!(resolved.pinned.is_some());
            assert!(
                std::fs::rename(sandbox_root.join("tmp"), sandbox_root.join("tmp_moved")).is_err(),
                "pinned temp dir must block rename while handle is held"
            );
        }

        // 2. Standard + elevated + require_admin_acl=true rejects user-owned
        //    sandbox dirs without creating `tmp` and falls back cleanly.
        let user_root = base.create_dir("WinMedic_user_owned");
        let rejected = resolve_child_temp_dir_at(
            Some(&user_root),
            Some(&sys_temp),
            Some(fallback.clone()),
            ChildTempPolicy::Standard,
            true,
            true,
        )
        .expect("falls back when user-owned root fails admin ACL check");
        assert_eq!(rejected.path, fallback);
        assert!(rejected.pinned.is_none());
        assert!(
            !user_root.join("tmp").exists(),
            "must not create tmp inside untrusted user-owned root"
        );

        // 3. Standard + elevated + junction at app_root rejects junction
        //    without creating `tmp` in victim and falls back to pinned sys_temp.
        let junction_root = base.join("WinMedic_junc");
        let made = std::process::Command::new(system_program("cmd.exe").unwrap())
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&junction_root)
            .arg(&victim)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .unwrap();
        assert!(made.status.success());

        let junc_res = resolve_child_temp_dir_at(
            Some(&junction_root),
            Some(&sys_temp),
            Some(fallback.clone()),
            ChildTempPolicy::Standard,
            true,
            false,
        )
        .expect("falls back to verified system_temp when app_root is a junction");
        assert!(crate::utils::acl::same_final_path(
            &sys_temp,
            &junc_res.path
        ));
        assert!(junc_res.pinned.is_some());
        assert!(
            !victim.join("tmp").exists(),
            "must never create tmp inside junction target"
        );
        drop(junc_res);
        let _ = std::fs::remove_dir(&junction_root);

        // 4. NoCreateAppTmp + elevated prefers existing sys_temp and never
        //    creates a deleted/missing app_root.
        let missing_root = base.join("WinMedic_deleted");
        let no_create_res = resolve_child_temp_dir_at(
            Some(&missing_root),
            Some(&sys_temp),
            Some(fallback.clone()),
            ChildTempPolicy::NoCreateAppTmp,
            true,
            false,
        )
        .expect("NoCreateAppTmp resolves to existing system_temp");
        assert!(crate::utils::acl::same_final_path(
            &sys_temp,
            &no_create_res.path
        ));
        assert!(!missing_root.exists());
        drop(no_create_res);

        // 5. NoCreateAppTmp + elevated + missing sys_temp reuses existing
        //    `<root>\tmp` if present, without creating anything if absent.
        let existing_only_res = resolve_child_temp_dir_at(
            Some(&sandbox_root),
            Some(&base.join("no_sys_temp")),
            Some(fallback.clone()),
            ChildTempPolicy::NoCreateAppTmp,
            true,
            false,
        )
        .expect("NoCreateAppTmp reuses existing app tmp");
        assert!(crate::utils::acl::same_final_path(
            &sandbox_root.join("tmp"),
            &existing_only_res.path
        ));
        drop(existing_only_res);

        // 6. Unelevated never touches app_root or sys_temp and returns fallback.
        let unelevated_root = base.join("WinMedic_unelevated");
        let unelevated = resolve_child_temp_dir_at(
            Some(&unelevated_root),
            Some(&sys_temp),
            Some(fallback.clone()),
            ChildTempPolicy::Standard,
            false,
            true,
        )
        .expect("unelevated returns fallback");
        assert_eq!(unelevated.path, fallback);
        assert!(unelevated.pinned.is_none());
        assert!(!unelevated_root.exists());
    }

    const ENV_AUDIT_REPORT: &str = "WINMEDIC_ENV_AUDIT_REPORT";
    const ENV_AUDIT_CANARY: &str = "WINMEDIC_UNTRUSTED_CANARY";

    /// Spawns the test binary with hostile inherited variables and verifies
    /// that real `cmd.exe` and `powershell.exe` children started through
    /// `run_cmd` / `run_powershell` receive only the curated environment while
    /// PowerShell CIM/WMI remains functional. Windowless, zero OS side effects.
    #[cfg(windows)]
    #[test]
    fn spawned_children_receive_curated_env_and_drop_untrusted_vars() {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let dir = crate::utils::test_tmp::TempDir::new("cmd_curated_env_child");
        let report = dir.join("env_audit.txt");
        let mut hostile_path = OsString::from(r"C:\WinMedicFakeUserBin;");
        if let Some(existing) = std::env::var_os("PATH") {
            hostile_path.push(existing);
        }

        let (_, test_module) = module_path!().split_once("::").expect("a crate path");
        let status = std::process::Command::new(std::env::current_exe().expect("the test binary"))
            .args([
                "--exact",
                &format!("{test_module}::inspect_curated_child_env_helper"),
                "--ignored",
                "--test-threads=1",
                "-q",
            ])
            .env(ENV_AUDIT_REPORT, &report)
            .env(ENV_AUDIT_CANARY, "must-not-leak")
            .env("COR_ENABLE_PROFILING", "1")
            .env("PSExecutionPolicyPreference", "Bypass")
            .env("PSModulePath", r"C:\WinMedicFakeUserModules")
            .env("PATHEXT", ".VBS;.JS;.EVIL")
            .env("ProgramFiles", r"C:\WinMedicSpoofedProgramFiles")
            .env("TEMP", r"\\attacker.invalid\share\tmp")
            .env("TMP", r"C:\Windows\System32")
            .env("PATH", &hostile_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status()
            .expect("the test binary starts");

        assert!(status.success(), "child env audit helper failed");
        let content = std::fs::read_to_string(&report).expect("audit report written");

        let mut cmd_vars = std::collections::BTreeMap::<String, String>::new();
        let mut ps_fields = std::collections::BTreeMap::<String, String>::new();
        let mut section = "";
        for line in content.lines() {
            match line.trim() {
                "[CMD]" => section = "cmd",
                "[PS]" => section = "ps",
                "" => {}
                other => {
                    if let Some((k, v)) = other.split_once('=') {
                        match section {
                            "cmd" => {
                                cmd_vars.insert(k.to_ascii_uppercase(), v.to_string());
                            }
                            "ps" => {
                                ps_fields.insert(k.to_string(), v.to_string());
                            }
                            _ => {}
                        }
                    }
                }
            }
        }

        // Verify cmd.exe child dropped hostile vars and received curated system PATH.
        assert!(!cmd_vars.contains_key(ENV_AUDIT_CANARY));
        assert!(!cmd_vars.contains_key("COR_ENABLE_PROFILING"));
        assert!(!cmd_vars.contains_key("PSEXECUTIONPOLICYPREFERENCE"));
        assert!(!cmd_vars.contains_key("PSMODULEPATH"));
        let cmd_path = cmd_vars.get("PATH").expect("cmd.exe PATH present");
        assert!(
            !cmd_path
                .to_ascii_lowercase()
                .contains("winmedicfakeuserbin"),
            "cmd.exe PATH inherited untrusted entry: {cmd_path}"
        );
        assert!(cmd_vars.contains_key("SYSTEMROOT"));
        assert!(cmd_vars.contains_key("COMSPEC"));
        assert_eq!(
            cmd_vars.get("PATHEXT").map(String::as_str),
            Some(DEFAULT_PATHEXT)
        );
        let cmd_pf = cmd_vars
            .get("PROGRAMFILES")
            .expect("cmd.exe ProgramFiles present");
        assert!(
            !cmd_pf.eq_ignore_ascii_case(r"C:\WinMedicSpoofedProgramFiles"),
            "cmd.exe ProgramFiles inherited spoofed value: {cmd_pf}"
        );
        let cmd_temp = cmd_vars.get("TEMP").expect("cmd.exe TEMP present");
        assert!(
            !cmd_temp.starts_with(r"\\") && !cmd_temp.eq_ignore_ascii_case(r"C:\Windows\System32"),
            "cmd.exe TEMP inherited hostile fallback: {cmd_temp}"
        );
        assert_eq!(cmd_vars.get("TEMP"), cmd_vars.get("TMP"));

        // Verify PowerShell child dropped hostile vars, pinned PSModulePath
        // (PowerShell 5.1 itself prepends `Program Files\WindowsPowerShell\Modules`
        // while keeping user paths out), and executed a real CIM/WMI query.
        assert_eq!(ps_fields.get("CANARY").map(String::as_str), Some(""));
        assert_eq!(ps_fields.get("COR").map(String::as_str), Some(""));
        assert_eq!(ps_fields.get("POLICY").map(String::as_str), Some(""));
        let expected_sys_modules = powershell_module_path(&system_program("powershell").unwrap())
            .expect("PowerShell module path");
        let ps_module_entries: Vec<PathBuf> = std::env::split_paths(
            ps_fields
                .get("PSMODULEPATH")
                .expect("PowerShell PSModulePath reported"),
        )
        .collect();
        assert!(
            ps_module_entries.iter().any(|entry| entry
                .as_os_str()
                .eq_ignore_ascii_case(&expected_sys_modules)),
            "pinned System32 Modules path missing: {ps_module_entries:?}"
        );
        assert!(
            !ps_module_entries.iter().any(|entry| {
                entry
                    .to_string_lossy()
                    .eq_ignore_ascii_case(r"C:\WinMedicFakeUserModules")
            }),
            "inherited PSModulePath leaked into PowerShell: {ps_module_entries:?}"
        );
        assert!(
            !ps_fields
                .get("CIM_CAPTION")
                .map(String::as_str)
                .unwrap_or("")
                .is_empty(),
            "PowerShell CIM query returned empty caption: {ps_fields:?}"
        );
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "started by spawned_children_receive_curated_env_and_drop_untrusted_vars"]
    fn inspect_curated_child_env_helper() {
        let Some(report) = std::env::var_os(ENV_AUDIT_REPORT).map(PathBuf::from) else {
            return;
        };
        let runtime = tokio::runtime::Runtime::new().expect("a runtime");
        let (cmd_out, ps_out) = runtime.block_on(async {
            let cmd_out = run_cmd("cmd.exe", &["/c", "set"], Duration::from_secs(30))
                .await
                .expect("cmd.exe runs");
            let ps_script = format!(
                concat!(
                    "$os = (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).Caption; ",
                    "\"CANARY=$($env:{canary})\"; ",
                    "\"COR=$($env:COR_ENABLE_PROFILING)\"; ",
                    "\"POLICY=$($env:PSExecutionPolicyPreference)\"; ",
                    "\"PSMODULEPATH=$($env:PSModulePath)\"; ",
                    "\"CIM_CAPTION=$os\""
                ),
                canary = ENV_AUDIT_CANARY
            );
            let ps_out = run_powershell(&ps_script, Duration::from_secs(60))
                .await
                .expect("powershell runs");
            (cmd_out, ps_out)
        });
        assert!(cmd_out.success, "cmd.exe failed: {}", cmd_out.stderr);
        assert!(ps_out.success, "powershell failed: {}", ps_out.stderr);
        let combined = format!("[CMD]\n{}\n[PS]\n{}\n", cmd_out.stdout, ps_out.stdout);
        std::fs::write(report, combined).expect("report written");
    }
}
