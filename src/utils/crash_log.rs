//! Crash log writer for panics (GUI detaches stdio so stderr is unavailable).

use chrono::{DateTime, FixedOffset};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

pub const KEEP: usize = 5;
const FILE_PREFIX: &str = "crash-";
const FILE_SUFFIX: &str = ".log";
const MAX_FRAMES: usize = 128;

// Prevents filename collisions when two panics occur within the same second.
static PANICS: AtomicU32 = AtomicU32::new(0);

tokio::task_local! {
    static RUNNING: Running;
}

/// Active check/repair context recorded in crash logs.
#[derive(Clone, Debug)]
pub struct Running {
    what: Arc<str>,
    step: Arc<Mutex<String>>,
}

impl Running {
    pub fn new(what: impl Into<String>) -> Self {
        Self {
            what: what.into().into(),
            step: Arc::default(),
        }
    }

    pub fn set_step(&self, step: &str) {
        if let Ok(mut current) = self.step.lock() {
            current.clear();
            current.push_str(step);
        }
    }

    pub async fn scope<F: Future>(self, future: F) -> F::Output {
        RUNNING.scope(self, future).await
    }

    // Use try_lock so panicking while updating `step` cannot deadlock.
    fn describe(&self) -> String {
        match self.step.try_lock() {
            Ok(step) if !step.is_empty() => format!("{}, at \"{}\"", self.what, step),
            _ => self.what.to_string(),
        }
    }
}

pub fn running_now() -> Option<String> {
    RUNNING.try_with(Running::describe).ok()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub time: DateTime<FixedOffset>,
    pub version: String,
    pub windows: String,
    pub mode: String,
    pub thread: String,
    pub running: Option<String>,
    pub location: String,
    pub message: String,
    pub stack: Vec<String>,
}

impl Report {
    pub fn render(&self) -> String {
        let mut text = format!(
            "WinMedic {} panicked\nTime: {}\nWindows: {}\nMode: {}\nThread: {}\nRunning: {}\nLocation: {}\n\nMessage:\n",
            self.version,
            self.time.format("%Y-%m-%d %H:%M:%S %:z"),
            self.windows,
            self.mode,
            self.thread,
            self.running
                .as_deref()
                .unwrap_or("nothing the engine named"),
            self.location,
        );
        for line in self.message.lines() {
            text.push_str("  ");
            text.push_str(line);
            text.push('\n');
        }
        text.push_str(
            "\nStack (return addresses; scripts/resolve-crash-log.ps1 and the release's PDB resolve them):\n",
        );
        for frame in &self.stack {
            text.push_str("  ");
            text.push_str(frame);
            text.push('\n');
        }
        text
    }

    fn file_name(&self, id: &str) -> String {
        format!(
            "{FILE_PREFIX}{}-{id}{FILE_SUFFIX}",
            self.time.format("%Y%m%d-%H%M%S")
        )
    }
}

/// Install the panic hook. Only `main` should call this.
pub fn install(dir: PathBuf, mode: &'static str) {
    let windows = windows_build();
    let rust_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let report = Report {
            time: chrono::Local::now().fixed_offset(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            windows: windows.clone(),
            mode: mode.to_string(),
            thread: std::thread::current()
                .name()
                .unwrap_or("unnamed")
                .to_string(),
            running: running_now(),
            location: info.location().map(ToString::to_string).unwrap_or_default(),
            message: info
                .payload_as_str()
                .unwrap_or("(the panic carries no text)")
                .to_string(),
            stack: stack(),
        };
        let panic = PANICS.fetch_add(1, Ordering::Relaxed) + 1;
        let _ = write(&dir, &report, &format!("{}-{panic}", std::process::id()));
        rust_hook(info);
    }));
}

/// Write `report` into pinned `dir` and retain only the newest [`KEEP`] crash logs.
pub fn write(dir: &Path, report: &Report, id: &str) -> std::io::Result<PathBuf> {
    let (_pinned_dir, canonical_dir) = crate::utils::fs_stats::open_pinned_dir(dir, true)?;
    let file_name = report.file_name(id);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    let mut file = crate::utils::fs_stats::open_verified_file(
        &canonical_dir,
        std::ffi::OsStr::new(&file_name),
        &mut opts,
        0,
    )?;
    std::io::Write::write_all(&mut file, report.render().as_bytes())?;
    let logs = crash_logs_in_dir(&canonical_dir);
    for old in &logs[..logs.len().saturating_sub(KEEP)] {
        if let Some(name) = old.file_name() {
            let _ = crate::utils::fs_stats::remove_verified_file(&canonical_dir, name);
        }
    }
    Ok(dir.join(file_name))
}

pub fn crash_logs(dir: &Path) -> Vec<PathBuf> {
    let Ok((_pinned_dir, canonical_dir)) = crate::utils::fs_stats::open_pinned_dir(dir, false)
    else {
        return Vec::new();
    };
    crash_logs_in_dir(&canonical_dir)
}

fn crash_logs_in_dir(dir: &Path) -> Vec<PathBuf> {
    let mut logs: Vec<PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            crate::utils::fs_stats::is_plain_file(path)
                && path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| {
                        name.starts_with(FILE_PREFIX) && name.ends_with(FILE_SUFFIX)
                    })
        })
        .collect();
    logs.sort();
    logs
}

pub fn windows_build() -> String {
    use winreg::RegKey;
    use winreg::enums::HKEY_LOCAL_MACHINE;

    let Ok(key) = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")
    else {
        return "unknown".to_string();
    };
    let text = |name: &str| key.get_value::<String, _>(name).unwrap_or_default();
    let release = Some(text("DisplayVersion"))
        .filter(|release| !release.is_empty())
        .unwrap_or_else(|| text("ReleaseId"));
    describe_windows(
        &text("ProductName"),
        &release,
        &text("CurrentBuild"),
        key.get_value::<u32, _>("UBR").ok(),
    )
}

// ProductName still reports "Windows 10" on Windows 11; build >= 22000 distinguishes them.
fn describe_windows(product: &str, release: &str, build: &str, revision: Option<u32>) -> String {
    let mut text = match build.parse::<u32>() {
        Ok(number) if number >= 22000 => product.replacen("Windows 10", "Windows 11", 1),
        _ => product.to_string(),
    };
    if !release.is_empty() {
        text.push(' ');
        text.push_str(release);
    }
    if !build.is_empty() {
        text.push_str(", build ");
        text.push_str(build);
        if let Some(revision) = revision {
            text.push_str(&format!(".{revision}"));
        }
    }
    text
}

/// Capture return addresses as `module+offset` (file names only, no user paths).
#[cfg(windows)]
fn stack() -> Vec<String> {
    use windows_sys::Win32::System::Diagnostics::Debug::RtlCaptureStackBackTrace;

    let mut addresses = [std::ptr::null_mut(); MAX_FRAMES];
    let captured = unsafe {
        RtlCaptureStackBackTrace(
            0,
            MAX_FRAMES as u32,
            addresses.as_mut_ptr(),
            std::ptr::null_mut(),
        )
    };
    addresses[..usize::from(captured)]
        .iter()
        .map(|&address| frame(address))
        .collect()
}

#[cfg(not(windows))]
fn stack() -> Vec<String> {
    Vec::new()
}

#[cfg(windows)]
fn frame(address: *mut std::ffi::c_void) -> String {
    use windows_sys::Win32::System::LibraryLoader::{
        GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
        GetModuleFileNameW, GetModuleHandleExW,
    };

    let mut module = std::ptr::null_mut();
    // UNCHANGED_REFCOUNT avoids taking a module reference that must be released.
    let found = unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            address as *const u16,
            &mut module,
        )
    } != 0;
    if !found {
        return format!("{address:p}");
    }
    let mut path = [0u16; 1024];
    let len = unsafe { GetModuleFileNameW(module, path.as_mut_ptr(), path.len() as u32) } as usize;
    let path = String::from_utf16_lossy(&path[..len.min(path.len())]);
    let name = path.rsplit('\\').next().unwrap_or_default();
    format!("{name}+{:#x}", address as usize - module as usize)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn report() -> Report {
        Report {
            time: FixedOffset::east_opt(2 * 3600)
                .unwrap()
                .with_ymd_and_hms(2026, 10, 12, 22, 41, 7)
                .unwrap(),
            version: "0.11.0".to_string(),
            windows: "Windows 11 Pro 25H2, build 26200.9550".to_string(),
            mode: "window".to_string(),
            thread: "tokio-runtime-worker".to_string(),
            running: Some("check 'storage', at \"Scanning %TEMP%\"".to_string()),
            location: r"src\modules\storage.rs:120:9".to_string(),
            message: "assertion failed\n  left: 1\n right: 2".to_string(),
            stack: vec![
                "winmedic.exe+0x1a2b3c".to_string(),
                "ntdll.dll+0x2c1f4".to_string(),
            ],
        }
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir()
                .join(format!("winmedic_crash_log_{name}_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_report_reads_one_field_to_a_line() {
        assert_eq!(
            report().render(),
            "WinMedic 0.11.0 panicked\n\
             Time: 2026-10-12 22:41:07 +02:00\n\
             Windows: Windows 11 Pro 25H2, build 26200.9550\n\
             Mode: window\n\
             Thread: tokio-runtime-worker\n\
             Running: check 'storage', at \"Scanning %TEMP%\"\n\
             Location: src\\modules\\storage.rs:120:9\n\
             \n\
             Message:\n\
             \x20 assertion failed\n\
             \x20   left: 1\n\
             \x20  right: 2\n\
             \n\
             Stack (return addresses; scripts/resolve-crash-log.ps1 and the release's PDB resolve them):\n\
             \x20 winmedic.exe+0x1a2b3c\n\
             \x20 ntdll.dll+0x2c1f4\n"
        );
    }

    #[test]
    fn a_panic_outside_the_engine_names_nothing() {
        let text = Report {
            running: None,
            ..report()
        }
        .render();
        assert!(text.contains("\nRunning: nothing the engine named\n"));
    }

    #[test]
    fn the_newest_five_crash_logs_are_kept() {
        let dir = TempDir::new("keep");
        let base = report();
        for second in 0..7 {
            let report = Report {
                time: base.time + chrono::Duration::seconds(second),
                ..base.clone()
            };
            write(&dir.0, &report, "4242-1").unwrap();
        }
        // Not a crash log: left alone.
        std::fs::write(dir.0.join("audit.log"), "x").unwrap();

        let names: Vec<String> = crash_logs(&dir.0)
            .iter()
            .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            names,
            [
                "crash-20261012-224109-4242-1.log",
                "crash-20261012-224110-4242-1.log",
                "crash-20261012-224111-4242-1.log",
                "crash-20261012-224112-4242-1.log",
                "crash-20261012-224113-4242-1.log",
            ]
        );
        assert!(dir.0.join("audit.log").exists());
        assert_eq!(
            std::fs::read_to_string(dir.0.join("crash-20261012-224113-4242-1.log")).unwrap(),
            Report {
                time: base.time + chrono::Duration::seconds(6),
                ..base
            }
            .render()
        );
    }

    /// The repair's and the window's panic of the release test came within
    /// one second; the first log was lost while the name had only the time
    /// and the process.
    #[test]
    fn two_panics_of_one_second_leave_two_logs() {
        let dir = TempDir::new("same_second");
        write(&dir.0, &report(), "4242-1").unwrap();
        write(&dir.0, &report(), "4242-2").unwrap();
        assert_eq!(crash_logs(&dir.0).len(), 2);
    }

    #[test]
    fn windows_11_is_told_from_windows_10_by_its_build() {
        // The values of the development PC.
        assert_eq!(
            describe_windows("Windows 10 Pro", "25H2", "26200", Some(9550)),
            "Windows 11 Pro 25H2, build 26200.9550"
        );
        assert_eq!(
            describe_windows("Windows 10 Pro", "22H2", "19045", Some(6456)),
            "Windows 10 Pro 22H2, build 19045.6456"
        );
        assert_eq!(
            describe_windows("Windows Server 2025 Datacenter", "24H2", "26100", None),
            "Windows Server 2025 Datacenter 24H2, build 26100"
        );
    }

    #[test]
    fn the_windows_build_is_read_from_the_registry() {
        let build = windows_build();
        assert!(build.starts_with("Windows"), "{build}");
        assert!(build.contains(", build "), "{build}");
    }

    #[tokio::test]
    async fn a_task_names_what_it_runs_and_its_last_step() {
        assert_eq!(running_now(), None);

        let running = Running::new("check 'storage'");
        let steps = running.clone();
        let named = running
            .scope(async move {
                let before = running_now();
                steps.set_step("Scanning %TEMP%");
                (before, running_now())
            })
            .await;
        assert_eq!(
            named,
            (
                Some("check 'storage'".to_string()),
                Some("check 'storage', at \"Scanning %TEMP%\"".to_string())
            )
        );
        assert_eq!(running_now(), None);
    }

    #[cfg(windows)]
    #[test]
    fn the_stack_names_modules_by_file_name_and_offset() {
        let stack = stack();
        let exe = std::env::current_exe().unwrap();
        let exe = exe.file_name().unwrap().to_string_lossy().into_owned();
        assert!(
            stack
                .iter()
                .any(|frame| frame.starts_with(&format!("{exe}+0x"))),
            "{stack:?}"
        );
        assert!(stack.iter().all(|frame| !frame.contains('\\')), "{stack:?}");
    }

    #[cfg(windows)]
    fn make_junction(link: &Path, target: &Path) {
        use std::os::windows::process::CommandExt;

        let made =
            std::process::Command::new(crate::utils::cmd::system_program("cmd.exe").unwrap())
                .args(["/d", "/c", "mklink", "/J"])
                .arg(link)
                .arg(target)
                .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
                .output()
                .unwrap();
        assert!(made.status.success(), "{made:?}");
    }

    #[cfg(windows)]
    #[test]
    fn write_rejects_junction_dir_and_junction_ancestor() {
        let root = TempDir::new("junction_dir");
        let victim = root.0.join("victim");
        std::fs::create_dir_all(victim.join("logs")).unwrap();
        let link = root.0.join("link");
        make_junction(&link, &victim);

        let err = write(&link, &report(), "1-1").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        let err = write(&link.join("logs"), &report(), "1-1").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(crash_logs(&victim).is_empty());
        assert!(crash_logs(&victim.join("logs")).is_empty());
        assert!(crash_logs(&link).is_empty());

        std::fs::remove_dir(&link).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn pruning_ignores_and_does_not_delete_planted_junction_entries() {
        let root = TempDir::new("junction_prune");
        let log_dir = root.0.join("logs");
        let victim = root.0.join("victim");
        std::fs::create_dir_all(&log_dir).unwrap();
        std::fs::create_dir_all(&victim).unwrap();
        std::fs::write(victim.join("keep.txt"), "precious").unwrap();

        let old_link = log_dir.join("crash-20000101-000000-1-1.log");
        let new_link = log_dir.join("crash-20991231-235959-1-1.log");
        make_junction(&old_link, &victim);
        make_junction(&new_link, &victim);

        let base = report();
        for second in 0..6 {
            let report = Report {
                time: base.time + chrono::Duration::seconds(second),
                ..base.clone()
            };
            write(&log_dir, &report, "4242-1").unwrap();
        }

        let names: Vec<String> = crash_logs(&log_dir)
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            names,
            [
                "crash-20261012-224108-4242-1.log",
                "crash-20261012-224109-4242-1.log",
                "crash-20261012-224110-4242-1.log",
                "crash-20261012-224111-4242-1.log",
                "crash-20261012-224112-4242-1.log",
            ]
        );
        assert!(old_link.symlink_metadata().is_ok());
        assert!(new_link.symlink_metadata().is_ok());
        assert!(victim.join("keep.txt").exists());

        std::fs::remove_dir(&old_link).unwrap();
        std::fs::remove_dir(&new_link).unwrap();
    }
}
