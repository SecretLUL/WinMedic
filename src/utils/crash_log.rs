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
    use crate::utils::test_tmp::TempDir;
    use chrono::TimeZone;

    fn report(sec: i64) -> Report {
        let t = FixedOffset::east_opt(2 * 3600).unwrap();
        let time = t.with_ymd_and_hms(2026, 10, 12, 22, 41, 7).unwrap();
        Report {
            time: time + chrono::Duration::seconds(sec),
            version: "0.11.0".into(),
            windows: "Windows 11 Pro 25H2, build 26200.9550".into(),
            mode: "window".into(),
            thread: "worker".into(),
            running: Some("check 'storage'".into()),
            location: r"src\lib.rs:1:1".into(),
            message: "boom".into(),
            stack: vec!["winmedic.exe+0x1a".into()],
        }
    }

    #[cfg(windows)]
    fn make_junction(link: &Path, target: &Path) {
        use std::os::windows::process::CommandExt;
        let cmd = crate::utils::cmd::system_program("cmd.exe").unwrap();
        let args = ["/d", "/c", "mklink", "/J"];
        let out = std::process::Command::new(cmd)
            .args(args)
            .arg(link)
            .arg(target)
            .creation_flags(0x0800_0000)
            .output()
            .unwrap();
        assert!(out.status.success());
    }

    #[tokio::test]
    async fn render_retention_version_and_scope() {
        let rendered = report(0).render();
        assert!(rendered.contains("WinMedic 0.11.0 panicked\n"));
        assert_eq!(
            describe_windows("Windows 10 Pro", "25H2", "26200", Some(9550)),
            "Windows 11 Pro 25H2, build 26200.9550"
        );
        assert!(windows_build().starts_with("Windows"));

        let dir = TempDir::new("crash_log_keep");
        for s in 0..7 {
            write(dir.path(), &report(s), "42-1").unwrap();
        }
        std::fs::write(dir.join("audit.log"), "x").unwrap();
        assert_eq!(crash_logs(dir.path()).len(), 5);
        assert!(dir.join("audit.log").exists());
        let same = TempDir::new("crash_log_same");
        write(same.path(), &report(0), "42-1").unwrap();
        write(same.path(), &report(0), "42-2").unwrap();
        assert_eq!(crash_logs(same.path()).len(), 2);

        let r = Running::new("storage");
        let s = r.clone();
        let got = r
            .scope(async move {
                s.set_step("temp");
                running_now()
            })
            .await;
        assert_eq!(got.as_deref(), Some("storage, at \"temp\""));
        assert_eq!(running_now(), None);
    }

    #[cfg(windows)]
    #[test]
    fn stack_and_junction_guards() {
        let exe = std::env::current_exe().unwrap();
        let name = exe.file_name().unwrap().to_string_lossy().into_owned();
        assert!(stack().iter().any(|f| f.starts_with(&format!("{name}+0x"))));

        let root = TempDir::new("crash_log_junction");
        let victim = root.create_dir(r"victim\logs");
        std::fs::write(victim.join("keep.txt"), "ok").unwrap();
        let link = root.join("link");
        make_junction(&link, &root.join("victim"));
        assert_eq!(
            write(&link, &report(0), "1-1").unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            write(&link.join("logs"), &report(0), "1-1")
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert!(crash_logs(&victim).is_empty());
        std::fs::remove_dir(&link).unwrap();

        let logs = root.create_dir("logs");
        let old = logs.join("crash-20000101-000000-1-1.log");
        make_junction(&old, &victim);
        for s in 0..6 {
            write(&logs, &report(s), "42-1").unwrap();
        }
        assert_eq!(crash_logs(&logs).len(), 5);
        assert!(old.symlink_metadata().is_ok() && victim.join("keep.txt").exists());
        std::fs::remove_dir(&old).unwrap();
    }
}
