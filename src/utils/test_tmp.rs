//! Shared RAII temporary directory helper for unit and integration tests.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(1);

/// A unique temporary directory deleted automatically when dropped.
#[derive(Debug)]
pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    /// Create a fresh directory under `std::env::temp_dir()` tagged with `label`.
    pub fn new(label: &str) -> Self {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let safe_label: String = label
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let path = std::env::temp_dir().join(format!(
            "winmedic_{safe_label}_{}_{}_{}",
            std::process::id(),
            seq,
            nanos
        ));
        std::fs::create_dir_all(&path).expect("failed to create temp dir");
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn join(&self, rel: impl AsRef<Path>) -> PathBuf {
        self.path.join(rel)
    }

    pub fn create_dir(&self, rel: impl AsRef<Path>) -> PathBuf {
        let full = self.path.join(rel);
        std::fs::create_dir_all(&full).expect("failed to create subdir");
        full
    }

    pub fn write_file(&self, rel: impl AsRef<Path>, contents: impl AsRef<[u8]>) -> PathBuf {
        let full = self.path.join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).expect("failed to create parent dir");
        }
        std::fs::write(&full, contents).expect("failed to write temp file");
        full
    }

    pub fn names(&self) -> Vec<String> {
        let mut found: Vec<String> = std::fs::read_dir(&self.path)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        found.sort();
        found
    }
}

/// Create an NTFS directory junction `link -> target` without opening a window.
#[cfg(windows)]
pub fn create_junction(link: &Path, target: &Path) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let cmd = crate::utils::cmd::system_program("cmd.exe").expect("cmd.exe in System32");
    let out = std::process::Command::new(cmd)
        .args(["/d", "/c", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .expect("cmd.exe mklink /J failed to start");
    assert!(
        out.status.success(),
        "mklink /J failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Test-only guard denying read/list on `parent` so unelevated tests simulate admin-only roots.
#[cfg(all(windows, test))]
pub(crate) struct DenyReadDirGuard {
    parent: PathBuf,
}

#[cfg(all(windows, test))]
impl DenyReadDirGuard {
    fn icacls(target: &Path, args: &[&str]) -> bool {
        use std::os::windows::process::CommandExt;
        crate::utils::cmd::system_program("icacls.exe")
            .and_then(|p| {
                std::process::Command::new(p)
                    .arg(target)
                    .args(args)
                    .creation_flags(0x0800_0000)
                    .output()
                    .map_err(|e| e.to_string())
            })
            .is_ok_and(|o| o.status.success())
    }

    pub(crate) fn apply(restricted_parent: &Path, readable_children: &[&Path]) -> Self {
        for child in readable_children {
            assert!(Self::icacls(child, &["/inheritance:d", "/Q"]));
        }
        assert!(Self::icacls(
            restricted_parent,
            &["/deny", "*S-1-1-0:(RD,REA,RA,RC)", "/Q"]
        ));
        Self {
            parent: restricted_parent.to_path_buf(),
        }
    }
}

#[cfg(all(windows, test))]
impl Drop for DenyReadDirGuard {
    fn drop(&mut self) {
        let _ = Self::icacls(&self.parent, &["/remove:d", "*S-1-1-0", "/Q"]);
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn temp_dir_creates_files_and_cleans_up_on_drop() {
        let created;
        {
            let dir = TempDir::new("raii");
            let file = dir.write_file("sub/test.txt", "hello");
            assert_eq!(std::fs::read_to_string(&file).unwrap(), "hello");
            created = dir.path().to_path_buf();
            assert!(created.exists());
        }
        assert!(!created.exists());
    }
}
