//! Offline Windows target validation and path normalization helpers.

use std::path::{Path, PathBuf};

/// Validated paths for an offline Windows installation (e.g. `D:\Windows`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfflineTarget {
    /// Path to the offline Windows directory (e.g. `D:\Windows`).
    pub windows_dir: PathBuf,
    /// Root volume/mount directory passed to `DISM /Image:<root>` (e.g. `D:\`).
    pub image_root: PathBuf,
    /// Boot drive/directory passed to `sfc /OFFBOOTDIR=<boot>` (e.g. `D:\`).
    pub boot_dir: PathBuf,
}

impl OfflineTarget {
    /// Validate `windows_dir` on disk and derive `image_root` and `boot_dir`.
    ///
    /// Rejects missing directories, the currently running Windows directory,
    /// non-`Windows` leaf folders (such as `Windows.old`, since `DISM /Image:<root>`
    /// always targets `<root>\Windows`), paths whose derived image/boot root is
    /// the live OS root, and paths lacking `System32\config\SYSTEM` or
    /// `System32\config\SOFTWARE`.
    pub fn from_windows_dir(windows_dir: &Path) -> Result<Self, String> {
        Self::from_windows_dir_against(windows_dir, &crate::utils::cmd::windows_root())
    }

    pub(super) fn from_windows_dir_against(
        windows_dir: &Path,
        live_windows_dir: &Path,
    ) -> Result<Self, String> {
        if windows_dir.as_os_str().is_empty() {
            return Err("Offline Windows directory path cannot be empty.".to_string());
        }
        if !windows_dir.is_dir() {
            return Err(format!(
                "Offline Windows directory '{}' does not exist or is not a directory.",
                windows_dir.display()
            ));
        }
        let canonical = std::fs::canonicalize(windows_dir).map_err(|e| {
            format!(
                "Could not resolve offline Windows directory '{}': {e}",
                windows_dir.display()
            )
        })?;
        if is_live_windows_dir_against(&canonical, live_windows_dir) {
            return Err(format!(
                "'{}' is the currently running Windows installation. Run WinMedic without --offline to diagnose the live OS.",
                windows_dir.display()
            ));
        }

        let cleaned = trim_trailing_separator(&canonical);
        let leaf_is_windows = cleaned
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.eq_ignore_ascii_case("windows"));
        if !leaf_is_windows {
            return Err(format!(
                "'{}' must point to a 'Windows' directory (for example D:\\Windows); DISM /Image:<root> always targets <root>\\Windows, so folders such as Windows.old cannot be targeted safely.",
                windows_dir.display()
            ));
        }

        let root = cleaned
            .parent()
            .filter(|p| !p.as_os_str().is_empty() && !format_root_arg(p).is_empty())
            .map(Path::to_path_buf)
            .ok_or_else(|| {
                format!(
                    "Could not derive the volume root from '{}'. Pass the Windows folder (for example D:\\Windows).",
                    windows_dir.display()
                )
            })?;

        if is_live_os_root_against(&root, live_windows_dir) {
            return Err(format!(
                "'{}' derives image/boot root '{}', which is the currently running Windows installation's root. Target an offline volume instead.",
                windows_dir.display(),
                format_root_arg(&root)
            ));
        }

        let config_dir = canonical.join("System32").join("config");
        if !config_dir.is_dir() {
            return Err(format!(
                "'{}' does not look like a Windows installation: '{}' was not found.",
                windows_dir.display(),
                config_dir.display()
            ));
        }
        for hive in ["SYSTEM", "SOFTWARE"] {
            let hive_path = config_dir.join(hive);
            if !hive_path.is_file() {
                return Err(format!(
                    "Offline registry hive '{}' was not found under '{}'.",
                    hive,
                    config_dir.display()
                ));
            }
        }

        Ok(Self {
            windows_dir: cleaned,
            image_root: root.clone(),
            boot_dir: root,
        })
    }

    /// Construct an [`OfflineTarget`] from explicit paths without touching the
    /// filesystem (for deterministic unit tests).
    pub fn from_parts(windows_dir: PathBuf, image_root: PathBuf, boot_dir: PathBuf) -> Self {
        Self {
            windows_dir: trim_trailing_separator(&windows_dir),
            image_root,
            boot_dir,
        }
    }

    /// Formatted `<root>` argument for `DISM /Image:<root>`.
    pub fn image_root_arg(&self) -> String {
        format_root_arg(&self.image_root)
    }

    /// Formatted `<boot>` argument for `sfc /OFFBOOTDIR=<boot>`.
    pub fn boot_dir_arg(&self) -> String {
        format_root_arg(&self.boot_dir)
    }

    /// Formatted `<windir>` argument for `sfc /OFFWINDIR=<windir>`.
    pub fn windows_dir_arg(&self) -> String {
        strip_verbatim_prefix(&self.windows_dir.to_string_lossy())
    }

    pub fn system_hive(&self) -> PathBuf {
        self.windows_dir
            .join("System32")
            .join("config")
            .join("SYSTEM")
    }

    pub fn software_hive(&self) -> PathBuf {
        self.windows_dir
            .join("System32")
            .join("config")
            .join("SOFTWARE")
    }

    pub fn cbs_log(&self) -> PathBuf {
        self.windows_dir.join("Logs").join("CBS").join("CBS.log")
    }

    pub fn winsxs_pending_xml(&self) -> PathBuf {
        self.windows_dir.join("WinSxS").join("pending.xml")
    }

    pub fn drivers_dir(&self) -> PathBuf {
        self.windows_dir.join("System32").join("drivers")
    }
}

pub(super) fn strip_verbatim_prefix(raw: &str) -> String {
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{unc}");
    }
    if let Some(rest) = raw
        .strip_prefix(r"\\?\")
        .or_else(|| raw.strip_prefix(r"\\.\"))
    {
        let bytes = rest.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return rest.to_string();
        }
    }
    raw.to_string()
}

pub(super) fn trim_trailing_separator(path: &Path) -> PathBuf {
    let raw = strip_verbatim_prefix(&path.to_string_lossy());
    if raw.len() > 3 {
        let trimmed = raw.trim_end_matches(['\\', '/']);
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    PathBuf::from(raw)
}

/// Normalize a root directory for DISM (`/Image:D:\`) and SFC (`/OFFBOOTDIR=D:\`).
/// Bare drive specs (`D:`) get a trailing backslash (`D:\`); deeper directories
/// drop any redundant trailing backslash. Never returns an empty string for a
/// non-empty root path (such as `\` or `/`).
pub(super) fn format_root_arg(path: &Path) -> String {
    let raw = strip_verbatim_prefix(&path.to_string_lossy());
    let trimmed = raw.trim_end_matches(['\\', '/']);
    let bytes = trimmed.as_bytes();
    if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return format!("{trimmed}\\");
    }
    if trimmed.is_empty() {
        if !raw.is_empty() {
            return r"\".to_string();
        }
        return String::new();
    }
    trimmed.to_string()
}

fn normalize_for_compare(path: &Path) -> String {
    let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    strip_verbatim_prefix(&resolved.to_string_lossy())
        .trim_end_matches(['\\', '/'])
        .to_ascii_lowercase()
}

fn is_live_windows_dir_against(candidate: &Path, live_windows_dir: &Path) -> bool {
    let a = normalize_for_compare(candidate);
    let b = normalize_for_compare(live_windows_dir);
    !a.is_empty() && a == b
}

fn is_live_os_root_against(candidate_root: &Path, live_windows_dir: &Path) -> bool {
    let resolved_live =
        std::fs::canonicalize(live_windows_dir).unwrap_or_else(|_| live_windows_dir.to_path_buf());
    let cleaned_live = trim_trailing_separator(&resolved_live);
    let Some(live_root) = cleaned_live.parent() else {
        return false;
    };
    let a = normalize_for_compare(candidate_root);
    let b = normalize_for_compare(live_root);
    !a.is_empty() && a == b
}
