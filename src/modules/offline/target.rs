//! Offline Windows target validation and path normalization helpers.

use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfflineTarget {
    pub windows_dir: PathBuf,
    pub image_root: PathBuf,
    pub boot_dir: PathBuf,
}

impl OfflineTarget {
    pub fn from_windows_dir(windows_dir: &Path) -> Result<Self, String> {
        Self::from_windows_dir_against(windows_dir, &crate::utils::cmd::windows_root())
    }

    pub(super) fn from_windows_dir_against(
        windows_dir: &Path,
        live_windows_dir: &Path,
    ) -> Result<Self, String> {
        let disp = windows_dir.display();
        if windows_dir.as_os_str().is_empty() {
            return Err("Offline Windows directory path cannot be empty.".into());
        }
        if !windows_dir.is_dir() {
            return Err(format!(
                "Offline Windows directory '{disp}' does not exist or is not a directory."
            ));
        }
        let canon = std::fs::canonicalize(windows_dir)
            .map_err(|e| format!("Could not resolve offline Windows directory '{disp}': {e}"))?;
        if same_norm(&canon, live_windows_dir) {
            return Err(format!(
                "'{disp}' is the currently running Windows installation."
            ));
        }
        let cleaned = trim_trailing_separator(&canon);
        // DISM `/Image:<root>` always targets `<root>\Windows`, rejecting folders like `Windows.old`.
        if !cleaned
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("windows"))
        {
            return Err(format!(
                "'{disp}' must point to a 'Windows' directory (e.g. D:\\Windows)."
            ));
        }
        let root = cleaned
            .parent()
            .filter(|p| !p.as_os_str().is_empty() && !format_root_arg(p).is_empty())
            .map(Path::to_path_buf)
            .ok_or_else(|| format!("Could not derive volume root from '{disp}'."))?;
        let live_canon = std::fs::canonicalize(live_windows_dir)
            .unwrap_or_else(|_| live_windows_dir.to_path_buf());
        if trim_trailing_separator(&live_canon)
            .parent()
            .is_some_and(|r| same_norm(&root, r))
        {
            return Err(format!(
                "'{disp}' derives root '{}', which is the live Windows root.",
                format_root_arg(&root)
            ));
        }
        let cfg = canon.join(r"System32\config");
        if !cfg.is_dir() {
            return Err(format!("'{disp}' missing '{}'.", cfg.display()));
        }
        for hive in ["SYSTEM", "SOFTWARE"] {
            if !cfg.join(hive).is_file() {
                return Err(format!(
                    "Offline hive '{hive}' not found under '{}'.",
                    cfg.display()
                ));
            }
        }
        Ok(Self {
            windows_dir: cleaned,
            image_root: root.clone(),
            boot_dir: root,
        })
    }

    pub fn from_parts(windows_dir: PathBuf, image_root: PathBuf, boot_dir: PathBuf) -> Self {
        Self {
            windows_dir: trim_trailing_separator(&windows_dir),
            image_root,
            boot_dir,
        }
    }
    pub fn image_root_arg(&self) -> String {
        format_root_arg(&self.image_root)
    }
    pub fn boot_dir_arg(&self) -> String {
        format_root_arg(&self.boot_dir)
    }
    pub fn windows_dir_arg(&self) -> String {
        strip_verbatim_prefix(&self.windows_dir.to_string_lossy())
    }
    pub fn system_hive(&self) -> PathBuf {
        self.windows_dir.join(r"System32\config\SYSTEM")
    }
    pub fn software_hive(&self) -> PathBuf {
        self.windows_dir.join(r"System32\config\SOFTWARE")
    }
    pub fn cbs_log(&self) -> PathBuf {
        self.windows_dir.join(r"Logs\CBS\CBS.log")
    }
    pub fn winsxs_pending_xml(&self) -> PathBuf {
        self.windows_dir.join(r"WinSxS\pending.xml")
    }
    pub fn drivers_dir(&self) -> PathBuf {
        self.windows_dir.join(r"System32\drivers")
    }
}

pub(super) fn strip_verbatim_prefix(raw: &str) -> String {
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{unc}");
    }
    if let Some(r) = raw
        .strip_prefix(r"\\?\")
        .or_else(|| raw.strip_prefix(r"\\.\"))
    {
        let b = r.as_bytes();
        if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
            return r.to_string();
        }
    }
    raw.to_string()
}

pub(super) fn trim_trailing_separator(path: &Path) -> PathBuf {
    let raw = strip_verbatim_prefix(&path.to_string_lossy());
    if raw.len() > 3 {
        let t = raw.trim_end_matches(['\\', '/']);
        if !t.is_empty() {
            return PathBuf::from(t);
        }
    }
    PathBuf::from(raw)
}

pub(super) fn format_root_arg(path: &Path) -> String {
    let raw = strip_verbatim_prefix(&path.to_string_lossy());
    let t = raw.trim_end_matches(['\\', '/']);
    let b = t.as_bytes();
    if b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        return format!("{t}\\");
    }
    if t.is_empty() {
        return if raw.is_empty() {
            String::new()
        } else {
            r"\".into()
        };
    }
    t.to_string()
}

fn norm(p: &Path) -> String {
    let r = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    strip_verbatim_prefix(&r.to_string_lossy())
        .trim_end_matches(['\\', '/'])
        .to_ascii_lowercase()
}

fn same_norm(a: &Path, b: &Path) -> bool {
    let (na, nb) = (norm(a), norm(b));
    !na.is_empty() && na == nb
}
