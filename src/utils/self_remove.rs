//! Removes WinMedic's data folders, registry anchors, and legacy tasks, then
//! tells the user how to remove the executable or package entry.

use crate::config::AppConfig;
use crate::safety::reg_backup;
use crate::utils::acl;
use crate::utils::legacy_registrations;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

const OWN_FOLDER: &str = "WinMedic";
const CHOCOLATEY_PACKAGE: &str = "winmedic";
const PROGRAM: &str = "winmedic.exe";

static REQUESTED: AtomicBool = AtomicBool::new(false);

/// Record that the user confirmed removal; `main` executes it after exit.
pub fn request() {
    REQUESTED.store(true, Ordering::SeqCst);
}

/// Whether [`request`] was called in this process.
pub fn requested() -> bool {
    REQUESTED.load(Ordering::SeqCst)
}

/// WinMedic installation state for removing app data and guiding exe deletion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Removal {
    pub exe: PathBuf,
    pub folders: Vec<PathBuf>,
    pub winget_code: Option<String>,
    pub chocolatey: bool,
}

impl Removal {
    /// Collect all WinMedic-owned folders and package info for this process.
    pub fn of_this_pc() -> Result<Self, String> {
        let exe = std::env::current_exe()
            .map_err(|e| format!("could not work out where winmedic.exe is: {e}"))?;
        let folders = [
            Some(crate::utils::known_folders::app_data_dir()),
            AppConfig::config_path().parent().map(Path::to_path_buf),
            crate::gui::window::geometry_path()
                .parent()
                .map(Path::to_path_buf),
            crate::engine::scan_diff::ScanSnapshotStore::real()
                .path()
                .and_then(Path::parent)
                .map(Path::to_path_buf),
            reg_backup::default_backup_dir()
                .parent()
                .map(Path::to_path_buf),
            crate::utils::known_folders::legacy_app_data_dir(),
        ];
        Self::of(&exe, folders.into_iter().flatten().collect())
    }

    /// Build a validated removal plan, rejecting any non-WinMedic folder path.
    pub fn of(exe: &Path, folders: Vec<PathBuf>) -> Result<Self, String> {
        let resolved = std::fs::canonicalize(exe)
            .map(|path| acl::plain(&path))
            .unwrap_or_else(|_| exe.to_path_buf());
        let mut own = Vec::new();
        for folder in folders {
            if !is_own_folder(&folder) {
                return Err(format!(
                    "refusing to delete {}: it is not a folder of WinMedic",
                    folder.display()
                ));
            }
            let duplicate = own.iter().any(|known: &PathBuf| {
                known
                    .to_string_lossy()
                    .eq_ignore_ascii_case(&folder.to_string_lossy())
            });
            if !duplicate {
                own.push(folder);
            }
        }
        Ok(Self {
            winget_code: winget_product_code(&resolved),
            chocolatey: is_chocolatey_install(&resolved),
            exe: resolved,
            folders: own,
        })
    }

    /// Delete every validated WinMedic data folder without traversing links.
    pub fn delete_folders(&self) -> Result<(), String> {
        for folder in &self.folders {
            let require_admin_acl = matches!(
                crate::utils::known_folders::classify_app_dir(folder),
                crate::utils::known_folders::AppDirMatch::Root(_)
            );
            remove_own_folder_checked(folder, require_admin_acl)?;
        }
        Ok(())
    }

    /// User-facing instructions for removing the executable after data cleanup.
    pub fn manual_delete_hint(&self) -> String {
        let next = if let Some(code) = &self.winget_code {
            format!("To remove the program, run:\n\n    winget uninstall --product-code {code}")
        } else if self.chocolatey {
            format!("To remove the program, run:\n\n    choco uninstall {CHOCOLATEY_PACKAGE}")
        } else {
            format!(
                "To finish removing WinMedic, delete:\n\n    {}",
                self.exe.display()
            )
        };
        format!(
            "WinMedic's data folders, registry anchors, and legacy tasks were removed.\n\n{next}"
        )
    }
}

/// Remove legacy tasks, WinMedic data folders, and HKLM backup anchors, then
/// return instructions for deleting the executable or package entry.
pub fn remove_this_installation() -> Result<String, String> {
    let removal = Removal::of_this_pc()?;
    legacy_registrations::end_running_helper();
    legacy_registrations::clean_up()?;
    removal.delete_folders()?;
    reg_backup::delete_machine_anchors()
        .map_err(|e| format!(r"could not delete HKLM\{}: {e}", reg_backup::MACHINE_KEY))?;
    Ok(removal.manual_delete_hint())
}

/// Safely delete one WinMedic-owned folder, rejecting ancestor links and
/// untrusted roots when `require_admin_acl` is set.
pub fn remove_own_folder_checked(folder: &Path, require_admin_acl: bool) -> Result<bool, String> {
    if !is_own_folder(folder) {
        return Err(format!(
            "refusing to delete {}: it is not a folder of WinMedic",
            folder.display()
        ));
    }
    if let Some(parent) = folder.parent()
        && !crate::utils::fs_stats::reached_without_link(parent)
    {
        return Err(format!(
            "refusing to delete {}: parent {} is or lies behind a link or junction",
            folder.display(),
            parent.display()
        ));
    }
    let meta = match folder.symlink_metadata() {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("could not inspect {}: {e}", folder.display())),
    };
    if crate::utils::fs_stats::is_reparse_meta(&meta) {
        #[cfg(windows)]
        let is_dir_link = {
            use std::os::windows::fs::MetadataExt;
            use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_DIRECTORY;
            meta.file_attributes() & FILE_ATTRIBUTE_DIRECTORY != 0
        };
        #[cfg(not(windows))]
        let is_dir_link = meta.is_dir();

        let removed = if is_dir_link {
            std::fs::remove_dir(folder)
        } else {
            std::fs::remove_file(folder)
        };
        return match removed {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(format!("could not delete link {}: {e}", folder.display())),
        };
    }
    if require_admin_acl {
        let verified = acl::open_app_dir_at(folder, None, acl::DirAccess::AdminOnly, false, true)
            .map_err(|e| format!("refusing to delete {}: {e}", folder.display()))?;
        drop(verified);
    }
    match std::fs::remove_dir_all(folder) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("could not delete {}: {e}", folder.display())),
    }
}

/// True only for an absolute path named `WinMedic` inside a non-root parent.
pub fn is_own_folder(path: &Path) -> bool {
    path.is_absolute()
        && path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.eq_ignore_ascii_case(OWN_FOLDER))
        && path
            .parent()
            .is_some_and(|parent| parent.file_name().is_some())
}

/// Extract the WinGet product code when `exe` sits under `...\WinGet\Packages\<code>\...`.
pub fn winget_product_code(exe: &Path) -> Option<String> {
    let parts: Vec<String> = exe
        .components()
        .map(|part| part.as_os_str().to_string_lossy().into_owned())
        .collect();
    let packages = parts.windows(2).position(|pair| {
        pair[0].eq_ignore_ascii_case("WinGet") && pair[1].eq_ignore_ascii_case("Packages")
    })?;
    let code = parts
        .get(packages + 2)
        .filter(|_| parts.len() > packages + 3)?;
    let plain = !code.is_empty()
        && code.len() <= 200
        && code
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'));
    plain.then(|| code.clone())
}

/// True when `exe` matches Chocolatey's `...\lib\winmedic\tools\winmedic.exe` layout.
pub fn is_chocolatey_install(exe: &Path) -> bool {
    let named = |path: &Path, expected: &str| {
        path.file_name()
            .and_then(|part| part.to_str())
            .is_some_and(|part| part.eq_ignore_ascii_case(expected))
    };
    let Some(tools) = exe
        .parent()
        .filter(|p| named(exe, PROGRAM) && named(p, "tools"))
    else {
        return false;
    };
    let Some(pkg) = tools.parent().filter(|p| named(p, CHOCOLATEY_PACKAGE)) else {
        return false;
    };
    pkg.parent().is_some_and(|lib| named(lib, "lib"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::test_tmp::{TempDir, create_junction};

    #[test]
    fn own_folder_validation_and_safe_deletion() {
        for (p, ok) in [
            (r"C:\Users\U\AppData\Roaming\WinMedic", true),
            (r"C:\ProgramData\winmedic", true),
            (r"C:\ProgramData", false),
            (r"C:\", false),
            (r".\WinMedic", false),
            (r"C:\WinMedic", false),
            (r"C:\ProgramData\WinMedic\logs", false),
        ] {
            assert_eq!(is_own_folder(Path::new(p)), ok, "{p}");
        }
        let dir = TempDir::new("selfremove");
        let exe = dir.write_file("winmedic.exe", b"x");
        let other = dir.create_dir("Docs");
        assert!(Removal::of(&exe, vec![other.clone()]).is_err() && other.exists());
        let own = dir.create_dir(r"Roaming\WinMedic");
        dir.write_file(r"Roaming\WinMedic\config.json", b"{}");
        let keep = dir.write_file(r"Roaming\keep.txt", b"k");
        let miss = dir.join(r"ProgramData\WinMedic");
        #[cfg(windows)]
        let safe = {
            let f = dir.write_file(r"elsewhere\p.txt", b"s");
            create_junction(&own.join("j"), f.parent().unwrap());
            f
        };
        let r = Removal::of(&exe, vec![own.clone(), miss]).unwrap();
        r.delete_folders().unwrap();
        assert!(!own.exists() && keep.exists() && exe.exists());
        #[cfg(windows)]
        {
            assert!(safe.exists());
            let v = dir.write_file(r"v\WinMedic\k.txt", b"s");
            let l = dir.join("pl");
            create_junction(&l, v.parent().unwrap().parent().unwrap());
            assert!(remove_own_folder_checked(&l.join("WinMedic"), false).is_err() && v.exists());
            let _ = std::fs::remove_dir(&l);
            let ur = dir.create_dir(r"ProgramData\WinMedic");
            assert!(remove_own_folder_checked(&ur, true).is_err() && ur.exists());
        }
    }

    #[test]
    fn package_manager_detection_and_hints() {
        let arp = include_str!("../../tests/fixtures/console/reg_query_winget_portable_arp.bin");
        let loc = arp
            .lines()
            .find_map(|l| l.trim().strip_prefix("InstallLocation"))
            .and_then(|r| r.trim().strip_prefix("REG_SZ"))
            .unwrap()
            .trim();
        let key = arp
            .lines()
            .find(|l| l.starts_with("HKEY_CURRENT_USER"))
            .and_then(|l| l.trim().rsplit('\\').next())
            .unwrap();
        assert_eq!(
            winget_product_code(&Path::new(loc).join("ninja.exe")).as_deref(),
            Some(key)
        );
        let c = "SecretLUL.WinMedic_Microsoft.Winget.Source_8wekyb3d8bbwe";
        let wg_dir = format!(r"C:\U\AppData\Local\Microsoft\WinGet\Packages\{c}");
        let (wg, wb) = (
            format!(r"{wg_dir}\winmedic.exe"),
            format!(r"{wg_dir}\bin\winmedic.exe"),
        );
        let ch = r"C:\ProgramData\chocolatey\lib\winmedic\tools\winmedic.exe";
        let ch_other = r"C:\ProgramData\chocolatey\lib\other\tools\winmedic.exe";
        let dl = r"C:\Downloads\winmedic.exe";
        for (p, exp) in [
            (wg.as_str(), Some(c)),
            (wb.as_str(), Some(c)),
            (
                r"C:\U\AppData\Local\Microsoft\WinGet\Links\winmedic.exe",
                None,
            ),
            (dl, None),
            (
                r"C:\U\AppData\Local\Microsoft\WinGet\Packages\a' ; calc\winmedic.exe",
                None,
            ),
        ] {
            assert_eq!(winget_product_code(Path::new(p)).as_deref(), exp, "{p}");
        }
        assert!(is_chocolatey_install(Path::new(ch)));
        assert!(
            !is_chocolatey_install(Path::new(ch_other)) && !is_chocolatey_install(Path::new(dl))
        );
        let hint = |p: &str| {
            Removal::of(Path::new(p), vec![])
                .unwrap()
                .manual_delete_hint()
        };
        assert!(hint(&wg).contains(&format!("winget uninstall --product-code {c}")));
        assert!(hint(ch).contains("choco uninstall winmedic") && hint(dl).contains(dl));
        assert!(!requested());
        let needles = [
            "remove_this_installation(",
            "Removal::of_this_pc(",
            "self_remove::request(",
        ];
        let bad: Vec<_> = needles
            .into_iter()
            .flat_map(crate::utils::test_guard::integration_test_lines_mentioning)
            .collect();
        assert!(bad.is_empty(), "{bad:?}");
    }
}
