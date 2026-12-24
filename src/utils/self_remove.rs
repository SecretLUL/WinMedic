//! Taking WinMedic off this PC in one step, from its own window.
//!
//! WinMedic is one file without an installer, so nothing else removes it.
//! *Settings -> Remove WinMedic from this PC* does, and leaves nothing to do
//! by hand afterwards:
//!
//! 1. The click only notes the wish ([`request`]) and closes the window, so
//!    the window ends the way it always does: it persists its geometry, and
//!    services a cancelled repair left stopped are started again.
//! 2. `main` then calls [`remove_this_installation`]. It deletes the two
//!    folders WinMedic keeps, its registry key, and the scheduled task an
//!    earlier version may have left, in this process: with Rust's own
//!    `remove_dir_all`, which does not follow a link out of the folder, and
//!    with an error it can show.
//! 3. A running program cannot delete its own file. So the last step is
//!    handed to a hidden PowerShell ([`Removal::cleanup_script`]) that waits
//!    for this process to end and then deletes winmedic.exe. For a WinGet
//!    or Chocolatey install it first has that package manager take its own
//!    entry out.
//!
//! What stays is Windows' own: the restore points, and what was repaired.

use crate::config::AppConfig;
use crate::safety::reg_backup;
use crate::utils::acl;
use crate::utils::cmd::{
    ChildTempPolicy, curated_child_env, ps_single_quoted, system_dir, system_program,
};
use crate::utils::legacy_registrations;
use crate::utils::self_update::update_leftovers;

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

/// The name of every folder WinMedic keeps for itself. A folder under any
/// other name is never deleted here, wherever a path came from.
const OWN_FOLDER: &str = "WinMedic";

/// How long the last step waits for this process to end. `main` returns
/// right after starting it; this is for a process that hangs on its way out.
const WAIT_SECONDS: u32 = 150;

/// How often, half a second apart, the last step tries to delete a file
/// that something still holds, such as a virus scanner looking at it.
const DELETE_TRIES: u32 = 20;

/// What Chocolatey calls WinMedic: the id of the package in
/// `packaging/chocolatey/`, and the name of its folder under `lib`.
const CHOCOLATEY_PACKAGE: &str = "winmedic";

/// The name the Chocolatey package gives the program.
const PROGRAM: &str = "winmedic.exe";

static REQUESTED: AtomicBool = AtomicBool::new(false);

/// Note that the user confirmed the removal. The window then closes, and
/// `main` does the rest once it has.
pub fn request() {
    REQUESTED.store(true, Ordering::SeqCst);
}

/// Whether [`request`] was called in this process.
pub fn requested() -> bool {
    REQUESTED.load(Ordering::SeqCst)
}

/// WinGet's own record of this installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WingetInstall {
    /// `winget.exe` of the account WinMedic runs as.
    pub winget_exe: PathBuf,
    /// What WinGet calls the installation: the name of its package folder
    /// and of its key under `Uninstall`.
    pub product_code: String,
}

/// Chocolatey's own record of this installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChocolateyInstall {
    /// `choco.exe` of the Chocolatey that winmedic.exe runs from.
    pub choco_exe: PathBuf,
    /// The `tools` folder of the package, where winmedic.exe is.
    pub tools: PathBuf,
}

/// Everything one removal deletes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Removal {
    /// The process whose end the last step waits for: this one.
    pub pid: u32,
    /// winmedic.exe, the file a WinGet link to it points at, and what
    /// updates left beside them.
    pub files: Vec<PathBuf>,
    /// Subset of `files` that were observed to be file symlinks (such as
    /// WinGet's `Links\winmedic.exe`). Only these entries may be deleted as
    /// file reparse points in the post-exit script; all other entries must
    /// remain regular non-reparse files.
    pub link_files: Vec<PathBuf>,
    /// `%ProgramData%\WinMedic` (settings, logs, reports, cache, tmp, backups),
    /// and the `%APPDATA%\WinMedic` a version before 1.1 left behind.
    pub folders: Vec<PathBuf>,
    /// The folder winmedic.exe is in, when it is one made for it, such as
    /// `C:\Program Files\WinMedic`, or the package folder WinGet or Chocolatey
    /// made. It goes once it is empty; anything else in it keeps it.
    pub program_folders: Vec<PathBuf>,
    pub winget: Option<WingetInstall>,
    pub chocolatey: Option<ChocolateyInstall>,
}

impl Removal {
    /// What removing the running WinMedic deletes.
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
        Self::of(
            &exe,
            folders.into_iter().flatten().collect(),
            std::process::id(),
            winget_exe(),
        )
    }

    /// A removal of `exe` and `folders`, refused when a path is not plainly
    /// WinMedic's own.
    ///
    /// Package-manager executables (`winget.exe`, `choco.exe`) are included in
    /// the elevated cleanup script ONLY when verified against Medium-to-High
    /// LPE:
    /// - `choco.exe` must pass strict `acl::admin_only_problem(path).is_none()`.
    /// - `winget.exe` must pass [`is_trusted_winget_exe`] (either a standalone
    ///   admin-only executable, or the verified `Program Files\WindowsApps\
    ///   Microsoft.DesktopAppInstaller_*__8wekyb3d8bbwe\winget.exe` binary,
    ///   which [`Self::start_cleanup`] activates via a fresh `SDDL_ADMIN_ONLY`
    ///   staged `IO_REPARSE_TAG_APPEXECLINK` so neither `%LOCALAPPDATA%` LPE
    ///   nor direct-execution `WIN://SYSAPPID` `ERROR_ACCESS_DENIED` can occur).
    pub fn of(
        exe: &Path,
        folders: Vec<PathBuf>,
        pid: u32,
        winget_exe: Option<PathBuf>,
    ) -> Result<Self, String> {
        Self::of_with_trust_split(
            exe,
            folders,
            pid,
            winget_exe,
            is_trusted_winget_exe,
            is_admin_only_exe,
        )
    }

    #[cfg(test)]
    fn of_with_trust(
        exe: &Path,
        folders: Vec<PathBuf>,
        pid: u32,
        winget_exe: Option<PathBuf>,
        is_trusted_exe: impl Fn(&Path) -> bool,
    ) -> Result<Self, String> {
        Self::of_with_trust_split(
            exe,
            folders,
            pid,
            winget_exe,
            &is_trusted_exe,
            &is_trusted_exe,
        )
    }

    fn of_with_trust_split(
        exe: &Path,
        folders: Vec<PathBuf>,
        pid: u32,
        winget_exe: Option<PathBuf>,
        is_trusted_winget: impl Fn(&Path) -> bool,
        is_trusted_choco: impl Fn(&Path) -> bool,
    ) -> Result<Self, String> {
        // Started through WinGet's link, the running file is the link; the
        // program is where it points, and both go.
        let target = std::fs::canonicalize(exe)
            .map(|path| acl::plain(&path))
            .unwrap_or_else(|_| exe.to_path_buf());
        // Any other file is one file, however its path is spelled: as
        // `C:\Users\RUNNER~1\...` and as `C:\Users\runneradmin\...` it, and
        // its folder, would be listed twice.
        let is_link =
            std::fs::symlink_metadata(exe).is_ok_and(|file| file.file_type().is_symlink());
        let named = if is_link {
            vec![exe, target.as_path()]
        } else {
            vec![target.as_path()]
        };

        let mut files = Vec::new();
        let mut link_files = Vec::new();
        let mut program_folders = Vec::new();
        for (idx, file) in named.into_iter().enumerate() {
            let entry_is_link = is_link && idx == 0;
            if let Some(parent) = file.parent()
                && !crate::utils::fs_stats::reached_without_link(parent)
            {
                return Err(format!(
                    "refusing to delete {}: parent {} is or lies behind a link or junction",
                    file.display(),
                    parent.display()
                ));
            }
            if let Some(folder) = file.parent().filter(|folder| is_own_folder(folder)) {
                push_once(&mut program_folders, folder.to_path_buf());
            }
            for (path_idx, path) in std::iter::once(file.to_path_buf())
                .chain(update_leftovers(file))
                .enumerate()
            {
                if !path.is_absolute() || path.to_str().is_none() {
                    return Err(format!(
                        "refusing to delete {}: not a full path",
                        path.display()
                    ));
                }
                if entry_is_link && path_idx == 0 {
                    push_once(&mut link_files, path.clone());
                }
                push_once(&mut files, path);
            }
        }

        let mut own = Vec::new();
        for folder in folders {
            if !is_own_folder(&folder) {
                return Err(format!(
                    "refusing to delete {}: it is not a folder of WinMedic",
                    folder.display()
                ));
            }
            push_once(&mut own, folder);
        }

        // Chocolatey removes its package folder itself. Should it leave
        // the folder behind, it goes here once it is empty: `tools`, then
        // the folder it is in. Never execute a user-writable `choco.exe` from
        // the elevated cleanup PowerShell.
        let chocolatey = chocolatey_exe_candidate(&target)
            .filter(|choco| is_trusted_choco(choco))
            .zip(target.parent())
            .map(|(choco_exe, tools)| ChocolateyInstall {
                choco_exe,
                tools: tools.to_path_buf(),
            });
        if let Some(chocolatey) = &chocolatey {
            push_once(&mut program_folders, chocolatey.tools.clone());
            if let Some(package) = chocolatey.tools.parent() {
                push_once(&mut program_folders, package.to_path_buf());
            }
        }

        // Regardless of whether WinMedic itself is a per-user or machine-scope
        // WinGet install, the cleanup PowerShell runs elevated: never invoke a
        // user-writable `winget.exe` (including `%LOCALAPPDATA%\Microsoft\WindowsApps\winget.exe`,
        // which a medium-integrity owner can retarget via `FILE_WRITE_ATTRIBUTES`
        // + `FSCTL_SET_REPARSE_POINT` even while held open without write/delete
        // sharing).
        //
        // Decouple recording the emptied WinGet package folder(s) from
        // `winget_exe` availability/trust so leftover `WinGet\Packages\<code>`
        // directories are never orphaned when `winget.exe` is unavailable or
        // fails.
        let winget_info = winget_package_info(&target);
        let winget = winget_exe.and_then(|winget_exe| {
            let (product_code, _) = winget_info.as_ref()?;
            if !is_trusted_winget(&winget_exe) {
                return None;
            }
            Some(WingetInstall {
                product_code: product_code.clone(),
                winget_exe,
            })
        });
        if let Some((_, package_dir)) = winget_info {
            // WinGet removes its package folder itself when it runs. Should it
            // leave the folder behind (e.g. because an update leftover sat
            // beside `winmedic.exe`, or because `winget` was unavailable or
            // failed), remove the emptied subdirectories up to the package
            // folder after `$files` deletion (innermost first).
            let package_depth = package_dir.components().count();
            let mut dir = target.parent();
            while let Some(current) = dir {
                if current.components().count() < package_depth {
                    break;
                }
                push_once(&mut program_folders, current.to_path_buf());
                if current
                    .to_string_lossy()
                    .eq_ignore_ascii_case(&package_dir.to_string_lossy())
                {
                    break;
                }
                dir = current.parent();
            }
        }

        Ok(Self {
            pid,
            files,
            link_files,
            folders: own,
            program_folders,
            winget,
            chocolatey,
        })
    }

    /// Delete the folders, with everything in them.
    ///
    /// Refuses folders behind ancestor links/junctions, removes a direct
    /// reparse point only as a link (never traversing its target), and
    /// verifies the real `%ProgramData%\WinMedic` root through the central
    /// admin-only gatekeeper before recursively deleting its contents (#10).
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

    /// The PowerShell script of the last step: wait for this process, have
    /// WinGet or Chocolatey remove its entry, delete the files.
    ///
    /// Every path is a single-quoted literal. Uses pure-.NET `[System.IO.File]`
    /// and `[System.IO.Directory]` (never `Remove-Item -LiteralPath`) with
    /// explicit ancestor and target reparse-point checks so an unprivileged
    /// directory junction, mount point, or symlink swap cannot hijack elevated
    /// deletion (#9). Errors are silent because nobody is left to read them.
    ///
    /// In production, [`Self::start_cleanup`] stages an `SDDL_ADMIN_ONLY`
    /// `IO_REPARSE_TAG_APPEXECLINK` for `Program Files\WindowsApps` WinGet
    /// targets so Windows injects the `WIN://SYSAPPID` token claim without
    /// ever executing a user-writable `%LOCALAPPDATA%` alias.
    pub fn cleanup_script(&self) -> String {
        self.cleanup_script_with_pins(false, false, WingetInvocation::Direct)
    }

    fn cleanup_script_with_pins(
        &self,
        release_before_pm: bool,
        release_before_folders: bool,
        winget_invocation: WingetInvocation<'_>,
    ) -> String {
        let mut script = String::from("$ErrorActionPreference = 'SilentlyContinue'; ");
        if release_before_pm {
            // Read the comma-separated duplicated directory HANDLE values that
            // belong to a package-manager-owned folder (`WinGet\Packages\<code>`
            // or Chocolatey package folder) so we keep them pinned across
            // `Wait-Process`, then close only those handles right before
            // invoking `winget` / `choco` uninstall (while keeping their
            // user-writable parent such as `WinGet\Packages` permanently pinned).
            script.push_str("$_pmh = [Console]::In.ReadLine(); ");
        }
        if release_before_folders {
            // Read the comma-separated duplicated directory HANDLE values that
            // belong to standalone `program_folders` so we keep them pinned
            // across `Wait-Process` and file deletion, then close only those
            // handles right before `[System.IO.Directory]::Delete(..., $false)`.
            script.push_str("$_rh = [Console]::In.ReadLine(); ");
        }
        let _ = write!(
            script,
            "Wait-Process -Id {} -Timeout {WAIT_SECONDS}; ",
            self.pid
        );
        // `_nr($p)`: returns `$true` only if `$p` and every ancestor directory
        // down to the drive root exists and has NO `ReparsePoint` attribute.
        // `_rm($p, $al)`: verifies the parent chain via `_nr`, refuses
        // directories/junctions, refuses unexpected file reparse points unless
        // `$al` (`allowLink`) is `$true`, clears ReadOnly only on verified
        // regular files, and deletes via `[System.IO.File]::Delete` (`DeleteFileW`),
        // returning `$true` only if the file still exists and should be retried.
        script.push_str(
            "function _nr($p) { \
             $c = $p; \
             while ($c) { \
             try { if (([System.IO.File]::GetAttributes($c) -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { return $false } } catch { return $false }; \
             $n = [System.IO.Path]::GetDirectoryName($c); \
             if (-not $n -or $n -eq $c) { break }; \
             $c = $n }; \
             return $true }; \
             function _rm($p, $al) { \
             $d = [System.IO.Path]::GetDirectoryName($p); \
             if (-not $d -or -not (_nr $d)) { return $false }; \
             try { $a = [System.IO.File]::GetAttributes($p) } catch { return $false }; \
             if (($a -band [System.IO.FileAttributes]::Directory) -ne 0) { return $false }; \
             $rp = ($a -band [System.IO.FileAttributes]::ReparsePoint) -ne 0; \
             if ($rp -and (-not $al)) { return $false }; \
             if ((-not $rp) -and (($a -band [System.IO.FileAttributes]::ReadOnly) -ne 0)) { \
             [System.IO.File]::SetAttributes($p, ($a -band (-bnot [System.IO.FileAttributes]::ReadOnly))) }; \
             try { [System.IO.File]::Delete($p) } catch { }; \
             try { $null = [System.IO.File]::GetAttributes($p); return $true } catch { return $false } }; ",
        );
        if release_before_pm {
            // `Wait-Process` has finished; close the duplicated non-`FILE_SHARE_DELETE`
            // handle(s) on the package directory itself (keeping its parent such as
            // `WinGet\Packages` and `WinGet\Links` permanently pinned) so `winget` /
            // `choco` can remove the package folder without `ERROR_SHARING_VIOLATION`.
            let _ = write!(script, "{}; ", ps_dispose_handles("$_pmh"));
        }
        if let Some(winget) = &self.winget {
            match winget_invocation {
                WingetInvocation::Direct => {
                    // `--force`: an update WinMedic installed itself changed the
                    // file WinGet remembers, and WinGet refuses to remove a
                    // changed file without it.
                    let _ = write!(
                        script,
                        "& {} uninstall --product-code {} --force --silent --disable-interactivity | Out-Null; ",
                        ps_single_quoted(&winget.winget_exe.to_string_lossy()),
                        ps_single_quoted(&winget.product_code),
                    );
                }
                WingetInvocation::Staged(staged) => {
                    // Invoke the fresh `SDDL_ADMIN_ONLY` `IO_REPARSE_TAG_APPEXECLINK`
                    // so Windows activates `Microsoft.DesktopAppInstaller_8wekyb3d8bbwe!winget`
                    // with the required `WIN://SYSAPPID` claim, then immediately
                    // delete the staged alias file and its empty staging folder.
                    let staged_exe = ps_single_quoted(&staged.exe.to_string_lossy());
                    let staged_dir = ps_single_quoted(&staged.dir.to_string_lossy());
                    let _ = write!(
                        script,
                        "& {staged_exe} uninstall --product-code {} --force --silent --disable-interactivity | Out-Null; \
                         $null = _rm {staged_exe} $true; \
                         try {{ if (_nr {staged_dir}) {{ [System.IO.Directory]::Delete({staged_dir}, $false) }} }} catch {{ }}; ",
                        ps_single_quoted(&winget.product_code),
                    );
                }
                WingetInvocation::Skip => {}
            }
        }
        if let Some(chocolatey) = &self.chocolatey {
            // `-y`: nobody is there to answer a question.
            //
            // Chocolatey keeps a file that changed since it installed it,
            // and puts a copy named after the package's version beside it:
            // after an update WinMedic installed itself that is
            // winmedic.exe, as `winmedic.exe.0.17.0`. The copy goes here,
            // the program with the other files below.
            let tools = ps_single_quoted(&chocolatey.tools.to_string_lossy());
            let _ = write!(
                script,
                "& {} uninstall {CHOCOLATEY_PACKAGE} -y --limit-output --no-progress | Out-Null; \
                 if (_nr {tools}) {{ foreach ($c in [System.IO.Directory]::GetFiles({tools}, '{PROGRAM}.*')) {{ $null = _rm $c $false }} }}; ",
                ps_single_quoted(&chocolatey.choco_exe.to_string_lossy()),
            );
        }
        let entries: Vec<String> = self
            .files
            .iter()
            .map(|file| {
                let is_expected_link = self.link_files.iter().any(|link| {
                    link.to_string_lossy()
                        .eq_ignore_ascii_case(&file.to_string_lossy())
                });
                let flag = if is_expected_link { "$true" } else { "$false" };
                format!(
                    "@{{p={};l={flag}}}",
                    ps_single_quoted(&file.to_string_lossy())
                )
            })
            .collect();
        let _ = write!(
            script,
            "$files = @({}); \
             foreach ($try in 1..{DELETE_TRIES}) {{ \
             $left = $false; \
             foreach ($entry in $files) {{ \
             if (_rm $entry.p $entry.l) {{ $left = $true }} }}; \
             if (-not $left) {{ break }}; \
             Start-Sleep -Milliseconds 500 }}",
            entries.join(", ")
        );
        if release_before_folders {
            // All files inside the pinned standalone `program_folders` are now
            // deleted; close the duplicated handles for those folders (while
            // any non-program-folder ancestor pins remain held until exit) so
            // non-recursive `[System.IO.Directory]::Delete` can remove the
            // emptied folder even when running elevated.
            let _ = write!(script, "; {}", ps_dispose_handles("$_rh"));
        }
        // Not recursive: .NET refuses a folder that still holds something,
        // and whatever that is, it is not WinMedic's to delete.
        for folder in &self.program_folders {
            let quoted = ps_single_quoted(&folder.to_string_lossy());
            let _ = write!(
                script,
                "; try {{ if (_nr {quoted}) {{ [System.IO.Directory]::Delete({quoted}, $false) }} }} catch {{ }}",
            );
        }
        script
    }

    /// Package root directory that a configured package manager (`winget` or
    /// `choco`) removes during its own `uninstall` step for `file`, if any.
    #[cfg(any(windows, test))]
    fn package_manager_root_dir(&self, file: &Path) -> Option<PathBuf> {
        if let Some(winget) = &self.winget
            && let Some((code, package_dir)) = winget_package_info(file)
            && code.eq_ignore_ascii_case(&winget.product_code)
        {
            return Some(package_dir);
        }
        if let Some(chocolatey) = &self.chocolatey
            && let Some(package_dir) = chocolatey.tools.parent()
            && is_same_or_descendant_dir(file.parent()?, package_dir)
        {
            return Some(package_dir.to_path_buf());
        }
        None
    }

    /// Directories whose handles are pinned without `FILE_SHARE_DELETE` and
    /// duplicated into the spawned PowerShell cleanup process so an
    /// unprivileged user cannot rename or swap a user-writable parent folder
    /// (Downloads, Desktop, per-user WinGet) into a junction/mount point while
    /// elevated cleanup waits for WinMedic to exit (#9).
    ///
    /// Returns a [`CleanupPinPlan`]:
    /// - `permanent`: held in PowerShell until exit (non-removable parents such
    ///   as `Downloads`, `WinGet\Links`, and `WinGet\Packages`, plus
    ///   user-writable grandparents of standalone `program_folders`).
    /// - `before_package_manager`: user-writable package folders (such as
    ///   `WinGet\Packages\<code>`) that a trusted package manager (`winget` /
    ///   `choco`) removes during uninstall; kept pinned across `Wait-Process`,
    ///   then released immediately before invoking the package manager so it
    ///   can remove its package directory without `ERROR_SHARING_VIOLATION`.
    /// - `before_program_folders`: user-writable standalone `program_folders`
    ///   (such as `<user>\WinMedic`); kept pinned across `Wait-Process` and
    ///   file deletion, then released via `SafeFileHandle::Dispose()`
    ///   immediately before removing the emptied folder.
    #[cfg(windows)]
    fn dirs_to_pin_for_cleanup(&self) -> CleanupPinPlan {
        self.dirs_to_pin_with(|dir| acl::admin_only_problem(dir).is_none())
    }

    #[cfg(any(windows, test))]
    fn dirs_to_pin_with(&self, is_admin_only: impl Fn(&Path) -> bool) -> CleanupPinPlan {
        let is_program_folder = |dir: &Path| {
            self.program_folders.iter().any(|pf| {
                pf.to_string_lossy()
                    .eq_ignore_ascii_case(&dir.to_string_lossy())
            })
        };
        let mut plan = CleanupPinPlan::default();
        for file in &self.files {
            let Some(parent) = file.parent() else {
                continue;
            };
            // Admin-only parents (e.g. `C:\Program Files\WinMedic` or
            // machine-scope `C:\Program Files\WinGet\Packages\...`) cannot be
            // swapped by non-admins, and leaving them unpinned lets the package
            // manager or `[System.IO.Directory]::Delete` remove empty admin
            // folders.
            if is_admin_only(parent) {
                continue;
            }
            if let Some(package_root) = self.package_manager_root_dir(file) {
                push_once(&mut plan.before_package_manager, parent.to_path_buf());
                if !is_admin_only(&package_root) {
                    push_once(&mut plan.before_package_manager, package_root.clone());
                }
                if let Some(packages_parent) = package_root.parent()
                    && packages_parent.file_name().is_some()
                    && !is_admin_only(packages_parent)
                {
                    push_once(&mut plan.permanent, packages_parent.to_path_buf());
                }
            } else if is_program_folder(parent) {
                let mut current = Some(parent);
                while let Some(dir) = current {
                    if dir.file_name().is_none() || is_admin_only(dir) {
                        break;
                    }
                    if is_program_folder(dir) {
                        push_once(&mut plan.before_program_folders, dir.to_path_buf());
                        current = dir.parent();
                    } else {
                        push_once(&mut plan.permanent, dir.to_path_buf());
                        break;
                    }
                }
            } else {
                push_once(&mut plan.permanent, parent.to_path_buf());
            }
        }
        plan
    }

    /// Start the last step. It outlives this process: nothing waits for it,
    /// and it is in no job of WinMedic's.
    ///
    /// Pins every user-writable parent directory without `FILE_SHARE_DELETE`,
    /// verifies it is a real non-reparse directory, and duplicates those
    /// handles into the spawned PowerShell process so no unprivileged process
    /// can swap the parent or any ancestor for a junction/mount point during
    /// `Wait-Process` or deletion (#9).
    ///
    /// Hidden, as every command WinMedic starts, and from the Windows
    /// folder, so it does not keep a folder open that is about to go.
    pub fn start_cleanup(&self) -> Result<(), String> {
        use std::process::Stdio;

        #[cfg(windows)]
        let (staged_winget, skip_winget): (Option<StagedWingetAlias>, bool) = match &self.winget {
            Some(winget) if is_trusted_winget_windows_apps_target(&winget.winget_exe) => {
                // Never execute `C:\Program Files\WindowsApps\...\winget.exe`
                // directly (hits conditional `WIN://SYSAPPID` ACCESS_DENIED)
                // and never execute `%LOCALAPPDATA%\Microsoft\WindowsApps\winget.exe`
                // (Medium-to-High LPE). Stage a fresh `SDDL_ADMIN_ONLY`
                // `IO_REPARSE_TAG_APPEXECLINK` instead; if staging fails, skip
                // `winget` gracefully so `winmedic.exe` and its emptied package
                // folder are still removed cleanly.
                match stage_admin_winget_alias(&winget.winget_exe) {
                    Ok(staged) => (Some(staged), false),
                    Err(_) => (None, true),
                }
            }
            _ => (None, false),
        };
        #[cfg(not(windows))]
        let (staged_winget, skip_winget): (Option<StagedWingetAlias>, bool) = (None, false);

        #[cfg(windows)]
        let (permanent_handles, pre_pm_handles, pre_folder_handles): (
            Vec<std::fs::File>,
            Vec<std::fs::File>,
            Vec<std::fs::File>,
        ) = {
            let mut plan = self.dirs_to_pin_for_cleanup();
            if skip_winget && self.chocolatey.is_none() {
                // No package manager will run before `$files` deletion: keep
                // WinGet package directory pins held across `$files` deletion
                // and release them right before `[System.IO.Directory]::Delete`.
                for dir in std::mem::take(&mut plan.before_package_manager) {
                    push_once(&mut plan.before_program_folders, dir);
                }
            }
            let pin_all = |dirs: Vec<PathBuf>| -> Result<Vec<std::fs::File>, String> {
                dirs.into_iter()
                    .map(|dir| pin_dir_no_delete(&dir))
                    .collect()
            };
            let pinned = pin_all(plan.permanent).and_then(|permanent| {
                let pre_pm = pin_all(plan.before_package_manager)?;
                let pre_folder = pin_all(plan.before_program_folders)?;
                Ok((permanent, pre_pm, pre_folder))
            });
            match pinned {
                Ok(handles) => handles,
                Err(err) => {
                    if let Some(staged) = staged_winget.as_ref() {
                        staged.cleanup_now();
                    }
                    return Err(err);
                }
            }
        };
        #[cfg(windows)]
        let (has_pre_pm, has_pre_folder) =
            (!pre_pm_handles.is_empty(), !pre_folder_handles.is_empty());
        #[cfg(not(windows))]
        let (has_pre_pm, has_pre_folder) = (false, false);
        let needs_stdin = has_pre_pm || has_pre_folder;
        let winget_invocation = if let Some(staged) = staged_winget.as_ref() {
            WingetInvocation::Staged(staged)
        } else if skip_winget {
            WingetInvocation::Skip
        } else {
            WingetInvocation::Direct
        };

        let powershell = match system_program("powershell.exe") {
            Ok(ps) => ps,
            Err(err) => {
                if let Some(staged) = staged_winget.as_ref() {
                    staged.cleanup_now();
                }
                return Err(err);
            }
        };
        let mut cmd = std::process::Command::new(&powershell);
        let child_env = curated_child_env(&powershell, ChildTempPolicy::NoCreateAppTmp);
        child_env.apply_std(&mut cmd);
        cmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &self.cleanup_script_with_pins(has_pre_pm, has_pre_folder, winget_invocation),
        ])
        .stdin(if needs_stdin {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::null())
        .stderr(Stdio::null());
        if let Some(dir) = system_dir() {
            cmd.current_dir(dir);
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x08000000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(e) => {
                if let Some(staged) = staged_winget.as_ref() {
                    staged.cleanup_now();
                }
                return Err(format!(
                    "could not start the step that deletes winmedic.exe: {e}"
                ));
            }
        };

        #[cfg(windows)]
        {
            let transfer =
                duplicate_handles_into_child(&child, &permanent_handles).and_then(|_| {
                    let pre_pm_dups = duplicate_handles_into_child(&child, &pre_pm_handles)?;
                    let pre_folder_dups =
                        duplicate_handles_into_child(&child, &pre_folder_handles)?;
                    if needs_stdin {
                        use std::io::Write as _;
                        let Some(mut stdin) = child.stdin.take() else {
                            return Err("cleanup process stdin was not piped".to_string());
                        };
                        let format_handles = |dups: &[usize]| {
                            dups.iter()
                                .map(usize::to_string)
                                .collect::<Vec<_>>()
                                .join(",")
                        };
                        if has_pre_pm {
                            writeln!(stdin, "{}", format_handles(&pre_pm_dups)).map_err(|e| {
                                format!("could not send pinned handles to cleanup process: {e}")
                            })?;
                        }
                        if has_pre_folder {
                            writeln!(stdin, "{}", format_handles(&pre_folder_dups)).map_err(
                                |e| {
                                    format!("could not send pinned handles to cleanup process: {e}")
                                },
                            )?;
                        }
                        stdin.flush().map_err(|e| {
                            format!("could not send pinned handles to cleanup process: {e}")
                        })?;
                    }
                    Ok(())
                });
            if let Err(err) = transfer {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(staged) = staged_winget.as_ref() {
                    staged.cleanup_now();
                }
                return Err(err);
            }
        }

        // `permanent_handles`, `pre_pm_handles`, and `pre_folder_handles` are
        // dropped here; the child process now owns live kernel references to
        // every pinned directory (releasing package-folder pins right before
        // `winget`/`choco` uninstall and standalone `program_folders` pins
        // right before deleting those emptied folders).
        Ok(())
    }
}

/// Partition of user-writable directories pinned without `FILE_SHARE_DELETE`
/// across the post-exit PowerShell cleanup lifecycle.
#[cfg(any(windows, test))]
#[derive(Debug, Default, PartialEq, Eq)]
struct CleanupPinPlan {
    permanent: Vec<PathBuf>,
    before_package_manager: Vec<PathBuf>,
    before_program_folders: Vec<PathBuf>,
}

/// How [`Removal::cleanup_script_with_pins`] invokes WinGet when `self.winget`
/// is configured.
enum WingetInvocation<'a> {
    /// Invoke `winget.winget_exe` directly (for standalone admin-only binaries
    /// or test stand-ins).
    Direct,
    /// Invoke a freshly staged `SDDL_ADMIN_ONLY` `IO_REPARSE_TAG_APPEXECLINK`
    /// and immediately delete the staged alias and staging folder afterward.
    Staged(&'a StagedWingetAlias),
    /// Skip invoking WinGet (e.g. when staging an admin-only alias failed);
    /// `winmedic.exe` and its emptied package folder are still removed cleanly.
    Skip,
}

/// Temporary `SDDL_ADMIN_ONLY` staging directory holding a freshly synthesized
/// canonical `IO_REPARSE_TAG_APPEXECLINK` for `Microsoft.DesktopAppInstaller`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct StagedWingetAlias {
    dir: PathBuf,
    exe: PathBuf,
}

impl StagedWingetAlias {
    /// Best-effort immediate cleanup used only when spawning the cleanup
    /// PowerShell fails before handing ownership of the staged alias to it.
    fn cleanup_now(&self) {
        let _ = std::fs::remove_file(&self.exe);
        let _ = std::fs::remove_dir(&self.dir);
    }
}

/// Pure-.NET PowerShell snippet that closes every duplicated kernel `HANDLE`
/// listed in the comma-separated variable `var_name`.
fn ps_dispose_handles(var_name: &str) -> String {
    format!(
        "if ({var_name}) {{ foreach ($h in ({var_name} -split ',')) {{ \
         if ($h -match '^\\d+$') {{ \
         try {{ (New-Object Microsoft.Win32.SafeHandles.SafeFileHandle ([IntPtr][Int64]$h, $true)).Dispose() }} catch {{ }} \
         }} }} }}"
    )
}

/// Whether `path` equals `ancestor` or lies beneath it (case-insensitive
/// component comparison matching Windows path semantics).
#[cfg(any(windows, test))]
fn is_same_or_descendant_dir(path: &Path, ancestor: &Path) -> bool {
    let path_parts: Vec<String> = path
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    let ancestor_parts: Vec<String> = ancestor
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    !ancestor_parts.is_empty()
        && path_parts.len() >= ancestor_parts.len()
        && path_parts
            .iter()
            .zip(ancestor_parts.iter())
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
}

/// Open `dir` without following reparse points and without `FILE_SHARE_DELETE`,
/// verifying it is a real directory whose canonical final path matches `dir`
/// (no reparse point on `dir` or any ancestor).
#[cfg(windows)]
fn pin_dir_no_delete(dir: &Path) -> Result<std::fs::File, String> {
    acl::pin_dir(dir, false, acl::DirAccess::AdminOnly, false)
        .map(acl::PinnedDir::into_leaf_handle)
        .map_err(|e| format!("could not pin {}: {e}", dir.display()))
}

/// Duplicate each handle in `handles` into `child`'s kernel handle table so
/// the spawned PowerShell process keeps those directories pinned without
/// `FILE_SHARE_DELETE` even after WinMedic exits. Returns the child's numeric
/// `HANDLE` values in matching order.
#[cfg(windows)]
fn duplicate_handles_into_child(
    child: &std::process::Child,
    handles: &[std::fs::File],
) -> Result<Vec<usize>, String> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle, HANDLE};
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    let current = unsafe { GetCurrentProcess() };
    let target = child.as_raw_handle() as HANDLE;
    let mut duplicated = Vec::with_capacity(handles.len());
    for handle in handles {
        let mut dup: HANDLE = std::ptr::null_mut();
        let ok = unsafe {
            DuplicateHandle(
                current,
                handle.as_raw_handle() as HANDLE,
                target,
                &mut dup,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            )
        };
        if ok == 0 {
            return Err(format!(
                "could not transfer directory pin to cleanup process: {}",
                std::io::Error::last_os_error()
            ));
        }
        duplicated.push(dup as usize);
    }
    Ok(duplicated)
}

/// Remove the running WinMedic from this PC. Called by `main` once the
/// window has closed; the process has to end right after it.
///
/// The order is the one a failure does least harm in: nothing is deleted
/// before every path has been checked, and winmedic.exe goes last, so a
/// removal that stopped halfway can be started again from the window.
pub fn remove_this_installation() -> Result<(), String> {
    let removal = Removal::of_this_pc()?;
    // The background scan of an earlier version holds winmedic.exe open while
    // it runs.
    legacy_registrations::end_running_helper();
    legacy_registrations::clean_up()?;
    removal.delete_folders()?;
    reg_backup::delete_machine_anchors()
        .map_err(|e| format!(r"could not delete HKLM\{}: {e}", reg_backup::MACHINE_KEY))?;
    removal.start_cleanup()
}

/// Safely delete one WinMedic-owned data folder (`is_own_folder`).
///
/// Returns `Ok(true)` if the folder (or a direct link at that path) was
/// removed, `Ok(false)` if nothing existed there, or `Err` if the path is not
/// WinMedic's own, lies behind an ancestor link/junction, or fails the
/// admin-only gatekeeper check when `require_admin_acl` is `true` (#10).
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
        // Verify Owner = Administrators/SYSTEM and no non-admin write/delete
        // ACE before running elevated recursive removal on `%ProgramData%\WinMedic`.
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

/// Whether `path` is a folder WinMedic keeps for itself: a full path whose
/// last part is `WinMedic`, inside another folder.
///
/// The folders come from where Windows says `%ProgramData%` is. Should that
/// ever answer with something else, the parent or a relative path, deleting it
/// with everything in it is not an option.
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

/// What WinGet calls the installation `exe` belongs to: the folder below
/// `...\WinGet\Packages`, which is also the name of its key under
/// `Uninstall` and what `winget uninstall --product-code` takes. `None` for
/// a file anywhere else.
pub fn winget_product_code(exe: &Path) -> Option<String> {
    winget_package_info(exe).map(|(code, _)| code)
}

/// Returns `(product_code, package_dir)` when `exe` lives below
/// `...\WinGet\Packages\<product_code>\...`.
fn winget_package_info(exe: &Path) -> Option<(String, PathBuf)> {
    let parts: Vec<String> = exe
        .components()
        .map(|part| part.as_os_str().to_string_lossy().into_owned())
        .collect();
    let packages = parts.windows(2).position(|pair| {
        pair[0].eq_ignore_ascii_case("WinGet") && pair[1].eq_ignore_ascii_case("Packages")
    })?;
    // The file itself is below the package folder, never the folder.
    let code = parts
        .get(packages + 2)
        .filter(|_| parts.len() > packages + 3)?;
    let plain = !code.is_empty()
        && code.len() <= 200
        && code
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'));
    if !plain {
        return None;
    }
    let package_dir: PathBuf = exe.components().take(packages + 3).collect();
    Some((code.clone(), package_dir))
}

/// `choco.exe` of the Chocolatey that installed `exe`: the one beside the
/// `lib` of `...\lib\winmedic\tools\winmedic.exe`, where the package in
/// `packaging/chocolatey/` puts the program. `None` for a file anywhere else,
/// when no `choco.exe` is there, or when `choco.exe` is modifiable by a
/// non-administrator (or sits behind an untrusted link/junction).
///
/// Only from the program's own path, never through `PATH` or
/// `%ChocolateyInstall%`: the last step runs as Administrator, and a
/// variable is the user's to set.
pub fn chocolatey_exe(exe: &Path) -> Option<PathBuf> {
    chocolatey_exe_candidate(exe).filter(|choco| is_admin_only_exe(choco))
}

/// Structural path lookup for `choco.exe` beside `...\lib\winmedic\tools\winmedic.exe`,
/// before ACL verification.
fn chocolatey_exe_candidate(exe: &Path) -> Option<PathBuf> {
    let choco = chocolatey_root(exe)?.join("choco.exe");
    (choco.is_absolute() && choco.to_str().is_some() && choco.is_file()).then_some(choco)
}

/// The folder of the Chocolatey whose package folder `exe` is in, going by
/// the path alone.
fn chocolatey_root(exe: &Path) -> Option<PathBuf> {
    let named = |path: &Path, name: &str| {
        path.file_name()
            .and_then(|part| part.to_str())
            .is_some_and(|part| part.eq_ignore_ascii_case(name))
    };
    let tools = exe
        .parent()
        .filter(|path| named(exe, PROGRAM) && named(path, "tools"))?;
    let package = tools
        .parent()
        .filter(|path| named(path, CHOCOLATEY_PACKAGE))?;
    let lib = package.parent().filter(|path| named(path, "lib"))?;
    lib.parent().map(Path::to_path_buf)
}

/// Official Microsoft Desktop App Installer (`winget`) MSIX identity.
///
/// The publisher hash `8wekyb3d8bbwe` is cryptographically bound by Windows
/// AppX signature verification to Microsoft Corporation's signing certificate,
/// so an unprivileged user cannot sideload an impostor package under this
/// PackageFamilyName.
const WINGET_PACKAGE_FAMILY_NAME: &str = "Microsoft.DesktopAppInstaller_8wekyb3d8bbwe";
const WINGET_APP_USER_MODEL_ID: &str = "Microsoft.DesktopAppInstaller_8wekyb3d8bbwe!winget";
const WINGET_PACKAGE_PREFIX: &str = "Microsoft.DesktopAppInstaller_";
const WINGET_PACKAGE_SUFFIX: &str = "__8wekyb3d8bbwe";
const WINGET_EXE_NAME: &str = "winget.exe";

/// Parsed version-3 `IO_REPARSE_TAG_APPEXECLINK` metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AppExecLink {
    package_family_name: String,
    app_user_model_id: String,
    target_path: PathBuf,
}

/// Resolve WinGet's verified binary path under `Program Files\WindowsApps` (or
/// an admin-only standalone binary) without ever returning the user-writable
/// `%LOCALAPPDATA%\Microsoft\WindowsApps\winget.exe` alias.
///
/// ## Threat model (Windows 10 / 11 Medium-to-High LPE & `WIN://SYSAPPID`)
/// 1. **Why `%LOCALAPPDATA%\Microsoft\WindowsApps\winget.exe` is never executed
///    by elevated PowerShell:** The directory and alias file are owned by the
///    interactive user with Full Control (`FA`). Even if elevated WinMedic
///    validates the alias and holds it open with `FILE_SHARE_READ` (blocking
///    `DELETE` and `FILE_WRITE_DATA`), the user can still open their own file
///    with `FILE_WRITE_ATTRIBUTES` (which bypasses NTFS `IoCheckShareAccess`)
///    and invoke `FSCTL_SET_REPARSE_POINT(IO_REPARSE_TAG_APPEXECLINK)` at
///    Medium IL (no `SeCreateSymbolicLinkPrivilege` required!) during
///    `Wait-Process` to redirect execution to an arbitrary attacker binary as
///    Administrator.
/// 2. **Why `C:\Program Files\WindowsApps\...\winget.exe` is not spawned
///    directly:** First, `C:\Program Files\WindowsApps` is locked down to
///    `TrustedInstaller`/`SYSTEM` and denies `READ_CONTROL`, causing naive
///    `acl::admin_only_problem` to fail closed. Second, `winget.exe` inside
///    `WindowsApps` grants `BUILTIN\Users` execute access (`0x1200a9`) ONLY
///    conditionally when `(WIN://SYSAPPID Contains "Microsoft.DesktopAppInstaller_8wekyb3d8bbwe")`
///    (and grants `BUILTIN\Administrators` no file ACE at all), so direct
///    `CreateProcess` without AppExecLink activation fails with
///    `ERROR_ACCESS_DENIED` on Windows 10 and affected Windows 11 builds.
/// 3. **Safe resolution + admin-only staged activation:** We read `%LOCALAPPDATA%`
///    via `SHGetKnownFolderPath` (never `%LOCALAPPDATA%` env var), strictly
///    validate all three fields (`PackageFamilyName`, `AppUserModelId`, and
///    `TargetPath` under `Program Files\WindowsApps\Microsoft.DesktopAppInstaller_*__8wekyb3d8bbwe\winget.exe`),
///    verify the `WindowsApps` ACL chain via [`acl::admin_only_windows_apps_problem`]
///    (requiring `Program Files` as `Part::Store`, `WindowsApps` as non-reparse
///    dir, package dir as `Part::Store`, and `winget.exe` as `Part::File`), and
///    then in [`Removal::start_cleanup`] synthesize a fresh canonical
///    `IO_REPARSE_TAG_APPEXECLINK` inside an `SDDL_ADMIN_ONLY` temp folder under
///    `%SystemRoot%\Temp` that no Medium-IL process can open or retarget,
///    removing both the staged alias and staging folder immediately after
///    `winget` exits.
fn winget_exe() -> Option<PathBuf> {
    let exe = crate::utils::known_folders::local_app_data()?
        .join("Microsoft")
        .join("WindowsApps")
        .join(WINGET_EXE_NAME);
    resolve_trusted_winget_exe(&exe)
}

/// Resolve `candidate` to a verified `winget.exe` path, or `None` if no
/// trusted executable can be verified.
fn resolve_trusted_winget_exe(candidate: &Path) -> Option<PathBuf> {
    if is_trusted_winget_exe(candidate) {
        return Some(candidate.to_path_buf());
    }
    #[cfg(windows)]
    {
        if let Some(link) = read_app_exec_link(candidate)
            && is_official_winget_app_exec_link(&link)
            && acl::admin_only_windows_apps_problem(&link.target_path).is_none()
        {
            return Some(link.target_path);
        }
    }
    None
}

/// Whether `exe` (and its entire parent chain) can only be modified by
/// Administrators, SYSTEM, or TrustedInstaller — required before executing any
/// package-manager binary from elevated PowerShell.
fn is_admin_only_exe(exe: &Path) -> bool {
    acl::admin_only_problem(exe).is_none()
}

/// Whether `exe` is a trusted WinGet executable: either strictly admin-only on
/// every ancestor ([`is_admin_only_exe`]), or the official
/// `Program Files\WindowsApps\Microsoft.DesktopAppInstaller_*__8wekyb3d8bbwe\winget.exe`
/// target verified via [`acl::admin_only_windows_apps_problem`].
fn is_trusted_winget_exe(exe: &Path) -> bool {
    is_admin_only_exe(exe)
        || (is_trusted_winget_windows_apps_target(exe)
            && acl::admin_only_windows_apps_problem(exe).is_none())
}

/// Whether `link` carries the exact official Microsoft Desktop App Installer
/// `PackageFamilyName`, `AppUserModelId`, and `Program Files\WindowsApps`
/// `winget.exe` target path.
fn is_official_winget_app_exec_link(link: &AppExecLink) -> bool {
    link.package_family_name
        .eq_ignore_ascii_case(WINGET_PACKAGE_FAMILY_NAME)
        && link
            .app_user_model_id
            .eq_ignore_ascii_case(WINGET_APP_USER_MODEL_ID)
        && is_trusted_winget_windows_apps_target(&link.target_path)
}

/// Whether `target` matches
/// `<drive>:\Program Files[(x86)]\WindowsApps\Microsoft.DesktopAppInstaller_<ver>_<arch>__8wekyb3d8bbwe\winget.exe`
/// with no traversal components or nested subdirectories.
fn is_trusted_winget_windows_apps_target(target: &Path) -> bool {
    use std::path::{Component, Prefix};

    let components: Vec<Component<'_>> = target.components().collect();
    if components.len() != 6 {
        return false;
    }
    if components
        .iter()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return false;
    }
    let has_drive_prefix = matches!(
        components[0],
        Component::Prefix(p) if matches!(p.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
    );
    if !has_drive_prefix || !matches!(components[1], Component::RootDir) {
        return false;
    }
    let (
        Component::Normal(program_files),
        Component::Normal(windows_apps),
        Component::Normal(package_dir),
        Component::Normal(exe_name),
    ) = (components[2], components[3], components[4], components[5])
    else {
        return false;
    };
    let (Some(program_files), Some(windows_apps), Some(package_dir), Some(exe_name)) = (
        program_files.to_str(),
        windows_apps.to_str(),
        package_dir.to_str(),
        exe_name.to_str(),
    ) else {
        return false;
    };
    let is_program_files = program_files.eq_ignore_ascii_case("Program Files")
        || program_files.eq_ignore_ascii_case("Program Files (x86)");
    if !is_program_files || !windows_apps.eq_ignore_ascii_case("WindowsApps") {
        return false;
    }
    if !exe_name.eq_ignore_ascii_case(WINGET_EXE_NAME) {
        return false;
    }
    let lower_pkg = package_dir.to_ascii_lowercase();
    let lower_prefix = WINGET_PACKAGE_PREFIX.to_ascii_lowercase();
    let lower_suffix = WINGET_PACKAGE_SUFFIX.to_ascii_lowercase();
    lower_pkg.starts_with(&lower_prefix)
        && lower_pkg.ends_with(&lower_suffix)
        && lower_pkg.len() > lower_prefix.len() + lower_suffix.len()
}

/// Reparse tag for Windows App Execution Aliases (`IO_REPARSE_TAG_APPEXECLINK`).
const IO_REPARSE_TAG_APPEXECLINK: u32 = 0x8000_001B;

/// Parse a version-3 `IO_REPARSE_TAG_APPEXECLINK` `REPARSE_DATA_BUFFER` into
/// its `PackageFamilyName`, `AppUserModelId`, and `TargetPath` fields.
fn parse_app_exec_link(buf: &[u8]) -> Option<AppExecLink> {
    // 8-byte REPARSE_DATA_BUFFER header + 4-byte Version field.
    if buf.len() < 12 {
        return None;
    }
    let tag = u32::from_le_bytes(buf[0..4].try_into().ok()?);
    if tag != IO_REPARSE_TAG_APPEXECLINK {
        return None;
    }
    let data_len = u16::from_le_bytes(buf[4..6].try_into().ok()?) as usize;
    let payload_end = 8usize.checked_add(data_len)?;
    if payload_end > buf.len() || data_len < 4 {
        return None;
    }
    let version = u32::from_le_bytes(buf[8..12].try_into().ok()?);
    if version != 3 {
        return None;
    }
    let strings_bytes = &buf[12..payload_end];
    let units: Vec<u16> = strings_bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| u16::from_le_bytes(pair))
        .collect();
    // Fields: [0] PackageFamilyName, [1] AppUserModelId, [2] TargetPath.
    let mut fields = units.split(|&u| u == 0);
    let pfn_units = fields.next().filter(|s| !s.is_empty())?;
    let aumid_units = fields.next().filter(|s| !s.is_empty())?;
    let target_units = fields.next().filter(|s| !s.is_empty())?;

    let package_family_name = String::from_utf16(pfn_units).ok()?;
    let app_user_model_id = String::from_utf16(aumid_units).ok()?;
    let target = String::from_utf16(target_units).ok()?;
    Some(AppExecLink {
        package_family_name,
        app_user_model_id,
        target_path: acl::plain(Path::new(&target)),
    })
}

/// Serialize a canonical version-3 `IO_REPARSE_TAG_APPEXECLINK`
/// `REPARSE_DATA_BUFFER` for official WinGet targeting `target`.
///
/// Returns `None` if `target` fails [`is_trusted_winget_windows_apps_target`]
/// or cannot be represented as UTF-8 / fits outside the u16 reparse data limit.
fn build_winget_app_exec_link_buffer(target: &Path) -> Option<Vec<u8>> {
    if !is_trusted_winget_windows_apps_target(target) {
        return None;
    }
    let target_str = target.to_str()?;
    let mut payload = Vec::new();
    payload.extend_from_slice(&3u32.to_le_bytes());
    // Standard Windows version-3 AppExecLink fields:
    // [0] PackageFamilyName, [1] AppUserModelId, [2] TargetPath, [3] AppType ("0" = desktop).
    for field in [
        WINGET_PACKAGE_FAMILY_NAME,
        WINGET_APP_USER_MODEL_ID,
        target_str,
        "0",
    ] {
        for unit in field.encode_utf16() {
            payload.extend_from_slice(&unit.to_le_bytes());
        }
        payload.extend_from_slice(&0u16.to_le_bytes());
    }
    let data_len = u16::try_from(payload.len()).ok()?;
    let mut buf = Vec::with_capacity(8 + payload.len());
    buf.extend_from_slice(&IO_REPARSE_TAG_APPEXECLINK.to_le_bytes());
    buf.extend_from_slice(&data_len.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&payload);
    Some(buf)
}

/// Read the `IO_REPARSE_TAG_APPEXECLINK` metadata from `path` via the central
/// non-following reparse reader in [`acl::read_reparse_data`]. Returns `None`
/// if `path` is missing, is a regular file, or carries any other reparse tag.
#[cfg(windows)]
fn read_app_exec_link(path: &Path) -> Option<AppExecLink> {
    let buffer = acl::read_reparse_data(path).ok()?;
    parse_app_exec_link(&buffer)
}

/// Stage a fresh canonical `IO_REPARSE_TAG_APPEXECLINK` for `target` inside a
/// newly created unique subdirectory under `base_dir`. When `require_admin_acl`
/// is `true`, both the staging directory and the alias file receive
/// `SDDL_ADMIN_ONLY`, blocking all non-admin read/write/delete/reparse access.
#[cfg(windows)]
fn stage_winget_alias_in(
    base_dir: &Path,
    target: &Path,
    require_admin_acl: bool,
) -> Result<StagedWingetAlias, String> {
    let reparse_buf = build_winget_app_exec_link_buffer(target).ok_or_else(|| {
        format!(
            "refusing to stage AppExecLink for untrusted WinGet target {}",
            target.display()
        )
    })?;
    let dir = acl::create_unique_admin_temp_dir(base_dir, "winmedic-winget", require_admin_acl)
        .map_err(|e| format!("could not create WinGet staging dir: {e}"))?;
    let exe = dir.join(WINGET_EXE_NAME);
    if let Err(err) = acl::write_reparse_data_new_file(&exe, &reparse_buf, require_admin_acl) {
        let _ = std::fs::remove_dir(&dir);
        return Err(format!(
            "could not create staged WinGet AppExecLink {}: {err}",
            exe.display()
        ));
    }
    Ok(StagedWingetAlias { dir, exe })
}

/// Stage an `SDDL_ADMIN_ONLY` `IO_REPARSE_TAG_APPEXECLINK` under
/// `%SystemRoot%\Temp` for elevated WinGet uninstall.
#[cfg(windows)]
fn stage_admin_winget_alias(target: &Path) -> Result<StagedWingetAlias, String> {
    let win_temp = crate::utils::cmd::windows_root().join("Temp");
    stage_winget_alias_in(&win_temp, target, true)
}

/// Add `path` unless it is there already, compared the way Windows does.
fn push_once(paths: &mut Vec<PathBuf>, path: PathBuf) {
    let known = paths.iter().any(|known| {
        known
            .to_string_lossy()
            .eq_ignore_ascii_case(&path.to_string_lossy())
    });
    if !known {
        paths.push(path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A folder of its own under the temp folder, gone when the test ends.
    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "winmedic_selfremove_{label}_{}_{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::create_dir_all(&path).expect("failed to create temp dir");
            Self { path }
        }

        fn file(&self, name: &str) -> PathBuf {
            let path = self.path.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, name).expect("failed to write temp file");
            path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn only_a_folder_named_winmedic_inside_another_is_its_own() {
        assert!(is_own_folder(Path::new(
            r"C:\Users\User\AppData\Roaming\WinMedic"
        )));
        assert!(is_own_folder(Path::new(r"C:\ProgramData\winmedic")));

        // What a wrong answer about %APPDATA% would hand over.
        assert!(!is_own_folder(Path::new(r"C:\Users\User\AppData\Roaming")));
        assert!(!is_own_folder(Path::new(r"C:\ProgramData")));
        assert!(!is_own_folder(Path::new(r"C:\")));
        // `dirs` falls back to "." when Windows names no folder.
        assert!(!is_own_folder(Path::new(r".\WinMedic")));
        assert!(!is_own_folder(Path::new("WinMedic")));
        // Directly on a drive is nowhere WinMedic keeps anything.
        assert!(!is_own_folder(Path::new(r"C:\WinMedic")));
        assert!(!is_own_folder(Path::new(
            r"C:\Users\User\AppData\Roaming\WinMedic\logs"
        )));
    }

    #[test]
    fn a_removal_refuses_a_folder_that_is_not_winmedics() {
        let dir = TempDir::new("refuse");
        let exe = dir.file("winmedic.exe");
        let other = dir.path.join("Documents");
        std::fs::create_dir_all(&other).unwrap();

        let err = Removal::of(&exe, vec![other.clone()], 1, None).unwrap_err();
        assert!(err.contains("not a folder of WinMedic"), "{err}");
        assert!(other.exists());

        // Built by hand around the check, it is refused again at the
        // deletion itself.
        let forced = Removal {
            pid: 1,
            files: vec![],
            link_files: vec![],
            folders: vec![other.clone()],
            program_folders: vec![],
            winget: None,
            chocolatey: None,
        };
        assert!(forced.delete_folders().is_err());
        assert!(
            other.exists(),
            "a folder that is not WinMedic's was deleted"
        );
    }

    #[test]
    fn the_folders_go_with_everything_in_them_and_a_missing_one_is_fine() {
        let dir = TempDir::new("folders");
        let exe = dir.file("winmedic.exe");
        dir.file(r"Roaming\WinMedic\config.json");
        dir.file(r"Roaming\WinMedic\logs\audit.log");
        dir.file(r"Roaming\WinMedic\data\app.ron");
        dir.file(r"Roaming\keep.txt");
        let roaming = dir.path.join(r"Roaming\WinMedic");
        let never_created = dir.path.join(r"ProgramData\WinMedic");

        let removal = Removal::of(&exe, vec![roaming.clone(), never_created], 1, None).unwrap();
        removal.delete_folders().unwrap();

        assert!(!roaming.exists());
        assert!(dir.path.join(r"Roaming\keep.txt").exists());
        assert!(exe.exists(), "the folders' step deleted the program");
    }

    #[test]
    fn removes_both_legacy_app_ron_and_window_geometry_json() {
        let dir = TempDir::new("geometry_cleanup");
        let exe = dir.file("winmedic.exe");
        let legacy_data_ron = dir.file(r"Roaming\WinMedic\data\app.ron");
        let legacy_root_ron = dir.file(r"Roaming\WinMedic\app.ron");
        let geometry_json = dir.file(&format!(
            r"Roaming\WinMedic\{}",
            crate::gui::window::GEOMETRY_FILE_NAME
        ));
        let snapshot_json = dir.file(&format!(
            r"Roaming\WinMedic\{}",
            crate::engine::scan_diff::SCAN_SNAPSHOT_FILE_NAME
        ));
        let config_json = dir.file(r"Roaming\WinMedic\config.json");
        let bystander = dir.file(r"Roaming\keep.txt");
        let roaming = dir.path.join(r"Roaming\WinMedic");

        assert!(legacy_data_ron.exists());
        assert!(legacy_root_ron.exists());
        assert!(geometry_json.exists());
        assert!(snapshot_json.exists());

        let removal = Removal::of(&exe, vec![roaming.clone()], 1, None).unwrap();
        removal.delete_folders().unwrap();

        assert!(
            !legacy_data_ron.exists(),
            "legacy data/app.ron was left behind"
        );
        assert!(!legacy_root_ron.exists(), "legacy app.ron was left behind");
        assert!(
            !geometry_json.exists(),
            "new window_geometry.json was left behind"
        );
        assert!(
            !snapshot_json.exists(),
            "last_scan_snapshot.json was left behind"
        );
        assert!(!config_json.exists());
        assert!(!roaming.exists());
        assert!(bystander.exists());
        assert!(exe.exists());
    }

    /// The old `%APPDATA%\WinMedic` can be written by any program of the user. A
    /// junction put there must go as a junction, not take its target along.
    #[cfg(windows)]
    #[test]
    fn a_junction_in_the_folder_is_removed_without_what_it_points_at() {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;

        let dir = TempDir::new("junction");
        let exe = dir.file("winmedic.exe");
        let precious = dir.file(r"elsewhere\precious.txt");
        dir.file(r"Roaming\WinMedic\config.json");
        let own = dir.path.join(r"Roaming\WinMedic");
        let junction = own.join("planted");

        let made = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&junction)
            .arg(precious.parent().unwrap())
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .expect("cmd.exe did not start");
        assert!(
            made.status.success() && junction.join("precious.txt").exists(),
            "no junction to test with: {}",
            String::from_utf8_lossy(&made.stderr)
        );

        Removal::of(&exe, vec![own.clone()], 1, None)
            .unwrap()
            .delete_folders()
            .unwrap();

        assert!(!own.exists());
        assert!(precious.exists(), "the deletion followed the junction");
    }

    #[cfg(windows)]
    #[test]
    fn remove_own_folder_checked_rejects_ancestor_junction_and_untrusted_root() {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let dir = TempDir::new("delete_folders_hardening");
        let victim = dir.path.join("victim");
        std::fs::create_dir_all(victim.join("WinMedic")).unwrap();
        let victim_file = victim.join(r"WinMedic\keep.txt");
        std::fs::write(&victim_file, "do-not-delete").unwrap();

        // 1. Ancestor junction (`parent_link -> victim`) must be refused before deleting `WinMedic`.
        let parent_link = dir.path.join("parent_link");
        let made = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&parent_link)
            .arg(&victim)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .unwrap();
        assert!(made.status.success());

        let err = remove_own_folder_checked(&parent_link.join("WinMedic"), false)
            .expect_err("ancestor junction must be rejected");
        assert!(err.contains("link or junction"), "{err}");
        assert!(
            victim_file.exists(),
            "ancestor junction target must remain untouched"
        );
        std::fs::remove_dir(&parent_link).unwrap();

        // 2. Pre-created user-owned WinMedic root must be refused when require_admin_acl=true.
        let user_root = dir.path.join(r"ProgramData\WinMedic");
        std::fs::create_dir_all(&user_root).unwrap();
        let keep = user_root.join("note.txt");
        std::fs::write(&keep, "keep").unwrap();
        let acl_err = remove_own_folder_checked(&user_root, true)
            .expect_err("user-owned WinMedic root must be refused when admin ACL required");
        assert!(acl_err.contains("can change"), "{acl_err}");
        assert!(keep.exists(), "untrusted folder must not be deleted");
    }

    #[test]
    fn the_program_goes_with_what_updates_left_beside_it() {
        let dir = TempDir::new("files");
        let exe = dir.file("winmedic.exe");
        let retired = dir.file("winmedic.exe.old-v0.15.0");
        let staged = dir.file("winmedic.exe.new-v0.16.0");
        dir.file("winmedic-v0.3.0.exe");
        dir.file("notes.txt");

        let removal = Removal::of(&exe, vec![], 7, None).unwrap();

        // Under the temp folder's long name, whatever name it was given by.
        let same = |a: &Path, b: &Path| {
            std::fs::canonicalize(a).unwrap() == std::fs::canonicalize(b).unwrap()
        };
        for expected in [&exe, &retired, &staged] {
            assert!(
                removal.files.iter().any(|file| same(file, expected)),
                "{} is not deleted: {:?}",
                expected.display(),
                removal.files
            );
        }
        // An older release kept beside it is a program of its own, and the
        // user's files are the user's.
        assert!(
            !removal.files.iter().any(|file| {
                let name = file.file_name().unwrap().to_string_lossy().into_owned();
                name == "winmedic-v0.3.0.exe" || name == "notes.txt"
            }),
            "{:?}",
            removal.files
        );
        assert_eq!(removal.pid, 7);
    }

    /// `C:\Program Files\WinMedic` was made for WinMedic; Downloads was not.
    #[test]
    fn only_a_folder_made_for_winmedic_goes_with_the_program() {
        let dir = TempDir::new("programfolder");
        let own = dir.file(r"Program Files\WinMedic\winmedic.exe");
        let downloaded = dir.file(r"Downloads\winmedic.exe");

        let in_own = Removal::of(&own, vec![], 1, None).unwrap();
        assert_eq!(in_own.program_folders.len(), 1, "{in_own:?}");
        assert!(in_own.program_folders[0].ends_with(r"Program Files\WinMedic"));

        let in_downloads = Removal::of(&downloaded, vec![], 1, None).unwrap();
        assert!(in_downloads.program_folders.is_empty(), "{in_downloads:?}");
        assert!(
            !in_downloads
                .cleanup_script()
                .contains("[System.IO.Directory]::Delete")
        );
    }

    #[test]
    fn a_program_without_a_full_path_is_refused() {
        let err = Removal::of(Path::new("winmedic.exe"), vec![], 1, None).unwrap_err();
        assert!(err.contains("not a full path"), "{err}");
    }

    /// What WinGet wrote for a portable package on a real PC: the key's
    /// name, the folder's name and the product code are one and the same.
    #[test]
    fn the_product_code_is_the_name_winget_registered_the_package_under() {
        let captured = String::from_utf8_lossy(include_bytes!(
            "../../tests/fixtures/console/reg_query_winget_portable_arp.bin"
        ));
        let value = |name: &str| {
            captured
                .lines()
                .find_map(|line| line.trim().strip_prefix(name))
                .and_then(|rest| rest.trim().strip_prefix("REG_SZ"))
                .map(|rest| rest.trim().to_string())
                .unwrap_or_else(|| panic!("the capture has no {name}"))
        };
        let key_name = captured
            .lines()
            .find(|line| line.starts_with("HKEY_CURRENT_USER"))
            .and_then(|line| line.trim().rsplit('\\').next())
            .expect("the capture names no key")
            .to_string();
        let exe = Path::new(&value("InstallLocation")).join("ninja.exe");

        let code = winget_product_code(&exe).expect("no product code for a WinGet package");

        assert_eq!(code, key_name);
        assert_eq!(
            value("UninstallString"),
            format!("winget uninstall --product-code {code}")
        );
    }

    #[test]
    fn only_a_file_in_wingets_package_folder_has_a_product_code() {
        let code = "SecretLUL.WinMedic_Microsoft.Winget.Source_8wekyb3d8bbwe";
        let packages = r"C:\Users\User\AppData\Local\Microsoft\WinGet\Packages";

        assert_eq!(
            winget_product_code(Path::new(&format!(r"{packages}\{code}\winmedic.exe"))).as_deref(),
            Some(code)
        );
        // An archive package keeps its program further down.
        assert_eq!(
            winget_product_code(Path::new(&format!(r"{packages}\{code}\bin\winmedic.exe")))
                .as_deref(),
            Some(code)
        );
        assert_eq!(
            winget_product_code(Path::new(r"C:\Users\User\Downloads\winmedic-v0.16.0.exe")),
            None
        );
        // WinGet's link is not the package.
        assert_eq!(
            winget_product_code(Path::new(
                r"C:\Users\User\AppData\Local\Microsoft\WinGet\Links\winmedic.exe"
            )),
            None
        );
        // A file put straight into the package folder has no package.
        assert_eq!(
            winget_product_code(Path::new(&format!(r"{packages}\winmedic.exe"))),
            None
        );
        // Nothing but a plain name reaches a command line.
        assert_eq!(
            winget_product_code(Path::new(&format!(r"{packages}\a' ; calc\winmedic.exe"))),
            None
        );
    }

    #[test]
    fn winget_is_asked_only_for_an_installation_of_its_own() {
        let dir = TempDir::new("winget");
        let code = "SecretLUL.WinMedic_Microsoft.Winget.Source_8wekyb3d8bbwe";
        let own = dir.file(&format!(r"WinGet\Packages\{code}\winmedic.exe"));
        let downloaded = dir.file(r"Downloads\winmedic.exe");
        let winget = dir.file("winget.exe");

        // With a trusted package-manager binary, WinGet is invoked only for
        // packages inside WinGet\Packages.
        let from_winget =
            Removal::of_with_trust(&own, vec![], 1, Some(winget.clone()), |_| true).unwrap();
        assert_eq!(
            from_winget.winget.as_ref().map(|w| w.product_code.as_str()),
            Some(code)
        );
        assert!(from_winget.cleanup_script().contains(&format!(
            "uninstall --product-code '{code}' --force --silent --disable-interactivity"
        )));

        let by_hand =
            Removal::of_with_trust(&downloaded, vec![], 1, Some(winget.clone()), |_| true).unwrap();
        assert_eq!(by_hand.winget, None);
        assert!(!by_hand.cleanup_script().contains("uninstall"));

        // Without a winget.exe there is nobody to ask.
        let no_winget = Removal::of(&own, vec![], 1, None).unwrap();
        assert_eq!(no_winget.winget, None);

        // Production Removal::of must NEVER invoke a user-writable winget.exe,
        // even for a per-user WinGet install.
        let untrusted_per_user = Removal::of(&own, vec![], 1, Some(winget)).unwrap();
        assert_eq!(untrusted_per_user.winget, None);
        assert!(!untrusted_per_user.cleanup_script().contains("uninstall"));
    }

    /// A Chocolatey with the winmedic package in it, under the temp folder.
    /// Its `choco.exe` is a text file: nothing here may start it.
    fn chocolatey_with_winmedic(dir: &TempDir) -> (PathBuf, PathBuf) {
        let choco = dir.file(r"chocolatey\choco.exe");
        let exe = dir.file(r"chocolatey\lib\winmedic\tools\winmedic.exe");
        (choco, exe)
    }

    /// What Chocolatey 2.6.0 logged when it uninstalled the package on a
    /// real Windows, after the exe had been replaced as an update does: the
    /// places it names are the ones the detection and the last step go by.
    #[test]
    fn the_places_chocolatey_logged_are_the_ones_the_removal_goes_by() {
        let captured = String::from_utf8_lossy(include_bytes!(
            "../../tests/fixtures/files/chocolatey_log_uninstall_changed_exe.bin"
        ));
        // The path a line names between `open` and `close`.
        let named = |open: &str, close: &str, wanted: &str| {
            captured
                .lines()
                .filter_map(|line| line.split_once(open))
                .filter_map(|(_, rest)| rest.split_once(close))
                .map(|(path, _)| PathBuf::from(path))
                .find(|path| path.to_string_lossy().contains(wanted))
                .unwrap_or_else(|| panic!("the capture names no {wanted}"))
        };
        let exe = named("Found '", "'", r"tools\winmedic.exe");
        // Chocolatey does not close the quote on this line.
        let shim = captured
            .lines()
            .find_map(|line| line.split_once("Removing shim for winmedic.exe at '"))
            .map(|(_, path)| PathBuf::from(path.trim()))
            .expect("the capture names no shim");
        // Chocolatey kept the changed exe and put this copy beside it.
        let copy = named(" to \"", "\".", "winmedic.exe.0");

        // The shim is in `bin` of the folder `choco.exe` is looked for in.
        let root = chocolatey_root(&exe).expect("not seen as a Chocolatey install");
        assert_eq!(shim.parent().unwrap(), root.join("bin"));
        // The copy is in `tools`, under a name the last step's filter takes.
        assert_eq!(copy.parent(), exe.parent());
        let name = copy.file_name().unwrap().to_string_lossy().into_owned();
        assert!(name.starts_with(&format!("{PROGRAM}.")), "{name}");
    }

    #[test]
    fn only_winmedic_in_chocolateys_package_folder_is_a_chocolatey_install() {
        let dir = TempDir::new("chocodetect");
        let (choco, exe) = chocolatey_with_winmedic(&dir);

        assert_eq!(chocolatey_exe_candidate(&exe), Some(choco));
        // A user-writable choco.exe in a temp directory fails the admin-only
        // ACL check and must never be returned by `chocolatey_exe`.
        assert_eq!(chocolatey_exe(&exe), None);

        // Another package's folder, another file, another place.
        for other in [
            r"chocolatey\lib\other\tools\winmedic.exe",
            r"chocolatey\lib\winmedic\tools\other.exe",
            r"chocolatey\lib\winmedic\winmedic.exe",
            r"chocolatey\winmedic\tools\winmedic.exe",
            r"Downloads\winmedic.exe",
        ] {
            assert_eq!(chocolatey_exe_candidate(&dir.file(other)), None, "{other}");
            assert_eq!(chocolatey_exe(&dir.file(other)), None, "{other}");
        }

        // A folder that only looks like one: no `choco.exe` to ask.
        let lookalike = dir.file(r"elsewhere\lib\winmedic\tools\winmedic.exe");
        assert_eq!(chocolatey_exe_candidate(&lookalike), None);
        assert_eq!(chocolatey_exe(&lookalike), None);
    }

    #[test]
    fn chocolatey_is_asked_before_the_files_go() {
        let dir = TempDir::new("choco");
        let (_, exe) = chocolatey_with_winmedic(&dir);
        let downloaded = dir.file(r"Downloads\winmedic.exe");

        // Production Removal::of refuses to invoke a user-writable choco.exe.
        let untrusted = Removal::of(&exe, vec![], 1, None).unwrap();
        assert_eq!(
            untrusted.chocolatey, None,
            "user-writable choco.exe must never be invoked from elevated cleanup"
        );
        assert!(!untrusted.cleanup_script().contains("choco.exe"));

        // Only the plan and the script's text: the script is never run.
        let removal = Removal::of_with_trust(&exe, vec![], 1, None, |_| true).unwrap();
        let chocolatey = removal.chocolatey.as_ref().expect("no Chocolatey install");
        assert!(chocolatey.choco_exe.ends_with(r"chocolatey\choco.exe"));
        assert!(chocolatey.tools.ends_with(r"chocolatey\lib\winmedic\tools"));

        let script = removal.cleanup_script();
        let asked = script
            .find("choco.exe' uninstall winmedic -y --limit-output --no-progress | Out-Null; ")
            .unwrap_or_else(|| panic!("Chocolatey is not asked: {script}"));
        let copies = script
            .find("GetFiles(")
            .unwrap_or_else(|| panic!("the copy Chocolatey leaves stays: {script}"));
        let files = script.find("$files = @(").unwrap();
        assert!(asked < copies && copies < files, "{script}");
        assert!(!script.contains("Remove-Item"), "{script}");
        assert!(!script.contains('"'), "{script}");
        assert!(!script.contains("-Recurse"), "{script}");

        // What Chocolatey leaves of its package folder goes once it is
        // empty: `tools` first, then the folder it is in.
        assert_eq!(removal.program_folders.len(), 2, "{removal:?}");
        assert!(removal.program_folders[0].ends_with(r"lib\winmedic\tools"));
        assert!(removal.program_folders[1].ends_with(r"lib\winmedic"));

        let by_hand = Removal::of_with_trust(&downloaded, vec![], 1, None, |_| true).unwrap();
        assert_eq!(by_hand.chocolatey, None);
        assert!(!by_hand.cleanup_script().contains("uninstall"));
    }

    #[test]
    fn the_script_waits_for_this_process_and_quotes_every_path() {
        let removal = Removal {
            pid: 4242,
            files: vec![
                PathBuf::from(r"C:\Users\O'Brien\Downloads\winmedic.exe"),
                PathBuf::from(r"C:\Users\O'Brien\Downloads\winmedic.exe.old-v0.15.0"),
            ],
            link_files: vec![],
            folders: vec![],
            program_folders: vec![PathBuf::from(r"C:\Program Files\WinMedic")],
            winget: None,
            chocolatey: None,
        };

        let script = removal.cleanup_script();

        assert!(
            script.starts_with(
                "$ErrorActionPreference = 'SilentlyContinue'; Wait-Process -Id 4242 -Timeout 150; "
            ),
            "{script}"
        );
        // The apostrophe doubled, or it would end the literal.
        assert!(
            script.contains(
                r"$files = @(@{p='C:\Users\O''Brien\Downloads\winmedic.exe';l=$false}, @{p='C:\Users\O''Brien\Downloads\winmedic.exe.old-v0.15.0';l=$false});"
            ),
            "{script}"
        );
        // Never uses blind PowerShell `Remove-Item -LiteralPath` (#9).
        assert!(!script.contains("Remove-Item"), "{script}");
        assert!(script.contains("[System.IO.File]::Delete($p)"), "{script}");
        assert!(script.contains("ReparsePoint"), "{script}");
        // Rust quotes the argument for PowerShell; a double quote in it
        // would end that.
        assert!(!script.contains('"'), "{script}");
        // The folders are not this step's: PowerShell 5.1 follows links.
        assert!(!script.contains("-Recurse"), "{script}");
        // The program's own folder goes last, guarded by `_nr` and non-recursive.
        assert!(
            script.ends_with(
                r"; try { if (_nr 'C:\Program Files\WinMedic') { [System.IO.Directory]::Delete('C:\Program Files\WinMedic', $false) } } catch { }"
            ),
            "{script}"
        );
    }

    /// The real last step, against files in the temp folder: they are still
    /// there while the process it waits for runs, and gone after it ended.
    #[cfg(windows)]
    #[test]
    fn the_last_step_deletes_the_files_once_the_process_has_ended() {
        use std::os::windows::process::CommandExt;
        use std::process::Stdio;
        use std::time::{Duration, Instant};
        const CREATE_NO_WINDOW: u32 = 0x08000000;

        let dir = TempDir::new("laststep");
        let exe = dir.file(r"emptied\WinMedic\winmedic.exe");
        let retired = dir.file(r"emptied\WinMedic\winmedic.exe.old-v0.15.0");
        let bystander = dir.file(r"emptied\notes.txt");

        // Stands in for WinMedic: runs for about four seconds, harmlessly.
        let mut waited_for = std::process::Command::new("ping.exe")
            .args(["-n", "5", "127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .expect("ping.exe did not start");

        let removal = Removal::of(&exe, vec![], waited_for.id(), None).unwrap();
        removal.start_cleanup().unwrap();

        // While the process is still running, the user-writable `WinMedic`
        // folder itself must be pinned against rename/junction swaps, yet
        // PowerShell must release that pin right after file deletion so the
        // emptied folder still gets removed (both unelevated and elevated).
        let folder = exe.parent().unwrap();
        assert!(
            std::fs::rename(folder, dir.path.join("WinMedic_moved")).is_err(),
            "user-writable WinMedic folder must stay pinned during Wait-Process"
        );

        // PowerShell needs a moment to start; the files outlast it.
        std::thread::sleep(Duration::from_millis(1500));
        if waited_for.try_wait().unwrap().is_none() {
            assert!(exe.exists(), "deleted while the process still ran");
        }

        let deadline = Instant::now() + Duration::from_secs(60);
        while (exe.exists() || retired.exists()) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(200));
        }
        let ended = waited_for.try_wait().unwrap().is_some();
        let _ = waited_for.kill();
        let _ = waited_for.wait();

        assert!(!exe.exists(), "the program is still there");
        assert!(!retired.exists(), "the replaced program is still there");
        assert!(ended, "the files went before the process had ended");
        assert!(bystander.exists(), "a file that is not WinMedic's went too");
        // The folder made for WinMedic is empty now, and goes as well.
        let folder = exe.parent().unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while folder.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(!folder.exists(), "the emptied program folder stayed");
    }

    /// A folder named WinMedic that holds something else keeps it, and
    /// stays.
    #[cfg(windows)]
    #[test]
    fn a_program_folder_with_something_else_in_it_stays() {
        use std::time::{Duration, Instant};

        let dir = TempDir::new("keptfolder");
        let exe = dir.file(r"WinMedic\winmedic.exe");
        let kept = dir.file(r"WinMedic\my-notes.txt");

        // A process id nothing runs under: there is nothing to wait for.
        let removal = Removal::of(&exe, vec![], u32::MAX - 1, None).unwrap();
        assert_eq!(removal.program_folders.len(), 1);
        removal.start_cleanup().unwrap();

        let deadline = Instant::now() + Duration::from_secs(60);
        while exe.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(200));
        }
        assert!(!exe.exists(), "the program is still there");
        // Long enough for the step after the files to have run.
        std::thread::sleep(Duration::from_secs(2));
        assert!(kept.exists(), "a file that is not WinMedic's was deleted");
    }

    #[cfg(windows)]
    #[test]
    fn start_cleanup_pins_user_writable_parent_against_rename_swap_and_script_refuses_junctions() {
        use std::os::windows::process::CommandExt;
        use std::process::Stdio;
        use std::time::{Duration, Instant};
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let dir = TempDir::new("pin_and_junction");

        // 1. Live pin test: spawn cleanup for a user-writable `Downloads\winmedic.exe`
        //    while a harmless `ping.exe` stands in for WinMedic. While the spawned
        //    PowerShell process is waiting, attempting to rename `Downloads` to swap
        //    in a junction MUST fail because PowerShell holds the duplicated
        //    non-FILE_SHARE_DELETE directory pin (#9).
        let exe = dir.file(r"Downloads\winmedic.exe");
        let downloads = exe.parent().unwrap().to_path_buf();
        let moved = dir.path.join("Downloads_moved");

        let mut waited_for = std::process::Command::new("ping.exe")
            .args(["-n", "5", "127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .expect("ping.exe did not start");

        let removal = Removal::of(&exe, vec![], waited_for.id(), None).unwrap();
        removal.start_cleanup().unwrap();

        let rename_while_waiting = std::fs::rename(&downloads, &moved);
        assert!(
            rename_while_waiting.is_err(),
            "user-writable Downloads folder must be pinned against rename/junction swap while cleanup runs"
        );

        let deadline = Instant::now() + Duration::from_secs(60);
        while exe.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(200));
        }
        let _ = waited_for.kill();
        let _ = waited_for.wait();
        assert!(!exe.exists(), "winmedic.exe must be deleted after exit");

        // 2. Junction defense: if a parent directory is already a junction,
        //    `start_cleanup` refuses to spawn AND executing the script directly
        //    never deletes a file through a junction or deletes a junction target.
        let victim_dir = dir.path.join("victim");
        std::fs::create_dir_all(&victim_dir).unwrap();
        let victim_file = victim_dir.join("winmedic.exe");
        std::fs::write(&victim_file, "protected").unwrap();

        let fake_downloads = dir.path.join("FakeDownloads");
        let made = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&fake_downloads)
            .arg(&victim_dir)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .unwrap();
        assert!(made.status.success());

        // Also place a directory junction at a target file path inside a real dir.
        let real_dir = dir.path.join("RealDir");
        std::fs::create_dir_all(&real_dir).unwrap();
        let file_as_junction = real_dir.join("winmedic.exe");
        let made2 = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&file_as_junction)
            .arg(&victim_dir)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .unwrap();
        assert!(made2.status.success());

        let hostile = Removal {
            pid: u32::MAX - 1,
            files: vec![
                fake_downloads.join("winmedic.exe"),
                file_as_junction.clone(),
            ],
            link_files: vec![],
            folders: vec![],
            program_folders: vec![],
            winget: None,
            chocolatey: None,
        };
        assert!(
            hostile.start_cleanup().is_err(),
            "start_cleanup must reject junctioned parent before spawning PowerShell"
        );

        // Execute the generated script directly to prove the PowerShell layer
        // ALSO refuses both the junctioned parent and the junction-as-file.
        let ps = system_program("powershell.exe").unwrap();
        let status = std::process::Command::new(&ps)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &hostile.cleanup_script(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status()
            .unwrap();
        assert!(status.success());
        assert!(
            victim_file.exists(),
            "cleanup_script must never delete victim file behind a junction"
        );
        assert!(
            file_as_junction.symlink_metadata().is_ok(),
            "cleanup_script must never delete a directory junction planted at the exe path"
        );

        let _ = std::fs::remove_dir(&fake_downloads);
        let _ = std::fs::remove_dir(&file_as_junction);
    }

    /// No test may remove the real WinMedic: its folders hold the
    /// developer's settings, logs and registry backups, and "the program"
    /// would be the test binary. Everything worth asserting is reachable
    /// through [`Removal::of`] with folders under the temp folder.
    #[test]
    fn no_test_in_the_tree_removes_the_real_winmedic() {
        let mut offenders = Vec::new();
        for needle in [
            "remove_this_installation(",
            "Removal::of_this_pc(",
            "self_remove::request(",
        ] {
            offenders.extend(crate::utils::test_guard::integration_test_lines_mentioning(
                needle,
            ));
        }

        assert!(
            offenders.is_empty(),
            "these tests would delete WinMedic's real folders and registry key: {offenders:?}"
        );
    }

    #[test]
    fn nothing_is_requested_until_someone_asks() {
        // No test calls `request`: it would stay set for every test after.
        assert!(!requested());
    }

    fn build_app_exec_link_buffer(tag: u32, version: u32, fields: &[&str]) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&version.to_le_bytes());
        for field in fields {
            for unit in field.encode_utf16() {
                payload.extend_from_slice(&unit.to_le_bytes());
            }
            payload.extend_from_slice(&0u16.to_le_bytes());
        }
        let mut buf = Vec::new();
        buf.extend_from_slice(&tag.to_le_bytes());
        buf.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&payload);
        buf
    }

    #[test]
    fn app_exec_link_target_parsing_and_validation() {
        let valid_target = r"C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_1.24.0_x64__8wekyb3d8bbwe\winget.exe";
        let valid = build_app_exec_link_buffer(
            IO_REPARSE_TAG_APPEXECLINK,
            3,
            &[
                WINGET_PACKAGE_FAMILY_NAME,
                WINGET_APP_USER_MODEL_ID,
                valid_target,
                "0",
            ],
        );
        let parsed = parse_app_exec_link(&valid).expect("valid AppExecLink");
        assert!(is_official_winget_app_exec_link(&parsed), "{parsed:?}");

        // Canonical re-serialization round-trips cleanly and rejects untrusted targets.
        let canonical_buf =
            build_winget_app_exec_link_buffer(Path::new(valid_target)).expect("canonical buffer");
        assert_eq!(parse_app_exec_link(&canonical_buf), Some(parsed));
        assert_eq!(
            build_winget_app_exec_link_buffer(Path::new(
                r"C:\Users\Bob\AppData\Local\Microsoft\WindowsApps\winget.exe"
            )),
            None
        );

        // Table-driven negative AppExecLink parsing cases.
        for (case, tag, version, fields) in [
            (
                "wrong_reparse_tag_symlink",
                0xA000_000Cu32,
                3u32,
                vec![
                    WINGET_PACKAGE_FAMILY_NAME,
                    WINGET_APP_USER_MODEL_ID,
                    valid_target,
                ],
            ),
            (
                "wrong_version",
                IO_REPARSE_TAG_APPEXECLINK,
                2,
                vec![
                    WINGET_PACKAGE_FAMILY_NAME,
                    WINGET_APP_USER_MODEL_ID,
                    valid_target,
                ],
            ),
            (
                "missing_target_field",
                IO_REPARSE_TAG_APPEXECLINK,
                3,
                vec![WINGET_PACKAGE_FAMILY_NAME, WINGET_APP_USER_MODEL_ID],
            ),
        ] {
            let buf = build_app_exec_link_buffer(tag, version, &fields);
            assert_eq!(parse_app_exec_link(&buf), None, "case={case}");
        }

        // Table-driven official WinGet identity & target validation cases.
        for (case, pfn, aumid, target, expected) in [
            (
                "official_x64",
                WINGET_PACKAGE_FAMILY_NAME,
                WINGET_APP_USER_MODEL_ID,
                valid_target,
                true,
            ),
            (
                "official_x86_program_files",
                WINGET_PACKAGE_FAMILY_NAME,
                WINGET_APP_USER_MODEL_ID,
                r"C:\Program Files (x86)\WindowsApps\Microsoft.DesktopAppInstaller_1.30.320.0_arm64__8wekyb3d8bbwe\winget.exe",
                true,
            ),
            (
                "forged_package_family_name",
                "Attacker.FakeInstaller_1234567890abc",
                WINGET_APP_USER_MODEL_ID,
                valid_target,
                false,
            ),
            (
                "forged_aumid",
                WINGET_PACKAGE_FAMILY_NAME,
                "Microsoft.DesktopAppInstaller_8wekyb3d8bbwe!App",
                valid_target,
                false,
            ),
            (
                "other_windows_apps_package",
                WINGET_PACKAGE_FAMILY_NAME,
                WINGET_APP_USER_MODEL_ID,
                r"C:\Program Files\WindowsApps\Other.Package_1.0_x64__8wekyb3d8bbwe\winget.exe",
                false,
            ),
            (
                "wrong_publisher_suffix",
                WINGET_PACKAGE_FAMILY_NAME,
                WINGET_APP_USER_MODEL_ID,
                r"C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_1.0_x64__evilpub00000\winget.exe",
                false,
            ),
            (
                "non_winget_binary_in_package",
                WINGET_PACKAGE_FAMILY_NAME,
                WINGET_APP_USER_MODEL_ID,
                r"C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_1.24.0_x64__8wekyb3d8bbwe\AppInstaller.exe",
                false,
            ),
            (
                "nested_subdir_in_package",
                WINGET_PACKAGE_FAMILY_NAME,
                WINGET_APP_USER_MODEL_ID,
                r"C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_1.24.0_x64__8wekyb3d8bbwe\sub\winget.exe",
                false,
            ),
            (
                "user_local_windows_apps",
                WINGET_PACKAGE_FAMILY_NAME,
                WINGET_APP_USER_MODEL_ID,
                r"C:\Users\Bob\AppData\Local\Microsoft\WindowsApps\winget.exe",
                false,
            ),
            (
                "unc_share",
                WINGET_PACKAGE_FAMILY_NAME,
                WINGET_APP_USER_MODEL_ID,
                r"\\evil\share\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_1.0_x64__8wekyb3d8bbwe\winget.exe",
                false,
            ),
            (
                "traversal_outside_windows_apps",
                WINGET_PACKAGE_FAMILY_NAME,
                WINGET_APP_USER_MODEL_ID,
                r"C:\Program Files\WindowsApps\..\Temp\winget.exe",
                false,
            ),
            (
                "direct_under_windows_apps",
                WINGET_PACKAGE_FAMILY_NAME,
                WINGET_APP_USER_MODEL_ID,
                r"C:\Program Files\WindowsApps\winget.exe",
                false,
            ),
        ] {
            let link = AppExecLink {
                package_family_name: pfn.to_string(),
                app_user_model_id: aumid.to_string(),
                target_path: PathBuf::from(target),
            };
            assert_eq!(
                is_official_winget_app_exec_link(&link),
                expected,
                "case={case}"
            );
        }
    }

    #[test]
    fn per_user_and_machine_scope_winget_both_reject_user_writable_winget_exe() {
        let dir = TempDir::new("winget_untrusted_both_scopes");
        let fake_winget = dir.file("winget.exe");
        let code = "SecretLUL.WinMedic_Microsoft.Winget.Source_8wekyb3d8bbwe";
        let per_user_exe = dir.file(&format!(r"WinGet\Packages\{code}\winmedic.exe"));
        let machine_exe = PathBuf::from(format!(
            r"C:\Program Files\WinGet\Packages\{code}\winmedic.exe"
        ));

        assert!(!is_admin_only_exe(&fake_winget));
        assert!(!is_trusted_winget_exe(&fake_winget));
        assert_eq!(resolve_trusted_winget_exe(&fake_winget), None);

        for target in [&per_user_exe, &machine_exe] {
            let removal = Removal::of(target, vec![], 1, Some(fake_winget.clone())).unwrap();
            assert_eq!(
                removal.winget,
                None,
                "user-writable winget.exe must be skipped for {}",
                target.display()
            );
            assert!(!removal.cleanup_script().contains("uninstall"));
            // Decoupled cleanup: WinGet package folder is STILL scheduled for
            // empty-folder cleanup even when winget.exe is untrusted.
            assert!(
                removal
                    .program_folders
                    .iter()
                    .any(|p| p.ends_with(Path::new("WinGet").join("Packages").join(code))),
                "package folder must be queued for cleanup for {}",
                target.display()
            );
        }

        // Even the real user-writable `%LOCALAPPDATA%\Microsoft\WindowsApps\winget.exe`
        // AppExecLink (if present on the test machine) must NEVER be embedded
        // directly in the elevated cleanup script for either install scope.
        if let Some(local_alias) = crate::utils::known_folders::local_app_data()
            .map(|d| {
                d.join("Microsoft")
                    .join("WindowsApps")
                    .join(WINGET_EXE_NAME)
            })
            .filter(|p| p.symlink_metadata().is_ok())
        {
            assert!(
                !is_trusted_winget_exe(&local_alias),
                "WindowsApps alias is in a user-writable directory"
            );
            for target in [&per_user_exe, &machine_exe] {
                let removal_alias =
                    Removal::of(target, vec![], 1, Some(local_alias.clone())).unwrap();
                assert_eq!(
                    removal_alias.winget,
                    None,
                    "elevated cleanup must not invoke user-writable WindowsApps alias for {}",
                    target.display()
                );
            }
            // When `resolve_trusted_winget_exe` resolves the live WindowsApps
            // alias, it must return the verified `Program Files\WindowsApps\
            // Microsoft.DesktopAppInstaller_*__8wekyb3d8bbwe\winget.exe` target
            // (even when `READ_CONTROL` on `C:\Program Files\WindowsApps` is
            // denied), NEVER the user-writable alias itself.
            if let Some(resolved) = resolve_trusted_winget_exe(&local_alias) {
                assert!(is_trusted_winget_windows_apps_target(&resolved));
                assert!(is_trusted_winget_exe(&resolved));
                assert_ne!(resolved, local_alias);
                let accepted = Removal::of(&per_user_exe, vec![], 1, Some(resolved.clone()))
                    .expect("verified WindowsApps target must be accepted");
                assert_eq!(
                    accepted.winget,
                    Some(WingetInstall {
                        winget_exe: resolved,
                        product_code: code.to_string(),
                    })
                );
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn zone_a_staged_winget_app_exec_link_executes_and_cleans_up_in_temp_dir() {
        use std::os::windows::process::CommandExt;
        use std::process::Stdio;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let dir = TempDir::new("staged_winget_alias");

        // Rejects staging any untrusted non-WindowsApps target.
        assert!(
            stage_winget_alias_in(&dir.path, &dir.file("evil.exe"), false).is_err(),
            "untrusted target must never be staged as an AppExecLink"
        );

        // When DesktopAppInstaller is installed on the host, stage a fresh
        // canonical `IO_REPARSE_TAG_APPEXECLINK` in the temp dir and run
        // read-only `--version` (zero OS side effects) to prove Windows
        // activates WinGet cleanly without touching `%LOCALAPPDATA%`.
        let Some(target) = winget_exe().filter(|p| is_trusted_winget_windows_apps_target(p)) else {
            return;
        };

        let staged = stage_winget_alias_in(&dir.path, &target, false)
            .expect("staging canonical WinGet AppExecLink in temp dir must succeed");
        // `stage_winget_alias_in` returns the canonical long path from
        // `GetFinalPathNameByHandleW`, while `std::env::temp_dir()` can carry
        // an 8.3 short name (e.g. `C:\Users\RUNNER~1\...` on GitHub Actions).
        // Compare via `acl::same_final_path` so both short and long temp paths
        // pass while keeping the direct-child / no-reparse invariant strict.
        let staged_parent = staged.dir.parent().expect("staged dir must have a parent");
        assert!(
            acl::same_final_path(&dir.path, staged_parent),
            "staged dir {} must be directly under temp dir {}",
            staged.dir.display(),
            dir.path.display()
        );
        assert!(staged.exe.starts_with(&staged.dir));

        let parsed = read_app_exec_link(&staged.exe).expect("staged file must be AppExecLink");
        assert!(is_official_winget_app_exec_link(&parsed));
        assert_eq!(parsed.target_path, target);

        let output = std::process::Command::new(&staged.exe)
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .expect("staged AppExecLink must execute");
        assert!(
            output.status.success(),
            "staged WinGet AppExecLink --version failed: {output:?}"
        );

        staged.cleanup_now();
        assert!(!staged.exe.exists(), "staged alias file must be removed");
        assert!(!staged.dir.exists(), "staged directory must be removed");
    }

    #[cfg(windows)]
    #[test]
    fn removal_of_respects_admin_only_check_for_winget_and_choco() {
        let dir = TempDir::new("winget_admin_ok");
        let code = "SecretLUL.WinMedic_Microsoft.Winget.Source_8wekyb3d8bbwe";
        let per_user_exe = dir.file(&format!(r"WinGet\Packages\{code}\winmedic.exe"));
        let fake_winget = dir.file("winget.exe");

        // Rejects when the trust check says not admin-only, accepts when it says admin-only.
        let denied =
            Removal::of_with_trust(&per_user_exe, vec![], 1, Some(fake_winget.clone()), |_| {
                false
            })
            .unwrap();
        assert_eq!(denied.winget, None);

        let allowed =
            Removal::of_with_trust(&per_user_exe, vec![], 1, Some(fake_winget.clone()), |_| {
                true
            })
            .unwrap();
        assert_eq!(
            allowed.winget,
            Some(WingetInstall {
                winget_exe: fake_winget,
                product_code: code.to_string(),
            })
        );

        // On hosts where System32's full chain (including C:\) is strictly
        // admin-only, production `Removal::of` accepts an admin-only binary.
        let admin_bin = crate::utils::cmd::system_program("cmd.exe").expect("cmd.exe");
        let prod = Removal::of(&per_user_exe, vec![], 1, Some(admin_bin.clone())).unwrap();
        if is_admin_only_exe(&admin_bin) {
            assert_eq!(
                prod.winget,
                Some(WingetInstall {
                    winget_exe: admin_bin,
                    product_code: code.to_string(),
                })
            );
        } else {
            assert_eq!(prod.winget, None);
        }
    }

    #[test]
    fn cleanup_pin_plan_and_script_release_winget_package_dir_before_uninstall() {
        let abs = |parts: &[&str]| -> PathBuf {
            #[cfg(windows)]
            let mut path = PathBuf::from(r"C:\");
            #[cfg(not(windows))]
            let mut path = PathBuf::from("/");
            for part in parts {
                path.push(part);
            }
            path
        };

        let code = "SecretLUL.WinMedic_Microsoft.Winget.Source_8wekyb3d8bbwe";
        let packages = abs(&[
            "Users",
            "Alice",
            "AppData",
            "Local",
            "Microsoft",
            "WinGet",
            "Packages",
        ]);
        let pkg_dir = packages.join(code);
        let links_dir = abs(&[
            "Users",
            "Alice",
            "AppData",
            "Local",
            "Microsoft",
            "WinGet",
            "Links",
        ]);
        let trusted_winget = abs(&[
            "Program Files",
            "WindowsApps",
            "Microsoft.DesktopAppInstaller_1.24.0_x64__8wekyb3d8bbwe",
            "winget.exe",
        ]);
        let winget_install = Some(WingetInstall {
            winget_exe: trusted_winget.clone(),
            product_code: code.to_string(),
        });

        let machine_pkg = abs(&["Program Files", "WinGet", "Packages", code]);
        let apps_dir = abs(&["Users", "Alice", "Apps"]);
        let apps_own = apps_dir.join("WinMedic");
        let downloads_dir = abs(&["Users", "Alice", "Downloads"]);
        let choco_lib = abs(&["Users", "Alice", "choco", "lib"]);
        let choco_pkg = choco_lib.join("winmedic");
        let choco_tools = choco_pkg.join("tools");
        let choco_exe = abs(&["ProgramData", "chocolatey", "choco.exe"]);

        struct PinCase {
            name: &'static str,
            removal: Removal,
            admin_only: bool,
            expected: CleanupPinPlan,
        }

        for case in [
            PinCase {
                name: "per_user_winget_direct",
                removal: Removal {
                    pid: 1,
                    files: vec![
                        pkg_dir.join("winmedic.exe"),
                        pkg_dir.join("winmedic.exe.old-v0.15.0"),
                    ],
                    link_files: vec![],
                    folders: vec![],
                    program_folders: vec![pkg_dir.clone()],
                    winget: winget_install.clone(),
                    chocolatey: None,
                },
                admin_only: false,
                expected: CleanupPinPlan {
                    permanent: vec![packages.clone()],
                    before_package_manager: vec![pkg_dir.clone()],
                    before_program_folders: vec![],
                },
            },
            PinCase {
                name: "per_user_winget_via_symlink",
                removal: Removal {
                    pid: 1,
                    files: vec![links_dir.join("winmedic.exe"), pkg_dir.join("winmedic.exe")],
                    link_files: vec![links_dir.join("winmedic.exe")],
                    folders: vec![],
                    program_folders: vec![pkg_dir.clone()],
                    winget: winget_install.clone(),
                    chocolatey: None,
                },
                admin_only: false,
                expected: CleanupPinPlan {
                    permanent: vec![links_dir.clone(), packages.clone()],
                    before_package_manager: vec![pkg_dir.clone()],
                    before_program_folders: vec![],
                },
            },
            PinCase {
                name: "per_user_winget_nested_archive",
                removal: Removal {
                    pid: 1,
                    files: vec![pkg_dir.join("bin").join("winmedic.exe")],
                    link_files: vec![],
                    folders: vec![],
                    program_folders: vec![pkg_dir.join("bin"), pkg_dir.clone()],
                    winget: winget_install.clone(),
                    chocolatey: None,
                },
                admin_only: false,
                expected: CleanupPinPlan {
                    permanent: vec![packages.clone()],
                    before_package_manager: vec![pkg_dir.join("bin"), pkg_dir.clone()],
                    before_program_folders: vec![],
                },
            },
            PinCase {
                name: "per_user_winget_nested_own_folder",
                removal: Removal {
                    pid: 1,
                    files: vec![pkg_dir.join("WinMedic").join("winmedic.exe")],
                    link_files: vec![],
                    folders: vec![],
                    program_folders: vec![pkg_dir.join("WinMedic"), pkg_dir.clone()],
                    winget: winget_install.clone(),
                    chocolatey: None,
                },
                admin_only: false,
                expected: CleanupPinPlan {
                    permanent: vec![packages.clone()],
                    before_package_manager: vec![pkg_dir.join("WinMedic"), pkg_dir.clone()],
                    before_program_folders: vec![],
                },
            },
            PinCase {
                name: "machine_scope_winget",
                removal: Removal {
                    pid: 1,
                    files: vec![machine_pkg.join("winmedic.exe")],
                    link_files: vec![],
                    folders: vec![],
                    program_folders: vec![machine_pkg],
                    winget: winget_install.clone(),
                    chocolatey: None,
                },
                admin_only: true,
                expected: CleanupPinPlan::default(),
            },
            PinCase {
                name: "per_user_winget_without_trusted_winget",
                removal: Removal {
                    pid: 1,
                    files: vec![links_dir.join("winmedic.exe"), pkg_dir.join("winmedic.exe")],
                    link_files: vec![links_dir.join("winmedic.exe")],
                    folders: vec![],
                    program_folders: vec![],
                    winget: None,
                    chocolatey: None,
                },
                admin_only: false,
                expected: CleanupPinPlan {
                    permanent: vec![links_dir.clone(), pkg_dir.clone()],
                    before_package_manager: vec![],
                    before_program_folders: vec![],
                },
            },
            PinCase {
                name: "per_user_winget_decoupled_without_winget",
                removal: Removal {
                    pid: 1,
                    files: vec![links_dir.join("winmedic.exe"), pkg_dir.join("winmedic.exe")],
                    link_files: vec![links_dir.join("winmedic.exe")],
                    folders: vec![],
                    program_folders: vec![pkg_dir.clone()],
                    winget: None,
                    chocolatey: None,
                },
                admin_only: false,
                expected: CleanupPinPlan {
                    permanent: vec![links_dir.clone(), packages.clone()],
                    before_package_manager: vec![],
                    before_program_folders: vec![pkg_dir.clone()],
                },
            },
            PinCase {
                name: "per_user_winget_nested_decoupled_without_winget",
                removal: Removal {
                    pid: 1,
                    files: vec![pkg_dir.join("bin").join("winmedic.exe")],
                    link_files: vec![],
                    folders: vec![],
                    program_folders: vec![pkg_dir.join("bin"), pkg_dir.clone()],
                    winget: None,
                    chocolatey: None,
                },
                admin_only: false,
                expected: CleanupPinPlan {
                    permanent: vec![packages.clone()],
                    before_package_manager: vec![],
                    before_program_folders: vec![pkg_dir.join("bin"), pkg_dir.clone()],
                },
            },
            PinCase {
                name: "standalone_user_program_folder",
                removal: Removal {
                    pid: 1,
                    files: vec![apps_own.join("winmedic.exe")],
                    link_files: vec![],
                    folders: vec![],
                    program_folders: vec![apps_own.clone()],
                    winget: None,
                    chocolatey: None,
                },
                admin_only: false,
                expected: CleanupPinPlan {
                    permanent: vec![apps_dir],
                    before_package_manager: vec![],
                    before_program_folders: vec![apps_own],
                },
            },
            PinCase {
                name: "standalone_downloads",
                removal: Removal {
                    pid: 1,
                    files: vec![downloads_dir.join("winmedic.exe")],
                    link_files: vec![],
                    folders: vec![],
                    program_folders: vec![],
                    winget: None,
                    chocolatey: None,
                },
                admin_only: false,
                expected: CleanupPinPlan {
                    permanent: vec![downloads_dir],
                    before_package_manager: vec![],
                    before_program_folders: vec![],
                },
            },
            PinCase {
                name: "user_writable_chocolatey",
                removal: Removal {
                    pid: 1,
                    files: vec![choco_tools.join("winmedic.exe")],
                    link_files: vec![],
                    folders: vec![],
                    program_folders: vec![choco_tools.clone(), choco_pkg.clone()],
                    winget: None,
                    chocolatey: Some(ChocolateyInstall {
                        choco_exe,
                        tools: choco_tools.clone(),
                    }),
                },
                admin_only: false,
                expected: CleanupPinPlan {
                    permanent: vec![choco_lib.clone()],
                    before_package_manager: vec![choco_tools.clone(), choco_pkg.clone()],
                    before_program_folders: vec![],
                },
            },
        ] {
            let plan = case.removal.dirs_to_pin_with(|_| case.admin_only);
            assert_eq!(plan, case.expected, "case={}", case.name);
        }

        // `Removal::of_with_trust` ALWAYS records the WinGet package folder(s)
        // in `program_folders` (innermost first) regardless of whether
        // `winget.exe` is trusted or available, so emptied package folders are
        // never orphaned.
        let dir = TempDir::new("winget_program_folders");
        let direct_exe = dir.file(&format!("WinGet/Packages/{code}/winmedic.exe"));
        let nested_exe = dir.file(&format!("WinGet/Packages/{code}/bin/winmedic.exe"));
        let fake_winget = dir.file("winget.exe");
        let expected_pkg_suffix = Path::new("WinGet").join("Packages").join(code);
        let expected_bin_suffix = expected_pkg_suffix.join("bin");

        let direct_trusted =
            Removal::of_with_trust(&direct_exe, vec![], 1, Some(fake_winget.clone()), |_| true)
                .unwrap();
        assert_eq!(direct_trusted.program_folders.len(), 1);
        assert!(
            direct_trusted.program_folders[0].ends_with(&expected_pkg_suffix),
            "{:?}",
            direct_trusted.program_folders
        );

        let nested_trusted =
            Removal::of_with_trust(&nested_exe, vec![], 1, Some(fake_winget.clone()), |_| true)
                .unwrap();
        assert_eq!(nested_trusted.program_folders.len(), 2);
        assert!(nested_trusted.program_folders[0].ends_with(&expected_bin_suffix));
        assert!(nested_trusted.program_folders[1].ends_with(&expected_pkg_suffix));

        let direct_untrusted =
            Removal::of_with_trust(&direct_exe, vec![], 1, Some(fake_winget), |_| false).unwrap();
        assert_eq!(direct_untrusted.winget, None);
        assert_eq!(direct_untrusted.program_folders.len(), 1);
        assert!(direct_untrusted.program_folders[0].ends_with(&expected_pkg_suffix));

        let nested_no_winget = Removal::of(&nested_exe, vec![], 1, None).unwrap();
        assert_eq!(nested_no_winget.winget, None);
        assert_eq!(nested_no_winget.program_folders.len(), 2);
        assert!(nested_no_winget.program_folders[0].ends_with(&expected_bin_suffix));
        assert!(nested_no_winget.program_folders[1].ends_with(&expected_pkg_suffix));

        // Script ordering: pre-package-manager handle disposal runs after
        // `Wait-Process` and BEFORE `winget.exe uninstall`; standalone folder
        // handle disposal runs AFTER `$files` deletion and BEFORE
        // `[System.IO.Directory]::Delete`.
        let removal = Removal {
            pid: 4242,
            files: vec![pkg_dir.join("winmedic.exe")],
            link_files: vec![],
            folders: vec![],
            program_folders: vec![pkg_dir.clone()],
            winget: winget_install,
            chocolatey: None,
        };

        let pm_only = removal.cleanup_script_with_pins(true, false, WingetInvocation::Direct);
        assert!(
            pm_only.contains("$_pmh = [Console]::In.ReadLine(); "),
            "{pm_only}"
        );
        assert!(!pm_only.contains("$_rh"), "{pm_only}");
        assert!(!pm_only.contains('"'), "{pm_only}");
        assert!(!pm_only.contains("Remove-Item"), "{pm_only}");
        let wait_pos = pm_only.find("Wait-Process -Id 4242").unwrap();
        let dispose_pm_pos = pm_only.find("if ($_pmh)").unwrap();
        let winget_pos = pm_only.find("uninstall --product-code").unwrap();
        let files_pos = pm_only.find("$files = @(").unwrap();
        assert!(
            wait_pos < dispose_pm_pos && dispose_pm_pos < winget_pos && winget_pos < files_pos,
            "{pm_only}"
        );

        // Staged AppExecLink invocation invokes the staged alias (never the
        // raw `WindowsApps\...\winget.exe`), immediately removes the staged
        // alias file (`_rm ... $true`) and staging dir, then removes `$files`.
        let staged = StagedWingetAlias {
            dir: abs(&["Windows", "Temp", "winmedic-winget-1-abcd"]),
            exe: abs(&["Windows", "Temp", "winmedic-winget-1-abcd", "winget.exe"]),
        };
        let staged_script =
            removal.cleanup_script_with_pins(true, false, WingetInvocation::Staged(&staged));
        assert!(!staged_script.contains('"'), "{staged_script}");
        assert!(!staged_script.contains("Remove-Item"), "{staged_script}");
        assert!(!staged_script.contains("-Recurse"), "{staged_script}");
        assert!(
            !staged_script.contains("WindowsApps"),
            "staged script must not directly invoke Program Files\\WindowsApps: {staged_script}"
        );
        let staged_invoke = staged_script
            .find("winmedic-winget-1-abcd")
            .expect("staged alias path");
        let staged_rm_file = staged_script
            .find("$null = _rm '")
            .expect("staged alias file cleanup");
        let staged_rm_dir = staged_script
            .find("[System.IO.Directory]::Delete('")
            .expect("staged dir cleanup");
        let staged_files = staged_script.find("$files = @(").unwrap();
        assert!(
            staged_invoke < staged_rm_file
                && staged_rm_file < staged_rm_dir
                && staged_rm_dir < staged_files,
            "{staged_script}"
        );

        // Skip invocation omits `uninstall` while preserving `$files` and
        // `program_folders` cleanup.
        let skipped_script = removal.cleanup_script_with_pins(false, true, WingetInvocation::Skip);
        assert!(!skipped_script.contains("uninstall"), "{skipped_script}");
        assert!(skipped_script.contains("$files = @("), "{skipped_script}");
        assert!(
            skipped_script.contains("[System.IO.Directory]::Delete"),
            "{skipped_script}"
        );

        let folder_only = removal.cleanup_script_with_pins(false, true, WingetInvocation::Direct);
        assert!(!folder_only.contains("$_pmh"), "{folder_only}");
        let read_rh_only = folder_only
            .find("$_rh = [Console]::In.ReadLine(); ")
            .unwrap();
        let files_only = folder_only.find("$files = @(").unwrap();
        let dispose_rh_only = folder_only.find("if ($_rh)").unwrap();
        let delete_dir_only = folder_only.find("[System.IO.Directory]::Delete").unwrap();
        assert!(
            read_rh_only < files_only
                && files_only < dispose_rh_only
                && dispose_rh_only < delete_dir_only,
            "{folder_only}"
        );

        let both = removal.cleanup_script_with_pins(true, true, WingetInvocation::Direct);
        let read_pm = both.find("$_pmh = [Console]::In.ReadLine(); ").unwrap();
        let read_rh = both.find("$_rh = [Console]::In.ReadLine(); ").unwrap();
        let wait_both = both.find("Wait-Process -Id 4242").unwrap();
        let dispose_pm = both.find("if ($_pmh)").unwrap();
        let winget_both = both.find("uninstall --product-code").unwrap();
        let files_both = both.find("$files = @(").unwrap();
        let dispose_rh = both.find("if ($_rh)").unwrap();
        let delete_dir = both.find("[System.IO.Directory]::Delete").unwrap();
        assert!(
            read_pm < read_rh
                && read_rh < wait_both
                && wait_both < dispose_pm
                && dispose_pm < winget_both
                && winget_both < files_both
                && files_both < dispose_rh
                && dispose_rh < delete_dir,
            "{both}"
        );
        assert!(!both.contains('"'), "{both}");
    }

    #[cfg(windows)]
    #[test]
    fn start_cleanup_pins_winget_package_dir_during_wait_then_releases_before_uninstall() {
        use std::os::windows::process::CommandExt;
        use std::process::Stdio;
        use std::time::{Duration, Instant};
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let dir = TempDir::new("winget_pin_release");
        let code = "SecretLUL.WinMedic_Microsoft.Winget.Source_8wekyb3d8bbwe";
        let exe = dir.file(&format!(r"WinGet\Packages\{code}\winmedic.exe"));
        let retired = dir.file(&format!(r"WinGet\Packages\{code}\winmedic.exe.old-v0.15.0"));
        let pkg_dir = exe.parent().unwrap().to_path_buf();
        let packages_dir = pkg_dir.parent().unwrap().to_path_buf();

        // Harmless system binary stand-in for `winget.exe` (exits immediately
        // on unknown args, zero window, zero OS side effects).
        let stand_in_winget = system_program("whoami.exe").expect("whoami.exe");

        let mut waited_for = std::process::Command::new("ping.exe")
            .args(["-n", "5", "127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .expect("ping.exe did not start");

        let removal =
            Removal::of_with_trust(&exe, vec![], waited_for.id(), Some(stand_in_winget), |_| {
                true
            })
            .unwrap();
        let plan = removal.dirs_to_pin_for_cleanup();
        assert_eq!(plan.before_package_manager.len(), 1, "{plan:?}");
        assert_eq!(plan.permanent.len(), 1, "{plan:?}");
        assert!(plan.before_program_folders.is_empty(), "{plan:?}");

        removal.start_cleanup().unwrap();

        // While WinMedic is still running, both the package folder and its
        // `WinGet\Packages` parent must be pinned against rename/junction swap.
        assert!(
            std::fs::rename(&pkg_dir, dir.path.join("pkg_moved")).is_err(),
            "WinGet package dir must remain pinned during Wait-Process"
        );
        assert!(
            std::fs::rename(&packages_dir, dir.path.join("packages_moved")).is_err(),
            "WinGet\\Packages parent must remain pinned during Wait-Process"
        );

        let deadline = Instant::now() + Duration::from_secs(60);
        while (exe.exists() || retired.exists() || pkg_dir.exists()) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(200));
        }
        let _ = waited_for.kill();
        let _ = waited_for.wait();

        assert!(!exe.exists(), "winmedic.exe must be deleted after exit");
        assert!(!retired.exists(), "update leftover must be deleted");
        assert!(
            !pkg_dir.exists(),
            "WinGet package dir pin must be released before uninstall/cleanup so the folder is not orphaned"
        );
        assert!(
            packages_dir.exists(),
            "WinGet\\Packages parent directory itself must remain intact"
        );
    }

    #[cfg(windows)]
    #[test]
    fn zone_a_decoupled_winget_package_folder_is_cleaned_up_when_winget_unavailable() {
        use std::os::windows::process::CommandExt;
        use std::process::Stdio;
        use std::time::{Duration, Instant};
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let dir = TempDir::new("winget_decoupled_cleanup");
        let code = "SecretLUL.WinMedic_Microsoft.Winget.Source_8wekyb3d8bbwe";
        let exe = dir.file(&format!(r"WinGet\Packages\{code}\bin\winmedic.exe"));
        let retired = dir.file(&format!(
            r"WinGet\Packages\{code}\bin\winmedic.exe.old-v0.15.0"
        ));
        let bin_dir = exe.parent().unwrap().to_path_buf();
        let pkg_dir = bin_dir.parent().unwrap().to_path_buf();
        let packages_dir = pkg_dir.parent().unwrap().to_path_buf();

        let mut waited_for = std::process::Command::new("ping.exe")
            .args(["-n", "5", "127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .expect("ping.exe did not start");

        // `winget_exe` is `None`: package folders must still be pinned during
        // `Wait-Process` and removed once emptied after `winmedic.exe` is gone.
        let removal = Removal::of(&exe, vec![], waited_for.id(), None).unwrap();
        assert_eq!(removal.winget, None);
        let plan = removal.dirs_to_pin_for_cleanup();
        assert_eq!(plan.before_package_manager.len(), 0, "{plan:?}");
        assert_eq!(plan.before_program_folders.len(), 2, "{plan:?}");
        assert_eq!(plan.permanent.len(), 1, "{plan:?}");

        removal.start_cleanup().unwrap();

        assert!(
            std::fs::rename(&pkg_dir, dir.path.join("pkg_moved")).is_err(),
            "WinGet package dir must stay pinned during Wait-Process"
        );
        assert!(
            std::fs::rename(&packages_dir, dir.path.join("packages_moved")).is_err(),
            "WinGet\\Packages parent must stay pinned during Wait-Process"
        );

        let deadline = Instant::now() + Duration::from_secs(60);
        while (exe.exists() || retired.exists() || pkg_dir.exists()) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(200));
        }
        let _ = waited_for.kill();
        let _ = waited_for.wait();

        assert!(!exe.exists(), "winmedic.exe must be deleted");
        assert!(!retired.exists(), "update leftover must be deleted");
        assert!(
            !bin_dir.exists(),
            "nested WinGet bin subdir must be deleted"
        );
        assert!(
            !pkg_dir.exists(),
            "emptied WinGet package folder must not be orphaned when winget_exe is None"
        );
        assert!(
            packages_dir.exists(),
            "WinGet\\Packages parent itself must remain intact"
        );
    }
}
