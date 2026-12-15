//! User Shell Folders (`HKCU\...\Explorer\User Shell Folders`) integrity check
//! and opt-in restore-to-default repair.
//!
//! Inspects the nine core per-user shell folders (`Desktop`, `Personal` /
//! Documents, `{374DE290-123F-4565-9164-39C4925E467B}` / Downloads, `AppData`,
//! `Local AppData`, `My Pictures`, `My Music`, `My Video`, `Favorites`) for
//! dead paths pointing at missing directories on local fixed drives.
//!
//! Safety filters (zero false positives):
//! - Expands `%USERPROFILE%` and other `%VAR%` references through an injectable
//!   environment seam; any path containing an unexpanded variable is skipped.
//! - Network shares (`\\server\share`, `\\?\UNC\...`), mapped network drives
//!   (`DRIVE_REMOTE`), removable drives (`DRIVE_REMOVABLE`), and absent drive
//!   letters are never flagged.
//! - OneDrive Known Folder Move paths (e.g. `...\OneDrive\Desktop` or
//!   `...\OneDrive - Org\Documents`) are never flagged while their OneDrive
//!   root folder exists (or is inaccessible).
//! - Paths whose existence cannot be determined (BitLocker-locked volumes,
//!   permission errors) are skipped; only genuinely missing folders
//!   (`PathState::Missing`) on an existing local fixed drive are reported.

use crate::engine::issue::{
    BY_HAND, Issue, RepairBenefit, RepairPace, RepairPhase, RiskScore, Severity,
};
use crate::modules::{
    DiagnosticModule, FixProgress, ModuleConfig, ModuleProgress, Repaired, send_fix_step,
    send_progress,
};
use crate::safety::reg_backup::RegBackupManager;
use crate::utils::cmd::{CommandRunner, SystemCommandRunner};
use crate::utils::debug_log::DebugTrace;
use crate::utils::registry::{self, RegValue};
use crate::utils::system_info::{DriveTypeSource, on_fixed_drive, real_drive_type};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::Sender;

/// Registry key holding per-user expandable shell folder paths.
pub const USER_SHELL_FOLDERS_KEY: &str =
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders";

/// Injectable environment variable resolver for expanding `%USERPROFILE%` and
/// other `%VAR%` tokens without reading host state in tests.
pub type EnvLookup = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// Result of probing whether a directory path exists on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathState {
    Exists,
    Missing,
    /// Access denied, locked BitLocker volume, or I/O error — never treated as missing.
    Inaccessible,
}

/// Injectable filesystem existence probe so tests never need to touch host paths.
pub type PathProbe = Arc<dyn Fn(&Path) -> PathState + Send + Sync>;

/// Specification of one monitored `User Shell Folders` registry value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShellFolderSpec {
    pub issue_id: &'static str,
    pub value_name: &'static str,
    pub display_name: &'static str,
    /// Standard Windows `%USERPROFILE%\...` `REG_EXPAND_SZ` default, if a safe
    /// canonical default exists.
    pub canonical_default: Option<&'static str>,
    pub severity: Severity,
}

/// The nine core Windows per-user shell folders inspected by this module.
pub const MONITORED_SHELL_FOLDERS: &[ShellFolderSpec] = &[
    ShellFolderSpec {
        issue_id: "shell_folder_desktop",
        value_name: "Desktop",
        display_name: "Desktop",
        canonical_default: Some(r"%USERPROFILE%\Desktop"),
        severity: Severity::Warning,
    },
    ShellFolderSpec {
        issue_id: "shell_folder_documents",
        value_name: "Personal",
        display_name: "Documents",
        canonical_default: Some(r"%USERPROFILE%\Documents"),
        severity: Severity::Warning,
    },
    ShellFolderSpec {
        issue_id: "shell_folder_downloads",
        value_name: "{374DE290-123F-4565-9164-39C4925E467B}",
        display_name: "Downloads",
        canonical_default: Some(r"%USERPROFILE%\Downloads"),
        severity: Severity::Warning,
    },
    ShellFolderSpec {
        issue_id: "shell_folder_appdata",
        value_name: "AppData",
        display_name: "Roaming AppData",
        canonical_default: Some(r"%USERPROFILE%\AppData\Roaming"),
        severity: Severity::Critical,
    },
    ShellFolderSpec {
        issue_id: "shell_folder_local_appdata",
        value_name: "Local AppData",
        display_name: "Local AppData",
        canonical_default: Some(r"%USERPROFILE%\AppData\Local"),
        severity: Severity::Critical,
    },
    ShellFolderSpec {
        issue_id: "shell_folder_pictures",
        value_name: "My Pictures",
        display_name: "Pictures",
        canonical_default: Some(r"%USERPROFILE%\Pictures"),
        severity: Severity::Warning,
    },
    ShellFolderSpec {
        issue_id: "shell_folder_music",
        value_name: "My Music",
        display_name: "Music",
        canonical_default: Some(r"%USERPROFILE%\Music"),
        severity: Severity::Warning,
    },
    ShellFolderSpec {
        issue_id: "shell_folder_videos",
        value_name: "My Video",
        display_name: "Videos",
        canonical_default: Some(r"%USERPROFILE%\Videos"),
        severity: Severity::Warning,
    },
    ShellFolderSpec {
        issue_id: "shell_folder_favorites",
        value_name: "Favorites",
        display_name: "Favorites",
        canonical_default: Some(r"%USERPROFILE%\Favorites"),
        severity: Severity::Warning,
    },
];

const SHELL_FOLDERS_NOT_CHECKED: &str = "User Shell Folders were not checked: HKCU\\...\\Explorer\\User Shell Folders could not be read.";

/// Look up a monitored folder definition by its finding ID (allow-list only).
pub fn spec_for_issue(issue_id: &str) -> Option<&'static ShellFolderSpec> {
    MONITORED_SHELL_FOLDERS
        .iter()
        .find(|spec| spec.issue_id == issue_id)
}

/// Default production environment variable resolver using Windows Known Folder
/// APIs first for profile/AppData roots and falling back to `std::env::var`.
pub fn real_env_lookup() -> EnvLookup {
    Arc::new(|name| {
        let lower = name.to_ascii_lowercase();
        let known = match lower.as_str() {
            "userprofile" => crate::utils::known_folders::user_profile(),
            "localappdata" => crate::utils::known_folders::local_app_data(),
            "appdata" => crate::utils::known_folders::roaming_app_data(),
            "programdata" => crate::utils::known_folders::program_data(),
            "systemroot" | "windir" => Some(crate::utils::cmd::windows_root()),
            _ => None,
        };
        known
            .map(|p| p.to_string_lossy().into_owned())
            .or_else(|| std::env::var(name).ok())
    })
}

/// Default production path probe using [`Path::try_exists`], which treats I/O
/// and permission errors as [`PathState::Inaccessible`] rather than missing.
pub fn real_path_probe() -> PathProbe {
    Arc::new(|path| match path.try_exists() {
        Ok(true) => PathState::Exists,
        Ok(false) => PathState::Missing,
        Err(_) => PathState::Inaccessible,
    })
}

/// Expand Windows `%VAR%` environment placeholders in `raw` using `env_lookup`.
///
/// Returns `None` if `raw` is empty, contains an unmatched `%`, or references
/// any variable that `env_lookup` cannot resolve (fail-safe: never judge a
/// partially expanded path).
pub fn expand_env_vars(raw: &str, env_lookup: &dyn Fn(&str) -> Option<String>) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let mut out = String::with_capacity(trimmed.len());
    let mut rest = trimmed;
    while let Some(open) = rest.find('%') {
        out.push_str(&rest[..open]);
        let after_open = &rest[open + 1..];
        let close = after_open.find('%')?;
        let var_name = &after_open[..close];
        if var_name.is_empty() {
            return None;
        }
        let expanded = env_lookup(var_name)?;
        if expanded.trim().is_empty() {
            return None;
        }
        let clean = expanded.trim_end_matches(['\\', '/']);
        out.push_str(clean);
        rest = &after_open[close + 1..];
    }
    out.push_str(rest);

    if out.contains('%') || out.trim().is_empty() {
        return None;
    }
    Some(PathBuf::from(out))
}

/// Normalize a path string for case-insensitive equality comparisons.
fn normalize_path_str(raw: &str) -> String {
    raw.trim()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

/// If `path` sits inside a OneDrive root directory (a path component equal to
/// `OneDrive` or starting with `OneDrive - ` / `OneDrive-`, case-insensitive),
/// return that OneDrive root path (e.g. `C:\Users\Alice\OneDrive` or
/// `C:\Users\Alice\OneDrive - Contoso`).
pub fn onedrive_root_of(path: &Path) -> Option<PathBuf> {
    let mut root = PathBuf::new();
    for component in path.components() {
        root.push(component.as_os_str());
        if let Component::Normal(segment) = component {
            let lower = segment.to_string_lossy().to_ascii_lowercase();
            if lower == "onedrive"
                || lower.starts_with("onedrive -")
                || lower.starts_with("onedrive-")
            {
                return Some(root);
            }
        }
    }
    None
}

/// Why a [`DeadShellFolder`] is or is not eligible for automated restore to its
/// canonical `%USERPROFILE%\...` registry default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreEligibility {
    /// The canonical default expands to an existing local fixed-drive folder
    /// distinct from the broken path, so restoring the registry value fixes it.
    CanRestoreDefault(PathBuf),
    /// The registry already points to the canonical default location, so the
    /// folder itself is missing on disk.
    AlreadyAtDefault,
    /// The canonical default folder (`%USERPROFILE%\...`) is also missing on
    /// disk; rewriting the registry alone would leave the folder broken.
    DefaultTargetMissing(PathBuf),
    /// No canonical default exists, `%USERPROFILE%` could not be resolved, or
    /// the default does not lie on a local fixed drive.
    NoSafeCanonicalDefault,
}

/// Evaluation result for a single `User Shell Folders` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeadShellFolder {
    pub spec: ShellFolderSpec,
    pub raw_value: String,
    pub expanded_path: PathBuf,
    /// True when restoring `spec.canonical_default` in the registry would point
    /// the folder at an existing local fixed-drive default directory.
    pub can_restore_default: bool,
    /// Detailed restore eligibility reason used to tailor advice-only copy and
    /// re-verify preconditions during repair.
    pub eligibility: RestoreEligibility,
}

/// Evaluate one `User Shell Folders` value against every safety filter.
///
/// Returns `Some(DeadShellFolder)` ONLY when:
/// 1. All `%VAR%` placeholders expand cleanly.
/// 2. The expanded path is absolute and lies on a local fixed drive
///    (`DRIVE_FIXED`), excluding UNC shares, mapped drives, removable drives,
///    and absent drive letters.
/// 3. If it is under a OneDrive folder, that OneDrive root is also missing
///    (cloud placeholder folders under an existing OneDrive root are never
///    flagged).
/// 4. The expanded target directory itself probes as [`PathState::Missing`].
pub fn evaluate_shell_folder(
    spec: ShellFolderSpec,
    raw_value: &str,
    env_lookup: &dyn Fn(&str) -> Option<String>,
    drive_type: &dyn Fn(char) -> u32,
    path_probe: &dyn Fn(&Path) -> PathState,
) -> Option<DeadShellFolder> {
    let expanded = expand_env_vars(raw_value, env_lookup)?;

    // Reject relative paths, UNC shares, mapped network drives, removable
    // media, and absent drive letters.
    if !expanded.is_absolute() || !on_fixed_drive(&expanded, drive_type) {
        return None;
    }

    // Protect OneDrive Known Folder Move / cloud placeholder paths whenever
    // the OneDrive sync root exists (or is inaccessible).
    if let Some(od_root) = onedrive_root_of(&expanded)
        && path_probe(&od_root) != PathState::Missing
    {
        return None;
    }

    // Only genuinely missing paths count; Exists and Inaccessible are left alone.
    if path_probe(&expanded) != PathState::Missing {
        return None;
    }

    let eligibility = match spec.canonical_default {
        Some(default_raw) => match expand_env_vars(default_raw, env_lookup) {
            Some(default_expanded) if on_fixed_drive(&default_expanded, drive_type) => {
                // Canonical default must differ from the broken value AND
                // actually exist on disk; restoring to a missing default would
                // report "Fixed" while leaving the shell folder broken.
                let raw_is_default =
                    normalize_path_str(raw_value) == normalize_path_str(default_raw);
                let expanded_is_default = normalize_path_str(&expanded.to_string_lossy())
                    == normalize_path_str(&default_expanded.to_string_lossy());
                if raw_is_default || expanded_is_default {
                    RestoreEligibility::AlreadyAtDefault
                } else if path_probe(&default_expanded) == PathState::Exists {
                    RestoreEligibility::CanRestoreDefault(default_expanded)
                } else {
                    RestoreEligibility::DefaultTargetMissing(default_expanded)
                }
            }
            _ => RestoreEligibility::NoSafeCanonicalDefault,
        },
        None => RestoreEligibility::NoSafeCanonicalDefault,
    };
    let can_restore_default = matches!(eligibility, RestoreEligibility::CanRestoreDefault(_));

    Some(DeadShellFolder {
        spec,
        raw_value: raw_value.trim().to_string(),
        expanded_path: expanded,
        can_restore_default,
        eligibility,
    })
}

/// Build the [`Issue`] for a detected [`DeadShellFolder`].
pub fn dead_shell_folder_issue(
    module_id: &str,
    dead: &DeadShellFolder,
    auto_backup_registry: bool,
) -> Issue {
    let spec = dead.spec;
    let details = format!(
        "Registry key: {USER_SHELL_FOLDERS_KEY}\nValue: {}\nConfigured path: {}\nResolved path (missing): {}{}",
        spec.value_name,
        dead.raw_value,
        dead.expanded_path.display(),
        spec.canonical_default
            .map(|d| format!("\nStandard Windows default: {d}"))
            .unwrap_or_default()
    );

    if dead.can_restore_default
        && let Some(default_raw) = spec.canonical_default
    {
        let mut steps = Vec::new();
        if auto_backup_registry {
            steps.push(format!(
                "Create an HKLM-anchored registry backup of {USER_SHELL_FOLDERS_KEY}"
            ));
        }
        steps.push(format!(
            "Write \"{}\" = \"{default_raw}\" (REG_EXPAND_SZ) under {USER_SHELL_FOLDERS_KEY}",
            spec.value_name
        ));
        steps.push(format!(
            "Read back \"{}\" and confirm it matches \"{default_raw}\"",
            spec.value_name
        ));
        steps.push(
            "Sign out and back in (or restart Windows) so File Explorer applies the restored path"
                .to_string(),
        );

        let mut issue = Issue::new(
            spec.issue_id,
            module_id,
            format!(
                "User Shell Folder '{}' points to a missing folder",
                spec.display_name
            ),
            "User Profile & Shell",
            spec.severity,
            RiskScore::High,
            format!(
                "The '{}' shell folder ({}) points to '{}', which does not exist on this local drive. Broken shell folder paths cause File Explorer errors, failed downloads or installs, and apps failing to save settings.",
                spec.display_name,
                spec.value_name,
                dead.expanded_path.display()
            ),
            details,
            format!(
                "Back up User Shell Folders and restore '{}' to Windows' default ({default_raw})",
                spec.display_name
            ),
            steps,
        )
        .with_requires_reboot(true)
        .with_repair_phase(RepairPhase::PoliciesAndServices)
        .with_pace(RepairPace::Quick)
        .with_benefit(RepairBenefit::WindowsParts);
        issue.is_selected = false;
        return issue;
    }

    // Advice-only when the registry already points to default, the default
    // target folder is also missing on disk, or no safe canonical default
    // could be resolved on a local fixed drive.
    let (title, description, recommended_fix, steps) = match &dead.eligibility {
        RestoreEligibility::AlreadyAtDefault => (
            format!(
                "User Shell Folder '{}' is missing on disk",
                spec.display_name
            ),
            format!(
                "The '{}' shell folder ({}) already points to its default location '{}', but that folder is missing on disk. Restoring the registry value alone cannot recreate deleted user files; recreate the folder or restore it from backup.",
                spec.display_name,
                spec.value_name,
                dead.expanded_path.display()
            ),
            format!(
                "Recreate or restore the missing '{}' folder at '{}'",
                spec.display_name,
                dead.expanded_path.display()
            ),
            vec![
                format!(
                    "{BY_HAND}Create the missing folder '{}' (or restore it from your backup) so Windows and apps can access '{}'",
                    dead.expanded_path.display(),
                    spec.display_name
                ),
                format!(
                    "{BY_HAND}If you intentionally moved '{}' to another drive or cloud sync folder, verify that location in Folder Properties -> Location",
                    spec.display_name
                ),
            ],
        ),
        RestoreEligibility::DefaultTargetMissing(default_path) => (
            format!(
                "User Shell Folder '{}' points to a missing folder (default folder also missing)",
                spec.display_name
            ),
            format!(
                "The '{}' shell folder ({}) points to '{}', which does not exist on this local drive, and its standard Windows default folder '{}' is also missing on disk. Rewriting the registry value alone would leave the folder broken until a target directory exists.",
                spec.display_name,
                spec.value_name,
                dead.expanded_path.display(),
                default_path.display()
            ),
            format!(
                "Create '{}' (or recreate '{}') before restoring the '{}' folder location",
                default_path.display(),
                dead.expanded_path.display(),
                spec.display_name
            ),
            vec![
                format!(
                    "{BY_HAND}Create the default folder '{}' (or restore '{}' from your backup) on disk first",
                    default_path.display(),
                    dead.expanded_path.display()
                ),
                format!(
                    "{BY_HAND}Once '{}' exists, re-run WinMedic to restore '{}' to its default registry path or update it via Folder Properties -> Location",
                    default_path.display(),
                    spec.display_name
                ),
            ],
        ),
        RestoreEligibility::NoSafeCanonicalDefault | RestoreEligibility::CanRestoreDefault(_) => (
            format!(
                "User Shell Folder '{}' points to a missing folder",
                spec.display_name
            ),
            format!(
                "The '{}' shell folder ({}) points to '{}', which does not exist on this local drive. A safe canonical default path on a local fixed drive could not be verified (for example, %USERPROFILE% did not resolve to a local fixed drive), so WinMedic will not overwrite the registry entry automatically.",
                spec.display_name,
                spec.value_name,
                dead.expanded_path.display()
            ),
            format!(
                "Recreate '{}' or update '{}' manually in Folder Properties -> Location",
                dead.expanded_path.display(),
                spec.display_name
            ),
            vec![
                format!(
                    "{BY_HAND}Create the missing folder '{}' (or restore it from your backup) so Windows and apps can access '{}'",
                    dead.expanded_path.display(),
                    spec.display_name
                ),
                format!(
                    "{BY_HAND}Verify your %USERPROFILE% path and update '{}' in Folder Properties -> Location if you want to point it elsewhere",
                    spec.display_name
                ),
            ],
        ),
    };

    Issue::new(
        spec.issue_id,
        module_id,
        title,
        "User Profile & Shell",
        spec.severity,
        RiskScore::Low,
        description,
        details,
        recommended_fix,
        steps,
    )
    .with_advice_only()
}

/// Diagnostic module inspecting `HKCU\...\Explorer\User Shell Folders` for dead
/// local fixed-drive paths and offering opt-in restore-to-default repair.
pub struct ShellFoldersModule {
    config: ModuleConfig,
    runner: Arc<dyn CommandRunner>,
    drive_type: DriveTypeSource,
    env_lookup: EnvLookup,
    path_probe: PathProbe,
    backup_dir: PathBuf,
    not_checked: crate::modules::Unchecked,
}

impl ShellFoldersModule {
    pub fn new(config: ModuleConfig) -> Self {
        Self::with_runner(config, Arc::new(SystemCommandRunner::new()))
    }

    pub fn with_runner(config: ModuleConfig, runner: Arc<dyn CommandRunner>) -> Self {
        Self {
            config,
            runner,
            drive_type: real_drive_type(),
            env_lookup: real_env_lookup(),
            path_probe: real_path_probe(),
            backup_dir: RegBackupManager::new().backup_dir().to_path_buf(),
            not_checked: Default::default(),
        }
    }

    /// For tests: override drive classification (`GetDriveTypeW`).
    pub fn with_drive_type(mut self, drive_type: DriveTypeSource) -> Self {
        self.drive_type = drive_type;
        self
    }

    /// For tests: override environment variable expansion (`%USERPROFILE%`, etc.).
    pub fn with_env_lookup(mut self, env_lookup: EnvLookup) -> Self {
        self.env_lookup = env_lookup;
        self
    }

    /// For tests: override filesystem existence probing.
    pub fn with_path_probe(mut self, path_probe: PathProbe) -> Self {
        self.path_probe = path_probe;
        self
    }

    /// For tests: redirect registry backups and anchors to a temporary folder.
    pub fn with_backup_dir(mut self, dir: PathBuf) -> Self {
        self.backup_dir = dir;
        self
    }

    /// Read all string values under [`USER_SHELL_FOLDERS_KEY`].
    ///
    /// Uses native Unicode registry access on the real runner (preserving
    /// non-ASCII user profile names) and falls back to `reg query` when a mock
    /// runner does not supply `registry_string_values`.
    async fn read_shell_folder_values(&self) -> Result<Vec<RegValue>, String> {
        if let Some(values) = self.runner.registry_string_values(USER_SHELL_FOLDERS_KEY) {
            return values;
        }
        let keys = registry::query(&*self.runner, USER_SHELL_FOLDERS_KEY, false)
            .await?
            .unwrap_or_default();
        Ok(keys.into_iter().flat_map(|k| k.values).collect())
    }

    async fn backup_before_change(&self, description: &str) -> Result<(), String> {
        if !self.config.auto_backup_registry {
            return Ok(());
        }
        RegBackupManager::with_dir(self.backup_dir.clone())
            .export_key_with(&*self.runner, USER_SHELL_FOLDERS_KEY, description)
            .await
            .map(|_| ())
            .map_err(|e| {
                format!(
                    "Aborted: the registry backup of '{USER_SHELL_FOLDERS_KEY}' failed ({e}). Nothing was changed."
                )
            })
    }

    /// Restore a single monitored shell folder to its canonical
    /// `%USERPROFILE%\...` (`REG_EXPAND_SZ`) default with backup + read-back.
    async fn restore_shell_folder(
        &self,
        spec: ShellFolderSpec,
        progress_tx: Option<&Sender<FixProgress>>,
    ) -> Result<Repaired, String> {
        let Some(default_raw) = spec.canonical_default else {
            return Err(format!(
                "'{}' has no safe canonical default to restore automatically.",
                spec.display_name
            ));
        };

        let values = self.read_shell_folder_values().await?;
        let Some(current) = values
            .iter()
            .find(|v| v.name.eq_ignore_ascii_case(spec.value_name))
        else {
            return Ok(Repaired::NothingToRemove(format!(
                "'{}' ({}) is not present in User Shell Folders; nothing to change.",
                spec.display_name, spec.value_name
            )));
        };

        if normalize_path_str(&current.data) == normalize_path_str(default_raw) {
            return Ok(Repaired::NothingToRemove(format!(
                "'{}' already uses Windows' default path ({default_raw}); nothing was changed.",
                spec.display_name
            )));
        }

        let Some(dead) = evaluate_shell_folder(
            spec,
            &current.data,
            &*self.env_lookup,
            &*self.drive_type,
            &*self.path_probe,
        ) else {
            return Ok(Repaired::NothingToRemove(format!(
                "'{}' no longer points to a missing local fixed-drive folder; nothing was changed.",
                spec.display_name
            )));
        };
        match &dead.eligibility {
            RestoreEligibility::CanRestoreDefault(default_expanded) => {
                // Re-confirm the canonical default target still exists before writing.
                if (self.path_probe)(default_expanded) != PathState::Exists {
                    return Err(format!(
                        "Aborted: the default target folder '{}' for '{}' does not exist on disk. Create it first so restoring the registry value does not leave the folder broken.",
                        default_expanded.display(),
                        spec.display_name
                    ));
                }
            }
            RestoreEligibility::DefaultTargetMissing(default_expanded) => {
                return Err(format!(
                    "Aborted: the default target folder '{}' for '{}' does not exist on disk. Create it first so restoring the registry value does not leave the folder broken.",
                    default_expanded.display(),
                    spec.display_name
                ));
            }
            RestoreEligibility::AlreadyAtDefault => {
                return Err(format!(
                    "'{}' already resolves to its default path; recreate the missing folder on disk instead.",
                    spec.display_name
                ));
            }
            RestoreEligibility::NoSafeCanonicalDefault => {
                return Err(format!(
                    "'{}' cannot be restored automatically because no safe canonical default on a local fixed drive could be verified.",
                    spec.display_name
                ));
            }
        }

        let tx_opt = progress_tx.cloned();
        if self.config.auto_backup_registry {
            send_fix_step(
                &tx_opt,
                spec.issue_id,
                "Backing up HKCU User Shell Folders key...",
            )
            .await;
            self.backup_before_change(&format!(
                "Before restoring User Shell Folder '{}' ({}) to default",
                spec.display_name, spec.value_name
            ))
            .await?;
        }

        send_fix_step(
            &tx_opt,
            spec.issue_id,
            &format!(
                "Restoring '{}' to {default_raw} (REG_EXPAND_SZ)...",
                spec.display_name
            ),
        )
        .await;
        let out = self
            .runner
            .run(
                "reg.exe",
                &[
                    "add",
                    USER_SHELL_FOLDERS_KEY,
                    "/v",
                    spec.value_name,
                    "/t",
                    "REG_EXPAND_SZ",
                    "/d",
                    default_raw,
                    "/f",
                ],
                Duration::from_secs(10),
            )
            .await?;
        if !out.success {
            return Err(format!(
                "Could not update {USER_SHELL_FOLDERS_KEY}\\{} (exit code {:?}): {}",
                spec.value_name,
                out.exit_code,
                out.stderr.trim()
            ));
        }

        // Read-back verification: confirm both value data and REG_EXPAND_SZ type.
        let after =
            registry::query_value(&*self.runner, USER_SHELL_FOLDERS_KEY, spec.value_name).await?;
        match after {
            Some(v)
                if v.kind.eq_ignore_ascii_case("REG_EXPAND_SZ")
                    && normalize_path_str(&v.data) == normalize_path_str(default_raw) =>
            {
                Ok(Repaired::Changed(format!(
                    "Restored '{}' ({}) from '{}' to '{}' (REG_EXPAND_SZ verified). Sign out and back in or restart Windows so File Explorer applies the change.{}",
                    spec.display_name,
                    spec.value_name,
                    dead.raw_value,
                    default_raw,
                    if self.config.auto_backup_registry {
                        " The previous User Shell Folders key was saved to the registry backups."
                    } else {
                        ""
                    }
                )))
            }
            other => Err(format!(
                "Verification failed: {USER_SHELL_FOLDERS_KEY}\\{} reads back as {} instead of '{}' (REG_EXPAND_SZ).",
                spec.value_name,
                other.map_or_else(
                    || "missing".to_string(),
                    |v| format!("'{}' ({})", v.data, v.kind)
                ),
                default_raw
            )),
        }
    }
}

#[async_trait::async_trait]
impl DiagnosticModule for ShellFoldersModule {
    fn id(&self) -> &'static str {
        "shell_folders"
    }

    fn name(&self) -> &'static str {
        "User Shell Folders"
    }

    fn description(&self) -> &'static str {
        "Checks per-user Desktop, Documents, Downloads, AppData, and media shell folders for broken local paths"
    }

    fn icon(&self) -> &'static str {
        "[SHF]"
    }

    fn not_checked(&self) -> Vec<String> {
        self.not_checked.notes()
    }

    async fn scan(
        &self,
        progress_tx: Option<Sender<ModuleProgress>>,
    ) -> Result<Vec<Issue>, String> {
        self.not_checked.clear();
        let dbg = DebugTrace::scan(self.id(), progress_tx.clone(), self.config.verbose_logging);

        send_progress(
            &progress_tx,
            self.id(),
            20,
            "Reading HKCU User Shell Folders...",
            Some("Inspecting per-user Desktop, Documents, Downloads, and AppData paths..."),
        )
        .await;

        let values = match self.read_shell_folder_values().await {
            Ok(values) => values,
            Err(err) => {
                self.not_checked.push(SHELL_FOLDERS_NOT_CHECKED);
                dbg.warn(format!("Could not read {USER_SHELL_FOLDERS_KEY}: {err}"))
                    .await;
                send_progress(
                    &progress_tx,
                    self.id(),
                    100,
                    "User Shell Folders not checked",
                    Some(&err),
                )
                .await;
                return Ok(Vec::new());
            }
        };

        let mut issues = Vec::new();
        for &spec in MONITORED_SHELL_FOLDERS {
            let Some(reg_val) = values
                .iter()
                .find(|v| v.name.eq_ignore_ascii_case(spec.value_name))
            else {
                continue;
            };
            if let Some(dead) = evaluate_shell_folder(
                spec,
                &reg_val.data,
                &*self.env_lookup,
                &*self.drive_type,
                &*self.path_probe,
            ) {
                dbg.kv(
                    spec.issue_id,
                    format!("missing: {}", dead.expanded_path.display()),
                )
                .await;
                issues.push(dead_shell_folder_issue(
                    self.id(),
                    &dead,
                    self.config.auto_backup_registry,
                ));
            }
        }

        send_progress(
            &progress_tx,
            self.id(),
            100,
            "User Shell Folders diagnostics complete",
            None,
        )
        .await;

        Ok(issues)
    }

    async fn fix(
        &self,
        issue_id: &str,
        progress_tx: Option<Sender<FixProgress>>,
    ) -> Result<String, String> {
        self.repair(issue_id, progress_tx)
            .await
            .map(|repaired| match repaired {
                Repaired::Changed(msg) | Repaired::NothingToRemove(msg) => msg,
            })
    }

    async fn repair(
        &self,
        issue_id: &str,
        progress_tx: Option<Sender<FixProgress>>,
    ) -> Result<Repaired, String> {
        let Some(&spec) = spec_for_issue(issue_id) else {
            return Err(format!("Unknown issue ID: {issue_id}"));
        };
        self.restore_shell_folder(spec, progress_tx.as_ref()).await
    }
}

#[cfg(test)]
#[path = "shell_folders_tests.rs"]
mod tests;

#[cfg(test)]
mod noop_repair_tests {
    use super::*;
    use crate::utils::cmd::{CmdOutput, MockCommandRunner};
    use crate::utils::system_info::DRIVE_FIXED;
    use std::collections::{HashMap, HashSet};

    fn fixed_c_and_d() -> DriveTypeSource {
        Arc::new(|letter| match letter.to_ascii_uppercase() {
            'C' | 'D' => DRIVE_FIXED,
            _ => 1,
        })
    }

    fn env_alice() -> EnvLookup {
        let mut map = HashMap::new();
        map.insert("userprofile".to_string(), r"C:\Users\Alice".to_string());
        Arc::new(move |name| map.get(&name.to_ascii_lowercase()).cloned())
    }

    fn probe_existing(existing: &[&str]) -> PathProbe {
        let ok_set: HashSet<String> = existing.iter().map(|s| normalize_path_str(s)).collect();
        Arc::new(move |path| {
            if ok_set.contains(&normalize_path_str(&path.to_string_lossy())) {
                PathState::Exists
            } else {
                PathState::Missing
            }
        })
    }

    fn make_repairable_downloads_issue() -> Issue {
        let spec = spec_for_issue("shell_folder_downloads").unwrap();
        let dead = DeadShellFolder {
            spec: *spec,
            raw_value: r"D:\Old\Downloads".to_string(),
            expanded_path: PathBuf::from(r"D:\Old\Downloads"),
            can_restore_default: true,
            eligibility: RestoreEligibility::CanRestoreDefault(PathBuf::from(
                r"C:\Users\Alice\Downloads",
            )),
        };
        let issue = dead_shell_folder_issue("shell_folders", &dead, false);
        assert!(issue.requires_reboot);
        issue
    }

    #[tokio::test]
    async fn repair_noop_cases_return_nothing_to_remove_and_do_not_set_reboot_pending() {
        let cfg = ModuleConfig {
            auto_backup_registry: false,
            ..ModuleConfig::default()
        };

        // 1. Registry value already restored to canonical default
        let mock_default = Arc::new(MockCommandRunner::new());
        mock_default.set_registry_string_values(
            USER_SHELL_FOLDERS_KEY,
            Ok(vec![RegValue {
                name: "{374DE290-123F-4565-9164-39C4925E467B}".to_string(),
                kind: "REG_EXPAND_SZ".to_string(),
                data: r"%USERPROFILE%\Downloads".to_string(),
            }]),
        );
        let mod_default = ShellFoldersModule::with_runner(cfg.clone(), mock_default.clone())
            .with_drive_type(fixed_c_and_d())
            .with_env_lookup(env_alice())
            .with_path_probe(probe_existing(&[r"C:\Users\Alice\Downloads"]));

        let res = mod_default
            .repair("shell_folder_downloads", None)
            .await
            .expect("already-default repair succeeds");
        assert!(
            matches!(&res, Repaired::NothingToRemove(msg) if msg.contains("nothing was changed")),
            "{res:?}"
        );
        let mut issue = make_repairable_downloads_issue();
        issue.record_repair(&Ok(res));
        assert!(issue.is_fixed);
        assert!(
            !issue.is_reboot_pending,
            "no-op repair must not mark reboot pending"
        );
        assert!(issue.nothing_to_remove.is_some());
        assert!(mock_default.executed().is_empty());

        // fix() still returns the descriptive Ok(msg)
        let fix_msg = mod_default
            .fix("shell_folder_downloads", None)
            .await
            .expect("fix returns descriptive message");
        assert!(fix_msg.contains("nothing was changed"), "{fix_msg}");

        // 2. Redirected target folder now exists on disk (already healthy)
        let mock_healthy = Arc::new(MockCommandRunner::new());
        mock_healthy.set_registry_string_values(
            USER_SHELL_FOLDERS_KEY,
            Ok(vec![RegValue {
                name: "{374DE290-123F-4565-9164-39C4925E467B}".to_string(),
                kind: "REG_SZ".to_string(),
                data: r"D:\Old\Downloads".to_string(),
            }]),
        );
        let mod_healthy = ShellFoldersModule::with_runner(cfg.clone(), mock_healthy.clone())
            .with_drive_type(fixed_c_and_d())
            .with_env_lookup(env_alice())
            .with_path_probe(probe_existing(&[
                r"D:\Old\Downloads",
                r"C:\Users\Alice\Downloads",
            ]));

        let res_healthy = mod_healthy
            .repair("shell_folder_downloads", None)
            .await
            .expect("already-healthy repair succeeds");
        assert!(
            matches!(&res_healthy, Repaired::NothingToRemove(msg) if msg.contains("nothing was changed")),
            "{res_healthy:?}"
        );
        let mut issue_healthy = make_repairable_downloads_issue();
        issue_healthy.record_repair(&Ok(res_healthy));
        assert!(issue_healthy.is_fixed);
        assert!(!issue_healthy.is_reboot_pending);

        // 3. Registry value absent
        let mock_absent = Arc::new(MockCommandRunner::new());
        mock_absent.set_registry_string_values(USER_SHELL_FOLDERS_KEY, Ok(Vec::new()));
        let mod_absent = ShellFoldersModule::with_runner(cfg, mock_absent)
            .with_drive_type(fixed_c_and_d())
            .with_env_lookup(env_alice())
            .with_path_probe(probe_existing(&[r"C:\Users\Alice\Downloads"]));

        let res_absent = mod_absent
            .repair("shell_folder_downloads", None)
            .await
            .expect("absent value repair succeeds");
        assert!(
            matches!(&res_absent, Repaired::NothingToRemove(msg) if msg.contains("nothing to change")),
            "{res_absent:?}"
        );
        let mut issue_absent = make_repairable_downloads_issue();
        issue_absent.record_repair(&Ok(res_absent));
        assert!(issue_absent.is_fixed);
        assert!(!issue_absent.is_reboot_pending);
    }

    #[tokio::test]
    async fn repair_actual_change_returns_changed_and_sets_reboot_pending() {
        let mock = Arc::new(MockCommandRunner::new());
        mock.set_registry_string_values(
            USER_SHELL_FOLDERS_KEY,
            Ok(vec![RegValue {
                name: "{374DE290-123F-4565-9164-39C4925E467B}".to_string(),
                kind: "REG_SZ".to_string(),
                data: r"D:\Old\Downloads".to_string(),
            }]),
        );
        mock.add_response("reg.exe add", CmdOutput::ok(""));
        mock.add_response(
            "reg.exe query",
            CmdOutput::ok(
                "\r\nHKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders\r\n    {374DE290-123F-4565-9164-39C4925E467B}    REG_EXPAND_SZ    %USERPROFILE%\\Downloads\r\n",
            ),
        );
        let cfg = ModuleConfig {
            auto_backup_registry: false,
            ..ModuleConfig::default()
        };
        let module = ShellFoldersModule::with_runner(cfg, mock)
            .with_drive_type(fixed_c_and_d())
            .with_env_lookup(env_alice())
            .with_path_probe(probe_existing(&[r"C:\Users\Alice\Downloads"]));

        let res = module
            .repair("shell_folder_downloads", None)
            .await
            .expect("actual repair succeeds");
        assert!(matches!(&res, Repaired::Changed(_)), "{res:?}");
        let mut issue = make_repairable_downloads_issue();
        issue.record_repair(&Ok(res));
        assert!(!issue.is_fixed);
        assert!(issue.is_reboot_pending);
    }
}
