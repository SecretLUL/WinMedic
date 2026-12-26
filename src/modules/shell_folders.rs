//! User Shell Folders integrity check and opt-in restore-to-default repair.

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
use crate::utils::registry::{
    BackupSpec, InMemoryRegistryStore, RegData, RegValue, RegView, RegistryStore, SafeRegistry,
    WindowsRegistryStore,
};
use crate::utils::system_info::{DriveTypeSource, on_fixed_drive, real_drive_type};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use tokio::sync::mpsc::Sender;

pub const USER_SHELL_FOLDERS_KEY: &str =
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders";
pub type EnvLookup = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;
pub type PathProbe = Arc<dyn Fn(&Path) -> PathState + Send + Sync>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathState {
    Exists,
    Missing,
    Inaccessible,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShellFolderSpec {
    pub issue_id: &'static str,
    pub value_name: &'static str,
    pub display_name: &'static str,
    pub canonical_default: Option<&'static str>,
    pub severity: Severity,
}
macro_rules! sf {
    ($id:expr, $val:expr, $name:expr, $def:expr, $sev:ident) => {
        ShellFolderSpec {
            issue_id: $id,
            value_name: $val,
            display_name: $name,
            canonical_default: Some($def),
            severity: Severity::$sev,
        }
    };
}
pub const MONITORED_SHELL_FOLDERS: &[ShellFolderSpec] = &[
    sf!(
        "shell_folder_desktop",
        "Desktop",
        "Desktop",
        r"%USERPROFILE%\Desktop",
        Warning
    ),
    sf!(
        "shell_folder_documents",
        "Personal",
        "Documents",
        r"%USERPROFILE%\Documents",
        Warning
    ),
    sf!(
        "shell_folder_downloads",
        "{374DE290-123F-4565-9164-39C4925E467B}",
        "Downloads",
        r"%USERPROFILE%\Downloads",
        Warning
    ),
    sf!(
        "shell_folder_appdata",
        "AppData",
        "Roaming AppData",
        r"%USERPROFILE%\AppData\Roaming",
        Critical
    ),
    sf!(
        "shell_folder_local_appdata",
        "Local AppData",
        "Local AppData",
        r"%USERPROFILE%\AppData\Local",
        Critical
    ),
    sf!(
        "shell_folder_pictures",
        "My Pictures",
        "Pictures",
        r"%USERPROFILE%\Pictures",
        Warning
    ),
    sf!(
        "shell_folder_music",
        "My Music",
        "Music",
        r"%USERPROFILE%\Music",
        Warning
    ),
    sf!(
        "shell_folder_videos",
        "My Video",
        "Videos",
        r"%USERPROFILE%\Videos",
        Warning
    ),
    sf!(
        "shell_folder_favorites",
        "Favorites",
        "Favorites",
        r"%USERPROFILE%\Favorites",
        Warning
    ),
];
const NOT_CHECKED: &str = "User Shell Folders were not checked: HKCU\\...\\Explorer\\User Shell Folders could not be read.";

pub fn spec_for_issue(id: &str) -> Option<&'static ShellFolderSpec> {
    MONITORED_SHELL_FOLDERS.iter().find(|s| s.issue_id == id)
}
pub fn real_env_lookup() -> EnvLookup {
    Arc::new(|name| {
        let known = match name.to_ascii_lowercase().as_str() {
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
pub fn real_path_probe() -> PathProbe {
    Arc::new(|p| match p.try_exists() {
        Ok(true) => PathState::Exists,
        Ok(false) => PathState::Missing,
        Err(_) => PathState::Inaccessible,
    })
}

/// Expand `%VAR%` placeholders via `resolver`. Aborts with `None` if `resolver` returns `None`
/// or on an unmatched `%` when `keep_unmatched` is false.
pub(crate) fn expand_percent_vars(
    raw: &str,
    keep_unmatched: bool,
    resolver: impl Fn(&str) -> Option<String>,
) -> Option<String> {
    let (mut out, mut rest) = (String::with_capacity(raw.len()), raw);
    while let Some(open) = rest.find('%') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        let Some(close) = after.find('%') else {
            return keep_unmatched.then(|| {
                out.push('%');
                out.push_str(after);
                out
            });
        };
        out.push_str(&resolver(&after[..close])?);
        rest = &after[close + 1..];
    }
    out.push_str(rest);
    Some(out)
}
/// Fail-safe `%VAR%` expansion; returns `None` if any placeholder remains unexpanded.
pub fn expand_env_vars(raw: &str, env_lookup: &dyn Fn(&str) -> Option<String>) -> Option<PathBuf> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    let out = expand_percent_vars(t, false, |v| {
        if v.is_empty() {
            return None;
        }
        let val = env_lookup(v)?;
        (!val.trim().is_empty()).then(|| val.trim_end_matches(['\\', '/']).to_string())
    })?;
    (!out.contains('%') && !out.trim().is_empty()).then(|| PathBuf::from(out))
}
fn normalize_path_str(raw: &str) -> String {
    raw.trim()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}
pub fn onedrive_root_of(path: &Path) -> Option<PathBuf> {
    let mut root = PathBuf::new();
    for c in path.components() {
        root.push(c.as_os_str());
        if let Component::Normal(s) = c {
            let l = s.to_string_lossy().to_ascii_lowercase();
            if l == "onedrive" || l.starts_with("onedrive -") || l.starts_with("onedrive-") {
                return Some(root);
            }
        }
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreEligibility {
    CanRestoreDefault(PathBuf),
    AlreadyAtDefault,
    DefaultTargetMissing(PathBuf),
    NoSafeCanonicalDefault,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeadShellFolder {
    pub spec: ShellFolderSpec,
    pub raw_value: String,
    pub expanded_path: PathBuf,
    pub can_restore_default: bool,
    pub eligibility: RestoreEligibility,
}

/// Returns `Some` only for provably missing paths on local fixed drives,
/// skipping unexpanded variables and OneDrive roots that exist or are inaccessible.
pub fn evaluate_shell_folder(
    spec: ShellFolderSpec,
    raw: &str,
    env: &dyn Fn(&str) -> Option<String>,
    drive: &dyn Fn(char) -> u32,
    probe: &dyn Fn(&Path) -> PathState,
) -> Option<DeadShellFolder> {
    let exp = expand_env_vars(raw, env)?;
    if !exp.is_absolute() || !on_fixed_drive(&exp, drive) {
        return None;
    }
    if let Some(od) = onedrive_root_of(&exp)
        && probe(&od) != PathState::Missing
    {
        return None;
    }
    if probe(&exp) != PathState::Missing {
        return None;
    }
    let eligibility = match spec
        .canonical_default
        .and_then(|d| Some((d, expand_env_vars(d, env)?)))
    {
        Some((def_raw, def)) if on_fixed_drive(&def, drive) => {
            // Canonical default must differ from the broken value and exist on disk.
            if normalize_path_str(raw) == normalize_path_str(def_raw)
                || normalize_path_str(&exp.to_string_lossy())
                    == normalize_path_str(&def.to_string_lossy())
            {
                RestoreEligibility::AlreadyAtDefault
            } else if probe(&def) == PathState::Exists {
                RestoreEligibility::CanRestoreDefault(def)
            } else {
                RestoreEligibility::DefaultTargetMissing(def)
            }
        }
        _ => RestoreEligibility::NoSafeCanonicalDefault,
    };
    let can_restore_default = matches!(eligibility, RestoreEligibility::CanRestoreDefault(_));
    Some(DeadShellFolder {
        spec,
        raw_value: raw.trim().into(),
        expanded_path: exp,
        can_restore_default,
        eligibility,
    })
}

pub fn dead_shell_folder_issue(mod_id: &str, dead: &DeadShellFolder, auto_backup: bool) -> Issue {
    let (spec, exp, name, val) = (
        dead.spec,
        dead.expanded_path.display(),
        dead.spec.display_name,
        dead.spec.value_name,
    );
    let def_line = spec
        .canonical_default
        .map(|d| format!("\nStandard Windows default: {d}"))
        .unwrap_or_default();
    let details = format!(
        "Registry key: {USER_SHELL_FOLDERS_KEY}\nValue: {val}\nConfigured path: {}\nResolved path (missing): {exp}{def_line}",
        dead.raw_value
    );
    let mk = |title, risk, desc, rec, steps| {
        Issue::new(
            spec.issue_id,
            mod_id,
            title,
            "User Profile & Shell",
            spec.severity,
            risk,
            desc,
            details.clone(),
            rec,
            steps,
        )
        .with_repair_phase(RepairPhase::PoliciesAndServices)
        .with_fix_kind("shell_folder")
    };
    if dead.can_restore_default
        && let Some(def) = spec.canonical_default
    {
        let mut steps = if auto_backup {
            vec![format!(
                "Create an HKLM-anchored registry backup of {USER_SHELL_FOLDERS_KEY}"
            )]
        } else {
            Vec::new()
        };
        steps.extend([
            format!("Write \"{val}\" = \"{def}\" (REG_EXPAND_SZ) under {USER_SHELL_FOLDERS_KEY}"),
            format!("Read back \"{val}\" and confirm it matches \"{def}\""),
            "Sign out and back in (or restart Windows) so File Explorer applies the restored path"
                .into(),
        ]);
        let desc = format!(
            "The '{name}' shell folder ({val}) points to '{exp}', which does not exist on this local drive. Broken shell folder paths cause File Explorer errors, failed downloads or installs, and apps failing to save settings."
        );
        let mut issue = mk(
            format!("User Shell Folder '{name}' points to a missing folder"),
            RiskScore::High,
            desc,
            format!("Back up User Shell Folders and restore '{name}' to Windows' default ({def})"),
            steps,
        )
        .with_requires_reboot(true)
        .with_repair_phase(RepairPhase::PoliciesAndServices)
        .with_pace(RepairPace::Quick)
        .with_benefit(RepairBenefit::WindowsParts);
        issue.is_selected = false;
        return issue;
    }
    let (title, desc, rec, steps) = match &dead.eligibility {
        RestoreEligibility::AlreadyAtDefault => (
            format!("User Shell Folder '{name}' is missing on disk"),
            format!(
                "The '{name}' shell folder ({val}) already points to its default location '{exp}', but that folder is missing on disk. Restoring the registry value alone cannot recreate deleted user files; recreate the folder or restore it from backup."
            ),
            format!("Recreate or restore the missing '{name}' folder at '{exp}'"),
            vec![
                format!(
                    "{BY_HAND}Create the missing folder '{exp}' (or restore it from your backup) so Windows and apps can access '{name}'"
                ),
                format!(
                    "{BY_HAND}If you intentionally moved '{name}' to another drive or cloud sync folder, verify that location in Folder Properties -> Location"
                ),
            ],
        ),
        RestoreEligibility::DefaultTargetMissing(dp) => {
            let d = dp.display();
            (
                format!(
                    "User Shell Folder '{name}' points to a missing folder (default folder also missing)"
                ),
                format!(
                    "The '{name}' shell folder ({val}) points to '{exp}', which does not exist on this local drive, and its standard Windows default folder '{d}' is also missing on disk. Rewriting the registry value alone would leave the folder broken until a target directory exists."
                ),
                format!(
                    "Create '{d}' (or recreate '{exp}') before restoring the '{name}' folder location"
                ),
                vec![
                    format!(
                        "{BY_HAND}Create the default folder '{d}' (or restore '{exp}' from your backup) on disk first"
                    ),
                    format!(
                        "{BY_HAND}Once '{d}' exists, re-run WinMedic to restore '{name}' to its default registry path or update it via Folder Properties -> Location"
                    ),
                ],
            )
        }
        RestoreEligibility::NoSafeCanonicalDefault | RestoreEligibility::CanRestoreDefault(_) => (
            format!("User Shell Folder '{name}' points to a missing folder"),
            format!(
                "The '{name}' shell folder ({val}) points to '{exp}', which does not exist on this local drive. A safe canonical default path on a local fixed drive could not be verified (for example, %USERPROFILE% did not resolve to a local fixed drive), so WinMedic will not overwrite the registry entry automatically."
            ),
            format!(
                "Recreate '{exp}' or update '{name}' manually in Folder Properties -> Location"
            ),
            vec![
                format!(
                    "{BY_HAND}Create the missing folder '{exp}' (or restore it from your backup) so Windows and apps can access '{name}'"
                ),
                format!(
                    "{BY_HAND}Verify your %USERPROFILE% path and update '{name}' in Folder Properties -> Location if you want to point it elsewhere"
                ),
            ],
        ),
    };
    mk(title, RiskScore::Low, desc, rec, steps).with_advice_only()
}

pub struct ShellFoldersModule {
    config: ModuleConfig,
    registry: Arc<dyn RegistryStore>,
    drive_type: DriveTypeSource,
    env_lookup: EnvLookup,
    path_probe: PathProbe,
    backup_dir: PathBuf,
    not_checked: crate::modules::Unchecked,
}
impl ShellFoldersModule {
    pub fn new(config: ModuleConfig) -> Self {
        let runner: Arc<dyn CommandRunner> = Arc::new(SystemCommandRunner::new());
        let reg: Arc<dyn RegistryStore> = Arc::new(WindowsRegistryStore::live(runner.clone()));
        Self::with_runner(config, runner).with_registry(reg)
    }
    pub fn with_runner(config: ModuleConfig, _runner: Arc<dyn CommandRunner>) -> Self {
        Self {
            config,
            registry: Arc::new(InMemoryRegistryStore::new()),
            drive_type: real_drive_type(),
            env_lookup: real_env_lookup(),
            path_probe: real_path_probe(),
            backup_dir: RegBackupManager::new().backup_dir().into(),
            not_checked: Default::default(),
        }
    }
    pub fn with_registry(mut self, r: Arc<dyn RegistryStore>) -> Self {
        self.registry = r;
        self
    }
    pub fn with_drive_type(mut self, d: DriveTypeSource) -> Self {
        self.drive_type = d;
        self
    }
    pub fn with_env_lookup(mut self, e: EnvLookup) -> Self {
        self.env_lookup = e;
        self
    }
    pub fn with_path_probe(mut self, p: PathProbe) -> Self {
        self.path_probe = p;
        self
    }
    pub fn with_backup_dir(mut self, d: PathBuf) -> Self {
        self.backup_dir = d;
        self
    }
    fn safe_reg(&self) -> SafeRegistry {
        SafeRegistry::new(Arc::clone(&self.registry))
            .with_backup_dir(self.backup_dir.clone())
            .with_auto_backup(self.config.auto_backup_registry)
    }
    async fn read_values(&self) -> Result<Vec<RegValue>, String> {
        self.safe_reg()
            .read_string_values(USER_SHELL_FOLDERS_KEY, RegView::Default)
            .await
            .map_err(|e| e.to_string())
    }

    async fn restore_shell_folder(
        &self,
        spec: ShellFolderSpec,
        progress_tx: Option<&Sender<FixProgress>>,
    ) -> Result<Repaired, String> {
        let (name, val) = (spec.display_name, spec.value_name);
        let Some(def_raw) = spec.canonical_default else {
            return Err(format!(
                "'{name}' has no safe canonical default to restore automatically."
            ));
        };
        let values = self.read_values().await?;
        let Some(cur) = values.iter().find(|v| v.name.eq_ignore_ascii_case(val)) else {
            return Ok(Repaired::NothingToRemove(format!(
                "'{name}' ({val}) is not present in User Shell Folders; nothing to change."
            )));
        };
        if normalize_path_str(&cur.data) == normalize_path_str(def_raw) {
            return Ok(Repaired::NothingToRemove(format!(
                "'{name}' already uses Windows' default path ({def_raw}); nothing was changed."
            )));
        }
        let Some(dead) = evaluate_shell_folder(
            spec,
            &cur.data,
            &*self.env_lookup,
            &*self.drive_type,
            &*self.path_probe,
        ) else {
            return Ok(Repaired::NothingToRemove(format!(
                "'{name}' no longer points to a missing local fixed-drive folder; nothing was changed."
            )));
        };
        let miss = |p: &Path| {
            format!(
                "Aborted: the default target folder '{}' for '{name}' does not exist on disk. Create it first so restoring the registry value does not leave the folder broken.",
                p.display()
            )
        };
        match &dead.eligibility {
            RestoreEligibility::CanRestoreDefault(d)
                if (self.path_probe)(d) != PathState::Exists =>
            {
                return Err(miss(d));
            }
            RestoreEligibility::CanRestoreDefault(_) => {}
            RestoreEligibility::DefaultTargetMissing(d) => return Err(miss(d)),
            RestoreEligibility::AlreadyAtDefault => {
                return Err(format!(
                    "'{name}' already resolves to its default path; recreate the missing folder on disk instead."
                ));
            }
            RestoreEligibility::NoSafeCanonicalDefault => {
                return Err(format!(
                    "'{name}' cannot be restored automatically because no safe canonical default on a local fixed drive could be verified."
                ));
            }
        }
        let tx = progress_tx.cloned();
        if self.config.auto_backup_registry {
            send_fix_step(
                &tx,
                spec.issue_id,
                "Backing up HKCU User Shell Folders key...",
            )
            .await;
        }
        send_fix_step(
            &tx,
            spec.issue_id,
            &format!("Restoring '{name}' to {def_raw} (REG_EXPAND_SZ)..."),
        )
        .await;
        let bk = BackupSpec::key(
            USER_SHELL_FOLDERS_KEY,
            RegView::Default,
            format!("Before restoring User Shell Folder '{name}' ({val}) to default"),
        );
        self.safe_reg()
            .set_value_verified(
                USER_SHELL_FOLDERS_KEY,
                val,
                &RegData::ExpandSz(def_raw.into()),
                RegView::Default,
                Some(bk),
            )
            .await
            .map_err(|e| e.to_string())?;
        let bnote = if self.config.auto_backup_registry {
            " The previous User Shell Folders key was saved to the registry backups."
        } else {
            ""
        };
        Ok(Repaired::Changed(format!(
            "Restored '{name}' ({val}) from '{}' to '{def_raw}' (REG_EXPAND_SZ verified). Sign out and back in or restart Windows so File Explorer applies the change.{bnote}",
            dead.raw_value
        )))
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
        let prog = async |pct, msg: &str, d: Option<&str>| {
            send_progress(&progress_tx, self.id(), pct, msg, d).await
        };
        prog(
            20,
            "Reading HKCU User Shell Folders...",
            Some("Inspecting per-user Desktop, Documents, Downloads, and AppData paths..."),
        )
        .await;
        let values = match self.read_values().await {
            Ok(v) => v,
            Err(err) => {
                self.not_checked.push(NOT_CHECKED);
                dbg.warn(format!("Could not read {USER_SHELL_FOLDERS_KEY}: {err}"))
                    .await;
                prog(100, "User Shell Folders not checked", Some(&err)).await;
                return Ok(Vec::new());
            }
        };
        let mut issues = Vec::new();
        for &spec in MONITORED_SHELL_FOLDERS {
            let Some(val) = values
                .iter()
                .find(|v| v.name.eq_ignore_ascii_case(spec.value_name))
            else {
                continue;
            };
            if let Some(dead) = evaluate_shell_folder(
                spec,
                &val.data,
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
        prog(100, "User Shell Folders diagnostics complete", None).await;
        Ok(issues)
    }

    async fn fix(
        &self,
        issue_id: &str,
        progress_tx: Option<Sender<FixProgress>>,
    ) -> Result<String, String> {
        self.repair(issue_id, progress_tx)
            .await
            .map(|r| match r {
                Repaired::Changed(m) | Repaired::NothingToRemove(m) => m,
            })
            .map_err(Into::into)
    }
    async fn repair(
        &self,
        issue_id: &str,
        progress_tx: Option<Sender<FixProgress>>,
    ) -> Result<Repaired, crate::utils::error::OpError> {
        let Some(&spec) = spec_for_issue(issue_id) else {
            return Err(crate::utils::error::OpError::other(format!(
                "Unknown issue ID: {issue_id}"
            )));
        };
        self.restore_shell_folder(spec, progress_tx.as_ref())
            .await
            .map_err(crate::utils::error::OpError::from_message)
    }
}

#[cfg(test)]
#[path = "shell_folders_tests.rs"]
mod tests;
