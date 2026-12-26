use crate::engine::issue::{
    Issue, RepairBenefit, RepairPace, RiskScore, Severity, hashed_issue_id,
};
use crate::modules::{DiagnosticModule, FixProgress, ModuleConfig, ModuleProgress, send_progress};
use crate::safety::reg_backup::RegBackupManager;
use crate::utils::cmd::{CommandRunner, SystemCommandRunner};
use crate::utils::registry::{
    BackupSpec, DeleteValueOp, InMemoryRegistryStore, RegValue, RegView, RegistryStore,
    SafeRegistry, WindowsRegistryStore,
};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::mpsc::Sender;

const RUN_KEYS: [(&str, &str); 2] = [
    (
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
        "reg_orphaned_hkcu_",
    ),
    (
        r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
        "reg_orphaned_hklm_",
    ),
];

fn fnv1a_32(bytes: &[u8]) -> u32 {
    bytes.iter().fold(0x811c_9dc5u32, |hash, &b| {
        (hash ^ u32::from(b)).wrapping_mul(0x0100_0193)
    })
}

/// Stable hashed finding ID so `"My Tool"` and `"My_Tool"` stay distinct.
fn issue_id(prefix: &str, name: &str) -> String {
    let slug: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    let hash = fnv1a_32(name.to_lowercase().as_bytes());
    hashed_issue_id(prefix, &slug, &format!("{hash:08x}"))
}

pub use crate::utils::system_info::{DRIVE_FIXED, DriveTypeSource};
pub(crate) use crate::utils::system_info::{on_fixed_drive, real_drive_type};

/// Only `NotFound` and directories count as gone; other metadata errors fail closed.
pub(crate) fn is_executable_gone(path: &Path) -> bool {
    match std::fs::metadata(path) {
        Ok(meta) => meta.is_dir(),
        Err(err) => err.kind() == std::io::ErrorKind::NotFound,
    }
}

pub(crate) fn all_candidates_missing(
    candidates: &[PathBuf],
    mut is_missing: impl FnMut(&Path) -> bool,
) -> bool {
    !candidates.is_empty() && candidates.iter().all(|c| is_missing(c))
}

pub(crate) const PROGRAM_EXTENSIONS: [&str; 5] = [".exe", ".com", ".bat", ".cmd", ".vbs"];
pub(crate) const IMPLICIT_EXECUTABLE_EXTENSIONS: [&str; 4] = [".exe", ".com", ".bat", ".cmd"];

pub(crate) struct CandidateParseConfig<'a> {
    pub primary_extensions: &'a [&'a str],
    pub implicit_extensions: &'a [&'a str],
}

pub(crate) struct CommandCandidates {
    pub primary: PathBuf,
    pub candidates: Vec<PathBuf>,
}

const RUN_PARSE_CONFIG: CandidateParseConfig<'static> = CandidateParseConfig {
    primary_extensions: &PROGRAM_EXTENSIONS,
    implicit_extensions: &IMPLICIT_EXECUTABLE_EXTENSIONS,
};

fn missing_target(value: &RegValue, drive_type: &dyn Fn(char) -> u32) -> Option<PathBuf> {
    // `reg` prints the unnamed default value as localized "(Default)".
    if value.name.is_empty() || (value.name.starts_with('(') && value.name.ends_with(')')) {
        return None;
    }
    let path = RegistryStartupModule::extract_exe_path(&value.data)?;
    // Unexpanded `%VAR%` paths cannot be judged from the elevated session.
    if path.to_string_lossy().contains('%') {
        return None;
    }
    let parsed = parse_command_candidates(&value.data, &RUN_PARSE_CONFIG, str::to_string)?;
    let missing = all_candidates_missing(&parsed.candidates, is_executable_gone);
    (path.is_absolute() && on_fixed_drive(&path, drive_type) && missing).then_some(path)
}

fn has_illegal_path_char(token: &str) -> bool {
    token
        .chars()
        .any(|c| matches!(c, ':' | '?' | '*' | '<' | '>' | '"' | '|'))
}

fn word_ends(command: &str) -> impl Iterator<Item = usize> + '_ {
    command
        .char_indices()
        .filter(|&(at, c)| {
            c.is_whitespace() && !command[..at].ends_with(char::is_whitespace) && at > 0
        })
        .map(|(at, _)| at)
        .chain(std::iter::once(command.len()))
}

/// Parses a `CreateProcessW`-style command line into primary target and candidate probe paths.
pub(crate) fn parse_command_candidates(
    command: &str,
    config: &CandidateParseConfig<'_>,
    expand: impl Fn(&str) -> String,
) -> Option<CommandCandidates> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (primary, named) = match trimmed.strip_prefix('"').and_then(|r| r.split_once('"')) {
        Some((quoted, _)) => {
            let expanded = expand(quoted);
            if expanded.is_empty() {
                return None;
            }
            (expanded.clone(), vec![expanded])
        }
        None => {
            let expanded = expand(trimmed);
            let mut prefixes = Vec::new();
            let mut prev = 0;
            for (idx, end) in word_ends(&expanded).enumerate() {
                if idx > 0 && has_illegal_path_char(&expanded[prev..end]) {
                    break;
                }
                if !expanded[..end].is_empty() {
                    prefixes.push(expanded[..end].to_string());
                }
                prev = end;
            }
            let primary = prefixes
                .iter()
                .find(|p| {
                    let lower = p.to_ascii_lowercase();
                    config.primary_extensions.iter().any(|e| lower.ends_with(e))
                })
                .or_else(|| prefixes.last())
                .cloned()?;
            (primary, prefixes)
        }
    };
    let candidates: Vec<PathBuf> = named
        .into_iter()
        .filter(|n| !n.is_empty())
        .flat_map(|name| {
            let path = PathBuf::from(&name);
            let mut out = vec![path.clone()];
            if path.extension().is_none() {
                out.extend(
                    config
                        .implicit_extensions
                        .iter()
                        .map(|ext| PathBuf::from(format!("{name}{ext}"))),
                );
            }
            out
        })
        .collect();
    (!candidates.is_empty()).then(|| CommandCandidates {
        primary: PathBuf::from(primary),
        candidates,
    })
}

pub struct RegistryStartupModule {
    config: ModuleConfig,
    registry: Arc<dyn RegistryStore>,
    drive_type: DriveTypeSource,
    backup_dir: PathBuf,
    not_checked: crate::modules::Unchecked,
}

impl RegistryStartupModule {
    pub fn new(config: ModuleConfig) -> Self {
        let runner: Arc<dyn CommandRunner> = Arc::new(SystemCommandRunner::new());
        let registry: Arc<dyn RegistryStore> = Arc::new(WindowsRegistryStore::live(runner.clone()));
        Self::with_runner(config, runner).with_registry(registry)
    }

    pub fn with_runner(config: ModuleConfig, _runner: Arc<dyn CommandRunner>) -> Self {
        Self {
            config,
            registry: Arc::new(InMemoryRegistryStore::new()),
            drive_type: real_drive_type(),
            backup_dir: RegBackupManager::new().backup_dir().to_path_buf(),
            not_checked: Default::default(),
        }
    }

    pub fn with_registry(mut self, registry: Arc<dyn RegistryStore>) -> Self {
        self.registry = registry;
        self
    }

    pub fn with_drive_type(mut self, drive_type: DriveTypeSource) -> Self {
        self.drive_type = drive_type;
        self
    }

    pub fn with_backup_dir(mut self, dir: PathBuf) -> Self {
        self.backup_dir = dir;
        self
    }

    fn safe_registry(&self) -> SafeRegistry {
        SafeRegistry::new(Arc::clone(&self.registry))
            .with_backup_dir(self.backup_dir.clone())
            .with_auto_backup(self.config.auto_backup_registry)
    }

    async fn run_values(&self, key: &str) -> Result<Vec<RegValue>, String> {
        self.safe_registry()
            .read_string_values(key, RegView::Default)
            .await
            .map_err(|e| e.to_string())
    }

    fn extract_exe_path(raw_cmd: &str) -> Option<PathBuf> {
        let trimmed = raw_cmd.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Some((quoted, _)) = trimmed.strip_prefix('"').and_then(|r| r.split_once('"')) {
            return Some(PathBuf::from(quoted));
        }
        // Match first word-ending prefix with an extension so `john.exeter\app.exe` isn't split.
        let lower = trimmed.to_ascii_lowercase();
        if let Some(end) = word_ends(trimmed).find(|&end| {
            PROGRAM_EXTENSIONS
                .iter()
                .any(|ext| lower[..end].ends_with(ext))
        }) {
            return Some(PathBuf::from(&trimmed[..end]));
        }
        let mut words = trimmed.split_whitespace();
        let first = words.next()?;
        words
            .next()
            .is_none()
            .then(|| PathBuf::from(first.trim_matches('"')))
    }

    async fn remove_orphans(&self, key: &str, prefix: &str, id: &str) -> Result<String, String> {
        let names: Vec<String> = self
            .run_values(key)
            .await?
            .into_iter()
            .filter(|v| {
                issue_id(prefix, &v.name) == id && missing_target(v, &*self.drive_type).is_some()
            })
            .map(|v| v.name)
            .collect();
        if names.is_empty() {
            return Ok("The autostart entry is already gone.".to_string());
        }
        let ops: Vec<_> = names
            .iter()
            .map(|n| DeleteValueOp::new(key, n, RegView::Default))
            .collect();
        let backups = [BackupSpec::key(
            key,
            RegView::Default,
            "Before deleting an orphaned Run value",
        )];
        self.safe_registry()
            .delete_values_verified(&ops, &backups)
            .await
            .map_err(|e| e.to_string())?;
        Ok(format!(
            "Removed the autostart entry '{}' from {key}.",
            names.join("', '")
        ))
    }
}

#[async_trait::async_trait]
impl DiagnosticModule for RegistryStartupModule {
    fn id(&self) -> &'static str {
        "registry_startup"
    }
    fn name(&self) -> &'static str {
        "Registry & Autostart"
    }
    fn description(&self) -> &'static str {
        "Checks the Run keys for autostart entries whose program is gone"
    }
    fn icon(&self) -> &'static str {
        "[REG]"
    }
    fn not_checked(&self) -> Vec<String> {
        self.not_checked.notes()
    }

    async fn scan(&self, tx: Option<Sender<ModuleProgress>>) -> Result<Vec<Issue>, String> {
        let mut issues: Vec<Issue> = Vec::new();
        self.not_checked.clear();
        for (step, (key, prefix)) in RUN_KEYS.iter().enumerate() {
            let pct = 20 + 40 * step as u8;
            send_progress(
                &tx,
                self.id(),
                pct,
                &format!("Scanning {key}..."),
                Some("Checking autostart entries..."),
            )
            .await;
            let values = match self.run_values(key).await {
                Ok(values) => values,
                Err(err) => {
                    self.not_checked.push(format!(
                        "{key} could not be read, so its autostart entries were not checked."
                    ));
                    send_progress(&tx, self.id(), pct + 20, "Not readable", Some(&err)).await;
                    continue;
                }
            };
            let mut valid = 0;
            for value in &values {
                let Some(path) = missing_target(value, &*self.drive_type) else {
                    valid += 1;
                    continue;
                };
                let id = issue_id(prefix, &value.name);
                if issues.iter().any(|i| i.id == id) {
                    continue;
                }
                let (rec, mut steps) = if self.config.auto_backup_registry {
                    (
                        "Remove the autostart entry after a .reg backup",
                        vec!["Take a registry snapshot".to_string()],
                    )
                } else {
                    ("Remove the autostart entry", Vec::new())
                };
                steps.push(format!("Delete '{}' from {key}", value.name));
                let issue = Issue::new(
                    id,
                    self.id(),
                    format!("Autostart entry without its program: '{}'", value.name),
                    "Registry & Autostart",
                    Severity::Warning,
                    RiskScore::Low,
                    format!(
                        "The autostart entry '{}' starts a file that does not exist ({}), usually left by a program that was uninstalled.",
                        value.name,
                        path.display()
                    ),
                    format!("{key}\n{} = {}", value.name, value.data),
                    rec,
                    steps,
                )
                .with_benefit(RepairBenefit::Leftovers)
                .with_pace(RepairPace::Quick)
                .with_repair_phase(crate::engine::issue::RepairPhase::PoliciesAndServices);
                let kind = crate::utils::usage_data::fix_kind(&issue.id);
                issues.push(issue.with_fix_kind(kind));
            }
            send_progress(
                &tx,
                self.id(),
                pct + 20,
                "Autostart entries checked",
                Some(&format!("{key}: {valid} entries intact.")),
            )
            .await;
        }
        send_progress(
            &tx,
            self.id(),
            100,
            "Registry and autostart diagnostics complete",
            None,
        )
        .await;
        Ok(issues)
    }

    async fn fix(
        &self,
        issue_id: &str,
        _tx: Option<Sender<FixProgress>>,
    ) -> Result<String, String> {
        for (key, prefix) in RUN_KEYS {
            if issue_id.starts_with(prefix) {
                return self.remove_orphans(key, prefix, issue_id).await;
            }
        }
        Err(format!("Unknown issue id: {issue_id}"))
    }
}

#[cfg(test)]
#[path = "registry_startup_tests.rs"]
mod tests;
