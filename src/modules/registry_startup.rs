use crate::engine::issue::{
    Issue, RepairBenefit, RepairPace, RiskScore, Severity, hashed_issue_id,
};
use crate::modules::{DiagnosticModule, FixProgress, ModuleConfig, ModuleProgress, send_progress};
use crate::safety::reg_backup::RegBackupManager;
use crate::utils::cmd::{CommandRunner, SystemCommandRunner};
use crate::utils::registry::{
    BackupSpec, DeleteValueOp, RegValue, RegView, RegistryStore, SafeRegistry, WindowsRegistryStore,
};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::mpsc::Sender;

/// The two Run keys, each with the prefix of its findings' ids.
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

/// Stable 32-bit FNV-1a hash so values whose slugs match (`"My Tool"` vs
/// `"My_Tool"`) never collide on the same finding id.
fn fnv1a_32(bytes: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for &b in bytes {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// The id of the finding for the Run value `name` under the key with
/// `prefix`: `reg_orphaned_hkcu_my_tool_<hash>` for "My Tool".
///
/// Only an id: the repair reads the key again and deletes the value by its
/// real name. Turning the id back into a name made every `_` a space, so a
/// value named `My_Tool` was never deleted, or another one was; the short hash
/// keeps `"My Tool"` and `"My_Tool"` distinct.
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

/// Whether Windows says no runnable file exists at `path`.
///
/// Confirmed missing paths (`ErrorKind::NotFound`) and confirmed directories
/// (`meta.is_dir()`) count as absent because Windows `CreateProcessW` skips
/// directories when probing unquoted space-delimited prefixes (for example
/// `C:\Program Files` while resolving `C:\Program Files (x86)\OldApp\old.exe`).
/// Any other metadata error (permission denied, locked BitLocker volume,
/// damaged file system, invalid path syntax, or an App Execution Alias
/// reparse point) fails closed (`false`) so working entries are never falsely
/// deleted.
pub(crate) fn is_executable_gone(path: &Path) -> bool {
    match std::fs::metadata(path) {
        Ok(meta) => meta.is_dir(),
        Err(err) => err.kind() == std::io::ErrorKind::NotFound,
    }
}

/// Whether `candidates` is non-empty and every candidate is confirmed missing
/// according to `is_missing`.
pub(crate) fn all_candidates_missing(
    candidates: &[PathBuf],
    mut is_missing: impl FnMut(&Path) -> bool,
) -> bool {
    !candidates.is_empty() && candidates.iter().all(|candidate| is_missing(candidate))
}

/// The extensions a Run command's program is recognised by.
pub(crate) const PROGRAM_EXTENSIONS: [&str; 5] = [".exe", ".com", ".bat", ".cmd", ".vbs"];

/// Extensions Windows tries when an executable path omits its extension.
pub(crate) const IMPLICIT_EXECUTABLE_EXTENSIONS: [&str; 4] = [".exe", ".com", ".bat", ".cmd"];

/// Parameters controlling [`parse_command_candidates`].
pub(crate) struct CandidateParseConfig<'a> {
    /// Extensions used to pick the primary executable prefix in an unquoted command.
    pub primary_extensions: &'a [&'a str],
    /// Extensions appended to extensionless candidate names (e.g. `.exe`/`.com`/`.bat`/`.cmd`).
    /// Pass `&[]` when implicit completion is not desired.
    pub implicit_extensions: &'a [&'a str],
}

/// Primary executable target and every `CreateProcessW`-style candidate path
/// Windows could probe for a command line.
pub(crate) struct CommandCandidates {
    pub primary: PathBuf,
    pub candidates: Vec<PathBuf>,
}

/// The file a Run value starts, if it names one by an absolute path on a
/// fixed drive of this PC and that file is not there.
///
/// Only there is a missing file proof that the program is gone. WinMedic
/// runs elevated, and the drive letters the user mapped belong to the
/// unelevated session, so a program on a mapped drive looked missing; so did
/// one on a USB disk that is unplugged now. A share (`\\server\share`) may
/// just not answer.
fn missing_target(value: &RegValue, drive_type: &dyn Fn(char) -> u32) -> Option<PathBuf> {
    // `reg` prints the unnamed default value as "(Default)" in the display
    // language; deleting a value of that name would hit the wrong one.
    if value.name.is_empty() || (value.name.starts_with('(') && value.name.ends_with(')')) {
        return None;
    }
    let path = RegistryStartupModule::extract_exe_path(&value.data)?;
    // Unexpanded environment variables anywhere in the path (e.g.
    // `C:\Users\%USERNAME%\...`) cannot be judged from the elevated session:
    // `%` is a legal NTFS character so `try_exists` would return `Ok(false)`.
    if path.to_string_lossy().contains('%') {
        return None;
    }
    let parsed = parse_command_candidates(
        &value.data,
        &CandidateParseConfig {
            primary_extensions: &PROGRAM_EXTENSIONS,
            implicit_extensions: &IMPLICIT_EXECUTABLE_EXTENSIONS,
        },
        |s| s.to_string(),
    )?;
    let nothing_there = all_candidates_missing(&parsed.candidates, is_executable_gone);
    (path.is_absolute() && on_fixed_drive(&path, drive_type) && nothing_there).then_some(path)
}

/// Characters illegal in a Windows file/folder component (outside the drive
/// prefix). Unquoted argument tokens such as `--url=https://.../?a=1` or
/// `/cfg:C:\foo.ini` carry these and must stop word-prefix candidate
/// generation so `try_exists()` does not fail with an invalid-path error.
fn has_illegal_path_char(token: &str) -> bool {
    token
        .chars()
        .any(|c| matches!(c, ':' | '?' | '*' | '<' | '>' | '"' | '|'))
}

/// Where the words of an unquoted command end: before each run of
/// whitespace, and at its end.
fn word_ends(command: &str) -> impl Iterator<Item = usize> + '_ {
    command
        .char_indices()
        .filter(|&(at, c)| {
            c.is_whitespace() && !command[..at].ends_with(char::is_whitespace) && at > 0
        })
        .map(|(at, _)| at)
        .chain(std::iter::once(command.len()))
}

/// Parse a Windows `CreateProcessW`-style command line into its primary target
/// path and every candidate executable path Windows would try, in order.
///
/// A quoted program is that file. For an unquoted command `CreateProcessW`
/// tries each run of words from the start (`C:\Program`, then
/// `C:\Program Files\App\launcher`, ...), stopping before argument tokens with
/// illegal path characters, and optionally completes extensionless names with
/// `config.implicit_extensions`. `expand` runs on the quoted executable or the
/// unquoted command before prefix splitting.
pub(crate) fn parse_command_candidates(
    command: &str,
    config: &CandidateParseConfig<'_>,
    expand: impl Fn(&str) -> String,
) -> Option<CommandCandidates> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return None;
    }

    let (primary, named): (String, Vec<String>) = match trimmed
        .strip_prefix('"')
        .and_then(|rest| rest.split_once('"'))
    {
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
            let mut prev_end = 0;
            for (idx, end) in word_ends(&expanded).enumerate() {
                if idx > 0 && has_illegal_path_char(&expanded[prev_end..end]) {
                    break;
                }
                let prefix = expanded[..end].to_string();
                if !prefix.is_empty() {
                    prefixes.push(prefix);
                }
                prev_end = end;
            }
            // Prefer the first word-delimited prefix ending in a recognized
            // extension so unquoted paths with spaces and arguments report the
            // actual missing binary rather than the first whitespace token.
            let primary = prefixes
                .iter()
                .find(|p| {
                    let lower = p.to_ascii_lowercase();
                    config
                        .primary_extensions
                        .iter()
                        .any(|ext| lower.ends_with(ext))
                })
                .or_else(|| prefixes.last())
                .cloned()?;
            (primary, prefixes)
        }
    };

    let candidates: Vec<PathBuf> = named
        .into_iter()
        .filter(|name| !name.is_empty())
        .flat_map(|name| {
            let path = PathBuf::from(&name);
            let mut out = vec![path.clone()];
            if !config.implicit_extensions.is_empty() && path.extension().is_none() {
                for ext in config.implicit_extensions {
                    out.push(PathBuf::from(format!("{name}{ext}")));
                }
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

    pub fn with_runner(config: ModuleConfig, runner: Arc<dyn CommandRunner>) -> Self {
        Self {
            config,
            registry: Arc::new(WindowsRegistryStore::via_runner(runner)),
            drive_type: real_drive_type(),
            backup_dir: RegBackupManager::new().backup_dir().to_path_buf(),
            not_checked: Default::default(),
        }
    }

    /// Inject a [`RegistryStore`] (live Win32 adapter or in-memory test adapter).
    pub fn with_registry(mut self, registry: Arc<dyn RegistryStore>) -> Self {
        self.registry = registry;
        self
    }

    fn safe_registry(&self) -> SafeRegistry {
        SafeRegistry::new(Arc::clone(&self.registry))
            .with_backup_dir(self.backup_dir.clone())
            .with_auto_backup(self.config.auto_backup_registry)
    }

    /// For tests: drives other than the machine's own.
    pub fn with_drive_type(mut self, drive_type: DriveTypeSource) -> Self {
        self.drive_type = drive_type;
        self
    }

    /// For tests: registry backups go into this folder.
    pub fn with_backup_dir(mut self, dir: PathBuf) -> Self {
        self.backup_dir = dir;
        self
    }

    /// The string values of the Run key `key`; empty when it does not exist.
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

        // 1. Quoted path
        if let Some(rest) = trimmed.strip_prefix('"')
            && let Some(end_quote) = rest.find('"')
        {
            return Some(PathBuf::from(&rest[..end_quote]));
        }

        // 2. The first run of words that ends in a program's extension.
        //
        // The extensions were looked for anywhere in the string, `.exe`
        // first: `C:\Tools\start.bat C:\Tools\app.exe` gave the whole string,
        // and `C:\Users\john.exeter\app.exe` gave `C:\Users\john.exe`. Both
        // "did not exist", and a working entry was ticked for deletion.
        // Lowering only ASCII keeps every byte position.
        let lower = trimmed.to_ascii_lowercase();
        if let Some(end) = word_ends(trimmed).find(|&end| {
            PROGRAM_EXTENSIONS
                .iter()
                .any(|ext| lower[..end].ends_with(ext))
        }) {
            return Some(PathBuf::from(&trimmed[..end]));
        }

        // 3. No extension anywhere. One word is the program, which Windows
        // completes with `.exe`. With several words nothing says where the
        // program's name ends (`C:\Program Files\App\launcher --tray`): the
        // first word used to be taken, `C:\Program`, which never exists.
        let mut words = trimmed.split_whitespace();
        let first_word = words.next()?;
        words
            .next()
            .is_none()
            .then(|| PathBuf::from(first_word.trim_matches('"')))
    }

    /// Delete every Run value under `key` whose finding is `issue_id` and
    /// whose file is still missing, then read the key back via [`SafeRegistry`].
    async fn remove_orphans(
        &self,
        key: &str,
        prefix: &str,
        issue_id: &str,
    ) -> Result<String, String> {
        let names: Vec<String> = self
            .run_values(key)
            .await?
            .into_iter()
            .filter(|v| {
                self::issue_id(prefix, &v.name) == issue_id
                    && missing_target(v, &*self.drive_type).is_some()
            })
            .map(|v| v.name)
            .collect();
        if names.is_empty() {
            return Ok("The autostart entry is already gone.".to_string());
        }

        let ops: Vec<DeleteValueOp> = names
            .iter()
            .map(|name| DeleteValueOp::new(key, name, RegView::Default))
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

    async fn scan(
        &self,
        progress_tx: Option<Sender<ModuleProgress>>,
    ) -> Result<Vec<Issue>, String> {
        let mut issues: Vec<Issue> = Vec::new();
        self.not_checked.clear();

        for (step, (key, prefix)) in RUN_KEYS.iter().enumerate() {
            send_progress(
                &progress_tx,
                self.id(),
                20 + 40 * step as u8,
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
                    send_progress(
                        &progress_tx,
                        self.id(),
                        40 + 40 * step as u8,
                        "Not readable",
                        Some(&err),
                    )
                    .await;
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
                let (recommended_fix, fix_steps) = if self.config.auto_backup_registry {
                    (
                        "Remove the autostart entry after a .reg backup",
                        vec![
                            "Take a registry snapshot".to_string(),
                            format!("Delete '{}' from {key}", value.name),
                        ],
                    )
                } else {
                    (
                        "Remove the autostart entry",
                        vec![format!("Delete '{}' from {key}", value.name)],
                    )
                };
                issues.push(
                    Issue::new(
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
                        recommended_fix,
                        fix_steps,
                    )
                    .with_benefit(RepairBenefit::Leftovers)
                    .with_pace(RepairPace::Quick),
                );
            }
            send_progress(
                &progress_tx,
                self.id(),
                40 + 40 * step as u8,
                "Autostart entries checked",
                Some(&format!("{key}: {valid} entries intact.")),
            )
            .await;
        }

        send_progress(
            &progress_tx,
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
        _progress_tx: Option<Sender<FixProgress>>,
    ) -> Result<String, String> {
        for (key, prefix) in RUN_KEYS {
            if issue_id.starts_with(prefix) {
                return self.remove_orphans(key, prefix, issue_id).await;
            }
        }
        Err(format!("Unknown issue id: {}", issue_id))
    }
}

#[cfg(test)]
#[path = "registry_startup_tests.rs"]
mod tests;
