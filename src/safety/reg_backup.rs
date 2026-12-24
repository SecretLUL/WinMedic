//! Registry backups a rollback can trust.
//!
//! Before a repair changes a registry key, `reg export` writes the key to a
//! `.reg` file in `%ProgramData%\WinMedic\backups`, and a rollback runs
//! `reg import` on that file with Administrator rights. So a rollback must
//! import exactly the bytes WinMedic exported, and only for the key it backed
//! up.
//!
//! Each backup is anchored in `HKLM\SOFTWARE\WinMedic\Backups`, which only
//! Administrators and SYSTEM can change: one key per file, holding the key
//! that was backed up and the SHA-256 of the file. The file is held open from
//! the moment it is read until `reg import` is done with it, so it cannot
//! change in between. The folders above the backup folder may belong to
//! anyone: they decide whether a backup is still there, not whether it is
//! genuine.

pub use crate::safety::acl_backup::{
    FolderAclRestorer, InertFolderAclRestorer, ParsedAclBackup, Win32FolderAclRestorer,
    parse_and_validate_sddl_backup, validate_folder_target_path, validate_sddl_string,
};
use crate::utils::acl;
use crate::utils::cmd::{CommandRunner, SystemCommandRunner};
use crate::utils::registry::{
    self, RegValue, RegView, RegistryStore, SHELL_EXTENSIONS_BLOCKED_KEY,
    SHELL_EXTENSIONS_BLOCKED_PREFIX, ValueTarget,
};
use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs::File;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use winreg::RegKey;
use winreg::enums::HKEY_LOCAL_MACHINE;

/// Schema version for anchored absent-key rollback records (`.absent.json`).
pub const ABSENT_KEY_BACKUP_VERSION: u32 = 1;

/// The first line of every file `reg export` writes.
const REG_EXPORT_SIGNATURE: &str = "Windows Registry Editor Version 5.00";

/// Maximum `.reg` backup size read into memory during backup, inspection, or
/// rollback verification (64 MiB).
pub const MAX_REG_BACKUP_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum accepted length for a backup ID (NTFS filename limit).
pub const MAX_BACKUP_ID_LEN: usize = 255;

/// The key below `HKEY_LOCAL_MACHINE` that holds the anchors;
/// `--uninstall --purge` deletes it.
pub const MACHINE_KEY: &str = r"SOFTWARE\WinMedic";

/// The key, below [`MACHINE_KEY`] or at the top of a test's hive, with one
/// key per backup, named like its file.
const ANCHORS: &str = "Backups";

/// The registry hive file that stands in for [`MACHINE_KEY`] in any folder
/// other than the real one.
const HIVE_FILE: &str = "anchors.dat";

/// Where the registry backups are kept: `%ProgramData%\WinMedic\backups`,
/// a folder WinMedic creates so that only Administrators and SYSTEM can
/// change it.
///
/// Older versions kept them in `%APPDATA%`, which every program the user runs
/// can write to. Nothing anchors those, so they are neither listed nor
/// imported.
pub fn default_backup_dir() -> PathBuf {
    crate::utils::known_folders::app_data_dir().join("backups")
}

/// `C:\ProgramData`, wherever this Windows keeps it. Asked from Windows rather
/// than read from `%ProgramData%`, which each account can set for itself.
pub(crate) fn program_data() -> PathBuf {
    crate::utils::known_folders::program_data().unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
}

/// What kind of repair backup an anchored record represents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupKind {
    /// Standard `.reg` registry export restored via `reg import`.
    #[default]
    Registry,
    /// Anchored folder permissions SDDL snapshot (`.sddl.txt`) restored
    /// non-recursively to the anchored target folder.
    FolderPermissions,
    /// Structured `.absent.json` record capturing values WinMedic added to a
    /// registry key that did not exist before the repair.
    AbsentRegistryKey,
}

impl BackupKind {
    pub fn as_anchor_value(self) -> &'static str {
        match self {
            Self::Registry => "registry",
            Self::FolderPermissions => "folder_permissions",
            Self::AbsentRegistryKey => "absent_registry_key",
        }
    }

    pub fn from_anchor_value(raw: &str) -> Option<Self> {
        match raw {
            "registry" => Some(Self::Registry),
            "folder_permissions" => Some(Self::FolderPermissions),
            "absent_registry_key" => Some(Self::AbsentRegistryKey),
            _ => None,
        }
    }

    /// Infer backup kind from a validated backup filename's suffix.
    ///
    /// Requires a non-empty stem before the suffix so bare `.reg`, `.sddl.txt`,
    /// or `.absent.json` names are rejected, and rejects unrelated `.txt` or
    /// `.json` files.
    pub fn infer_from_id(id: &str) -> Option<Self> {
        let lower = id.to_ascii_lowercase();
        if let Some(stem) = lower.strip_suffix(".sddl.txt") {
            return (!stem.is_empty()).then_some(Self::FolderPermissions);
        }
        if let Some(stem) = lower.strip_suffix(".absent.json") {
            return (!stem.is_empty()).then_some(Self::AbsentRegistryKey);
        }
        if let Some(stem) = lower.strip_suffix(".reg") {
            return (!stem.is_empty()).then_some(Self::Registry);
        }
        None
    }
}

/// Structured payload stored in an anchored `.absent.json` backup when a
/// repair creates a registry key (such as `Shell Extensions\Blocked`) that did
/// not exist before WinMedic ran.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AbsentKeyBackup {
    pub version: u32,
    pub key_path: String,
    pub added_values: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_data_prefix: Option<String>,
}

/// A backup, as its anchor records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupRecord {
    /// The name of the file, which is also the name of its anchor.
    pub id: String,
    pub timestamp: String,
    pub description: String,
    /// Registry key path (for registry / absent-key backups) or target folder
    /// path (for folder-permission backups).
    pub key_path: String,
    pub file_path: String,
    pub kind: BackupKind,
}

/// Integrity verification result for an anchored `.reg` backup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupIntegrityStatus {
    /// Handle-pinned read succeeded, SHA-256 matched the anchor, and `.reg`
    /// contents are strictly scoped to the anchored key.
    Verified,
    /// File bytes do not match the SHA-256 digest stored in the anchor.
    Sha256Mismatch,
    /// Anchor exists, but the `.reg` file is missing from the backup folder.
    FileMissing,
    /// Anchor exists and the file hash matched, but the `.reg` payload failed
    /// structural or anchored-key validation.
    ContentInvalid,
    /// Folder, file, or anchor failed reparse-point, ACL, size, or I/O checks.
    Unreadable,
}

impl BackupIntegrityStatus {
    pub fn as_label(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Sha256Mismatch => "sha256_mismatch",
            Self::FileMissing => "file_missing",
            Self::ContentInvalid => "content_invalid",
            Self::Unreadable => "unreadable",
        }
    }
}

/// One anchored backup enriched with SHA-256 and payload verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupInspection {
    pub id: String,
    pub timestamp: String,
    pub description: String,
    pub key_path: String,
    pub file_path: String,
    #[serde(default)]
    pub kind: BackupKind,
    pub expected_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual_sha256: Option<String>,
    pub integrity_status: BackupIntegrityStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Structured failure when locating or reading the anchor store for a backup ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackupLookupError {
    /// Backup ID failed single-filename `.reg` validation.
    InvalidId(String),
    /// No anchor exists for this ID; `stray_file_present` is `true` when an
    /// unanchored file with that name exists in the backup folder.
    NotFound { stray_file_present: bool },
    /// The backup folder, anchor store, or anchor record could not be read.
    AnchorsUnreadable(String),
}

/// Why an anchored backup failed integrity verification before `reg import`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupVerificationFailure {
    UntrustedAnchor,
    Sha256Mismatch,
    FileMissing,
    ContentInvalid,
    UnsafeOrUnreadable,
}

/// Result of verifying and importing a backup in a single handle-pinned pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreOutcome {
    pub inspection: BackupInspection,
    pub message: String,
}

/// Structured failure returned by [`RegBackupManager::verify_backup`] and
/// [`RegBackupManager::restore_backup_with`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreError {
    Lookup(BackupLookupError),
    Verification {
        inspection: Box<BackupInspection>,
        failure: BackupVerificationFailure,
    },
    ImportFailed {
        inspection: Box<BackupInspection>,
        message: String,
    },
}

/// Validate a backup ID as a single safe backup filename (`.reg`, `.sddl.txt`,
/// or `.absent.json`) without path traversal, drive prefixes, separators, ADS
/// colons, or control characters.
pub fn validate_backup_id(id: &str) -> Result<&str, String> {
    if id.is_empty() || id.trim() != id {
        return Err("Backup ID must not be empty or have leading/trailing whitespace.".to_string());
    }
    if id.len() > MAX_BACKUP_ID_LEN {
        return Err(format!(
            "Backup ID exceeds maximum length of {MAX_BACKUP_ID_LEN} characters."
        ));
    }
    if id.ends_with('.') || id.ends_with(' ') {
        return Err("Backup ID must not end with a dot or space.".to_string());
    }
    if id.chars().any(|c| {
        c.is_control() || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
    }) {
        return Err("Backup ID contains invalid path or filename characters.".to_string());
    }
    let mut components = Path::new(id).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(name)), None) if name == OsStr::new(id) => {}
        _ => {
            return Err(
                "Backup ID must be a single filename without directory traversal.".to_string(),
            );
        }
    }
    if BackupKind::infer_from_id(id).is_none() {
        return Err(
            "Backup ID must refer to a .reg, .sddl.txt, or .absent.json backup file.".to_string(),
        );
    }
    Ok(id)
}

/// A backup's anchor: its record, the SHA-256 of the file as WinMedic wrote
/// it, and whether its anchor ACL is untrusted.
struct Anchor {
    record: BackupRecord,
    sha256: String,
    untrusted_reason: Option<String>,
}

impl Anchor {
    /// The anchor `key` of the backup `id` in the folder `dir`.
    fn read(
        key: &RegKey,
        id: &str,
        dir: &Path,
        untrusted_reason: Option<String>,
    ) -> std::io::Result<Self> {
        let kind = match key.get_value::<String, _>("Kind") {
            Ok(raw) => BackupKind::from_anchor_value(&raw).ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("unknown backup kind '{raw}'"),
                )
            })?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BackupKind::Registry,
            Err(e) => return Err(e),
        };
        Ok(Self {
            sha256: key.get_value("Sha256")?,
            record: BackupRecord {
                id: id.to_string(),
                timestamp: key.get_value("Time")?,
                description: key.get_value("Description")?,
                key_path: key.get_value("Key")?,
                file_path: dir.join(id).to_string_lossy().into_owned(),
                kind,
            },
            untrusted_reason,
        })
    }

    fn into_inspection(
        self,
        actual_sha256: Option<String>,
        integrity_status: BackupIntegrityStatus,
        error: Option<String>,
    ) -> BackupInspection {
        BackupInspection {
            id: self.record.id,
            timestamp: self.record.timestamp,
            description: self.record.description,
            key_path: self.record.key_path,
            file_path: self.record.file_path,
            kind: self.record.kind,
            expected_sha256: self.sha256,
            actual_sha256,
            integrity_status,
            error,
        }
    }
}

/// Verified payload of a locked backup file, ready to restore.
enum VerifiedPayload {
    Registry { bytes: Vec<u8> },
    FolderPermissions(ParsedAclBackup),
    AbsentRegistryKey(AbsentKeyBackup),
}

/// A verified backup held open against concurrent writes, renames, deletions,
/// or directory swaps until restore finishes.
struct VerifiedBackup {
    _pinned: acl::PinnedDir,
    _held: File,
    canonical_file: PathBuf,
    payload: VerifiedPayload,
    inspection: BackupInspection,
}

pub struct RegBackupManager {
    backup_dir: PathBuf,
    /// The hive file that holds the anchors of a folder other than the real
    /// one; `None` for the real folder, whose anchors are in
    /// `HKLM\SOFTWARE\WinMedic`.
    hive: Option<PathBuf>,
    /// Whether the folder, each new file and each anchor count only while
    /// nobody but Administrators and SYSTEM can change them. True for the
    /// real folder; a test's folder belongs to the account running it.
    checked: bool,
    /// Whether backup files read for inspection or restore must pass the
    /// `Part::File` admin-only ACL check. Matches `checked` in production;
    /// tests can enable it independently to exercise file ACL rejection on a
    /// sandboxed backup folder.
    check_file_acl: bool,
    /// Maximum backup file size read into memory.
    max_backup_bytes: u64,
    /// Seam for applying verified SDDL folder permissions back onto a folder.
    /// Defaults to [`Win32FolderAclRestorer`] only for the real backup folder
    /// outside tests, and [`InertFolderAclRestorer`] everywhere else.
    acl_restorer: Arc<dyn FolderAclRestorer>,
}

impl Default for RegBackupManager {
    fn default() -> Self {
        Self::new()
    }
}

impl RegBackupManager {
    pub fn new() -> Self {
        Self::with_dir(default_backup_dir())
    }

    /// Construct a manager rooted at an explicit directory.
    ///
    /// This is the seam tests use so they operate on a sandbox instead of the
    /// real `%ProgramData%\WinMedic\backups` and `HKLM\SOFTWARE\WinMedic`: any
    /// other folder keeps its anchors in a hive file of its own. Modules pass
    /// the real folder on as they got it from [`Self::new`].
    ///
    /// Building one touches nothing; the folder is created by the first
    /// backup. Modules build a manager to learn where backups go, so every
    /// test that built one created the real folder.
    pub fn with_dir(backup_dir: PathBuf) -> Self {
        let real = backup_dir == default_backup_dir();
        let acl_restorer: Arc<dyn FolderAclRestorer> = if real && !cfg!(test) {
            Arc::new(Win32FolderAclRestorer)
        } else {
            Arc::new(InertFolderAclRestorer)
        };
        Self {
            hive: (!real).then(|| backup_dir.join(HIVE_FILE)),
            checked: real,
            check_file_acl: real,
            max_backup_bytes: MAX_REG_BACKUP_BYTES,
            acl_restorer,
            backup_dir,
        }
    }

    /// Override the folder-permissions ACL restorer seam (used by tests to
    /// inject a mock restorer with zero OS side effects).
    pub fn with_acl_restorer(mut self, restorer: Arc<dyn FolderAclRestorer>) -> Self {
        self.acl_restorer = restorer;
        self
    }

    /// For tests: a folder whose permissions, and those of its anchors and
    /// files, are checked like the real ones'.
    #[cfg(test)]
    fn checked_at(backup_dir: PathBuf) -> Self {
        Self {
            checked: true,
            check_file_acl: true,
            ..Self::with_dir(backup_dir)
        }
    }

    /// For tests: a sandbox folder whose anchors are trusted like a test hive
    /// while read/inspect/restore still enforce the real `Part::File` admin ACL
    /// check on the `.reg` file.
    #[cfg(test)]
    fn checked_file_at(backup_dir: PathBuf) -> Self {
        Self {
            check_file_acl: true,
            ..Self::with_dir(backup_dir)
        }
    }

    /// For tests: override the maximum accepted `.reg` backup size without
    /// writing a 64 MiB fixture to disk.
    #[cfg(test)]
    fn with_max_bytes(mut self, max_bytes: u64) -> Self {
        self.max_backup_bytes = max_bytes;
        self
    }

    pub fn backup_dir(&self) -> &Path {
        &self.backup_dir
    }

    /// The backup folder, created if it is missing, opened so that nobody can
    /// rename or remove it or a folder above it while the handle is open; and
    /// the path Windows resolves it to.
    ///
    /// Only a folder that nobody but Administrators and SYSTEM can change is
    /// written into: whoever can add or replace a file in it could swap a
    /// backup before WinMedic hashes it. One that someone else made is not
    /// taken over, since links of theirs may be in it and handles of theirs
    /// may still be open.
    fn open_folder_to_write(&self) -> Result<(acl::PinnedDir, PathBuf), String> {
        let unusable = |why: String| {
            format!(
                "The backup folder {} cannot be used: {why}",
                self.backup_dir.display()
            )
        };
        // When checking permissions on the real backup tree (`%ProgramData%\WinMedic\backups`),
        // create, pin, and verify the non-root parent (`%ProgramData%\WinMedic`)
        // with `Part::Store` BEFORE creating `self.backup_dir` via the central
        // `acl` gatekeeper. Otherwise an unprivileged user who pre-created an
        // empty regular `WinMedic` folder (permitted by `C:\ProgramData`'s
        // `Users: AD`) could have `backups` created inside a user-owned folder
        // or race `FSCTL_SET_REPARSE_POINT`.
        let pinned = if self.checked
            && let Some(parent) = self.backup_dir.parent().filter(|p| p.parent().is_some())
            && let Some(leaf) = self.backup_dir.file_name().and_then(|n| n.to_str())
        {
            acl::open_app_dir_at(parent, Some(leaf), acl::DirAccess::AdminOnly, true, true)
        } else {
            acl::pin_dir(
                &self.backup_dir,
                true,
                acl::DirAccess::AdminOnly,
                self.checked,
            )
        }
        .map_err(|e| unusable(e.to_string()))?;
        let real = pinned.path().to_path_buf();
        Ok((pinned, real))
    }

    /// Export a Windows Registry Key into a standard .reg backup file before modification
    pub async fn export_key(
        &self,
        key_path: &str,
        description: &str,
    ) -> Result<BackupRecord, String> {
        self.export_key_with(&SystemCommandRunner::new(), key_path, description)
            .await
    }

    /// [`Self::export_key`] through `runner`, so a module's tests can answer
    /// `reg export` instead of running it.
    pub async fn export_key_with(
        &self,
        runner: &dyn CommandRunner,
        key_path: &str,
        description: &str,
    ) -> Result<BackupRecord, String> {
        let now = Local::now();
        let safe_key = sanitize_filename_part(key_path, 120);
        // Held until the file is anchored, so the folder stays where it is.
        let (_folder, real) = self.open_folder_to_write()?;
        let name = free_name(
            &real,
            &format!("reg_{}_{safe_key}", now.format("%Y%m%d_%H%M%S")),
            "reg",
        );
        let file = real.join(&name);

        let output = runner
            .run(
                "reg.exe",
                &["export", key_path, &file.to_string_lossy(), "/y"],
                Duration::from_secs(15),
            )
            .await?;

        if !output.success {
            return Err(format!(
                "Registry export failed: {} ({})",
                output.stderr, output.stdout
            ));
        }
        self.keep(&real, name, key_path, description, now)
    }

    /// Export `key_path` through a [`RegistryStore`] (live `reg.exe` or
    /// in-memory test store) into an anchored `.reg` backup file.
    pub async fn export_key_with_store(
        &self,
        store: &dyn RegistryStore,
        key_path: &str,
        view: RegView,
        description: &str,
    ) -> Result<BackupRecord, String> {
        let backup_key = registry::canonical_key_for_view(key_path, view);
        let now = Local::now();
        let safe_key = sanitize_filename_part(&backup_key, 120);
        // Held until the file is anchored, so the folder stays where it is.
        let (_folder, real) = self.open_folder_to_write()?;
        let name = free_name(
            &real,
            &format!("reg_{}_{safe_key}", now.format("%Y%m%d_%H%M%S")),
            "reg",
        );
        let file = real.join(&name);

        store.export_key_to_file(&backup_key, &file, view).await?;
        self.keep(&real, name, &backup_key, description, now)
    }

    /// Back up one value of `key_path` - a `REG_DWORD`, or text: `REG_SZ`,
    /// `REG_EXPAND_SZ`, `REG_MULTI_SZ` - into a `.reg` file that holds that
    /// value alone.
    ///
    /// Some values sit in keys far too large to export, or among values a
    /// rollback must not turn back: `SvcHostSplitThresholdInKB` is directly
    /// in `HKLM\SYSTEM\CurrentControlSet\Control`, and importing that whole
    /// key would turn back every other change made in it since; a graphics
    /// card's driver key holds the paths of its drivers, which the next
    /// driver update rewrites. The file is written the way `reg export`
    /// writes one - UTF-16 with a byte order mark, the signature line, the
    /// key, the value - so a rollback imports it like any other backup, and
    /// it sets this value and nothing else.
    ///
    /// A number is taken from the value read. Text is not: `reg query` prints
    /// in the console's code page, which turns what it cannot show into `?`
    /// or into a look-alike (`Ł` into `L`, a full-width `Ｃ` into `C`), and a
    /// backup of what it printed could put back a path that was never there.
    /// Text is cut, line for line, from `reg export` of the key, which writes
    /// UTF-16. That export goes into the backup folder, where nobody else can
    /// change it while it is read, and is deleted again; it is never kept.
    pub async fn export_value_with(
        &self,
        runner: &dyn CommandRunner,
        key_path: &str,
        value_name: &str,
        description: &str,
    ) -> Result<BackupRecord, String> {
        let value = registry::query_value(runner, key_path, value_name)
            .await?
            .ok_or_else(|| format!("{key_path}\\{value_name} does not exist"))?;
        let number = match value.kind.as_str() {
            "REG_DWORD" => Some(dword_export(key_path, &value)?),
            "REG_SZ" | "REG_EXPAND_SZ" | "REG_MULTI_SZ" => None,
            other => {
                return Err(format!(
                    "{} is {other} {}, which is not backed up on its own",
                    value.name, value.data
                ));
            }
        };

        let now = Local::now();
        let safe_key = sanitize_filename_part(key_path, 100);
        let safe_value = sanitize_filename_part(value_name, 40);
        let (_folder, real) = self.open_folder_to_write()?;
        let name = free_name(
            &real,
            &format!(
                "reg_{}_{safe_key}_{safe_value}",
                now.format("%Y%m%d_%H%M%S")
            ),
            "reg",
        );
        let export = match number {
            Some(export) => export,
            None => self
                .text_from_export(runner, &real, key_path, &value.name)
                .await
                .map_err(|e| {
                    format!("{key_path}\\{value_name} could not be cut from reg export: {e}")
                })?,
        };
        let file = real.join(&name);
        if let Err(e) = write_new(&file, &export) {
            return Err(format!("{} could not be written: {e}", file.display()));
        }
        self.keep(&real, name, key_path, description, now)
    }

    /// Back up one value of `key_path` through a [`RegistryStore`] (preserving
    /// UTF-16 fidelity on Win32, supporting WOW64 views, and never invoking
    /// `reg.exe` for `REG_DWORD` values or in-memory test stores).
    pub async fn export_value_with_store(
        &self,
        store: &dyn RegistryStore,
        key_path: &str,
        value_name: &str,
        view: RegView,
        description: &str,
    ) -> Result<BackupRecord, String> {
        let backup_key = registry::canonical_key_for_view(key_path, view);
        let value = store
            .read_value(key_path, ValueTarget::Named(value_name), view)
            .await?
            .ok_or_else(|| format!("{backup_key}\\{value_name} does not exist"))?;
        let number = match value.kind.as_str() {
            "REG_DWORD" => Some(dword_export(&backup_key, &value)?),
            "REG_SZ" | "REG_EXPAND_SZ" | "REG_MULTI_SZ" => None,
            other => {
                return Err(format!(
                    "{} is {other} {}, which is not backed up on its own",
                    value.name, value.data
                ));
            }
        };

        let now = Local::now();
        let safe_key = sanitize_filename_part(&backup_key, 100);
        let safe_value = sanitize_filename_part(value_name, 40);
        let (_folder, real) = self.open_folder_to_write()?;
        let name = free_name(
            &real,
            &format!(
                "reg_{}_{safe_key}_{safe_value}",
                now.format("%Y%m%d_%H%M%S")
            ),
            "reg",
        );
        let export = match number {
            Some(export) => export,
            None => self
                .text_from_store_export(store, &real, &backup_key, &value.name, view)
                .await
                .map_err(|e| {
                    format!("{backup_key}\\{value_name} could not be cut from reg export: {e}")
                })?,
        };
        let file = real.join(&name);
        if let Err(e) = write_new(&file, &export) {
            return Err(format!("{} could not be written: {e}", file.display()));
        }
        self.keep(&real, name, &backup_key, description, now)
    }

    /// Back up one already-read `REG_DWORD` value directly into an anchored
    /// `.reg` file without invoking `reg.exe` (used when `DisableRegistryTools`
    /// prevents `reg.exe` from running).
    pub fn backup_dword_value(
        &self,
        key_path: &str,
        value_name: &str,
        value: u32,
        description: &str,
    ) -> Result<BackupRecord, String> {
        let key_path = key_path.trim_end_matches('\\');
        let export = registry::format_dword_reg_export(key_path, value_name, value);
        let now = Local::now();
        let safe_key = sanitize_filename_part(key_path, 100);
        let safe_value = sanitize_filename_part(value_name, 40);
        let (_folder, real) = self.open_folder_to_write()?;
        let name = free_name(
            &real,
            &format!(
                "reg_{}_{safe_key}_{safe_value}",
                now.format("%Y%m%d_%H%M%S")
            ),
            "reg",
        );
        let file = real.join(&name);
        if let Err(e) = write_new(&file, &export) {
            return Err(format!("{} could not be written: {e}", file.display()));
        }
        self.keep(&real, name, key_path, description, now)
    }

    /// `value_name` of `key_path` as `reg export` writes it, cut from an export
    /// of the key into `folder` (the backup folder, held) that is deleted
    /// again whatever happens.
    async fn text_from_export(
        &self,
        runner: &dyn CommandRunner,
        folder: &Path,
        key_path: &str,
        value_name: &str,
    ) -> Result<Vec<u8>, String> {
        let temp = folder.join(format!(
            "export_{}_{}.tmp",
            std::process::id(),
            Local::now().format("%Y%m%d_%H%M%S_%f")
        ));
        let exported = runner
            .run(
                "reg.exe",
                &["export", key_path, &temp.to_string_lossy(), "/y"],
                Duration::from_secs(15),
            )
            .await;
        let read = match exported {
            Ok(out) if out.success => self.read_written(&temp),
            Ok(out) => Err(format!(
                "reg export failed (exit code {:?}): {}",
                out.exit_code,
                [out.stderr.trim(), out.stdout.trim()].join(" ").trim()
            )),
            Err(e) => Err(e),
        };
        let _ = std::fs::remove_file(&temp);
        cut_value(&read?, key_path, value_name)
    }

    async fn text_from_store_export(
        &self,
        store: &dyn RegistryStore,
        folder: &Path,
        key_path: &str,
        value_name: &str,
        view: RegView,
    ) -> Result<Vec<u8>, String> {
        let temp = folder.join(format!(
            "export_{}_{}.tmp",
            std::process::id(),
            Local::now().format("%Y%m%d_%H%M%S_%f")
        ));
        let exported = store.export_key_to_file(key_path, &temp, view).await;
        let read = match exported {
            Ok(()) => self.read_written(&temp),
            Err(e) => Err(e),
        };
        let _ = std::fs::remove_file(&temp);
        cut_value(&read?, key_path, value_name)
    }

    /// Persist and anchor an SDDL folder-permissions snapshot (`.sddl.txt`)
    /// so Settings -> Undo changes and `--rollback` can verify and restore it.
    pub fn save_folder_permissions_backup(
        &self,
        target_dir: &Path,
        slug: &str,
        description: &str,
        snapshot: &str,
    ) -> Result<BackupRecord, String> {
        let target_raw = target_dir.to_string_lossy();
        let target_path = validate_folder_target_path(&target_raw)?;
        parse_and_validate_sddl_backup(snapshot.as_bytes(), &target_path)?;

        let now = Local::now();
        let safe_slug = sanitize_filename_part(slug, 60);
        let (_folder, real) = self.open_folder_to_write()?;
        let name = free_name(
            &real,
            &format!("acl_{safe_slug}_{}", now.format("%Y%m%d_%H%M%S")),
            "sddl.txt",
        );
        let file = real.join(&name);
        if let Err(e) = write_new(&file, snapshot.as_bytes()) {
            return Err(format!("{} could not be written: {e}", file.display()));
        }
        self.keep_kind(
            &real,
            name,
            &target_path,
            description,
            BackupKind::FolderPermissions,
            now,
        )
    }

    /// Persist and anchor a structured `.absent.json` record capturing the
    /// exact value name(s) WinMedic is about to add to a registry key that did
    /// not exist prior to the repair.
    pub fn record_absent_key_backup(
        &self,
        key_path: &str,
        added_values: &[String],
        value_data_prefix: Option<&str>,
        description: &str,
    ) -> Result<BackupRecord, String> {
        let trimmed_key = key_path.trim_end_matches('\\');
        let payload = AbsentKeyBackup {
            version: ABSENT_KEY_BACKUP_VERSION,
            key_path: trimmed_key.to_string(),
            added_values: added_values.to_vec(),
            value_data_prefix: value_data_prefix.map(ToOwned::to_owned),
        };
        validate_absent_key_backup(&payload, trimmed_key)?;
        let bytes = serde_json::to_vec_pretty(&payload)
            .map_err(|e| format!("Could not serialize absent-key backup record: {e}"))?;

        let now = Local::now();
        let safe_key = sanitize_filename_part(trimmed_key, 100);
        let (_folder, real) = self.open_folder_to_write()?;
        let name = free_name(
            &real,
            &format!("reg_{}_{safe_key}", now.format("%Y%m%d_%H%M%S")),
            "absent.json",
        );
        let file = real.join(&name);
        if let Err(e) = write_new(&file, &bytes) {
            return Err(format!("{} could not be written: {e}", file.display()));
        }
        self.keep_kind(
            &real,
            name,
            trimmed_key,
            description,
            BackupKind::AbsentRegistryKey,
            now,
        )
    }

    /// Anchor the `.reg` backup `name` that was just written into `real`, or
    /// remove it.
    fn keep(
        &self,
        real: &Path,
        name: String,
        key_path: &str,
        description: &str,
        now: DateTime<Local>,
    ) -> Result<BackupRecord, String> {
        self.keep_kind(real, name, key_path, description, BackupKind::Registry, now)
    }

    /// Anchor the backup `name` of `kind` that was just written into the folder
    /// `real`, or remove it.
    fn keep_kind(
        &self,
        real: &Path,
        name: String,
        key_path: &str,
        description: &str,
        kind: BackupKind,
        now: DateTime<Local>,
    ) -> Result<BackupRecord, String> {
        let file = real.join(&name);
        let kept = self.read_written(&file).and_then(|bytes| {
            let record = BackupRecord {
                file_path: self.backup_dir.join(&name).to_string_lossy().into_owned(),
                id: name,
                timestamp: now.format("%Y-%m-%d %H:%M:%S").to_string(),
                description: description.to_string(),
                key_path: key_path.to_string(),
                kind,
            };
            self.anchor(&record, &sha256(&bytes)).map(|()| record)
        });
        if kept.is_err() {
            let _ = std::fs::remove_file(&file);
        }
        kept.map_err(|why| format!("The backup was not kept: {why}"))
    }

    /// What the file just written at `path` holds, read through a handle that
    /// keeps everyone from changing it meanwhile. In the real folder nobody
    /// but Administrators and SYSTEM may be able to change it, or it could
    /// have changed before it was opened.
    fn read_written(&self, path: &Path) -> Result<Vec<u8>, String> {
        let (_file, bytes) = read_held(path, self.checked, self.max_backup_bytes)?;
        Ok(bytes)
    }

    /// Pin `self.backup_dir` for reading existing backup files without
    /// following links or junctions, enforcing admin-only directory ACLs when
    /// `self.checked` is set.
    fn open_folder_to_read(&self) -> std::io::Result<acl::PinnedDir> {
        if self.checked
            && let Some(parent) = self.backup_dir.parent().filter(|p| p.parent().is_some())
            && let Some(leaf) = self.backup_dir.file_name().and_then(|n| n.to_str())
        {
            acl::open_app_dir_at(parent, Some(leaf), acl::DirAccess::AdminOnly, false, true)
        } else {
            acl::pin_dir(&self.backup_dir, false, acl::DirAccess::AdminOnly, false)
        }
    }

    /// The key that holds the anchors, created if it is missing.
    fn create_anchors(&self) -> std::io::Result<RegKey> {
        let root = match &self.hive {
            Some(hive) => RegKey::load_app_key(hive, false)?,
            // A test that got here would change the anchors of the PC it runs on.
            None if cfg!(test) => return Err(std::io::Error::other("tests never write to HKLM")),
            None => acl::create_admin_only_key(MACHINE_KEY)?,
        };
        root.create_subkey(ANCHORS).map(|(key, _)| key)
    }

    /// The key that holds the anchors; `None` while there is none.
    ///
    /// For sandbox folders (`self.hive.is_some()`), pins `self.backup_dir`
    /// without following reparse points and rejects a link/junction or
    /// non-file at `anchors.dat` before loading the hive.
    fn open_anchors(&self) -> Result<Option<RegKey>, String> {
        if self.hive.is_some() {
            let pinned =
                match acl::pin_dir(&self.backup_dir, false, acl::DirAccess::AdminOnly, false) {
                    Ok(pinned) => pinned,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                    Err(e) => {
                        return Err(format!(
                            "Backup folder {} cannot be opened ({e})",
                            self.backup_dir.display()
                        ));
                    }
                };
            let hive = pinned.path().join(HIVE_FILE);
            match hive.symlink_metadata() {
                Ok(meta) => {
                    if acl::is_reparse_metadata(&meta) {
                        return Err(format!(
                            "Backup anchor hive {} is a link or junction",
                            hive.display()
                        ));
                    }
                    if !meta.is_file() {
                        return Err(format!(
                            "Backup anchor hive {} is not a regular file",
                            hive.display()
                        ));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => {
                    return Err(format!(
                        "Backup anchor hive {} could not be inspected ({e})",
                        hive.display()
                    ));
                }
            }
            let root = RegKey::load_app_key(&hive, false).map_err(|e| {
                format!(
                    "Backup anchor hive {} could not be loaded ({e})",
                    hive.display()
                )
            })?;
            return match root.open_subkey(ANCHORS) {
                Ok(key) => Ok(Some(key)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(format!(
                    "{}\\{ANCHORS} could not be read ({e})",
                    hive.display()
                )),
            };
        }

        // A test that got here would read the anchors of the PC it runs on.
        if cfg!(test) {
            return Ok(None);
        }
        let root = match RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(MACHINE_KEY) {
            Ok(key) => key,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!(r"HKLM\{MACHINE_KEY} could not be read ({e})")),
        };
        match root.open_subkey(ANCHORS) {
            Ok(key) => Ok(Some(key)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("{} could not be read ({e})", self.anchors_name())),
        }
    }

    /// Where the anchors are, for messages.
    fn anchors_name(&self) -> String {
        match &self.hive {
            Some(hive) => format!(r"{}\{ANCHORS}", hive.display()),
            None => format!(r"HKLM\{MACHINE_KEY}\{ANCHORS}"),
        }
    }

    /// Why the anchor `key` is not to be trusted: someone besides
    /// Administrators and SYSTEM can change it. Only asked of the real
    /// anchors.
    fn untrusted(&self, key: &RegKey) -> Option<String> {
        if !self.checked {
            return None;
        }
        match acl::who_else_can_change_key(key) {
            Ok(None) => None,
            Ok(Some(who)) => Some(format!(
                "{who} can change its anchor in {}",
                self.anchors_name()
            )),
            Err(e) => Some(format!(
                "the permissions of its anchor in {} could not be read ({e})",
                self.anchors_name()
            )),
        }
    }

    /// Record `record` and the SHA-256 of its file where only Administrators
    /// and SYSTEM can change them.
    fn anchor(&self, record: &BackupRecord, sha256: &str) -> Result<(), String> {
        let failed = |e: std::io::Error| {
            format!(
                "its anchor in {} could not be written ({e})",
                self.anchors_name()
            )
        };
        let anchors = self.create_anchors().map_err(failed)?;
        let (key, _) = anchors.create_subkey(&record.id).map_err(failed)?;
        let written = match self.untrusted(&key) {
            Some(why) => Err(why),
            None => [
                ("Key", record.key_path.as_str()),
                ("Sha256", sha256),
                ("Time", record.timestamp.as_str()),
                ("Description", record.description.as_str()),
                ("Kind", record.kind.as_anchor_value()),
            ]
            .iter()
            .try_for_each(|(name, value)| key.set_value(name, value))
            .map_err(failed),
        };
        if written.is_err() {
            drop(key);
            let _ = anchors.delete_subkey(&record.id);
        }
        written
    }

    /// Look up the anchor of backup `id`, distinguishing missing anchors (with
    /// or without a stray file) from unreadable anchor stores.
    fn lookup_anchor(&self, id: &str) -> Result<Anchor, BackupLookupError> {
        let stray_exists = || self.backup_dir.join(id).symlink_metadata().is_ok();
        let Some(anchors) = self
            .open_anchors()
            .map_err(BackupLookupError::AnchorsUnreadable)?
        else {
            return Err(BackupLookupError::NotFound {
                stray_file_present: stray_exists(),
            });
        };
        let key = anchors.open_subkey(id).map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => BackupLookupError::NotFound {
                stray_file_present: stray_exists(),
            },
            _ => BackupLookupError::AnchorsUnreadable(format!(
                "{} could not be read ({e})",
                self.anchors_name()
            )),
        })?;
        let untrusted = self.untrusted(&key);
        Anchor::read(&key, id, &self.backup_dir, untrusted).map_err(|e| {
            BackupLookupError::AnchorsUnreadable(format!(
                "its anchor in {} is incomplete ({e})",
                self.anchors_name()
            ))
        })
    }

    /// Single verification pipeline used by `inspect_backups`, `verify_backup`,
    /// `restore_backup_with`, and `restore_key_with`.
    ///
    /// Verifies anchor trust, pins the backup directory, opens the `.reg` file
    /// locked (`FILE_SHARE_READ` + `FILE_FLAG_OPEN_REPARSE_POINT` +
    /// `same_final_path` + optional `Part::File` admin ACL), enforces
    /// `self.max_backup_bytes`, verifies SHA-256 against the anchor, and
    /// validates UTF-16 `.reg` scope. On success, returns the open pinned dir
    /// and locked file handle so an immediate `reg import` runs without
    /// double-verification or TOCTOU gaps.
    fn verify_anchor_locked(
        &self,
        anchor: Anchor,
    ) -> Result<VerifiedBackup, (Box<BackupInspection>, BackupVerificationFailure)> {
        if let Some(reason) = anchor.untrusted_reason.clone() {
            return Err((
                Box::new(anchor.into_inspection(
                    None,
                    BackupIntegrityStatus::Unreadable,
                    Some(reason),
                )),
                BackupVerificationFailure::UntrustedAnchor,
            ));
        }

        if let Err(why) = validate_backup_id(&anchor.record.id) {
            return Err((
                Box::new(anchor.into_inspection(
                    None,
                    BackupIntegrityStatus::Unreadable,
                    Some(why),
                )),
                BackupVerificationFailure::UnsafeOrUnreadable,
            ));
        }

        if BackupKind::infer_from_id(&anchor.record.id) != Some(anchor.record.kind) {
            return Err((
                Box::new(
                    anchor.into_inspection(
                        None,
                        BackupIntegrityStatus::ContentInvalid,
                        Some(
                            "backup filename extension does not match its anchored backup kind"
                                .to_string(),
                        ),
                    ),
                ),
                BackupVerificationFailure::ContentInvalid,
            ));
        }

        let pinned = match self.open_folder_to_read() {
            Ok(pinned) => pinned,
            Err(e) => {
                let (status, failure) = if e.kind() == std::io::ErrorKind::NotFound {
                    (
                        BackupIntegrityStatus::FileMissing,
                        BackupVerificationFailure::FileMissing,
                    )
                } else {
                    (
                        BackupIntegrityStatus::Unreadable,
                        BackupVerificationFailure::UnsafeOrUnreadable,
                    )
                };
                return Err((
                    Box::new(anchor.into_inspection(
                        None,
                        status,
                        Some(format!(
                            "Backup folder {} could not be opened ({e})",
                            self.backup_dir.display()
                        )),
                    )),
                    failure,
                ));
            }
        };

        let (held, canonical_file, bytes) = match read_held_in_pinned(
            &pinned,
            &anchor.record.id,
            self.check_file_acl,
            self.max_backup_bytes,
        ) {
            Ok(tuple) => tuple,
            Err((status, reason)) => {
                let failure = match status {
                    BackupIntegrityStatus::FileMissing => BackupVerificationFailure::FileMissing,
                    _ => BackupVerificationFailure::UnsafeOrUnreadable,
                };
                return Err((
                    Box::new(anchor.into_inspection(None, status, Some(reason))),
                    failure,
                ));
            }
        };

        let actual = sha256(&bytes);
        if actual != anchor.sha256 {
            return Err((
                Box::new(
                    anchor.into_inspection(
                        Some(actual),
                        BackupIntegrityStatus::Sha256Mismatch,
                        Some(
                            "it is not the file WinMedic wrote, its content has changed since"
                                .to_string(),
                        ),
                    ),
                ),
                BackupVerificationFailure::Sha256Mismatch,
            ));
        }

        let payload = match anchor.record.kind {
            BackupKind::Registry => {
                if let Err(why) = check_contents(&bytes, &anchor.record.key_path) {
                    return Err((
                        Box::new(anchor.into_inspection(
                            Some(actual),
                            BackupIntegrityStatus::ContentInvalid,
                            Some(why),
                        )),
                        BackupVerificationFailure::ContentInvalid,
                    ));
                }
                VerifiedPayload::Registry { bytes }
            }
            BackupKind::FolderPermissions => {
                match parse_and_validate_sddl_backup(&bytes, &anchor.record.key_path) {
                    Ok(parsed) => VerifiedPayload::FolderPermissions(parsed),
                    Err(why) => {
                        return Err((
                            Box::new(anchor.into_inspection(
                                Some(actual),
                                BackupIntegrityStatus::ContentInvalid,
                                Some(why),
                            )),
                            BackupVerificationFailure::ContentInvalid,
                        ));
                    }
                }
            }
            BackupKind::AbsentRegistryKey => {
                match check_absent_key_contents(&bytes, &anchor.record.key_path) {
                    Ok(parsed) => VerifiedPayload::AbsentRegistryKey(parsed),
                    Err(why) => {
                        return Err((
                            Box::new(anchor.into_inspection(
                                Some(actual),
                                BackupIntegrityStatus::ContentInvalid,
                                Some(why),
                            )),
                            BackupVerificationFailure::ContentInvalid,
                        ));
                    }
                }
            }
        };

        let inspection =
            anchor.into_inspection(Some(actual), BackupIntegrityStatus::Verified, None);
        Ok(VerifiedBackup {
            _pinned: pinned,
            _held: held,
            canonical_file,
            payload,
            inspection,
        })
    }

    fn verify_for_import(&self, id: &str) -> Result<VerifiedBackup, RestoreError> {
        let id = validate_backup_id(id)
            .map_err(|why| RestoreError::Lookup(BackupLookupError::InvalidId(why)))?;
        let anchor = self.lookup_anchor(id).map_err(RestoreError::Lookup)?;
        self.verify_anchor_locked(anchor)
            .map_err(|(inspection, failure)| RestoreError::Verification {
                inspection,
                failure,
            })
    }

    /// Inspect every anchored backup, oldest first, returning structured
    /// SHA-256, ACL, size-cap, and UTF-16 scope verification status for each.
    ///
    /// Returns `Ok(Vec::new())` when no backup directory or anchors exist yet,
    /// and `Err` when the backup directory or anchor store cannot be safely
    /// read (e.g. a junctioned backup directory or unreadable hive).
    pub fn inspect_backups(&self) -> Result<Vec<BackupInspection>, String> {
        let Some(anchors) = self.open_anchors()? else {
            return Ok(Vec::new());
        };
        let mut loaded: Vec<Anchor> = anchors
            .enum_keys()
            .flatten()
            .filter_map(|id| {
                let key = anchors.open_subkey(&id).ok()?;
                let untrusted = self.untrusted(&key);
                Anchor::read(&key, &id, &self.backup_dir, untrusted).ok()
            })
            .collect();
        loaded.sort_by(|a, b| {
            (&a.record.timestamp, &a.record.id).cmp(&(&b.record.timestamp, &b.record.id))
        });
        Ok(loaded
            .into_iter()
            .map(|anchor| match self.verify_anchor_locked(anchor) {
                Ok(verified) => verified.inspection,
                Err((inspection, _)) => *inspection,
            })
            .collect())
    }

    /// Verify a single backup by ID without importing it (used by dry-run
    /// rollback and targeted inspection).
    pub fn verify_backup(&self, id: &str) -> Result<BackupInspection, RestoreError> {
        self.verify_for_import(id)
            .map(|verified| verified.inspection)
    }

    /// Verify and restore an anchored backup by ID in a single handle-pinned
    /// pass (no double-verification).
    pub async fn restore_backup_with(
        &self,
        runner: &dyn CommandRunner,
        id: &str,
    ) -> Result<RestoreOutcome, RestoreError> {
        let verified = self.verify_for_import(id)?;

        match verified.payload {
            VerifiedPayload::Registry { bytes } => {
                let output = runner
                    .run(
                        "reg.exe",
                        &["import", &verified.canonical_file.to_string_lossy()],
                        Duration::from_secs(15),
                    )
                    .await
                    .map_err(|message| RestoreError::ImportFailed {
                        inspection: Box::new(verified.inspection.clone()),
                        message,
                    })?;

                if !output.success {
                    return Err(RestoreError::ImportFailed {
                        inspection: Box::new(verified.inspection),
                        message: format!(
                            "Registry import failed: {} ({})",
                            output.stderr, output.stdout
                        ),
                    });
                }
                if key_name(&verified.inspection.key_path) == key_name(SHELL_EXTENSIONS_BLOCKED_KEY)
                    && let Err(e) = unblock_added_since(runner, &bytes).await
                {
                    return Err(RestoreError::ImportFailed {
                        message: format!(
                            "{} was imported, but the Explorer add-ons WinMedic blocked since are still blocked: {e}",
                            verified.inspection.file_path
                        ),
                        inspection: Box::new(verified.inspection),
                    });
                }
                let message = format!(
                    "Successfully restored registry from {}",
                    verified.inspection.file_path
                );
                Ok(RestoreOutcome {
                    inspection: verified.inspection,
                    message,
                })
            }
            VerifiedPayload::FolderPermissions(parsed) => {
                self.acl_restorer
                    .restore_sddl(Path::new(&parsed.target_path), &parsed.sddl)
                    .map_err(|message| RestoreError::ImportFailed {
                        inspection: Box::new(verified.inspection.clone()),
                        message,
                    })?;
                let message = format!(
                    "Successfully restored folder permissions for {}",
                    parsed.target_path
                );
                Ok(RestoreOutcome {
                    inspection: verified.inspection,
                    message,
                })
            }
            VerifiedPayload::AbsentRegistryKey(payload) => {
                let message = restore_absent_key(runner, &payload)
                    .await
                    .map_err(|message| RestoreError::ImportFailed {
                        inspection: Box::new(verified.inspection.clone()),
                        message,
                    })?;
                Ok(RestoreOutcome {
                    inspection: verified.inspection,
                    message,
                })
            }
        }
    }

    /// Restore a verified backup file from the backup folder (`.reg`,
    /// `.sddl.txt`, or `.absent.json`).
    pub async fn restore_key(&self, file_path: &str) -> Result<String, String> {
        self.restore_key_with(&SystemCommandRunner::new(), file_path)
            .await
    }

    /// [`Self::restore_key`] through `runner`.
    ///
    /// Restores only when the file is in the backup folder, its anchor is
    /// present and trusted, it passes ACL and size checks, it hashes to what
    /// the anchor recorded, and its payload passes kind-specific validation.
    /// It is held open until restore completes, so it cannot change after
    /// verification.
    pub async fn restore_key_with(
        &self,
        runner: &dyn CommandRunner,
        file_path: &str,
    ) -> Result<String, String> {
        let refused = |why: String| format!("{file_path} was not imported: {why}.");
        let path = Path::new(file_path);
        let id = path
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|_| path.parent() == Some(self.backup_dir.as_path()))
            .ok_or_else(|| refused(format!("it is not in {}", self.backup_dir.display())))?;
        match self.restore_backup_with(runner, id).await {
            Ok(outcome) => Ok(outcome.message),
            Err(RestoreError::Lookup(BackupLookupError::InvalidId(why))) => Err(refused(why)),
            Err(RestoreError::Lookup(BackupLookupError::NotFound { .. })) => Err(refused(format!(
                "it has no anchor in {}",
                self.anchors_name()
            ))),
            Err(RestoreError::Lookup(BackupLookupError::AnchorsUnreadable(why))) => {
                Err(refused(why))
            }
            Err(RestoreError::Verification { inspection, .. }) => {
                Err(refused(inspection.error.unwrap_or_else(|| {
                    "backup verification failed".to_string()
                })))
            }
            Err(RestoreError::ImportFailed { message, .. }) => Err(message),
        }
    }

    /// Every anchored backup, oldest first; none if the anchors cannot be
    /// read.
    ///
    /// For display: a rollback reads the anchor again and checks it.
    pub fn list_backups(&self) -> Vec<BackupRecord> {
        let Ok(Some(anchors)) = self.open_anchors() else {
            return Vec::new();
        };
        let mut records: Vec<BackupRecord> = anchors
            .enum_keys()
            .flatten()
            .filter_map(|id| {
                let key = anchors.open_subkey(&id).ok()?;
                Anchor::read(&key, &id, &self.backup_dir, None).ok()
            })
            .map(|anchor| anchor.record)
            .collect();
        records.sort_by(|a, b| (&a.timestamp, &a.id).cmp(&(&b.timestamp, &b.id)));
        records
    }

    /// Reserve a non-colliding file path inside the backup folder while holding
    /// the folder open without `FILE_SHARE_DELETE`, for external tools such as
    /// `bcdedit.exe /export` that write the backup file directly.
    pub fn reserve_file_path(
        &self,
        stem: &str,
        extension: &str,
    ) -> Result<(File, PathBuf), String> {
        let (pinned, real) = self.open_folder_to_write()?;
        let name = free_name(&real, stem, extension);
        Ok((pinned.into_leaf_handle(), real.join(name)))
    }

    /// Write `bytes` into the backup folder as `name`, for a copy that
    /// WinMedic never reads back, such as the hosts file's. Its path is
    /// named like a backup's, from the folder as this manager was given it.
    ///
    /// A copy of that name that is there already stays: the new one gets a
    /// number, as `free_name` gives it.
    pub fn save_copy(&self, name: &str, bytes: &[u8]) -> Result<PathBuf, String> {
        let (_folder, real) = self.open_folder_to_write()?;
        let name = match name.rsplit_once('.') {
            Some((stem, extension)) if !stem.is_empty() && !extension.is_empty() => {
                free_name(&real, stem, extension)
            }
            _ => free_name(&real, name, ""),
        };
        let path = real.join(&name);
        write_new(&path, bytes)
            .map_err(|e| format!("{} could not be written ({e})", path.display()))?;
        Ok(self.backup_dir.join(name))
    }
}

/// Sanitize a registry key or value name for use inside a `.reg` filename.
///
/// Replaces all characters outside `[A-Za-z0-9._-]` (including NTFS-illegal
/// `:`, `*`, `?`, `"`, `<`, `>`, `|`, `\`, `/`, and control chars, which
/// would otherwise trigger NTFS Alternate Data Streams or export failures)
/// and caps length to `max_len` with an 8-hex-char SHA-256 suffix so long
/// keys sharing a prefix never exceed Windows' 255-char filename limit or
/// collide.
fn sanitize_filename_part(raw: &str, max_len: usize) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches(['.', ' ']);
    let base = if trimmed.is_empty() { "key" } else { trimmed };
    if base.len() <= max_len {
        return base.to_string();
    }
    let suffix = &sha256(raw.as_bytes())[..8];
    let prefix_len = max_len.saturating_sub(9);
    let prefix = base[..prefix_len].trim_end_matches('.');
    format!("{prefix}_{suffix}")
}

/// `stem.extension` (or `stem` when `extension` is empty), or `stem_2...`,
/// `stem_3...` when `folder` holds a file of that name already.
///
/// A backup's name carries the time to the second. Two findings in the same
/// key are repaired a few hundred milliseconds apart, each after an export
/// of the whole key: the second export took the first one's name, replaced
/// its file and its anchor, and the only backup left had been taken after
/// the first deletion. No backup is ever written over another.
fn free_name(folder: &Path, stem: &str, extension: &str) -> String {
    let format_name = |number: u32| match (number, extension.is_empty()) {
        (1, true) => stem.to_string(),
        (1, false) => format!("{stem}.{extension}"),
        (n, true) => format!("{stem}_{n}"),
        (n, false) => format!("{stem}_{n}.{extension}"),
    };
    let mut number = 1;
    let mut name = format_name(number);
    while folder.join(&name).symlink_metadata().is_ok() {
        number += 1;
        name = format_name(number);
    }
    name
}

/// Write `bytes` to `path`, which must not exist yet. A file that could not
/// be written whole is removed: a partial file is not a backup.
fn write_new(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    let mut file = acl::open_file_no_follow(path, &mut opts, false)?;
    file.write_all(bytes).inspect_err(|_| {
        let _ = std::fs::remove_file(path);
    })
}

/// Delete `HKLM\SOFTWARE\WinMedic` with every anchor in it, for
/// `--uninstall --purge`; whether it was there.
pub fn delete_machine_anchors() -> Result<bool, String> {
    match RegKey::predef(HKEY_LOCAL_MACHINE).delete_subkey_all(MACHINE_KEY) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.to_string()),
    }
}

/// `bytes` hashed with SHA-256, in lower-case hex.
fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Read up to `max_bytes` from an open handle, rejecting files larger than
/// `max_bytes` so an oversized backup can never exhaust memory.
fn read_bounded(file: &File, max_bytes: u64, label: &str) -> Result<Vec<u8>, String> {
    if let Ok(meta) = file.metadata()
        && meta.len() > max_bytes
    {
        return Err(format!("{label} exceeds {max_bytes} bytes"));
    }
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{label} could not be read ({e})"))?;
    if bytes.len() as u64 > max_bytes {
        return Err(format!("{label} exceeds {max_bytes} bytes"));
    }
    Ok(bytes)
}

/// The file at `path`, opened locked against writes/renames/deletions
/// (`FILE_SHARE_READ` + `FILE_FLAG_OPEN_REPARSE_POINT` + `same_final_path` via
/// the central `acl` gatekeeper), and what it holds (capped at `max_bytes`).
fn read_held(
    path: &Path,
    require_admin_acl: bool,
    max_bytes: u64,
) -> Result<(File, Vec<u8>), String> {
    let file = acl::open_locked_read_file(path, require_admin_acl)
        .map_err(|e| format!("{} could not be opened ({e})", path.display()))?;
    let bytes = read_bounded(&file, max_bytes, &path.display().to_string())?;
    Ok((file, bytes))
}

/// Open `id` inside an already-pinned backup directory locked against writes,
/// renames, and deletions (`FILE_SHARE_READ`), enforcing non-reparse,
/// `same_final_path`, optional `Part::File` admin ACL, and `max_bytes`.
fn read_held_in_pinned(
    pinned: &acl::PinnedDir,
    id: &str,
    require_admin_acl: bool,
    max_bytes: u64,
) -> Result<(File, PathBuf, Vec<u8>), (BackupIntegrityStatus, String)> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
        opts.share_mode(FILE_SHARE_READ);
    }
    let file = pinned
        .open_file(OsStr::new(id), &mut opts, 0, require_admin_acl)
        .map_err(|e| {
            let status = if e.kind() == std::io::ErrorKind::NotFound {
                BackupIntegrityStatus::FileMissing
            } else {
                BackupIntegrityStatus::Unreadable
            };
            (
                status,
                format!("Backup file '{id}' could not be opened ({e})"),
            )
        })?;
    let bytes = read_bounded(&file, max_bytes, &format!("Backup file '{id}'"))
        .map_err(|why| (BackupIntegrityStatus::Unreadable, why))?;
    Ok((file, pinned.path().join(id), bytes))
}

/// Why `reg import` of `bytes` would write more than the key `key_path` and
/// the keys below it, or import something other than what `reg export`
/// wrote.
///
/// `reg export` writes UTF-16 with a byte order mark, the line
/// [`REG_EXPORT_SIGNATURE`], and then each key as a `[HKEY_...\path]` line
/// followed by its values. A value goes to the key of the last such line, so
/// the key lines decide what an import writes to. A `[-...]` line deletes a
/// key; `reg export` never writes one.
fn check_contents(bytes: &[u8], key_path: &str) -> Result<(), String> {
    let text = reg_export_text(bytes).ok_or("it is not the UTF-16 text `reg export` writes")?;
    if text.contains('\0') {
        return Err("it contains a NUL character".to_string());
    }
    let key = key_name(key_path);
    if !key.contains('\\') {
        return Err(format!("its record names a whole root key, {key_path}"));
    }
    let below = format!("{key}\\");

    // Split at either, so that a line ended by a lone CR or LF counts too.
    let mut lines = text
        .split(['\r', '\n'])
        .filter(|line| !line.trim().is_empty());
    if lines.next() != Some(REG_EXPORT_SIGNATURE) {
        return Err(format!("it does not start with \"{REG_EXPORT_SIGNATURE}\""));
    }
    let mut in_key = false;
    for line in lines {
        let Some(header) = line.trim_start().strip_prefix('[') else {
            if !in_key {
                return Err(format!("\"{line}\" comes before the first key"));
            }
            continue;
        };
        let name = header
            .trim_end()
            .strip_suffix(']')
            .ok_or_else(|| format!("\"{line}\" is not a key"))?;
        if let Some(deleted) = name.strip_prefix('-') {
            return Err(format!("it deletes the key {deleted}"));
        }
        let named = key_name(name);
        if named != key && !named.starts_with(&below) {
            return Err(format!(
                "it writes to {name}, which is neither {key_path} nor a key below it"
            ));
        }
        in_key = true;
    }
    Ok(())
}

/// The text of a file `reg export` wrote: UTF-16 with a byte order mark.
fn reg_export_text(bytes: &[u8]) -> Option<String> {
    let body = bytes
        .strip_prefix(b"\xFF\xFE")
        .filter(|body| body.len() % 2 == 0)?;
    let units: Vec<u16> = body
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| u16::from_le_bytes(pair))
        .collect();
    String::from_utf16(&units).ok()
}

/// `text` as a `.reg` file holds it: UTF-16 with a byte order mark.
fn reg_export_bytes(text: &str) -> Vec<u8> {
    let mut bytes = vec![0xFF, 0xFE];
    bytes.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
    bytes
}

/// What `reg export` writes for `key_path` if the number `value` were all it
/// held: the signature, the key and the value.
fn dword_export(key_path: &str, value: &RegValue) -> Result<Vec<u8>, String> {
    let number = value
        .number()
        .and_then(|number| u32::try_from(number).ok())
        .ok_or_else(|| {
            format!(
                "{} is {} {}, not a number a REG_DWORD holds",
                value.name, value.kind, value.data
            )
        })?;
    let key = registry::expand_hive(key_path.trim_end_matches('\\'));
    let name = reg_quoted(&value.name);
    Ok(reg_export_bytes(&format!(
        "{REG_EXPORT_SIGNATURE}\r\n\r\n[{key}]\r\n{name}=dword:{number:08x}\r\n\r\n"
    )))
}

/// A `.reg` file that holds `value_name` of `key_path` alone, cut from
/// `export`, a file `reg export` wrote of that key: the signature, the key's
/// line and the value's lines, each as the export has them.
///
/// Refused when the key's own lines do not hold the value - a value of the
/// same name in a key below it is another value - and when the lines cannot
/// be all of it: a string not closed on its line, or a line that goes on with
/// nothing after it.
fn cut_value(export: &[u8], key_path: &str, value_name: &str) -> Result<Vec<u8>, String> {
    let text = reg_export_text(export).ok_or("reg export did not write UTF-16 text")?;
    let key = key_name(key_path);
    let starts = format!("{}=", reg_quoted(value_name));
    let mut lines = text.split("\r\n");
    let mut header = None;
    let mut first = None;
    let mut first_rest = None;
    for line in lines.by_ref() {
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            if header.is_some() {
                break;
            }
            if key_name(name) == key {
                header = Some(line);
            }
            continue;
        }
        if header.is_some()
            && let Some(rest) = strip_prefix_ignore_case(line, &starts)
        {
            first = Some(line);
            first_rest = Some(rest);
            break;
        }
    }
    let (Some(header), Some(first), Some(first_rest)) = (header, first, first_rest) else {
        return Err(format!(
            "reg export wrote no {value_name} directly under {key_path}"
        ));
    };

    let mut value = vec![first];
    while value.last().is_some_and(|line| line.ends_with('\\')) {
        match lines.next() {
            Some(next) if next.starts_with("  ") => value.push(next),
            _ => {
                return Err(format!(
                    "reg export broke off {value_name} in the middle of a line"
                ));
            }
        }
    }
    let string = first_rest.strip_prefix('"');
    let unclosed = string.is_some_and(|s| value.len() > 1 || !closes_string(s));
    if unclosed || value.iter().any(|line| line.contains(['\r', '\n', '\0'])) {
        return Err(format!(
            "reg export wrote {value_name} across lines a backup cannot cut"
        ));
    }
    Ok(reg_export_bytes(&format!(
        "{REG_EXPORT_SIGNATURE}\r\n\r\n{header}\r\n{}\r\n\r\n",
        value.join("\r\n")
    )))
}

/// Strip `prefix` from the start of `line` case-insensitively across full
/// Unicode (including characters like `İ` whose lowercase expansion changes
/// UTF-8 byte length), returning the remaining slice on a valid char boundary.
fn strip_prefix_ignore_case<'a>(line: &'a str, prefix: &str) -> Option<&'a str> {
    if line.len() >= prefix.len()
        && line.is_char_boundary(prefix.len())
        && line[..prefix.len()].eq_ignore_ascii_case(prefix)
    {
        return Some(&line[prefix.len()..]);
    }
    let needle: Vec<char> = prefix.chars().flat_map(char::to_lowercase).collect();
    if needle.is_empty() {
        return Some(line);
    }
    let mut matched = 0usize;
    for (byte_idx, ch) in line.char_indices() {
        for lower in ch.to_lowercase() {
            if needle.get(matched) != Some(&lower) {
                return None;
            }
            matched += 1;
        }
        if matched == needle.len() {
            return Some(&line[byte_idx + ch.len_utf8()..]);
        }
    }
    None
}

/// Whether the rest of a `"..."` string line ends with its closing quote: a
/// `"` after an even number of backslashes, which escape each other.
fn closes_string(rest: &str) -> bool {
    rest.strip_suffix('"')
        .is_some_and(|inside| inside.bytes().rev().take_while(|&b| b == b'\\').count() % 2 == 0)
}

/// `text` in quotes, with `\` and `"` escaped, as `.reg` files write names
/// and strings.
fn reg_quoted(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', r"\\").replace('"', "\\\""))
}

/// Delete the values WinMedic added to [`SHELL_EXTENSIONS_BLOCKED_KEY`] after
/// `backup`, an export of that key, was made. Values without WinMedic's mark
/// are left alone: another program put them there.
async fn unblock_added_since(runner: &dyn CommandRunner, backup: &[u8]) -> Result<(), String> {
    let saved = reg_export_text(backup)
        .ok_or("the backup is not the UTF-16 text `reg export` writes")?
        .to_ascii_lowercase();
    let current = registry::query(runner, SHELL_EXTENSIONS_BLOCKED_KEY, false)
        .await?
        .unwrap_or_default();
    let added = current
        .iter()
        .filter(|key| key_name(&key.key) == key_name(SHELL_EXTENSIONS_BLOCKED_KEY))
        .flat_map(|key| &key.values)
        .filter(|value| value.data.starts_with(SHELL_EXTENSIONS_BLOCKED_PREFIX))
        .filter(|value| {
            !saved.contains(&format!("{}=", reg_quoted(&value.name)).to_ascii_lowercase())
        });
    for value in added {
        let out = runner
            .run(
                "reg.exe",
                &[
                    "delete",
                    SHELL_EXTENSIONS_BLOCKED_KEY,
                    "/v",
                    &value.name,
                    "/f",
                ],
                Duration::from_secs(10),
            )
            .await?;
        if !out.success {
            return Err(format!(
                "{} could not be deleted (reg delete exit code {:?}): {}",
                value.name,
                out.exit_code,
                out.stderr.trim()
            ));
        }
    }
    Ok(())
}

/// Validate a registry key path for an absent-key backup record.
fn validate_registry_key_path(key_path: &str) -> Result<(), String> {
    if key_path.is_empty() || key_path.trim() != key_path {
        return Err(
            "Registry key path must not be empty or have leading/trailing whitespace.".to_string(),
        );
    }
    if key_path.chars().any(char::is_control) {
        return Err("Registry key path contains control characters.".to_string());
    }
    let Some((root, rest)) = key_path.split_once('\\') else {
        return Err(format!("its record names a whole root key, {key_path}"));
    };
    let known_root = matches!(
        root.to_ascii_uppercase().as_str(),
        "HKLM"
            | "HKEY_LOCAL_MACHINE"
            | "HKCU"
            | "HKEY_CURRENT_USER"
            | "HKCR"
            | "HKEY_CLASSES_ROOT"
            | "HKU"
            | "HKEY_USERS"
            | "HKCC"
            | "HKEY_CURRENT_CONFIG"
    );
    if !known_root {
        return Err(format!(
            "Registry key path '{key_path}' does not start with a recognized hive."
        ));
    }
    if rest.is_empty() || rest.starts_with('\\') || rest.ends_with('\\') || rest.contains(r"\\") {
        return Err(format!(
            "Registry key path '{key_path}' contains an empty subkey segment."
        ));
    }
    Ok(())
}

/// Validate an [`AbsentKeyBackup`] record against its anchored key path.
fn validate_absent_key_backup(
    payload: &AbsentKeyBackup,
    anchored_key_path: &str,
) -> Result<(), String> {
    if payload.version != ABSENT_KEY_BACKUP_VERSION {
        return Err(format!(
            "Unsupported absent-key backup schema version {}.",
            payload.version
        ));
    }
    validate_registry_key_path(&payload.key_path)?;
    validate_registry_key_path(anchored_key_path)?;
    if key_name(&payload.key_path) != key_name(anchored_key_path) {
        return Err(format!(
            "Absent-key backup targets '{}', which does not match anchored key '{}'.",
            payload.key_path, anchored_key_path
        ));
    }
    if payload.added_values.is_empty() {
        return Err("Absent-key backup must list at least one added value name.".to_string());
    }
    let mut seen = HashSet::with_capacity(payload.added_values.len());
    for name in &payload.added_values {
        if name.is_empty() || name.trim() != name || name.chars().any(char::is_control) {
            return Err("Absent-key backup contains an invalid value name.".to_string());
        }
        if !seen.insert(name.to_ascii_lowercase()) {
            return Err(format!(
                "Absent-key backup lists duplicate value name '{name}'."
            ));
        }
    }
    if let Some(prefix) = payload.value_data_prefix.as_deref()
        && (prefix.is_empty() || prefix.chars().any(char::is_control))
    {
        return Err("Absent-key backup contains an invalid value_data_prefix.".to_string());
    }
    Ok(())
}

/// Parse and validate the raw JSON bytes of an anchored `.absent.json` backup.
fn check_absent_key_contents(
    bytes: &[u8],
    anchored_key_path: &str,
) -> Result<AbsentKeyBackup, String> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| "Absent-key backup file is not valid UTF-8 text.".to_string())?;
    if text.contains('\0') {
        return Err("Absent-key backup file contains a NUL character.".to_string());
    }
    let payload: AbsentKeyBackup = serde_json::from_str(text)
        .map_err(|e| format!("Absent-key backup file is not valid JSON ({e})."))?;
    validate_absent_key_backup(&payload, anchored_key_path)?;
    Ok(payload)
}

/// Undo an absent-key repair: delete the specific value(s) WinMedic added
/// under `payload.key_path`, and delete the key itself ONLY if it now has zero
/// remaining values and zero remaining subkeys.
async fn restore_absent_key(
    runner: &dyn CommandRunner,
    payload: &AbsentKeyBackup,
) -> Result<String, String> {
    let target_key = key_name(&payload.key_path);
    let Some(before) = registry::query(runner, &payload.key_path, false).await? else {
        return Ok(format!(
            "{} is already absent - nothing to undo.",
            payload.key_path
        ));
    };

    let current_values: Vec<&RegValue> = before
        .iter()
        .filter(|entry| key_name(&entry.key) == target_key)
        .flat_map(|entry| &entry.values)
        .collect();

    let mut deleted_count = 0usize;
    let mut skipped_modified = 0usize;
    for added_name in &payload.added_values {
        let Some(existing) = current_values
            .iter()
            .find(|v| v.name.eq_ignore_ascii_case(added_name))
        else {
            continue;
        };
        if let Some(prefix) = payload.value_data_prefix.as_deref()
            && !existing.data.starts_with(prefix)
        {
            skipped_modified += 1;
            continue;
        }
        let out = runner
            .run(
                "reg.exe",
                &["delete", &payload.key_path, "/v", &existing.name, "/f"],
                Duration::from_secs(10),
            )
            .await?;
        if !out.success {
            return Err(format!(
                "{} could not be deleted (reg delete exit code {:?}): {}",
                existing.name,
                out.exit_code,
                out.stderr.trim()
            ));
        }
        deleted_count += 1;
    }

    // Re-query non-recursively to confirm no values or subkeys remain before
    // deleting the key itself.
    let key_deleted = match registry::query(runner, &payload.key_path, false).await? {
        None => false,
        Some(after) => {
            let has_values = after.iter().any(|entry| !entry.values.is_empty());
            let has_subkeys = after.iter().any(|entry| key_name(&entry.key) != target_key);
            if !has_values && !has_subkeys {
                let out = runner
                    .run(
                        "reg.exe",
                        &["delete", &payload.key_path, "/f"],
                        Duration::from_secs(10),
                    )
                    .await?;
                if !out.success {
                    return Err(format!(
                        "Removed {deleted_count} value(s), but could not delete empty key {} (reg delete exit code {:?}): {}",
                        payload.key_path,
                        out.exit_code,
                        out.stderr.trim()
                    ));
                }
                true
            } else {
                false
            }
        }
    };

    if key_deleted {
        Ok(format!(
            "Successfully undid {} (removed {} value(s) and deleted the empty key).",
            payload.key_path, deleted_count
        ))
    } else if skipped_modified > 0 {
        Ok(format!(
            "Successfully undid {} (removed {} value(s); kept key because other or modified entries remain).",
            payload.key_path, deleted_count
        ))
    } else {
        Ok(format!(
            "Successfully undid {} (removed {} value(s); kept key because other entries remain).",
            payload.key_path, deleted_count
        ))
    }
}

/// `path` with its root key spelt out, without a trailing backslash and in
/// lower case: the form in which two names of one key are equal.
fn key_name(path: &str) -> String {
    let path = path.trim_end_matches('\\');
    let (root, rest) = match path.split_once('\\') {
        Some((root, rest)) => (root, Some(rest)),
        None => (path, None),
    };
    let root = match root.to_ascii_uppercase().as_str() {
        "HKLM" => "HKEY_LOCAL_MACHINE",
        "HKCU" => "HKEY_CURRENT_USER",
        "HKCR" => "HKEY_CLASSES_ROOT",
        "HKU" => "HKEY_USERS",
        "HKCC" => "HKEY_CURRENT_CONFIG",
        _ => root,
    };
    match rest {
        Some(rest) => format!("{root}\\{rest}"),
        None => root.to_string(),
    }
    .to_lowercase()
}

/// A graphics card's driver key as `reg export` wrote it, and how to read and
/// change such an export, for other modules' tests.
#[cfg(test)]
pub(crate) mod test_support {
    /// The driver key of the development PC's graphics card.
    pub const DISPLAY_KEY: &str =
        r"HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}\0000";

    /// `reg export` of [`DISPLAY_KEY`] on Windows 11, up to its second subkey.
    pub const DISPLAY_EXPORT: &[u8] =
        include_bytes!("../../tests/fixtures/files/reg_export_display_driver_key.bin");

    /// The text of a file `reg export` wrote.
    pub fn text_of(export: &[u8]) -> String {
        let units: Vec<u16> = export[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&pair| u16::from_le_bytes(pair))
            .collect();
        String::from_utf16(&units).unwrap()
    }

    /// `text` encoded the way `reg export` writes it.
    pub fn utf16(text: &str) -> Vec<u8> {
        let mut bytes = vec![0xFF, 0xFE];
        bytes.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
        bytes
    }

    /// The lines of the first value `name` in the text of an export, joined
    /// as they are.
    pub fn value_lines(text: &str, name: &str) -> String {
        let lines: Vec<&str> = text.split("\r\n").collect();
        let start = format!("\"{name}\"=");
        let first = lines
            .iter()
            .position(|line| line.starts_with(&start))
            .unwrap_or_else(|| panic!("no {name} in the export"));
        let mut last = first;
        while lines[last].ends_with('\\') {
            last += 1;
        }
        lines[first..=last].join("\r\n")
    }

    /// `text` as a one-string `REG_MULTI_SZ` after `prefix`, wrapped as `reg
    /// export` wraps a value it writes in hex: after the comma that makes a
    /// line longer than 76 characters.
    pub fn hex7_lines(prefix: &str, text: &str) -> String {
        let mut bytes: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        bytes.extend([0, 0, 0, 0]);
        let mut out = String::from(prefix);
        let mut column = prefix.len();
        for (i, byte) in bytes.iter().enumerate() {
            out.push_str(&format!("{byte:02x}"));
            column += 2;
            if i + 1 < bytes.len() {
                out.push(',');
                column += 1;
                if column > 76 {
                    out.push_str("\\\r\n  ");
                    column = 2;
                }
            }
        }
        out
    }

    /// `export` with the multi-string `name` holding `path` alone, written as
    /// `reg export` writes it.
    pub fn with_path(export: &[u8], name: &str, path: &str) -> Vec<u8> {
        let text = text_of(export);
        let lines = value_lines(&text, name);
        let changed = hex7_lines(&format!("\"{name}\"=hex(7):"), path);
        utf16(&text.replacen(&lines, &changed, 1))
    }
}

#[cfg(test)]
#[path = "reg_backup_tests.rs"]
mod tests;
