//! Headless CLI commands for registry backup inspection, rollback, and
//! finding archive management.
//!
//! All host interactions stay behind [`SafetyCliEnv`] so unit tests execute in
//! sandboxed temporary directories with mock command runners, inert restore
//! point services, and zero real `%ProgramData%`, registry, or OS mutations.

use crate::app::scan_state::ScanState;
use crate::config::{AppConfig, ArchivedFinding};
use crate::engine::exit_code;
use crate::safety::audit::AuditLogger;
use crate::safety::reg_backup::{self, MACHINE_KEY, RegBackupManager};
use crate::safety::restore_point::{self, RestorePoint, RestorePointService};
use crate::utils::acl::{self, Part};
use crate::utils::cmd::{CommandRunner, SystemCommandRunner};
use crate::utils::crash_report::Identity;
use crate::utils::fs_stats;
use chrono::Local;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::future::Future;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use winreg::RegKey;
use winreg::enums::HKEY_LOCAL_MACHINE;

/// First line of every `.reg` file written by `reg export`.
const REG_EXPORT_SIGNATURE: &str = "Windows Registry Editor Version 5.00";

/// Anchor subkey beneath `HKLM\SOFTWARE\WinMedic` or a test hive root.
const ANCHORS_SUBKEY: &str = "Backups";

/// Hive file name used by [`RegBackupManager::with_dir`] for sandboxed folders.
const SANDBOX_HIVE_FILE: &str = "anchors.dat";

/// Maximum `.reg` backup size read into memory during integrity verification (64 MiB).
const MAX_REG_BACKUP_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum accepted length for a CLI backup ID (NTFS filename limit).
const MAX_BACKUP_ID_LEN: usize = 255;

/// Maximum accepted length for a CLI issue ID.
const MAX_ISSUE_ID_LEN: usize = 256;

/// Boxed future returning parsed Windows VSS restore points or an error detail.
pub type RestorePointsFuture =
    Pin<Box<dyn Future<Output = Result<Vec<RestorePoint>, String>> + Send>>;

/// Injectable callback used to query VSS restore points in [`SafetyCliEnv`].
pub type ListRestorePointsFn = Box<dyn Fn() -> RestorePointsFuture + Send + Sync>;

/// Rendering options shared by all safety CLI commands.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SafetyOutputOptions {
    pub json: bool,
    pub redact: bool,
}

/// Rendered result returned by a safety CLI entrypoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafetyCliOutcome {
    pub exit_code: u8,
    pub output: String,
    pub stderr: Option<String>,
}

/// Injectable environment for backup inspection, rollback, and archive commands.
pub struct SafetyCliEnv {
    pub backup_manager: RegBackupManager,
    pub restore_points: RestorePointService,
    /// Optional override for listing VSS restore points. When `None`,
    /// `--backups` runs [`restore_point::LIST_SCRIPT`] through `runner` only
    /// when `restore_points.is_live()` is `true`.
    pub list_restore_points: Option<ListRestorePointsFn>,
    pub runner: Arc<dyn CommandRunner>,
    pub audit_logger: AuditLogger,
    pub config_path: PathBuf,
    /// Optional read-only `last_scan.json` path used to populate finding titles
    /// when archiving. Never mutated by this module.
    pub scan_state_path: Option<PathBuf>,
    pub identity: Identity,
}

impl SafetyCliEnv {
    /// Construct the production environment wired to live Windows services.
    ///
    /// Building this struct performs no filesystem, registry, or PowerShell I/O;
    /// callers in tests must supply sandboxed paths and mock services instead.
    pub fn real() -> Self {
        Self {
            backup_manager: RegBackupManager::new(),
            restore_points: RestorePointService::real(),
            list_restore_points: None,
            runner: Arc::new(SystemCommandRunner::new()),
            audit_logger: AuditLogger::real(),
            config_path: AppConfig::config_path(),
            scan_state_path: Some(ScanState::file_path()),
            identity: Identity::of_this_pc(),
        }
    }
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
    fn as_label(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Sha256Mismatch => "sha256_mismatch",
            Self::FileMissing => "file_missing",
            Self::ContentInvalid => "content_invalid",
            Self::Unreadable => "unreadable",
        }
    }
}

/// One anchored `.reg` backup enriched with SHA-256 and payload verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupInspection {
    pub id: String,
    pub timestamp: String,
    pub description: String,
    pub key_path: String,
    pub file_path: String,
    pub expected_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual_sha256: Option<String>,
    pub integrity_status: BackupIntegrityStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Serializable representation of a Windows VSS restore point.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestorePointEntry {
    pub sequence: u32,
    pub description: String,
    pub created: String,
}

impl From<&RestorePoint> for RestorePointEntry {
    fn from(point: &RestorePoint) -> Self {
        Self {
            sequence: point.sequence,
            description: point.description.clone(),
            created: point.time_in(&Local),
        }
    }
}

/// Structured output payload for `--backups`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupListReport {
    pub status: String,
    pub exit_code: u8,
    pub backup_dir: String,
    pub backups: Vec<BackupInspection>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backups_error: Option<String>,
    pub restore_points_queried: bool,
    pub restore_points: Vec<RestorePointEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub restore_points_error: Option<String>,
}

/// Structured output payload for `--rollback` and `--dry-run --rollback`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackReport {
    pub status: String,
    pub exit_code: u8,
    pub dry_run: bool,
    pub backup_id: String,
    pub would_import: bool,
    pub imported: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub integrity_status: Option<BackupIntegrityStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Archive operation performed by [`run_archive_with`] or [`run_unarchive_with`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveAction {
    Archive,
    Unarchive,
}

/// Structured output payload for `--archive` and `--unarchive`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveReport {
    pub status: String,
    pub exit_code: u8,
    pub action: ArchiveAction,
    pub issue_id: String,
    pub changed: bool,
    pub archived_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry: Option<ArchivedFinding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Internal representation of an anchor read from HKLM or a sandbox hive.
struct AnchorData {
    id: String,
    timestamp: String,
    description: String,
    key_path: String,
    file_path: String,
    sha256: String,
    untrusted_reason: Option<String>,
}

enum AnchorLookupError {
    NotFound,
    Unreadable(String),
}

enum AnchorReadFailure {
    Unreadable(String),
}

/// Validate a CLI backup ID as a single safe `.reg` filename without path
/// traversal, drive prefixes, separators, ADS colons, or control characters.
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
    if !Path::new(id)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("reg"))
    {
        return Err("Backup ID must refer to a .reg backup file.".to_string());
    }
    Ok(id)
}

/// Validate a CLI finding/issue ID for `--archive` and `--unarchive`.
pub fn validate_issue_id(id: &str) -> Result<&str, String> {
    if id.is_empty() || id.trim() != id {
        return Err("Issue ID must not be empty or have leading/trailing whitespace.".to_string());
    }
    if id.len() > MAX_ISSUE_ID_LEN {
        return Err(format!(
            "Issue ID exceeds maximum length of {MAX_ISSUE_ID_LEN} characters."
        ));
    }
    if matches!(id, "." | "..") {
        return Err("Issue ID must not be a relative path component.".to_string());
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(
            "Issue ID may contain only ASCII letters, digits, '_', '-', and '.'.".to_string(),
        );
    }
    Ok(id)
}

/// List anchored `.reg` backups with SHA-256 verification status and available
/// Windows VSS restore points using the real machine environment.
pub async fn run_backups(opts: SafetyOutputOptions) -> SafetyCliOutcome {
    let env = SafetyCliEnv::real();
    run_backups_with(opts, &env).await
}

/// Testable implementation of `--backups`.
pub async fn run_backups_with(opts: SafetyOutputOptions, env: &SafetyCliEnv) -> SafetyCliOutcome {
    let backup_dir = env.backup_manager.backup_dir();
    let (backups, backups_error, code) = match read_all_anchors(backup_dir) {
        Ok(mut anchors) => {
            anchors.sort_by(|a, b| (&a.timestamp, &a.id).cmp(&(&b.timestamp, &b.id)));
            let items = anchors
                .into_iter()
                .map(|anchor| inspect_anchor(backup_dir, anchor))
                .collect();
            (items, None, exit_code::OK)
        }
        Err(AnchorReadFailure::Unreadable(err)) => {
            (Vec::new(), Some(err), exit_code::INTERNAL_ERROR)
        }
    };

    let (restore_points_queried, restore_points, restore_points_error) =
        if let Some(ref query_fn) = env.list_restore_points {
            match query_fn().await {
                Ok(points) => (
                    true,
                    points.iter().map(RestorePointEntry::from).collect(),
                    None,
                ),
                Err(err) => (true, Vec::new(), Some(err)),
            }
        } else if env.restore_points.is_live() {
            match query_restore_points_with(&*env.runner).await {
                Ok(points) => (
                    true,
                    points.iter().map(RestorePointEntry::from).collect(),
                    None,
                ),
                Err(err) => (true, Vec::new(), Some(err)),
            }
        } else {
            (false, Vec::new(), None)
        };

    let mut report = BackupListReport {
        status: if code == exit_code::OK {
            "ok".to_string()
        } else {
            "error".to_string()
        },
        exit_code: code,
        backup_dir: backup_dir.to_string_lossy().into_owned(),
        backups,
        backups_error,
        restore_points_queried,
        restore_points,
        restore_points_error,
    };

    if opts.redact {
        redact_backup_list(&mut report, &env.identity);
    }

    if opts.json {
        SafetyCliOutcome {
            exit_code: report.exit_code,
            output: to_pretty_json(&report),
            stderr: None,
        }
    } else if report.exit_code == exit_code::OK {
        SafetyCliOutcome {
            exit_code: report.exit_code,
            output: format_backup_list_text(&report),
            stderr: None,
        }
    } else {
        SafetyCliOutcome {
            exit_code: report.exit_code,
            output: format_backup_list_text(&report),
            stderr: report.backups_error.clone(),
        }
    }
}

/// Preview (`dry_run = true`) or execute a verified HKLM-anchored `.reg`
/// rollback using the real machine environment.
pub async fn run_rollback(
    backup_id: &str,
    dry_run: bool,
    opts: SafetyOutputOptions,
) -> SafetyCliOutcome {
    let env = SafetyCliEnv::real();
    run_rollback_with(backup_id, dry_run, opts, &env).await
}

/// Testable implementation of `--rollback <backup_id>` and
/// `--dry-run --rollback <backup_id>`.
///
/// Actual imports always delegate to [`RegBackupManager::restore_key_with`] so
/// WinMedic's strict anchor lookup, ACL verification, handle pinning, SHA-256
/// digest check, and registry-key scoping are never bypassed or weakened.
pub async fn run_rollback_with(
    backup_id: &str,
    dry_run: bool,
    opts: SafetyOutputOptions,
    env: &SafetyCliEnv,
) -> SafetyCliOutcome {
    if let Err(reason) = validate_backup_id(backup_id) {
        let report = RollbackReport {
            status: "error".to_string(),
            exit_code: exit_code::USAGE,
            dry_run,
            backup_id: backup_id.to_string(),
            would_import: false,
            imported: false,
            timestamp: None,
            description: None,
            key_path: None,
            file_path: None,
            expected_sha256: None,
            actual_sha256: None,
            integrity_status: None,
            error_code: Some("invalid_backup_id".to_string()),
            message: Some(reason),
        };
        return finish_rollback(report, opts, &env.identity);
    }

    let backup_dir = env.backup_manager.backup_dir();
    let anchor = match read_single_anchor(backup_dir, backup_id) {
        Ok(anchor) => anchor,
        Err(AnchorLookupError::NotFound) => {
            let candidate = backup_dir.join(backup_id);
            let stray_exists = candidate.symlink_metadata().is_ok();
            let (code, error_code, msg) = if stray_exists {
                (
                    exit_code::FIX_FAILED,
                    "missing_anchor",
                    format!("{backup_id} has no trusted backup anchor and cannot be imported."),
                )
            } else {
                (
                    exit_code::USAGE,
                    "backup_not_found",
                    format!("No anchored registry backup found with ID '{backup_id}'."),
                )
            };
            if !dry_run {
                env.audit_logger
                    .log("RESTORE", "reg_backup", "Registry rollback", "FAILED", &msg);
            }
            let report = RollbackReport {
                status: "error".to_string(),
                exit_code: code,
                dry_run,
                backup_id: backup_id.to_string(),
                would_import: false,
                imported: false,
                timestamp: None,
                description: None,
                key_path: None,
                file_path: None,
                expected_sha256: None,
                actual_sha256: None,
                integrity_status: None,
                error_code: Some(error_code.to_string()),
                message: Some(msg),
            };
            return finish_rollback(report, opts, &env.identity);
        }
        Err(AnchorLookupError::Unreadable(err)) => {
            if !dry_run {
                env.audit_logger
                    .log("RESTORE", "reg_backup", "Registry rollback", "FAILED", &err);
            }
            let report = RollbackReport {
                status: "error".to_string(),
                exit_code: exit_code::INTERNAL_ERROR,
                dry_run,
                backup_id: backup_id.to_string(),
                would_import: false,
                imported: false,
                timestamp: None,
                description: None,
                key_path: None,
                file_path: None,
                expected_sha256: None,
                actual_sha256: None,
                integrity_status: Some(BackupIntegrityStatus::Unreadable),
                error_code: Some("anchors_unreadable".to_string()),
                message: Some(err),
            };
            return finish_rollback(report, opts, &env.identity);
        }
    };

    let untrusted = anchor.untrusted_reason.is_some();
    let inspection = inspect_anchor(backup_dir, anchor);

    if inspection.integrity_status != BackupIntegrityStatus::Verified {
        let error_code = if untrusted {
            "untrusted_anchor"
        } else {
            match inspection.integrity_status {
                BackupIntegrityStatus::Sha256Mismatch => "integrity_mismatch",
                BackupIntegrityStatus::FileMissing => "backup_file_missing",
                BackupIntegrityStatus::ContentInvalid => "content_check_failed",
                BackupIntegrityStatus::Unreadable => "unsafe_path",
                BackupIntegrityStatus::Verified => unreachable!(),
            }
        };
        let msg = inspection
            .error
            .clone()
            .unwrap_or_else(|| format!("Backup '{backup_id}' failed verification."));
        if !dry_run {
            env.audit_logger
                .log("RESTORE", "reg_backup", "Registry rollback", "FAILED", &msg);
        }
        let report = RollbackReport {
            status: "error".to_string(),
            exit_code: exit_code::FIX_FAILED,
            dry_run,
            backup_id: inspection.id,
            would_import: false,
            imported: false,
            timestamp: Some(inspection.timestamp),
            description: Some(inspection.description),
            key_path: Some(inspection.key_path),
            file_path: Some(inspection.file_path),
            expected_sha256: Some(inspection.expected_sha256),
            actual_sha256: inspection.actual_sha256,
            integrity_status: Some(inspection.integrity_status),
            error_code: Some(error_code.to_string()),
            message: Some(msg),
        };
        return finish_rollback(report, opts, &env.identity);
    }

    if dry_run {
        let report = RollbackReport {
            status: "ok".to_string(),
            exit_code: exit_code::OK,
            dry_run: true,
            backup_id: inspection.id,
            would_import: true,
            imported: false,
            timestamp: Some(inspection.timestamp),
            description: Some(inspection.description),
            key_path: Some(inspection.key_path.clone()),
            file_path: Some(inspection.file_path),
            expected_sha256: Some(inspection.expected_sha256),
            actual_sha256: inspection.actual_sha256,
            integrity_status: Some(BackupIntegrityStatus::Verified),
            error_code: None,
            message: Some(format!(
                "Dry run: backup verified and ready to import for {}.",
                inspection.key_path
            )),
        };
        return finish_rollback(report, opts, &env.identity);
    }

    // Re-enter `RegBackupManager::restore_key_with` so the actual `reg import`
    // performs its own TOCTOU-free handle-pinned verification from scratch.
    let target_path = backup_dir
        .join(&inspection.id)
        .to_string_lossy()
        .into_owned();
    let restore_result = env
        .backup_manager
        .restore_key_with(&*env.runner, &target_path)
        .await;

    match restore_result {
        Ok(msg) => {
            env.audit_logger.log(
                "RESTORE",
                "reg_backup",
                "Registry rollback",
                "SUCCESS",
                &msg,
            );
            let report = RollbackReport {
                status: "ok".to_string(),
                exit_code: exit_code::OK,
                dry_run: false,
                backup_id: inspection.id,
                would_import: true,
                imported: true,
                timestamp: Some(inspection.timestamp),
                description: Some(inspection.description),
                key_path: Some(inspection.key_path),
                file_path: Some(inspection.file_path),
                expected_sha256: Some(inspection.expected_sha256),
                actual_sha256: inspection.actual_sha256,
                integrity_status: Some(BackupIntegrityStatus::Verified),
                error_code: None,
                message: Some(msg),
            };
            finish_rollback(report, opts, &env.identity)
        }
        Err(err) => {
            env.audit_logger
                .log("RESTORE", "reg_backup", "Registry rollback", "FAILED", &err);
            let report = RollbackReport {
                status: "error".to_string(),
                exit_code: exit_code::FIX_FAILED,
                dry_run: false,
                backup_id: inspection.id,
                would_import: false,
                imported: false,
                timestamp: Some(inspection.timestamp),
                description: Some(inspection.description),
                key_path: Some(inspection.key_path),
                file_path: Some(inspection.file_path),
                expected_sha256: Some(inspection.expected_sha256),
                actual_sha256: inspection.actual_sha256,
                integrity_status: Some(BackupIntegrityStatus::Unreadable),
                error_code: Some("import_failed".to_string()),
                message: Some(err),
            };
            finish_rollback(report, opts, &env.identity)
        }
    }
}

/// Persist `issue_id` in `archived_findings` inside the real `config.json`.
pub fn run_archive(issue_id: &str, opts: SafetyOutputOptions) -> SafetyCliOutcome {
    let env = SafetyCliEnv::real();
    run_archive_with(issue_id, opts, &env)
}

/// Testable implementation of `--archive <issue_id>`.
pub fn run_archive_with(
    issue_id: &str,
    opts: SafetyOutputOptions,
    env: &SafetyCliEnv,
) -> SafetyCliOutcome {
    if let Err(reason) = validate_issue_id(issue_id) {
        let report = ArchiveReport {
            status: "error".to_string(),
            exit_code: exit_code::USAGE,
            action: ArchiveAction::Archive,
            issue_id: issue_id.to_string(),
            changed: false,
            archived_count: 0,
            entry: None,
            error_code: Some("invalid_issue_id".to_string()),
            message: Some(reason),
        };
        return finish_archive(report, opts, &env.identity);
    }

    let (mut config, status) = AppConfig::read_from(&env.config_path);
    if status.is_corrupt() {
        let msg = status
            .warning()
            .unwrap_or_else(|| "Configuration file could not be read.".to_string());
        let report = ArchiveReport {
            status: "error".to_string(),
            exit_code: exit_code::INTERNAL_ERROR,
            action: ArchiveAction::Archive,
            issue_id: issue_id.to_string(),
            changed: false,
            archived_count: 0,
            entry: None,
            error_code: Some("config_corrupt".to_string()),
            message: Some(msg),
        };
        return finish_archive(report, opts, &env.identity);
    }

    if let Some(existing) = config
        .archived_findings
        .iter()
        .find(|entry| entry.id == issue_id)
        .cloned()
    {
        let report = ArchiveReport {
            status: "ok".to_string(),
            exit_code: exit_code::OK,
            action: ArchiveAction::Archive,
            issue_id: issue_id.to_string(),
            changed: false,
            archived_count: config.archived_findings.len(),
            entry: Some(existing),
            error_code: None,
            message: Some(format!("Finding '{issue_id}' is already archived.")),
        };
        return finish_archive(report, opts, &env.identity);
    }

    let title = lookup_issue_title(env.scan_state_path.as_deref(), issue_id)
        .unwrap_or_else(|| issue_id.to_string());
    let entry = ArchivedFinding {
        id: issue_id.to_string(),
        title,
        archived_at: Local::now().format("%Y-%m-%d").to_string(),
    };
    config.archived_findings.push(entry.clone());

    if let Err(err) = config.save_to(&env.config_path) {
        let report = ArchiveReport {
            status: "error".to_string(),
            exit_code: exit_code::INTERNAL_ERROR,
            action: ArchiveAction::Archive,
            issue_id: issue_id.to_string(),
            changed: false,
            archived_count: config.archived_findings.len().saturating_sub(1),
            entry: None,
            error_code: Some("config_save_failed".to_string()),
            message: Some(format!("Could not save config.json: {err}")),
        };
        return finish_archive(report, opts, &env.identity);
    }

    let report = ArchiveReport {
        status: "ok".to_string(),
        exit_code: exit_code::OK,
        action: ArchiveAction::Archive,
        issue_id: issue_id.to_string(),
        changed: true,
        archived_count: config.archived_findings.len(),
        entry: Some(entry),
        error_code: None,
        message: Some(format!("Archived finding '{issue_id}'.")),
    };
    finish_archive(report, opts, &env.identity)
}

/// Remove `issue_id` from `archived_findings` inside the real `config.json`.
pub fn run_unarchive(issue_id: &str, opts: SafetyOutputOptions) -> SafetyCliOutcome {
    let env = SafetyCliEnv::real();
    run_unarchive_with(issue_id, opts, &env)
}

/// Testable implementation of `--unarchive <issue_id>`.
pub fn run_unarchive_with(
    issue_id: &str,
    opts: SafetyOutputOptions,
    env: &SafetyCliEnv,
) -> SafetyCliOutcome {
    if let Err(reason) = validate_issue_id(issue_id) {
        let report = ArchiveReport {
            status: "error".to_string(),
            exit_code: exit_code::USAGE,
            action: ArchiveAction::Unarchive,
            issue_id: issue_id.to_string(),
            changed: false,
            archived_count: 0,
            entry: None,
            error_code: Some("invalid_issue_id".to_string()),
            message: Some(reason),
        };
        return finish_archive(report, opts, &env.identity);
    }

    let (mut config, status) = AppConfig::read_from(&env.config_path);
    if status.is_corrupt() {
        let msg = status
            .warning()
            .unwrap_or_else(|| "Configuration file could not be read.".to_string());
        let report = ArchiveReport {
            status: "error".to_string(),
            exit_code: exit_code::INTERNAL_ERROR,
            action: ArchiveAction::Unarchive,
            issue_id: issue_id.to_string(),
            changed: false,
            archived_count: 0,
            entry: None,
            error_code: Some("config_corrupt".to_string()),
            message: Some(msg),
        };
        return finish_archive(report, opts, &env.identity);
    }

    let removed = config
        .archived_findings
        .iter()
        .find(|entry| entry.id == issue_id)
        .cloned();
    let Some(removed_entry) = removed else {
        let report = ArchiveReport {
            status: "ok".to_string(),
            exit_code: exit_code::OK,
            action: ArchiveAction::Unarchive,
            issue_id: issue_id.to_string(),
            changed: false,
            archived_count: config.archived_findings.len(),
            entry: None,
            error_code: None,
            message: Some(format!("Finding '{issue_id}' is not archived.")),
        };
        return finish_archive(report, opts, &env.identity);
    };

    config
        .archived_findings
        .retain(|entry| entry.id != issue_id);
    if let Err(err) = config.save_to(&env.config_path) {
        let report = ArchiveReport {
            status: "error".to_string(),
            exit_code: exit_code::INTERNAL_ERROR,
            action: ArchiveAction::Unarchive,
            issue_id: issue_id.to_string(),
            changed: false,
            archived_count: config.archived_findings.len() + 1,
            entry: None,
            error_code: Some("config_save_failed".to_string()),
            message: Some(format!("Could not save config.json: {err}")),
        };
        return finish_archive(report, opts, &env.identity);
    }

    let report = ArchiveReport {
        status: "ok".to_string(),
        exit_code: exit_code::OK,
        action: ArchiveAction::Unarchive,
        issue_id: issue_id.to_string(),
        changed: true,
        archived_count: config.archived_findings.len(),
        entry: Some(removed_entry),
        error_code: None,
        message: Some(format!("Unarchived finding '{issue_id}'.")),
    };
    finish_archive(report, opts, &env.identity)
}

// ------------------------------------------------------- anchor & integrity

fn is_real_backup_dir(backup_dir: &Path) -> bool {
    backup_dir == reg_backup::default_backup_dir()
}

fn open_anchors_key(backup_dir: &Path) -> Result<Option<(RegKey, bool)>, String> {
    let is_real = is_real_backup_dir(backup_dir);
    if is_real {
        // Match `RegBackupManager::open_anchors`: tests never touch real HKLM.
        if cfg!(test) {
            return Ok(None);
        }
        let root = match RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(MACHINE_KEY) {
            Ok(key) => key,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!(r"HKLM\{MACHINE_KEY} could not be read ({e})")),
        };
        return match root.open_subkey(ANCHORS_SUBKEY) {
            Ok(key) => Ok(Some((key, true))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!(
                r"HKLM\{MACHINE_KEY}\{ANCHORS_SUBKEY} could not be read ({e})"
            )),
        };
    }

    // Never follow links/junctions when locating a sandbox hive.
    match backup_dir.symlink_metadata() {
        Ok(meta) => {
            if fs_stats::is_reparse_meta(&meta) {
                return Err(format!(
                    "Backup folder {} is a link or junction.",
                    backup_dir.display()
                ));
            }
            if !meta.is_dir() {
                return Err(format!(
                    "Backup folder {} is not a directory.",
                    backup_dir.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(format!(
                "Backup folder {} could not be inspected ({e}).",
                backup_dir.display()
            ));
        }
    }

    let (_pinned_dir, canonical_dir) =
        fs_stats::open_pinned_dir(backup_dir, false).map_err(|e| {
            format!(
                "Backup folder {} cannot be opened ({e}).",
                backup_dir.display()
            )
        })?;
    let hive = canonical_dir.join(SANDBOX_HIVE_FILE);
    match hive.symlink_metadata() {
        Ok(meta) => {
            if fs_stats::is_reparse_meta(&meta) {
                return Err(format!(
                    "Backup anchor hive {} is a link or junction.",
                    hive.display()
                ));
            }
            if !meta.is_file() {
                return Err(format!(
                    "Backup anchor hive {} is not a regular file.",
                    hive.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(format!(
                "Backup anchor hive {} could not be inspected ({e}).",
                hive.display()
            ));
        }
    }

    let root = RegKey::load_app_key(&hive, false).map_err(|e| {
        format!(
            "Backup anchor hive {} could not be loaded ({e}).",
            hive.display()
        )
    })?;
    match root.open_subkey(ANCHORS_SUBKEY) {
        Ok(key) => Ok(Some((key, false))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!(
            r"{}\{ANCHORS_SUBKEY} could not be read ({e}).",
            hive.display()
        )),
    }
}

fn check_anchor_acl(key: &RegKey, check_acl: bool) -> Option<String> {
    if !check_acl {
        return None;
    }
    match acl::who_else_can_change_key(key) {
        Ok(None) => None,
        Ok(Some(who)) => Some(format!(
            r"{who} can change its anchor in HKLM\{MACHINE_KEY}\{ANCHORS_SUBKEY}"
        )),
        Err(e) => Some(format!(
            r"The permissions of its anchor in HKLM\{MACHINE_KEY}\{ANCHORS_SUBKEY} could not be read ({e})"
        )),
    }
}

fn read_anchor_data(
    key: &RegKey,
    id: &str,
    backup_dir: &Path,
    check_acl: bool,
) -> Result<AnchorData, String> {
    let untrusted_reason = check_anchor_acl(key, check_acl);
    Ok(AnchorData {
        id: id.to_string(),
        sha256: key
            .get_value("Sha256")
            .map_err(|e| format!("Anchor '{id}' is missing Sha256 ({e})."))?,
        timestamp: key
            .get_value("Time")
            .map_err(|e| format!("Anchor '{id}' is missing Time ({e})."))?,
        description: key
            .get_value("Description")
            .map_err(|e| format!("Anchor '{id}' is missing Description ({e})."))?,
        key_path: key
            .get_value("Key")
            .map_err(|e| format!("Anchor '{id}' is missing Key ({e})."))?,
        file_path: backup_dir.join(id).to_string_lossy().into_owned(),
        untrusted_reason,
    })
}

fn read_all_anchors(backup_dir: &Path) -> Result<Vec<AnchorData>, AnchorReadFailure> {
    let Some((anchors, check_acl)) =
        open_anchors_key(backup_dir).map_err(AnchorReadFailure::Unreadable)?
    else {
        return Ok(Vec::new());
    };
    let mut records = Vec::new();
    for id in anchors.enum_keys().flatten() {
        let Ok(key) = anchors.open_subkey(&id) else {
            continue;
        };
        if let Ok(record) = read_anchor_data(&key, &id, backup_dir, check_acl) {
            records.push(record);
        }
    }
    Ok(records)
}

fn read_single_anchor(backup_dir: &Path, id: &str) -> Result<AnchorData, AnchorLookupError> {
    let Some((anchors, check_acl)) =
        open_anchors_key(backup_dir).map_err(AnchorLookupError::Unreadable)?
    else {
        return Err(AnchorLookupError::NotFound);
    };
    let key = anchors.open_subkey(id).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => AnchorLookupError::NotFound,
        _ => AnchorLookupError::Unreadable(format!("Anchor '{id}' could not be read ({e}).")),
    })?;
    read_anchor_data(&key, id, backup_dir, check_acl).map_err(AnchorLookupError::Unreadable)
}

fn inspect_anchor(backup_dir: &Path, anchor: AnchorData) -> BackupInspection {
    if let Some(reason) = anchor.untrusted_reason {
        return BackupInspection {
            id: anchor.id,
            timestamp: anchor.timestamp,
            description: anchor.description,
            key_path: anchor.key_path,
            file_path: anchor.file_path,
            expected_sha256: anchor.sha256,
            actual_sha256: None,
            integrity_status: BackupIntegrityStatus::Unreadable,
            error: Some(reason),
        };
    }

    let check_file_acl = is_real_backup_dir(backup_dir) && !cfg!(test);
    let read_res = read_backup_bytes_pinned(backup_dir, &anchor.id, check_file_acl);
    match read_res {
        Ok(bytes) => {
            let actual = sha256_hex(&bytes);
            if actual != anchor.sha256 {
                BackupInspection {
                    id: anchor.id,
                    timestamp: anchor.timestamp,
                    description: anchor.description,
                    key_path: anchor.key_path,
                    file_path: anchor.file_path,
                    expected_sha256: anchor.sha256,
                    actual_sha256: Some(actual),
                    integrity_status: BackupIntegrityStatus::Sha256Mismatch,
                    error: Some(
                        "Backup file content does not match the anchored SHA-256 digest."
                            .to_string(),
                    ),
                }
            } else if let Err(why) = check_reg_contents(&bytes, &anchor.key_path) {
                BackupInspection {
                    id: anchor.id,
                    timestamp: anchor.timestamp,
                    description: anchor.description,
                    key_path: anchor.key_path,
                    file_path: anchor.file_path,
                    expected_sha256: anchor.sha256,
                    actual_sha256: Some(actual),
                    integrity_status: BackupIntegrityStatus::ContentInvalid,
                    error: Some(format!("Backup content validation failed: {why}.")),
                }
            } else {
                BackupInspection {
                    id: anchor.id,
                    timestamp: anchor.timestamp,
                    description: anchor.description,
                    key_path: anchor.key_path,
                    file_path: anchor.file_path,
                    expected_sha256: anchor.sha256,
                    actual_sha256: Some(actual),
                    integrity_status: BackupIntegrityStatus::Verified,
                    error: None,
                }
            }
        }
        Err((status, reason)) => BackupInspection {
            id: anchor.id,
            timestamp: anchor.timestamp,
            description: anchor.description,
            key_path: anchor.key_path,
            file_path: anchor.file_path,
            expected_sha256: anchor.sha256,
            actual_sha256: None,
            integrity_status: status,
            error: Some(reason),
        },
    }
}

fn read_backup_bytes_pinned(
    backup_dir: &Path,
    id: &str,
    check_file_acl: bool,
) -> Result<Vec<u8>, (BackupIntegrityStatus, String)> {
    if let Err(why) = validate_backup_id(id) {
        return Err((BackupIntegrityStatus::Unreadable, why));
    }

    let (_pinned_dir, canonical_dir) =
        fs_stats::open_pinned_dir(backup_dir, false).map_err(|e| {
            let status = if e.kind() == std::io::ErrorKind::NotFound {
                BackupIntegrityStatus::FileMissing
            } else {
                BackupIntegrityStatus::Unreadable
            };
            (
                status,
                format!(
                    "Backup folder {} could not be opened ({e}).",
                    backup_dir.display()
                ),
            )
        })?;

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
        opts.share_mode(FILE_SHARE_READ);
    }

    let file = fs_stats::open_verified_file(&canonical_dir, OsStr::new(id), &mut opts, 0).map_err(
        |e| {
            let status = if e.kind() == std::io::ErrorKind::NotFound {
                BackupIntegrityStatus::FileMissing
            } else {
                BackupIntegrityStatus::Unreadable
            };
            (
                status,
                format!("Backup file '{id}' could not be opened ({e})."),
            )
        },
    )?;

    if check_file_acl
        && let Some(who) = acl::who_else_can_change_file(&file, Part::File).map_err(|e| {
            (
                BackupIntegrityStatus::Unreadable,
                format!("The permissions of backup file '{id}' could not be read ({e})."),
            )
        })?
    {
        return Err((
            BackupIntegrityStatus::Unreadable,
            format!("{who} can change backup file '{id}'."),
        ));
    }

    let mut bytes = Vec::new();
    file.take(MAX_REG_BACKUP_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| {
            (
                BackupIntegrityStatus::Unreadable,
                format!("Backup file '{id}' could not be read ({e})."),
            )
        })?;
    if bytes.len() as u64 > MAX_REG_BACKUP_BYTES {
        return Err((
            BackupIntegrityStatus::Unreadable,
            format!("Backup file '{id}' exceeds {MAX_REG_BACKUP_BYTES} bytes."),
        ));
    }
    Ok(bytes)
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Mirror `safety::reg_backup::check_contents` so `--backups` and
/// `--dry-run --rollback` match what `restore_key_with` will accept.
fn check_reg_contents(bytes: &[u8], key_path: &str) -> Result<(), String> {
    let text = reg_export_text(bytes).ok_or("it is not the UTF-16 text `reg export` writes")?;
    if text.contains('\0') {
        return Err("it contains a NUL character".to_string());
    }
    let key = normalize_key_name(key_path);
    if !key.contains('\\') {
        return Err(format!("its record names a whole root key, {key_path}"));
    }
    let below = format!("{key}\\");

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
        let named = normalize_key_name(name);
        if named != key && !named.starts_with(&below) {
            return Err(format!(
                "it writes to {name}, which is neither {key_path} nor a key below it"
            ));
        }
        in_key = true;
    }
    Ok(())
}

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

fn normalize_key_name(path: &str) -> String {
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

async fn query_restore_points_with(
    runner: &dyn CommandRunner,
) -> Result<Vec<RestorePoint>, String> {
    let out = runner
        .run_powershell(restore_point::LIST_SCRIPT, Duration::from_secs(30))
        .await?;
    if !out.success {
        let detail = [out.stderr.trim(), out.stdout.trim()]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        return Err(if detail.is_empty() {
            format!(
                "Failed to list restore points (exit code {:?})",
                out.exit_code
            )
        } else {
            format!(
                "Failed to list restore points (exit code {:?}): {detail}",
                out.exit_code
            )
        });
    }
    Ok(restore_point::parse_restore_points(&out.stdout))
}

fn lookup_issue_title(scan_state_path: Option<&Path>, issue_id: &str) -> Option<String> {
    let state = ScanState::load_from(scan_state_path?)?;
    state
        .issues
        .iter()
        .chain(&state.archived_issues)
        .find(|issue| issue.id == issue_id)
        .map(|issue| issue.title.clone())
}

// -------------------------------------------------- redaction & formatting

fn redact_opt(value: &mut Option<String>, identity: &Identity) {
    if let Some(text) = value.as_mut() {
        *text = identity.scrub_for_sharing(text);
    }
}

fn redact_backup_list(report: &mut BackupListReport, identity: &Identity) {
    report.backup_dir = identity.scrub_for_sharing(&report.backup_dir);
    redact_opt(&mut report.backups_error, identity);
    for backup in &mut report.backups {
        backup.description = identity.scrub_for_sharing(&backup.description);
        backup.key_path = identity.scrub_for_sharing(&backup.key_path);
        backup.file_path = identity.scrub_for_sharing(&backup.file_path);
        redact_opt(&mut backup.error, identity);
    }
    for point in &mut report.restore_points {
        point.description = identity.scrub_for_sharing(&point.description);
    }
    redact_opt(&mut report.restore_points_error, identity);
}

fn redact_rollback(report: &mut RollbackReport, identity: &Identity) {
    if report.error_code.as_deref() == Some("invalid_backup_id") {
        report.backup_id = identity.scrub_for_sharing(&report.backup_id);
    }
    redact_opt(&mut report.description, identity);
    redact_opt(&mut report.key_path, identity);
    redact_opt(&mut report.file_path, identity);
    redact_opt(&mut report.message, identity);
}

fn redact_archive(report: &mut ArchiveReport, identity: &Identity) {
    if report.error_code.as_deref() == Some("invalid_issue_id") {
        report.issue_id = identity.scrub_for_sharing(&report.issue_id);
    }
    if let Some(entry) = report.entry.as_mut() {
        entry.title = identity.scrub_for_sharing(&entry.title);
    }
    redact_opt(&mut report.message, identity);
}

fn to_pretty_json<T: Serialize>(value: &T) -> String {
    serde_json::to_string_pretty(value).unwrap_or_else(|_| "{}".to_string())
}

fn finish_rollback(
    mut report: RollbackReport,
    opts: SafetyOutputOptions,
    identity: &Identity,
) -> SafetyCliOutcome {
    if opts.redact {
        redact_rollback(&mut report, identity);
    }
    if opts.json {
        SafetyCliOutcome {
            exit_code: report.exit_code,
            output: to_pretty_json(&report),
            stderr: None,
        }
    } else if report.exit_code == exit_code::OK {
        SafetyCliOutcome {
            exit_code: report.exit_code,
            output: format_rollback_text(&report),
            stderr: None,
        }
    } else {
        SafetyCliOutcome {
            exit_code: report.exit_code,
            output: String::new(),
            stderr: Some(format_rollback_text(&report)),
        }
    }
}

fn finish_archive(
    mut report: ArchiveReport,
    opts: SafetyOutputOptions,
    identity: &Identity,
) -> SafetyCliOutcome {
    if opts.redact {
        redact_archive(&mut report, identity);
    }
    if opts.json {
        SafetyCliOutcome {
            exit_code: report.exit_code,
            output: to_pretty_json(&report),
            stderr: None,
        }
    } else if report.exit_code == exit_code::OK {
        SafetyCliOutcome {
            exit_code: report.exit_code,
            output: report.message.unwrap_or_default(),
            stderr: None,
        }
    } else {
        SafetyCliOutcome {
            exit_code: report.exit_code,
            output: String::new(),
            stderr: report.message,
        }
    }
}

fn format_backup_list_text(report: &BackupListReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Registry backups ({}):", report.backup_dir);
    if let Some(ref err) = report.backups_error {
        let _ = writeln!(out, "  [X] {err}");
    } else if report.backups.is_empty() {
        let _ = writeln!(out, "  (none)");
    } else {
        for backup in &report.backups {
            let _ = writeln!(
                out,
                "  - {} | {} | {} | {}",
                backup.id,
                backup.timestamp,
                backup.key_path,
                backup.integrity_status.as_label()
            );
            if let Some(ref err) = backup.error {
                let _ = writeln!(out, "    error: {err}");
            }
        }
    }

    let _ = writeln!(out, "\nWindows restore points (VSS):");
    if let Some(ref err) = report.restore_points_error {
        let _ = writeln!(out, "  [!] {err}");
    } else if !report.restore_points_queried {
        let _ = writeln!(out, "  (not queried)");
    } else if report.restore_points.is_empty() {
        let _ = writeln!(out, "  (none)");
    } else {
        for point in &report.restore_points {
            let _ = writeln!(
                out,
                "  - {} | {} | {}",
                point.sequence, point.description, point.created
            );
        }
    }
    out.trim_end().to_string()
}

fn format_rollback_text(report: &RollbackReport) -> String {
    let mut out = String::new();
    let tag = if report.exit_code == exit_code::OK {
        if report.dry_run { "[DRY-RUN]" } else { "[OK]" }
    } else {
        "[X]"
    };
    let _ = writeln!(out, "{tag} Rollback {}", report.backup_id);
    if let Some(ref key) = report.key_path {
        let _ = writeln!(out, "  key: {key}");
    }
    if let Some(ref ts) = report.timestamp {
        let _ = writeln!(out, "  timestamp: {ts}");
    }
    if let Some(status) = report.integrity_status {
        let _ = writeln!(out, "  integrity: {}", status.as_label());
    }
    if let Some(ref expected) = report.expected_sha256 {
        let _ = writeln!(out, "  expected_sha256: {expected}");
    }
    if let Some(ref actual) = report.actual_sha256 {
        let _ = writeln!(out, "  actual_sha256: {actual}");
    }
    if let Some(ref code) = report.error_code {
        let _ = writeln!(out, "  error_code: {code}");
    }
    if let Some(ref msg) = report.message {
        let _ = writeln!(out, "  {msg}");
    }
    out.trim_end().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::issue::{Issue, RiskScore, Severity};
    use crate::utils::cmd::{CmdOutput, MockCommandRunner};
    use crate::utils::test_tmp::TempDir;

    const POWER_EXPORT: &[u8] =
        include_bytes!("../tests/fixtures/files/reg_export_session_manager_power.bin");
    const POWER_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power";
    const CAPTURED_POINTS: &str =
        include_str!("../tests/fixtures/console/powershell_restore_points.txt");

    fn test_identity() -> Identity {
        Identity {
            profile: r"C:\Users\AliceDev".to_string(),
            user: "AliceDev".to_string(),
            computer: "WORKSTATION-99".to_string(),
            domain: "CORPAD".to_string(),
        }
    }

    fn export_runner(bytes: &[u8]) -> MockCommandRunner {
        let runner = MockCommandRunner::new();
        runner.add_written_file("reg.exe export", 2, bytes);
        runner.add_response("reg.exe export", CmdOutput::ok(""));
        runner.add_response("reg.exe import", CmdOutput::ok(""));
        runner
    }

    fn sandbox_env(
        backup_dir: PathBuf,
        config_path: PathBuf,
        scan_state_path: Option<PathBuf>,
        runner: Arc<MockCommandRunner>,
        audit_logger: AuditLogger,
    ) -> SafetyCliEnv {
        SafetyCliEnv {
            backup_manager: RegBackupManager::with_dir(backup_dir),
            restore_points: RestorePointService::inert(),
            list_restore_points: None,
            runner,
            audit_logger,
            config_path,
            scan_state_path,
            identity: test_identity(),
        }
    }

    fn import_count(runner: &MockCommandRunner) -> usize {
        runner
            .executed()
            .iter()
            .filter(|cmd| cmd.starts_with("reg.exe import"))
            .count()
    }

    fn utf16_export_replace(bytes: &[u8], from: &str, to: &str) -> Vec<u8> {
        let text = reg_export_text(bytes).unwrap().replace(from, to);
        let mut out = vec![0xFF, 0xFE];
        out.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
        out
    }

    fn create_issue(id: &str, title: &str) -> Issue {
        Issue::new(
            id,
            "network",
            title,
            "Network",
            Severity::Warning,
            RiskScore::Low,
            "",
            "",
            "",
            Vec::new(),
        )
    }

    #[test]
    fn validate_backup_and_issue_ids_table() {
        let long_backup = format!("{}.reg", "a".repeat(MAX_BACKUP_ID_LEN));
        let backup_cases = [
            ("valid", "reg_20261219_120000_key.reg", true),
            ("valid_upper_ext", "reg_1.REG", true),
            ("empty", "", false),
            ("whitespace", "   ", false),
            ("leading_space", " a.reg", false),
            ("trailing_space", "a.reg ", false),
            ("trailing_dot", "a.reg.", false),
            ("parent_traversal_posix", "../a.reg", false),
            ("parent_traversal_win", r"..\a.reg", false),
            ("subdir_posix", "sub/a.reg", false),
            ("subdir_win", r"sub\a.reg", false),
            ("absolute_drive", r"C:\backups\a.reg", false),
            ("ntfs_ads", "a.reg:stream", false),
            ("dot", ".", false),
            ("dotdot", "..", false),
            ("nul_byte", "a\0.reg", false),
            ("wrong_ext", "a.txt", false),
            ("too_long", long_backup.as_str(), false),
        ];
        for (case, input, expected_ok) in backup_cases {
            assert_eq!(
                validate_backup_id(input).is_ok(),
                expected_ok,
                "backup_id case '{case}' ({input:?})"
            );
        }

        let long_issue = "x".repeat(MAX_ISSUE_ID_LEN + 1);
        let issue_cases = [
            ("valid_simple", "net_dns_failure", true),
            ("valid_mixed", "storage-disk.0_WARN", true),
            ("empty", "", false),
            ("whitespace", "  ", false),
            ("inner_space", "net dns", false),
            ("leading_space", " net_dns", false),
            ("trailing_space", "net_dns ", false),
            ("parent_traversal", "../net", false),
            ("backslash", r"net\dns", false),
            ("colon", "net:dns", false),
            ("semicolon", "net;dns", false),
            ("nul_byte", "net\0dns", false),
            ("dot", ".", false),
            ("dotdot", "..", false),
            ("too_long", long_issue.as_str(), false),
        ];
        for (case, input, expected_ok) in issue_cases {
            assert_eq!(
                validate_issue_id(input).is_ok(),
                expected_ok,
                "issue_id case '{case}' ({input:?})"
            );
        }
    }

    #[tokio::test]
    async fn backups_lists_anchored_backups_with_integrity_and_restore_points() {
        let dir = TempDir::new("cli_safety_backups");
        let backup_dir = dir.join("backups");
        let runner = Arc::new(export_runner(POWER_EXPORT));
        let mgr = RegBackupManager::with_dir(backup_dir.clone());

        let valid = mgr
            .export_key_with(&*runner, POWER_KEY, "valid backup")
            .await
            .unwrap();
        let tampered = mgr
            .export_key_with(&*runner, POWER_KEY, "tampered backup")
            .await
            .unwrap();
        let missing = mgr
            .export_key_with(&*runner, POWER_KEY, "missing backup")
            .await
            .unwrap();

        let modified = utf16_export_replace(
            POWER_EXPORT,
            "\"HiberbootEnabled\"=dword:00000000",
            "\"HiberbootEnabled\"=dword:00000001",
        );
        std::fs::write(&tampered.file_path, modified).unwrap();
        std::fs::remove_file(&missing.file_path).unwrap();

        // Unanchored stray file must never be listed.
        let stray_id = "reg_20261219_000000_stray.reg";
        std::fs::write(backup_dir.join(stray_id), POWER_EXPORT).unwrap();

        let mut env = sandbox_env(
            backup_dir,
            dir.join("config.json"),
            None,
            runner,
            AuditLogger::inert(),
        );
        env.list_restore_points = Some(Box::new(|| {
            Box::pin(async { Ok(restore_point::parse_restore_points(CAPTURED_POINTS)) })
        }));

        let json_out = run_backups_with(
            SafetyOutputOptions {
                json: true,
                redact: false,
            },
            &env,
        )
        .await;
        assert_eq!(json_out.exit_code, exit_code::OK);
        assert_eq!(json_out.stderr, None);

        let report: BackupListReport = serde_json::from_str(&json_out.output).unwrap();
        assert_eq!(report.status, "ok");
        assert_eq!(report.exit_code, exit_code::OK);
        assert_eq!(report.backups.len(), 3);
        assert_eq!(report.backups_error, None);
        assert!(report.restore_points_queried);
        assert_eq!(report.restore_points_error, None);
        assert_eq!(
            report
                .restore_points
                .iter()
                .map(|p| p.sequence)
                .collect::<Vec<_>>(),
            vec![249, 250, 251, 252, 253, 254, 255]
        );

        let status_of = |id: &str| {
            report
                .backups
                .iter()
                .find(|b| b.id == id)
                .map(|b| b.integrity_status)
        };
        assert_eq!(status_of(&valid.id), Some(BackupIntegrityStatus::Verified));
        assert_eq!(
            status_of(&tampered.id),
            Some(BackupIntegrityStatus::Sha256Mismatch)
        );
        assert_eq!(
            status_of(&missing.id),
            Some(BackupIntegrityStatus::FileMissing)
        );
        assert_eq!(status_of(stray_id), None);

        let text_out = run_backups_with(SafetyOutputOptions::default(), &env).await;
        assert_eq!(text_out.exit_code, exit_code::OK);
        assert!(text_out.output.contains(&valid.id));
        assert!(text_out.output.contains(&tampered.id));
        assert!(text_out.output.contains(&missing.id));
        assert!(!text_out.output.contains(stray_id));
    }

    #[tokio::test]
    async fn backups_reports_restore_point_error_and_handles_missing_dir() {
        let dir = TempDir::new("cli_safety_backups_err");
        let missing_dir = dir.join("never_created");
        let runner = Arc::new(MockCommandRunner::new());
        let mut env = sandbox_env(
            missing_dir.clone(),
            dir.join("config.json"),
            None,
            runner,
            AuditLogger::inert(),
        );
        env.list_restore_points = Some(Box::new(|| {
            Box::pin(async { Err("exit code 1".to_string()) })
        }));

        let out = run_backups_with(
            SafetyOutputOptions {
                json: true,
                redact: false,
            },
            &env,
        )
        .await;
        assert_eq!(out.exit_code, exit_code::OK);
        let report: BackupListReport = serde_json::from_str(&out.output).unwrap();
        assert!(report.backups.is_empty());
        assert_eq!(report.backups_error, None);
        assert!(report.restore_points_queried);
        assert!(report.restore_points.is_empty());
        assert!(report.restore_points_error.is_some());
        assert!(!missing_dir.exists());
    }

    #[tokio::test]
    async fn rollback_dry_run_previews_without_importing_or_writing() {
        let dir = TempDir::new("cli_safety_dry_run");
        let backup_dir = dir.join("backups");
        let log_dir = dir.join("logs");
        let runner = Arc::new(export_runner(POWER_EXPORT));
        let mgr = RegBackupManager::with_dir(backup_dir.clone());
        let record = mgr
            .export_key_with(&*runner, POWER_KEY, "before change")
            .await
            .unwrap();
        let before_cmds = runner.executed().len();

        let env = sandbox_env(
            backup_dir,
            dir.join("config.json"),
            None,
            runner.clone(),
            AuditLogger::with_dir_and_size(log_dir.clone(), 1024 * 1024),
        );
        let out = run_rollback_with(
            &record.id,
            true,
            SafetyOutputOptions {
                json: true,
                redact: false,
            },
            &env,
        )
        .await;

        assert_eq!(out.exit_code, exit_code::OK);
        assert_eq!(out.stderr, None);
        let report: RollbackReport = serde_json::from_str(&out.output).unwrap();
        assert_eq!(report.status, "ok");
        assert!(report.dry_run);
        assert!(report.would_import);
        assert!(!report.imported);
        assert_eq!(report.backup_id, record.id);
        assert_eq!(report.key_path.as_deref(), Some(POWER_KEY));
        assert_eq!(report.timestamp.as_deref(), Some(record.timestamp.as_str()));
        assert_eq!(
            report.integrity_status,
            Some(BackupIntegrityStatus::Verified)
        );
        assert_eq!(report.expected_sha256, report.actual_sha256);
        assert_eq!(runner.executed().len(), before_cmds);
        assert_eq!(import_count(&runner), 0);
        assert!(!log_dir.exists());
    }

    #[tokio::test]
    async fn rollback_happy_path_imports_and_logs_audit_entry() {
        let dir = TempDir::new("cli_safety_rollback_ok");
        let backup_dir = dir.join("backups");
        let log_dir = dir.join("logs");
        let runner = Arc::new(export_runner(POWER_EXPORT));
        let mgr = RegBackupManager::with_dir(backup_dir.clone());
        let record = mgr
            .export_key_with(&*runner, POWER_KEY, "before change")
            .await
            .unwrap();
        let audit = AuditLogger::with_dir_and_size(log_dir, 1024 * 1024);

        let env = sandbox_env(
            backup_dir,
            dir.join("config.json"),
            None,
            runner.clone(),
            audit.clone(),
        );
        let out = run_rollback_with(
            &record.id,
            false,
            SafetyOutputOptions {
                json: true,
                redact: false,
            },
            &env,
        )
        .await;

        assert_eq!(out.exit_code, exit_code::OK);
        let report: RollbackReport = serde_json::from_str(&out.output).unwrap();
        assert_eq!(report.status, "ok");
        assert!(!report.dry_run);
        assert!(report.would_import);
        assert!(report.imported);
        assert_eq!(
            report.integrity_status,
            Some(BackupIntegrityStatus::Verified)
        );
        assert_eq!(import_count(&runner), 1);

        let entries = audit.recent_history();
        assert!(
            entries
                .iter()
                .any(|e| e.action_type == "RESTORE" && e.status == "SUCCESS")
        );
    }

    #[tokio::test]
    async fn rollback_rejects_invalid_missing_tampered_wrong_key_and_failed_import() {
        let dir = TempDir::new("cli_safety_rollback_reject");
        let backup_dir = dir.join("backups");
        let log_dir = dir.join("logs");
        let runner = Arc::new(export_runner(POWER_EXPORT));
        let mgr = RegBackupManager::with_dir(backup_dir.clone());

        let tampered = mgr
            .export_key_with(&*runner, POWER_KEY, "tampered")
            .await
            .unwrap();
        std::fs::write(
            &tampered.file_path,
            utf16_export_replace(
                POWER_EXPORT,
                "\"HiberbootEnabled\"=dword:00000000",
                "\"HiberbootEnabled\"=dword:00000001",
            ),
        )
        .unwrap();

        let wrong_key = mgr
            .export_key_with(
                &*runner,
                r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate",
                "wrong key",
            )
            .await
            .unwrap();

        let missing_file = mgr
            .export_key_with(&*runner, POWER_KEY, "missing file")
            .await
            .unwrap();
        std::fs::remove_file(&missing_file.file_path).unwrap();

        let stray_id = "reg_20261219_010203_stray.reg";
        std::fs::write(backup_dir.join(stray_id), POWER_EXPORT).unwrap();

        let audit = AuditLogger::with_dir_and_size(log_dir, 1024 * 1024);
        let env = sandbox_env(
            backup_dir.clone(),
            dir.join("config.json"),
            None,
            runner.clone(),
            audit.clone(),
        );

        let cases = [
            (
                "traversal_posix",
                "../evil.reg",
                exit_code::USAGE,
                "invalid_backup_id",
                None,
            ),
            (
                "traversal_win",
                r"..\evil.reg",
                exit_code::USAGE,
                "invalid_backup_id",
                None,
            ),
            (
                "absolute_path",
                r"C:\temp\evil.reg",
                exit_code::USAGE,
                "invalid_backup_id",
                None,
            ),
            ("empty_id", "", exit_code::USAGE, "invalid_backup_id", None),
            (
                "unknown_id",
                "reg_does_not_exist.reg",
                exit_code::USAGE,
                "backup_not_found",
                None,
            ),
            (
                "missing_anchor",
                stray_id,
                exit_code::FIX_FAILED,
                "missing_anchor",
                None,
            ),
            (
                "tampered_sha256",
                tampered.id.as_str(),
                exit_code::FIX_FAILED,
                "integrity_mismatch",
                Some(BackupIntegrityStatus::Sha256Mismatch),
            ),
            (
                "wrong_key_scope",
                wrong_key.id.as_str(),
                exit_code::FIX_FAILED,
                "content_check_failed",
                Some(BackupIntegrityStatus::ContentInvalid),
            ),
            (
                "missing_file",
                missing_file.id.as_str(),
                exit_code::FIX_FAILED,
                "backup_file_missing",
                Some(BackupIntegrityStatus::FileMissing),
            ),
        ];

        for dry_run in [true, false] {
            for (case, id, expected_code, expected_err, expected_integrity) in cases {
                let out = run_rollback_with(
                    id,
                    dry_run,
                    SafetyOutputOptions {
                        json: true,
                        redact: false,
                    },
                    &env,
                )
                .await;
                assert_eq!(out.exit_code, expected_code, "{case} (dry_run={dry_run})");
                let report: RollbackReport = serde_json::from_str(&out.output).unwrap();
                assert_eq!(report.status, "error", "{case}");
                assert_eq!(report.exit_code, expected_code, "{case}");
                assert!(!report.would_import, "{case}");
                assert!(!report.imported, "{case}");
                assert_eq!(report.error_code.as_deref(), Some(expected_err), "{case}");
                assert_eq!(report.integrity_status, expected_integrity, "{case}");
                if expected_integrity == Some(BackupIntegrityStatus::Sha256Mismatch) {
                    assert_ne!(report.expected_sha256, report.actual_sha256, "{case}");
                }
            }
        }
        assert_eq!(import_count(&runner), 0);

        // Verified backup where `reg.exe import` itself fails.
        let valid = mgr
            .export_key_with(&*runner, POWER_KEY, "import fails")
            .await
            .unwrap();
        let fail_runner = Arc::new(MockCommandRunner::new());
        fail_runner.add_response("reg.exe import", CmdOutput::failed(1, "Access denied"));
        let fail_env = sandbox_env(
            backup_dir,
            dir.join("config.json"),
            None,
            fail_runner.clone(),
            audit.clone(),
        );
        let out = run_rollback_with(
            &valid.id,
            false,
            SafetyOutputOptions {
                json: true,
                redact: false,
            },
            &fail_env,
        )
        .await;
        assert_eq!(out.exit_code, exit_code::FIX_FAILED);
        let report: RollbackReport = serde_json::from_str(&out.output).unwrap();
        assert_eq!(report.error_code.as_deref(), Some("import_failed"));
        assert!(!report.imported);
        assert_eq!(import_count(&fail_runner), 1);
        assert!(
            audit
                .recent_history()
                .iter()
                .any(|e| e.action_type == "RESTORE" && e.status == "FAILED")
        );
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn rollback_rejects_junctioned_backup_folder() {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let dir = TempDir::new("cli_safety_junction");
        let target = dir.create_dir("target");
        let runner = Arc::new(export_runner(POWER_EXPORT));
        let real_mgr = RegBackupManager::with_dir(target.clone());
        let record = real_mgr
            .export_key_with(&*runner, POWER_KEY, "junction target")
            .await
            .unwrap();

        let link = dir.join("backups_link");
        let made =
            std::process::Command::new(crate::utils::cmd::system_program("cmd.exe").unwrap())
                .args(["/d", "/c", "mklink", "/J"])
                .arg(&link)
                .arg(&target)
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .unwrap();
        assert!(made.status.success(), "{made:?}");

        let env = sandbox_env(
            link.clone(),
            dir.join("config.json"),
            None,
            runner.clone(),
            AuditLogger::inert(),
        );
        let out = run_rollback_with(
            &record.id,
            true,
            SafetyOutputOptions {
                json: true,
                redact: false,
            },
            &env,
        )
        .await;
        // Remove the junction link itself before assertions can panic.
        let _ = std::fs::remove_dir(&link);

        assert_eq!(out.exit_code, exit_code::INTERNAL_ERROR);
        let report: RollbackReport = serde_json::from_str(&out.output).unwrap();
        assert_eq!(report.error_code.as_deref(), Some("anchors_unreadable"));
        assert_eq!(
            report.integrity_status,
            Some(BackupIntegrityStatus::Unreadable)
        );
        assert_eq!(import_count(&runner), 0);
    }

    #[test]
    fn archive_and_unarchive_roundtrip_idempotency_and_errors() {
        let dir = TempDir::new("cli_safety_archive");
        let config_path = dir.join("config.json");
        let scan_path = dir.join("last_scan.json");

        let state = ScanState::new(
            70,
            vec![create_issue("net_dns_failure", "DNS resolution failed")],
            Vec::new(),
            None,
        );
        state.save_to(&scan_path).unwrap();

        let env = sandbox_env(
            dir.join("backups"),
            config_path.clone(),
            Some(scan_path),
            Arc::new(MockCommandRunner::new()),
            AuditLogger::inert(),
        );
        let json_opts = SafetyOutputOptions {
            json: true,
            redact: false,
        };

        // 1. Archive existing scan finding captures its title and ISO date.
        let out = run_archive_with("net_dns_failure", json_opts, &env);
        assert_eq!(out.exit_code, exit_code::OK);
        let rep: ArchiveReport = serde_json::from_str(&out.output).unwrap();
        assert_eq!(rep.action, ArchiveAction::Archive);
        assert!(rep.changed);
        assert_eq!(rep.archived_count, 1);
        let saved_entry = rep.entry.clone().unwrap();
        assert_eq!(saved_entry.id, "net_dns_failure");
        assert_eq!(saved_entry.title, "DNS resolution failed");
        assert!(chrono::NaiveDate::parse_from_str(&saved_entry.archived_at, "%Y-%m-%d").is_ok());

        let (cfg, status) = AppConfig::read_from(&config_path);
        assert_eq!(status, crate::config::ConfigStatus::Loaded);
        assert_eq!(cfg.archived_findings, vec![saved_entry.clone()]);

        // 2. Archiving again is idempotent and preserves the existing entry.
        let dup = run_archive_with("net_dns_failure", json_opts, &env);
        assert_eq!(dup.exit_code, exit_code::OK);
        let dup_rep: ArchiveReport = serde_json::from_str(&dup.output).unwrap();
        assert!(!dup_rep.changed);
        assert_eq!(dup_rep.archived_count, 1);
        assert_eq!(dup_rep.entry, Some(saved_entry));

        // 3. Archiving an ID absent from last_scan.json falls back to the ID as title.
        let extra = run_archive_with("storage_custom_1", json_opts, &env);
        assert_eq!(extra.exit_code, exit_code::OK);
        let extra_rep: ArchiveReport = serde_json::from_str(&extra.output).unwrap();
        assert!(extra_rep.changed);
        assert_eq!(extra_rep.archived_count, 2);
        assert_eq!(extra_rep.entry.unwrap().title, "storage_custom_1");

        // 4. Unarchive removes entry and persists to config.json.
        let un = run_unarchive_with("net_dns_failure", json_opts, &env);
        assert_eq!(un.exit_code, exit_code::OK);
        let un_rep: ArchiveReport = serde_json::from_str(&un.output).unwrap();
        assert_eq!(un_rep.action, ArchiveAction::Unarchive);
        assert!(un_rep.changed);
        assert_eq!(un_rep.archived_count, 1);

        let (cfg_after, _) = AppConfig::read_from(&config_path);
        assert_eq!(
            cfg_after
                .archived_findings
                .iter()
                .map(|e| e.id.as_str())
                .collect::<Vec<_>>(),
            vec!["storage_custom_1"]
        );

        // 5. Unarchiving an absent ID is idempotent.
        let un_again = run_unarchive_with("net_dns_failure", json_opts, &env);
        assert_eq!(un_again.exit_code, exit_code::OK);
        let un_again_rep: ArchiveReport = serde_json::from_str(&un_again.output).unwrap();
        assert!(!un_again_rep.changed);
        assert_eq!(un_again_rep.entry, None);
        assert_eq!(un_again_rep.archived_count, 1);

        // 6. Invalid IDs return exit code 8 without touching config.json.
        let before_bytes = std::fs::read(&config_path).unwrap();
        for bad in ["", "   ", "bad id", "../escape", r"a\b", "a:b"] {
            let arch_err = run_archive_with(bad, json_opts, &env);
            assert_eq!(arch_err.exit_code, exit_code::USAGE, "{bad:?}");
            let rep: ArchiveReport = serde_json::from_str(&arch_err.output).unwrap();
            assert_eq!(rep.error_code.as_deref(), Some("invalid_issue_id"));

            let un_err = run_unarchive_with(bad, json_opts, &env);
            assert_eq!(un_err.exit_code, exit_code::USAGE, "{bad:?}");
            let rep: ArchiveReport = serde_json::from_str(&un_err.output).unwrap();
            assert_eq!(rep.error_code.as_deref(), Some("invalid_issue_id"));
        }
        assert_eq!(std::fs::read(&config_path).unwrap(), before_bytes);

        // 7. Corrupt config.json is left untouched and never overwritten.
        let corrupt_path = dir.join("corrupt.json");
        std::fs::write(&corrupt_path, b"{not valid json").unwrap();
        let corrupt_env = sandbox_env(
            dir.join("backups"),
            corrupt_path.clone(),
            None,
            Arc::new(MockCommandRunner::new()),
            AuditLogger::inert(),
        );
        let corrupt_out = run_archive_with("net_dns_failure", json_opts, &corrupt_env);
        assert_eq!(corrupt_out.exit_code, exit_code::INTERNAL_ERROR);
        let corrupt_rep: ArchiveReport = serde_json::from_str(&corrupt_out.output).unwrap();
        assert_eq!(corrupt_rep.error_code.as_deref(), Some("config_corrupt"));
        assert_eq!(std::fs::read(&corrupt_path).unwrap(), b"{not valid json");
    }

    #[tokio::test]
    async fn redact_scrubs_sensitive_identity_tokens_across_commands() {
        let dir = TempDir::new("cli_safety_redact");
        let backup_dir = dir.join("backups");
        let scan_path = dir.join("last_scan.json");
        let runner = Arc::new(export_runner(POWER_EXPORT));
        let mgr = RegBackupManager::with_dir(backup_dir.clone());
        let record = mgr
            .export_key_with(
                &*runner,
                POWER_KEY,
                r"Backup for C:\Users\AliceDev on CORPAD\WORKSTATION-99",
            )
            .await
            .unwrap();

        let state = ScanState::new(
            70,
            vec![create_issue(
                "tweak_profile_issue",
                r"Profile C:\Users\AliceDev on WORKSTATION-99 (CORPAD\AliceDev)",
            )],
            Vec::new(),
            None,
        );
        state.save_to(&scan_path).unwrap();

        let mut env = sandbox_env(
            backup_dir,
            dir.join("config.json"),
            Some(scan_path),
            runner,
            AuditLogger::inert(),
        );
        env.list_restore_points = Some(Box::new(|| {
            Box::pin(async {
                Ok(vec![
                    RestorePoint::parse(
                        "7 | Snapshot by AliceDev on WORKSTATION-99 (CORPAD) | 20261219120000.000000-000",
                    )
                    .unwrap(),
                ])
            })
        }));

        let assert_clean = |label: &str, text: &str| {
            let lower = text.to_lowercase();
            for secret in ["alicedev", "workstation-99", "corpad"] {
                assert!(
                    !lower.contains(secret),
                    "{label} leaked '{secret}':\n{text}"
                );
            }
        };

        let redact_json = SafetyOutputOptions {
            json: true,
            redact: true,
        };
        let redact_text = SafetyOutputOptions {
            json: false,
            redact: true,
        };

        let backups_json = run_backups_with(redact_json, &env).await;
        assert_clean("backups_json", &backups_json.output);
        let list: BackupListReport = serde_json::from_str(&backups_json.output).unwrap();
        assert_eq!(list.backups[0].id, record.id);
        assert_eq!(
            list.backups[0].integrity_status,
            BackupIntegrityStatus::Verified
        );

        let backups_text = run_backups_with(redact_text, &env).await;
        assert_clean("backups_text", &backups_text.output);

        let dry_json = run_rollback_with(&record.id, true, redact_json, &env).await;
        assert_clean("rollback_dry_json", &dry_json.output);
        let dry_rep: RollbackReport = serde_json::from_str(&dry_json.output).unwrap();
        assert_eq!(dry_rep.backup_id, record.id);
        assert_eq!(dry_rep.expected_sha256, dry_rep.actual_sha256);

        let bad_id_json =
            run_rollback_with(r"C:\Users\AliceDev\evil.reg", true, redact_json, &env).await;
        assert_eq!(bad_id_json.exit_code, exit_code::USAGE);
        assert_clean("rollback_invalid_id_json", &bad_id_json.output);

        let archive_json = run_archive_with("tweak_profile_issue", redact_json, &env);
        assert_eq!(archive_json.exit_code, exit_code::OK);
        assert_clean("archive_json", &archive_json.output);
    }
}
