use crate::engine::issue::{Issue, RepairBenefit, RiskScore, Severity};
use crate::modules::system_cleaner::{clean_path_contents, cleanup_result, sweep_blocking};
use crate::modules::{
    DiagnosticModule, FixProgress, ModuleConfig, ModuleProgress, console_lines, send_progress,
};
use crate::utils::cmd::{CommandRunner, SystemCommandRunner};
use crate::utils::event_xml::{
    DEFENDER_SIGNATURES, EventRecord, STORE_SERVICE, WU_PROVIDER, logged_at, read_events,
    system_log_query,
};
use crate::utils::fs_stats::{dir_stats_recursive, format_bytes, measure_dirs};
use crate::utils::service::{
    self, EnableError, EnableStartOutcome, RestartOutcome, SERVICE_DISABLED, SERVICE_STOPPED,
    ScopedStopError, ScopedStopOutput, ScopedStopPolicy, StartAfterEnable, StartMode,
};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::Sender;
use tokio::time::sleep;
use winreg::RegKey;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};

/// Source for the registry-backed pending-reboot check, injectable in tests
/// so unit tests do not read the live host's `HKLM` keys.
pub type RebootSignalsSource = Arc<dyn Fn() -> RebootSignals + Send + Sync>;

pub struct WindowsUpdatesModule {
    config: ModuleConfig,
    runner: Arc<dyn CommandRunner>,
    /// `%SystemRoot%\SoftwareDistribution\Download`.
    download_dir: PathBuf,
    /// `%SystemRoot%\SoftwareDistribution` and `%SystemRoot%\System32\catroot2`,
    /// which the component reset renames.
    component_dirs: [PathBuf; 2],
    /// How pending-reboot registry keys are read.
    reboot_signals: RebootSignalsSource,
    /// What the last scan left unchecked, see [`DiagnosticModule::not_checked`].
    not_checked: crate::modules::Unchecked,
}

// What the window says after a scan that gave a part of this check up
// (#338). Until then each was only a step text, gone when the check finished.
const SERVICE_NOT_CHECKED: &str =
    "A service Windows Update needs was not checked: Windows did not report how it starts.";
const FAILED_UPDATES_NOT_CHECKED: &str =
    "Updates that keep failing were not checked: the event log could not be read.";

/// The services that hold the update download cache open, in the order they
/// are stopped.
const CACHE_SERVICES: [&str; 3] = ["wuauserv", "bits", "cryptsvc"];

/// The finding for restart work Windows has queued. Only the restart settles
/// it, so it is advice, and the window offers the restart.
pub const REBOOT_PENDING: &str = "wu_reboot_pending";

/// Where Component Based Servicing parks the work a restart has to finish.
const CBS_REBOOT_PENDING_KEY: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending";

/// Windows Update's own restart flag.
const WU_REBOOT_REQUIRED_KEY: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired";

/// Holds `PendingFileRenameOperations`, the queue of file moves and deletes
/// the Session Manager runs before anything else starts at boot.
const SESSION_MANAGER_KEY: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager";

/// What the registry says about a restart Windows is still waiting for.
///
/// Collected apart from the verdict so [`pending_reboot_reason`] can be tested
/// against every combination without a registry to write into.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RebootSignals {
    /// Entries (values plus subkeys) under the CBS `RebootPending` key, or
    /// `None` when the key does not exist at all.
    pub cbs_pending_entries: Option<u32>,
    /// Whether Windows Update's `RebootRequired` key exists.
    pub wu_reboot_required: bool,
    /// Non-empty entries queued in `PendingFileRenameOperations`. Read for the
    /// scan log only; see [`pending_reboot_reason`].
    pub pending_file_renames: usize,
}

/// Why a restart is outstanding, or `None` when nothing actually is.
///
/// The subtlety is the CBS key. Windows creates
/// `Component Based Servicing\RebootPending` while it services the machine and
/// files the work underneath it; the restart consumes that work and clears the
/// entries, but the key itself is routinely left behind — empty and permanent.
/// Treating its bare existence as evidence, which is what every "is a reboot
/// pending" snippet on the internet does, reports a restart that no restart can
/// ever clear: the user reboots, scans again, and WinMedic says the same thing.
/// So the key counts only when it still holds something.
///
/// Windows Update's `RebootRequired` is cleared by the boot that acts on it and
/// is read as it stands.
///
/// `PendingFileRenameOperations` does not count. Any installer or driver
/// package queues file moves and deletes there, so it says nothing about
/// updates, and an entry the boot does not carry out stays: a left-over
/// `.dll.0` of a Gaming Services update and a `WRP*.tmp` stayed there through
/// 26 starts, with neither update key present. Windows Update and servicing
/// set the two keys above for the restarts they need.
pub fn pending_reboot_reason(signals: &RebootSignals) -> Option<String> {
    let mut evidence = Vec::new();

    if let Some(entries) = signals.cbs_pending_entries
        && entries > 0
    {
        evidence.push(format!(
            "HKLM\\{} holds {} queued entr{}",
            CBS_REBOOT_PENDING_KEY,
            entries,
            if entries == 1 { "y" } else { "ies" }
        ));
    }

    if signals.wu_reboot_required {
        evidence.push(format!("HKLM\\{} exists", WU_REBOOT_REQUIRED_KEY));
    }

    (!evidence.is_empty()).then(|| evidence.join(" | "))
}

/// Read the three restart signals out of the registry.
fn read_reboot_signals() -> RebootSignals {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);

    let cbs_pending_entries = hklm
        .open_subkey_with_flags(CBS_REBOOT_PENDING_KEY, KEY_READ)
        .ok()
        .map(|key| match key.query_info() {
            Ok(info) => info.sub_keys + info.values,
            // The key opened but refuses to be counted. That is evidence of
            // something rather than of nothing, so treat it as pending.
            Err(_) => 1,
        });

    let wu_reboot_required = hklm
        .open_subkey_with_flags(WU_REBOOT_REQUIRED_KEY, KEY_READ)
        .is_ok();

    // The value is a REG_MULTI_SZ of source/destination pairs, and a stale one
    // can sit there holding nothing but empty strings — those queue no work.
    let pending_file_renames = hklm
        .open_subkey_with_flags(SESSION_MANAGER_KEY, KEY_READ)
        .ok()
        .and_then(|key| {
            key.get_value::<Vec<String>, _>("PendingFileRenameOperations")
                .ok()
        })
        .map(|ops| ops.iter().filter(|op| !op.trim().is_empty()).count())
        .unwrap_or(0);

    RebootSignals {
        cbs_pending_entries,
        wu_reboot_required,
        pending_file_renames,
    }
}

/// What the scan log says when no restart is pending, with the leftovers that
/// do not count.
fn no_pending_reboot_log(signals: &RebootSignals) -> String {
    let mut log = "No queued restart work found.".to_string();
    if signals.cbs_pending_entries == Some(0) {
        log.push_str(
            " The empty CBS RebootPending key is a leftover Windows never removes and does not count.",
        );
    }
    if signals.pending_file_renames > 0 {
        log.push_str(&format!(
            " PendingFileRenameOperations lists {} file operation(s); installers queue them too, and the boot can leave them behind, so they do not count.",
            signals.pending_file_renames
        ));
    }
    log
}

/// The finding for a restart Windows is waiting for. Advice: WinMedic has
/// nothing to run for it. As a repair it only wrote a line into the report,
/// and the window then counted it as a repair waiting for the restart.
pub fn reboot_pending_finding(module_id: &str, evidence: &str) -> Issue {
    Issue::new(
        REBOOT_PENDING,
        module_id,
        "System reboot pending after updates",
        "Windows Update & Services",
        Severity::Info,
        RiskScore::Low,
        "Windows reports a reboot pending from a previously installed update or driver package. Some updates cannot continue until the machine restarts.",
        format!("Found in the registry: {}", evidence),
        "Restart Windows after the repairs to finish the pending installations",
        Vec::new(),
    )
    .with_advice_only()
}

/// How far back failed installs are looked for.
const FAILED_UPDATE_DAYS: u64 = 30;
/// An update that failed once may just have been interrupted.
const MIN_FAILURES: usize = 2;

/// The events of Windows Update installing (19) or failing to install (20)
/// something within the last [`FAILED_UPDATE_DAYS`].
pub fn install_events_query() -> Vec<String> {
    system_log_query(
        &format!("Provider[@Name='{WU_PROVIDER}'] and (EventID=19 or EventID=20)"),
        FAILED_UPDATE_DAYS * 24 * 3_600_000,
        500,
    )
}

/// An update Windows Update failed to install again and again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailedUpdate {
    pub title: String,
    /// The newest failure's `errorCode`, e.g. `0x800f081f`.
    pub error_code: String,
    pub failures: usize,
}

/// Updates that failed at least [`MIN_FAILURES`] times since the last update
/// that did install.
///
/// Store apps (their own service, several a day) and Defender's signatures
/// (retried within hours) are left out, as in the crash timeline. An install
/// that works again clears the older failures: a failed monthly update is
/// replaced by the next month's, whose install is the proof that Windows
/// Update works, so a failure before it would never go away.
pub fn failing_updates(events: &[EventRecord]) -> Vec<FailedUpdate> {
    let relevant: Vec<&EventRecord> = events
        .iter()
        .filter(|e| e.provider == WU_PROVIDER && matches!(e.event_id, 19 | 20))
        .filter(|e| {
            e.data("serviceGuid")
                .is_none_or(|service| !service.eq_ignore_ascii_case(STORE_SERVICE))
        })
        .filter(|e| {
            e.data("updateTitle")
                .is_none_or(|title| !title.contains(DEFENDER_SIGNATURES))
        })
        .collect();
    let last_install = relevant
        .iter()
        .filter(|e| e.event_id == 19)
        .filter_map(|e| logged_at(e))
        .max();

    // Newest first, as wevtutil lists them, so the first failure of an
    // update seen is its newest.
    let mut failed: Vec<(String, FailedUpdate, chrono::DateTime<chrono::Utc>)> = Vec::new();
    for event in relevant.iter().filter(|e| e.event_id == 20) {
        let Some(when) = logged_at(event) else {
            continue;
        };
        if last_install.is_some_and(|installed| when <= installed) {
            continue;
        }
        let title = event.data("updateTitle").unwrap_or("").to_string();
        let key = event
            .data("updateGuid")
            .map(str::to_ascii_lowercase)
            .unwrap_or_else(|| title.clone());
        match failed.iter_mut().find(|(known, _, _)| *known == key) {
            Some((_, update, newest)) => {
                update.failures += 1;
                if when > *newest {
                    *newest = when;
                    update.error_code = event.data("errorCode").unwrap_or("").to_string();
                }
            }
            None => failed.push((
                key,
                FailedUpdate {
                    title,
                    error_code: event.data("errorCode").unwrap_or("").to_string(),
                    failures: 1,
                },
                when,
            )),
        }
    }
    failed
        .into_iter()
        .map(|(_, update, _)| update)
        .filter(|update| update.failures >= MIN_FAILURES)
        .collect()
}

/// What an update's error code points at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FailureCause {
    /// Damaged component store: DISM repairs it.
    ComponentStore,
    DiskFull,
    /// The update servers could not be reached: proxy, hosts file, DNS.
    Connection,
    /// The secure connection failed, which a wrong clock causes.
    Clock,
    /// A service Windows Update needs is disabled.
    ServiceDisabled,
    /// Nothing more specific: reset Windows Update's components.
    Other,
}

impl FailureCause {
    /// The cause behind an `errorCode` as event 20 writes it.
    pub fn of(error_code: &str) -> Self {
        match error_code.trim().to_ascii_lowercase().as_str() {
            // CBS_E_SOURCE_MISSING, CBS_E_STORE_CORRUPTION,
            // ERROR_SXS_COMPONENT_STORE_CORRUPT, ERROR_FILE_CORRUPT,
            // ERROR_INVALID_DATA
            "0x800f081f" | "0x800f0831" | "0x80073712" | "0x80070570" | "0x8007000d" => {
                Self::ComponentStore
            }
            // ERROR_DISK_FULL, ERROR_HANDLE_DISK_FULL
            "0x80070070" | "0x80070027" => Self::DiskFull,
            // WinHTTP timeouts and refused connections, names that do not
            // resolve, HTTP 503, a failed download of the repair source
            "0x80072ee2" | "0x80072efd" | "0x80072efe" | "0x80072ee7" | "0x8024402c"
            | "0x8024401c" | "0x80244022" | "0x8024402f" | "0x80240438" | "0x800f0906" => {
                Self::Connection
            }
            // ERROR_INTERNET_SECURE_FAILURE
            "0x80072f8f" => Self::Clock,
            // ERROR_SERVICE_DISABLED
            "0x80070422" => Self::ServiceDisabled,
            _ => Self::Other,
        }
    }

    fn id(self) -> &'static str {
        match self {
            Self::ComponentStore => "wu_failed_component_store",
            Self::DiskFull => "wu_failed_disk_full",
            Self::Connection => "wu_failed_connection",
            Self::Clock => "wu_failed_clock",
            Self::ServiceDisabled => "wu_failed_service",
            Self::Other => UPDATE_RESET,
        }
    }

    /// Why the updates fail, and where WinMedic repairs that.
    fn advice(self) -> (&'static str, &'static [&'static str]) {
        match self {
            Self::ComponentStore => (
                "Windows' component store, which every update is installed from, is damaged. DISM repairs it; System Integrity offers that repair when its check finds the damage.",
                &[
                    "DISM /Online /Cleanup-Image /RestoreHealth",
                    "Run Windows Update again",
                ],
            ),
            Self::DiskFull => (
                "The drive ran out of space while the update was installed.",
                &[
                    "Free space on C: (System & Cache Cleaner)",
                    "Run Windows Update again",
                ],
            ),
            Self::Connection => (
                "Windows Update could not reach Microsoft's servers. The usual causes are what the Network and Tweaks checks look for: a proxy nothing answers at, hosts entries that block the update servers, DNS.",
                &[
                    "Repair what the Network & DNS and Tweaks & Policies checks find",
                    "Run Windows Update again",
                ],
            ),
            Self::Clock => (
                "The secure connection to the update servers failed, which a wrong clock causes.",
                &[
                    "Set the clock right (Clock & Restart)",
                    "Run Windows Update again",
                ],
            ),
            Self::ServiceDisabled => (
                "A service Windows Update needs is disabled.",
                &[
                    "Set the disabled services back (Windows Update & Services, Tweaks & Policies)",
                    "Run Windows Update again",
                ],
            ),
            Self::Other => ("", &[]),
        }
    }
}

/// The folders an earlier reset renamed `dir` to: its siblings named
/// `<dir>.winmedic-<time>`. Only real folders; a link is not followed.
fn earlier_copies(dir: &Path) -> Vec<PathBuf> {
    let (Some(parent), Some(name)) = (dir.parent(), dir.file_name()) else {
        return Vec::new();
    };
    let prefix = format!("{}.winmedic-", name.to_string_lossy()).to_ascii_lowercase();
    std::fs::read_dir(parent)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .to_ascii_lowercase()
                .starts_with(&prefix)
                && entry.file_type().is_ok_and(|kind| kind.is_dir())
        })
        .map(|entry| entry.path())
        .collect()
}

/// Pick a non-colliding sibling backup path `<dir>.<base_suffix>` (appending
/// `-2`, `-3`, ... if two resets happen within the same second).
fn next_backup_path(dir: &Path, base_suffix: &str) -> PathBuf {
    let base_name = dir.file_name().unwrap_or_default().to_string_lossy();
    let candidate = dir.with_file_name(format!("{base_name}.{base_suffix}"));
    if !candidate.exists() {
        return candidate;
    }
    for n in 2u32.. {
        let candidate = dir.with_file_name(format!("{base_name}.{base_suffix}-{n}"));
        if !candidate.exists() {
            return candidate;
        }
    }
    unreachable!()
}

/// The finding for updates whose error code names no more specific cause.
pub const UPDATE_RESET: &str = "wu_update_reset";

fn failed_list(updates: &[&FailedUpdate]) -> String {
    updates
        .iter()
        .map(|u| format!("{} - {} ({} failures)", u.title, u.error_code, u.failures))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Whether an `errorCode` says that nothing is wrong with Windows Update.
///
/// `0x80070103`: the driver offered is already installed, or is no better
/// than the one that is. Windows Update offers it again and again and
/// fails the same way each time, which is common and harmless. It fell
/// under "nothing more specific" and got the component reset, which erases
/// the update history and changes nothing about the driver: the finding
/// came back with the next two attempts.
fn needs_no_repair(error_code: &str) -> bool {
    error_code.trim().eq_ignore_ascii_case("0x80070103")
}

/// One finding per cause, listing the updates behind it.
pub fn failed_update_findings(module_id: &str, failed: &[FailedUpdate]) -> Vec<Issue> {
    let failed: Vec<&FailedUpdate> = failed
        .iter()
        .filter(|u| !needs_no_repair(&u.error_code))
        .collect();
    let mut causes: Vec<FailureCause> = failed
        .iter()
        .map(|u| FailureCause::of(&u.error_code))
        .collect();
    causes.sort_unstable();
    causes.dedup();
    causes
        .into_iter()
        .map(|cause| {
            let updates: Vec<&FailedUpdate> = failed
                .iter()
                .copied()
                .filter(|u| FailureCause::of(&u.error_code) == cause)
                .collect();
            let title = match updates.as_slice() {
                [one] => format!("'{}' keeps failing to install", one.title),
                many => format!("{} updates keep failing to install", many.len()),
            };
            if cause == FailureCause::Other {
                let mut issue = Issue::new(
                    UPDATE_RESET,
                    module_id,
                    title,
                    "Windows Update & Services",
                    Severity::Warning,
                    RiskScore::Medium,
                    "Windows Update tried again and again and failed each time. Resetting its components makes it start over with a fresh download folder and signature catalog. The update history in Settings is empty afterwards; the installed updates stay.",
                    failed_list(&updates),
                    "Reset Windows Update's components",
                    vec![
                        "Stop wuauserv, bits and cryptsvc, after the running services that depend on them".to_string(),
                        r"Rename %SystemRoot%\SoftwareDistribution and %SystemRoot%\System32\catroot2".to_string(),
                        "Delete any earlier .winmedic-* backup copies of those folders after the rename succeeds".to_string(),
                        "Start the services again".to_string(),
                    ],
                )
                .with_benefit(RepairBenefit::Updates)
                .with_deletes_files(true);
                // The history is gone afterwards: the user's call.
                issue.is_selected = false;
                return issue;
            }
            let (why, steps) = cause.advice();
            Issue::new(
                cause.id(),
                module_id,
                title,
                "Windows Update & Services",
                Severity::Warning,
                RiskScore::Low,
                format!("Windows Update tried again and again and failed each time. {why}"),
                failed_list(&updates),
                steps[0],
                steps.iter().map(|s| s.to_string()).collect(),
            )
            .with_advice_only()
        })
        .collect()
}

impl WindowsUpdatesModule {
    pub fn new(config: ModuleConfig) -> Self {
        Self::with_runner(config, Arc::new(SystemCommandRunner::new()))
    }

    pub fn with_runner(config: ModuleConfig, runner: Arc<dyn CommandRunner>) -> Self {
        let root = crate::utils::cmd::windows_root();
        Self {
            config,
            runner,
            download_dir: root.join(r"SoftwareDistribution\Download"),
            component_dirs: [
                root.join("SoftwareDistribution"),
                root.join(r"System32\catroot2"),
            ],
            reboot_signals: Arc::new(read_reboot_signals),
            not_checked: Default::default(),
        }
    }

    /// For tests: rename these folders instead of the real ones.
    pub fn with_component_dirs(mut self, dirs: [PathBuf; 2]) -> Self {
        self.component_dirs = dirs;
        self
    }

    /// For tests: empty this folder instead of the real download cache.
    pub fn with_download_dir(mut self, dir: PathBuf) -> Self {
        self.download_dir = dir;
        self
    }

    /// For tests: supply pending-reboot registry signals without touching `HKLM`.
    pub fn with_reboot_signals(mut self, source: RebootSignalsSource) -> Self {
        self.reboot_signals = source;
        self
    }

    fn restart_error_note(restart: &RestartOutcome) -> String {
        restart.error_note(
            "The stopped services were started again.",
            "Restart Windows to start them.",
            "Restart Windows if updates fail.",
        )
    }

    /// Reset Windows Update's components the way Microsoft describes it: stop
    /// the services, rename `SoftwareDistribution` and `catroot2`, delete any
    /// prior `.winmedic-*` backups only after both renames succeed, and start
    /// the services. Windows creates both folders anew. A folder that is not
    /// there is skipped; when the second rename fails, the first is undone and
    /// prior backups remain untouched.
    async fn reset_components(&self, log_tx: Option<&Sender<String>>) -> Result<String, String> {
        let say = |line: String| async move {
            if let Some(tx) = log_tx {
                let _ = tx.send(line).await;
            }
        };
        if self.config.auto_restart_services {
            say("Stopping the Windows Update services...".to_string()).await;
        }

        let outcome = service::with_stopped_services(
            self.runner.clone(),
            &CACHE_SERVICES,
            ScopedStopPolicy {
                auto_restart_services: self.config.auto_restart_services,
                require_enabled: false,
            },
            || async {
                // Snapshot prior `.winmedic-*` copies before renaming, but DO NOT
                // delete them until both renames succeed so a failed rename truly
                // leaves everything unchanged.
                let prior_copies: Vec<PathBuf> = self
                    .component_dirs
                    .iter()
                    .flat_map(|dir| earlier_copies(dir))
                    .collect();

                let suffix =
                    format!("winmedic-{}", chrono::Local::now().format("%Y%m%d-%H%M%S"));
                let mut renamed: Vec<(PathBuf, PathBuf)> = Vec::new();
                for dir in &self.component_dirs {
                    if !dir.exists() {
                        continue;
                    }
                    let to = next_backup_path(dir, &suffix);
                    say(format!("Renaming {} to {}...", dir.display(), to.display())).await;
                    if let Err(e) = std::fs::rename(dir, &to) {
                        let undone = renamed
                            .iter()
                            .rev()
                            .all(|(from, to)| std::fs::rename(to, from).is_ok());
                        return Err(format!(
                            "{} could not be renamed ({e}); a service or another program still uses it. {}",
                            dir.display(),
                            if undone {
                                "Nothing was changed."
                            } else {
                                "The folder renamed before it could not be renamed back either."
                            }
                        ));
                    }
                    renamed.push((dir.clone(), to));
                }

                // Both renames succeeded; now remove earlier `.winmedic-*` copies on a
                // blocking thread so multi-GB deletions do not block Tokio workers.
                let mut cleared = 0;
                for old in prior_copies {
                    say(format!(
                        "Deleting {} from an earlier reset...",
                        old.display()
                    ))
                    .await;
                    if sweep_blocking(move || std::fs::remove_dir_all(&old).is_ok())
                        .await
                        .unwrap_or(false)
                    {
                        cleared += 1;
                    }
                }

                say("Starting the Windows Update services again...".to_string()).await;
                Ok((renamed, cleared))
            },
        )
        .await;

        let ScopedStopOutput {
            value: (renamed, cleared),
            restart,
        } = match outcome {
            Ok(out) => out,
            Err(ScopedStopError::RestartDisallowed) => {
                return Err(
                    "Skipped: the reset requires stopping and restarting wuauserv, bits and cryptsvc. Turn on 'Restart services automatically' in the settings."
                        .to_string(),
                );
            }
            Err(ScopedStopError::StopFailed { error, restart }) => {
                return Err(format!(
                    "{error}, so nothing was renamed. {}",
                    Self::restart_error_note(&restart)
                ));
            }
            Err(ScopedStopError::WorkFailed { error, restart }) => {
                return Err(format!("{error} {}", Self::restart_error_note(&restart)));
            }
            Err(
                ScopedStopError::NotInstalled(s)
                | ScopedStopError::Disabled(s)
                | ScopedStopError::ConfigQueryFailed { error: s, .. },
            ) => return Err(s),
        };

        let moved = renamed
            .iter()
            .map(|(from, to)| format!("{} -> {}", from.display(), to.display()))
            .collect::<Vec<_>>()
            .join(", ");
        match restart {
            RestartOutcome::AllRunning => Ok(format!(
                "Windows Update's components were reset ({moved}) and its services run. Run Windows Update now; the next scan shows whether the update installs. The update history in Settings starts empty. Once updates install again, the renamed folders can be deleted.{}",
                if cleared > 0 {
                    format!(" {cleared} folder(s) an earlier reset had renamed were deleted.")
                } else {
                    String::new()
                }
            )),
            RestartOutcome::NotRunning(not_running) => Err(format!(
                "The components were reset ({moved}), but these services did not start again: {}. Restart Windows to start them.",
                RestartOutcome::format_not_running(&not_running)
            )),
            RestartOutcome::VerifyFailed(e) => Err(e),
        }
    }

    /// Stop the services, empty the cache and start them again, checking
    /// each step. A service that does not stop leaves the cache alone.
    async fn clean_update_cache(&self, log_tx: Option<&Sender<String>>) -> Result<String, String> {
        let say = |line: &str| {
            let line = line.to_string();
            async move {
                if let Some(tx) = log_tx {
                    let _ = tx.send(line).await;
                }
            }
        };

        if self.config.auto_restart_services {
            say("Stopping the Windows Update services...").await;
        }

        let outcome = service::with_stopped_services(
            self.runner.clone(),
            &CACHE_SERVICES,
            ScopedStopPolicy {
                auto_restart_services: self.config.auto_restart_services,
                require_enabled: false,
            },
            || async {
                say("Emptying SoftwareDistribution\\Download...").await;
                let dir = self.download_dir.clone();
                let stats = sweep_blocking(move || clean_path_contents(&dir))
                    .await
                    .ok_or_else(|| "The cache sweep stopped before it was through.".to_string())?;
                say("Starting the Windows Update services again...").await;
                Ok::<_, String>(stats)
            },
        )
        .await;

        let ScopedStopOutput {
            value: stats,
            restart,
        } = match outcome {
            Ok(out) => out,
            Err(ScopedStopError::RestartDisallowed) => {
                return Err(
                    "Skipped: emptying the update cache requires stopping and restarting wuauserv, bits and cryptsvc. Turn on 'Restart services automatically' in the settings."
                        .to_string(),
                );
            }
            Err(ScopedStopError::StopFailed { error, restart }) => {
                return Err(format!(
                    "{error}, so the cache was left alone. {}",
                    Self::restart_error_note(&restart)
                ));
            }
            Err(ScopedStopError::WorkFailed { error, restart }) => {
                return Err(format!("{error} {}", Self::restart_error_note(&restart)));
            }
            Err(
                ScopedStopError::NotInstalled(s)
                | ScopedStopError::Disabled(s)
                | ScopedStopError::ConfigQueryFailed { error: s, .. },
            ) => return Err(s),
        };

        match restart {
            RestartOutcome::AllRunning => cleanup_result(
                "Update download cache emptied, services started again",
                stats,
            ),
            RestartOutcome::NotRunning(not_running) => Err(format!(
                "The cache was emptied ({} freed), but these services did not start again: {}. Restart Windows to start them.",
                format_bytes(stats.freed_bytes),
                RestartOutcome::format_not_running(&not_running)
            )),
            RestartOutcome::VerifyFailed(e) => Err(e),
        }
    }
}

#[async_trait::async_trait]
impl DiagnosticModule for WindowsUpdatesModule {
    fn id(&self) -> &'static str {
        "windows_updates"
    }

    fn name(&self) -> &'static str {
        "Windows Update & Services"
    }

    fn description(&self) -> &'static str {
        "Checks update caches (SoftwareDistribution/Catroot2), services (BITS, wuauserv), update blockers and updates that keep failing"
    }

    fn icon(&self) -> &'static str {
        "[UPD]"
    }

    fn not_checked(&self) -> Vec<String> {
        self.not_checked.notes()
    }

    async fn scan(
        &self,
        progress_tx: Option<Sender<ModuleProgress>>,
    ) -> Result<Vec<Issue>, String> {
        let mut issues = Vec::new();
        self.not_checked.clear();

        // 1. Service Status
        send_progress(
            &progress_tx,
            self.id(),
            15,
            "Checking the Windows Update services (wuauserv, bits, cryptsvc)...",
            Some("Querying service status..."),
        )
        .await;
        sleep(Duration::from_millis(150)).await;

        let services = [
            ("wuauserv", "Windows Update service"),
            ("bits", "Background Intelligent Transfer Service (BITS)"),
            ("cryptsvc", "Cryptographic Services"),
        ];

        for (svc, svc_name) in services {
            match service::start_type(&*self.runner, svc).await {
                Ok(Some(SERVICE_DISABLED)) => {
                    let mut steps = vec![format!("sc config {} start= demand", svc)];
                    if self.config.auto_restart_services {
                        steps.push(format!("net start {}", svc));
                    }
                    issues.push(
                        Issue::new(
                            format!("wu_svc_disabled_{}", svc),
                            self.id(),
                            format!("Service '{}' is disabled", svc_name),
                            "Windows Update & Services",
                            Severity::Critical,
                            RiskScore::Medium,
                            format!("The system service '{}' ({}) is disabled. Without it Windows cannot install security updates.", svc_name, svc),
                            format!("sc qc {}: START_TYPE 4 (DISABLED)", svc),
                            format!("Reset service '{}' to start type 'Manual/Demand'", svc),
                            steps,
                        )
                        .with_benefit(RepairBenefit::Updates),
                    );
                }
                Ok(Some(_)) => {
                    send_progress(
                        &progress_tx,
                        self.id(),
                        35,
                        &format!("Service '{}' enabled", svc),
                        Some(&format!(
                            "Service '{}' ({}) is not disabled.",
                            svc_name, svc
                        )),
                    )
                    .await;
                }
                Ok(None) | Err(_) => {
                    // One sentence for all three: the window does not list
                    // service names in Easy mode.
                    self.not_checked.push(SERVICE_NOT_CHECKED);
                    send_progress(
                        &progress_tx,
                        self.id(),
                        35,
                        &format!("Service '{}' not checked", svc),
                        Some(&format!(
                            "sc qc {} reported no start type; the service was not checked.",
                            svc
                        )),
                    )
                    .await;
                }
            }
        }

        // 2. SoftwareDistribution Cache
        send_progress(
            &progress_tx,
            self.id(),
            55,
            "Checking SoftwareDistribution cache integrity...",
            Some("Checking SoftwareDistribution\\Download..."),
        )
        .await;
        sleep(Duration::from_millis(150)).await;

        let soft_dist = self.download_dir.as_path();
        if soft_dist.exists() {
            // Shared walker: recursive (the fix below deletes subdirectories too,
            // so measuring only the top level under-reported what it removes) and
            // rounding to megabytes once at the end. Dividing per file discarded
            // every file below 1 MB, and this cache is mostly small files — the
            // 5000 MB threshold could barely be reached.
            let stats = measure_dirs(vec![soft_dist.to_path_buf()], dir_stats_recursive).await;
            let total_size_mb = stats.bytes / (1024 * 1024);
            let file_count = stats.files;

            if total_size_mb > 5000 {
                issues.push(
                    Issue::new(
                        "wu_cache_bloat",
                        self.id(),
                        format!("Windows Update download cache is oversized ({} MB)", total_size_mb),
                        "Windows Update & Services",
                        Severity::Warning,
                        RiskScore::Low,
                        format!("The 'SoftwareDistribution\\Download' folder holds {} temporary update files totalling {} MB that are no longer needed or have been orphaned.", file_count, total_size_mb),
                        format!("Files: {}, total size: {} MB", file_count, total_size_mb),
                        "Safely clean the SoftwareDistribution download folder",
                        vec![
                            "Temporarily stop the Windows Update services and the running services that depend on them".to_string(),
                            "Empty the temporary download cache".to_string(),
                            "Restart the services cleanly".to_string(),
                        ],
                    )
                    .with_reclaimable_bytes(stats.bytes)
                    .with_deletes_files(true),
                );
            } else {
                send_progress(
                    &progress_tx,
                    self.id(),
                    75,
                    "Update cache unremarkable",
                    Some(&format!(
                        "SoftwareDistribution cache: {} MB ({} packages).",
                        total_size_mb, file_count
                    )),
                )
                .await;
            }
        }

        // 3. Pending Reboot Keys
        send_progress(
            &progress_tx,
            self.id(),
            85,
            "Checking for a pending system reboot...",
            Some("Checking the RebootPending registry keys..."),
        )
        .await;
        sleep(Duration::from_millis(150)).await;

        let signals = (self.reboot_signals)();
        match pending_reboot_reason(&signals) {
            Some(evidence) => issues.push(reboot_pending_finding(self.id(), &evidence)),
            None => {
                send_progress(
                    &progress_tx,
                    self.id(),
                    95,
                    "No pending update reboots",
                    Some(&no_pending_reboot_log(&signals)),
                )
                .await;
            }
        }

        // 4. Updates that keep failing
        send_progress(
            &progress_tx,
            self.id(),
            95,
            "Checking for updates that keep failing...",
            Some("Reading Windows Update's install events (19 and 20)..."),
        )
        .await;
        let query = install_events_query();
        let query: Vec<&str> = query.iter().map(String::as_str).collect();
        match read_events(
            self.runner
                .run("wevtutil.exe", &query, Duration::from_secs(15))
                .await,
        ) {
            Ok(events) => {
                let failed = failing_updates(&events);
                if failed.is_empty() {
                    send_progress(
                        &progress_tx,
                        self.id(),
                        98,
                        "No update keeps failing",
                        Some(&format!(
                            "No update failed twice since the last install in the last {FAILED_UPDATE_DAYS} days (Store apps and Defender signatures not counted)."
                        )),
                    )
                    .await;
                }
                issues.extend(failed_update_findings(self.id(), &failed));
            }
            Err(err) => {
                self.not_checked.push(FAILED_UPDATES_NOT_CHECKED);
                send_progress(
                    &progress_tx,
                    self.id(),
                    98,
                    "Failed updates not checked",
                    Some(&err),
                )
                .await;
            }
        }

        send_progress(
            &progress_tx,
            self.id(),
            100,
            "Windows Update diagnostics complete",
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
        let log_tx = console_lines(issue_id, progress_tx.as_ref());

        if let Some(svc) = issue_id.strip_prefix("wu_svc_disabled_") {
            // The id can come from a saved scan, a file any program of the
            // user can write, and what follows the prefix goes to `sc config`
            // and `net start`: only the services the scan checks.
            if !CACHE_SERVICES.contains(&svc) {
                return Err(format!("Unknown issue ID: {}", issue_id));
            }
            let outcome = service::enable_service(
                &*self.runner,
                svc,
                StartMode::Demand,
                StartAfterEnable::IfAllowed(self.config.auto_restart_services),
            )
            .await
            .map_err(|err| match err {
                EnableError::ConfigFailed(e) | EnableError::ReadbackFailed(e) => e,
                EnableError::StillDisabled => format!(
                    "Windows accepted the change but '{}' is still disabled - a group policy may enforce it",
                    svc
                ),
                EnableError::ServiceMissing => format!(
                    "Windows accepted the change for '{}' but its start type could not be verified (service not found)",
                    svc
                ),
            })?;

            return Ok(match outcome.start {
                EnableStartOutcome::SkippedByPolicy | EnableStartOutcome::NotRequested => format!(
                    "Service '{}' was set to start type 'Manual'. Starting it was skipped because 'Restart services automatically' is off in the settings.",
                    svc
                ),
                EnableStartOutcome::Running(_) => {
                    format!("Service '{svc}' was set to start type 'Manual' and started.")
                }
                EnableStartOutcome::NotRunning(state) => format!(
                    "Service '{svc}' was set to start type 'Manual', but it did not start ({}). Windows starts a Manual service when something needs it.",
                    match state {
                        Some(SERVICE_STOPPED) => "it is stopped".to_string(),
                        Some(other) => format!("state {other}"),
                        None => "its state is unknown".to_string(),
                    }
                ),
                EnableStartOutcome::StateUnverified(e) => format!(
                    "Service '{svc}' was set to start type 'Manual'; whether it started could not be checked: {e}"
                ),
            });
        }

        match issue_id {
            "wu_cache_bloat" => self.clean_update_cache(log_tx.as_ref()).await,
            UPDATE_RESET => self.reset_components(log_tx.as_ref()).await,
            _ => Err(format!("Unknown issue ID: {}", issue_id)),
        }
    }
}

#[cfg(test)]
#[path = "windows_updates_tests.rs"]
mod tests;
