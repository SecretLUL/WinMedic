//! DISM component store health checking, CBS store report parsing, and ISO
//! dismount tracking.

use crate::modules::{DISM_NO_RESTART, dism_finished, install_media};
use crate::utils::cmd::{CmdOutput, CommandRunner};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// `/English` pins DISM's output language.
pub(super) const DISM_CHECK_HEALTH_ARGS: &[&str] = &[
    "/English",
    "/Online",
    DISM_NO_RESTART,
    "/Cleanup-Image",
    "/CheckHealth",
];
pub(super) const DISM_RESTORE_HEALTH_ARGS: &[&str] = &[
    "/English",
    "/Online",
    DISM_NO_RESTART,
    "/Cleanup-Image",
    "/RestoreHealth",
];

/// How long mounting the ISOs and listing their images may take.
pub(super) const MEDIA_TIMEOUT: Duration = Duration::from_secs(300);

/// How much of the end of CBS.log is searched for DISM's last report and
/// SFC's last run.
pub(super) const STORE_REPORT_TAIL_BYTES: u64 = 8 * 1024 * 1024;

/// DISM's exit code as it prints it: an HRESULT in hex, a Windows error
/// number in decimal.
pub(super) fn dism_code(code: i32) -> String {
    if code < 0 {
        format!("0x{:08X}", code as u32)
    } else {
        code.to_string()
    }
}

/// Why a DISM run failed: its error code and the message it printed after
/// `Error: <code>`.
pub(super) fn dism_failure(out: &CmdOutput) -> String {
    let Some(code) = out.exit_code else {
        return "DISM was terminated".to_string();
    };
    let message = out
        .stdout
        .lines()
        .map(str::trim)
        .skip_while(|line| !line.starts_with("Error:"))
        .skip(1)
        .find(|line| !line.is_empty());
    match message {
        Some(message) => format!("error {}: {message}", dism_code(code)),
        None => format!("error {}", dism_code(code)),
    }
}

/// What the last DISM scan or repair reported about the component store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreReport {
    pub detected: u32,
    pub repaired: u32,
    /// Damaged payloads left unrepaired that are backup copies: the reverse
    /// differentials in a component's `r` folder.
    pub missing_backups: u32,
    /// Everything else it listed as damaged and left unrepaired.
    pub other_unrepaired: u32,
    /// Servicing marked the store corrupt after the report, when an update
    /// failed on a damaged component: damage the report does not know.
    pub marked_corrupt_since: bool,
}

/// What CBS logs when servicing finds a damaged component outside a DISM
/// scan: "Mark store corruption flag because of package: ...".
pub(super) const MARKED_CORRUPT: &str = "Mark store corruption flag";

impl StoreReport {
    /// Whether all DISM left unrepaired are backup copies.
    pub fn only_backups_left(&self) -> bool {
        self.detected > self.repaired
            && !self.marked_corrupt_since
            && self.other_unrepaired == 0
            && self.missing_backups == self.detected - self.repaired
    }
}

/// The line a DISM report starts with, and the label of the line its
/// summary ends with.
const REPORT_START: &str = "Checking System Update Readiness.";
const REPORT_END: &str = "Total Repaired Corruption:";

/// Whether `log` holds a DISM report or the end of one.
pub(super) fn holds_store_report(log: &str) -> bool {
    log.contains(REPORT_START) || log.contains(REPORT_END)
}

/// The last report of a DISM scan or repair in `log`: from "Checking System
/// Update Readiness." to its summary, one `(p)` line per damaged item.
pub fn last_store_report(log: &str) -> Option<StoreReport> {
    let report = &log[log.rfind(REPORT_START)?..];
    let counted =
        |line: &str, label: &str| -> Option<u32> { line.split_once(label)?.1.trim().parse().ok() };
    let (mut detected, mut repaired) = (None, None);
    let (mut missing_backups, mut other_unrepaired) = (0, 0);
    let mut after_summary = "";
    for line in report.lines() {
        if let Some(count) = counted(line, "Total Detected Corruption:") {
            detected = Some(count);
        } else if let Some(count) = counted(line, REPORT_END) {
            repaired = Some(count);
            let summary_at = line.as_ptr() as usize - report.as_ptr() as usize;
            after_summary = &report[summary_at + line.len()..];
            break;
        } else if let Some((_, item)) = line.split_once("(p)\t") {
            let fields: Vec<&str> = item.split('\t').collect();
            if fields.contains(&"(Fixed)") {
                continue;
            }
            let backup = fields[0] == "CSI Payload Corrupt"
                && fields
                    .last()
                    .and_then(|path| path.trim().split_once('\\'))
                    .is_some_and(|(_, in_component)| in_component.starts_with("r\\"));
            if backup {
                missing_backups += 1;
            } else {
                other_unrepaired += 1;
            }
        }
    }
    Some(StoreReport {
        detected: detected?,
        repaired: repaired?,
        missing_backups,
        other_unrepaired,
        marked_corrupt_since: after_summary.contains(MARKED_CORRUPT),
    })
}

/// DISM's last report in `logs`, given the newest first and each read whole,
/// a line at a time.
pub fn store_report_in(logs: &[PathBuf]) -> Option<StoreReport> {
    use std::io::{BufRead, BufReader};

    let mut marked_since = false;
    for log in logs {
        let Ok(file) = std::fs::File::open(log) else {
            continue;
        };
        let (mut report, mut ended, mut marked) = (None::<String>, false, false);
        let mut holds = false;
        for line in BufReader::new(file).split(b'\n').map_while(Result::ok) {
            let line = String::from_utf8_lossy(&line);
            holds |= line.contains(REPORT_START) || line.contains(REPORT_END);
            if line.contains(REPORT_START) {
                (report, ended, marked) = (Some(String::new()), false, false);
            }
            match report.as_mut() {
                Some(text) if !ended => {
                    text.push_str(&line);
                    text.push('\n');
                    ended = line.contains(REPORT_END);
                }
                _ => marked |= line.contains(MARKED_CORRUPT),
            }
        }
        if holds {
            let mut report = last_store_report(&report?)?;
            report.marked_corrupt_since |= marked || marked_since;
            return Some(report);
        }
        marked_since |= marked;
    }
    None
}

/// What the user reads when all DISM left are backup copies.
pub(super) fn only_backups_missing(count: u32) -> String {
    format!(
        "Windows itself is intact. DISM still lists {count} backup copies inside the component store as missing; Windows 11 24H2 and later leaves these behind, and they need no repair."
    )
}

/// What `DISM /CheckHealth` said about the component store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ComponentStoreHealth {
    Healthy,
    Repairable,
    NotRepairable,
    /// DISM did not run to a verdict; the reason is for the log.
    Unknown(String),
}

impl ComponentStoreHealth {
    pub fn from_dism(output: &CmdOutput) -> Self {
        if !dism_finished(output) {
            return Self::Unknown(match output.exit_code {
                Some(740) => "DISM needs Administrator rights".to_string(),
                Some(code) => format!("DISM exited with code {code}"),
                None => "DISM was terminated".to_string(),
            });
        }
        let text = output.stdout.to_lowercase();
        let says = |phrases: &[&str]| phrases.iter().any(|p| text.contains(p));
        if says(&[
            "the component store cannot be repaired",
            "der komponentenspeicher kann nicht repariert werden",
        ]) {
            Self::NotRepairable
        } else if says(&[
            "the component store is repairable",
            "der komponentenspeicher kann repariert werden",
        ]) {
            Self::Repairable
        } else if says(&[
            "no component store corruption detected",
            "es wurde keine komponentenspeicherbeschädigung erkannt",
        ]) {
            Self::Healthy
        } else {
            Self::Unknown("DISM reported no health verdict".to_string())
        }
    }
}

/// Background ISO dismount tasks spawned when a repair is cancelled mid-flight,
/// mirroring `crate::utils::service::started_again`.
static PENDING_DISMOUNTS: std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>> =
    std::sync::Mutex::new(Vec::new());

/// Wait, at most `limit`, for any ISO dismounts spawned by a cancelled repair.
pub async fn pending_dismounts(limit: Duration) {
    let pending = PENDING_DISMOUNTS
        .lock()
        .map(|mut pending| std::mem::take(&mut *pending))
        .unwrap_or_default();
    let all = async {
        for task in pending {
            let _ = task.await;
        }
    };
    let _ = tokio::time::timeout(limit, all).await;
}

/// Unmounts the ISOs a repair mounted. Call [`Self::now`] on normal exit; if
/// dropped early (cancellation), spawns a tracked dismount task recorded in
/// [`PENDING_DISMOUNTS`].
pub(super) struct Dismount {
    pub(super) runner: Arc<dyn CommandRunner>,
    pub(super) isos: Vec<String>,
}

impl Dismount {
    pub(super) async fn now(mut self) {
        if !self.isos.is_empty() {
            let _ = self
                .runner
                .run_powershell(
                    &install_media::dismount_script(&self.isos),
                    Duration::from_secs(60),
                )
                .await;
            // Disarm Drop only after dismounting completes so cancelling
            // mid-await still hands the mounted ISOs to PENDING_DISMOUNTS.
            self.isos.clear();
        }
    }
}

impl Drop for Dismount {
    fn drop(&mut self) {
        let isos = std::mem::take(&mut self.isos);
        if isos.is_empty() {
            return;
        }
        let runner = self.runner.clone();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let handle = runtime.spawn(async move {
                let _ = runner
                    .run_powershell(
                        &install_media::dismount_script(&isos),
                        Duration::from_secs(60),
                    )
                    .await;
            });
            if let Ok(mut pending) = PENDING_DISMOUNTS.lock() {
                pending.retain(|task| !task.is_finished());
                pending.push(handle);
            }
        }
    }
}
