//! CBS.log inspection and SFC (`/scannow` / `/verifyonly`) parsing.

use std::path::Path;

/// How much of the end of CBS.log is searched for DISM's last summary, and
/// for what SFC wrote when the start of its last run is not found.
pub(super) const CBS_TAIL_BYTES: u64 = 64 * 1024;

/// Whether the end of CBS.log records corruption the last run left unrepaired,
/// with the lines that say so.
pub fn cbs_unrepaired_corruption(tail: &str) -> Option<String> {
    let mut evidence = sfc_evidence(tail);
    evidence.extend(dism_summary_evidence(tail));
    (!evidence.is_empty()).then(|| evidence.join("\n"))
}

/// What CBS logs as an SFC run begins: `TiWorker: Client requests SFP
/// repair object.` Every captured run, `/scannow` and `/verifyonly`,
/// started with it.
const SFC_RUN_START: &str = "Client requests SFP repair object";

/// The last SFC run in `log`, from the line it began with to the end of
/// `log`; `None` without an `[SR]` line after such a start.
pub fn last_sfc_run(log: &str) -> Option<&str> {
    let last_line = log.rfind("[SR] ")?;
    let start = log[..last_line].rfind(SFC_RUN_START)?;
    Some(&log[start..])
}

/// The lines in `log` of SFC giving up on a file, and the driver files it
/// found damaged and did not put back.
pub(super) fn sfc_evidence(log: &str) -> Vec<String> {
    const SFC_GAVE_UP: [&str; 2] = [
        "Cannot repair member file",
        "Could not reproject corrupted file",
    ];
    let mut evidence: Vec<String> = log
        .lines()
        .filter(|line| SFC_GAVE_UP.iter().any(|marker| line.contains(marker)))
        .take(3)
        .map(|line| line.trim().to_string())
        .collect();

    let damaged: Vec<String> = pnp_files(log)
        .into_iter()
        .filter_map(|(path, damaged)| damaged.then_some(path))
        .collect();
    evidence.extend(
        damaged
            .iter()
            .take(3)
            .map(|path| format!("Damaged and not repaired: {path}")),
    );
    if damaged.len() > 3 {
        evidence.push(format!("... and {} more", damaged.len() - 3));
    }
    evidence
}

/// The last DISM summary in `tail`, when it detected more than it repaired.
pub(super) fn dism_summary_evidence(tail: &str) -> Option<String> {
    let count_after = |label: &str, text: &str| -> Option<(usize, u32)> {
        let at = text.rfind(label)?;
        let value = text[at + label.len()..]
            .trim_start()
            .split(|c: char| !c.is_ascii_digit())
            .next()?
            .parse()
            .ok()?;
        Some((at, value))
    };
    let (at, detected) = count_after("Total Detected Corruption:", tail)?;
    let repaired = count_after("Total Repaired Corruption:", &tail[at..])
        .map(|(_, repaired)| repaired)
        .unwrap_or(0);
    (detected > repaired)
        .then(|| format!("DISM summary: {detected} corruption(s) detected, {repaired} repaired"))
}

/// Every driver file SFC wrote about in `log`, and whether the last thing it
/// said was that the file is damaged.
fn pnp_files(log: &str) -> Vec<(String, bool)> {
    const CORRUPT: &str = "[Pnp] Corrupt file: ";
    const REPAIRED: &str = "[Pnp] Repaired file: ";
    let mut files: Vec<(String, bool)> = Vec::new();
    for line in log.lines() {
        let (path, damaged) = if let Some((_, path)) = line.split_once(CORRUPT) {
            (path.trim(), true)
        } else if let Some((_, path)) = line.split_once(REPAIRED) {
            (path.trim(), false)
        } else {
            continue;
        };
        match files
            .iter_mut()
            .find(|(known, _)| known.eq_ignore_ascii_case(path))
        {
            Some(file) => file.1 = damaged,
            None => files.push((path.to_string(), damaged)),
        }
    }
    files
}

/// What an `sfc /scannow` run did, from the lines it added to CBS.log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SfcOutcome {
    /// Nothing damaged is left. `repaired` holds the files SFC put back, as
    /// far as it names them.
    Intact { repaired: Vec<String> },
    /// SFC could not repair everything; the lines that say what.
    Unrepaired(String),
    /// SFC checked nothing: it wrote no `[SR]` line.
    NotRun,
}

pub fn sfc_outcome(run_log: &str) -> SfcOutcome {
    if !run_log.contains("[SR] ") {
        return SfcOutcome::NotRun;
    }
    if let Some(evidence) = cbs_unrepaired_corruption(run_log) {
        return SfcOutcome::Unrepaired(evidence);
    }
    SfcOutcome::Intact {
        repaired: pnp_files(run_log)
            .into_iter()
            .map(|(path, _)| path)
            .collect(),
    }
}

/// Whether a `sfc /scannow` ran to its end.
pub(super) fn scannow_finished(run_log: &str) -> bool {
    run_log.contains("[SR] Repair complete")
}

/// What SFC printed after its progress bar, or all of it when it had none.
pub(super) fn sfc_message(stdout: &str) -> String {
    let lines: Vec<&str> = stdout.lines().map(str::trim).collect();
    let after_progress = lines
        .iter()
        .rposition(|line| line.contains('%'))
        .map_or(0, |at| at + 1);
    lines[after_progress..]
        .iter()
        .skip_while(|line| line.is_empty())
        .take_while(|line| !line.is_empty())
        .copied()
        .collect::<Vec<_>>()
        .join(" ")
}

/// The last `max_bytes` of `text`, snapped forward to a UTF-8 char boundary.
pub(super) fn tail_slice(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut start = text.len() - max_bytes;
    while !text.is_char_boundary(start) {
        start += 1;
    }
    &text[start..]
}

/// What was added to `path` after it was `from` bytes long. CBS archives a
/// full log and starts a new one, so a file that got shorter is read whole.
pub(super) fn read_since(path: &Path, from: u64) -> std::io::Result<String> {
    let len = std::fs::metadata(path)?.len();
    let from = if len >= from { from } else { 0 };
    read_tail(path, len - from)
}

pub(super) fn read_tail(path: &Path, max_bytes: u64) -> std::io::Result<String> {
    use std::io::{Read, Seek, SeekFrom};

    let mut file = std::fs::File::open(path)?;
    let len = file.metadata()?.len();
    file.seek(SeekFrom::Start(len.saturating_sub(max_bytes)))?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}
