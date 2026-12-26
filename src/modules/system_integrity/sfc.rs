//! CBS.log inspection and SFC (`/scannow` / `/verifyonly`) parsing.

use std::path::Path;

pub(super) const CBS_TAIL_BYTES: u64 = 64 * 1024;
const SFC_RUN_START: &str = "Client requests SFP repair object";

pub fn cbs_unrepaired_corruption(tail: &str) -> Option<String> {
    let mut evidence = sfc_evidence(tail);
    evidence.extend(dism_summary_evidence(tail));
    (!evidence.is_empty()).then(|| evidence.join("\n"))
}

pub fn last_sfc_run(log: &str) -> Option<&str> {
    let last_line = log.rfind("[SR] ")?;
    Some(&log[log[..last_line].rfind(SFC_RUN_START)?..])
}

pub(super) fn sfc_evidence(log: &str) -> Vec<String> {
    const SFC_GAVE_UP: [&str; 2] = [
        "Cannot repair member file",
        "Could not reproject corrupted file",
    ];
    let mut evidence: Vec<String> = log
        .lines()
        .filter(|line| SFC_GAVE_UP.iter().any(|m| line.contains(m)))
        .take(3)
        .map(|line| line.trim().to_string())
        .collect();
    let damaged: Vec<String> = pnp_files(log)
        .into_iter()
        .filter_map(|(p, d)| d.then_some(p))
        .collect();
    evidence.extend(
        damaged
            .iter()
            .take(3)
            .map(|p| format!("Damaged and not repaired: {p}")),
    );
    if damaged.len() > 3 {
        evidence.push(format!("... and {} more", damaged.len() - 3));
    }
    evidence
}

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
    let repaired = count_after("Total Repaired Corruption:", &tail[at..]).map_or(0, |(_, r)| r);
    (detected > repaired)
        .then(|| format!("DISM summary: {detected} corruption(s) detected, {repaired} repaired"))
}

fn pnp_files(log: &str) -> Vec<(String, bool)> {
    let mut files: Vec<(String, bool)> = Vec::new();
    for line in log.lines() {
        let (path, damaged) = if let Some((_, p)) = line.split_once("[Pnp] Corrupt file: ") {
            (p.trim(), true)
        } else if let Some((_, p)) = line.split_once("[Pnp] Repaired file: ") {
            (p.trim(), false)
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SfcOutcome {
    Intact { repaired: Vec<String> },
    Unrepaired(String),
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
        repaired: pnp_files(run_log).into_iter().map(|(p, _)| p).collect(),
    }
}

pub fn scannow_finished(run_log: &str) -> bool {
    run_log.contains("[SR] Repair complete")
}

pub fn sfc_message(stdout: &str) -> String {
    let lines: Vec<&str> = stdout.lines().map(str::trim).collect();
    let after_progress = lines
        .iter()
        .rposition(|l| l.contains('%'))
        .map_or(0, |at| at + 1);
    lines[after_progress..]
        .iter()
        .skip_while(|l| l.is_empty())
        .take_while(|l| !l.is_empty())
        .copied()
        .collect::<Vec<_>>()
        .join(" ")
}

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

/// Read bytes appended after `from`; if CBS rotated the log, reads the new file whole.
pub(super) fn read_since(path: &Path, from: u64) -> std::io::Result<String> {
    let len = std::fs::metadata(path)?.len();
    read_tail(path, len - if len >= from { from } else { 0 })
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
