//! Rolled-back Windows feature installations parsed from CBS and CbsPersist logs.

use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::{Path, PathBuf};

/// Tail window checked first before streaming whole logs for matching rollbacks.
pub const TAIL_BYTES: u64 = 8 * 1024 * 1024;

pub struct FeatureInstaller {
    pub guid: &'static str,
    pub features: &'static str,
    pub service: &'static str,
}

pub const INSTALLERS: &[FeatureInstaller] = &[FeatureInstaller {
    // containerai.dll loads cmclient.dll and fails with 0x800706D9 when CmService is down.
    guid: "{9edf0f01-ef44-4c87-ac5a-8aad730137ab}",
    features: "Windows Sandbox or another container feature",
    service: "CmService",
}];

pub fn installer(guid: &str) -> Option<&'static FeatureInstaller> {
    INSTALLERS
        .iter()
        .find(|e| e.guid.eq_ignore_ascii_case(guid))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rollback {
    pub installer: String,
    pub guid: String,
    pub hresult: String,
    pub at: String,
    pub components: Vec<String>,
}

const FAILED_ITEM: &str = "Failed execution of queue item Installer: ";

fn failure(line: &str) -> Option<Rollback> {
    let (head, rest) = line.split_once(FAILED_ITEM)?;
    if rest.contains("Failure will be ignored") {
        return None;
    }
    let (installer, rest) = rest.split_once(" ({")?;
    let (guid, rest) = rest.split_once("}) with HRESULT ")?;
    let hresult = rest.split_whitespace().next()?.trim_end_matches('.');
    Some(Rollback {
        installer: installer.trim().to_string(),
        guid: format!("{{{}}}", guid.to_ascii_lowercase()),
        hresult: hresult.to_string(),
        at: head.split(',').next()?.trim().to_string(),
        components: Vec::new(),
    })
}

fn component(text: &str) -> Option<String> {
    let (name, rest) = text.split_once(", version ")?;
    Some(format!(
        "{} {}",
        name.trim(),
        rest.split(',').next()?.trim()
    ))
}

pub fn unresolved_rollbacks(log: &str) -> Vec<Rollback> {
    let mut reader = RollbackReader::default();
    for line in log.lines() {
        reader.line(line);
    }
    reader.rollbacks()
}

/// Line-by-line rollback parser for large CBS logs.
#[derive(Debug, Default)]
pub struct RollbackReader {
    rolled_back: Vec<Rollback>,
    failed: Vec<Rollback>,
    completed: Vec<String>,
    worked_on: Vec<(String, String)>,
    finishing: Option<String>,
}

impl RollbackReader {
    pub fn line(&mut self, line: &str) {
        let line = line.trim_end_matches('\r');
        if let Some(rest) = line.trim_start().strip_prefix("CSIPERF:AIDONE;") {
            let Some((guid, rest)) = rest.split_once(';') else {
                return;
            };
            let guid = guid.to_ascii_lowercase();
            if let Some(comp) = rest.rsplit_once(';').and_then(|(c, _)| component(c))
                && !self.worked_on.contains(&(guid.clone(), comp.clone()))
            {
                self.worked_on.push((guid.clone(), comp));
            }
            self.finishing = Some(guid);
        } else if let Some(status) = line.trim_start().strip_prefix("Completion status:") {
            if let Some(guid) = self.finishing.take()
                && status.trim() == "S_OK"
                && !self.completed.contains(&guid)
            {
                self.completed.push(guid);
            }
        } else if let Some(mut failure) = failure(line) {
            self.completed.retain(|guid| *guid != failure.guid);
            failure.components = self
                .worked_on
                .iter()
                .filter(|(guid, _)| *guid == failure.guid)
                .map(|(_, c)| c.clone())
                .collect();
            self.failed.push(failure);
        } else if line.contains("Failed to process advanced operation queue")
            && line.contains("CBS_E_INSTALLERS_FAILED")
        {
            for failure in self.failed.drain(..) {
                self.rolled_back.retain(|e| e.guid != failure.guid);
                self.rolled_back.push(failure);
            }
        } else if line.contains("Processing complete.") && line.contains("[HRESULT = ") {
            if line.contains("[HRESULT = 0x00000000 - S_OK]") {
                self.rolled_back
                    .retain(|r| !self.completed.contains(&r.guid));
            }
            self.failed.clear();
            self.completed.clear();
            self.worked_on.clear();
            self.finishing = None;
        }
    }

    pub fn rollbacks(self) -> Vec<Rollback> {
        self.rolled_back
    }
}

fn feed_file(reader: &mut RollbackReader, path: &Path, max_bytes: Option<u64>, raw: &mut Vec<u8>) {
    let Ok(mut file) = std::fs::File::open(path) else {
        return;
    };
    let mut skip_partial = false;
    if let Some(max) = max_bytes {
        let Ok(len) = file.metadata().map(|m| m.len()) else {
            return;
        };
        let start = len.saturating_sub(max);
        if file.seek(SeekFrom::Start(start)).is_err() {
            return;
        }
        skip_partial = start > 0;
    }
    let mut buf = BufReader::new(file);
    raw.clear();
    if skip_partial {
        if buf.read_until(b'\n', raw).is_err() {
            return;
        }
        raw.clear();
    }
    while let Ok(n) = buf.read_until(b'\n', raw) {
        if n == 0 {
            break;
        }
        if raw.ends_with(b"\n") {
            raw.pop();
        }
        reader.line(&String::from_utf8_lossy(raw));
        raw.clear();
    }
}

/// Find rollbacks in the log tails that no later full-log run resolved.
pub fn rollbacks_in(logs: &[PathBuf], tail_bytes: u64) -> Vec<Rollback> {
    let mut raw = Vec::new();
    let mut tail_reader = RollbackReader::default();
    for log in logs {
        feed_file(&mut tail_reader, log, Some(tail_bytes), &mut raw);
    }
    let found = tail_reader.rollbacks();
    if found.is_empty() {
        return found;
    }
    let mut whole = RollbackReader::default();
    for log in logs {
        feed_file(&mut whole, log, None, &mut raw);
    }
    let whole = whole.rollbacks();
    found
        .into_iter()
        .filter_map(|r| {
            whole
                .iter()
                .find(|s| s.guid == r.guid && s.at >= r.at)
                .cloned()
        })
        .collect()
}

/// List `CbsPersist_*.log` (oldest first) followed by `cbs_log`; ignores `.cab` archives.
pub fn cbs_logs(cbs_log: &Path) -> Vec<PathBuf> {
    let mut persisted: Vec<PathBuf> = cbs_log
        .parent()
        .and_then(|dir| std::fs::read_dir(dir).ok())
        .map(|entries| {
            entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                        let n = n.to_ascii_lowercase();
                        n.starts_with("cbspersist_") && n.ends_with(".log")
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    persisted.sort();
    persisted.push(cbs_log.to_path_buf());
    persisted
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::test_tmp::TempDir;

    const RB1: &[u8] =
        include_bytes!("../../../tests/fixtures/files/cbs_container_installer_rolled_back.bin");
    const RB2: &[u8] = include_bytes!(
        "../../../tests/fixtures/files/cbs_container_installer_rolled_back_again.bin"
    );
    const INST: &[u8] =
        include_bytes!("../../../tests/fixtures/files/cbs_container_installer_installed.bin");
    const GUID: &str = "{9edf0f01-ef44-4c87-ac5a-8aad730137ab}";

    fn txt(logs: &[&[u8]]) -> String {
        logs.iter().map(|l| String::from_utf8_lossy(l)).collect()
    }
    fn fill(n: usize) -> Vec<u8> {
        "2026-10-08 23:30:00, Info                  CBS    Exec: other\r\n"
            .repeat(n)
            .into_bytes()
    }

    #[test]
    fn parses_real_rollbacks_and_clears() {
        let rb = unresolved_rollbacks(&txt(&[RB1]));
        assert_eq!(rb.len(), 1);
        assert_eq!(
            (rb[0].guid.as_str(), rb[0].at.as_str()),
            (GUID, "2026-10-08 20:55:05")
        );
        assert_eq!(installer(&rb[0].guid).map(|e| e.service), Some("CmService"));
        assert_eq!(
            unresolved_rollbacks(&txt(&[RB1, RB2]))[0].at,
            "2026-10-08 21:19:36"
        );
        assert!(unresolved_rollbacks(&txt(&[RB1, RB2, INST])).is_empty());
        assert_eq!(unresolved_rollbacks(&txt(&[INST, RB1])).len(), 1);
        let ign = txt(&[RB1]).replace("Failure will not be ignored", "Failure will be ignored");
        assert!(unresolved_rollbacks(&ign).is_empty() && unresolved_rollbacks("").is_empty());
        let unk = txt(&[RB1]).replace(GUID, "{00000000-1111-2222-3333-444444444444}");
        assert!(installer(&unresolved_rollbacks(&unk)[0].guid).is_none());
    }

    #[test]
    fn cross_log_tail_resolution_and_ordering() {
        let d1 = TempDir::new("rb_b");
        d1.write_file("CbsPersist_1.log", RB1);
        d1.write_file("CbsPersist_2.log", [INST, &fill(200)].concat());
        let p1 = [d1.join("CbsPersist_1.log"), d1.join("CbsPersist_2.log")];
        assert!(rollbacks_in(&p1, 8192).is_empty());

        let d2 = TempDir::new("rb_r");
        d2.write_file("CbsPersist_1.log", RB1);
        d2.write_file("CbsPersist_2.log", [RB2, &fill(200)].concat());
        let p2 = [d2.join("CbsPersist_1.log"), d2.join("CbsPersist_2.log")];
        assert_eq!(rollbacks_in(&p2, 8192)[0].at, "2026-10-08 21:19:36");

        let d3 = TempDir::new("cbs_o");
        for n in [
            "CbsPersist_2.log",
            "CbsPersist_1.log",
            "CbsPersist_1.cab",
            "CBS.log",
        ] {
            d3.write_file(n, b"");
        }
        let names: Vec<_> = cbs_logs(&d3.join("CBS.log"))
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["CbsPersist_1.log", "CbsPersist_2.log", "CBS.log"]);
    }
}
