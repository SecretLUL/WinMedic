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
    use std::io::Read;

    /// The end of `path`, from the first whole line in it (helper for tests).
    fn tail(path: &Path, max_bytes: u64) -> Option<String> {
        let mut file = std::fs::File::open(path).ok()?;
        let len = file.metadata().ok()?.len();
        file.seek(SeekFrom::Start(len.saturating_sub(max_bytes)))
            .ok()?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).ok()?;
        let text = String::from_utf8_lossy(&bytes).into_owned();
        Some(if len > max_bytes {
            text.split_once('\n')
                .map_or_else(String::new, |(_, rest)| rest.to_string())
        } else {
            text
        })
    }

    const ROLLED_BACK: &[u8] =
        include_bytes!("../../../tests/fixtures/files/cbs_container_installer_rolled_back.bin");
    const ROLLED_BACK_AGAIN: &[u8] = include_bytes!(
        "../../../tests/fixtures/files/cbs_container_installer_rolled_back_again.bin"
    );
    const INSTALLED: &[u8] =
        include_bytes!("../../../tests/fixtures/files/cbs_container_installer_installed.bin");

    fn text(logs: &[&[u8]]) -> String {
        logs.iter()
            .map(|log| String::from_utf8_lossy(log))
            .collect()
    }

    const CONTAINER_INSTALLER: &str = "{9edf0f01-ef44-4c87-ac5a-8aad730137ab}";

    #[test]
    fn a_rolled_back_installation_is_found_with_its_installer() {
        let rollbacks = unresolved_rollbacks(&text(&[ROLLED_BACK]));
        assert_eq!(
            rollbacks,
            [Rollback {
                installer: "Container Installer".to_string(),
                guid: CONTAINER_INSTALLER.to_string(),
                hresult: "HRESULT_FROM_WIN32(1753)".to_string(),
                at: "2026-10-08 20:55:05".to_string(),
                components: vec![
                    "Microsoft-Windows-Containers-DisposableClientVM 10.0.26100.9549".to_string(),
                    "Microsoft-Windows-Professional-Config 10.0.26100.9550".to_string(),
                ],
            }]
        );
        assert_eq!(
            installer(&rollbacks[0].guid).map(|entry| entry.service),
            Some("CmService")
        );
    }

    #[test]
    fn the_newest_rollback_of_an_installer_stands() {
        let rollbacks = unresolved_rollbacks(&text(&[ROLLED_BACK, ROLLED_BACK_AGAIN]));
        assert_eq!(rollbacks.len(), 1);
        assert_eq!(rollbacks[0].at, "2026-10-08 21:19:36");
    }

    #[test]
    fn a_later_installation_makes_it_good() {
        let logs = text(&[ROLLED_BACK, ROLLED_BACK_AGAIN, INSTALLED]);
        assert!(unresolved_rollbacks(&logs).is_empty());
        let reversed = text(&[INSTALLED, ROLLED_BACK]);
        assert_eq!(unresolved_rollbacks(&reversed).len(), 1);
    }

    #[test]
    fn the_rollback_itself_is_no_installation() {
        let log = text(&[ROLLED_BACK]);
        let rollback_start = log
            .rfind("Startup: Processing advanced operation queue")
            .unwrap();
        assert!(log[rollback_start..].contains("operation flags Uninstall"));
        assert!(log[rollback_start..].contains("Completion status: S_OK"));
        assert_eq!(unresolved_rollbacks(&log).len(), 1);
    }

    #[test]
    fn an_installer_failure_without_a_rollback_is_none() {
        let log = text(&[ROLLED_BACK])
            .lines()
            .filter(|line| !line.contains("CBS_E_INSTALLERS_FAILED"))
            .collect::<Vec<_>>()
            .join("\r\n");
        assert!(unresolved_rollbacks(&log).is_empty());
        let ignored =
            text(&[ROLLED_BACK]).replace("Failure will not be ignored", "Failure will be ignored");
        assert!(unresolved_rollbacks(&ignored).is_empty());
        assert!(unresolved_rollbacks("").is_empty());
    }

    #[test]
    fn an_installer_the_table_does_not_know_is_still_found() {
        let log = text(&[ROLLED_BACK])
            .replace(
                CONTAINER_INSTALLER,
                "{00000000-1111-2222-3333-444444444444}",
            )
            .replace("Container Installer", "Other Installer");
        let rollbacks = unresolved_rollbacks(&log);
        assert_eq!(rollbacks.len(), 1);
        assert_eq!(rollbacks[0].installer, "Other Installer");
        assert!(installer(&rollbacks[0].guid).is_none());
    }

    fn make_logs(tag: &str, logs: &[(&str, Vec<u8>)]) -> TempDir {
        let dir = TempDir::new(&format!("rollback_{tag}"));
        for (name, bytes) in logs {
            dir.write_file(name, bytes);
        }
        dir
    }

    fn filler(count: usize) -> Vec<u8> {
        "2026-10-08 23:30:00, Info                  CBS    Exec: other servicing\r\n"
            .repeat(count)
            .into_bytes()
    }

    #[test]
    fn only_the_end_of_a_log_is_read_and_from_a_whole_line() {
        let mut log = ROLLED_BACK.to_vec();
        log.extend(filler(100));
        let logs = make_logs("tail", &[("CbsPersist_1.log", log)]);
        let path = logs.join("CbsPersist_1.log");
        let whole = tail(&path, 1 << 20).unwrap();
        assert_eq!(unresolved_rollbacks(&whole).len(), 1);
        let end = tail(&path, filler(100).len() as u64 + 10).unwrap();
        assert!(end.starts_with("2026-10-08 23:30:00"), "{end:.80}");
        assert!(unresolved_rollbacks(&end).is_empty());
    }

    #[test]
    fn a_rollback_at_the_end_is_reported() {
        let logs = make_logs(
            "found",
            &[
                ("CbsPersist_1.log", ROLLED_BACK.to_vec()),
                ("CbsPersist_2.log", ROLLED_BACK_AGAIN.to_vec()),
            ],
        );
        let found = rollbacks_in(
            &[logs.join("CbsPersist_1.log"), logs.join("CbsPersist_2.log")],
            1 << 20,
        );
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].at, "2026-10-08 21:19:36");
    }

    #[test]
    fn a_later_installation_beyond_the_end_read_still_counts() {
        let mut installed = INSTALLED.to_vec();
        installed.extend(filler(200));
        let logs = make_logs(
            "beyond",
            &[
                ("CbsPersist_1.log", ROLLED_BACK.to_vec()),
                ("CbsPersist_2.log", installed),
            ],
        );
        let paths = [logs.join("CbsPersist_1.log"), logs.join("CbsPersist_2.log")];
        let ends: Vec<String> = paths.iter().filter_map(|p| tail(p, 8192)).collect();
        assert_eq!(
            unresolved_rollbacks(&ends.join("\n")).len(),
            1,
            "the ends alone miss the installation"
        );
        assert!(rollbacks_in(&paths, 8192).is_empty());
    }

    #[test]
    fn a_newer_rollback_before_the_tail_of_a_later_log_is_kept_and_updated() {
        // Older log has unresolved rollback (G, t1) within its tail.
        // Newer log (> tail_bytes) has a second rollback (G, t2) BEFORE its
        // tail, followed by > tail_bytes of unrelated filler and NO S_OK install.
        let mut second_log = ROLLED_BACK_AGAIN.to_vec();
        second_log.extend(filler(200));
        let logs = make_logs(
            "repeated_rollback",
            &[
                ("CbsPersist_1.log", ROLLED_BACK.to_vec()),
                ("CbsPersist_2.log", second_log),
            ],
        );
        let paths = [logs.join("CbsPersist_1.log"), logs.join("CbsPersist_2.log")];

        // Sanity check: Pass 1 (tails alone) sees only the older t1 rollback.
        let ends: Vec<String> = paths.iter().filter_map(|p| tail(p, 8192)).collect();
        let tail_only = unresolved_rollbacks(&ends.join("\n"));
        assert_eq!(tail_only.len(), 1);
        assert_eq!(tail_only[0].at, "2026-10-08 20:55:05");

        // Pass 2 sees the newer t2 rollback and must keep it (returning the
        // up-to-date t2 record) instead of dropping it due to t2 != t1.
        let found = rollbacks_in(&paths, 8192);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].guid, CONTAINER_INSTALLER);
        assert_eq!(found[0].at, "2026-10-08 21:19:36");
    }

    #[test]
    fn a_rollback_further_back_is_left_alone() {
        let mut log = ROLLED_BACK.to_vec();
        log.extend(filler(200));
        let logs = make_logs("older", &[("CbsPersist_1.log", log)]);
        assert!(rollbacks_in(&[logs.join("CbsPersist_1.log")], 8192).is_empty());
        assert!(rollbacks_in(&[logs.join("missing.log")], 8192).is_empty());
    }

    #[test]
    fn the_logs_are_read_oldest_first_and_cbs_log_last() {
        let dir = TempDir::new("cbs_logs");
        for name in [
            "CbsPersist_20261008212907.log",
            "CbsPersist_20261005120129.log",
            "CbsPersist_20261005062713.cab",
            "CBS.log",
            "FilterList.log",
        ] {
            dir.write_file(name, b"");
        }
        let names: Vec<String> = cbs_logs(&dir.join("CBS.log"))
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            names,
            [
                "CbsPersist_20261005120129.log",
                "CbsPersist_20261008212907.log",
                "CBS.log"
            ]
        );
    }
}
