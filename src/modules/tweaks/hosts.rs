use crate::engine::issue::{Issue, RepairBenefit, RiskScore, Severity};
use crate::modules::Unchecked;
use crate::safety::reg_backup::RegBackupManager;
use std::io::Write;
use std::path::Path;

pub(super) const HOSTS_NOT_CHECKED: &str = "The hosts file was not checked: it could not be read.";

pub(super) async fn scan(hosts_path: &Path, not_checked: &Unchecked) -> Vec<Issue> {
    let p = hosts_path.to_path_buf();
    let Ok(bytes) = tokio::task::spawn_blocking(move || std::fs::read(&p))
        .await
        .unwrap_or_else(|e| Err(std::io::Error::other(e.to_string())))
    else {
        not_checked.push(HOSTS_NOT_CHECKED);
        return vec![];
    };
    let blocks = hosts_blocks(&String::from_utf8_lossy(&bytes));
    if blocks.is_empty() {
        return vec![];
    }
    let hosts: Vec<_> = blocks.iter().flat_map(|b| b.hosts.clone()).collect();
    let details = format!(
        "{}:\n{}",
        hosts_path.display(),
        blocks
            .iter()
            .map(|b| format!("{} {}", b.address, b.hosts.join(" ")))
            .collect::<Vec<_>>()
            .join("\n")
    );
    vec![
        super::tweak_issue(
            "tweak_hosts_blocks_windows",
            format!("The hosts file blocks {} Windows endpoint(s)", hosts.len()),
            (Severity::Warning, RiskScore::Medium),
            "Hosts entries block addresses Windows needs for updates, Store, activation, sign-in, connectivity probes, or CRL/OCSP checks. Telemetry entries are left alone.",
            details,
            "Comment out these entries after backing up the hosts file",
            vec![
                "Copy the hosts file to the WinMedic backup folder".into(),
                format!("Comment out the entries for {}", hosts.join(", ")),
                "ipconfig /flushdns".into(),
            ],
        )
        .with_benefit(RepairBenefit::WindowsParts)
        .with_selected(false),
    ]
}

/// Only endpoints Windows needs to work; telemetry blocking is left alone.
const WINDOWS_ENDPOINTS: &[&str] = &[
    "windowsupdate.com",
    "update.microsoft.com",
    "delivery.mp.microsoft.com",
    "download.microsoft.com",
    "displaycatalog.mp.microsoft.com",
    "licensing.mp.microsoft.com",
    "sls.microsoft.com",
    "msftconnecttest.com",
    "msftncsi.com",
    "login.live.com",
    "login.microsoftonline.com",
];

pub fn is_needed_endpoint(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if WINDOWS_ENDPOINTS
        .iter()
        .any(|s| host == *s || host.ends_with(&format!(".{s}")))
    {
        return true;
    }
    let Some((label, rest)) = host.split_once('.') else {
        return false;
    };
    rest.contains('.')
        && ["ocsp", "crl"].iter().any(|p| {
            label
                .strip_prefix(p)
                .is_some_and(|t| t.chars().all(|c| c.is_ascii_digit()))
        })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostsBlock {
    pub line: usize,
    pub address: String,
    pub hosts: Vec<String>,
    pub others: Vec<String>,
}

pub fn hosts_blocks(hosts: &str) -> Vec<HostsBlock> {
    hosts
        .lines()
        .enumerate()
        .filter_map(|(line, text)| block_on_line(line, text.as_bytes()))
        .collect()
}

const UTF8_BOM: &[u8] = &[0xEF, 0xBB, 0xBF];

fn line_fields(line: &[u8]) -> Vec<&[u8]> {
    let mut text = line;
    while let Some(rest) = text.strip_prefix(UTF8_BOM) {
        text = rest;
    }
    text.split(|&b| b == b'#')
        .next()
        .unwrap_or_default()
        .split(u8::is_ascii_whitespace)
        .filter(|f| !f.is_empty())
        .collect()
}

fn block_on_line(line: usize, text: &[u8]) -> Option<HostsBlock> {
    let fields = line_fields(text);
    let (address, names) = fields.split_first()?;
    let (hosts, others): (Vec<String>, Vec<String>) = names
        .iter()
        .map(|n| String::from_utf8_lossy(n).into_owned())
        .partition(|n| is_needed_endpoint(n));
    (!hosts.is_empty()).then_some(HostsBlock {
        line,
        address: String::from_utf8_lossy(address).into_owned(),
        hosts,
        others,
    })
}

/// Comments out blocking entries while preserving BOM, CP1252 bytes, line endings, and other names.
pub fn unblock_hosts(hosts: &[u8]) -> Vec<u8> {
    let (bom, body) = hosts.split_at(if hosts.starts_with(UTF8_BOM) { 3 } else { 0 });
    let file_nl: &[u8] = if body.windows(2).any(|p| p == b"\r\n") {
        b"\r\n"
    } else {
        b"\n"
    };
    let mut out = bom.to_vec();
    for (index, line) in body.split_inclusive(|&b| b == b'\n').enumerate() {
        let (text, eol) = split_eol(line);
        let Some(block) = block_on_line(index, text) else {
            out.extend_from_slice(line);
            continue;
        };
        out.extend_from_slice(b"# WinMedic unblocked: ");
        out.extend_from_slice(text.trim_ascii_end());
        if block.others.is_empty() {
            out.extend_from_slice(eol);
        } else {
            out.extend_from_slice(if eol.is_empty() { file_nl } else { eol });
            out.extend_from_slice(&active_remainder(text));
            out.extend_from_slice(eol);
        }
    }
    out
}

fn split_eol(line: &[u8]) -> (&[u8], &[u8]) {
    if let Some(t) = line.strip_suffix(b"\r\n") {
        (t, b"\r\n")
    } else if let Some(t) = line.strip_suffix(b"\n") {
        (t, b"\n")
    } else {
        (line, b"")
    }
}

fn active_remainder(text: &[u8]) -> Vec<u8> {
    let mut fields = line_fields(text).into_iter();
    let mut out = fields.next().unwrap_or_default().to_vec();
    for f in fields.filter(|f| !is_needed_endpoint(&String::from_utf8_lossy(f))) {
        out.push(b' ');
        out.extend_from_slice(f);
    }
    out
}

/// Atomic temp-and-rename replacement; clears `READONLY` temporarily if set.
pub(super) fn replace_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("winmedic-tmp");
    let mut f = std::fs::File::create(&tmp)?;
    if let Err(e) = f
        .write_all(bytes)
        .and_then(|_| f.flush())
        .and_then(|_| f.sync_all())
    {
        drop(f);
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    drop(f);
    let was_ro = match std::fs::metadata(path) {
        Ok(m) if m.permissions().readonly() => {
            let mut p = m.permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            p.set_readonly(false);
            std::fs::set_permissions(path, p).is_ok()
        }
        _ => false,
    };
    let res = std::fs::rename(&tmp, path);
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
        if was_ro && let Ok(m) = std::fs::metadata(path) {
            let mut p = m.permissions();
            p.set_readonly(true);
            let _ = std::fs::set_permissions(path, p);
        }
    }
    res
}

pub(super) fn fix_hosts_blocking(hosts_path: &Path, backup_dir: &Path) -> Result<String, String> {
    let original = std::fs::read(hosts_path).map_err(|e| {
        format!(
            "Could not read {} ({e}). Nothing was changed.",
            hosts_path.display()
        )
    })?;
    let blocks = hosts_blocks(&String::from_utf8_lossy(&original));
    if blocks.is_empty() {
        return Ok("The hosts file no longer blocks any Windows endpoint.".to_string());
    }
    let name = format!("hosts_{}.bak", chrono::Local::now().format("%Y%m%d_%H%M%S"));
    let backup = RegBackupManager::with_dir(backup_dir.to_path_buf())
        .save_copy(&name, &original)
        .map_err(|e| {
            format!("Aborted: the hosts file could not be backed up ({e}). Nothing was changed.")
        })?;
    let fixed = unblock_hosts(&original);
    if let Err(e) = replace_file(hosts_path, &fixed) {
        return Err(format!(
            "Could not write {} ({e}); the hosts file was not changed. Antivirus software often protects it. The backup is {}.",
            hosts_path.display(),
            backup.display()
        ));
    }
    let problem = match std::fs::read(hosts_path) {
        Err(e) => format!("The new hosts file could not be read back ({e})"),
        Ok(after) if after != fixed => "The new hosts file is not what was written".to_string(),
        Ok(after) if !hosts_blocks(&String::from_utf8_lossy(&after)).is_empty() => {
            "The hosts file was written but still blocks Windows endpoints".to_string()
        }
        Ok(_) => {
            let unblocked: Vec<String> = blocks.into_iter().flat_map(|b| b.hosts).collect();
            return Ok(format!(
                "Unblocked {} in the hosts file; the old file is saved as {}.",
                unblocked.join(", "),
                backup.display()
            ));
        }
    };
    Err(match replace_file(hosts_path, &original) {
        Ok(()) => format!(
            "{problem}, so the backup was copied back and the hosts file is as it was. The backup is {}.",
            backup.display()
        ),
        Err(e) => format!(
            "{problem}, and the backup could not be copied back ({e}). The hosts file has the new content; the original is in {}.",
            backup.display()
        ),
    })
}
