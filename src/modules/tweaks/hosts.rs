use std::io::Write;
use std::path::Path;

/// Hosts entries that take a Windows endpoint out of reach.
///
/// Only endpoints Windows needs to work are listed: updates, the Store's
/// catalog, activation, sign-in, the connectivity probe behind "No
/// internet", and certificate revocation. Telemetry endpoints are not, however
/// often hosts files block them: that is a privacy choice that breaks nothing.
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

/// Whether `host` is one Windows needs to reach.
pub fn is_needed_endpoint(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if WINDOWS_ENDPOINTS
        .iter()
        .any(|suffix| host == *suffix || host.ends_with(&format!(".{suffix}")))
    {
        return true;
    }
    // Certificate revocation: ocsp.digicert.com, crl3.digicert.com, ... A
    // blocked responder makes signature checks wait for a timeout instead of
    // an answer, which is slow app starts and failing update verification.
    let Some((label, rest)) = host.split_once('.') else {
        return false;
    };
    rest.contains('.')
        && ["ocsp", "crl"].iter().any(|prefix| {
            label
                .strip_prefix(prefix)
                .is_some_and(|tail| tail.chars().all(|c| c.is_ascii_digit()))
        })
}

/// One hosts line that maps at least one needed endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostsBlock {
    /// Index of the line in the file.
    pub line: usize,
    pub address: String,
    /// The needed endpoints on it.
    pub hosts: Vec<String>,
    /// The other names on it, which the repair keeps.
    pub others: Vec<String>,
}

/// The lines of a hosts file that map a needed endpoint anywhere at all: to
/// 0.0.0.0, to 127.0.0.1, or to a fixed address that is out of date the moment
/// the CDN behind the name moves.
pub fn hosts_blocks(hosts: &str) -> Vec<HostsBlock> {
    hosts
        .lines()
        .enumerate()
        .filter_map(|(line, text)| block_on_line(line, text.as_bytes()))
        .collect()
}

const UTF8_BOM: &[u8] = &[0xEF, 0xBB, 0xBF];

/// The fields of one hosts line: the text before a `#`, split at ASCII
/// whitespace, without a byte order mark in front. Judging a line and
/// rewriting it both start from these, so they agree on where each name ends.
fn line_fields(line: &[u8]) -> Vec<&[u8]> {
    let mut text = line;
    while let Some(rest) = text.strip_prefix(UTF8_BOM) {
        text = rest;
    }
    let text = text.split(|&b| b == b'#').next().unwrap_or_default();
    text.split(u8::is_ascii_whitespace)
        .filter(|field| !field.is_empty())
        .collect()
}

/// The block one line makes, if it maps a needed endpoint. Each name is
/// decoded on its own, leniently: a name with bytes that are not UTF-8 cannot
/// be a needed endpoint anyway.
fn block_on_line(line: usize, text: &[u8]) -> Option<HostsBlock> {
    let fields = line_fields(text);
    let (address, names) = fields.split_first()?;
    let (hosts, others): (Vec<String>, Vec<String>) = names
        .iter()
        .map(|name| String::from_utf8_lossy(name).into_owned())
        .partition(|name| is_needed_endpoint(name));
    (!hosts.is_empty()).then_some(HostsBlock {
        line,
        address: String::from_utf8_lossy(address).into_owned(),
        hosts,
        others,
    })
}

/// `hosts`, the bytes of a hosts file, with every blocking line commented out
/// and nothing else changed. A blocking line becomes `# WinMedic unblocked:`
/// followed by its own text; the names on it that are not needed stay active on
/// a line of their own. Every other byte is copied as it was: the byte order
/// mark, Windows-1252 text, and each line's own terminator (CRLF, LF, or none
/// on a last line).
pub fn unblock_hosts(hosts: &[u8]) -> Vec<u8> {
    let (bom, body) = hosts.split_at(if hosts.starts_with(UTF8_BOM) {
        UTF8_BOM.len()
    } else {
        0
    });
    let file_newline: &[u8] = if body.windows(2).any(|pair| pair == b"\r\n") {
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
            // A last line without a terminator still needs one before the names that stay.
            out.extend_from_slice(if eol.is_empty() { file_newline } else { eol });
            out.extend_from_slice(&active_remainder(text));
            out.extend_from_slice(eol);
        }
    }
    out
}

/// A line's text and its terminator: CRLF, LF, or nothing on a last line.
fn split_eol(line: &[u8]) -> (&[u8], &[u8]) {
    if let Some(text) = line.strip_suffix(b"\r\n") {
        (text, b"\r\n")
    } else if let Some(text) = line.strip_suffix(b"\n") {
        (text, b"\n")
    } else {
        (line, b"")
    }
}

/// The address and the names of a blocking line that are not needed, as the
/// bytes of the original line, joined by single spaces.
fn active_remainder(text: &[u8]) -> Vec<u8> {
    let mut fields = line_fields(text).into_iter();
    let mut out = fields.next().unwrap_or_default().to_vec();
    for field in fields.filter(|field| !is_needed_endpoint(&String::from_utf8_lossy(field))) {
        out.push(b' ');
        out.extend_from_slice(field);
    }
    out
}

/// Replaces the file at `path` with `bytes` in one step. The bytes are written
/// and synced to `path.winmedic-tmp` beside it, which is then renamed over
/// `path`. The rename either happens or it does not, so `path` is always either
/// the old file or the new one. If `path` has `FILE_ATTRIBUTE_READONLY` set,
/// the attribute is cleared before the rename and restored if the rename fails.
/// A failure removes the temp file.
pub(super) fn replace_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("winmedic-tmp");
    if let Err(e) = write_synced(&tmp, bytes) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }

    let was_readonly = match std::fs::metadata(path) {
        Ok(meta) if meta.permissions().readonly() => {
            let mut perms = meta.permissions();
            // Windows-only crate: `set_readonly(false)` only clears
            // `FILE_ATTRIBUTE_READONLY` without altering NTFS ACLs (the Unix
            // world-writable hazard does not apply).
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            std::fs::set_permissions(path, perms).is_ok()
        }
        _ => false,
    };

    let renamed = std::fs::rename(&tmp, path);
    if renamed.is_err() {
        let _ = std::fs::remove_file(&tmp);
        if was_readonly && let Ok(meta) = std::fs::metadata(path) {
            let mut perms = meta.permissions();
            perms.set_readonly(true);
            let _ = std::fs::set_permissions(path, perms);
        }
    }
    renamed
}

fn write_synced(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = std::fs::File::create(path)?;
    file.write_all(bytes)?;
    file.flush()?;
    file.sync_all()
}
