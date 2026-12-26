//! Decode child-process output bytes (UTF-16LE, UTF-8, or OEM/ANSI code page).

use super::progress::percent;

/// Code page a console tool writes into a pipe when not UTF-8 or UTF-16.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodePage {
    Oem,
    Ansi,
}

impl CodePage {
    pub fn of(program: &str) -> Self {
        let name = program.rsplit(['\\', '/']).next().unwrap_or(program);
        let stem = name.split('.').next().unwrap_or(name);
        if stem.eq_ignore_ascii_case("wevtutil") || stem.eq_ignore_ascii_case("pnputil") {
            CodePage::Ansi
        } else {
            CodePage::Oem
        }
    }
}

/// Decode a complete output buffer using the OEM code page for non-UTF-8 lines.
pub fn decode_output(bytes: &[u8]) -> String {
    decode_output_in(bytes, CodePage::Oem)
}

/// Decode a complete output buffer using `page` for non-UTF-8, non-UTF-16 lines.
pub fn decode_output_in(bytes: &[u8], page: CodePage) -> String {
    if looks_like_utf16le(bytes) {
        return decode_utf16le(bytes);
    }
    let bytes = bytes.strip_prefix(UTF8_BOM).unwrap_or(bytes);
    bytes
        .split_inclusive(|&b| b == b'\n')
        .map(|line| decode_byte_line(line, page))
        .collect()
}

const UTF8_BOM: &[u8] = &[0xEF, 0xBB, 0xBF];

/// Splits a stream of output bytes into decoded lines, locking UTF-16LE once distinguishable.
#[derive(Debug)]
pub struct LineDecoder {
    utf16: Option<bool>,
    page: CodePage,
    pending: Vec<u8>,
}

impl Default for LineDecoder {
    fn default() -> Self {
        Self::with_code_page(CodePage::Oem)
    }
}

impl LineDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_code_page(page: CodePage) -> Self {
        Self {
            utf16: None,
            page,
            pending: Vec::new(),
        }
    }

    pub fn push(&mut self, chunk: &[u8]) -> Vec<String> {
        self.pending.extend_from_slice(chunk);
        if self.utf16.is_none() {
            self.utf16 = detect_utf16le_streaming(&self.pending);
        }
        let Some(utf16) = self.utf16 else {
            return Vec::new();
        };

        let mut lines = Vec::new();
        loop {
            let end = if utf16 {
                self.pending
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .position(|unit| *unit == [b'\n', 0])
                    .map(|unit| (unit * 2, 2))
            } else {
                self.pending
                    .iter()
                    .position(|&b| b == b'\n')
                    .map(|at| (at, 1))
            };
            let Some((at, newline_len)) = end else {
                break;
            };
            let line: Vec<u8> = self.pending.drain(..at + newline_len).take(at).collect();
            lines.push(self.decode_line(&line));
        }
        lines
    }

    pub fn finish(mut self) -> Option<String> {
        if self.pending.is_empty() {
            return None;
        }
        if self.utf16.is_none() {
            self.utf16 = Some(looks_like_utf16le(&self.pending));
        }
        let rest = std::mem::take(&mut self.pending);
        Some(self.decode_line(&rest))
    }

    pub fn progress(&self) -> Option<String> {
        let utf16 = self.utf16?;
        let mut start = self.pending.len().saturating_sub(PROGRESS_TAIL);
        if utf16 {
            start += start % 2;
        } else {
            while start > 0 && start < self.pending.len() && (self.pending[start] & 0xC0) == 0x80 {
                start += 1;
            }
        }
        let tail = &self.pending[start..];
        let text = if utf16 {
            decode_utf16le(tail)
        } else {
            // Trim after the last `\r` so a split UTF-8 char doesn't taint earlier redraws.
            let last_cr = tail.iter().rposition(|&b| b == b'\r')?;
            decode_byte_line(&tail[..=last_cr], self.page)
        };
        text.rsplit('\r')
            .skip(1)
            .map(str::trim)
            .find(|redraw| percent(redraw).is_some())
            .map(str::to_string)
    }

    fn decode_line(&self, line: &[u8]) -> String {
        let text = if self.utf16 == Some(true) {
            decode_utf16le(line)
        } else {
            decode_byte_line(line.strip_prefix(UTF8_BOM).unwrap_or(line), self.page)
        };
        shown(&text).to_string()
    }
}

const PROGRESS_TAIL: usize = 1024;

fn shown(text: &str) -> &str {
    let text = text.trim_end_matches('\r');
    text.rsplit('\r')
        .find(|redraw| !redraw.trim().is_empty())
        .unwrap_or(text)
}

/// Delay committing to byte mode until enough evidence arrives so small
/// non-Latin UTF-16LE chunks do not lock in as OEM/ANSI.
fn detect_utf16le_streaming(bytes: &[u8]) -> Option<bool> {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        return Some(true);
    }
    if bytes.starts_with(UTF8_BOM) {
        return Some(false);
    }
    if bytes.len() < 2 {
        return None;
    }
    let units = bytes.as_chunks::<2>().0;
    let mut ascii_range = false;
    for unit in units.iter().take(128) {
        if *unit == [0, 0] {
            return Some(false);
        }
        if unit[1] == 0 && unit[0] != 0 {
            ascii_range = true;
        }
    }
    if ascii_range {
        return Some(true);
    }
    if bytes.len() >= 256 || looks_like_byte_stream_break(bytes, units) {
        return Some(false);
    }
    None
}

/// True if a short buffer without `[xx, 0x00]` units shows an unambiguous byte-stream break.
fn looks_like_byte_stream_break(bytes: &[u8], units: &[[u8; 2]]) -> bool {
    if bytes
        .iter()
        .any(|&b| (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')) || b == 0x7F)
    {
        return false;
    }
    // Exclude pure high-byte 0x0A/0x0D scripts (Gurmukhi/Gujarati/Malayalam/Sinhala);
    // U+0A0D is unassigned so `[0x0D, 0x0A]` is genuine CRLF.
    let all_hi_lf = !units.is_empty() && units.iter().all(|u| u[1] == b'\n' && u[0] != b'\r');
    let all_hi_cr = !units.is_empty() && units.iter().all(|u| u[1] == b'\r');
    if all_hi_lf || all_hi_cr {
        return false;
    }
    if bytes.windows(2).any(|w| w == b"\r\n") {
        return true;
    }
    let mut start = 0;
    while let Some(rel) = bytes[start..].iter().position(|&b| b == b'\n') {
        let lf = start + rel;
        let line = &bytes[start..lf];
        if line.len() >= 2 && !line.contains(&b'\r') {
            if lf % 2 == 1 {
                return true;
            }
            if looks_like_byte_line(line) && (lf + 1 == bytes.len() || line.len() >= 12) {
                return true;
            }
        }
        start = lf + 1;
    }
    // Require a percentage before bare `\r` to avoid locking on CJK `[0x0D, hi]`.
    if let Some(last_cr) = bytes.iter().rposition(|&b| b == b'\r')
        && last_cr >= 2
        && percent(&String::from_utf8_lossy(&bytes[..last_cr])).is_some()
    {
        return true;
    }
    false
}

fn looks_like_byte_line(line: &[u8]) -> bool {
    if std::str::from_utf8(line).is_ok() {
        return true;
    }
    let ascii_printable = line
        .iter()
        .filter(|&&b| (0x20..=0x7E).contains(&b) || b == b'\t')
        .count();
    line.len() >= 4 && ascii_printable * 4 >= line.len() * 3
}

/// True for BOM or non-zero `[xx, 0x00]` units without any `[0x00, 0x00]` unit.
fn looks_like_utf16le(bytes: &[u8]) -> bool {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        return true;
    }
    let mut units = bytes.as_chunks::<2>().0.iter().take(128);
    let mut ascii_range = false;
    units.all(|unit| {
        ascii_range |= unit[1] == 0 && unit[0] != 0;
        *unit != [0, 0]
    }) && ascii_range
}

fn decode_utf16le(bytes: &[u8]) -> String {
    let bytes = bytes.strip_prefix(&[0xFF, 0xFE]).unwrap_or(bytes);
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&unit| u16::from_le_bytes(unit))
        .collect();
    String::from_utf16_lossy(&units)
}

fn decode_byte_line(line: &[u8], page: CodePage) -> String {
    match std::str::from_utf8(line) {
        Ok(text) => text.to_string(),
        Err(_) => code_page_to_string(line, page),
    }
}

#[cfg(windows)]
fn code_page_to_string(bytes: &[u8], page: CodePage) -> String {
    use windows_sys::Win32::Globalization::{CP_ACP, CP_OEMCP, MultiByteToWideChar};

    let code_page = match page {
        CodePage::Oem => CP_OEMCP,
        CodePage::Ansi => CP_ACP,
    };
    let Ok(len) = i32::try_from(bytes.len()) else {
        return String::from_utf8_lossy(bytes).into_owned();
    };
    if len == 0 {
        return String::new();
    }
    // SAFETY: first call queries required UTF-16 length; second writes into exact-sized buffer.
    unsafe {
        let needed =
            MultiByteToWideChar(code_page, 0, bytes.as_ptr(), len, std::ptr::null_mut(), 0);
        if needed <= 0 {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        let mut wide = vec![0u16; needed as usize];
        let written =
            MultiByteToWideChar(code_page, 0, bytes.as_ptr(), len, wide.as_mut_ptr(), needed);
        if written <= 0 {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        String::from_utf16_lossy(&wide[..written as usize])
    }
}

#[cfg(not(windows))]
fn code_page_to_string(bytes: &[u8], _page: CodePage) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    const DISM_DE: &[u8] =
        include_bytes!("../../tests/fixtures/console/dism_elevation_required_de.bin");
    const SFC_DE: &[u8] =
        include_bytes!("../../tests/fixtures/console/sfc_elevation_required_de.bin");
    const NETSH_DE: &[u8] =
        include_bytes!("../../tests/fixtures/console/netsh_winsock_catalog_de.bin");
    const POWERSHELL_UTF8: &[u8] =
        include_bytes!("../../tests/fixtures/console/powershell_utf8.bin");
    const DISM_PROGRESS: &[u8] =
        include_bytes!("../../tests/fixtures/console/dism_scanhealth_progress.bin");
    const SFC_PROGRESS: &[u8] =
        include_bytes!("../../tests/fixtures/console/sfc_verifyonly_progress_de.bin");
    const PNPUTIL_DE: &[u8] =
        include_bytes!("../../tests/fixtures/console/pnputil_restart_device_denied_de.bin");
    const WEVTUTIL_DE: &[u8] =
        include_bytes!("../../tests/fixtures/events/wevtutil_wu_installed_19_de.bin");

    fn utf16(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn code_pages_and_bom_decode_real_fixtures() {
        assert_eq!(CodePage::of("pnputil.exe"), CodePage::Ansi);
        assert_eq!(
            CodePage::of(r"C:\Windows\System32\wevtutil.exe"),
            CodePage::Ansi
        );
        assert_eq!(CodePage::of("WEVTUTIL"), CodePage::Ansi);
        assert_eq!(CodePage::of("dism.exe"), CodePage::Oem);

        assert!(decode_output_in(PNPUTIL_DE, CodePage::Ansi).contains("nicht neu gestartet"));
        assert!(decode_output_in(WEVTUTIL_DE, CodePage::Ansi).contains("Update für Microsoft"));
        assert!(!decode_output(WEVTUTIL_DE).contains("für"));
        let dism = decode_output(DISM_DE);
        assert!(!dism.contains('\u{FFFD}') && dism.contains("Ausführen von DISM"));
        let sfc = decode_output(SFC_DE);
        assert!(sfc.contains("Administrator angemeldet") && !sfc.contains('\0'));

        assert_eq!(decode_output(POWERSHELL_UTF8).trim(), "Grüße Ä");
        assert!(decode_output(NETSH_DE).contains("Max. Adresslänge"));
        assert_eq!(decode_output(b"\xEF\xBB\xBFok\r\n"), "ok\r\n");
        assert_eq!(decode_output(b""), "");
        assert_eq!(LineDecoder::new().finish(), None);
    }

    #[test]
    fn line_decoder_streams_utf16_oem_ansi_and_progress_fixtures() {
        let mut sfc = LineDecoder::new();
        let mut lines: Vec<String> = SFC_DE.chunks(7).flat_map(|c| sfc.push(c)).collect();
        lines.extend(sfc.finish());
        assert!(
            lines
                .iter()
                .any(|l| l == "ausführen, um das SFC-Hilfsprogramm verwenden zu können.")
        );
        assert!(
            lines
                .iter()
                .all(|l| !l.contains('\0') && !l.ends_with('\r'))
        );

        let mut dism = LineDecoder::new();
        let mut dlines = dism.push(DISM_DE);
        dlines.extend(dism.finish());
        let djoined = dlines.join("\n");
        assert!(
            djoined.contains("erhöhte Rechte erforderlich") && djoined.contains("abzuschließen")
        );

        let mut pnp = LineDecoder::with_code_page(CodePage::Ansi);
        let mut plines = pnp.push(PNPUTIL_DE);
        plines.extend(pnp.finish());
        assert!(
            plines
                .join("\n")
                .contains("Gerät konnte nicht neu gestartet werden")
        );

        let mut dprog = LineDecoder::new();
        let mut dp: Vec<String> = DISM_PROGRESS
            .chunks(64)
            .flat_map(|c| dprog.push(c))
            .collect();
        dp.extend(dprog.finish());
        assert!(dp.iter().all(|l| !l.contains('\r')));
        let steps: Vec<f32> = dp.iter().filter_map(|l| percent(l)).collect();
        assert_eq!(
            (steps.len(), steps[0], *steps.last().unwrap()),
            (118, 4.9, 100.0)
        );
        assert!(steps.windows(2).all(|p| p[0] <= p[1]));

        let mut sprog = LineDecoder::new();
        let (mut sp, mut seen) = (Vec::new(), Vec::new());
        for block in [
            &SFC_PROGRESS[..4104],
            &SFC_PROGRESS[4104..8200],
            &SFC_PROGRESS[8200..12296],
        ] {
            sp.extend(sprog.push(block));
            seen.extend(sprog.progress());
        }
        assert_eq!(
            seen,
            [
                "Überprüfung 26 % abgeschlossen.",
                "Überprüfung 55 % abgeschlossen.",
                "Überprüfung 83 % abgeschlossen.",
            ]
        );
        sp.extend(sprog.push(&SFC_PROGRESS[12296..]));
        sp.extend(sprog.finish());
        assert!(sp.iter().all(|l| !l.contains('\r')));
        assert!(sp.iter().any(|l| l == "Überprüfung 100 % abgeschlossen."));
        assert!(
            sp.iter()
                .any(|l| l.contains("Integritätsverletzungen gefunden"))
        );
    }

    #[test]
    fn non_latin_utf16le_detection_and_streaming() {
        for text in [
            "\r\n\u{41d}\u{430}\u{447}\u{430}\u{442}\u{43e} \u{441}\u{43a}\u{430}\u{43d}\u{438}\u{440}\u{43e}\u{432}\u{430}\u{43d}\u{438}\u{435}.\r\n",
            "\r\n\u{30b7}\u{30b9}\u{30c6}\u{30e0} \u{30b9}\u{30ad}\u{30e3}\u{30f3}\u{3002}\r\n",
        ] {
            assert_eq!(decode_output(&utf16(text)), text);
        }
        for not_utf16 in [DISM_DE, NETSH_DE, b"ok\r\n", &[0; 64], b""] {
            assert!(!looks_like_utf16le(not_utf16));
        }
        // CJK, Czech, Gurmukhi, Malayalam contain 0x0A or 0x0D bytes inside UTF-16LE units.
        for (case, line) in [
            (
                "cyrillic",
                "\u{41f}\u{440}\u{43e}\u{432}\u{435}\u{440}\u{43a}\u{430} 50%",
            ),
            ("cjk_bu", "\u{4E0D}\u{80FD}\u{9A8C}\u{8BC1} 50%"),
            ("cjk_shang", "\u{4E0A}\u{4F20}\u{5B8C}\u{6210} 50%"),
            ("czech", "\u{010D}ek\u{00E1}n\u{00ED} 50%"),
            ("gurmukhi", "\u{0A38}\u{0A3F}\u{0A38}\u{0A1F}\u{0A2E} 50%"),
            ("malayalam", "\u{0D38}\u{0D0A} 50%"),
        ] {
            let payload = utf16(&format!("{line}\r\n"));
            for chunk_size in [2, 4] {
                let mut dec = LineDecoder::new();
                let mut out: Vec<String> = payload
                    .chunks(chunk_size)
                    .flat_map(|c| dec.push(c))
                    .collect();
                out.extend(dec.finish());
                assert_eq!(out, vec![line], "{case} chunk={chunk_size}");
            }
            let prog = utf16(&format!("{line}\r{line}!\r"));
            let mut dec = LineDecoder::new();
            for c in prog.chunks(4) {
                dec.push(c);
            }
            assert_eq!(dec.progress().as_deref(), Some(format!("{line}!").as_str()));
        }
    }

    #[test]
    fn line_decoder_partial_redraw_progress_utf8_boundary_and_byte_detection() {
        let mut dec = LineDecoder::new();
        assert_eq!(dec.push(b"first\r\nsec"), vec!["first".to_string()]);
        assert!(dec.push(b"ond").is_empty());
        assert_eq!(dec.finish().as_deref(), Some("second"));

        let mut dec = LineDecoder::new();
        assert_eq!(
            dec.push(b"[=   10.0%   ]\r[==  20.0%   ]\r\nDone.\r\n"),
            vec!["[==  20.0%   ]".to_string(), "Done.".to_string()]
        );

        let mut dec = LineDecoder::new();
        dec.push(b"Beginning system scan.");
        assert_eq!(dec.progress(), None);

        // Progress tail truncation must not split a multi-byte UTF-8 char.
        let mut data = b"\xC3\x9Cberpr\xC3\xBCfung 10%\r".to_vec();
        data.extend_from_slice(&"ü".repeat(600).into_bytes());
        data.extend_from_slice("\rÜberprüfung 85% fertig\rÜber".as_bytes());
        data.push(0xC3);
        let mut dec = LineDecoder::new();
        dec.push(&data);
        assert_eq!(dec.progress().as_deref(), Some("Überprüfung 85% fertig"));

        for (case, page, input) in [
            ("ascii_crlf", CodePage::Oem, &b"ok\r\n"[..]),
            ("ascii_lf", CodePage::Oem, b"first\nsecond\n"),
            ("utf8_lf", CodePage::Oem, "Grüße Ä\n".as_bytes()),
            ("oem_cp850", CodePage::Oem, b"Ausf\x81hren\n"),
            ("ansi_cp1252", CodePage::Ansi, b"Ger\xe4t bereit\r\n"),
        ] {
            assert_eq!(detect_utf16le_streaming(input), Some(false), "{case}");
            let mut d = LineDecoder::with_code_page(page);
            assert!(!d.push(input).is_empty(), "{case}");
        }
        assert_eq!(detect_utf16le_streaming(b"[= 10.0% ]\r"), Some(false));
        let mut d = LineDecoder::new();
        assert!(d.push(b"[= 10.0% ]\r").is_empty());
        assert_eq!(d.progress().as_deref(), Some("[= 10.0% ]"));
    }
}
