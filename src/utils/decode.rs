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

    // Captured from real tools on a German Windows 11, byte for byte as they
    // arrive through the pipe. See tests/fixtures/README.md.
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

    #[test]
    fn wevtutil_and_pnputil_write_in_the_ansi_code_page() {
        assert_eq!(CodePage::of("pnputil.exe"), CodePage::Ansi);
        assert_eq!(
            CodePage::of(r"C:\Windows\System32\wevtutil.exe"),
            CodePage::Ansi
        );
        assert_eq!(CodePage::of("WEVTUTIL"), CodePage::Ansi);
        assert_eq!(CodePage::of("dism.exe"), CodePage::Oem);

        // The ANSI code page decides these, so they only hold where it has
        // the German letters and the en dash in it (1252 does).
        let pnputil = decode_output_in(PNPUTIL_DE, CodePage::Ansi);
        assert!(
            pnputil.contains("Gerät konnte nicht neu gestartet werden"),
            "{pnputil}"
        );
        let wevtutil = decode_output_in(WEVTUTIL_DE, CodePage::Ansi);
        assert!(
            wevtutil.contains(
                "Security Intelligence-Update für Microsoft Defender Antivirus – KB2267602"
            ),
            "{wevtutil}"
        );
        // Read in the OEM code page, as all output was before, the ü is lost
        // ("f³r" in 850, "fⁿr" in 437).
        assert!(!decode_output(WEVTUTIL_DE).contains("für"));
    }

    #[test]
    fn dism_output_in_the_oem_code_page_keeps_its_umlauts() {
        // The OEM code page decides this one, so it only holds where that is a
        // Latin code page with the German letters in it (437 and 850 both are).
        let text = decode_output(DISM_DE);
        assert!(!text.contains('\u{FFFD}'), "{text}");
        assert!(text.contains("Ausführen von DISM"), "{text}");
        assert!(text.contains("erhöhte Rechte"), "{text}");
    }

    #[test]
    fn sfc_output_is_recognised_as_utf16() {
        let text = decode_output(SFC_DE);
        assert!(
            text.contains("Sie müssen als Administrator angemeldet sein"),
            "{text}"
        );
        assert!(!text.contains('\0'));
    }

    /// #277. SFC on a Windows whose language is not written in Latin
    /// letters: only line ends, spaces, digits and punctuation have a zero
    /// high byte. Constructed: no such Windows was at hand.
    #[test]
    fn utf16_in_a_script_that_is_not_latin_is_recognised() {
        let utf16 =
            |text: &str| -> Vec<u8> { text.encode_utf16().flat_map(u16::to_le_bytes).collect() };
        let russian = "\r\n\u{41d}\u{430}\u{447}\u{430}\u{442}\u{43e} \u{441}\u{43a}\u{430}\u{43d}\u{438}\u{440}\u{43e}\u{432}\u{430}\u{43d}\u{438}\u{435} \u{441}\u{438}\u{441}\u{442}\u{435}\u{43c}\u{44b}.\r\n";
        let japanese = "\r\n\u{30b7}\u{30b9}\u{30c6}\u{30e0} \u{30b9}\u{30ad}\u{30e3}\u{30f3}\u{3092}\u{958b}\u{59cb}\u{3057}\u{3066}\u{3044}\u{307e}\u{3059}\u{3002}\r\n";
        for text in [russian, japanese] {
            assert_eq!(decode_output(&utf16(text)), text);
        }

        // The stream SFC writes, a line and then a bar it redraws.
        let progress = "\u{41f}\u{440}\u{43e}\u{432}\u{435}\u{440}\u{43a}\u{430} 5% \u{437}\u{430}\u{432}\u{435}\u{440}\u{448}\u{435}\u{43d}\u{430}.";
        let mut decoder = LineDecoder::new();
        let lines = decoder.push(&utf16(&format!("{russian}\r\n{progress}\r")));
        assert_eq!(lines[1], russian.trim());
        assert_eq!(decoder.progress().as_deref(), Some(progress));

        // Byte encodings stay what they are: they hold no NUL, and bytes
        // that are all zero are no text.
        assert!(!looks_like_utf16le(DISM_DE));
        assert!(!looks_like_utf16le(NETSH_DE));
        assert!(!looks_like_utf16le(b"ok\r\n"));
        assert!(!looks_like_utf16le(&[0; 64]));
        assert!(!looks_like_utf16le(b""));
    }

    #[test]
    fn utf8_output_is_taken_as_it_is() {
        assert_eq!(decode_output(POWERSHELL_UTF8).trim(), "Grüße Ä");
        let netsh = decode_output(NETSH_DE);
        assert!(netsh.contains("Max. Adresslänge"), "netsh writes UTF-8");
    }

    #[test]
    fn a_utf8_byte_order_mark_is_dropped() {
        assert_eq!(decode_output(b"\xEF\xBB\xBFok\r\n"), "ok\r\n");
    }

    #[test]
    fn the_line_decoder_splits_utf16_on_its_own_newline() {
        let mut decoder = LineDecoder::new();
        let mut lines = Vec::new();
        // Fed in awkward pieces, the way a pipe hands them over.
        for chunk in SFC_DE.chunks(7) {
            lines.extend(decoder.push(chunk));
        }
        lines.extend(decoder.finish());
        assert!(
            lines
                .iter()
                .any(|l| l == "ausführen, um das SFC-Hilfsprogramm verwenden zu können."),
            "{lines:?}"
        );
        assert!(
            lines
                .iter()
                .all(|l| !l.contains('\0') && !l.ends_with('\r'))
        );
    }

    #[test]
    fn the_line_decoder_keeps_reading_past_an_oem_line() {
        let mut decoder = LineDecoder::new();
        let mut lines = decoder.push(DISM_DE);
        lines.extend(decoder.finish());
        let joined = lines.join("\n");
        // The old line reader stopped at the first line that was not UTF-8,
        // which here is the very one that says what went wrong.
        assert!(joined.contains("erhöhte Rechte erforderlich"), "{joined}");
        assert!(joined.contains("abzuschließen"), "{joined}");
    }

    #[test]
    fn a_trailing_partial_line_is_not_lost() {
        let mut decoder = LineDecoder::new();
        assert_eq!(decoder.push(b"first\r\nsec"), vec!["first".to_string()]);
        assert_eq!(decoder.push(b"ond"), Vec::<String>::new());
        assert_eq!(decoder.finish().as_deref(), Some("second"));
    }

    fn utf16(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn a_redrawn_line_is_what_the_console_shows() {
        let mut decoder = LineDecoder::new();
        assert_eq!(
            decoder.push(b"[=   10.0%   ]\r[==  20.0%   ]\r\nDone.\r\n"),
            vec!["[==  20.0%   ]".to_string(), "Done.".to_string()]
        );
    }

    #[test]
    fn progress_arrives_before_its_line_ends() {
        let mut decoder = LineDecoder::new();
        assert_eq!(
            decoder
                .push(b"Image Version: 10.0\r\n\r\n[=   10.0%   ]\r[==  2")
                .len(),
            2
        );
        assert_eq!(decoder.progress().as_deref(), Some("[=   10.0%   ]"));
        decoder.push(b"0.0%   ]\r");
        assert_eq!(decoder.progress().as_deref(), Some("[==  20.0%   ]"));
    }

    #[test]
    fn utf16_progress_arrives_before_its_line_ends() {
        let mut decoder = LineDecoder::new();
        let bytes = utf16("\r\nVerification 5% complete.\rVerification 6% complete.\r");
        for chunk in bytes.chunks(5) {
            decoder.push(chunk);
        }
        assert_eq!(
            decoder.progress().as_deref(),
            Some("Verification 6% complete.")
        );
    }

    /// Into a pipe, DISM writes each step of its bar as a line of its own,
    /// `\r[==  4.9%  ] \r\n`, flushed as it goes, in 64-byte pieces.
    #[test]
    fn dism_writes_every_step_of_its_bar_as_a_line() {
        let mut decoder = LineDecoder::new();
        let mut lines = Vec::new();
        for chunk in DISM_PROGRESS.chunks(64) {
            lines.extend(decoder.push(chunk));
        }
        lines.extend(decoder.finish());

        assert!(lines.iter().all(|l| !l.contains('\r')), "{lines:?}");
        let steps: Vec<f32> = lines.iter().filter_map(|l| percent(l)).collect();
        assert_eq!(steps.len(), 118);
        assert_eq!((steps[0], steps[117]), (4.9, 100.0));
        assert!(steps.windows(2).all(|pair| pair[0] <= pair[1]));
        assert_eq!(
            lines[lines.len() - 2..],
            [
                "The component store is repairable.",
                "The operation completed successfully."
            ]
        );
    }

    /// SFC redraws its progress within one line and ends it at 100 %. Into
    /// a pipe it writes in 4 KB blocks, fed here as they arrived; each shows
    /// how far SFC had got long before the line was finished. The first block
    /// ends in the middle of "Überprüfung 27 % abgeschl", so it reports 26.
    #[test]
    fn sfc_progress_is_seen_block_by_block() {
        let mut decoder = LineDecoder::new();
        let mut lines = Vec::new();
        let mut seen = Vec::new();
        for block in [
            &SFC_PROGRESS[..4104],
            &SFC_PROGRESS[4104..8200],
            &SFC_PROGRESS[8200..12296],
        ] {
            lines.extend(decoder.push(block));
            seen.extend(decoder.progress());
        }
        assert_eq!(
            seen,
            [
                "Überprüfung 26 % abgeschlossen.",
                "Überprüfung 55 % abgeschlossen.",
                "Überprüfung 83 % abgeschlossen.",
            ]
        );

        lines.extend(decoder.push(&SFC_PROGRESS[12296..]));
        lines.extend(decoder.finish());
        assert!(lines.iter().all(|l| !l.contains('\r')), "{lines:?}");
        assert!(
            lines
                .iter()
                .any(|l| l == "Überprüfung 100 % abgeschlossen.")
        );
        assert!(
            lines
                .iter()
                .any(|l| l.contains("Integritätsverletzungen gefunden"))
        );
    }

    #[test]
    fn a_line_without_a_percentage_shows_no_progress() {
        let mut decoder = LineDecoder::new();
        decoder.push(b"Beginning system scan.");
        assert_eq!(decoder.progress(), None);
    }

    #[test]
    fn empty_output_decodes_to_nothing() {
        assert_eq!(decode_output(b""), "");
        assert_eq!(LineDecoder::new().finish(), None);
    }

    #[test]
    fn non_latin_utf16le_in_small_chunks_does_not_lock_in_as_bytes() {
        // First chunk is pure Cyrillic UTF-16LE with no BOM and no ASCII/NUL bytes.
        let full = utf16("\u{41f}\u{440}\u{43e}\u{432}\u{435}\u{440}\u{43a}\u{430} 50%\r\n");
        let mut decoder = LineDecoder::new();
        let mut lines = Vec::new();
        // Feed 4 bytes at a time: first 4 bytes are [0x1F, 0x04, 0x40, 0x04] (no zero high byte!).
        for chunk in full.chunks(4) {
            lines.extend(decoder.push(chunk));
        }
        lines.extend(decoder.finish());
        assert_eq!(
            lines,
            vec!["\u{41f}\u{440}\u{43e}\u{432}\u{435}\u{440}\u{43a}\u{430} 50%"]
        );
    }

    #[test]
    fn line_decoder_respects_ansi_code_page() {
        let mut decoder = LineDecoder::with_code_page(CodePage::Ansi);
        let mut lines = decoder.push(PNPUTIL_DE);
        lines.extend(decoder.finish());
        let joined = lines.join("\n");
        assert!(
            joined.contains("Gerät konnte nicht neu gestartet werden"),
            "{joined}"
        );
    }

    #[test]
    fn progress_does_not_slice_mid_utf8_char_into_mojibake() {
        let mut decoder = LineDecoder::new();
        // Push > PROGRESS_TAIL bytes of multi-byte UTF-8 so `len - PROGRESS_TAIL`
        // lands inside a 2-byte UTF-8 character (`ü` = C3 BC).
        let mut data = Vec::new();
        data.extend_from_slice("Überprüfung 10%\r".as_bytes());
        // Pad with 1-byte offset + multi-byte chars so tail boundary cuts inside `ü`.
        data.extend_from_slice(&"ü".repeat(600).into_bytes());
        data.extend_from_slice("\rÜberprüfung 85% fertig\rÜber".as_bytes());
        // Append an orphan first byte of a 2-byte UTF-8 char after the last `\r`.
        data.push(0xC3);

        decoder.push(&data);
        assert_eq!(
            decoder.progress().as_deref(),
            Some("Überprüfung 85% fertig")
        );
    }

    #[test]
    fn non_latin_utf16le_with_lf_or_cr_bytes_streams_and_reports_progress() {
        let line_cases = [
            // CJK `'不'` (U+4E0D -> [0x0D, 0x4E]) and `'上'` (U+4E0A -> [0x0A, 0x4E])
            ("cjk_bu_neng", "\u{4E0D}\u{80FD}\u{9A8C}\u{8BC1} 50%"),
            (
                "cjk_zhao_bu_dao",
                "\u{627E}\u{4E0D}\u{5230}\u{8BF7}\u{6C42} 50%",
            ),
            ("cjk_bu_shang", "\u{4E0D}\u{4E0A} 50%"),
            ("cjk_shang_chuan", "\u{4E0A}\u{4F20}\u{5B8C}\u{6210} 50%"),
            ("cjk_shang_hai", "\u{4E0A}\u{6D77} 50%"),
            ("cjk_wu_fa_shang", "\u{65E0}\u{6CD5}\u{4E0A}\u{4F20} 50%"),
            // Czech `'č'` (U+010D -> [0x0D, 0x01])
            ("czech_cekani", "\u{010D}ek\u{00E1}n\u{00ED} 50%"),
            ("czech_crs", "\u{010D}\u{0159}\u{0161} 50%"),
            // Gurmukhi (U+0Axx -> odd byte 0x0A)
            (
                "gurmukhi_system",
                "\u{0A38}\u{0A3F}\u{0A38}\u{0A1F}\u{0A2E} 50%",
            ),
            (
                "gurmukhi_punjabi",
                "\u{0A2A}\u{0A70}\u{0A1C}\u{0A3E}\u{0A2C}\u{0A40} 50%",
            ),
            // Malayalam (U+0Dxx -> odd byte 0x0D, including U+0D0A creating 0x0D 0x0A across units)
            (
                "malayalam_system",
                "\u{0D38}\u{0D3F}\u{0D38}\u{0D4D}\u{0D31}\u{0D4D}\u{0D31}\u{0D02} 50%",
            ),
            (
                "malayalam_kerala",
                "\u{0D15}\u{0D47}\u{0D30}\u{0D33}\u{0D02} 50%",
            ),
            ("malayalam_sa_uu", "\u{0D38}\u{0D0A} 50%"),
        ];

        for (case, expected_line) in line_cases {
            let payload = utf16(&format!("{expected_line}\r\n"));
            for chunk_size in [2, 4] {
                let mut decoder = LineDecoder::new();
                let mut lines = Vec::new();
                for chunk in payload.chunks(chunk_size) {
                    lines.extend(decoder.push(chunk));
                }
                lines.extend(decoder.finish());
                assert_eq!(
                    lines,
                    vec![expected_line],
                    "case={case} chunk_size={chunk_size}"
                );
            }
        }

        let progress_cases = [
            (
                "cjk_bu_progress",
                "\u{4E0D}\u{80FD} 50%",
                "\u{4E0D}\u{80FD} 60%",
            ),
            (
                "cjk_shang_progress",
                "\u{4E0A}\u{4F20} 50%",
                "\u{4E0A}\u{4F20} 60%",
            ),
            ("czech_progress", "\u{010D}ek 50%", "\u{010D}ek 60%"),
            (
                "gurmukhi_progress",
                "\u{0A38}\u{0A3F}\u{0A38}\u{0A1F}\u{0A2E} 50%",
                "\u{0A38}\u{0A3F}\u{0A38}\u{0A1F}\u{0A2E} 60%",
            ),
            (
                "malayalam_progress",
                "\u{0D38}\u{0D3F}\u{0D38}\u{0D4D}\u{0D31}\u{0D4D}\u{0D31}\u{0D02} 50%",
                "\u{0D38}\u{0D3F}\u{0D38}\u{0D4D}\u{0D31}\u{0D4D}\u{0D31}\u{0D02} 60%",
            ),
        ];

        for (case, first, second) in progress_cases {
            let payload = utf16(&format!("{first}\r{second}\r"));
            let mut decoder = LineDecoder::new();
            for chunk in payload.chunks(4) {
                decoder.push(chunk);
            }
            assert_eq!(
                decoder.progress().as_deref(),
                Some(second),
                "progress case={case}"
            );
        }
    }

    #[test]
    fn byte_encoded_lines_detect_promptly_across_ascii_oem_ansi_and_utf8() {
        let exact_line_cases: &[(&str, &[u8], &[&str])] = &[
            ("ascii_crlf_partial", b"first\r\nsec", &["first"]),
            ("ascii_crlf_ok", b"ok\r\n", &["ok"]),
            ("ascii_lf_hello", b"hello world\n", &["hello world"]),
            ("ascii_lf_ok", b"ok\n", &["ok"]),
            ("ascii_lf_multi", b"first\nsecond\n", &["first", "second"]),
            ("ascii_lf_odd_partial", b"first\nsec", &["first"]),
            (
                "utf8_crlf",
                "Gr\u{00FC}\u{00DF}e \u{00C4}\r\n".as_bytes(),
                &["Gr\u{00FC}\u{00DF}e \u{00C4}"],
            ),
            (
                "utf8_lf",
                "Gr\u{00FC}\u{00DF}e \u{00C4}\n".as_bytes(),
                &["Gr\u{00FC}\u{00DF}e \u{00C4}"],
            ),
            (
                "utf8_cjk_lf",
                "\u{4E0D}\u{80FD} 50%\n".as_bytes(),
                &["\u{4E0D}\u{80FD} 50%"],
            ),
        ];

        for (case, input, expected) in exact_line_cases {
            assert_eq!(detect_utf16le_streaming(input), Some(false), "case={case}");
            let mut decoder = LineDecoder::new();
            let lines = decoder.push(input);
            let expected_vec: Vec<String> = expected.iter().map(|s| (*s).to_string()).collect();
            assert_eq!(lines, expected_vec, "case={case}");
        }

        // Single-byte OEM (CP850) and ANSI (CP1252) lines must commit immediately
        // on a single push without mistaking high bytes for UTF-16LE.
        let codepage_cases: &[(&str, CodePage, &[u8])] = &[
            ("oem_cp850_crlf", CodePage::Oem, b"Ausf\x81hren\r\n"),
            ("oem_cp850_lf", CodePage::Oem, b"Ausf\x81hren\n"),
            ("oem_cp850_short_lf", CodePage::Oem, b"Gr\x81\xe1e\n"),
            ("ansi_cp1252_crlf", CodePage::Ansi, b"Ger\xe4t bereit\r\n"),
            ("ansi_cp1252_lf", CodePage::Ansi, b"Ger\xe4t bereit\n"),
            ("ansi_cp1252_short_lf", CodePage::Ansi, b"f\xfcr\n"),
        ];

        for (case, page, input) in codepage_cases {
            assert_eq!(detect_utf16le_streaming(input), Some(false), "case={case}");
            let mut decoder = LineDecoder::with_code_page(*page);
            let lines = decoder.push(input);
            assert_eq!(lines.len(), 1, "case={case}");
        }

        // CR-only progress redraws without a prior `\r\n` still surface progress immediately.
        let cr_progress_cases: &[(&str, &[u8], &str)] = &[
            ("ascii_cr_bar", b"[=   10.0%   ]\r", "[=   10.0%   ]"),
            (
                "utf8_cr_progress",
                "\u{00DC}berpr\u{00FC}fung 50%\r".as_bytes(),
                "\u{00DC}berpr\u{00FC}fung 50%",
            ),
        ];

        for (case, input, expected) in cr_progress_cases {
            assert_eq!(detect_utf16le_streaming(input), Some(false), "case={case}");
            let mut decoder = LineDecoder::new();
            assert!(decoder.push(input).is_empty(), "case={case}");
            assert_eq!(
                decoder.progress().as_deref(),
                Some(*expected),
                "case={case}"
            );
        }
    }
}
