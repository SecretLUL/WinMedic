//! Zero-dependency deterministic property and cross-module parity contract tests.
//!
//! Covers five high-risk diagnostic contracts without external crates or host OS
//! side effects:
//! 1. `utils::decode`: lossless Unicode / CJK / UTF-16LE roundtripping (including
//!    code units whose low or high byte is `0x0A` or `0x0D`) across arbitrary chunk sizes.
//! 2. `utils::event_xml` + `modules::whea_logger`: empty, self-closing, and
//!    whitespace-only `<Data>` tags behave identically to missing tags.
//! 3. `modules::storage_vss`: percentages above `100%` and integer/u64 boundaries
//!    never discard valid shadow-storage entries or panic.
//! 4. `modules::power_battery`: wake-loop aggregation across generated event
//!    sequences never counts more incidents than input events.
//! 5. `modules::tweaks` vs `modules::offline` (`Winlogon\Userinit`): table-driven
//!    online/offline evaluation parity across `{Missing, Empty, Invalid, Valid}`.

use crate::common::TempWorkspace;
use chrono::{DateTime, TimeDelta, Utc};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::Sender;
use tokio_util::sync::CancellationToken;

use winmedic::engine::issue::{RepairPhase, RiskScore, Severity};
use winmedic::modules::offline::{OFFLINE_WINLOGON_USERINIT_ID, OfflineModule, OfflineTarget};
use winmedic::modules::power_battery::{
    KERNEL_POWER_PROVIDER, MIN_WAKE_LOOP_EVENTS, MODERN_STANDBY_WAKE_LOOP_ID,
    POWER_TROUBLESHOOTER_PROVIDER, modern_standby_wake_loop_finding, pair_modern_standby_sessions,
    parse_power_troubleshooter_events,
};
use winmedic::modules::storage_vss::{
    ShadowMaxSpace, ShadowStorageInfo, VssParseOutcome, evaluate_vss_shadow_storage,
    parse_byte_quantity, parse_vssadmin_shadowstorage, recommended_resize_percent,
};
use winmedic::modules::tweaks::{self, TweaksModule};
use winmedic::modules::whea_logger::{WheaEventRecord, WheaLoggerModule, parse_whea_output};
use winmedic::modules::windows_rules::winlogon::{self as shared_winlogon, WinlogonTarget};
use winmedic::modules::{DiagnosticModule, ModuleConfig};
use winmedic::utils::cmd::{CmdOutput, CommandRunner, MockCommandRunner};
use winmedic::utils::decode::{CodePage, LineDecoder, decode_output, decode_output_in};
use winmedic::utils::event_xml::{EventRecord, parse_events};
use winmedic::utils::system_info::DRIVE_FIXED;

/// Deterministic zero-dependency Xorshift64 PRNG for repeatable property tests.
#[derive(Clone)]
struct Rng(u64);

impl Rng {
    const fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        debug_assert!(upper > 0);
        (self.next_u64() as usize) % upper
    }

    fn gen_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }

    fn choose<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.gen_range(items.len())]
    }
}

// ---------------------------------------------------------------------------
// 1. decode: Unicode / CJK / UTF-16LE roundtrip across arbitrary chunk sizes
// ---------------------------------------------------------------------------

fn encode_utf16le(text: &str, with_bom: bool) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(text.len() * 2 + 2);
    if with_bom {
        bytes.extend_from_slice(&[0xFF, 0xFE]);
    }
    for unit in text.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

fn feed_fixed_chunks(bytes: &[u8], chunk_size: usize, page: CodePage) -> Vec<String> {
    let mut decoder = LineDecoder::with_code_page(page);
    let mut lines = Vec::new();
    for chunk in bytes.chunks(chunk_size) {
        lines.extend(decoder.push(chunk));
    }
    if let Some(last) = decoder.finish() {
        lines.push(last);
    }
    lines
}

fn feed_random_chunks(bytes: &[u8], rng: &mut Rng, page: CodePage) -> Vec<String> {
    let mut decoder = LineDecoder::with_code_page(page);
    let mut lines = Vec::new();
    let mut pos = 0;
    while pos < bytes.len() {
        let step = 1 + rng.gen_range(23);
        let end = (pos + step).min(bytes.len());
        lines.extend(decoder.push(&bytes[pos..end]));
        pos = end;
    }
    if let Some(last) = decoder.finish() {
        lines.push(last);
    }
    lines
}

fn gen_lines_from_alphabet(
    rng: &mut Rng,
    alphabet: &[char],
    line_count: usize,
    max_chars_per_line: usize,
) -> Vec<String> {
    let mut lines = Vec::with_capacity(line_count);
    for _ in 0..line_count {
        let len = 1 + rng.gen_range(max_chars_per_line);
        let mut line = String::with_capacity(len * 3);
        for _ in 0..len {
            line.push(*rng.choose(alphabet));
        }
        lines.push(line);
    }
    lines
}

#[test]
fn contract_decode_utf16le_with_bom_and_lf_cr_code_units_roundtrips_losslessly() {
    // Heavily weighted with UTF-16LE code units whose low or high byte is 0x0A
    // or 0x0D, plus CJK, Cyrillic, Greek, German umlauts, Gurmukhi, Malayalam,
    // ASCII, and non-BMP surrogate pairs.
    const ALPHABET: &[char] = &[
        // Low byte 0x0A / 0x0D (CJK & Latin Extended)
        '\u{4E0A}', // '上' -> [0x0A, 0x4E]
        '\u{4E0D}', // '不' -> [0x0D, 0x4E]
        '\u{530A}', // [0x0A, 0x53]
        '\u{570A}', // [0x0A, 0x57]
        '\u{650D}', // [0x0D, 0x65]
        '\u{670D}', // '服' -> [0x0D, 0x67]
        '\u{760A}', // [0x0A, 0x76]
        '\u{950D}', // [0x0D, 0x95]
        '\u{010A}', // 'Ċ' -> [0x0A, 0x01]
        '\u{010D}', // 'č' -> [0x0D, 0x01]
        // High byte 0x0A (Gurmukhi) & 0x0D (Malayalam, including U+0D0A -> [0x0A, 0x0D])
        '\u{0A05}',
        '\u{0A2A}',
        '\u{0A38}',
        '\u{0A3F}',
        '\u{0A1F}',
        '\u{0A2E}',
        '\u{0D05}',
        '\u{0D0A}',
        '\u{0D15}',
        '\u{0D38}',
        '\u{0D3F}',
        '\u{0D47}',
        // Common CJK / Cyrillic / Greek / German / ASCII / Non-BMP surrogate pairs
        '\u{4E00}',
        '\u{627E}',
        '\u{5230}',
        '\u{8BF7}',
        '\u{6C42}',
        '\u{7CFB}',
        '\u{7EDF}',
        '\u{41F}',
        '\u{440}',
        '\u{43E}',
        '\u{432}',
        '\u{3B1}',
        '\u{3B2}',
        '\u{00E4}',
        '\u{00F6}',
        '\u{00FC}',
        '\u{00DF}',
        'A',
        'z',
        '0',
        '9',
        ' ',
        '%',
        ':',
        '.',
        '\u{1F600}',
        '\u{1F680}',
        '\u{20000}',
    ];

    let mut rng = Rng::new(0xD3C0_DE01_5EED_0001);
    for case_idx in 0..80 {
        let line_count = 1 + rng.gen_range(6);
        let expected_lines = gen_lines_from_alphabet(&mut rng, ALPHABET, line_count, 32);
        let sep = if rng.gen_bool() { "\r\n" } else { "\n" };
        let trailing_newline = rng.gen_bool();

        let mut text = expected_lines.join(sep);
        if trailing_newline {
            text.push_str(sep);
        }
        let payload = encode_utf16le(&text, true);

        assert_eq!(
            decode_output(&payload),
            text,
            "decode_output UTF-16LE BOM mismatch on case {case_idx}"
        );

        for chunk_size in [1, 2, 3, 4, 5, 7, 13, 64] {
            let decoded = feed_fixed_chunks(&payload, chunk_size, CodePage::Oem);
            assert_eq!(
                decoded, expected_lines,
                "LineDecoder UTF-16LE BOM mismatch on case {case_idx} chunk_size={chunk_size}"
            );
        }

        let decoded_var = feed_random_chunks(&payload, &mut rng, CodePage::Oem);
        assert_eq!(
            decoded_var, expected_lines,
            "LineDecoder UTF-16LE BOM mismatch on case {case_idx} random chunks"
        );
    }
}

#[test]
fn contract_decode_utf16le_without_bom_with_lf_cr_code_units_roundtrips_losslessly() {
    // BOM-less UTF-16LE pipe streams (the real `sfc.exe` format), covering
    // scripts whose code units contain 0x0A / 0x0D in low or high bytes.
    let scripts: &[(&str, &[char])] = &[
        (
            "cjk_lf_cr_units",
            &[
                '\u{4E0A}', '\u{4E0D}', '\u{530A}', '\u{670D}', '\u{627E}', '\u{5230}', '\u{80FD}',
                '\u{9A8C}', '\u{8BC1}', '\u{5B8C}', '\u{6210}', ' ', '5', '0', '%',
            ],
        ),
        (
            "czech_lf_cr_units",
            &[
                '\u{010A}', '\u{010D}', '\u{0159}', '\u{0161}', '\u{00E1}', '\u{00ED}', 'e', 'k',
                'n', ' ', '1', '0', '%',
            ],
        ),
        (
            "gurmukhi_hi_0a",
            &[
                '\u{0A05}', '\u{0A15}', '\u{0A1C}', '\u{0A1F}', '\u{0A2A}', '\u{0A2C}', '\u{0A2E}',
                '\u{0A38}', '\u{0A3E}', '\u{0A3F}', '\u{0A40}', '\u{0A70}',
            ],
        ),
        (
            "malayalam_hi_0d",
            &[
                '\u{0D02}', '\u{0D05}', '\u{0D0A}', '\u{0D15}', '\u{0D30}', '\u{0D31}', '\u{0D33}',
                '\u{0D38}', '\u{0D3F}', '\u{0D47}', '\u{0D4D}',
            ],
        ),
        (
            "cyrillic",
            &[
                '\u{041F}', '\u{0440}', '\u{043E}', '\u{0432}', '\u{0435}', '\u{0440}', '\u{043A}',
                '\u{0430}', '\u{0441}', '\u{0438}', '\u{0441}', '\u{0442}', ' ', '8', '5', '%',
            ],
        ),
    ];

    let mut rng = Rng::new(0xD3C0_DE02_5EED_0002);
    for (script_name, alphabet) in scripts {
        for case_idx in 0..24 {
            let line_count = 1 + rng.gen_range(5);
            // Keep lines <= 40 code units so an ASCII-range line ending (`\r\n`)
            // always appears inside the 128-unit UTF-16LE streaming detection window.
            let expected_lines = gen_lines_from_alphabet(&mut rng, alphabet, line_count, 40);
            let text = format!("{}\r\n", expected_lines.join("\r\n"));
            let payload = encode_utf16le(&text, false);

            assert_eq!(
                decode_output(&payload),
                text,
                "decode_output BOM-less UTF-16LE mismatch script={script_name} case={case_idx}"
            );

            for chunk_size in [1, 2, 3, 4, 5, 7, 13] {
                let decoded = feed_fixed_chunks(&payload, chunk_size, CodePage::Oem);
                assert_eq!(
                    decoded, expected_lines,
                    "LineDecoder BOM-less UTF-16LE mismatch script={script_name} case={case_idx} chunk={chunk_size}"
                );
            }

            let decoded_var = feed_random_chunks(&payload, &mut rng, CodePage::Oem);
            assert_eq!(
                decoded_var, expected_lines,
                "LineDecoder BOM-less UTF-16LE mismatch script={script_name} case={case_idx} random chunks"
            );
        }
    }
}

#[test]
fn contract_decode_utf8_random_unicode_roundtrips_across_arbitrary_chunks() {
    const UTF8_ALPHABET: &[char] = &[
        'A',
        'Z',
        'a',
        'z',
        '0',
        '9',
        ' ',
        '-',
        '_',
        '/',
        '\\',
        '%',
        '\u{00C4}',
        '\u{00D6}',
        '\u{00DC}',
        '\u{00E4}',
        '\u{00F6}',
        '\u{00FC}',
        '\u{00DF}',
        '\u{010D}',
        '\u{041F}',
        '\u{0440}',
        '\u{03A9}',
        '\u{4E0A}',
        '\u{4E0D}',
        '\u{670D}',
        '\u{30B7}',
        '\u{1F600}',
        '\u{1F680}',
    ];

    let mut rng = Rng::new(0xD3C0_DE03_5EED_0003);
    for case_idx in 0..60 {
        let line_count = 1 + rng.gen_range(6);
        let expected_lines = gen_lines_from_alphabet(&mut rng, UTF8_ALPHABET, line_count, 48);
        let sep = if rng.gen_bool() { "\r\n" } else { "\n" };
        let trailing_newline = rng.gen_bool();
        let with_bom = rng.gen_bool();
        let page = if rng.gen_bool() {
            CodePage::Oem
        } else {
            CodePage::Ansi
        };

        let mut text = expected_lines.join(sep);
        if trailing_newline {
            text.push_str(sep);
        }
        let mut payload = Vec::with_capacity(text.len() + 3);
        if with_bom {
            payload.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
        }
        payload.extend_from_slice(text.as_bytes());

        assert_eq!(
            decode_output_in(&payload, page),
            text,
            "decode_output_in UTF-8 mismatch case={case_idx}"
        );

        for chunk_size in [1, 2, 3, 5, 7, 17] {
            let decoded = feed_fixed_chunks(&payload, chunk_size, page);
            assert_eq!(
                decoded, expected_lines,
                "LineDecoder UTF-8 mismatch case={case_idx} chunk={chunk_size}"
            );
        }
        let decoded_var = feed_random_chunks(&payload, &mut rng, page);
        assert_eq!(
            decoded_var, expected_lines,
            "LineDecoder UTF-8 mismatch case={case_idx} random chunks"
        );
    }
}

// ---------------------------------------------------------------------------
// 2. event_xml / whea: empty, self-closing, and whitespace <Data> == missing
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EmptyTagForm {
    Missing,
    EmptyPair,
    SelfClosing,
    WhitespaceOnly,
}

const ALL_EMPTY_FORMS: [EmptyTagForm; 4] = [
    EmptyTagForm::Missing,
    EmptyTagForm::EmptyPair,
    EmptyTagForm::SelfClosing,
    EmptyTagForm::WhitespaceOnly,
];

/// Semantic structured projection of `WheaEventRecord` excluding `raw_snippet`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct WheaSemantic {
    event_id: u32,
    level: Option<String>,
    logged: Option<DateTime<Utc>>,
    error_source: Option<String>,
    error_type: Option<String>,
    apic_id: Option<u32>,
    mca_bank: Option<u32>,
    mci_stat: Option<String>,
    mci_addr: Option<String>,
    mci_misc: Option<String>,
    bus_dev_func: Option<String>,
    primary_device_name: Option<String>,
}

impl From<&WheaEventRecord> for WheaSemantic {
    fn from(r: &WheaEventRecord) -> Self {
        Self {
            event_id: r.event_id,
            level: r.level.clone(),
            logged: r.logged,
            error_source: r.error_source.clone(),
            error_type: r.error_type.clone(),
            apic_id: r.apic_id,
            mca_bank: r.mca_bank,
            mci_stat: r.mci_stat.clone(),
            mci_addr: r.mci_addr.clone(),
            mci_misc: r.mci_misc.clone(),
            bus_dev_func: r.bus_dev_func.clone(),
            primary_device_name: r.primary_device_name.clone(),
        }
    }
}

fn render_data_tag(
    name: &str,
    value: Option<&str>,
    empty_form: EmptyTagForm,
    quote: char,
) -> String {
    match value {
        Some(v) => format!("<Data Name={quote}{name}{quote}>{v}</Data>"),
        None => match empty_form {
            EmptyTagForm::Missing => String::new(),
            EmptyTagForm::EmptyPair => format!("<Data Name={quote}{name}{quote}></Data>"),
            EmptyTagForm::SelfClosing => format!("<Data Name={quote}{name}{quote}/>"),
            EmptyTagForm::WhitespaceOnly => {
                format!("<Data Name={quote}{name}{quote}>  \t\r\n  </Data>")
            }
        },
    }
}

fn build_whea_xml(
    event_id: u32,
    level: u8,
    fields: &[(&str, Option<&str>, EmptyTagForm)],
    quote: char,
) -> String {
    let mut data_xml = String::new();
    for &(name, value, empty_form) in fields {
        data_xml.push_str(&render_data_tag(name, value, empty_form, quote));
    }
    format!(
        "<Event xmlns={quote}http://schemas.microsoft.com/win/2004/08/events/event{quote}>\
         <System>\
           <Provider Name={quote}Microsoft-Windows-WHEA-Logger{quote}/>\
           <EventID>{event_id}</EventID>\
           <Level>{level}</Level>\
           <TimeCreated SystemTime={quote}2026-12-20T12:00:00.0000000Z{quote}/>\
         </System>\
         <EventData>{data_xml}</EventData>\
         </Event>"
    )
}

#[test]
fn contract_event_xml_and_whea_empty_and_whitespace_data_tags_match_missing() {
    const ALL_WHEA_FIELDS: &[(&str, &str)] = &[
        ("ErrorSource", "3"),
        ("ErrorType", "9"),
        ("ApicId", "12"),
        ("MCABank", "5"),
        ("MciStat", "0xbc00080001010135"),
        ("MciAddr", "0x0000000123456789"),
        ("PhysicalAddress", "0x0000000abcdef012"),
        ("MciMisc", "0xd01a0ffe00000000"),
        ("Bus", "0x00"),
        ("Device", "0x01"),
        ("Function", "0x0"),
        ("PrimaryDeviceName", r"PCI\VEN_10DE&DEV_2684"),
        ("VendorID", "0x8086"),
        ("DeviceID", "0x1234"),
    ];

    // 1. Direct `event_xml::parse_events` equivalence for `<Data Name="..."/>` vs `></Data>`.
    for quote in ['\'', '"'] {
        let self_closing = format!(
            "<Event xmlns={quote}x{quote}><System><Provider Name={quote}Application Error{quote}/><EventID>1000</EventID></System>\
             <EventData><Data Name={quote}AppName{quote}>app.exe</Data><Data Name={quote}ModulePath{quote}/></EventData></Event>"
        );
        let empty_pair = format!(
            "<Event xmlns={quote}x{quote}><System><Provider Name={quote}Application Error{quote}/><EventID>1000</EventID></System>\
             <EventData><Data Name={quote}AppName{quote}>app.exe</Data><Data Name={quote}ModulePath{quote}></Data></EventData></Event>"
        );
        let ev_sc = parse_events(&self_closing);
        let ev_ep = parse_events(&empty_pair);
        assert_eq!(ev_sc, ev_ep);
        assert_eq!(ev_sc[0].app_crash().and_then(|c| c.module_path), None);
    }

    // 2. All-omitted WHEA events across all relevant Event IDs and quote styles.
    for (event_id, level) in [
        (1, 2),
        (16, 1),
        (17, 3),
        (18, 2),
        (19, 3),
        (20, 1),
        (40, 2),
        (46, 2),
        (47, 3),
    ] {
        for quote in ['\'', '"'] {
            let missing_fields: Vec<_> = ALL_WHEA_FIELDS
                .iter()
                .map(|&(name, _)| (name, None, EmptyTagForm::Missing))
                .collect();
            let baseline_xml = build_whea_xml(event_id, level, &missing_fields, quote);
            let baseline = WheaSemantic::from(&parse_whea_output(&baseline_xml)[0]);
            assert_eq!(baseline.bus_dev_func, None);
            assert_eq!(baseline.mci_addr, None);
            assert_eq!(baseline.primary_device_name, None);

            for form in ALL_EMPTY_FORMS {
                let variant_fields: Vec<_> = ALL_WHEA_FIELDS
                    .iter()
                    .map(|&(name, _)| (name, None, form))
                    .collect();
                let xml = build_whea_xml(event_id, level, &variant_fields, quote);
                let parsed = parse_whea_output(&xml);
                assert_eq!(parsed.len(), 1);
                assert_eq!(
                    WheaSemantic::from(&parsed[0]),
                    baseline,
                    "event_id={event_id} quote={quote} form={form:?}"
                );
            }
        }
    }

    // 3. Fallback chains (`MciAddr -> PhysicalAddress`, `PrimaryDeviceName -> VendorID/DeviceID`,
    //    and incomplete `Bus`/`Device`/`Function` triples).
    for form in ALL_EMPTY_FORMS {
        let xml = build_whea_xml(
            17,
            3,
            &[
                ("MciAddr", None, form),
                ("PhysicalAddress", Some("0x1a2b3c4d"), EmptyTagForm::Missing),
                ("PrimaryDeviceName", None, form),
                ("VendorID", Some("0x8086"), EmptyTagForm::Missing),
                ("DeviceID", Some("0x1234"), EmptyTagForm::Missing),
                ("Bus", Some("0x00"), EmptyTagForm::Missing),
                ("Device", None, form),
                ("Function", Some("0x0"), EmptyTagForm::Missing),
            ],
            '"',
        );
        let rec = &parse_whea_output(&xml)[0];
        assert_eq!(rec.mci_addr.as_deref(), Some("0x1a2b3c4d"), "form={form:?}");
        assert_eq!(
            rec.primary_device_name.as_deref(),
            Some(r"PCI\VEN_8086&DEV_1234"),
            "form={form:?}"
        );
        assert_eq!(rec.bus_dev_func, None, "form={form:?}");
    }

    // 4. Deterministic PRNG subset property: for any populated subset of WHEA fields,
    //    replacing omitted fields with any mix of empty / self-closing / whitespace tags
    //    produces the exact same structured `WheaEventRecord` fields.
    let mut rng = Rng::new(0xE0E7_7A11_5EED_0004);
    for case_idx in 0..64 {
        let quote = if rng.gen_bool() { '\'' } else { '"' };
        let event_id = [1u32, 16, 17, 18, 19, 20, 40, 46, 47][rng.gen_range(9)];
        let level = 1 + (rng.gen_range(3) as u8);

        let mut baseline_fields = Vec::with_capacity(ALL_WHEA_FIELDS.len());
        let mut variant_fields = Vec::with_capacity(ALL_WHEA_FIELDS.len());
        for &(name, sample_val) in ALL_WHEA_FIELDS {
            if rng.gen_bool() {
                baseline_fields.push((name, Some(sample_val), EmptyTagForm::Missing));
                variant_fields.push((name, Some(sample_val), EmptyTagForm::Missing));
            } else {
                baseline_fields.push((name, None, EmptyTagForm::Missing));
                variant_fields.push((name, None, *rng.choose(&ALL_EMPTY_FORMS)));
            }
        }

        let base_rec =
            &parse_whea_output(&build_whea_xml(event_id, level, &baseline_fields, quote))[0];
        let var_rec =
            &parse_whea_output(&build_whea_xml(event_id, level, &variant_fields, quote))[0];
        assert_eq!(
            WheaSemantic::from(var_rec),
            WheaSemantic::from(base_rec),
            "PRNG WHEA parity failed on case {case_idx}"
        );
    }
}

#[tokio::test]
async fn contract_whea_module_scan_treats_empty_and_whitespace_tags_as_missing() {
    // End-to-end `WheaLoggerModule::scan` contract: a generic fatal Event 1 with
    // empty/whitespace Bus/Device/Function tags must never be misclassified as a
    // PCIe error or alter issue IDs / severities compared to missing tags.
    let mut baseline_sig: Option<Vec<(String, Severity, RiskScore, bool)>> = None;
    for form in ALL_EMPTY_FORMS {
        let xml = build_whea_xml(
            1,
            2,
            &[
                ("Bus", None, form),
                ("Device", None, form),
                ("Function", None, form),
                ("PrimaryDeviceName", None, form),
                ("MciAddr", None, form),
            ],
            '\'',
        );
        let runner = Arc::new(MockCommandRunner::new());
        runner.add_response("wevtutil.exe", CmdOutput::ok(xml));
        let module = WheaLoggerModule::with_runner(ModuleConfig::default(), runner);
        let issues = module.scan(None).await.expect("WHEA scan succeeds");
        let sig: Vec<(String, Severity, RiskScore, bool)> = issues
            .into_iter()
            .map(|i| (i.id, i.severity, i.risk_score, i.advice_only))
            .collect();
        assert_eq!(sig.len(), 1, "form={form:?}");
        assert_eq!(sig[0].0, "whea_storage_platform_error", "form={form:?}");
        if let Some(ref expected) = baseline_sig {
            assert_eq!(&sig, expected, "scan output diverged for form={form:?}");
        } else {
            baseline_sig = Some(sig);
        }
    }
}

// ---------------------------------------------------------------------------
// 3. storage_vss: percentages >100% and numeric boundaries never discard/panic
// ---------------------------------------------------------------------------

fn vss_block(used: &str, allocated: &str, max: &str) -> String {
    format!(
        "vssadmin 1.1 - Volume Shadow Copy Service administrative command-line tool\r\n\
         (C) Copyright 2001-2013 Microsoft Corp.\r\n\
         \r\n\
         Shadow Copy Storage association\r\n\
            For volume: (C:)\\\\?\\Volume{{11111111-2222-3333-4444-555555555555}}\\\r\n\
            Shadow Copy Storage volume: (C:)\\\\?\\Volume{{11111111-2222-3333-4444-555555555555}}\\\r\n\
            Used Shadow Copy Storage space: {used}\r\n\
            Allocated Shadow Copy Storage space: {allocated}\r\n\
            Maximum Shadow Copy Storage space: {max}\r\n"
    )
}

#[test]
fn contract_storage_vss_over_100_percent_and_boundaries_never_discard_or_panic() {
    const BOUNDARY_PCTS: &[(&str, Option<u8>)] = &[
        ("0", Some(0)),
        ("1", Some(1)),
        ("2", Some(2)),
        ("50", Some(50)),
        ("99", Some(99)),
        ("100", Some(100)),
        ("101", None),
        ("255", None),
        ("256", None),
        ("3749", None),
        ("3623414811", None),
        ("4294967295", None),           // u32::MAX
        ("4294967296", None),           // u32::MAX + 1
        ("18446744073709551615", None), // u64::MAX
        ("18446744073709551616", None), // u64::MAX + 1
        ("999999999999999999999999999999999999999", None),
    ];

    // 1. Bounded entries across all boundary percentages (EN & DE decimals).
    for &(pct_str, expected_pct) in BOUNDARY_PCTS {
        for (used_sz, alloc_sz, max_sz) in [
            ("0 bytes", "512 MB", "47.60 GB"),
            ("1,25 GB", "2,50 GB", "47,60 GB"),
        ] {
            let stdout = vss_block(
                &format!("{used_sz} ({pct_str}%)"),
                &format!("{alloc_sz} ({pct_str}%)"),
                &format!("{max_sz} ({pct_str}%)"),
            );
            let outcome = parse_vssadmin_shadowstorage(&stdout);
            let VssParseOutcome::Found(entries) = outcome else {
                panic!("valid entry discarded for pct={pct_str}: {outcome:?}");
            };
            assert_eq!(entries.len(), 1, "pct={pct_str}");
            let info = &entries[0];
            assert_eq!(info.used_percent, expected_pct, "pct={pct_str}");
            assert_eq!(info.allocated_percent, expected_pct, "pct={pct_str}");
            assert!(
                matches!(
                    info.max_space,
                    ShadowMaxSpace::Bounded { bytes, percent }
                        if bytes > 0 && percent == expected_pct
                ),
                "unexpected max_space for pct={pct_str}: {:?}",
                info.max_space
            );
        }
    }

    // 2. Unbounded entries across >=100% boundary values (EN, DE, and other locales).
    for &(pct_str, _) in BOUNDARY_PCTS
        .iter()
        .filter(|&&(s, _)| s != "0" && s != "1" && s != "2" && s != "50" && s != "99")
    {
        for keyword in ["UNBOUNDED", "UNBEGRENZT", "ILLIMITÉ"] {
            let stdout = vss_block(
                &format!("0 bytes ({pct_str}%)"),
                &format!("0 bytes ({pct_str}%)"),
                &format!("{keyword} ({pct_str}%)"),
            );
            let outcome = parse_vssadmin_shadowstorage(&stdout);
            let VssParseOutcome::Found(entries) = outcome else {
                panic!("valid unbounded entry discarded for {keyword} ({pct_str}%): {outcome:?}");
            };
            assert_eq!(entries.len(), 1);
            assert_eq!(
                entries[0].max_space,
                ShadowMaxSpace::Unbounded,
                "keyword={keyword} pct={pct_str}"
            );
        }
    }

    // 3. `parse_byte_quantity` boundary inputs must never panic.
    let byte_cases: &[(&str, Option<u64>)] = &[
        ("0 bytes", Some(0)),
        ("1 B", Some(1)),
        ("1024 KB", Some(1024 * 1024)),
        ("999999999999999999999999999 PB", None),
        ("", None),
        ("not-a-size", None),
    ];
    for &(input, expected) in byte_cases {
        assert_eq!(parse_byte_quantity(input), expected, "input={input}");
    }
    let _ = parse_byte_quantity(&format!("{} bytes", u64::MAX));

    // 4. `recommended_resize_percent` and `evaluate_vss_shadow_storage` invariants
    //    across boundary values and deterministic PRNG combinations.
    let boundary_bytes: &[u64] = &[
        0,
        1,
        512 * 1024 * 1024,
        1024 * 1024 * 1024,
        u32::MAX as u64,
        100 * 1024 * 1024 * 1024,
        u64::MAX / 2,
        u64::MAX,
    ];
    let boundary_opt_pcts: &[Option<u8>] = &[
        None,
        Some(0),
        Some(1),
        Some(4),
        Some(5),
        Some(19),
        Some(20),
        Some(100),
        Some(101),
        Some(u8::MAX),
    ];

    let mut rng = Rng::new(0x5555_B0AD_5EED_0005);
    for &max_bytes in boundary_bytes {
        for &pct in boundary_opt_pcts {
            for &total in &[
                None,
                Some(0),
                Some(1),
                Some(u32::MAX as u64),
                Some(500 * 1024 * 1024 * 1024),
                Some(u64::MAX),
            ] {
                let space = ShadowMaxSpace::Bounded {
                    bytes: max_bytes,
                    percent: pct,
                };
                if let Some(target) = recommended_resize_percent(space, total) {
                    assert!(
                        matches!(target, 5 | 10 | 15 | 20),
                        "unexpected resize tier {target}"
                    );
                    if let Some(vol_bytes) = total.filter(|&t| t > 0) {
                        let est = (vol_bytes as u128) * (target as u128) / 100;
                        assert!(
                            est > max_bytes as u128,
                            "resize target {target}% ({est}B) failed to exceed current cap {max_bytes}B on volume {vol_bytes}B"
                        );
                    }
                }

                let info = ShadowStorageInfo {
                    for_volume: "C:".to_string(),
                    for_drive: Some("C:".to_string()),
                    storage_volume: "C:".to_string(),
                    storage_drive: Some("C:".to_string()),
                    used_bytes: rng.next_u64() % max_bytes.max(1),
                    used_percent: pct,
                    allocated_bytes: rng.next_u64() % max_bytes.max(1),
                    allocated_percent: pct,
                    max_space: space,
                };
                let _ = evaluate_vss_shadow_storage("storage", "C:", &info, total, &[]);
            }
        }
    }

    // Unbounded must never suggest resize or emit a low-storage finding.
    let unbounded_info = ShadowStorageInfo {
        for_volume: "C:".to_string(),
        for_drive: Some("C:".to_string()),
        storage_volume: "C:".to_string(),
        storage_drive: Some("C:".to_string()),
        used_bytes: 0,
        used_percent: None,
        allocated_bytes: 0,
        allocated_percent: None,
        max_space: ShadowMaxSpace::Unbounded,
    };
    assert_eq!(
        recommended_resize_percent(ShadowMaxSpace::Unbounded, Some(500 * 1024 * 1024 * 1024)),
        None
    );
    assert!(
        evaluate_vss_shadow_storage(
            "storage",
            "C:",
            &unbounded_info,
            Some(500 * 1024 * 1024 * 1024),
            &[]
        )
        .is_none()
    );
}

// ---------------------------------------------------------------------------
// 4. power_battery: wake-loop incidents NEVER exceed input events
// ---------------------------------------------------------------------------

fn kp_event(event_id: u32, ts: DateTime<Utc>, reason: Option<u32>) -> EventRecord {
    let mut data = Vec::new();
    if let Some(code) = reason {
        data.push(("Reason".to_string(), code.to_string()));
    }
    EventRecord {
        provider: KERNEL_POWER_PROVIDER.to_string(),
        event_id,
        level: Some(4),
        time_created: Some(ts.to_rfc3339()),
        data,
    }
}

fn pt_event(
    sleep_ts: DateTime<Utc>,
    wake_ts: DateTime<Utc>,
    wake_source_type: Option<u32>,
    timer_owner: Option<&str>,
) -> EventRecord {
    let mut data = vec![
        ("SleepTime".to_string(), sleep_ts.to_rfc3339()),
        ("WakeTime".to_string(), wake_ts.to_rfc3339()),
        ("WakeSourceText".to_string(), String::new()),
    ];
    if let Some(src_type) = wake_source_type {
        data.push(("WakeSourceType".to_string(), src_type.to_string()));
    }
    if let Some(owner) = timer_owner {
        data.push(("WakeTimerOwner".to_string(), owner.to_string()));
    }
    EventRecord {
        provider: POWER_TROUBLESHOOTER_PROVIDER.to_string(),
        event_id: 1,
        level: Some(4),
        time_created: Some(wake_ts.to_rfc3339()),
        data,
    }
}

/// Extract the numeric incident count from the parenthesized count `(<N> ...)`
/// in the wake-loop finding title.
fn extract_title_incident_count(title: &str) -> usize {
    let open = title
        .rfind('(')
        .expect("wake-loop title carries parenthesized incident count");
    let digits: String = title[open + 1..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits
        .parse::<usize>()
        .expect("parenthesized incident count must be a valid integer")
}

/// Sum the `x<N>` counts across breakdown lines matching a prefix (e.g. `"  Exit reason: "`).
fn sum_breakdown_counts(details: &str, line_prefix: &str) -> usize {
    details
        .lines()
        .filter(|line| line.starts_with(line_prefix))
        .map(|line| {
            let after_x = line
                .rsplit(" x")
                .next()
                .expect("breakdown line ends with ' x<count>'");
            after_x
                .trim()
                .parse::<usize>()
                .expect("breakdown tally must be a valid integer")
        })
        .sum()
}

#[test]
fn contract_power_battery_wake_loop_incidents_never_exceed_input_events() {
    let base = DateTime::parse_from_rfc3339("2026-12-20T08:00:00Z")
        .unwrap()
        .with_timezone(&Utc);

    // 1. Adversarial overlap stress test: every session qualifies BOTH as a
    //    short non-user sleep (<=180s, non-user reason) AND as part of a rapid
    //    burst (<=60s within 1800s). Incidents must equal N, never 2*N.
    for n in MIN_WAKE_LOOP_EVENTS..=20 {
        let mut kp_events = Vec::with_capacity(n * 2);
        let mut pt_events = Vec::with_capacity(n);
        for i in 0..n {
            let enter = base + TimeDelta::seconds((i as i64) * 30);
            let exit = enter + TimeDelta::seconds(15);
            kp_events.push(kp_event(506, enter, None));
            kp_events.push(kp_event(507, exit, Some(50)));
            pt_events.push(pt_event(enter, exit, Some(6), Some("svchost.exe")));
        }

        let sessions = pair_modern_standby_sessions(&kp_events);
        let wakes = parse_power_troubleshooter_events(&pt_events);
        assert_eq!(sessions.len(), n);
        assert_eq!(wakes.len(), n);

        let issue = modern_standby_wake_loop_finding("power_battery", &sessions, &wakes)
            .expect("overlapping short burst must produce a wake-loop finding");
        assert_eq!(issue.id, MODERN_STANDBY_WAKE_LOOP_ID);
        assert_eq!(issue.severity, Severity::Warning);
        assert!(issue.advice_only);

        let incidents = extract_title_incident_count(&issue.title);
        assert_eq!(incidents, n, "double-counting detected for n={n}");
        assert_eq!(
            sum_breakdown_counts(&issue.technical_details, "  Exit reason: "),
            n
        );
        assert_eq!(
            sum_breakdown_counts(&issue.technical_details, "  Wake source: "),
            n
        );
    }

    // 2. Deterministic PRNG property test across 150 generated event sequences
    //    (out-of-order timestamps, unpaired 506/507, user vs non-user reasons,
    //    short vs long sleeps, mixed standby & Power-Troubleshooter events).
    let reasons: &[Option<u32>] = &[
        None,
        Some(0),
        Some(1),  // user: Power Button
        Some(4),  // user: User Input
        Some(15), // user: Lid
        Some(27), // non-user: PDC Signal
        Some(31), // user: Keyboard
        Some(50), // non-user: Transition From Sleep
        Some(55), // non-user: Austerity Budget
    ];
    let wake_types: &[Option<u32>] = &[None, Some(0), Some(1), Some(2), Some(5), Some(6), Some(7)];
    let mut rng = Rng::new(0xB477_E810_5EED_0006);

    for case_idx in 0..150 {
        let kp_count = rng.gen_range(28);
        let pt_count = rng.gen_range(20);

        let mut kp_events = Vec::with_capacity(kp_count);
        let mut cursor = base;
        for _ in 0..kp_count {
            // Mix tight bursts (1..=45s) and wider gaps (60..=3600s) and occasional jitter.
            let delta = if rng.gen_bool() {
                1 + (rng.gen_range(45) as i64)
            } else {
                60 + (rng.gen_range(3540) as i64)
            };
            cursor += TimeDelta::seconds(delta);
            let event_id = if rng.gen_bool() { 506 } else { 507 };
            let reason = if event_id == 507 {
                *rng.choose(reasons)
            } else {
                None
            };
            kp_events.push(kp_event(event_id, cursor, reason));
        }
        // Shuffle `kp_events` deterministically to test out-of-order resilience.
        for i in (1..kp_events.len()).rev() {
            let j = rng.gen_range(i + 1);
            kp_events.swap(i, j);
        }

        let mut pt_events = Vec::with_capacity(pt_count);
        let mut pt_cursor = base;
        for _ in 0..pt_count {
            pt_cursor += TimeDelta::seconds(1 + (rng.gen_range(900) as i64));
            let sleep_secs = match rng.gen_range(4) {
                0 => rng.gen_range(60) as i64,           // rapid burst <=60s
                1 => 61 + (rng.gen_range(120) as i64),   // short <=180s
                2 => 200 + (rng.gen_range(3600) as i64), // normal long sleep
                _ => -10,                                // malformed negative duration
            };
            let wake_ts = pt_cursor + TimeDelta::seconds(sleep_secs);
            let src_type = *rng.choose(wake_types);
            let owner = if rng.gen_range(4) == 0 {
                Some("svchost.exe")
            } else {
                None
            };
            pt_events.push(pt_event(pt_cursor, wake_ts, src_type, owner));
        }

        let sessions = pair_modern_standby_sessions(&kp_events);
        let wakes = parse_power_troubleshooter_events(&pt_events);

        assert!(
            sessions.len() <= kp_events.len() / 2,
            "paired sessions exceeded half of raw KP events on case {case_idx}"
        );
        assert!(
            wakes.len() <= pt_events.len(),
            "parsed wakes exceeded raw PT events on case {case_idx}"
        );

        let finding = modern_standby_wake_loop_finding("power_battery", &sessions, &wakes);
        if sessions.len() < MIN_WAKE_LOOP_EVENTS && wakes.len() < MIN_WAKE_LOOP_EVENTS {
            assert!(
                finding.is_none(),
                "finding emitted below MIN_WAKE_LOOP_EVENTS on case {case_idx}"
            );
            continue;
        }

        if let Some(issue) = finding {
            assert_eq!(issue.id, MODERN_STANDBY_WAKE_LOOP_ID);
            assert_eq!(issue.severity, Severity::Warning);
            assert!(issue.advice_only);

            let incidents = extract_title_incident_count(&issue.title);
            let max_inputs = sessions.len().max(wakes.len());
            assert!(
                incidents >= MIN_WAKE_LOOP_EVENTS,
                "incidents={incidents} below threshold on case {case_idx}"
            );
            assert!(
                incidents <= max_inputs,
                "incidents={incidents} exceeded max(sessions={}, wakes={}) on case {case_idx}",
                sessions.len(),
                wakes.len()
            );
            assert!(
                incidents <= kp_events.len() + pt_events.len(),
                "incidents={incidents} exceeded total input events on case {case_idx}"
            );

            let standby_tally = sum_breakdown_counts(&issue.technical_details, "  Exit reason: ");
            let wake_tally = sum_breakdown_counts(&issue.technical_details, "  Wake source: ");
            assert!(
                standby_tally <= sessions.len(),
                "standby tally {standby_tally} > sessions {} on case {case_idx}",
                sessions.len()
            );
            assert!(
                wake_tally <= wakes.len(),
                "wake tally {wake_tally} > wakes {} on case {case_idx}",
                wakes.len()
            );
        }
    }
}

// ---------------------------------------------------------------------------
// 5. Online/Offline parity for Winlogon\Userinit across Missing/Empty/Invalid/Valid
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
enum UserinitCaseKind {
    Missing,
    Empty,
    Invalid,
    Valid,
}

struct UserinitParityCase {
    label: &'static str,
    kind: UserinitCaseKind,
    raw_value: Option<&'static str>,
    expect_flagged: bool,
}

struct WinlogonParityRunner {
    userinit_value: Option<String>,
}

impl WinlogonParityRunner {
    fn new(userinit_value: Option<&str>) -> Self {
        Self {
            userinit_value: userinit_value.map(str::to_string),
        }
    }
}

#[async_trait::async_trait]
impl CommandRunner for WinlogonParityRunner {
    async fn run(
        &self,
        program: &str,
        args: &[&str],
        _timeout: Duration,
    ) -> Result<CmdOutput, String> {
        if program.eq_ignore_ascii_case("reg.exe") {
            match args {
                ["load", ..] | ["unload", ..] => {
                    return Ok(CmdOutput::ok("The operation completed successfully.\r\n"));
                }
                ["query", key, "/v", value_name, ..]
                    if value_name.eq_ignore_ascii_case("Userinit")
                        && key
                            .to_ascii_lowercase()
                            .ends_with(r"\microsoft\windows nt\currentversion\winlogon") =>
                {
                    if let Some(ref raw) = self.userinit_value {
                        let printed_key = if let Some(rest) = key
                            .strip_prefix("HKLM\\")
                            .or_else(|| key.strip_prefix("hklm\\"))
                        {
                            format!(r"HKEY_LOCAL_MACHINE\{rest}")
                        } else {
                            (*key).to_string()
                        };
                        return Ok(CmdOutput::ok(format!(
                            "\r\n{printed_key}\r\n    Userinit    REG_SZ    {raw}\r\n\r\n"
                        )));
                    }
                    return Ok(CmdOutput::with_output(
                        1,
                        "",
                        "ERROR: The system was unable to find the specified registry key or value.\r\n",
                    ));
                }
                ["query", ..] => {
                    return Ok(CmdOutput::with_output(
                        1,
                        "",
                        "ERROR: The system was unable to find the specified registry key or value.\r\n",
                    ));
                }
                _ => return Ok(CmdOutput::ok("")),
            }
        }
        Ok(CmdOutput::ok(""))
    }

    async fn run_streaming(
        &self,
        program: &str,
        args: &[&str],
        _log_tx: Option<Sender<String>>,
        timeout: Duration,
    ) -> Result<CmdOutput, String> {
        self.run(program, args, timeout).await
    }
}

#[tokio::test]
async fn contract_winlogon_userinit_online_offline_parity_across_all_states() {
    let cases = [
        UserinitParityCase {
            label: "missing",
            kind: UserinitCaseKind::Missing,
            raw_value: None,
            expect_flagged: true,
        },
        UserinitParityCase {
            label: "empty_string",
            kind: UserinitCaseKind::Empty,
            raw_value: Some(""),
            expect_flagged: true,
        },
        UserinitParityCase {
            label: "empty_whitespace_only",
            kind: UserinitCaseKind::Empty,
            raw_value: Some("   \t  "),
            expect_flagged: true,
        },
        UserinitParityCase {
            label: "empty_commas_only",
            kind: UserinitCaseKind::Empty,
            raw_value: Some(", ,"),
            expect_flagged: true,
        },
        UserinitParityCase {
            label: "invalid_unrelated_exe",
            kind: UserinitCaseKind::Invalid,
            raw_value: Some(r"C:\evil\malware.exe,"),
            expect_flagged: true,
        },
        UserinitParityCase {
            label: "invalid_cmd_shell",
            kind: UserinitCaseKind::Invalid,
            raw_value: Some("cmd.exe"),
            expect_flagged: true,
        },
        UserinitParityCase {
            label: "invalid_semicolon_chain",
            kind: UserinitCaseKind::Invalid,
            raw_value: Some(r"C:\Windows\system32\userinit.exe;C:\evil.exe"),
            expect_flagged: true,
        },
        UserinitParityCase {
            label: "invalid_unc_share",
            kind: UserinitCaseKind::Invalid,
            raw_value: Some(r"\\server\share\userinit.exe,"),
            expect_flagged: true,
        },
        UserinitParityCase {
            label: "valid_canonical_default",
            kind: UserinitCaseKind::Valid,
            raw_value: Some(r"C:\Windows\system32\userinit.exe,"),
            expect_flagged: false,
        },
        UserinitParityCase {
            label: "valid_with_additional_comma_entry",
            kind: UserinitCaseKind::Valid,
            raw_value: Some(r"C:\Windows\System32\userinit.exe, C:\Tools\helper.exe"),
            expect_flagged: false,
        },
        UserinitParityCase {
            label: "valid_systemroot_env",
            kind: UserinitCaseKind::Valid,
            raw_value: Some(r"%SystemRoot%\system32\userinit.exe,"),
            expect_flagged: false,
        },
        UserinitParityCase {
            label: "valid_windir_env",
            kind: UserinitCaseKind::Valid,
            raw_value: Some(r"%windir%\system32\userinit.exe,"),
            expect_flagged: false,
        },
        UserinitParityCase {
            label: "valid_bare_userinit",
            kind: UserinitCaseKind::Valid,
            raw_value: Some("userinit.exe,"),
            expect_flagged: false,
        },
    ];

    let ws = TempWorkspace::new("winlogon_userinit_parity");
    let hosts_path = ws.create_file("hosts", b"127.0.0.1 localhost\r\n");
    let pol_path = ws.path().join("Registry.pol");
    let backup_dir = ws.create_dir("backups");
    let offline_win_dir = ws.create_dir(r"OfflineImage\Windows");
    ws.create_file(r"OfflineImage\Windows\System32\config\SYSTEM", b"regf");
    ws.create_file(r"OfflineImage\Windows\System32\config\SOFTWARE", b"regf");
    let offline_root = ws.path().join("OfflineImage");

    let windows_root = Path::new(r"C:\Windows");

    for case in &cases {
        // 1. Direct validator parity between online, offline, and shared rules.
        if let Some(raw) = case.raw_value {
            let online_valid =
                tweaks::file_assoc_logon::is_valid_winlogon_userinit(raw, windows_root);
            let offline_valid = winmedic::modules::offline::is_valid_winlogon_userinit(raw);
            let shared_online = shared_winlogon::is_valid_winlogon_userinit(
                raw,
                WinlogonTarget::Online { windows_root },
            );
            let shared_offline =
                shared_winlogon::is_valid_winlogon_userinit(raw, WinlogonTarget::Offline);
            assert_eq!(online_valid, !case.expect_flagged, "case={}", case.label);
            assert_eq!(
                offline_valid, online_valid,
                "validator drift case={}",
                case.label
            );
            assert_eq!(shared_online, online_valid, "case={}", case.label);
            assert_eq!(shared_offline, offline_valid, "case={}", case.label);
        }

        // 2. End-to-end online (`TweaksModule::scan`) vs offline (`OfflineModule::scan`) parity.
        let runner: Arc<dyn CommandRunner> = Arc::new(WinlogonParityRunner::new(case.raw_value));

        let online_module = TweaksModule::with_paths(
            ModuleConfig::default(),
            Arc::clone(&runner),
            hosts_path.clone(),
            pol_path.clone(),
            backup_dir.clone(),
        )
        .with_windows_root(PathBuf::from(windows_root))
        .with_drive_type(Arc::new(|_| DRIVE_FIXED))
        .with_ram(Arc::new(|| 16 * 1024 * 1024 * 1024))
        .with_cpu_count(Arc::new(|| 8));

        let online_issues = online_module
            .scan(None)
            .await
            .expect("online scan succeeds");
        let online_userinit = online_issues
            .iter()
            .find(|i| i.id == tweaks::file_assoc_logon::WINLOGON_USERINIT_ID);

        let target = OfflineTarget::from_parts(
            offline_win_dir.clone(),
            offline_root.clone(),
            offline_root.clone(),
        );
        let offline_module =
            OfflineModule::with_runner(target, Arc::clone(&runner), CancellationToken::new())
                .with_backup_dir(backup_dir.clone())
                .with_sfc_log_dir(ws.path().join("sfc_logs"));

        let offline_issues = offline_module
            .scan(None)
            .await
            .expect("offline scan succeeds");
        let offline_userinit = offline_issues
            .iter()
            .find(|i| i.id == OFFLINE_WINLOGON_USERINIT_ID);

        assert_eq!(
            online_userinit.is_some(),
            case.expect_flagged,
            "online detection mismatch for case={} ({:?})",
            case.label,
            case.kind
        );
        assert_eq!(
            offline_userinit.is_some(),
            case.expect_flagged,
            "offline detection mismatch for case={} ({:?})",
            case.label,
            case.kind
        );
        assert_eq!(
            online_userinit.is_some(),
            offline_userinit.is_some(),
            "online/offline detection parity mismatch for case={} ({:?})",
            case.label,
            case.kind
        );

        if let (Some(online_issue), Some(offline_issue)) = (online_userinit, offline_userinit) {
            assert_eq!(
                online_issue.severity,
                Severity::Critical,
                "case={}",
                case.label
            );
            assert_eq!(
                offline_issue.severity, online_issue.severity,
                "severity parity mismatch case={}",
                case.label
            );
            assert_eq!(
                online_issue.risk_score,
                RiskScore::High,
                "case={}",
                case.label
            );
            assert_eq!(
                offline_issue.risk_score, online_issue.risk_score,
                "risk_score parity mismatch case={}",
                case.label
            );
            assert!(!online_issue.is_selected, "case={}", case.label);
            assert_eq!(
                offline_issue.is_selected, online_issue.is_selected,
                "is_selected parity mismatch case={}",
                case.label
            );
            assert!(!online_issue.advice_only, "case={}", case.label);
            assert_eq!(
                offline_issue.advice_only, online_issue.advice_only,
                "advice_only parity mismatch case={}",
                case.label
            );
            assert_eq!(
                online_issue.effective_repair_phase(),
                RepairPhase::PoliciesAndServices,
                "case={}",
                case.label
            );
            assert_eq!(
                offline_issue.effective_repair_phase(),
                online_issue.effective_repair_phase(),
                "repair_phase parity mismatch case={}",
                case.label
            );
        }
    }
}
