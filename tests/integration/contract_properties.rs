//! Deterministic cross-module contract and property tests (no external crates
//! or host OS side effects).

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
        (self.next_u64() as usize) % upper
    }
    fn gen_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }
    fn choose<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.gen_range(items.len())]
    }
}

// 1. decode: lossless Unicode / CJK / UTF-16LE roundtrip across chunk sizes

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

fn decode_chunked(
    bytes: &[u8],
    chunk_size: Option<usize>,
    rng: &mut Rng,
    page: CodePage,
) -> Vec<String> {
    let mut dec = LineDecoder::with_code_page(page);
    let mut lines = Vec::new();
    let mut pos = 0;
    while pos < bytes.len() {
        let step = chunk_size.unwrap_or_else(|| 1 + rng.gen_range(23));
        let end = (pos + step).min(bytes.len());
        lines.extend(dec.push(&bytes[pos..end]));
        pos = end;
    }
    if let Some(last) = dec.finish() {
        lines.push(last);
    }
    lines
}

fn gen_lines(rng: &mut Rng, alphabet: &[char], count: usize, max_len: usize) -> Vec<String> {
    (0..count)
        .map(|_| {
            let len = 1 + rng.gen_range(max_len);
            (0..len).map(|_| *rng.choose(alphabet)).collect()
        })
        .collect()
}

fn assert_roundtrip(
    payload: &[u8],
    text: &str,
    expected: &[String],
    page: CodePage,
    chunks: &[usize],
    rng: &mut Rng,
    ctx: &str,
) {
    assert_eq!(decode_output_in(payload, page), text, "{ctx} one-shot");
    for &sz in chunks {
        assert_eq!(
            decode_chunked(payload, Some(sz), rng, page),
            expected,
            "{ctx} chunk={sz}"
        );
    }
    assert_eq!(
        decode_chunked(payload, None, rng, page),
        expected,
        "{ctx} random chunks"
    );
}

#[test]
fn contract_decode_utf16le_with_bom_and_lf_cr_code_units_roundtrips_losslessly() {
    // Includes code units with 0x0A/0x0D low or high bytes, CJK, Cyrillic, Greek, German, and non-BMP.
    const ALPHABET: &[char] = &[
        '\u{4E0A}',
        '\u{4E0D}',
        '\u{530A}',
        '\u{570A}',
        '\u{650D}',
        '\u{670D}',
        '\u{760A}',
        '\u{950D}',
        '\u{010A}',
        '\u{010D}',
        '\u{0A05}',
        '\u{0A2A}',
        '\u{0A38}',
        '\u{0A3F}',
        '\u{0D05}',
        '\u{0D0A}',
        '\u{0D15}',
        '\u{0D38}',
        '\u{4E00}',
        '\u{627E}',
        '\u{5230}',
        '\u{8BF7}',
        '\u{6C42}',
        '\u{7CFB}',
        '\u{041F}',
        '\u{0440}',
        '\u{043E}',
        '\u{03B1}',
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
        '\u{20000}',
    ];
    let mut rng = Rng::new(0xD3C0_DE01_5EED_0001);
    for case in 0..80 {
        let count = 1 + rng.gen_range(6);
        let lines = gen_lines(&mut rng, ALPHABET, count, 32);
        let sep = if rng.gen_bool() { "\r\n" } else { "\n" };
        let mut text = lines.join(sep);
        if rng.gen_bool() {
            text.push_str(sep);
        }
        let payload = encode_utf16le(&text, true);
        assert_eq!(decode_output(&payload), text);
        assert_roundtrip(
            &payload,
            &text,
            &lines,
            CodePage::Oem,
            &[1, 2, 3, 4, 5, 7, 13, 64],
            &mut rng,
            &format!("utf16-bom #{case}"),
        );
    }
}

#[test]
fn contract_decode_utf16le_without_bom_with_lf_cr_code_units_roundtrips_losslessly() {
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
    for (name, alphabet) in scripts {
        for case in 0..24 {
            // Keep lines <=40 units so `\r\n` appears inside the 128-unit detection window.
            let count = 1 + rng.gen_range(5);
            let lines = gen_lines(&mut rng, alphabet, count, 40);
            let text = format!("{}\r\n", lines.join("\r\n"));
            let payload = encode_utf16le(&text, false);
            assert_roundtrip(
                &payload,
                &text,
                &lines,
                CodePage::Oem,
                &[1, 2, 3, 4, 5, 7, 13],
                &mut rng,
                &format!("utf16-{name} #{case}"),
            );
        }
    }
}

#[test]
fn contract_decode_utf8_random_unicode_roundtrips_across_arbitrary_chunks() {
    const ALPHABET: &[char] = &[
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
        '\u{00E4}',
        '\u{00FC}',
        '\u{00DF}',
        '\u{010D}',
        '\u{041F}',
        '\u{03A9}',
        '\u{4E0A}',
        '\u{4E0D}',
        '\u{670D}',
        '\u{30B7}',
        '\u{1F600}',
    ];
    let mut rng = Rng::new(0xD3C0_DE03_5EED_0003);
    for case in 0..60 {
        let count = 1 + rng.gen_range(6);
        let lines = gen_lines(&mut rng, ALPHABET, count, 48);
        let sep = if rng.gen_bool() { "\r\n" } else { "\n" };
        let mut text = lines.join(sep);
        if rng.gen_bool() {
            text.push_str(sep);
        }
        let mut payload = if rng.gen_bool() {
            vec![0xEF, 0xBB, 0xBF]
        } else {
            vec![]
        };
        payload.extend_from_slice(text.as_bytes());
        let page = if rng.gen_bool() {
            CodePage::Oem
        } else {
            CodePage::Ansi
        };
        assert_roundtrip(
            &payload,
            &text,
            &lines,
            page,
            &[1, 2, 3, 5, 7, 17],
            &mut rng,
            &format!("utf8 #{case}"),
        );
    }
}

// 2. event_xml / whea: empty, self-closing, and whitespace <Data> == missing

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

fn build_whea_xml(
    event_id: u32,
    level: u8,
    fields: &[(&str, Option<&str>, EmptyTagForm)],
    quote: char,
) -> String {
    let mut data_xml = String::new();
    for &(name, value, form) in fields {
        match value {
            Some(v) => data_xml.push_str(&format!("<Data Name={quote}{name}{quote}>{v}</Data>")),
            None => match form {
                EmptyTagForm::Missing => {}
                EmptyTagForm::EmptyPair => {
                    data_xml.push_str(&format!("<Data Name={quote}{name}{quote}></Data>"))
                }
                EmptyTagForm::SelfClosing => {
                    data_xml.push_str(&format!("<Data Name={quote}{name}{quote}/>"))
                }
                EmptyTagForm::WhitespaceOnly => {
                    data_xml.push_str(&format!("<Data Name={quote}{name}{quote}> \t\r\n </Data>"))
                }
            },
        }
    }
    format!(
        "<Event xmlns={quote}http://schemas.microsoft.com/win/2004/08/events/event{quote}>\
         <System><Provider Name={quote}Microsoft-Windows-WHEA-Logger{quote}/>\
         <EventID>{event_id}</EventID><Level>{level}</Level>\
         <TimeCreated SystemTime={quote}2026-12-20T12:00:00.0000000Z{quote}/></System>\
         <EventData>{data_xml}</EventData></Event>"
    )
}

#[test]
fn contract_event_xml_and_whea_empty_and_whitespace_data_tags_match_missing() {
    const FIELDS: &[(&str, &str)] = &[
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

    for quote in ['\'', '"'] {
        let sc = format!(
            "<Event xmlns={quote}x{quote}><System><Provider Name={quote}Application Error{quote}/><EventID>1000</EventID></System><EventData><Data Name={quote}AppName{quote}>a.exe</Data><Data Name={quote}ModulePath{quote}/></EventData></Event>"
        );
        let ep = format!(
            "<Event xmlns={quote}x{quote}><System><Provider Name={quote}Application Error{quote}/><EventID>1000</EventID></System><EventData><Data Name={quote}AppName{quote}>a.exe</Data><Data Name={quote}ModulePath{quote}></Data></EventData></Event>"
        );
        assert_eq!(parse_events(&sc), parse_events(&ep));
    }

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
            let missing: Vec<_> = FIELDS
                .iter()
                .map(|&(n, _)| (n, None, EmptyTagForm::Missing))
                .collect();
            let base = WheaSemantic::from(
                &parse_whea_output(&build_whea_xml(event_id, level, &missing, quote))[0],
            );
            for form in ALL_EMPTY_FORMS {
                let variant: Vec<_> = FIELDS.iter().map(|&(n, _)| (n, None, form)).collect();
                let parsed = parse_whea_output(&build_whea_xml(event_id, level, &variant, quote));
                assert_eq!(parsed.len(), 1);
                assert_eq!(
                    WheaSemantic::from(&parsed[0]),
                    base,
                    "id={event_id} form={form:?}"
                );
            }
        }
    }

    // Fallback chains (MciAddr->PhysicalAddress, PrimaryDeviceName->VEN/DEV, partial BDF).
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
        assert_eq!(rec.mci_addr.as_deref(), Some("0x1a2b3c4d"));
        assert_eq!(
            rec.primary_device_name.as_deref(),
            Some(r"PCI\VEN_8086&DEV_1234")
        );
        assert_eq!(rec.bus_dev_func, None);
    }

    let mut rng = Rng::new(0xE0E7_7A11_5EED_0004);
    for case in 0..64 {
        let quote = if rng.gen_bool() { '\'' } else { '"' };
        let event_id = [1u32, 16, 17, 18, 19, 20, 40, 46, 47][rng.gen_range(9)];
        let level = 1 + (rng.gen_range(3) as u8);
        let (mut base_f, mut var_f) = (
            Vec::with_capacity(FIELDS.len()),
            Vec::with_capacity(FIELDS.len()),
        );
        for &(name, val) in FIELDS {
            if rng.gen_bool() {
                base_f.push((name, Some(val), EmptyTagForm::Missing));
                var_f.push((name, Some(val), EmptyTagForm::Missing));
            } else {
                base_f.push((name, None, EmptyTagForm::Missing));
                var_f.push((name, None, *rng.choose(&ALL_EMPTY_FORMS)));
            }
        }
        let b = WheaSemantic::from(
            &parse_whea_output(&build_whea_xml(event_id, level, &base_f, quote))[0],
        );
        let v = WheaSemantic::from(
            &parse_whea_output(&build_whea_xml(event_id, level, &var_f, quote))[0],
        );
        assert_eq!(v, b, "PRNG parity case {case}");
    }
}

#[tokio::test]
async fn contract_whea_module_scan_treats_empty_and_whitespace_tags_as_missing() {
    let mut baseline = None;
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
        let issues = WheaLoggerModule::with_runner(ModuleConfig::default(), runner)
            .scan(None)
            .await
            .unwrap();
        let sig: Vec<_> = issues
            .into_iter()
            .map(|i| (i.id, i.severity, i.risk_score, i.advice_only))
            .collect();
        assert_eq!(sig.len(), 1);
        assert_eq!(sig[0].0, "whea_storage_platform_error");
        if let Some(ref exp) = baseline {
            assert_eq!(&sig, exp, "form={form:?}");
        } else {
            baseline = Some(sig);
        }
    }
}

// 3. storage_vss: percentages >100% and numeric boundaries never discard/panic

fn vss_block(used: &str, allocated: &str, max: &str) -> String {
    format!(
        "Shadow Copy Storage association\r\n\
         For volume: (C:)\\\\?\\Volume{{11111111-2222-3333-4444-555555555555}}\\\r\n\
         Shadow Copy Storage volume: (C:)\\\\?\\Volume{{11111111-2222-3333-4444-555555555555}}\\\r\n\
         Used Shadow Copy Storage space: {used}\r\n\
         Allocated Shadow Copy Storage space: {allocated}\r\n\
         Maximum Shadow Copy Storage space: {max}\r\n"
    )
}

#[test]
fn contract_storage_vss_over_100_percent_and_boundaries_never_discard_or_panic() {
    const PCTS: &[(&str, Option<u8>)] = &[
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
        ("4294967295", None),
        ("4294967296", None),
        ("18446744073709551615", None),
        ("18446744073709551616", None),
        ("999999999999999999999999999999999999999", None),
    ];
    for &(pct, exp) in PCTS {
        for (u, a, m) in [
            ("0 bytes", "512 MB", "47.60 GB"),
            ("1,25 GB", "2,50 GB", "47,60 GB"),
        ] {
            let stdout = vss_block(
                &format!("{u} ({pct}%)"),
                &format!("{a} ({pct}%)"),
                &format!("{m} ({pct}%)"),
            );
            let VssParseOutcome::Found(entries) = parse_vssadmin_shadowstorage(&stdout) else {
                panic!("discarded valid entry for pct={pct}");
            };
            assert_eq!(
                (
                    entries.len(),
                    entries[0].used_percent,
                    entries[0].allocated_percent
                ),
                (1, exp, exp)
            );
            assert!(
                matches!(entries[0].max_space, ShadowMaxSpace::Bounded { bytes, percent } if bytes > 0 && percent == exp)
            );
        }
    }
    for &(pct, _) in PCTS.iter().filter(|&&(_, e)| e.is_none() || e == Some(100)) {
        for kw in ["UNBOUNDED", "UNBEGRENZT", "ILLIMITÉ"] {
            let stdout = vss_block(
                &format!("0 bytes ({pct}%)"),
                &format!("0 bytes ({pct}%)"),
                &format!("{kw} ({pct}%)"),
            );
            let VssParseOutcome::Found(entries) = parse_vssadmin_shadowstorage(&stdout) else {
                panic!("discarded unbounded entry for {kw} ({pct}%)");
            };
            assert_eq!(entries[0].max_space, ShadowMaxSpace::Unbounded);
        }
    }

    for (input, exp) in [
        ("0 bytes", Some(0)),
        ("1 B", Some(1)),
        ("1024 KB", Some(1024 * 1024)),
        ("999999999999999999999999999 PB", None),
        ("", None),
        ("not-a-size", None),
    ] {
        assert_eq!(parse_byte_quantity(input), exp);
    }
    let _ = parse_byte_quantity(&format!("{} bytes", u64::MAX));

    let mut rng = Rng::new(0x5555_B0AD_5EED_0005);
    for &max_bytes in &[
        0u64,
        1,
        512 * 1024 * 1024,
        1024 * 1024 * 1024,
        u32::MAX as u64,
        u64::MAX / 2,
        u64::MAX,
    ] {
        for &pct in &[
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
        ] {
            for &total in &[
                None,
                Some(0u64),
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
                    assert!(matches!(target, 5 | 10 | 15 | 20));
                    if let Some(vol) = total.filter(|&t| t > 0) {
                        assert!((vol as u128) * (target as u128) / 100 > max_bytes as u128);
                    }
                }
                let info = ShadowStorageInfo {
                    for_volume: "C:".into(),
                    for_drive: Some("C:".into()),
                    storage_volume: "C:".into(),
                    storage_drive: Some("C:".into()),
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
    let unbounded = ShadowStorageInfo {
        for_volume: "C:".into(),
        for_drive: Some("C:".into()),
        storage_volume: "C:".into(),
        storage_drive: Some("C:".into()),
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
            &unbounded,
            Some(500 * 1024 * 1024 * 1024),
            &[]
        )
        .is_none()
    );
}

// 4. power_battery: wake-loop incidents never exceed input events

fn kp_event(event_id: u32, ts: DateTime<Utc>, reason: Option<u32>) -> EventRecord {
    let data = reason
        .map(|c| vec![("Reason".into(), c.to_string())])
        .unwrap_or_default();
    EventRecord {
        provider: KERNEL_POWER_PROVIDER.into(),
        event_id,
        level: Some(4),
        time_created: Some(ts.to_rfc3339()),
        data,
    }
}

fn pt_event(
    sleep: DateTime<Utc>,
    wake: DateTime<Utc>,
    src: Option<u32>,
    owner: Option<&str>,
) -> EventRecord {
    let mut data = vec![
        ("SleepTime".into(), sleep.to_rfc3339()),
        ("WakeTime".into(), wake.to_rfc3339()),
        ("WakeSourceText".into(), String::new()),
    ];
    if let Some(s) = src {
        data.push(("WakeSourceType".into(), s.to_string()));
    }
    if let Some(o) = owner {
        data.push(("WakeTimerOwner".into(), o.into()));
    }
    EventRecord {
        provider: POWER_TROUBLESHOOTER_PROVIDER.into(),
        event_id: 1,
        level: Some(4),
        time_created: Some(wake.to_rfc3339()),
        data,
    }
}

fn extract_title_count(title: &str) -> usize {
    let open = title.rfind('(').expect("parenthesized count");
    title[open + 1..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .parse()
        .unwrap()
}

fn sum_breakdown(details: &str, prefix: &str) -> usize {
    details
        .lines()
        .filter(|l| l.starts_with(prefix))
        .map(|l| {
            l.rsplit(" x")
                .next()
                .unwrap()
                .trim()
                .parse::<usize>()
                .unwrap()
        })
        .sum()
}

#[test]
fn contract_power_battery_wake_loop_incidents_never_exceed_input_events() {
    let base = DateTime::parse_from_rfc3339("2026-12-20T08:00:00Z")
        .unwrap()
        .with_timezone(&Utc);

    // Overlapping short sleep + rapid burst must count N, never 2*N.
    for n in MIN_WAKE_LOOP_EVENTS..=20 {
        let mut kp = Vec::with_capacity(n * 2);
        let mut pt = Vec::with_capacity(n);
        for i in 0..n {
            let enter = base + TimeDelta::seconds((i as i64) * 30);
            let exit = enter + TimeDelta::seconds(15);
            kp.push(kp_event(506, enter, None));
            kp.push(kp_event(507, exit, Some(50)));
            pt.push(pt_event(enter, exit, Some(6), Some("svchost.exe")));
        }
        let (sessions, wakes) = (
            pair_modern_standby_sessions(&kp),
            parse_power_troubleshooter_events(&pt),
        );
        let issue = modern_standby_wake_loop_finding("power_battery", &sessions, &wakes).unwrap();
        assert_eq!(
            (issue.id.as_str(), issue.severity, issue.advice_only),
            (MODERN_STANDBY_WAKE_LOOP_ID, Severity::Warning, true)
        );
        assert_eq!(extract_title_count(&issue.title), n);
        assert_eq!(
            sum_breakdown(&issue.technical_details, "  Exit reason: "),
            n
        );
        assert_eq!(
            sum_breakdown(&issue.technical_details, "  Wake source: "),
            n
        );
    }

    let reasons: &[Option<u32>] = &[
        None,
        Some(0),
        Some(1),
        Some(4),
        Some(15),
        Some(27),
        Some(31),
        Some(50),
        Some(55),
    ];
    let wake_types: &[Option<u32>] = &[None, Some(0), Some(1), Some(2), Some(5), Some(6), Some(7)];
    let mut rng = Rng::new(0xB477_E810_5EED_0006);
    for case in 0..150 {
        let (kp_n, pt_n) = (rng.gen_range(28), rng.gen_range(20));
        let (mut kp, mut pt, mut cursor, mut pt_cursor) = (
            Vec::with_capacity(kp_n),
            Vec::with_capacity(pt_n),
            base,
            base,
        );
        for _ in 0..kp_n {
            cursor += TimeDelta::seconds(if rng.gen_bool() {
                1 + rng.gen_range(45) as i64
            } else {
                60 + rng.gen_range(3540) as i64
            });
            let id = if rng.gen_bool() { 506 } else { 507 };
            kp.push(kp_event(
                id,
                cursor,
                if id == 507 {
                    *rng.choose(reasons)
                } else {
                    None
                },
            ));
        }
        for i in (1..kp.len()).rev() {
            let j = rng.gen_range(i + 1);
            kp.swap(i, j);
        }
        for _ in 0..pt_n {
            pt_cursor += TimeDelta::seconds(1 + rng.gen_range(900) as i64);
            let sleep_secs = match rng.gen_range(4) {
                0 => rng.gen_range(60) as i64,
                1 => 61 + rng.gen_range(120) as i64,
                2 => 200 + rng.gen_range(3600) as i64,
                _ => -10,
            };
            pt.push(pt_event(
                pt_cursor,
                pt_cursor + TimeDelta::seconds(sleep_secs),
                *rng.choose(wake_types),
                (rng.gen_range(4) == 0).then_some("svchost.exe"),
            ));
        }

        let (sessions, wakes) = (
            pair_modern_standby_sessions(&kp),
            parse_power_troubleshooter_events(&pt),
        );
        assert!(sessions.len() <= kp.len() / 2 && wakes.len() <= pt.len());
        let finding = modern_standby_wake_loop_finding("power_battery", &sessions, &wakes);
        if sessions.len() < MIN_WAKE_LOOP_EVENTS && wakes.len() < MIN_WAKE_LOOP_EVENTS {
            assert!(finding.is_none(), "case {case}");
            continue;
        }
        if let Some(issue) = finding {
            let incidents = extract_title_count(&issue.title);
            assert!(
                (MIN_WAKE_LOOP_EVENTS..=sessions.len().max(wakes.len())).contains(&incidents),
                "case {case}"
            );
            assert!(sum_breakdown(&issue.technical_details, "  Exit reason: ") <= sessions.len());
            assert!(sum_breakdown(&issue.technical_details, "  Wake source: ") <= wakes.len());
        }
    }
}

// 5. Online/Offline parity for Winlogon\Userinit

struct WinlogonParityRunner(Option<String>);

#[async_trait::async_trait]
impl CommandRunner for WinlogonParityRunner {
    async fn run(
        &self,
        program: &str,
        args: &[&str],
        _timeout: Duration,
    ) -> Result<CmdOutput, String> {
        if program.eq_ignore_ascii_case("reg.exe") {
            return match args {
                ["load", ..] | ["unload", ..] => {
                    Ok(CmdOutput::ok("The operation completed successfully.\r\n"))
                }
                ["query", key, "/v", value_name, ..]
                    if value_name.eq_ignore_ascii_case("Userinit")
                        && key
                            .to_ascii_lowercase()
                            .ends_with(r"\microsoft\windows nt\currentversion\winlogon") =>
                {
                    if let Some(ref raw) = self.0 {
                        let printed = key
                            .strip_prefix("HKLM\\")
                            .or_else(|| key.strip_prefix("hklm\\"))
                            .map_or_else(
                                || (*key).to_string(),
                                |r| format!(r"HKEY_LOCAL_MACHINE\{r}"),
                            );
                        Ok(CmdOutput::ok(format!(
                            "\r\n{printed}\r\n    Userinit    REG_SZ    {raw}\r\n\r\n"
                        )))
                    } else {
                        Ok(CmdOutput::with_output(1, "", "ERROR: value not found\r\n"))
                    }
                }
                ["query", ..] => Ok(CmdOutput::with_output(1, "", "ERROR: value not found\r\n")),
                _ => Ok(CmdOutput::ok("")),
            };
        }
        Ok(CmdOutput::ok(""))
    }

    async fn run_streaming(
        &self,
        p: &str,
        a: &[&str],
        _tx: Option<Sender<String>>,
        t: Duration,
    ) -> Result<CmdOutput, String> {
        self.run(p, a, t).await
    }
}

#[tokio::test]
async fn contract_winlogon_userinit_online_offline_parity_across_all_states() {
    let cases: &[(&str, Option<&str>, bool)] = &[
        ("missing", None, true),
        ("empty", Some(""), true),
        ("whitespace", Some("   \t  "), true),
        ("commas_only", Some(", ,"), true),
        ("unrelated_exe", Some(r"C:\evil\malware.exe,"), true),
        ("cmd_shell", Some("cmd.exe"), true),
        (
            "semicolon_chain",
            Some(r"C:\Windows\system32\userinit.exe;C:\evil.exe"),
            true,
        ),
        ("unc_share", Some(r"\\server\share\userinit.exe,"), true),
        (
            "canonical",
            Some(r"C:\Windows\system32\userinit.exe,"),
            false,
        ),
        (
            "with_extra",
            Some(r"C:\Windows\System32\userinit.exe, C:\Tools\helper.exe"),
            false,
        ),
        (
            "systemroot_env",
            Some(r"%SystemRoot%\system32\userinit.exe,"),
            false,
        ),
        (
            "windir_env",
            Some(r"%windir%\system32\userinit.exe,"),
            false,
        ),
        ("bare", Some("userinit.exe,"), false),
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

    for &(label, raw_value, expect_flagged) in cases {
        if let Some(raw) = raw_value {
            let online = tweaks::file_assoc_logon::is_valid_winlogon_userinit(raw, windows_root);
            let offline = winmedic::modules::offline::is_valid_winlogon_userinit(raw);
            assert_eq!(online, !expect_flagged, "{label}");
            assert_eq!(offline, online, "{label}");
            assert_eq!(
                shared_winlogon::is_valid_winlogon_userinit(
                    raw,
                    WinlogonTarget::Online { windows_root }
                ),
                online
            );
            assert_eq!(
                shared_winlogon::is_valid_winlogon_userinit(raw, WinlogonTarget::Offline),
                offline
            );
        }

        let runner: Arc<dyn CommandRunner> =
            Arc::new(WinlogonParityRunner(raw_value.map(str::to_string)));
        let store = winmedic::utils::registry::InMemoryRegistryStore::new();
        if let Some(val) = raw_value {
            store.insert_sz(
                r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
                "Userinit",
                val,
            );
        }
        let online_issues = TweaksModule::with_paths(
            ModuleConfig::default(),
            Arc::clone(&runner),
            hosts_path.clone(),
            pol_path.clone(),
            backup_dir.clone(),
        )
        .with_registry(Arc::new(store))
        .with_windows_root(PathBuf::from(windows_root))
        .with_drive_type(Arc::new(|_| DRIVE_FIXED))
        .with_ram(Arc::new(|| 16 * 1024 * 1024 * 1024))
        .with_cpu_count(Arc::new(|| 8))
        .scan(None)
        .await
        .unwrap();
        let on = online_issues
            .iter()
            .find(|i| i.id == tweaks::file_assoc_logon::WINLOGON_USERINIT_ID);

        let target = OfflineTarget::from_parts(
            offline_win_dir.clone(),
            offline_root.clone(),
            offline_root.clone(),
        );
        let offline_issues =
            OfflineModule::with_runner(target, Arc::clone(&runner), CancellationToken::new())
                .with_backup_dir(backup_dir.clone())
                .with_sfc_log_dir(ws.path().join("sfc_logs"))
                .scan(None)
                .await
                .unwrap();
        let off = offline_issues
            .iter()
            .find(|i| i.id == OFFLINE_WINLOGON_USERINIT_ID);

        assert_eq!(
            (on.is_some(), off.is_some()),
            (expect_flagged, expect_flagged),
            "{label}"
        );
        if let (Some(on), Some(off)) = (on, off) {
            assert_eq!(
                (on.severity, off.severity),
                (Severity::Critical, Severity::Critical),
                "{label}"
            );
            assert_eq!(
                (on.risk_score, off.risk_score),
                (RiskScore::High, RiskScore::High),
                "{label}"
            );
            assert!(
                !on.is_selected && !off.is_selected && !on.advice_only && !off.advice_only,
                "{label}"
            );
            assert_eq!(
                (on.effective_repair_phase(), off.effective_repair_phase()),
                (
                    RepairPhase::PoliciesAndServices,
                    RepairPhase::PoliciesAndServices
                ),
                "{label}"
            );
        }
    }
}
