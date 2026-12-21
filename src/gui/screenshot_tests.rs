//! Off-screen `SoftwareRenderer` PNG screenshot harness for visual inspection.
//!
//! Renders every core WinMedic view and modal in Dark and Light mode at
//! `960x640` and `1280x820` strictly off-screen via [`MinimalSoftwareWindow`] —
//! never opens a real OS window or touches desktop state.
//!
//! Run on demand with:
//! ```powershell
//! $env:WINMEDIC_SCREENSHOT_DIR = "path\to\screenshots"
//! cargo test --locked --lib gui::tests::screenshot_tests::capture_all_visual_screenshots -- --ignored --test-threads=1
//! ```

use super::*;
use crate::config::ArchivedFinding;
use std::path::PathBuf;

fn rich_easy_result_app(theme: ThemePreference) -> App {
    let mut app = easy_fresh_app();
    app.config.theme = theme;
    app.scan.duration = Some(Duration::from_secs(38));
    app.scan.health_score = 62;
    app.status_message = Some("Scan finished: 3 issues found (health: 62/100)".into());

    let mut dism = Issue::new(
        "sys_dism_corrupt",
        "system_integrity",
        "Windows component store has repairable corruption",
        "System Files",
        Severity::Critical,
        RiskScore::Medium,
        "DISM detected component store corruption that can cause Windows Update failures.",
        "DISM /ScanHealth -> The component store is repairable.",
        "Run DISM /RestoreHealth to repair component files.",
        vec!["Run DISM /Online /Cleanup-Image /RestoreHealth".into()],
    )
    .with_benefit(RepairBenefit::SystemFiles)
    .with_pace(RepairPace::Long)
    .with_reclaimable_bytes(3 * GB)
    .with_requires_reboot(true);
    dism.is_selected = true;

    let mut net = Issue::new(
        "net_dns_failure",
        "network",
        "Stale DNS cache and Winsock entries",
        "Network",
        Severity::Warning,
        RiskScore::Low,
        "Flushing the DNS resolver cache restores reliable name lookups.",
        "ipconfig /displaydns -> 482 stale entries",
        "Flush DNS resolver cache.",
        vec!["Run ipconfig /flushdns".into()],
    )
    .with_benefit(RepairBenefit::Internet)
    .with_pace(RepairPace::Quick);
    net.is_selected = true;

    let mut manual = Issue::new(
        "hw_bios_outdated",
        "whea_logger",
        "Motherboard firmware update recommended",
        "Hardware",
        Severity::Info,
        RiskScore::High,
        "Hardware logs suggest checking your motherboard vendor for a BIOS update.",
        "WHEA Event 17: Corrected PCIe error",
        "Update BIOS from vendor website.",
        vec!["By hand: Check motherboard manufacturer support page".into()],
    )
    .with_advice_only();
    manual.is_selected = false;

    app.issues = vec![dism, net, manual];
    app
}

fn rich_easy_scanning_app(theme: ThemePreference) -> App {
    let mut app = easy_fresh_app();
    app.config.theme = theme;
    app.scan.is_scanning = true;
    app.scan.overall_progress = 72;
    app.scan.started_at = Instant::now().checked_sub(Duration::from_secs(48));
    for m in &mut app.scan.module_progress_list {
        m.is_done = true;
    }
    let target_idx = app
        .scan
        .module_progress_list
        .iter()
        .position(|m| m.id == "system_cleaner")
        .unwrap_or(0);
    if let Some(m) = app.scan.module_progress_list.get_mut(target_idx) {
        m.is_done = false;
        m.step = "Checking Windows component store (DISM)".to_string();
    }
    app
}

fn rich_easy_repairing_app(theme: ThemePreference) -> App {
    let mut app = rich_easy_result_app(theme);
    app.repair.is_fixing = true;
    app.repair.total_to_fix = 2;
    app.repair.fixed_count = 1;
    app.repair.failed_count = 0;
    app.repair.step_since = Instant::now().checked_sub(Duration::from_secs(75));
    app.repair.step_percent = Some(48.0);
    app.repair.current_fix_title = "Windows component store has repairable corruption".into();
    app
}

fn rich_easy_restart_app(theme: ThemePreference) -> App {
    let mut app = easy_fresh_app();
    app.config.theme = theme;
    app.scan.duration = Some(Duration::from_secs(24));
    let mut reboot_issue = issue(
        "sys_dism_corrupt",
        "Windows component store repaired",
        Severity::Critical,
    )
    .with_requires_reboot(true);
    reboot_issue.is_fixed = true;
    reboot_issue.is_reboot_pending = true;
    app.issues = vec![reboot_issue];
    app
}

fn rich_advanced_findings_app(theme: ThemePreference) -> App {
    let mut app = fresh_app();
    app.config.theme = theme;
    app.scan.health_score = 68;
    app.scan.last_timestamp = Some("2026-12-12 00:15".into());
    app.scan.duration = Some(Duration::from_secs(42));
    app.scan
        .log_messages
        .push_back("[OK] Storage health verified (NVMe SMART OK)".into());
    app.scan
        .log_messages
        .push_back("[WARN] Component store contains 1.4 GB superseded packages".into());
    app.scan
        .log_messages
        .push_back("[X] Windows Update service stopped unexpectedly".into());
    app.repair
        .console_lines
        .push_back("[OK] Registry backup saved to C:\\ProgramData\\WinMedic\\backups".into());
    app.repair
        .console_lines
        .push_back("[OK] Flushed Windows DNS resolver cache".into());

    let mut crit = Issue::new(
        "wu_service_stopped",
        "windows_updates",
        "Windows Update service is disabled",
        "Windows Update",
        Severity::Critical,
        RiskScore::Medium,
        "The Windows Update service (wuauserv) is disabled, preventing security patches and driver updates.",
        "Service: wuauserv\nStartType: Disabled (4)\nStatus: Stopped\nLastError: 0x80070422",
        "Re-enable wuauserv to Manual startup and start the service.",
        vec![
            "Set wuauserv start type to Manual".into(),
            "Start wuauserv and verify BITS dependency".into(),
        ],
    );
    crit.is_selected = true;
    crit.requires_reboot = true;

    let mut warn = Issue::new(
        "sys_clean_winsxs",
        "system_cleaner",
        "Component store has 1.4 GB reclaimable updates",
        "Storage & Cleanup",
        Severity::Warning,
        RiskScore::Low,
        "Superseded Windows update packages can be safely removed to reclaim disk space.",
        "DISM /AnalyzeComponentStore -> Reclaimable: 1.42 GB",
        "Run DISM /StartComponentCleanup.",
        vec!["Run DISM /Online /Cleanup-Image /StartComponentCleanup".into()],
    );
    warn.is_selected = true;
    warn.reclaimable_bytes = Some(1_420_000_000);

    let mut advice = Issue::new(
        "hw_bios_outdated",
        "whea_logger",
        "Firmware update recommended by hardware log",
        "Hardware",
        Severity::Info,
        RiskScore::High,
        "WHEA logged corrected PCIe errors that are often fixed by a motherboard BIOS update.",
        "Event 17: Corrected hardware error (PCI Express Root Port)",
        "Check your motherboard vendor website for a BIOS update.",
        vec!["By hand: Download the latest BIOS from your manufacturer".into()],
    );
    advice.advice_only = true;
    advice.is_selected = false;

    let mut fixed = Issue::new(
        "net_dns_flush",
        "network",
        "Stale DNS resolver cache entries",
        "Network",
        Severity::Info,
        RiskScore::Low,
        "DNS cache contained expired records.",
        "ipconfig /flushdns -> Successfully flushed",
        "Flush DNS cache.",
        vec!["Run ipconfig /flushdns".into()],
    );
    fixed.is_fixed = true;
    fixed.is_selected = false;

    app.issues = vec![crit, warn, advice, fixed];
    app
}

fn rich_settings_undo_app(theme: ThemePreference) -> App {
    let mut app = fresh_app();
    app.config.theme = theme;
    app.active_tab = TAB_SETTINGS;
    app.open_settings_page(SettingsPage::Undo);
    app.safety.backup_records.push(BackupRecord {
        id: "b2".into(),
        timestamp: "2026-12-11 18:45:10".into(),
        description: "Re-enabled Windows Update service (wuauserv)".into(),
        key_path: r"HKLM\SYSTEM\CurrentControlSet\Services\wuauserv".into(),
        file_path: r"C:\backups\b2.reg".into(),
    });
    app.config.archived_findings.push(ArchivedFinding {
        id: "hw_bios_outdated".into(),
        title: "Firmware update recommended by hardware log".into(),
        archived_at: "2026-12-10".into(),
    });
    app
}

fn rich_banners_all_app(theme: ThemePreference) -> App {
    let mut app = crashed(with_update(rich_advanced_findings_app(theme)));
    if let Some(update) = app.available_update.as_mut() {
        update.current_version = env!("CARGO_PKG_VERSION").to_string();
        update.latest_version = "v0.20.0".to_string();
        update.release_url =
            "https://github.com/SecretLUL/WinMedic/releases/tag/v0.20.0".to_string();
    }
    app.issues[0].is_reboot_pending = true;
    app.scan.not_checked = crate::modules::NotChecked::of(
        "network",
        &[
            "The proxy configuration was not checked.".to_string(),
            "The Winsock catalog was not checked.".to_string(),
        ],
    );
    app.scan.not_checked.extend(crate::modules::NotChecked::of(
        "system_cleaner",
        &["DISM component store analysis timed out after 15 minutes.".to_string()],
    ));
    app
}

fn rich_unicode_cjk_app(theme: ThemePreference) -> App {
    let mut app = fresh_app();
    app.config.theme = theme;
    app.scan.health_score = 76;
    app.scan.duration = Some(Duration::from_secs(21));
    app.search_query = "ÄÖÜ".into();
    app.status_message = Some("Prüfung abgeschlossen · 日本語テスト / 中文测试 / 한국어".into());
    app.issues = vec![
        Issue::new(
            "unicode_umlaut_cjk",
            "system_integrity",
            "Systemprüfung ÄÖÜäöüß — 日本語テスト / 中文测试 / 한국어",
            "Systemdateien / システム診断",
            Severity::Warning,
            RiskScore::Low,
            "Überprüfung der Datenträger- und Registrierungsschlüssel für Benutzer Müller (ÄÖÜäöüß). Multi-script: 日本語テスト, 中文测试, 한국어 진단.",
            "Pfad: C:\\Benutzer\\Müller\\ÄÖÜäöüß\\Bericht.log\n日本語: コンポーネントストアの確認完了\n中文: 系统文件检查正常\n한국어: 시스템 파일 무결성 확인 완료",
            "Reparatur für ÄÖÜäöüß und CJK-Einträge sicher ausführen.",
            vec![
                "Schritt 1: Temporäre Dateien bereinigen (ÄÖÜäöüß)".into(),
                "手順 2: 日本語テスト / 中文测试 / 한국어 を検証".into(),
            ],
        ),
        Issue::new(
            "unicode_second",
            "network",
            "Netzwerkgröße prüfen (Größe: 1,4 GB) — ネットワーク診断",
            "Netzwerk / 网络",
            Severity::Info,
            RiskScore::Low,
            "DNS-Zwischenspeicher enthält veraltete Einträge.",
            "ipconfig /displaydns -> OK",
            "DNS-Cache leeren.",
            vec!["ipconfig /flushdns ausführen".into()],
        ),
    ];
    app
}

#[test]
fn screenshot_harness_writes_valid_png_to_temp_file() {
    let path = std::env::temp_dir().join(format!("winmedic_png_smoke_{}.png", std::process::id()));
    let h = GuiHarness::sized(easy_fresh_app(), MIN_WIDTH, MIN_HEIGHT);
    h.save_png(&path);

    let bytes = std::fs::read(&path).expect("read generated png");
    let _ = std::fs::remove_file(&path);
    assert!(bytes.len() > 256, "PNG too small: {} bytes", bytes.len());
    assert_eq!(&bytes[..8], b"\x89PNG\r\n\x1a\n", "invalid PNG signature");
}

#[test]
#[ignore = "off-screen screenshot harness; run with WINMEDIC_SCREENSHOT_DIR=<dir> cargo test --locked --lib gui::tests::screenshot_tests::capture_all_visual_screenshots -- --ignored --test-threads=1"]
fn capture_all_visual_screenshots() {
    let out_dir = std::env::var_os("WINMEDIC_SCREENSHOT_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("winmedic_screenshots"));
    std::fs::create_dir_all(&out_dir).expect("create screenshot output dir");

    let themes = [
        ("dark", ThemePreference::Dark),
        ("light", ThemePreference::Light),
    ];
    let both_sizes = [(960u32, 640u32, "960x640"), (1280u32, 820u32, "1280x820")];

    let mut saved = 0usize;
    let mut capture = |name: &str, app: App, w: u32, h_px: u32, setup: fn(&GuiHarness)| {
        let harness = GuiHarness::sized(app, w, h_px);
        setup(&harness);
        let path = out_dir.join(format!("{name}.png"));
        let buf = harness.save_png(&path);
        assert!(
            distinct_pixel_colors(&buf) >= 5,
            "screenshot {name} rendered blank"
        );
        saved += 1;
    };
    let noop: fn(&GuiHarness) = |_| {};

    for (tag, theme) in themes {
        // 1. easy_unscanned_{dark,light}_{960x640,1280x820}.png
        for (w, h_px, sz) in both_sizes {
            let mut app = easy_fresh_app();
            app.config.theme = theme;
            capture(&format!("easy_unscanned_{tag}_{sz}"), app, w, h_px, noop);
        }

        // 2. easy_scanning_{dark,light}_960x640.png
        capture(
            &format!("easy_scanning_{tag}_960x640"),
            rich_easy_scanning_app(theme),
            960,
            640,
            noop,
        );

        // 2b. easy_repairing_{dark,light}_960x640.png
        capture(
            &format!("easy_repairing_{tag}_960x640"),
            rich_easy_repairing_app(theme),
            960,
            640,
            noop,
        );

        // 3. easy_result_{dark,light}_{960x640,1280x820}.png
        for (w, h_px, sz) in both_sizes {
            capture(
                &format!("easy_result_{tag}_{sz}"),
                rich_easy_result_app(theme),
                w,
                h_px,
                noop,
            );
        }

        // 4. easy_restart_{dark,light}_960x640.png
        capture(
            &format!("easy_restart_{tag}_960x640"),
            rich_easy_restart_app(theme),
            960,
            640,
            noop,
        );

        // 5. modal_usage_consent_{dark,light}_960x640.png
        let mut consent = easy_fresh_app();
        consent.config.theme = theme;
        consent.open_usage_question();
        capture(
            &format!("modal_usage_consent_{tag}_960x640"),
            consent,
            960,
            640,
            noop,
        );

        // 6. modal_usage_preview_{dark,light}_960x640.png
        let mut preview = easy_fresh_app();
        preview.config.theme = theme;
        preview.open_usage_question();
        preview.open_usage_preview();
        capture(
            &format!("modal_usage_preview_{tag}_960x640"),
            preview,
            960,
            640,
            noop,
        );

        // 7. modal_confirm_{dark,light}_960x640.png
        let mut confirm = fresh_app();
        confirm.config.theme = theme;
        confirm.active_tab = TAB_SETTINGS;
        confirm.open_settings_page(SettingsPage::General);
        confirm.pending_confirm = Some(ConfirmRequest::Remove);
        capture(
            &format!("modal_confirm_{tag}_960x640"),
            confirm,
            960,
            640,
            noop,
        );

        // 8. modal_help_{dark,light}_960x640.png
        let mut help = rich_advanced_findings_app(theme);
        help.overlays.show_help = true;
        capture(&format!("modal_help_{tag}_960x640"), help, 960, 640, noop);

        // 9. advanced_findings_{dark,light}_{960x640,1280x820}.png
        for (w, h_px, sz) in both_sizes {
            capture(
                &format!("advanced_findings_{tag}_{sz}"),
                rich_advanced_findings_app(theme),
                w,
                h_px,
                noop,
            );
        }

        // 10. advanced_logs_{dark,light}_{960x640,1280x820}.png
        for (w, h_px, sz) in both_sizes {
            capture(
                &format!("advanced_logs_{tag}_{sz}"),
                rich_advanced_findings_app(theme),
                w,
                h_px,
                |h| {
                    h.ui_mut().log_open = true;
                    h.ui_mut().log_kind = Some(bridge::LogKind::Scan);
                    h.sync();
                },
            );
        }

        // 11. settings_general_{dark,light}_{960x640,1280x820}.png
        for (w, h_px, sz) in both_sizes {
            let mut general_app = fresh_app();
            general_app.config.theme = theme;
            general_app.active_tab = TAB_SETTINGS;
            general_app.open_settings_page(SettingsPage::General);
            capture(
                &format!("settings_general_{tag}_{sz}"),
                general_app,
                w,
                h_px,
                noop,
            );
        }

        // 12. settings_undo_{dark,light}_960x640.png
        capture(
            &format!("settings_undo_{tag}_960x640"),
            rich_settings_undo_app(theme),
            960,
            640,
            noop,
        );

        // 13. banners_all_{dark,light}_{960x640,1280x820}.png
        for (w, h_px, sz) in both_sizes {
            capture(
                &format!("banners_all_{tag}_{sz}"),
                rich_banners_all_app(theme),
                w,
                h_px,
                |h| {
                    h.ui_mut().not_checked_expanded = true;
                    h.sync();
                },
            );
        }

        // 14. unicode_cjk_{dark,light}_960x640.png
        capture(
            &format!("unicode_cjk_{tag}_960x640"),
            rich_unicode_cjk_app(theme),
            960,
            640,
            noop,
        );
    }

    assert_eq!(saved, 42, "expected 42 visual screenshots");
}

#[test]
#[ignore = "off-screen screenshot harness for ScanDiff & Copy for AI; run with WINMEDIC_SCREENSHOT_DIR=<dir> cargo test --locked --lib gui::tests::screenshot_tests::capture_copy_ai_and_diff_screenshots -- --ignored --test-threads=1"]
fn capture_copy_ai_and_diff_screenshots() {
    use crate::engine::scan_diff::ScanSnapshot;

    let out_dir = std::env::var_os("WINMEDIC_SCREENSHOT_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("winmedic_copy_ai_screenshots"));
    std::fs::create_dir_all(&out_dir).expect("create screenshot output dir");

    let make_diff = |curr_issues: &[Issue], curr_health: u8| {
        let prev_issues = vec![
            issue(
                "net_dns_failure",
                "DNS resolution failed",
                Severity::Warning,
            ),
            issue("net_autoconfig_url", "Dead PAC URL", Severity::Warning),
            issue(
                "storage_ssd_trim_disabled",
                "SSD TRIM disabled",
                Severity::Warning,
            ),
            issue("tweak_svc_wlansvc", "WlanSvc disabled", Severity::Warning),
            curr_issues
                .first()
                .cloned()
                .unwrap_or_else(|| issue("still_open", "Still open", Severity::Warning)),
        ];
        let prev = ScanSnapshot::from_issues_at(&prev_issues, 42, "2026-12-12 09:00:00");
        let curr = ScanSnapshot::from_issues_at(curr_issues, curr_health, "2026-12-12 10:15:00");
        prev.diff_against(&curr)
    };

    for (tag, theme) in [
        ("dark", ThemePreference::Dark),
        ("light", ThemePreference::Light),
    ] {
        // Easy Mode (960x640): ScanDiff + Copy for AI button visible with open advice & fixable issues.
        let mut easy_app = rich_easy_result_app(theme);
        let easy_diff = make_diff(&easy_app.issues, easy_app.scan.health_score);
        easy_app.scan.last_diff = Some(easy_diff);
        let h_easy = GuiHarness::sized(easy_app, 960, 640);
        let buf = h_easy.save_png(&out_dir.join(format!("easy_diff_copy_ai_{tag}_960x640.png")));
        assert!(distinct_pixel_colors(&buf) >= 5);

        // Easy Mode (960x640): Advice-only remaining + "Copied for AI" confirmation state.
        let mut easy_advice = easy_fresh_app();
        easy_advice.config.theme = theme;
        easy_advice.scan.duration = Some(Duration::from_secs(31));
        easy_advice.scan.health_score = 82;
        let tdr = Issue::new(
            "crash_gpu_tdr_resets",
            "crash_analysis",
            "Graphics driver reset (TDR) occurred 4 times",
            "Hardware & Stability",
            Severity::Warning,
            RiskScore::Low,
            "Windows reset the display driver without crashing to a blue screen.",
            "Display Event 4101: 4 resets in 30 days (nvlddmkm)",
            "Clean-install the latest graphics driver.",
            vec!["By hand: Reinstall graphics driver from vendor".into()],
        )
        .with_advice_only();
        easy_advice.issues = vec![tdr];
        easy_advice.scan.last_diff = Some(make_diff(&easy_advice.issues, 82));
        easy_advice.overlays.ai_copied_at = Some(Instant::now());
        easy_advice.status_message =
            Some("Copied redacted diagnostic summary for AI to clipboard.".into());
        let h_advice = GuiHarness::sized(easy_advice, 960, 640);
        let buf = h_advice.save_png(&out_dir.join(format!("easy_advice_copied_{tag}_960x640.png")));
        assert!(distinct_pixel_colors(&buf) >= 5);

        // Advanced Mode (960x640 min width): Verify RGB/Aurora "Copy for AI" button and layout.
        let mut adv_min_ai = rich_advanced_findings_app(theme);
        adv_min_ai.scan.last_diff =
            Some(make_diff(&adv_min_ai.issues, adv_min_ai.scan.health_score));
        let h_adv_min_ai = GuiHarness::sized(adv_min_ai, 960, 640);
        let buf = h_adv_min_ai
            .save_png(&out_dir.join(format!("advanced_diff_copy_ai_{tag}_960x640.png")));
        assert!(distinct_pixel_colors(&buf) >= 5);

        // Advanced Mode (1280x820): ScanDiff strip + Copy for AI button + Findings master-detail.
        let mut adv_app = rich_advanced_findings_app(theme);
        let adv_diff = make_diff(&adv_app.issues, adv_app.scan.health_score);
        adv_app.scan.last_diff = Some(adv_diff);
        let h_adv = GuiHarness::sized(adv_app, 1280, 820);
        let buf =
            h_adv.save_png(&out_dir.join(format!("advanced_diff_copy_ai_{tag}_1280x820.png")));
        assert!(distinct_pixel_colors(&buf) >= 5);

        // Advanced Mode (960x640 min width): Verify zero clipping/overflow with ScanDiff + Copied for AI.
        let mut adv_min = rich_advanced_findings_app(theme);
        let adv_min_diff = make_diff(&adv_min.issues, adv_min.scan.health_score);
        adv_min.scan.last_diff = Some(adv_min_diff);
        adv_min.overlays.ai_copied_at = Some(Instant::now());
        adv_min.status_message =
            Some("Copied redacted diagnostic summary for AI to clipboard.".into());
        let h_adv_min = GuiHarness::sized(adv_min, 960, 640);
        let buf =
            h_adv_min.save_png(&out_dir.join(format!("advanced_diff_copied_{tag}_960x640.png")));
        assert!(distinct_pixel_colors(&buf) >= 5);
    }
}

/// Focused visual capture for the combined first-start modal and the new
/// update/pre-release settings (including the disabled/greyed-out state) in
/// Dark and Light mode at minimum size (`960x640`).
#[test]
#[ignore = "on-demand off-screen PNG screenshot capture"]
fn capture_first_start_and_update_settings_screenshots() {
    let out_dir = std::env::var("WINMEDIC_SCREENSHOT_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir().join("winmedic_first_start_screenshots"));
    std::fs::create_dir_all(&out_dir).expect("create screenshot output dir");

    for (tag, theme) in [
        ("dark", ThemePreference::Dark),
        ("light", ThemePreference::Light),
    ] {
        // 1. Combined first-start modal (updates + usage data) at 960x640
        let mut first = easy_fresh_app();
        first.config.theme = theme;
        first.open_first_start_modal();
        let h_first = GuiHarness::sized(first, 960, 640);
        let buf = h_first.save_png(&out_dir.join(format!("first_start_{tag}_960x640.png")));
        assert!(distinct_pixel_colors(&buf) >= 5);

        // 2. Settings > General with CheckForUpdates ON (pre-releases enabled) at 960x640
        let mut gen_on = fresh_app();
        gen_on.config.theme = theme;
        gen_on.config.check_for_updates = true;
        gen_on.config.check_for_prereleases = true;
        gen_on.active_tab = TAB_SETTINGS;
        gen_on.open_settings_page(SettingsPage::General);
        let h_on = GuiHarness::sized(gen_on, 960, 640);
        let buf = h_on.save_png(&out_dir.join(format!("settings_general_on_{tag}_960x640.png")));
        assert!(distinct_pixel_colors(&buf) >= 5);

        // 3. Settings > General with CheckForUpdates OFF (pre-releases greyed out) at 960x640
        let mut gen_off = fresh_app();
        gen_off.config.theme = theme;
        gen_off.config.check_for_updates = false;
        gen_off.config.check_for_prereleases = true;
        gen_off.active_tab = TAB_SETTINGS;
        gen_off.open_settings_page(SettingsPage::General);
        let h_off = GuiHarness::sized(gen_off, 960, 640);
        let buf = h_off.save_png(&out_dir.join(format!("settings_general_off_{tag}_960x640.png")));
        assert!(distinct_pixel_colors(&buf) >= 5);
    }
}

/// Focused visual capture for `ModuleDropdown` popup (scrollbar + keyboard
/// scroll-into-view) in Dark and Light mode at minimum size (`960x640`).
#[test]
#[ignore = "on-demand off-screen PNG screenshot capture"]
fn capture_module_dropdown_screenshots() {
    let out_dir = std::env::var("WINMEDIC_SCREENSHOT_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir().join("winmedic_module_dropdown_screenshots"));
    std::fs::create_dir_all(&out_dir).expect("create screenshot output dir");

    for (tag, theme) in [
        ("dark", ThemePreference::Dark),
        ("light", ThemePreference::Light),
    ] {
        let app = rich_advanced_findings_app(theme);
        let h = GuiHarness::sized(app, 960, 640);
        h.render();

        // Focus search box -> Tab 4x to ModuleDropdown -> DownArrow opens popup at top.
        h.dispatch_text("/");
        for _ in 0..4 {
            h.dispatch_key(SlintKey::Tab);
        }
        h.dispatch_key(SlintKey::DownArrow);
        let top_buf = h.save_png(&out_dir.join(format!("module_dropdown_top_{tag}_960x640.png")));
        assert!(distinct_pixel_colors(&top_buf) >= 5);

        // End jumps to the bottom option and scrolls the viewport & scrollbar thumb to bottom.
        h.dispatch_key(SlintKey::End);
        let bottom_buf =
            h.save_png(&out_dir.join(format!("module_dropdown_scrolled_{tag}_960x640.png")));
        assert!(distinct_pixel_colors(&bottom_buf) >= 5);
        assert_ne!(top_buf, bottom_buf);
    }
}

/// Focused visual capture for the Petrol Gradient top Update banner, the
/// bottom-right VS Code Gradient Toasts + StatusBar bell, and the manual
/// "Check for updates" branch in Settings > General (Dark & Light, 960x640).
#[test]
#[ignore = "on-demand off-screen PNG screenshot capture"]
fn capture_modern_banners_and_manual_update_screenshots() {
    use crate::app::ManualUpdateStatus;
    use crate::utils::updater::UpdateInfo;

    let out_dir = std::env::var("WINMEDIC_SCREENSHOT_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir().join("winmedic_modern_banners_screenshots"));
    std::fs::create_dir_all(&out_dir).expect("create screenshot output dir");

    for (tag, theme) in [
        ("dark", ThemePreference::Dark),
        ("light", ThemePreference::Light),
    ] {
        // 1. Settings > General with auto-updates OFF, pre-releases ON (enabled!),
        //    "Update available!" annotation, and Petrol Gradient top Update banner.
        let mut settings_app = fresh_app();
        settings_app.config.theme = theme;
        settings_app.config.check_for_updates = false;
        settings_app.config.check_for_prereleases = true;
        settings_app.update.manual_status = ManualUpdateStatus::UpdateAvailable;
        settings_app.available_update = Some(UpdateInfo {
            current_version: env!("CARGO_PKG_VERSION").into(),
            latest_version: "v1.2.0-pre.1".into(),
            release_url: "https://github.com/SecretLUL/WinMedic/releases/tag/v1.2.0-pre.1".into(),
            release_name: None,
            release_body: None,
            download: None,
        });
        settings_app.active_tab = TAB_SETTINGS;
        settings_app.open_settings_page(SettingsPage::General);
        let h_set = GuiHarness::sized(settings_app, 960, 640);
        let buf =
            h_set.save_png(&out_dir.join(format!("settings_manual_update_{tag}_960x640.png")));
        assert!(distinct_pixel_colors(&buf) >= 5);

        // 2. Update downloading progress in Petrol Gradient top banner (Home view).
        let mut dl_app = easy_fresh_app();
        dl_app.config.theme = theme;
        dl_app.available_update = Some(UpdateInfo {
            current_version: env!("CARGO_PKG_VERSION").into(),
            latest_version: "v1.2.0".into(),
            release_url: "https://github.com/SecretLUL/WinMedic/releases/tag/v1.2.0".into(),
            release_name: None,
            release_body: None,
            download: None,
        });
        dl_app.is_updating = true;
        dl_app.update.download = Some((4_800_000, 7_500_000));
        let h_dl = GuiHarness::sized(dl_app, 960, 640);
        let buf = h_dl.save_png(&out_dir.join(format!("update_downloading_{tag}_960x640.png")));
        assert!(distinct_pixel_colors(&buf) >= 5);

        // 3. Bottom-right VS Code Gradient Toasts (Crash + Not checked expanded + Restart)
        //    alongside the Petrol Gradient top Update banner on Advanced Findings.
        let mut toast_app = rich_advanced_findings_app(theme);
        toast_app.available_update = Some(UpdateInfo {
            current_version: env!("CARGO_PKG_VERSION").into(),
            latest_version: "v1.2.0".into(),
            release_url: "https://github.com/SecretLUL/WinMedic/releases/tag/v1.2.0".into(),
            release_name: None,
            release_body: None,
            download: None,
        });
        toast_app.issues.push({
            let mut r = issue("pagefile_disabled", "Page file", Severity::Warning);
            r.is_reboot_pending = true;
            r
        });
        toast_app.scan.not_checked = crate::modules::NotChecked::of(
            "storage",
            &["SMART requires administrator privileges.".into()],
        );
        toast_app
            .scan
            .not_checked
            .extend(crate::modules::NotChecked::of(
                "windows_updates",
                &["WUA service timed out after 15 s.".into()],
            ));
        let toast_app = crashed(toast_app);
        let h_toasts = GuiHarness::sized(toast_app, 960, 640);
        h_toasts.window.invoke_toggle_not_checked_details();
        let buf = h_toasts.save_png(&out_dir.join(format!("toasts_expanded_{tag}_960x640.png")));
        assert!(distinct_pixel_colors(&buf) >= 5);

        // 4. Minimize all toasts into the StatusBar notification bell (count badge = 3).
        h_toasts.window.invoke_toggle_notifications();
        let buf =
            h_toasts.save_png(&out_dir.join(format!("toasts_minimized_bell_{tag}_960x640.png")));
        assert!(distinct_pixel_colors(&buf) >= 5);
    }
}
