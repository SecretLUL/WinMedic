//! Off-screen `SoftwareRenderer` PNG screenshot harness (Dark & Light at `960x640`).
//! Run: `$env:WINMEDIC_SCREENSHOT_DIR="<dir>"; cargo test --locked --lib gui::tests::screenshot_tests::capture_all_visual_screenshots -- --ignored --test-threads=1`

use super::*;
use crate::app::ManualUpdateStatus;
use crate::config::ArchivedFinding;
use crate::engine::issue::{RepairBenefit, RepairPace};
use crate::engine::scan_diff::ScanSnapshot;
use crate::utils::updater::UpdateInfo;
use std::path::{Path, PathBuf};

fn save_png(h: &GuiHarness, path: &Path) -> Vec<Rgb8Pixel> {
    let px = h.render();
    if let Some(p) = path.parent() {
        std::fs::create_dir_all(p).unwrap();
    }
    let raw: Vec<u8> = px.iter().flat_map(|p| [p.r, p.g, p.b]).collect();
    let f = std::io::BufWriter::new(std::fs::File::create(path).unwrap());
    let mut enc = png::Encoder::new(f, h.width, h.height);
    enc.set_color(png::ColorType::Rgb);
    enc.set_depth(png::BitDepth::Eight);
    enc.write_header().unwrap().write_image_data(&raw).unwrap();
    px
}

fn with_diff(mut a: App) -> App {
    let prev = vec![
        issue("dns", "DNS failed", Severity::Warning),
        issue("pac", "Dead PAC", Severity::Warning),
        a.issues[0].clone(),
    ];
    let h = a.health_score();
    let p_snap = ScanSnapshot::from_issues_at(&prev, 42, "2026-12-12 09:00:00");
    let c_snap = ScanSnapshot::from_issues_at(&a.issues, h, "2026-12-12 10:15:00");
    a.scan.last_diff = Some(p_snap.diff_against(&c_snap));
    a
}

fn app_with(easy: bool, t: ThemePreference, f: impl FnOnce(&mut App)) -> App {
    let mut a = if easy { easy_app() } else { fresh_app() };
    a.config.theme = t;
    f(&mut a);
    a
}

fn set_update(a: &mut App, latest: &str) {
    a.available_update = Some(UpdateInfo {
        current_version: env!("CARGO_PKG_VERSION").into(),
        latest_version: latest.into(),
        release_url: format!("https://github.com/SecretLUL/WinMedic/releases/tag/{latest}"),
        release_name: None,
        release_body: None,
    });
}

fn rich_easy(t: ThemePreference) -> App {
    app_with(true, t, |a| {
        a.scan.duration = Some(Duration::from_secs(38));
        a.issues = vec![
            issue(
                "sys_dism_corrupt",
                "Windows component store has repairable corruption",
                Severity::Critical,
            )
            .with_benefit(RepairBenefit::SystemFiles)
            .with_pace(RepairPace::Long)
            .with_reclaimable_bytes(3 << 30)
            .with_requires_reboot(true),
            issue(
                "net_dns_failure",
                "Stale DNS cache and Winsock entries",
                Severity::Warning,
            )
            .with_benefit(RepairBenefit::Internet)
            .with_pace(RepairPace::Quick),
            issue(
                "hw_bios_outdated",
                "Motherboard firmware update recommended",
                Severity::Info,
            )
            .with_advice_only(),
        ];
    })
}

fn rich_adv(t: ThemePreference) -> App {
    let a = app_with(false, t, |a| {
        a.scan.last_timestamp = Some("2026-12-12 00:15".into());
        a.scan.duration = Some(Duration::from_secs(42));
        for l in [
            "[OK] Storage verified",
            "[WARN] 1.4 GB superseded",
            "[X] Update stopped",
        ] {
            a.scan.log_messages.push_back(l.into());
        }
        a.repair.console_lines.push_back("[OK] Flushed DNS".into());
        let mut fixed = issue("net_dns_flush", "Stale DNS resolver cache", Severity::Info);
        (fixed.is_fixed, fixed.is_selected) = (true, false);
        a.issues = vec![
            Issue::new(
                "wu_service_stopped",
                "network",
                "Windows Update service is disabled",
                "Windows Update",
                Severity::Critical,
                RiskScore::Medium,
                "The Windows Update service (wuauserv) is disabled and cannot install patches.",
                "HKLM\\SYSTEM\\CurrentControlSet\\Services\\wuauserv\\Start = 4",
                "Re-enable the Windows Update service and start it.",
                vec![
                    "Set wuauserv Start value to 3 (Manual)".into(),
                    "Start the wuauserv service".into(),
                ],
            )
            .with_requires_reboot(true),
            issue(
                "sys_clean_winsxs",
                "Component store has 1.4 GB reclaimable updates",
                Severity::Warning,
            )
            .with_reclaimable_bytes(1_420_000_000),
            issue(
                "hw_bios_outdated",
                "Firmware update recommended",
                Severity::Info,
            )
            .with_advice_only(),
            fixed,
        ];
    });
    with_diff(a)
}

fn rich_banners(t: ThemePreference) -> App {
    use chrono::TimeZone;
    let mut a = rich_adv(t);
    set_update(&mut a, "v1.2.0");
    let raw = include_bytes!("../../tests/fixtures/events/wevtutil_app_error_1000_winmedic.bin");
    let ev = crate::utils::event_xml::parse_events(&crate::utils::decode::decode_output(raw));
    a.offer_crashes(
        &[],
        &ev,
        chrono::Utc
            .with_ymd_and_hms(2026, 10, 13, 22, 0, 0)
            .unwrap(),
    );
    a.issues[0].is_reboot_pending = true;
    a.scan.not_checked = crate::modules::NotChecked::of("network", &["Proxy not checked.".into()]);
    a.scan.not_checked.extend(crate::modules::NotChecked::of(
        "system_cleaner",
        &["DISM timed out.".into()],
    ));
    a
}

#[test]
fn screenshot_harness_writes_valid_png_to_temp_file() {
    let path = std::env::temp_dir().join(format!("winmedic_png_smoke_{}.png", std::process::id()));
    save_png(&GuiHarness::sized(easy_app(), MIN_W, MIN_H), &path);
    let bytes = std::fs::read(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    assert!(bytes.len() > 256 && &bytes[..8] == b"\x89PNG\r\n\x1a\n");
}

#[test]
#[ignore = "off-screen screenshot harness; set WINMEDIC_SCREENSHOT_DIR"]
fn capture_all_visual_screenshots() {
    let out = std::env::var_os("WINMEDIC_SCREENSHOT_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("winmedic_screenshots"));
    std::fs::create_dir_all(&out).unwrap();
    for (tag, t) in [
        ("dark", ThemePreference::Dark),
        ("light", ThemePreference::Light),
    ] {
        let shot = |name: &str, app: App, setup: fn(&GuiHarness)| {
            let h = GuiHarness::sized(app, MIN_W, MIN_H);
            setup(&h);
            let p = out.join(format!("{name}_{tag}_960x640.png"));
            assert!(colors(&save_png(&h, &p)) >= 5, "{name}_{tag}");
        };
        let noop: fn(&GuiHarness) = |_| {};
        shot("easy_unscanned", app_with(true, t, |_| {}), noop);
        shot(
            "easy_scanning",
            app_with(true, t, |a| {
                a.scan.is_scanning = true;
                a.scan.overall_progress = 72;
                a.scan.started_at = Instant::now().checked_sub(Duration::from_secs(48));
                a.scan
                    .module_progress_list
                    .iter_mut()
                    .for_each(|m| m.is_done = true);
                a.scan.module_progress_list[0].is_done = false;
                a.scan.module_progress_list[0].step = "Checking DISM".into();
            }),
            noop,
        );
        let mut rep = rich_easy(t);
        (
            rep.repair.is_fixing,
            rep.repair.total_to_fix,
            rep.repair.fixed_count,
            rep.repair.step_percent,
        ) = (true, 2, 1, Some(48.0));
        rep.repair.step_since = Instant::now().checked_sub(Duration::from_secs(75));
        rep.repair.current_fix_title = "Repairing component store".into();
        shot("easy_repairing", rep, noop);
        shot("easy_result", with_diff(rich_easy(t)), noop);
        shot(
            "easy_restart",
            app_with(true, t, |a| {
                a.scan.duration = Some(Duration::from_secs(24));
                let mut rb = issue(
                    "sys_dism_corrupt",
                    "Component store repaired",
                    Severity::Critical,
                )
                .with_requires_reboot(true);
                (rb.is_fixed, rb.is_reboot_pending) = (true, true);
                a.issues = vec![rb];
            }),
            noop,
        );
        shot(
            "modal_first_start",
            app_with(true, t, App::open_first_start_modal),
            noop,
        );
        shot(
            "modal_usage_consent",
            app_with(true, t, App::open_usage_question),
            noop,
        );
        shot(
            "modal_usage_preview",
            app_with(true, t, |a| {
                a.open_usage_question();
                a.open_usage_preview();
            }),
            noop,
        );
        shot(
            "modal_confirm",
            app_with(false, t, |a| {
                a.active_tab = TAB_SETTINGS;
                a.open_settings_page(SettingsPage::General);
                a.open_confirm(ConfirmRequest::Remove);
            }),
            noop,
        );
        let mut help = rich_adv(t);
        help.open_help();
        shot("modal_help", help, noop);
        shot("advanced_findings", rich_adv(t), noop);
        shot("advanced_findings_expanded", rich_adv(t), |h| {
            h.render();
            h.window.set_findings_details_expanded(true);
        });
        shot("advanced_logs", rich_adv(t), |h| {
            ui_mut(h).log_open = true;
            h.sync();
        });
        shot(
            "settings_repairs",
            app_with(false, t, |a| {
                a.active_tab = TAB_SETTINGS;
                a.open_settings_page(SettingsPage::Repairs);
            }),
            noop,
        );
        shot(
            "settings_general",
            app_with(false, t, |a| {
                a.active_tab = TAB_SETTINGS;
                a.config.check_for_updates = false;
                a.config.check_for_prereleases = true;
                a.update.manual_status = ManualUpdateStatus::UpdateAvailable;
                a.open_settings_page(SettingsPage::General);
                set_update(a, "v1.2.0-pre.1");
            }),
            noop,
        );
        shot(
            "settings_undo",
            app_with(false, t, |a| {
                a.active_tab = TAB_SETTINGS;
                a.open_settings_page(SettingsPage::Undo);
                a.config.archived_findings.push(ArchivedFinding {
                    id: "hw_bios".into(),
                    title: "Firmware update".into(),
                    archived_at: "2026-12-10".into(),
                });
            }),
            noop,
        );
        shot("banners_all", rich_banners(t), |h| {
            ui_mut(h).not_checked_expanded = true;
            h.sync();
        });
        shot("banners_minimized", rich_banners(t), |h| {
            h.window.invoke_toggle_notifications()
        });
        shot("module_dropdown", rich_adv(t), |h| {
            h.render();
            h.key("/");
            for _ in 0..4 {
                h.dispatch(SlintKey::Tab);
            }
            h.dispatch(SlintKey::DownArrow);
        });
        shot(
            "unicode_cjk",
            app_with(false, t, |a| {
                a.scan.duration = Some(Duration::from_secs(21));
                a.set_search_query("ÄÖÜ");
                a.status_message = Some("Prüfung · 日本語 / 中文 / 한국어".into());
                a.issues = vec![issue(
                    "u1",
                    "Systemprüfung ÄÖÜäöüß — 日本語 / 中文 / 한국어",
                    Severity::Warning,
                )];
            }),
            noop,
        );
    }
}
