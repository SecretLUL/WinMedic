//! Off-screen Slint GUI tests (Zone C): render smoke, WCAG contrast,
//! Unicode rasterization, critical safety modals, and runtime guards.

use super::*;
use crate::app::{App, ConfirmRequest, SettingsPage, TAB_COUNT, TAB_HOME, TAB_SETTINGS};
use crate::config::{SettingId, ThemePreference};
use crate::engine::issue::{Issue, RepairBenefit, RepairPace, RiskScore, Severity};
use crate::modules::ModuleStatus;
use crate::safety::audit::AuditEntry;
use crate::safety::reg_backup::BackupRecord;
use crate::utils::updater::UpdateInfo;
use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
use slint::platform::{Key as SlintKey, Platform, PlatformError, WindowAdapter, WindowEvent};
use slint::private_unstable_api::re_exports::{EventResult, KeyEvent};
use slint::{Color, ComponentHandle, Model, PhysicalSize, Rgb8Pixel};
use std::cell::{Cell, Ref, RefCell, RefMut};
use std::collections::HashSet;
use std::path::Path;
use std::rc::Rc;
use std::time::{Duration, Instant};

#[path = "screenshot_tests.rs"]
mod screenshot_tests;

const MIN_WIDTH: u32 = 960;
const MIN_HEIGHT: u32 = 640;
const DEFAULT_WIDTH: u32 = 1280;
const DEFAULT_HEIGHT: u32 = 820;
const GB: u64 = 1024 * 1024 * 1024;

thread_local! {
    static PLATFORM_INSTALLED: Cell<bool> = const { Cell::new(false) };
    static LAST_SOFTWARE_WINDOW: RefCell<Option<Rc<MinimalSoftwareWindow>>> = const { RefCell::new(None) };
}

struct OffscreenTestPlatform {
    started: Instant,
}

impl Platform for OffscreenTestPlatform {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, PlatformError> {
        let window = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
        window.set_size(PhysicalSize::new(MIN_WIDTH, MIN_HEIGHT));
        LAST_SOFTWARE_WINDOW.with(|slot| *slot.borrow_mut() = Some(Rc::clone(&window)));
        Ok(window)
    }

    fn duration_since_start(&self) -> Duration {
        self.started.elapsed()
    }
}

/// Installs the software renderer once per test thread so no OS window opens.
fn ensure_offscreen_platform() {
    PLATFORM_INSTALLED.with(|installed| {
        if !installed.get() {
            let _ = slint::platform::set_platform(Box::new(OffscreenTestPlatform {
                started: Instant::now(),
            }));
            installed.set(true);
        }
    });
}

struct GuiHarness {
    window: MainWindow,
    sw: Rc<MinimalSoftwareWindow>,
    runtime: Rc<RefCell<WinMedicRuntime>>,
    width: u32,
    height: u32,
}

impl GuiHarness {
    fn new(app: App) -> Self {
        Self::sized(app, DEFAULT_WIDTH, DEFAULT_HEIGHT)
    }

    fn sized(app: App, width: u32, height: u32) -> Self {
        ensure_offscreen_platform();
        LAST_SOFTWARE_WINDOW.with(|slot| *slot.borrow_mut() = None);
        let window = MainWindow::new().expect("MainWindow should instantiate off-screen");
        let sw = LAST_SOFTWARE_WINDOW
            .with(|slot| slot.borrow().clone())
            .expect("OffscreenTestPlatform must capture MinimalSoftwareWindow");
        sw.set_size(PhysicalSize::new(width, height));
        let runtime = Rc::new(RefCell::new(WinMedicRuntime::from_app(
            app,
            taskbar::Taskbar::inert(),
        )));
        bridge::bind_callbacks(&window, Rc::clone(&runtime));
        let harness = Self {
            window,
            sw,
            runtime,
            width,
            height,
        };
        harness.sync();
        harness
    }

    fn sync(&self) {
        self.runtime.borrow_mut().sync_all(&self.window);
    }

    fn render(&self) -> Vec<Rgb8Pixel> {
        self.sw.set_size(PhysicalSize::new(self.width, self.height));
        slint::platform::update_timers_and_animations();
        self.sw.request_redraw();
        let mut buffer = vec![Rgb8Pixel::new(0, 0, 0); (self.width * self.height) as usize];
        let drawn = self.sw.draw_if_needed(|r| {
            r.render(&mut buffer, self.width as usize);
        });
        assert!(
            drawn,
            "SoftwareRenderer must draw {}x{}",
            self.width, self.height
        );
        buffer
    }

    fn resize(&mut self, width: u32, height: u32) -> Vec<Rgb8Pixel> {
        self.width = width;
        self.height = height;
        self.render()
    }

    fn save_png(&self, path: &Path) -> Vec<Rgb8Pixel> {
        let pixels = self.render();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create screenshot directory");
        }
        let mut raw = Vec::with_capacity(pixels.len() * 3);
        for px in &pixels {
            raw.extend_from_slice(&[px.r, px.g, px.b]);
        }
        let file = std::fs::File::create(path).expect("create screenshot png");
        let mut encoder = png::Encoder::new(std::io::BufWriter::new(file), self.width, self.height);
        encoder.set_color(png::ColorType::Rgb);
        encoder.set_depth(png::BitDepth::Eight);
        encoder
            .write_header()
            .expect("png header")
            .write_image_data(&raw)
            .expect("png data");
        pixels
    }

    fn app(&self) -> Ref<'_, App> {
        Ref::map(self.runtime.borrow(), |rt| &rt.app)
    }

    fn app_mut(&self) -> RefMut<'_, App> {
        RefMut::map(self.runtime.borrow_mut(), |rt| &mut rt.app)
    }

    fn ui(&self) -> Ref<'_, bridge::UiState> {
        Ref::map(self.runtime.borrow(), |rt| &rt.ui)
    }

    fn ui_mut(&self) -> RefMut<'_, bridge::UiState> {
        RefMut::map(self.runtime.borrow_mut(), |rt| &mut rt.ui)
    }

    fn press_key(&self, text: &str) -> EventResult {
        let mut event = KeyEvent::default();
        event.text = text.into();
        self.window.invoke_key_pressed(event)
    }

    fn press_slint_key(&self, key: SlintKey) -> EventResult {
        self.press_key(&char::from(key).to_string())
    }

    fn dispatch_text(&self, text: &str) {
        let s: slint::SharedString = text.into();
        let win = self.window.window();
        win.dispatch_event(WindowEvent::KeyPressed { text: s.clone() });
        win.dispatch_event(WindowEvent::KeyReleased { text: s });
        self.render();
    }

    fn dispatch_key(&self, key: SlintKey) {
        self.dispatch_text(&char::from(key).to_string());
    }

    fn dispatch_shift_tab(&self) {
        self.dispatch_text(&char::from(SlintKey::Backtab).to_string());
    }
}

fn distinct_pixel_colors(buffer: &[Rgb8Pixel]) -> usize {
    let mut seen = HashSet::new();
    for px in buffer {
        seen.insert((px.r, px.g, px.b));
        if seen.len() >= 32 {
            break;
        }
    }
    seen.len()
}

fn avg_luma(buffer: &[Rgb8Pixel]) -> f64 {
    let sum: u64 = buffer
        .iter()
        .map(|p| u64::from(p.r) + u64::from(p.g) + u64::from(p.b))
        .sum();
    sum as f64 / (buffer.len() as f64 * 3.0)
}

fn wcag_contrast(a: Color, b: Color) -> f32 {
    let lum = |c: Color| {
        let ch = |v: u8| {
            let v = f32::from(v) / 255.0;
            if v <= 0.04045 {
                v / 12.92
            } else {
                ((v + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * ch(c.red()) + 0.7152 * ch(c.green()) + 0.0722 * ch(c.blue())
    };
    let (la, lb) = (lum(a), lum(b));
    (la.max(lb) + 0.05) / (la.min(lb) + 0.05)
}

// Fixtures (shared with screenshot_tests.rs)

fn fresh_app() -> App {
    let mut app = App::new();
    app.config.advanced_mode = true;
    app.config.theme = ThemePreference::Dark;
    app.usage.receiver = Some(crate::app::usage::tests::RECEIVER);
    app.safety.backup_records = vec![BackupRecord {
        id: "b1".into(),
        timestamp: "2026-01-01 12:00:00".into(),
        description: "Startup entry removed".into(),
        key_path: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".into(),
        file_path: r"C:\backups\b1.reg".into(),
        kind: crate::safety::reg_backup::BackupKind::Registry,
    }];
    app.safety.vss_restore_points = crate::safety::restore_point::settings_lines(
        "255 | WinMedic Auto-Restore Point (before repairs) | 20261009201051.313055-000",
    );
    app.safety.audit_entries = vec![AuditEntry {
        timestamp: "2026-01-01 12:00:00".into(),
        action_type: "FIX".into(),
        module_id: "registry_startup".into(),
        title: "Disabled a startup entry".into(),
        status: "SUCCESS".into(),
        details: String::new(),
        duration_ms: None,
    }];
    app
}

fn issue(id: &str, title: &str, severity: Severity) -> Issue {
    Issue::new(
        id,
        "network",
        title,
        "Network",
        severity,
        RiskScore::Low,
        "desc",
        "details",
        "fix",
        vec![],
    )
}

fn scanned_app() -> App {
    let mut app = fresh_app();
    app.issues = vec![
        issue("a", "DNS cache full", Severity::Critical),
        issue("b", "Temp bloat files", Severity::Warning),
    ];
    app.scan.last_timestamp = Some("2026-09-22 14:30:00".into());
    app.scan.duration = Some(Duration::from_secs(74));
    app.push_scan_log("Module 'network' finished.");
    if let Some(m) = app.scan.module_progress_list.get_mut(1) {
        m.percent = 100;
        m.is_done = true;
        m.failure = Some("DISM returned 0x800f081f".into());
        m.step = "Failed - DISM returned 0x800f081f".into();
    }
    if let Some(s) = app.module_statuses.get_mut(1) {
        s.3 = ModuleStatus::Failed("DISM returned 0x800f081f".into());
    }
    app.repair.total_to_fix = 3;
    app.repair.fixed_count = 2;
    app.repair.failed_count = 1;
    app.repair.last_repair = Some((2, 1));
    app.push_repair_log("[OK] DNS cache flushed.");
    app.push_repair_log("[X] Failed: access denied.");
    app
}

fn easy_fresh_app() -> App {
    let mut app = fresh_app();
    app.config.advanced_mode = false;
    app
}

fn easy_scanned_app() -> App {
    let mut app = scanned_app();
    app.config.advanced_mode = false;
    app
}

fn with_update(mut app: App) -> App {
    app.available_update = Some(UpdateInfo {
        current_version: "0.5.2".into(),
        latest_version: "v0.5.3".into(),
        release_url: "https://github.com/SecretLUL/WinMedic/releases/tag/v0.5.3".into(),
        release_name: None,
        release_body: None,
        download: None,
    });
    app
}

fn crashed(mut app: App) -> App {
    use chrono::TimeZone;
    let events = crate::utils::event_xml::parse_events(&crate::utils::decode::decode_output(
        include_bytes!("../../tests/fixtures/events/wevtutil_app_error_1000_winmedic.bin"),
    ));
    app.offer_crashes(
        &[],
        &events,
        chrono::Utc
            .with_ymd_and_hms(2026, 10, 13, 22, 0, 0)
            .unwrap(),
    );
    app
}

// A. Off-Screen Render, WCAG & Unicode

#[test]
fn offscreen_render_smoke_dark_and_light_at_min_and_large_sizes() {
    for (w, ht) in [(MIN_WIDTH, MIN_HEIGHT), (DEFAULT_WIDTH, DEFAULT_HEIGHT)] {
        let mut dark = App::new();
        dark.config.theme = ThemePreference::Dark;
        let dark_buf = GuiHarness::sized(dark, w, ht).render();

        let mut light = App::new();
        light.config.theme = ThemePreference::Light;
        let light_buf = GuiHarness::sized(light, w, ht).render();

        assert!(distinct_pixel_colors(&dark_buf) >= 5 && distinct_pixel_colors(&light_buf) >= 5);
        assert!(avg_luma(&dark_buf) < 80.0 && avg_luma(&light_buf) > 180.0);
    }

    let mut scenes: Vec<App> = vec![easy_scanned_app(), scanned_app()];
    for page in SettingsPage::ALL {
        let mut app = fresh_app();
        app.active_tab = TAB_SETTINGS;
        app.open_settings_page(page);
        scenes.push(app);
    }
    for (idx, app) in scenes.into_iter().enumerate() {
        let mut h = GuiHarness::sized(app, MIN_WIDTH, MIN_HEIGHT);
        for (w, ht) in [(MIN_WIDTH, MIN_HEIGHT), (DEFAULT_WIDTH, DEFAULT_HEIGHT)] {
            assert!(
                distinct_pixel_colors(&h.resize(w, ht)) >= 5,
                "scene {idx} blank at {w}x{ht}"
            );
        }
    }
}

#[test]
fn theme_palette_meets_wcag_contrast_ratios_in_dark_and_light_mode() {
    for pref in [ThemePreference::Dark, ThemePreference::Light] {
        let mut app = fresh_app();
        app.config.theme = pref;
        let h = GuiHarness::new(app);
        let t = h.window.global::<Theme>();

        for (name, surface) in [
            ("canvas", t.get_canvas()),
            ("chrome", t.get_chrome()),
            ("card", t.get_card()),
            ("hover", t.get_hover()),
            ("selected", t.get_selected()),
            ("log_bg", t.get_log_bg()),
        ] {
            assert!(
                wcag_contrast(t.get_text(), surface) >= 4.5,
                "{pref:?}: text on {name}"
            );
        }

        let hover_min = if pref == ThemePreference::Light {
            4.3
        } else {
            4.5
        };
        for (name, fg, bg, min_ratio) in [
            ("accent", t.get_on_accent(), t.get_accent(), 4.5_f32),
            (
                "accent_hover",
                t.get_on_accent(),
                t.get_accent_hover(),
                hover_min,
            ),
            ("danger", t.get_on_danger(), t.get_danger(), 4.5),
            ("danger_hover", t.get_on_danger(), t.get_danger_hover(), 4.5),
        ] {
            assert!(wcag_contrast(fg, bg) >= min_ratio, "{pref:?}: {name}");
        }

        for (name, surface) in [("canvas", t.get_canvas()), ("card", t.get_card())] {
            assert!(
                wcag_contrast(t.get_accent(), surface) >= 3.0,
                "{pref:?}: accent on {name}"
            );
        }
        for (name, color) in [
            ("red", t.get_red()),
            ("amber", t.get_amber()),
            ("green", t.get_green()),
            ("blue", t.get_blue()),
            ("muted", t.get_muted()),
        ] {
            assert!(
                wcag_contrast(color, t.get_card()) >= 4.5,
                "{pref:?}: {name} on card"
            );
        }
    }
}

/// Guards Slint Unicode rasterization and Windows CJK font fallback.
#[test]
fn unicode_umlauts_and_cjk_render_and_switch_font_family() {
    const UMLAUTS: &str = "ÄÖÜäöüß — Systemdateien";
    const CJK: &str = "日本語テスト / 中文测试 / 한국어";
    for theme in [ThemePreference::Dark, ThemePreference::Light] {
        let mut uni = fresh_app();
        uni.config.theme = theme;
        uni.scan.duration = Some(Duration::from_secs(18));
        uni.status_message = Some(format!("{UMLAUTS} · {CJK}"));
        uni.issues = vec![issue(
            "u1",
            &format!("{UMLAUTS} — {CJK}"),
            Severity::Warning,
        )];
        let h_uni = GuiHarness::sized(uni, MIN_WIDTH, MIN_HEIGHT);
        let uni_buf = h_uni.render();
        assert!(distinct_pixel_colors(&uni_buf) >= 10);

        let mut empty = fresh_app();
        empty.config.theme = theme;
        empty.scan.duration = Some(Duration::from_secs(18));
        let empty_buf = GuiHarness::sized(empty, MIN_WIDTH, MIN_HEIGHT).render();
        assert!(
            uni_buf
                .iter()
                .zip(&empty_buf)
                .filter(|(a, b)| a != b)
                .count()
                > 500
        );

        if motion::preferred_ui_font() == "Segoe UI" {
            let t = h_uni.window.global::<Theme>();
            assert_eq!(t.get_font_family().as_str(), "Microsoft YaHei UI");
            assert_eq!(t.get_mono_family().as_str(), "Microsoft YaHei UI");
        }
    }
}

// B. Critical Safety Modals & Focus Traps

#[test]
fn first_start_and_usage_consent_ui_safety_barrier() {
    let mut app = App::new();
    app.usage.receiver = Some(crate::app::usage::tests::RECEIVER);
    app.open_usage_question();
    let h = GuiHarness::sized(app, MIN_WIDTH, MIN_HEIGHT);
    assert_eq!(
        h.window.get_modals().active_modal,
        modals::MODAL_USAGE_CONSENT
    );
    assert!(h.window.get_modals().usage_consent_checked && !h.app().config.share_usage_data);
    assert!(distinct_pixel_colors(&h.render()) >= 5);

    // Return never silently accepts; Esc unwinds preview and declines consent.
    h.press_slint_key(SlintKey::Return);
    assert!(h.app().usage_consent().is_some() && !h.app().config.share_usage_data);
    h.window.invoke_open_usage_preview();
    assert_eq!(
        h.window.get_modals().active_modal,
        modals::MODAL_USAGE_PREVIEW
    );
    h.press_slint_key(SlintKey::Escape);
    assert_eq!(
        h.window.get_modals().active_modal,
        modals::MODAL_USAGE_CONSENT
    );
    h.press_slint_key(SlintKey::Escape);
    assert_eq!(h.window.get_modals().active_modal, modals::MODAL_NONE);
    assert!(!h.app().config.share_usage_data);

    h.app_mut().open_usage_question();
    h.sync();
    h.window.invoke_usage_consent_continue();
    assert!(h.app().config.share_usage_data);

    // Settings toggle opens consent gate before enabling share_usage_data.
    let mut settings_app = fresh_app();
    settings_app.active_tab = TAB_SETTINGS;
    settings_app.open_settings_page(SettingsPage::General);
    let hs = GuiHarness::new(settings_app);
    hs.window
        .invoke_toggle_setting(SettingId::ShareUsageData.index() as i32);
    assert!(!hs.app().config.share_usage_data);
    assert_eq!(
        hs.window.get_modals().active_modal,
        modals::MODAL_USAGE_CONSENT
    );
    assert!(hs.window.get_modals().usage_from_settings);
    hs.window.invoke_usage_consent_continue();
    assert!(hs.app().config.share_usage_data);
}

#[test]
fn pending_confirmation_draws_over_every_tab_blocks_shortcuts_and_dismisses() {
    for tab in 0..TAB_COUNT {
        let mut app = fresh_app();
        app.active_tab = tab;
        app.open_help();
        app.open_confirm(ConfirmRequest::Remove);
        let h = GuiHarness::sized(app, MIN_WIDTH, MIN_HEIGHT);
        let m = h.window.get_modals();
        assert_eq!(m.active_modal, modals::MODAL_CONFIRM);
        assert!(m.confirm_is_danger && distinct_pixel_colors(&h.render()) >= 5);

        h.press_key(if tab == TAB_HOME { "2" } else { "1" });
        assert_eq!(h.app().active_tab, tab);
        assert!(h.app().pending_confirm().is_some());

        h.window.invoke_confirm_dismiss();
        assert!(h.app().pending_confirm().is_none());
        assert_eq!(h.window.get_modals().active_modal, modals::MODAL_HELP);
    }
}

#[test]
fn modal_traps_tab_focus_and_blocks_background_actions() {
    let mut app = easy_fresh_app();
    app.open_usage_question();
    let h = GuiHarness::sized(app, MIN_WIDTH, MIN_HEIGHT);
    h.render();
    assert!(h.window.global::<Theme>().get_modal_open());

    h.window.invoke_start_scan();
    h.window.invoke_toggle_advanced_mode();
    h.window.invoke_open_log_folder();
    assert!(!h.app().scan.is_scanning && !h.app().config.advanced_mode);

    for _ in 0..10 {
        h.dispatch_key(SlintKey::Tab);
        assert!(!h.window.get_text_input_focused());
    }
    h.dispatch_key(SlintKey::Escape);
    assert_eq!(h.window.get_modals().active_modal, modals::MODAL_NONE);
    assert!(!h.window.global::<Theme>().get_modal_open() && !h.app().config.share_usage_data);

    let mut adv = scanned_app();
    adv.open_help();
    let h2 = GuiHarness::sized(adv, MIN_WIDTH, MIN_HEIGHT);
    h2.render();
    for _ in 0..12 {
        h2.dispatch_shift_tab();
        assert!(!h2.window.get_text_input_focused());
    }
    h2.dispatch_key(SlintKey::Escape);
    assert_eq!(h2.window.get_modals().active_modal, modals::MODAL_NONE);
}

#[test]
fn crash_report_send_keeps_modal_open_on_clipboard_failure_and_closes_on_success() {
    use crate::app::crash_offer::CrashOffer;
    use crate::app::host::RecordingHost;
    use crate::utils::crash_report::Crash;

    let host = RecordingHost::shared();
    host.set_clipboard_result(Err("clipboard busy".into()));
    let mut app = App::with_host(host.clone());
    app.overlays.crash_offer = Some(CrashOffer {
        crash: Crash {
            when: chrono::Utc::now(),
            summary: "panic in worker".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            windows: Some("Windows 11".into()),
            mode: Some("window".into()),
            log: "frame 0x1000 winmedic.exe\n".repeat(120),
        },
        earlier: 0,
    });
    app.open_crash_report();
    let expected_paste = app
        .crash_report()
        .unwrap()
        .draft()
        .to_paste
        .expect("overflow log");

    let h = GuiHarness::sized(app, MIN_WIDTH, MIN_HEIGHT);
    h.window.invoke_crash_send();
    assert_eq!(
        h.window.get_modals().active_modal,
        modals::MODAL_CRASH_REPORT
    );
    assert!(h.app().crash_report().is_some() && h.window.get_banners().show_crash);
    assert_eq!(host.copied_texts(), vec![expected_paste.clone()]);

    host.set_clipboard_result(Ok(()));
    h.window.invoke_crash_send();
    assert_eq!(h.window.get_modals().active_modal, modals::MODAL_NONE);
    assert!(h.app().crash_report().is_none() && !h.window.get_banners().show_crash);
    assert_eq!(
        host.copied_texts(),
        vec![expected_paste.clone(), expected_paste]
    );
}

#[test]
fn action_gate_matches_button_enablement_and_blocks_callbacks_and_shortcuts() {
    use crate::engine::runner::DiagnosticEngine;
    use std::sync::Arc;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _enter = rt.enter();
    let backup = || BackupRecord {
        id: "bk1".into(),
        timestamp: "2026-10-09 18:00:00".into(),
        description: "DNS backup".into(),
        key_path: r"HKCU\Test\DNS".into(),
        file_path: r"C:\backups\bk1.reg".into(),
        kind: crate::safety::reg_backup::BackupKind::Registry,
    };
    let build_app = || {
        let mut app = scanned_app();
        app.engine = Arc::new(DiagnosticEngine::with_modules(Vec::new()));
        app.safety.backup_records = vec![backup()];
        app
    };

    let blocked: [(&str, fn(&mut App)); 6] = [
        ("scanning", |a| a.scan.is_scanning = true),
        ("fixing", |a| a.repair.is_fixing = true),
        ("restoring", |a| a.safety.is_restoring = true),
        ("updating", |a| a.is_updating = true),
        ("quit_when_repairs_end", |a| {
            a.is_updating = true;
            a.request_quit();
            a.is_updating = false;
        }),
        ("should_quit", |a| a.should_quit = true),
    ];
    for (label, set_blocked) in blocked {
        let mut app = build_app();
        set_blocked(&mut app);
        let h = GuiHarness::sized(app, MIN_WIDTH, MIN_HEIGHT);
        assert!(!h.app().can_start_operation(), "{label}");
        assert!(
            h.window.get_is_busy()
                && h.window.get_home().is_busy
                && h.window.get_settings().is_busy,
            "{label}"
        );
        assert!(!h.window.get_banners().can_restart, "{label}");

        let (prev_s, prev_f, prev_d) = (
            h.app().scan.is_scanning,
            h.app().repair.is_fixing,
            h.app().dry_run,
        );
        h.window.invoke_start_scan();
        h.window.invoke_start_repairs();
        h.window.invoke_toggle_dry_run();
        h.press_key("s");
        h.press_key("f");
        h.press_key("d");
        assert_eq!(
            (
                h.app().scan.is_scanning,
                h.app().repair.is_fixing,
                h.app().dry_run
            ),
            (prev_s, prev_f, prev_d),
            "{label}"
        );

        h.window.invoke_select_tab(TAB_SETTINGS as i32);
        h.app_mut().safety.backup_records = vec![backup()];
        h.sync();
        h.window.invoke_restore_backup();
        h.press_key("u");
        assert!(h.app().pending_confirm().is_none(), "{label}");
    }

    let h = GuiHarness::sized(build_app(), MIN_WIDTH, MIN_HEIGHT);
    assert!(h.app().can_start_operation() && !h.window.get_is_busy());
    h.window.invoke_select_tab(TAB_SETTINGS as i32);
    h.app_mut().safety.backup_records = vec![backup()];
    h.sync();
    h.press_key("u");
    assert_eq!(h.window.get_modals().active_modal, modals::MODAL_CONFIRM);
    h.window.invoke_confirm_dismiss();
    h.window.invoke_select_tab(TAB_HOME as i32);
    h.press_key("s");
    assert!(h.app().scan.is_scanning);
}

// C. Theme, Runtime Close-Guard, Inert Host Seams & Bridge Projection

#[test]
fn theme_switch_shell_and_banner_ui_wiring() {
    let mut app = fresh_app();
    app.active_tab = TAB_SETTINGS;
    app.open_settings_page(SettingsPage::General);
    let h = GuiHarness::sized(app, MIN_WIDTH, MIN_HEIGHT);

    h.window
        .invoke_set_theme(ThemePreference::Light.index() as i32);
    assert!(!h.window.global::<Theme>().get_dark_mode() && avg_luma(&h.render()) > 180.0);
    h.window
        .invoke_set_theme(ThemePreference::Dark.index() as i32);
    assert!(h.window.global::<Theme>().get_dark_mode() && avg_luma(&h.render()) < 80.0);

    // Easy stage-4 hides duplicate restart banner on Home, shows on Settings; one toast open at a time.
    let mut easy_reboot = easy_scanned_app();
    for i in &mut easy_reboot.issues {
        i.is_fixed = true;
    }
    let mut pending = issue("pagefile_disabled", "Page file", Severity::Warning);
    pending.is_reboot_pending = true;
    pending.is_selected = false;
    easy_reboot.issues.push(pending);
    easy_reboot.scan.not_checked = crate::modules::NotChecked::of("network", &["proxy".into()]);
    easy_reboot
        .scan
        .not_checked
        .extend(crate::modules::NotChecked::of("storage", &["smart".into()]));
    let hr = GuiHarness::sized(easy_reboot, MIN_WIDTH, MIN_HEIGHT);
    assert!(!hr.window.get_banners().show_restart);
    hr.window.invoke_select_tab(TAB_SETTINGS as i32);
    assert!(hr.window.get_banners().show_restart);
    let toasts = |h: &GuiHarness| {
        let b = h.window.get_banners();
        (
            !b.restart_minimized,
            !b.not_checked_minimized,
            b.toast_minimized_count,
        )
    };
    assert_eq!(toasts(&hr), (true, false, 1));
    hr.window.invoke_minimize_restart_toast();
    assert_eq!(toasts(&hr), (false, true, 1));
    hr.window.invoke_toggle_notifications();
    assert_eq!(toasts(&hr), (false, false, 2));
}

#[test]
fn runtime_poll_interval_close_guard_pre_hwnd_and_weak_timer() {
    let mut rt = WinMedicRuntime::from_app(App::new(), taskbar::Taskbar::inert());
    assert_eq!(rt.desired_poll_interval(), IDLE_POLL);
    assert_eq!(rt.handle_close_request(), CloseRequestResponse::HideWindow);

    for toggle in [
        (|a: &mut App, v| a.scan.is_scanning = v) as fn(&mut App, bool),
        |a, v| a.repair.is_fixing = v,
        |a, v| a.is_updating = v,
        |a, v| a.safety.restore_points_loading = v,
    ] {
        toggle(&mut rt.app, true);
        assert_eq!(rt.desired_poll_interval(), BUSY_POLL);
        toggle(&mut rt.app, false);
        assert_eq!(rt.desired_poll_interval(), IDLE_POLL);
    }

    for toggle in [
        (|a: &mut App, v| a.repair.is_fixing = v) as fn(&mut App, bool),
        |a, v| a.safety.is_restoring = v,
        |a, v| a.is_updating = v,
    ] {
        toggle(&mut rt.app, true);
        assert_eq!(
            rt.handle_close_request(),
            CloseRequestResponse::KeepWindowShown
        );
        assert!(!rt.app.should_quit);
        toggle(&mut rt.app, false);
    }

    // Pre-HWND sync keeps saved geometry before monitor clamping.
    let saved = window::PersistedGeometry {
        width: 2400.0,
        height: 1400.0,
        x: Some(3200),
        y: Some(-400),
        maximized: false,
    };
    let h = GuiHarness::new(fresh_app());
    {
        let mut r = h.runtime.borrow_mut();
        r.window_lock = window::WindowLock::remembering(Some(saved));
        r.sync_platform_state(&h.window);
        assert_eq!(r.window_lock.kept(), Some(saved));
    }

    // Poll timer holds Weak<RefCell<WinMedicRuntime>> so dropping runtime frees it.
    ensure_offscreen_platform();
    let window = MainWindow::new().expect("MainWindow");
    for explicit_clear in [true, false] {
        let runtime = Rc::new(RefCell::new(WinMedicRuntime::from_app(
            App::new(),
            taskbar::Taskbar::inert(),
        )));
        let weak = Rc::downgrade(&runtime);
        WinMedicRuntime::install_poll_timer(&runtime, &window);
        assert_eq!(Rc::strong_count(&runtime), 1);
        if explicit_clear {
            runtime.borrow_mut().clear_poll_timer();
        }
        drop(runtime);
        assert!(weak.upgrade().is_none());
    }
}

#[test]
fn desktop_host_routes_clipboard_folders_and_geometry_persistence_safely() {
    use crate::app::host::RecordingHost;
    use crate::safety::audit::AuditLogger;

    let log_dir = std::env::temp_dir().join("winmedic_gui_host_seam_logs");
    let host = RecordingHost::shared();
    host.set_persistence(true);
    host.set_audit_logger(AuditLogger::with_dir_and_size(log_dir.clone(), 1024 * 1024));
    let mut app = App::with_host(host.clone());
    app.config.advanced_mode = true;
    app.usage.receiver = Some(crate::app::usage::tests::RECEIVER);
    let h = GuiHarness::new(app);

    h.window.invoke_open_log_folder();
    assert_eq!(host.opened_folders(), vec![log_dir]);
    h.window.invoke_open_usage_preview();
    h.window.invoke_usage_preview_copy();
    assert_eq!(host.copied_texts().len(), 1);
    h.window.invoke_usage_preview_close();

    {
        let mut rt = h.runtime.borrow_mut();
        rt.persist_geometry_once(&h.window);
        rt.persist_geometry_once(&h.window);
    }
    assert_eq!(host.saved_window_geometries().len(), 1);

    // Removal disables persistence before exit so no geometry file is rewritten.
    let remove_host = RecordingHost::shared();
    remove_host.set_persistence(true);
    let mut remove_app = App::with_host(remove_host.clone());
    remove_app.config.advanced_mode = true;
    let h_remove = GuiHarness::new(remove_app);
    h_remove.window.invoke_request_remove();
    h_remove.window.invoke_confirm_accept();
    assert!(h_remove.app().should_quit && !h_remove.app().host.persistence_enabled());
    assert!(remove_host.saved_window_geometries().is_empty());
}

#[test]
fn runtime_minimized_sync_and_stale_callback_guards() {
    use crate::engine::runner::ScanEvent;

    let mut scan_app = fresh_app();
    let (tx, rx) = tokio::sync::mpsc::channel(8);
    scan_app.scan.event_rx = Some(rx);
    scan_app.scan.is_scanning = true;
    scan_app.scan.started_at = Some(Instant::now());
    let h = GuiHarness::new(scan_app);
    h.runtime
        .borrow_mut()
        .poll_tick_with_minimized(&h.window, true);
    assert!(h.ui().sync_pending && h.window.get_is_busy());

    tx.try_send(ScanEvent::ModuleFinished {
        module_id: "network".into(),
        issues: vec![issue("done_1", "Completed", Severity::Warning)],
        not_checked: Vec::new(),
    })
    .unwrap();
    tx.try_send(ScanEvent::ScanCompleted {
        total_issues: 1,
        health_score: 90,
    })
    .unwrap();
    h.runtime
        .borrow_mut()
        .poll_tick_with_minimized(&h.window, true);
    assert!(!h.runtime.borrow().is_polling_active() && !h.ui().sync_pending);
    assert_eq!(h.window.get_findings().items.row_count(), 1);

    // Stale callbacks while sync_pending resync without mutating newly landed findings.
    {
        let mut rt = h.runtime.borrow_mut();
        rt.app.issues = vec![issue("fresh_1", "Fresh", Severity::Warning)];
        rt.ui.sync_pending = true;
    }
    h.window.invoke_archive_issue(0);
    assert!(h.app().scan.archived_issues.is_empty() && !h.ui().sync_pending);
    let selected = {
        let mut rt = h.runtime.borrow_mut();
        rt.ui.sync_pending = true;
        rt.app.issues[0].is_selected
    };
    h.window.invoke_toggle_issue(0, 0);
    assert_eq!(h.app().issues[0].is_selected, selected);
}

#[test]
fn read_only_bridge_projection_uses_throttled_appearance_without_os_poll_bypass() {
    ensure_offscreen_platform();
    let window = MainWindow::new().expect("MainWindow");
    let mut app = scanned_app();
    app.config.theme = ThemePreference::System;
    app.request_search_focus();
    app.open_confirm(ConfirmRequest::Remove);
    let app: &App = &app;

    let mut ui = bridge::UiState::default();
    let mut watcher = motion::AppearanceWatcher::new();
    let t0 = Instant::now();
    let (mut dark_polls, mut motion_polls) = (0usize, 0usize);
    for tick in 0..25 {
        let state = watcher.sample_with(
            app.config.theme,
            t0 + BUSY_POLL * tick,
            || {
                dark_polls += 1;
                false
            },
            || {
                motion_polls += 1;
                motion::MotionPreference::Reduced
            },
        );
        bridge::sync_to_window(&window, app, &state, &mut ui);
    }
    assert_eq!((dark_polls, motion_polls), (1, 1));
    assert!(
        !window.global::<Theme>().get_dark_mode() && window.global::<Theme>().get_reduced_motion()
    );
    assert_eq!(window.get_modals().active_modal, modals::MODAL_CONFIRM);
    let (items_rc, checks_rc, settings_rc) = (
        window.get_findings().items,
        window.get_home().checks,
        window.get_settings().settings,
    );

    let flipped = watcher.sample_with(
        app.config.theme,
        t0 + IDLE_POLL,
        || {
            dark_polls += 1;
            true
        },
        || {
            motion_polls += 1;
            motion::MotionPreference::Normal
        },
    );
    bridge::sync_to_window(&window, app, &flipped, &mut ui);
    assert_eq!((dark_polls, motion_polls), (2, 2));
    assert!(
        window.global::<Theme>().get_dark_mode() && !window.global::<Theme>().get_reduced_motion()
    );
    assert_eq!(window.get_findings().items, items_rc);
    assert_eq!(window.get_home().checks, checks_rc);
    assert_eq!(window.get_settings().settings, settings_rc);
}
