//! Off-screen Slint GUI behavioral & runtime test suite.
//!
//! Renders [`MainWindow`] strictly off-screen through Slint's
//! [`MinimalSoftwareWindow`] + `SoftwareRenderer` with inert OS seams —
//! never opens a real OS window, browser, UAC prompt, or Explorer window,
//! never writes to the real clipboard, and never touches files outside temp
//! directories.
//!
//! Scope: Slint off-screen rendering, WCAG contrast, modal overlay/focus traps,
//! first-start/consent UI safety barriers, Slint focus/pointer/key-repeat
//! regressions, and GUI runtime sync/close guards. Pure app state-machine
//! invariants live in `src/app/`, and pure view-model projections live in
//! `src/gui/views/`.

use super::*;
use crate::app::{App, ConfirmRequest, SettingsPage, TAB_COUNT, TAB_HOME, TAB_SETTINGS};
use crate::config::{ArchivedFinding, SettingId, ThemePreference};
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
    static PLATFORM_START: Cell<Option<Instant>> = const { Cell::new(None) };
    static TEST_CLOCK_OFFSET: Cell<Duration> = const { Cell::new(Duration::ZERO) };
    static VIRTUAL_CLOCK: Cell<Option<Duration>> = const { Cell::new(None) };
}

/// Pins Slint's off-screen test clock to a deterministic virtual timestamp for
/// the lifetime of the guard so slow CI runners never inject wall-clock drift
/// between frames, then hands back a strictly monotonic clock on drop.
struct VirtualClockGuard;

impl VirtualClockGuard {
    fn lock() -> Self {
        ensure_offscreen_platform();
        let now = PLATFORM_START
            .with(Cell::get)
            .map_or(Duration::ZERO, |s| s.elapsed())
            + TEST_CLOCK_OFFSET.with(Cell::get)
            + Duration::from_millis(1);
        VIRTUAL_CLOCK.with(|c| c.set(Some(now)));
        Self
    }

    fn advance(&self, delta: Duration) {
        VIRTUAL_CLOCK.with(|c| {
            let cur = c.get().expect("VirtualClockGuard active");
            c.set(Some(cur + delta));
        });
    }
}

impl Drop for VirtualClockGuard {
    fn drop(&mut self) {
        if let Some(vnow) = VIRTUAL_CLOCK.with(|c| c.replace(None)) {
            let real = PLATFORM_START
                .with(Cell::get)
                .map_or(Duration::ZERO, |s| s.elapsed());
            TEST_CLOCK_OFFSET.with(|o| o.set(vnow.saturating_sub(real)));
        }
    }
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
        VIRTUAL_CLOCK
            .with(Cell::get)
            .unwrap_or_else(|| self.started.elapsed() + TEST_CLOCK_OFFSET.with(Cell::get))
    }
}

/// Install the off-screen software renderer platform once per test thread so
/// `MainWindow::new()` never initializes `winit` or opens an OS window.
fn ensure_offscreen_platform() {
    PLATFORM_INSTALLED.with(|installed| {
        if !installed.get() {
            let started = Instant::now();
            PLATFORM_START.with(|s| s.set(Some(started)));
            let _ = slint::platform::set_platform(Box::new(OffscreenTestPlatform { started }));
            installed.set(true);
        }
    });
}

/// Complete off-screen Slint test harness wired identically to the desktop
/// runtime (`bridge::bind_callbacks` + `bridge::sync_to_window` +
/// `sync_platform_state`), with inert OS seams.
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
        let drawn = self.sw.draw_if_needed(|renderer| {
            renderer.render(&mut buffer, self.width as usize);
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
            .expect("write png header")
            .write_image_data(&raw)
            .expect("write png data");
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

    /// Dispatch a real Slint `WindowEvent::KeyPressed` + `KeyReleased` pair
    /// through `MainWindow`'s actual focus tree.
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

    fn dispatch_tabs(&self, count: usize) {
        for _ in 0..count {
            self.dispatch_key(SlintKey::Tab);
        }
    }

    fn dispatch_shift_tab(&self) {
        self.dispatch_text(&char::from(SlintKey::Backtab).to_string());
    }

    fn dispatch_repeat_text(&self, text: &str) {
        self.window
            .window()
            .dispatch_event(WindowEvent::KeyPressRepeated { text: text.into() });
        self.render();
    }

    fn dispatch_repeat_key(&self, key: SlintKey) {
        self.dispatch_repeat_text(&char::from(key).to_string());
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

/// WCAG 2 relative contrast ratio between two opaque colors.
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

// Fixtures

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
        "description",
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

fn easy(mut app: App) -> App {
    app.config.advanced_mode = false;
    app
}

fn easy_fresh_app() -> App {
    easy(fresh_app())
}

fn easy_scanned_app() -> App {
    easy(scanned_app())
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

fn assert_help_shortcut_alive(h: &GuiHarness, context: &str) {
    h.dispatch_text("?");
    assert_eq!(
        h.window.get_modals().active_modal,
        modals::MODAL_HELP,
        "? must open Help after {context}"
    );
    h.dispatch_key(SlintKey::Escape);
    assert_eq!(
        h.window.get_modals().active_modal,
        modals::MODAL_NONE,
        "Esc must close Help after {context}"
    );
}

// A. Off-Screen Render, WCAG & Unicode

#[test]
fn offscreen_render_smoke_dark_and_light_at_min_and_large_sizes() {
    for (w, ht) in [(MIN_WIDTH, MIN_HEIGHT), (DEFAULT_WIDTH, DEFAULT_HEIGHT)] {
        let mut dark_app = App::new();
        dark_app.config.theme = ThemePreference::Dark;
        let dark_buf = GuiHarness::sized(dark_app, w, ht).render();

        let mut light_app = App::new();
        light_app.config.theme = ThemePreference::Light;
        let light_buf = GuiHarness::sized(light_app, w, ht).render();

        assert!(distinct_pixel_colors(&dark_buf) >= 5 && distinct_pixel_colors(&light_buf) >= 5);
        let (dark_luma, light_luma) = (avg_luma(&dark_buf), avg_luma(&light_buf));
        assert!(
            dark_luma < 80.0 && light_luma > 180.0,
            "{w}x{ht}: dark={dark_luma:.1}, light={light_luma:.1}"
        );
    }

    // Smoke-render Easy, Advanced findings, and all 5 Settings pages at min & large sizes.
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
            let ratio = wcag_contrast(t.get_text(), surface);
            assert!(ratio >= 4.5, "{pref:?}: text on {name} {ratio:.2}:1 < 4.5");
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
            let ratio = wcag_contrast(fg, bg);
            assert!(
                ratio >= min_ratio,
                "{pref:?}: {name} {ratio:.2}:1 < {min_ratio:.1}"
            );
        }

        for (name, surface) in [("canvas", t.get_canvas()), ("card", t.get_card())] {
            let ratio = wcag_contrast(t.get_accent(), surface);
            assert!(
                ratio >= 3.0,
                "{pref:?}: accent on {name} {ratio:.2}:1 < 3.0"
            );
        }

        for (name, color) in [
            ("red", t.get_red()),
            ("amber", t.get_amber()),
            ("green", t.get_green()),
            ("blue", t.get_blue()),
            ("muted", t.get_muted()),
        ] {
            let ratio = wcag_contrast(color, t.get_card());
            assert!(ratio >= 4.5, "{pref:?}: {name} on card {ratio:.2}:1 < 4.5");
        }
    }
}

/// Slint Bug #14829 guard: German umlauts and CJK Unicode strings rasterize
/// without panicking or producing blank frames, and switch Windows UI fonts.
#[test]
fn unicode_umlauts_and_cjk_render_and_switch_font_family() {
    const UMLAUTS: &str = "ÄÖÜäöüß — Systemdateien";
    const CJK: &str = "日本語テスト / 中文测试 / 한국어";

    for theme in [ThemePreference::Dark, ThemePreference::Light] {
        let mut unicode_app = fresh_app();
        unicode_app.config.theme = theme;
        unicode_app.scan.duration = Some(Duration::from_secs(18));
        unicode_app.status_message = Some(format!("{UMLAUTS} · {CJK}"));
        unicode_app.issues = vec![issue(
            "u1",
            &format!("{UMLAUTS} — {CJK}"),
            Severity::Warning,
        )];

        let h_unicode = GuiHarness::sized(unicode_app, MIN_WIDTH, MIN_HEIGHT);
        let unicode_buf = h_unicode.render();
        assert!(distinct_pixel_colors(&unicode_buf) >= 10);

        let mut empty_app = fresh_app();
        empty_app.config.theme = theme;
        empty_app.scan.duration = Some(Duration::from_secs(18));
        let empty_buf = GuiHarness::sized(empty_app, MIN_WIDTH, MIN_HEIGHT).render();
        let changed = unicode_buf
            .iter()
            .zip(&empty_buf)
            .filter(|(a, b)| a != b)
            .count();
        assert!(changed > 500, "{theme:?}: only {changed} pixels changed");

        if motion::preferred_ui_font() == "Segoe UI" {
            let t = h_unicode.window.global::<Theme>();
            assert_eq!(t.get_font_family().as_str(), "Microsoft YaHei UI");
            assert_eq!(t.get_mono_family().as_str(), "Microsoft YaHei UI");
        }
    }
}

// B. First-Start Consent & Critical Safety Modals

#[test]
fn first_start_and_usage_consent_ui_safety_barrier() {
    // Opening the usage-consent modal in Easy Mode shows MODAL_USAGE_CONSENT with share_usage_data == false.
    let mut app = App::new();
    app.usage.receiver = Some(crate::app::usage::tests::RECEIVER);
    app.open_usage_question();
    let h = GuiHarness::sized(app, MIN_WIDTH, MIN_HEIGHT);
    assert!(!h.window.get_advanced_mode() && h.window.get_active_tab() == TAB_HOME as i32);
    assert_eq!(
        h.window.get_modals().active_modal,
        modals::MODAL_USAGE_CONSENT
    );
    assert!(h.window.get_modals().usage_consent_checked && !h.app().config.share_usage_data);
    assert!(distinct_pixel_colors(&h.render()) >= 5);

    // Return never silently accepts; UsagePreview overlays consent and Esc unwinds back to consent.
    h.press_slint_key(SlintKey::Return);
    assert!(h.app().usage_consent().is_some() && !h.app().config.share_usage_data);

    h.window.invoke_open_usage_preview();
    assert_eq!(
        h.window.get_modals().active_modal,
        modals::MODAL_USAGE_PREVIEW
    );
    assert!(
        !h.window.get_modals().usage_preview_text.is_empty() && !h.app().config.share_usage_data
    );
    h.press_slint_key(SlintKey::Escape);
    assert_eq!(
        h.window.get_modals().active_modal,
        modals::MODAL_USAGE_CONSENT
    );

    // Esc declines even while checkbox is checked; Continue commits checked choice.
    h.press_slint_key(SlintKey::Escape);
    assert_eq!(h.window.get_modals().active_modal, modals::MODAL_NONE);
    assert!(!h.app().config.share_usage_data);

    h.app_mut().open_usage_question();
    h.sync();
    h.window.invoke_usage_consent_continue();
    assert_eq!(h.window.get_modals().active_modal, modals::MODAL_NONE);
    assert!(h.app().config.share_usage_data);

    // Settings > General toggle ON opens consent gate without enabling until Continue.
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

        let other = if tab == TAB_HOME { "2" } else { "1" };
        h.press_key(other);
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

// C. Theme, Shell, Banners & Logs

#[test]
fn theme_switch_shell_and_banner_ui_wiring() {
    let mut app = fresh_app();
    app.active_tab = TAB_SETTINGS;
    app.open_settings_page(SettingsPage::General);
    let h = GuiHarness::sized(app, MIN_WIDTH, MIN_HEIGHT);

    // Live theme switching updates Theme.dark_mode and rendered luma.
    h.window
        .invoke_set_theme(ThemePreference::Light.index() as i32);
    assert!(!h.window.global::<Theme>().get_dark_mode() && avg_luma(&h.render()) > 180.0);
    h.window
        .invoke_set_theme(ThemePreference::Dark.index() as i32);
    assert!(h.window.global::<Theme>().get_dark_mode() && avg_luma(&h.render()) < 80.0);
    h.window
        .invoke_set_theme(ThemePreference::System.index() as i32);
    assert_eq!(
        h.window.global::<Theme>().get_dark_mode(),
        resolve_dark_mode(ThemePreference::System)
    );

    // Busy flag propagates to MainWindow & Settings and clears stale "Ready" status.
    h.app_mut().status_message = Some("Ready".into());
    h.app_mut().repair.is_fixing = true;
    h.sync();
    assert!(h.window.get_is_busy() && h.window.get_settings().is_busy);
    assert_ne!(h.window.get_status_message().as_str(), "Ready");

    // Easy stage-4 suppresses duplicate restart banner on Home, restores it on Settings.
    let mut easy_reboot = easy_scanned_app();
    for i in &mut easy_reboot.issues {
        i.is_fixed = true;
    }
    let mut waiting = issue("pagefile_disabled", "Page file", Severity::Warning);
    waiting.is_reboot_pending = true;
    waiting.is_selected = false;
    easy_reboot.issues.push(waiting);
    easy_reboot.scan.not_checked = crate::modules::NotChecked::of("network", &["proxy".into()]);
    easy_reboot
        .scan
        .not_checked
        .extend(crate::modules::NotChecked::of("storage", &["smart".into()]));
    let hr = GuiHarness::sized(easy_reboot, MIN_WIDTH, MIN_HEIGHT);
    assert_eq!(hr.window.get_easy().stage, 4);
    assert!(!hr.window.get_banners().show_restart);
    hr.window.invoke_select_tab(TAB_SETTINGS as i32);
    assert!(hr.window.get_banners().show_restart);

    // One toast is open at a time: the restart first, the skipped checks behind it.
    let toasts = |h: &GuiHarness| {
        let b = h.window.get_banners();
        assert_eq!(b.toast_total_count, 2);
        (
            !b.restart_minimized,
            !b.not_checked_minimized,
            b.toast_minimized_count,
        )
    };
    assert_eq!(toasts(&hr), (true, false, 1));
    hr.window.invoke_minimize_restart_toast();
    assert_eq!(toasts(&hr), (false, true, 1));

    // Not-checked toast expands/collapses multi-module groups via callback.
    assert!(!hr.window.get_banners().not_checked_expanded);
    hr.window.invoke_toggle_not_checked_details();
    assert!(hr.window.get_banners().not_checked_expanded);
    assert_eq!(hr.window.get_banners().not_checked_groups.row_count(), 2);

    // The StatusBar bell hides what is open and brings it back from the first.
    hr.window.invoke_toggle_notifications();
    assert_eq!(toasts(&hr), (false, false, 2));
    hr.window.invoke_toggle_notifications();
    assert_eq!(toasts(&hr), (true, false, 1));
}

#[test]
fn collapsible_log_drawer_shortcuts_and_scroll_persistence() {
    let mut app = fresh_app();
    app.scan.duration = Some(Duration::from_secs(10));
    app.issues = vec![issue("a", "Sample", Severity::Warning)];
    app.scan.log_messages.clear();
    for i in 0..80 {
        app.scan.log_messages.push_back(format!("[OK] Scan {i:03}"));
        app.repair
            .console_lines
            .push_back(format!("[OK] Repair {i:03}"));
    }
    let h = GuiHarness::sized(app, MIN_WIDTH, MIN_HEIGHT);
    h.render();

    h.dispatch_text("l");
    assert!(h.window.get_home().log_open && h.app().active_tab == TAB_HOME);
    h.window.set_text_input_focused(true);
    assert_eq!(h.press_key("l"), EventResult::Reject);
    h.window.set_text_input_focused(false);

    let log_pos = slint::LogicalPosition::new(320.0, 560.0);
    for _ in 0..4 {
        h.window
            .window()
            .dispatch_event(WindowEvent::PointerScrolled {
                position: log_pos,
                delta_x: 0.0,
                delta_y: -80.0,
            });
        h.render();
    }
    let scan_y = h.window.get_scan_log_scroll_y();
    assert!(scan_y < -20.0);

    h.dispatch_text("L");
    assert!(!h.window.get_home().log_open);
    h.dispatch_text("l");
    h.dispatch_text("2");
    h.dispatch_text("l");
    assert_eq!(h.app().active_tab, TAB_SETTINGS);
    h.dispatch_text("1");
    h.render();
    assert!((h.window.get_scan_log_scroll_y() - scan_y).abs() < 1.0);

    h.window.invoke_select_log_kind(1);
    h.render();
    assert_eq!(h.window.get_repair_log_scroll_y(), 0.0);
    h.window
        .window()
        .dispatch_event(WindowEvent::PointerScrolled {
            position: log_pos,
            delta_x: 0.0,
            delta_y: -120.0,
        });
    h.render();
    let repair_y = h.window.get_repair_log_scroll_y();
    assert!(repair_y < -20.0);
    h.window.invoke_select_log_kind(0);
    h.render();
    assert!((h.window.get_scan_log_scroll_y() - scan_y).abs() < 1.0);
    assert!((h.window.get_repair_log_scroll_y() - repair_y).abs() < 1.0);
}

// D. Slint Focus, Pointer & Control Guards

#[test]
fn setting_input_keyboard_edit_validation_and_focus_recovery() {
    let mut app = fresh_app();
    app.active_tab = TAB_SETTINGS;
    app.open_settings_page(SettingsPage::Scans);
    app.select_setting(SettingId::TempCleanThresholdMb);
    let h = GuiHarness::sized(app, MIN_WIDTH, MIN_HEIGHT);
    h.render();
    assert_eq!(h.app().config.temp_clean_threshold_mb, 500);

    h.dispatch_key(SlintKey::Return);
    assert_eq!(
        h.window.get_modals().active_modal,
        modals::MODAL_SETTING_INPUT
    );
    assert!(h.window.get_text_input_focused());
    h.window.invoke_setting_input_changed("bad".into());
    h.window.invoke_setting_input_submit();
    assert_eq!(
        h.window.get_modals().active_modal,
        modals::MODAL_SETTING_INPUT
    );
    assert!(!h.window.get_modals().input_error.is_empty());

    h.dispatch_key(SlintKey::Escape);
    assert_eq!(h.window.get_modals().active_modal, modals::MODAL_NONE);
    assert!(!h.window.get_text_input_focused() && h.app().config.temp_clean_threshold_mb == 500);
    assert_help_shortcut_alive(&h, "Esc from SettingInput");

    h.dispatch_key(SlintKey::Return);
    h.dispatch_key(SlintKey::Backspace);
    for ch in ["2", "5", "0"] {
        h.dispatch_text(ch);
    }
    h.dispatch_key(SlintKey::Return);
    assert_eq!(h.window.get_modals().active_modal, modals::MODAL_NONE);
    assert!(!h.window.get_text_input_focused() && h.app().config.temp_clean_threshold_mb == 250);
    assert_help_shortcut_alive(&h, "Return submitting SettingInput");
}

#[test]
fn search_input_focus_clear_escape_f7_and_detail_checkbox_recovery() {
    let mut app = scanned_app();
    app.issues = vec![
        issue("net_dns", "DNS cache stale", Severity::Warning),
        issue("net_winsock", "Winsock reset", Severity::Warning),
    ];
    let h = GuiHarness::sized(app, MIN_WIDTH, MIN_HEIGHT);
    h.render();

    // 1. Backspacing search to empty keeps TextInput focused; clear `×` restores shortcuts.
    h.dispatch_text("/");
    h.dispatch_text("d");
    h.dispatch_key(SlintKey::Backspace);
    assert!(h.app().search_query().is_empty() && h.window.get_text_input_focused());
    h.dispatch_text("d");
    h.dispatch_key(SlintKey::Tab);
    assert!(!h.window.get_text_input_focused());
    h.dispatch_key(SlintKey::Return);
    assert!(h.app().search_query().is_empty());
    assert_help_shortcut_alive(&h, "search clear x button");

    // 2. External clear_filters resets visible TextInput text; Esc blurs before clearing filter.
    h.dispatch_text("/");
    h.dispatch_text("a");
    h.window.invoke_clear_filters();
    h.render();
    h.dispatch_text("z");
    assert_eq!(h.app().search_query(), "z");

    h.app_mut().toggle_severity_filter(Severity::Warning);
    h.sync();
    h.dispatch_key(SlintKey::Escape);
    assert!(!h.window.get_text_input_focused());
    assert_eq!(h.app().severity_filter(), Some(Severity::Warning));
    assert_help_shortcut_alive(&h, "Esc blurring search");
    h.dispatch_key(SlintKey::Escape);
    assert_eq!(h.app().severity_filter(), None);
    h.window.invoke_clear_filters();
    h.render();

    // 3. Filter-bar Clear button (Tab x5 from empty search) & empty-list Clear filters.
    h.dispatch_text("w");
    h.dispatch_text("/");
    h.dispatch_tabs(5);
    h.dispatch_key(SlintKey::Return);
    assert!(!h.window.get_findings().has_active_filters);
    assert_help_shortcut_alive(&h, "filter-bar Clear button");

    h.dispatch_text("/");
    h.dispatch_text("z");
    h.dispatch_text("z");
    h.dispatch_key(SlintKey::Escape);
    assert_eq!(h.window.get_findings().items.row_count(), 0);
    h.dispatch_shift_tab();
    h.dispatch_key(SlintKey::Return);
    assert!(!h.window.get_findings().has_active_filters);
    assert_help_shortcut_alive(&h, "empty-list Clear filters button");

    // 4. Navigating away from focused Detail footer checkbox preserves arrows & shortcuts.
    h.dispatch_shift_tab();
    h.dispatch_shift_tab();
    let before = h.app().issues[0].is_selected;
    h.dispatch_text(" ");
    assert_eq!(h.app().issues[0].is_selected, !before);
    h.dispatch_key(SlintKey::DownArrow);
    assert_eq!(h.app().selected_filtered_index(), 1);
    h.dispatch_key(SlintKey::UpArrow);
    assert_eq!(h.app().selected_filtered_index(), 0);
    assert_help_shortcut_alive(&h, "detail checkbox teardown");

    // 5. F7 from focused search switches mode, resets focus, and preserves shortcuts.
    h.dispatch_text("/");
    h.dispatch_key(SlintKey::F7);
    assert!(!h.app().config.advanced_mode && !h.window.get_text_input_focused());
    assert_help_shortcut_alive(&h, "F7 from focused search");
}

#[test]
fn view_stage_page_and_conditional_control_teardown_preserve_shortcuts() {
    // 1. Easy mode stage transitions (0 -> 1 -> 3) and "Turn off simulation" dismissal.
    let h_easy = GuiHarness::sized(easy_fresh_app(), MIN_WIDTH, MIN_HEIGHT);
    h_easy.render();
    h_easy.dispatch_tabs(4);
    h_easy.app_mut().scan.is_scanning = true;
    h_easy.sync();
    h_easy.render();
    assert_help_shortcut_alive(&h_easy, "Easy stage 0 -> 1");
    {
        let mut a = h_easy.app_mut();
        a.scan.is_scanning = false;
        a.scan.duration = Some(Duration::from_secs(5));
        a.dry_run = true;
        a.issues.push(issue("n1", "DNS", Severity::Warning));
    }
    h_easy.sync();
    h_easy.render();
    h_easy.dispatch_shift_tab();
    h_easy.dispatch_shift_tab();
    h_easy.dispatch_key(SlintKey::Return);
    assert!(!h_easy.app().dry_run);
    assert_help_shortcut_alive(&h_easy, "Easy Turn off simulation");
    h_easy.dispatch_key(SlintKey::F7);
    assert!(h_easy.app().config.advanced_mode);

    // 2. Advanced stage (0 -> 1 -> 3), show_checks teardown, Hide log drawer, Crash banner Dismiss.
    let h = GuiHarness::sized(fresh_app(), MIN_WIDTH, MIN_HEIGHT);
    h.render();
    h.dispatch_tabs(6);
    assert_help_shortcut_alive(&h, "Tab focusing button");
    h.app_mut().scan.is_scanning = true;
    h.sync();
    h.render();
    assert_help_shortcut_alive(&h, "Advanced stage 0 -> 1");
    {
        let mut a = h.app_mut();
        a.scan.is_scanning = false;
        a.scan.duration = Some(Duration::from_secs(12));
        a.issues.push(issue("n1", "DNS", Severity::Warning));
    }
    h.sync();
    h.render();

    h.ui_mut().log_open = true;
    h.sync();
    h.render();
    let mut closed = false;
    for _ in 0..8 {
        h.dispatch_shift_tab();
        if h.ui().log_open {
            h.dispatch_key(SlintKey::Return);
            if !h.ui().log_open {
                closed = true;
                break;
            }
        }
    }
    assert!(closed, "Shift+Tab + Return must close log drawer");
    assert_help_shortcut_alive(&h, "closing log drawer via Hide");

    h.dispatch_text("/");
    h.app_mut().issues.clear();
    h.sync();
    h.render();
    assert!(h.window.get_home().show_checks && !h.window.get_text_input_focused());
    assert_help_shortcut_alive(&h, "show_checks false -> true");

    let h_crash = GuiHarness::sized(crashed(scanned_app()), MIN_WIDTH, MIN_HEIGHT);
    h_crash.render();
    // ToastStack sits at the end of root-focus (bottom-right), so Shift+Tab
    // reaches "Review & send" (1st) and "Dismiss" (2nd) directly.
    h_crash.dispatch_shift_tab();
    h_crash.dispatch_shift_tab();
    h_crash.dispatch_key(SlintKey::Return);
    assert!(h_crash.app().overlays.crash_offer.is_none());
    assert_help_shortcut_alive(&h_crash, "dismissing crash toast");

    let h_easy_crash = GuiHarness::sized(crashed(easy_fresh_app()), MIN_WIDTH, MIN_HEIGHT);
    h_easy_crash.window.invoke_select_tab(TAB_SETTINGS as i32);
    h_easy_crash.window.invoke_minimize_crash_toast();
    h_easy_crash.window.invoke_select_tab(TAB_HOME as i32);
    h_easy_crash.render();
    // In Easy mode notices render inline regardless of toast minimization, so
    // Shift+Tab reaches the inline crash NoticeRow's Dismiss button directly.
    h_easy_crash.dispatch_shift_tab();
    h_easy_crash.dispatch_key(SlintKey::Return);
    assert!(h_easy_crash.app().overlays.crash_offer.is_none());
    assert_help_shortcut_alive(&h_easy_crash, "dismissing minimized inline crash notice");

    // 3. Settings page transitions (General -> Logs -> Undo) and "Show again" archived teardown.
    let mut set_app = fresh_app();
    set_app.active_tab = TAB_SETTINGS;
    set_app.open_settings_page(SettingsPage::General);
    set_app.config.archived_findings.push(ArchivedFinding {
        id: "net_dns".into(),
        title: "DNS".into(),
        archived_at: "2026-12-12".into(),
    });
    let hs = GuiHarness::sized(set_app, MIN_WIDTH, MIN_HEIGHT);
    hs.render();
    hs.dispatch_tabs(17);
    hs.app_mut().open_settings_page(SettingsPage::Logs);
    hs.sync();
    hs.render();
    assert_help_shortcut_alive(&hs, "Settings General -> Logs");
    hs.app_mut().open_settings_page(SettingsPage::Undo);
    hs.sync();
    hs.render();
    hs.dispatch_shift_tab();
    hs.dispatch_key(SlintKey::Return);
    assert!(hs.app().config.archived_findings.is_empty());
    assert_help_shortcut_alive(&hs, "Settings Undo Show again");
}

#[test]
fn checkbox_and_finding_row_clicks_succeed_across_mid_click_sync() {
    let mut app = fresh_app();
    app.scan.duration = Some(Duration::from_secs(10));
    let mut manual = issue("manual_c", "Manual advice", Severity::Info).with_advice_only();
    manual.is_selected = false;
    app.issues = vec![
        issue("fix_a", "First fixable", Severity::Critical),
        issue("fix_b", "Second fixable", Severity::Warning),
        manual,
    ];

    let h = GuiHarness::sized(app, MIN_WIDTH, MIN_HEIGHT);
    h.render();

    // Persistent ModelRc identity prevents Repeater tear-down on poll ticks.
    let (items_before, checks_before) = (h.window.get_findings().items, h.window.get_home().checks);
    h.sync();
    assert_eq!(items_before, h.window.get_findings().items);
    assert_eq!(checks_before, h.window.get_home().checks);

    let click_with_mid_sync = |x: f32, y: f32| {
        let pos = slint::LogicalPosition::new(x, y);
        let win = h.window.window();
        win.dispatch_event(WindowEvent::PointerMoved { position: pos });
        win.dispatch_event(WindowEvent::PointerPressed {
            position: pos,
            button: slint::platform::PointerEventButton::Left,
        });
        h.sync();
        h.render();
        win.dispatch_event(WindowEvent::PointerReleased {
            position: pos,
            button: slint::platform::PointerEventButton::Left,
        });
        h.render();
    };

    let row0_y = (235..=320)
        .step_by(5)
        .find_map(|y| {
            let before = h.app().issues[0].is_selected;
            click_with_mid_sync(42.0, y as f32);
            (h.app().issues[0].is_selected != before).then_some(y as f32)
        })
        .expect("clicking row 0 checkbox with mid-click sync must toggle on first click");
    assert!(!h.app().issues[0].is_selected);

    h.window.invoke_select_all();
    h.render();
    click_with_mid_sync(42.0, row0_y);
    assert!(!h.app().issues[0].is_selected);

    click_with_mid_sync(200.0, row0_y + 55.0);
    assert_eq!(h.app().selected_filtered_index(), 1);

    click_with_mid_sync(42.0, row0_y + 110.0);
    assert_eq!(h.app().selected_filtered_index(), 2);
    assert!(!h.app().issues[2].is_selected);
}

#[test]
fn slint_controls_ignore_key_repeat_for_space_and_enter() {
    // 1. NavTab & FluentButton.
    let h = GuiHarness::sized(fresh_app(), MIN_WIDTH, MIN_HEIGHT);
    h.render();
    h.dispatch_tabs(2);
    h.dispatch_repeat_text(" ");
    h.dispatch_repeat_key(SlintKey::Return);
    assert_eq!(h.app().active_tab, TAB_HOME);
    h.dispatch_text(" ");
    assert_eq!(h.app().active_tab, TAB_SETTINGS);

    h.app_mut().goto_tab(TAB_HOME);
    h.sync();
    h.render();
    h.dispatch_tabs(3);
    h.dispatch_repeat_text(" ");
    h.dispatch_repeat_key(SlintKey::Return);
    assert!(h.app().config.advanced_mode);
    h.dispatch_key(SlintKey::Return);
    assert!(!h.app().config.advanced_mode);

    // 2. FluentCheckbox & SeverityPill.
    let mut app_cb = fresh_app();
    app_cb.scan.duration = Some(Duration::from_secs(10));
    app_cb
        .issues
        .push(issue("c1", "Critical", Severity::Critical));
    let h_cb = GuiHarness::sized(app_cb, DEFAULT_WIDTH, DEFAULT_HEIGHT);
    h_cb.render();
    h_cb.dispatch_tabs(8);
    h_cb.dispatch_repeat_text(" ");
    h_cb.dispatch_repeat_key(SlintKey::Return);
    assert!(!h_cb.app().dry_run);
    h_cb.dispatch_text(" ");
    assert!(h_cb.app().dry_run);

    h_cb.dispatch_text("/");
    h_cb.dispatch_key(SlintKey::Tab);
    h_cb.dispatch_repeat_text(" ");
    h_cb.dispatch_repeat_key(SlintKey::Return);
    assert_eq!(h_cb.app().severity_filter(), None);
    h_cb.dispatch_text(" ");
    assert_eq!(h_cb.app().severity_filter(), Some(Severity::Critical));

    // 3. FluentSegmentedControl & FluentSwitch, after the five pages of the rail.
    let mut app_set = fresh_app();
    app_set.active_tab = TAB_SETTINGS;
    app_set.open_settings_page(SettingsPage::General);
    let initial_updates = app_set.config.check_for_updates;
    let h_set = GuiHarness::sized(app_set, DEFAULT_WIDTH, DEFAULT_HEIGHT);
    h_set.render();
    h_set.dispatch_tabs(11);
    h_set.dispatch_repeat_text(" ");
    h_set.dispatch_repeat_key(SlintKey::Return);
    assert_eq!(h_set.app().config.theme, ThemePreference::Dark);
    h_set.dispatch_text(" ");
    assert_eq!(h_set.app().config.theme, ThemePreference::System);

    h_set.dispatch_tabs(3);
    h_set.dispatch_repeat_text(" ");
    h_set.dispatch_repeat_key(SlintKey::Return);
    assert_eq!(h_set.app().config.check_for_updates, initial_updates);
    h_set.dispatch_text(" ");
    assert_ne!(h_set.app().config.check_for_updates, initial_updates);
}

#[test]
fn findings_splitter_drag_tracks_pointer_without_oscillating() {
    let mut app = fresh_app();
    app.config.theme = ThemePreference::Light;
    app.scan.duration = Some(Duration::from_secs(12));
    app.issues = vec![
        issue("s1", "First", Severity::Warning),
        issue("s2", "Second", Severity::Info),
    ];
    let h = GuiHarness::sized(app, DEFAULT_WIDTH, DEFAULT_HEIGHT);

    let probe_y = (DEFAULT_HEIGHT - 80) as usize;
    let find_gap_center = |pixels: &[Rgb8Pixel]| -> f32 {
        let row = &pixels[probe_y * DEFAULT_WIDTH as usize..(probe_y + 1) * DEFAULT_WIDTH as usize];
        let (mut best_start, mut best_len, mut cur_start) = (None, 0usize, None);
        for (x, &px) in row.iter().enumerate().take(1050).skip(250) {
            if px.r < 250 {
                cur_start.get_or_insert(x);
            } else if let Some(s) = cur_start.take() {
                let len = x - s;
                if (8..=18).contains(&len) && len > best_len {
                    best_len = len;
                    best_start = Some(s);
                }
            }
        }
        best_start.expect("splitter gap visible") as f32 + (best_len as f32) / 2.0
    };

    let drag_y = probe_y as f32;
    let move_to = |x: f32| {
        h.window.window().dispatch_event(WindowEvent::PointerMoved {
            position: slint::LogicalPosition::new(x, drag_y),
        });
    };
    let press = |x: f32| {
        move_to(x);
        h.window
            .window()
            .dispatch_event(WindowEvent::PointerPressed {
                position: slint::LogicalPosition::new(x, drag_y),
                button: slint::platform::PointerEventButton::Left,
            });
    };
    let release = |x: f32| {
        h.window
            .window()
            .dispatch_event(WindowEvent::PointerReleased {
                position: slint::LogicalPosition::new(x, drag_y),
                button: slint::platform::PointerEventButton::Left,
            });
    };

    let x0 = find_gap_center(&h.render());
    press(x0);
    let mut prev = x0;
    for delta in [40.0f32, 80.0, 120.0, 140.0] {
        move_to(x0 + delta);
        let next = find_gap_center(&h.render());
        assert!(next > prev + 10.0 && (next - (x0 + delta)).abs() <= 6.0);
        prev = next;
    }
    release(x0 + 140.0);
    let after_release = find_gap_center(&h.render());
    assert!((after_release - prev).abs() <= 2.0);

    press(after_release);
    let mut left_prev = after_release;
    for target in [x0 + 60.0, x0 - 20.0] {
        move_to(target);
        let next = find_gap_center(&h.render());
        assert!(next < left_prev - 10.0 && (next - target).abs() <= 6.0);
        left_prev = next;
    }
    release(x0 - 20.0);
}

#[test]
fn module_dropdown_keyboard_navigation_scrolls_into_view() {
    let mut app = fresh_app();
    app.scan.duration = Some(Duration::from_secs(15));
    app.issues = vec![issue("n1", "DNS", Severity::Warning)];
    let ids: Vec<String> = app
        .module_statuses
        .iter()
        .map(|(id, ..)| id.clone())
        .collect();
    assert!(ids.len() >= 10);
    let (last_id, prev_id, page_down_id) = (
        ids[ids.len() - 1].clone(),
        ids[ids.len() - 2].clone(),
        ids[7].clone(),
    );

    let h = GuiHarness::sized(app, MIN_WIDTH, MIN_HEIGHT);
    h.render();
    h.dispatch_text("/");
    h.dispatch_tabs(4);

    h.dispatch_key(SlintKey::DownArrow);
    let frame_top = h.render();

    h.dispatch_key(SlintKey::End);
    assert_ne!(frame_top, h.render());
    h.dispatch_key(SlintKey::Return);
    assert_eq!(h.app().module_filter(), Some(last_id.as_str()));

    h.dispatch_key(SlintKey::DownArrow);
    assert_ne!(frame_top, h.render());
    h.dispatch_key(SlintKey::UpArrow);
    h.dispatch_key(SlintKey::Return);
    assert_eq!(h.app().module_filter(), Some(prev_id.as_str()));

    h.dispatch_key(SlintKey::DownArrow);
    h.dispatch_key(SlintKey::Home);
    h.dispatch_key(SlintKey::Return);
    assert_eq!(h.app().module_filter(), None);

    h.dispatch_key(SlintKey::DownArrow);
    h.dispatch_key(SlintKey::PageDown);
    assert_ne!(frame_top, h.render());
    h.dispatch_key(SlintKey::Return);
    assert_eq!(h.app().module_filter(), Some(page_down_id.as_str()));

    h.dispatch_key(SlintKey::DownArrow);
    h.dispatch_key(SlintKey::PageUp);
    h.dispatch_key(SlintKey::Return);
    assert_eq!(h.app().module_filter(), None);
}

// E. GUI Runtime, Close-Guard & Minimized Sync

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
        assert!(rt.app.is_mutating());
        assert_eq!(
            rt.handle_close_request(),
            CloseRequestResponse::KeepWindowShown
        );
        assert!(!rt.app.should_quit);
        toggle(&mut rt.app, false);
    }
    rt.app.should_quit = true;
    rt.tick_logic();
    assert_eq!(rt.handle_close_request(), CloseRequestResponse::HideWindow);

    // Pre-HWND sync preserves saved geometry before monitor clamping.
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

    // Poll timer holds Weak<RefCell<WinMedicRuntime>> and drops cleanly with/without clear.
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
            assert!(runtime.borrow().poll_timer.is_none());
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

    // Log folder callback routes through DesktopHost without touching OS Explorer.
    h.window.invoke_open_log_folder();
    assert_eq!(host.opened_folders(), vec![log_dir]);

    // Modal copy callback routes through DesktopHost without global clipboard state.
    h.window.invoke_open_usage_preview();
    h.window.invoke_usage_preview_copy();
    assert_eq!(host.copied_texts().len(), 1);
    h.window.invoke_usage_preview_close();

    // Window geometry persists through DesktopHost once while persistence is enabled.
    {
        let mut rt = h.runtime.borrow_mut();
        rt.persist_geometry_once(&h.window);
        rt.persist_geometry_once(&h.window);
    }
    assert_eq!(host.saved_window_geometries().len(), 1);

    // Confirming removal disables persistence before closing so exit writes no geometry file.
    let remove_host = RecordingHost::shared();
    remove_host.set_persistence(true);
    let mut remove_app = App::with_host(remove_host.clone());
    remove_app.config.advanced_mode = true;
    let h_remove = GuiHarness::new(remove_app);
    h_remove.window.invoke_request_remove();
    h_remove.window.invoke_confirm_accept();
    assert!(h_remove.app().should_quit);
    assert!(!h_remove.app().host.persistence_enabled());
    assert!(remove_host.saved_window_geometries().is_empty());
}

#[test]
fn runtime_minimized_sync_and_stale_callback_guards() {
    use crate::engine::runner::ScanEvent;

    // 1. Busy minimized scan defers repaints, then syncs immediately on completion.
    let mut scan_app = fresh_app();
    let (tx, rx) = tokio::sync::mpsc::channel::<ScanEvent>(8);
    scan_app.scan.event_rx = Some(rx);
    scan_app.scan.is_scanning = true;
    scan_app.scan.started_at = Some(Instant::now());
    let h2 = GuiHarness::new(scan_app);
    {
        let mut rt = h2.runtime.borrow_mut();
        rt.poll_tick_with_minimized(&h2.window, true);
        assert!(rt.ui.sync_pending && h2.window.get_is_busy());
    }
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
    {
        let mut rt = h2.runtime.borrow_mut();
        rt.poll_tick_with_minimized(&h2.window, true);
        assert!(!rt.is_polling_active() && !rt.ui.sync_pending);
    }
    assert!(!h2.window.get_is_busy() && h2.window.get_findings().items.row_count() == 1);

    // 2. Stale archive/toggle callbacks while sync_pending resync without mutating new findings.
    {
        let mut rt = h2.runtime.borrow_mut();
        rt.app.issues = vec![issue("fresh_1", "Fresh", Severity::Warning)];
        rt.ui.sync_pending = true;
    }
    h2.window.invoke_archive_issue(0);
    assert!(h2.app().scan.archived_issues.is_empty() && !h2.ui().sync_pending);
    assert_eq!(
        h2.window
            .get_findings()
            .items
            .row_data(0)
            .unwrap()
            .title
            .as_str(),
        "Fresh"
    );
    let initial_selected = {
        let mut rt = h2.runtime.borrow_mut();
        rt.ui.sync_pending = true;
        rt.app.issues[0].is_selected
    };
    h2.window.invoke_toggle_issue(0, 0);
    assert_eq!(h2.app().issues[0].is_selected, initial_selected);
    assert!(!h2.ui().sync_pending);
}

#[test]
fn ai_button_border_is_uniform_across_dpi_and_hover_pauses_without_reset() {
    // Saturated Aurora/RGB border pixels (teal/cyan/violet/magenta all carry
    // strong blue channel >= 150) stand out cleanly from neutral dark surfaces.
    let is_aurora_border = |px: Rgb8Pixel| -> bool {
        let max = px.r.max(px.g).max(px.b);
        let min = px.r.min(px.g).min(px.b);
        px.b >= 150 && (max - min) >= 45
    };

    let clean_scanned_app = |is_easy: bool| -> App {
        let mut app = if is_easy {
            easy_fresh_app()
        } else {
            fresh_app()
        };
        app.config.theme = ThemePreference::Dark;
        app.scan.duration = Some(Duration::from_secs(12));
        app.issues = vec![issue("a", "DNS cache full", Severity::Warning)];
        app
    };

    // Measure the rendered RGB border thickness (top, bottom, left, right) inside
    // a search rectangle in physical pixels.
    let measure_border = |buf: &[Rgb8Pixel],
                          w: usize,
                          x0: usize,
                          y0: usize,
                          x1: usize,
                          y1: usize|
     -> (usize, usize, usize, usize, (usize, usize, usize, usize)) {
        let (mut min_x, mut max_x, mut min_y, mut max_y) = (usize::MAX, 0, usize::MAX, 0);
        for y in y0..y1 {
            for x in x0..x1 {
                if is_aurora_border(buf[y * w + x]) {
                    min_x = min_x.min(x);
                    max_x = max_x.max(x);
                    min_y = min_y.min(y);
                    max_y = max_y.max(y);
                }
            }
        }
        assert!(
            min_x < max_x && min_y < max_y,
            "AI button RGB border not found in ({x0}..{x1}, {y0}..{y1})"
        );
        let mid_x = (min_x + max_x) / 2;
        let mid_y = (min_y + max_y) / 2;
        let top = (min_y..mid_y)
            .take_while(|&y| is_aurora_border(buf[y * w + mid_x]))
            .count();
        let bottom = (mid_y..=max_y)
            .rev()
            .take_while(|&y| is_aurora_border(buf[y * w + mid_x]))
            .count();
        let left = (min_x..mid_x)
            .take_while(|&x| is_aurora_border(buf[mid_y * w + x]))
            .count();
        let right = (mid_x..=max_x)
            .rev()
            .take_while(|&x| is_aurora_border(buf[mid_y * w + x]))
            .count();
        (top, bottom, left, right, (min_x, min_y, max_x, max_y))
    };

    // 1. Uniform border thickness on all 4 sides at every standard Windows DPI
    //    scale for both Advanced mode (`large: false`) and Easy mode (`large: true`).
    for (label, is_easy, search_logical) in [
        (
            "advanced",
            false,
            (650.0_f32, 100.0_f32, 870.0_f32, 220.0_f32),
        ),
        ("easy", true, (450.0_f32, 300.0_f32, 760.0_f32, 540.0_f32)),
    ] {
        for scale in [1.0_f32, 1.25, 1.5, 1.75, 2.0] {
            let app = clean_scanned_app(is_easy);
            let phys_w = (MIN_WIDTH as f32 * scale).round() as u32;
            let phys_h = (MIN_HEIGHT as f32 * scale).round() as u32;
            let h = GuiHarness::sized(app, phys_w, phys_h);
            h.window
                .window()
                .dispatch_event(WindowEvent::ScaleFactorChanged {
                    scale_factor: scale,
                });
            let buf = h.render();

            let x0 = (search_logical.0 * scale) as usize;
            let y0 = (search_logical.1 * scale) as usize;
            let x1 = ((search_logical.2 * scale) as usize).min(phys_w as usize);
            let y1 = ((search_logical.3 * scale) as usize).min(phys_h as usize);
            let (top, bottom, left, right, _) =
                measure_border(&buf, phys_w as usize, x0, y0, x1, y1);
            let expected = (2.0 * scale + 0.001).floor() as usize;
            assert_eq!(
                (top, bottom, left, right),
                (expected, expected, expected, expected),
                "{label} AI button border uneven at {scale}x DPI"
            );
        }
    }

    // 2. Hover animation pauses in place on hover-exit (0% idle CPU) and
    //    resumes smoothly from the paused angle on hover-enter without jumping.
    //    Pin a virtual clock so busy CI runners never inject wall-clock drift,
    //    and explicitly override `Theme.reduced-motion` because headless
    //    Windows Server CI runners report `SPI_GETCLIENTAREAANIMATION = 0`.
    let clock = VirtualClockGuard::lock();
    let h = GuiHarness::sized(clean_scanned_app(false), MIN_WIDTH, MIN_HEIGHT);
    h.window.global::<Theme>().set_reduced_motion(false);
    let rest_buf = h.render();
    assert!(
        !h.window.window().has_active_animations(),
        "AI button must have 0 active animations at rest"
    );

    let (_, _, _, _, (min_x, min_y, max_x, max_y)) =
        measure_border(&rest_buf, MIN_WIDTH as usize, 650, 100, 870, 220);
    let sample_border_pixels = |buf: &[Rgb8Pixel]| -> Vec<Rgb8Pixel> {
        let mid_x = (min_x + max_x) / 2;
        let mid_y = (min_y + max_y) / 2;
        vec![
            buf[min_y * MIN_WIDTH as usize + mid_x],
            buf[max_y * MIN_WIDTH as usize + mid_x],
            buf[mid_y * MIN_WIDTH as usize + min_x],
            buf[mid_y * MIN_WIDTH as usize + max_x],
        ]
    };
    let max_channel_diff = |a: &[Rgb8Pixel], b: &[Rgb8Pixel]| -> u8 {
        a.iter()
            .zip(b.iter())
            .flat_map(|(p, q)| [p.r.abs_diff(q.r), p.g.abs_diff(q.g), p.b.abs_diff(q.b)])
            .max()
            .unwrap_or(0)
    };

    let rest_samples = sample_border_pixels(&rest_buf);
    let btn_center =
        slint::LogicalPosition::new((min_x + max_x) as f32 / 2.0, (min_y + max_y) as f32 / 2.0);
    let outside = slint::LogicalPosition::new(4.0, 4.0);

    // Hover onto button -> animation activates and rotates by exactly 90 deg over 800 ms.
    h.window.window().dispatch_event(WindowEvent::PointerMoved {
        position: btn_center,
    });
    let _ = h.render();
    assert!(
        h.window.window().has_active_animations(),
        "AI button should animate while hovered"
    );
    clock.advance(Duration::from_millis(16));
    let _ = h.render(); // primes session start-tick
    clock.advance(Duration::from_millis(800));
    let hovered_buf = h.render();
    let hovered_samples = sample_border_pixels(&hovered_buf);
    assert!(
        max_channel_diff(&hovered_samples, &rest_samples) >= 80,
        "AI border gradient must rotate while hovered"
    );

    // Hover off button -> animation stops (0% idle CPU) and stays at the exact paused angle.
    h.window
        .window()
        .dispatch_event(WindowEvent::PointerMoved { position: outside });
    let _ = h.render();
    // Advance past the 83 ms hover-fill fade so all transitions settle.
    clock.advance(Duration::from_millis(200));
    let paused_buf = h.render();
    assert!(
        !h.window.window().has_active_animations(),
        "AI button must have 0 active animations after hover-exit"
    );
    let paused_samples = sample_border_pixels(&paused_buf);
    assert_eq!(
        paused_samples, hovered_samples,
        "AI border must pause at its exact angle instead of resetting on hover-exit"
    );

    // Stay unhovered for 1 s and render -> border remains strictly frozen.
    clock.advance(Duration::from_secs(1));
    let still_paused_buf = h.render();
    assert_eq!(
        sample_border_pixels(&still_paused_buf),
        paused_samples,
        "AI border must stay frozen while unhovered"
    );

    // Simulate a true 10-second idle gap (no frames rendered, so Slint's
    // `global_instant` stays 10 s behind), then hover back onto the button.
    // On re-enter, the gradient must resume from `paused_samples` without
    // jumping forward by `mod(10s, 3.2s) = 400 ms` (~45 deg).
    clock.advance(Duration::from_secs(10));
    h.window.window().dispatch_event(WindowEvent::PointerMoved {
        position: btn_center,
    });
    let resume_frame0 = h.render();
    assert_eq!(
        sample_border_pixels(&resume_frame0),
        paused_samples,
        "AI border must resume from paused angle without jumping across a 10 s idle gap"
    );
    clock.advance(Duration::from_millis(16));
    let resume_frame1 = h.render();
    assert!(
        max_channel_diff(&sample_border_pixels(&resume_frame1), &paused_samples) <= 10,
        "AI border should advance by at most a single frame after resuming \
         (paused={paused_samples:?}, frame1={:?})",
        sample_border_pixels(&resume_frame1)
    );
    // Advance 1200 ms (+135 deg -> exact 0 deg vertical gradient) so edges
    // differ strongly from both `paused_samples` (225 deg) and `rest_samples` (135 deg).
    clock.advance(Duration::from_millis(1200));
    let resumed_buf = h.render();
    let resumed_samples = sample_border_pixels(&resumed_buf);
    assert!(
        max_channel_diff(&resumed_samples, &paused_samples) >= 80,
        "AI border must continue rotating after resuming hover \
         (paused={paused_samples:?}, resumed={resumed_samples:?})"
    );
    assert!(
        max_channel_diff(&resumed_samples, &rest_samples) >= 80,
        "Resumed rotation should advance past the paused angle rather than restarting \
         (rest={rest_samples:?}, resumed={resumed_samples:?})"
    );
}

#[test]
fn read_only_bridge_projection_uses_throttled_appearance_without_os_poll_bypass() {
    ensure_offscreen_platform();
    let window = MainWindow::new().expect("MainWindow");

    // Build an immutable App with a Remove confirmation (body precomputed on open)
    // and search focus tick > 0, then project strictly through `&App`.
    let mut app = scanned_app();
    app.config.theme = ThemePreference::System;
    app.request_search_focus();
    app.open_confirm(ConfirmRequest::Remove);
    let app: &App = &app;

    let mut ui = bridge::UiState::default();
    let mut watcher = motion::AppearanceWatcher::new();
    let t0 = Instant::now();
    let mut dark_polls = 0usize;
    let mut motion_polls = 0usize;

    // Simulate 25 busy 40 ms ticks (0 ms .. 960 ms): AppearanceWatcher must poll
    // the OS exactly once, and bridge::sync_to_window must strictly project the
    // passed AppearanceState rather than calling Win32 directly.
    for tick in 0..25 {
        let now = t0 + BUSY_POLL * tick;
        let state = watcher.sample_with(
            app.config.theme,
            now,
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
    assert!(!window.global::<Theme>().get_dark_mode());
    assert!(window.global::<Theme>().get_reduced_motion());
    assert_eq!(window.get_modals().active_modal, modals::MODAL_CONFIRM);
    assert!(!window.get_modals().confirm_body.is_empty());
    assert_eq!(window.get_findings().focus_search_tick, 1);

    // Persistent UiModels keep identical ModelRc handles across repeated syncs.
    let items_rc = window.get_findings().items;
    let checks_rc = window.get_home().checks;
    let settings_rc = window.get_settings().settings;

    // After 1 second, the watcher samples the OS again and propagates the flip
    // across the bridge seam without mutating App.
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
    assert!(window.global::<Theme>().get_dark_mode());
    assert!(!window.global::<Theme>().get_reduced_motion());
    assert_eq!(window.get_findings().items, items_rc);
    assert_eq!(window.get_home().checks, checks_rc);
    assert_eq!(window.get_settings().settings, settings_rc);
}

#[test]
fn crash_report_send_keeps_modal_open_on_clipboard_failure_and_closes_on_success() {
    use crate::app::crash_offer::CrashOffer;
    use crate::app::host::RecordingHost;
    use crate::utils::crash_report::Crash;

    let host = RecordingHost::shared();
    host.set_clipboard_result(Err("clipboard busy".to_string()));

    let mut app = App::with_host(host.clone());
    app.overlays.crash_offer = Some(CrashOffer {
        crash: Crash {
            when: chrono::Utc::now(),
            summary: "panic in worker".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            windows: Some("Windows 11".to_string()),
            mode: Some("window".to_string()),
            log: "frame 0x1000 winmedic.exe\n".repeat(120),
        },
        earlier: 0,
    });
    app.open_crash_report();
    let expected_paste = app
        .crash_report()
        .expect("crash report open")
        .draft()
        .to_paste
        .expect("overflow log uses clipboard");

    let h = GuiHarness::sized(app, MIN_WIDTH, MIN_HEIGHT);
    assert_eq!(
        h.window.get_modals().active_modal,
        modals::MODAL_CRASH_REPORT
    );
    assert!(h.window.get_banners().show_crash);

    // Clipboard failure keeps the modal and crash offer open and surfaces a non-default status.
    h.window.invoke_crash_send();
    assert_eq!(
        h.window.get_modals().active_modal,
        modals::MODAL_CRASH_REPORT
    );
    assert!(h.app().crash_report().is_some());
    assert!(h.app().overlays.crash_offer.is_some());
    assert!(h.window.get_banners().show_crash);
    assert!(!h.window.get_status_message().is_empty());
    assert_ne!(h.window.get_status_message().as_str(), "Ready");
    assert_eq!(host.copied_texts(), vec![expected_paste.clone()]);

    // Once clipboard succeeds, sending copies the overflow log and closes modal + offer.
    host.set_clipboard_result(Ok(()));
    h.window.invoke_crash_send();
    assert_eq!(h.window.get_modals().active_modal, modals::MODAL_NONE);
    assert!(h.app().crash_report().is_none());
    assert!(h.app().overlays.crash_offer.is_none());
    assert!(!h.window.get_banners().show_crash);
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
        .expect("tokio runtime");
    let _enter = rt.enter();

    let sample_backup = || BackupRecord {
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
        app.safety.backup_records = vec![sample_backup()];
        app
    };

    type BlockCase = (&'static str, fn(&mut App));
    let blocked_cases: [BlockCase; 6] = [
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

    for (label, set_blocked) in blocked_cases {
        let mut app = build_app();
        set_blocked(&mut app);
        let h = GuiHarness::sized(app, MIN_WIDTH, MIN_HEIGHT);

        assert!(!h.app().can_start_operation(), "{label}");
        assert!(h.window.get_is_busy(), "{label}: window.is_busy");
        assert!(h.window.get_home().is_busy, "{label}: home.is_busy");
        assert!(h.window.get_settings().is_busy, "{label}: settings.is_busy");
        assert!(
            !h.window.get_banners().can_restart,
            "{label}: banners.can_restart"
        );

        let prev_scanning = h.app().scan.is_scanning;
        let prev_fixing = h.app().repair.is_fixing;
        let prev_dry_run = h.app().dry_run;

        // UI callbacks and Home shortcuts S/F/D are blocked.
        h.window.invoke_start_scan();
        h.window.invoke_start_repairs();
        h.window.invoke_toggle_dry_run();
        h.press_key("s");
        h.press_key("f");
        h.press_key("d");
        assert_eq!(h.app().scan.is_scanning, prev_scanning, "{label}");
        assert_eq!(h.app().repair.is_fixing, prev_fixing, "{label}");
        assert_eq!(h.app().dry_run, prev_dry_run, "{label}");
        assert!(h.app().scan.event_rx.is_none(), "{label}");
        assert!(h.app().repair.event_rx.is_none(), "{label}");

        // Settings rollback callback and shortcut U are blocked even with backups present.
        h.window.invoke_select_tab(TAB_SETTINGS as i32);
        h.app_mut().safety.backup_records = vec![sample_backup()];
        h.sync();
        assert_eq!(h.window.get_settings().backups.row_count(), 1, "{label}");
        assert!(h.window.get_settings().is_busy, "{label}");
        h.window.invoke_restore_backup();
        h.press_key("u");
        assert!(h.app().pending_confirm().is_none(), "{label}");
        assert_eq!(h.window.get_modals().active_modal, modals::MODAL_NONE);
    }

    // Idle state enables Home & Settings buttons and permits shortcuts/callbacks.
    let h = GuiHarness::sized(build_app(), MIN_WIDTH, MIN_HEIGHT);
    assert!(h.app().can_start_operation());
    assert!(!h.window.get_is_busy());
    assert!(!h.window.get_home().is_busy);
    assert!(!h.window.get_settings().is_busy);

    h.window.invoke_select_tab(TAB_SETTINGS as i32);
    h.app_mut().safety.backup_records = vec![sample_backup()];
    h.sync();
    assert_eq!(h.window.get_settings().backups.row_count(), 1);
    h.press_key("u");
    assert_eq!(h.window.get_modals().active_modal, modals::MODAL_CONFIRM);
    h.window.invoke_confirm_dismiss();
    assert_eq!(h.window.get_modals().active_modal, modals::MODAL_NONE);

    h.window.invoke_select_tab(TAB_HOME as i32);
    h.press_key("s");
    assert!(h.app().scan.is_scanning);
    assert!(h.window.get_home().is_busy);
    assert!(h.window.get_settings().is_busy);
}
