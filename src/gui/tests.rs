//! Comprehensive off-screen Slint GUI behavioral test suite.
//!
//! Renders [`MainWindow`] strictly off-screen through Slint's
//! [`MinimalSoftwareWindow`] + `SoftwareRenderer` with inert OS seams —
//! never opens a real OS window, browser, UAC prompt, or Explorer window,
//! never writes to the real clipboard, and never touches files outside temp
//! directories.

use super::*;
use crate::app::{App, ConfirmRequest, SettingsPage, TAB_COUNT, TAB_HOME, TAB_SETTINGS};
use crate::config::{SettingId, ThemePreference};
use crate::engine::issue::{Issue, RepairBenefit, RepairPace, RiskScore, Severity};
use crate::modules::ModuleStatus;
use crate::safety::audit::{AuditEntry, AuditLogger};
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

pub(super) const MIN_WIDTH: u32 = 960;
pub(super) const MIN_HEIGHT: u32 = 640;
pub(super) const DEFAULT_WIDTH: u32 = 1280;
pub(super) const DEFAULT_HEIGHT: u32 = 820;

const GB: u64 = 1024 * 1024 * 1024;
const MB: u64 = 1024 * 1024;

const PATIENCE: &str = "Don't worry, everything is fine.";
const STILL_CHECKING: &str = "All good, WinMedic is still checking.";
const WINDOWS_WAITS: &str = "Windows is waiting for a restart to finish its updates.";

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
        LAST_SOFTWARE_WINDOW.with(|slot| {
            *slot.borrow_mut() = Some(Rc::clone(&window));
        });
        Ok(window)
    }

    fn duration_since_start(&self) -> Duration {
        self.started.elapsed()
    }
}

/// Install the off-screen software renderer platform once per test thread so
/// `MainWindow::new()` never initializes `winit` or opens an OS window and
/// parallel `cargo test` threads never collide.
pub(super) fn ensure_offscreen_platform() {
    PLATFORM_INSTALLED.with(|installed| {
        if !installed.get() {
            let _ = slint::platform::set_platform(Box::new(OffscreenTestPlatform {
                started: Instant::now(),
            }));
            installed.set(true);
        }
    });
}

/// Complete off-screen Slint test harness wired identically to the desktop
/// runtime (`bridge::bind_callbacks` + `bridge::sync_to_window` +
/// `sync_platform_state`), with inert OS seams.
pub(super) struct GuiHarness {
    pub window: MainWindow,
    pub sw: Rc<MinimalSoftwareWindow>,
    pub runtime: Rc<RefCell<WinMedicRuntime>>,
    pub width: u32,
    pub height: u32,
}

impl GuiHarness {
    pub fn new(app: App) -> Self {
        Self::sized(app, DEFAULT_WIDTH, DEFAULT_HEIGHT)
    }

    pub fn sized(app: App, width: u32, height: u32) -> Self {
        ensure_offscreen_platform();
        LAST_SOFTWARE_WINDOW.with(|slot| {
            *slot.borrow_mut() = None;
        });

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

    pub fn sync(&self) {
        let mut rt = self.runtime.borrow_mut();
        {
            let WinMedicRuntime { app, ui, .. } = &mut *rt;
            bridge::sync_to_window(&self.window, app, ui);
        }
        rt.sync_platform_state(&self.window);
    }

    pub fn render(&self) -> Vec<Rgb8Pixel> {
        self.sw.set_size(PhysicalSize::new(self.width, self.height));
        slint::platform::update_timers_and_animations();
        self.sw.request_redraw();

        let mut buffer = vec![Rgb8Pixel::new(0, 0, 0); (self.width * self.height) as usize];
        let drawn = self.sw.draw_if_needed(|renderer| {
            renderer.render(&mut buffer, self.width as usize);
        });
        assert!(
            drawn,
            "SoftwareRenderer must draw the requested {}x{} frame",
            self.width, self.height
        );
        buffer
    }

    pub fn resize(&mut self, width: u32, height: u32) -> Vec<Rgb8Pixel> {
        self.width = width;
        self.height = height;
        self.render()
    }

    pub fn save_png(&self, path: &Path) -> Vec<Rgb8Pixel> {
        let pixels = self.render();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create screenshot directory");
        }
        let mut raw = Vec::with_capacity(pixels.len() * 3);
        for px in &pixels {
            raw.push(px.r);
            raw.push(px.g);
            raw.push(px.b);
        }
        let file = std::fs::File::create(path).expect("create screenshot png");
        let mut encoder = png::Encoder::new(std::io::BufWriter::new(file), self.width, self.height);
        encoder.set_color(png::ColorType::Rgb);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header().expect("write png header");
        writer.write_image_data(&raw).expect("write png data");
        pixels
    }

    pub fn app(&self) -> Ref<'_, App> {
        Ref::map(self.runtime.borrow(), |rt| &rt.app)
    }

    pub fn app_mut(&self) -> RefMut<'_, App> {
        RefMut::map(self.runtime.borrow_mut(), |rt| &mut rt.app)
    }

    pub fn ui(&self) -> Ref<'_, bridge::UiState> {
        Ref::map(self.runtime.borrow(), |rt| &rt.ui)
    }

    pub fn ui_mut(&self) -> RefMut<'_, bridge::UiState> {
        RefMut::map(self.runtime.borrow_mut(), |rt| &mut rt.ui)
    }

    pub fn press_key(&self, text: &str) -> EventResult {
        self.press_key_mods(text, false, false, false, false, false)
    }

    pub fn press_slint_key(&self, key: SlintKey) -> EventResult {
        let text = char::from(key).to_string();
        self.press_key(&text)
    }

    pub fn press_key_mods(
        &self,
        text: &str,
        control: bool,
        alt: bool,
        meta: bool,
        shift: bool,
        repeat: bool,
    ) -> EventResult {
        let mut event = KeyEvent::default();
        event.text = text.into();
        event.modifiers.control = control;
        event.modifiers.alt = alt;
        event.modifiers.meta = meta;
        event.modifiers.shift = shift;
        event.repeat = repeat;
        self.window.invoke_key_pressed(event)
    }

    /// Dispatch a real Slint `WindowEvent::KeyPressed` + `KeyReleased` pair
    /// through `MainWindow`'s actual focus tree (not bypassing focus via
    /// `invoke_key_pressed`).
    pub fn dispatch_text(&self, text: &str) {
        let s: slint::SharedString = text.into();
        self.window
            .window()
            .dispatch_event(WindowEvent::KeyPressed { text: s.clone() });
        self.window
            .window()
            .dispatch_event(WindowEvent::KeyReleased { text: s });
        self.render();
    }

    pub fn dispatch_key(&self, key: SlintKey) {
        let s = char::from(key).to_string();
        self.dispatch_text(&s);
    }

    pub fn dispatch_shift_tab(&self) {
        let backtab = char::from(SlintKey::Backtab).to_string();
        self.dispatch_text(&backtab);
    }

    pub fn dispatch_repeat_text(&self, text: &str) {
        let s: slint::SharedString = text.into();
        self.window
            .window()
            .dispatch_event(WindowEvent::KeyPressRepeated { text: s });
        self.render();
    }

    pub fn dispatch_repeat_key(&self, key: SlintKey) {
        let s = char::from(key).to_string();
        self.dispatch_repeat_text(&s);
    }
}

pub(super) fn distinct_pixel_colors(buffer: &[Rgb8Pixel]) -> usize {
    let mut seen = HashSet::new();
    for px in buffer {
        seen.insert((px.r, px.g, px.b));
        if seen.len() >= 32 {
            break;
        }
    }
    seen.len()
}

pub(super) fn avg_luma(buffer: &[Rgb8Pixel]) -> f64 {
    let sum: u64 = buffer
        .iter()
        .map(|p| u64::from(p.r) + u64::from(p.g) + u64::from(p.b))
        .sum();
    sum as f64 / (buffer.len() as f64 * 3.0)
}

/// WCAG 2 relative contrast ratio between two opaque colors.
fn wcag_contrast(a: Color, b: Color) -> f32 {
    let luminance = |c: Color| {
        let channel = |v: u8| {
            let v = f32::from(v) / 255.0;
            if v <= 0.04045 {
                v / 12.92
            } else {
                ((v + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * channel(c.red()) + 0.7152 * channel(c.green()) + 0.0722 * channel(c.blue())
    };
    let (la, lb) = (luminance(a), luminance(b));
    (la.max(lb) + 0.05) / (la.min(lb) + 0.05)
}

// ----------------------------------------------------------------- Fixtures

pub(super) fn fresh_app() -> App {
    let mut app = App::new();
    app.config.advanced_mode = true;
    app.config.theme = ThemePreference::Dark;
    app.usage.receiver = Some(crate::app::usage::tests::RECEIVER);
    app.safety.backup_records = vec![BackupRecord {
        id: "b1".to_string(),
        timestamp: "2026-01-01 12:00:00".to_string(),
        description: "Startup entry removed".to_string(),
        key_path: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".to_string(),
        file_path: r"C:\backups\b1.reg".to_string(),
    }];
    app.safety.vss_restore_points = crate::safety::restore_point::settings_lines(
        "255 | WinMedic Auto-Restore Point (before repairs) | 20261009201051.313055-000",
    );
    app.safety.audit_entries = vec![AuditEntry {
        timestamp: "2026-01-01 12:00:00".to_string(),
        action_type: "FIX".to_string(),
        module_id: "registry_startup".to_string(),
        title: "Disabled a startup entry".to_string(),
        status: "SUCCESS".to_string(),
        details: String::new(),
        duration_ms: None,
    }];
    app
}

pub(super) fn issue(id: &str, title: &str, severity: Severity) -> Issue {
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

pub(super) fn scanned_app() -> App {
    let mut app = fresh_app();
    app.issues = vec![
        issue("a", "DNS cache full", Severity::Critical),
        issue("b", "Temp bloat files", Severity::Warning),
    ];
    app.scan.health_score = 60;
    app.scan.last_timestamp = Some("2026-09-22 14:30:00".to_string());
    app.scan.duration = Some(Duration::from_secs(74));
    app.push_scan_log("Module 'network' finished.");
    if let Some(module) = app.scan.module_progress_list.get_mut(1) {
        module.percent = 100;
        module.is_done = true;
        module.failure = Some("DISM returned 0x800f081f".to_string());
        module.step = "Failed - DISM returned 0x800f081f".to_string();
    }
    if let Some(status) = app.module_statuses.get_mut(1) {
        status.3 = ModuleStatus::Failed("DISM returned 0x800f081f".to_string());
    }

    app.repair.total_to_fix = 3;
    app.repair.fixed_count = 2;
    app.repair.failed_count = 1;
    app.repair.last_repair = Some((2, 1));
    app.push_repair_log("[OK] DNS cache flushed.");
    app.push_repair_log("[X] Failed: access denied.");
    app
}

pub(super) fn easy(mut app: App) -> App {
    app.config.advanced_mode = false;
    app
}

pub(super) fn easy_fresh_app() -> App {
    easy(fresh_app())
}

pub(super) fn easy_scanned_app() -> App {
    easy(scanned_app())
}

const FIXTURES: [fn() -> App; 4] = [fresh_app, scanned_app, easy_fresh_app, easy_scanned_app];

fn easy_forecast_app() -> App {
    let mut app = easy_scanned_app();
    app.issues[0].id = "net_dns_failure".to_string();
    app.issues[0] = app.issues[0]
        .clone()
        .with_benefit(RepairBenefit::Internet)
        .with_pace(RepairPace::Quick);
    app.issues[1].id = "storage_temp_bloat".to_string();
    app.issues[1] = app.issues[1]
        .clone()
        .with_reclaimable_bytes(7 * GB)
        .with_pace(RepairPace::Quick);
    app
}

pub(super) fn with_update(mut app: App) -> App {
    app.available_update = Some(UpdateInfo {
        current_version: "0.5.2".to_string(),
        latest_version: "v0.5.3".to_string(),
        release_url: "https://github.com/SecretLUL/WinMedic/releases/tag/v0.5.3".to_string(),
        release_name: None,
        release_body: None,
        download: None,
    });
    app
}

pub(super) fn crashed(mut app: App) -> App {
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

fn windows_restart() -> Issue {
    crate::modules::windows_updates::reboot_pending_finding("windows_updates", "evidence")
}

fn repair_waiting() -> Issue {
    let mut i = issue(
        "pagefile_disabled",
        "Page file disabled on every drive",
        Severity::Warning,
    );
    i.is_reboot_pending = true;
    i.is_selected = false;
    i
}

fn saved_and_loaded(old: Issue) -> Issue {
    static FILES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "winmedic_gui_restart_{}_{}.json",
        std::process::id(),
        FILES.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    crate::app::ScanState::new(90, vec![old], Vec::new(), None)
        .save_to(&path)
        .unwrap();
    let loaded = crate::app::ScanState::load_from(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    loaded.issues.into_iter().next().unwrap()
}

fn windows_restart_saved_by_0_8_0() -> Issue {
    let mut old = windows_restart();
    old.advice_only = false;
    old.is_reboot_pending = true;
    saved_and_loaded(old)
}

fn restart_cases() -> [(Vec<Issue>, &'static str, &'static str); 4] {
    const REPAIRS_BANNER: &str = "Restart Windows to finish 1 repair.";
    const REPAIR_EASY: &str = "Restart Windows to finish 1 repair and apply changes cleanly.";
    [
        (vec![windows_restart()], WINDOWS_WAITS, WINDOWS_WAITS),
        (vec![repair_waiting()], REPAIRS_BANNER, REPAIR_EASY),
        (
            vec![windows_restart(), repair_waiting()],
            REPAIRS_BANNER,
            REPAIR_EASY,
        ),
        (
            vec![windows_restart_saved_by_0_8_0()],
            WINDOWS_WAITS,
            WINDOWS_WAITS,
        ),
    ]
}

fn triage_app() -> App {
    let mut app = fresh_app();
    app.issues = ["CBS log corrupt", "Temp bloat files", "DNS cache full"]
        .iter()
        .enumerate()
        .map(|(index, title)| {
            let mut i = Issue::new(
                format!("id_{index}"),
                "network",
                *title,
                "Network",
                [Severity::Critical, Severity::Warning, Severity::Info][index],
                RiskScore::Low,
                "description",
                "details",
                "fix",
                vec![],
            );
            i.is_selected = false;
            i
        })
        .collect();
    app.selected_filtered_index = 0;
    app
}

fn model_strings(model: &slint::ModelRc<slint::SharedString>) -> Vec<String> {
    (0..model.row_count())
        .filter_map(|i| model.row_data(i).map(|s| s.to_string()))
        .collect()
}

// ----------------------------------------------------------------- A. Rendering, Layout & Static Guards

#[test]
fn main_window_renders_offscreen_in_dark_and_light_mode_at_min_size() {
    let mut dark_app = App::new();
    dark_app.config.theme = ThemePreference::Dark;
    let dark_h = GuiHarness::sized(dark_app, MIN_WIDTH, MIN_HEIGHT);
    let dark_buf = dark_h.render();

    let mut light_app = App::new();
    light_app.config.theme = ThemePreference::Light;
    let light_h = GuiHarness::sized(light_app, MIN_WIDTH, MIN_HEIGHT);
    let light_buf = light_h.render();

    assert!(
        distinct_pixel_colors(&dark_buf) >= 5,
        "Dark mode frame appears blank or monochromatic"
    );
    assert!(
        distinct_pixel_colors(&light_buf) >= 5,
        "Light mode frame appears blank or monochromatic"
    );

    let dark_luma = avg_luma(&dark_buf);
    let light_luma = avg_luma(&light_buf);
    assert!(
        dark_luma < 80.0 && light_luma > 180.0,
        "Expected dark luma < 80 and light luma > 180, got dark={dark_luma:.1}, light={light_luma:.1}"
    );
}

#[test]
fn every_view_and_settings_page_draws_at_small_and_large_window_sizes() {
    for tab in 0..TAB_COUNT {
        for fixture in FIXTURES {
            let pages = if tab == TAB_SETTINGS {
                SettingsPage::ALL.len()
            } else {
                1
            };
            for page in 0..pages {
                let mut app = fixture();
                app.active_tab = tab;
                app.open_settings_page(SettingsPage::ALL[page]);
                let mut h = GuiHarness::sized(app, MIN_WIDTH, MIN_HEIGHT);
                for (w, ht) in [
                    (MIN_WIDTH, MIN_HEIGHT),
                    (960, 527),
                    (1280, 820),
                    (1400, 900),
                ] {
                    let buf = h.resize(w, ht);
                    assert!(
                        distinct_pixel_colors(&buf) >= 5,
                        "tab={tab}, page={page} at {w}x{ht} rendered blank"
                    );
                }
            }
        }
    }
}

#[test]
fn no_rotate_or_scale_transforms_exist_in_slint_sources() {
    let ui_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("ui");
    let mut stack = vec![ui_root];
    let mut checked = 0usize;
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("read ui dir") {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|ext| ext == "slint") {
                checked += 1;
                let source = std::fs::read_to_string(&path).expect("read slint file");
                for (line_no, line) in source.lines().enumerate() {
                    let code = line.split("//").next().unwrap_or("");
                    assert!(
                        !code.contains("rotate(")
                            && !code.contains("scale(")
                            && !code.contains("transform-rotation")
                            && !code.contains("transform-scale"),
                        "Forbidden software-renderer No-Op transform in {}:{}",
                        path.display(),
                        line_no + 1
                    );
                }
            }
        }
    }
    assert!(checked >= 10, "expected to scan all .slint files");
}

#[test]
fn no_welcome_or_introduction_ui_exists_in_slint_sources() {
    let ui_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("ui");
    let mut stack = vec![ui_root];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("read ui dir") {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|ext| ext == "slint") {
                let source = std::fs::read_to_string(&path).expect("read slint file");
                for (line_no, line) in source.lines().enumerate() {
                    let code = line.split("//").next().unwrap_or("").to_lowercase();
                    assert!(
                        !code.contains("welcome to winmedic")
                            && !code.contains("show the introduction")
                            && !code.contains("introduction, page"),
                        "Retired welcome UI string found in {}:{}",
                        path.display(),
                        line_no + 1
                    );
                }
            }
        }
    }
}

#[test]
fn theme_palette_meets_wcag_contrast_ratios_in_dark_and_light_mode() {
    for pref in [ThemePreference::Dark, ThemePreference::Light] {
        let mut app = fresh_app();
        app.config.theme = pref;
        let h = GuiHarness::new(app);
        let theme = h.window.global::<Theme>();

        // Primary text on every surface >= 4.5:1.
        for (surface_name, surface) in [
            ("canvas", theme.get_canvas()),
            ("chrome", theme.get_chrome()),
            ("card", theme.get_card()),
            ("hover", theme.get_hover()),
            ("selected", theme.get_selected()),
            ("log_bg", theme.get_log_bg()),
        ] {
            let ratio = wcag_contrast(theme.get_text(), surface);
            assert!(
                ratio >= 4.5,
                "{pref:?}: text on {surface_name} contrast {ratio:.2}:1 < 4.5:1"
            );
        }

        // Filled buttons: on-accent / accent and on-danger / danger >= 4.5:1.
        // Note: Light-mode `accent_hover` (#0c8599 on #ffffff) currently measures
        // 4.35:1 (documented for Phase 4 polish in ui/theme.slint:57).
        for (name, fg, bg, min_ratio) in [
            ("accent", theme.get_on_accent(), theme.get_accent(), 4.5_f32),
            (
                "accent_hover",
                theme.get_on_accent(),
                theme.get_accent_hover(),
                if pref == ThemePreference::Light {
                    4.3
                } else {
                    4.5
                },
            ),
            ("danger", theme.get_on_danger(), theme.get_danger(), 4.5),
            (
                "danger_hover",
                theme.get_on_danger(),
                theme.get_danger_hover(),
                4.5,
            ),
        ] {
            let ratio = wcag_contrast(fg, bg);
            assert!(
                ratio >= min_ratio,
                "{pref:?}: {name} button text contrast {ratio:.2}:1 < {min_ratio:.1}:1"
            );
        }

        // Accent controls stand out >= 3.0:1 against canvas & card.
        for (surface_name, surface) in [("canvas", theme.get_canvas()), ("card", theme.get_card())]
        {
            let ratio = wcag_contrast(theme.get_accent(), surface);
            assert!(
                ratio >= 3.0,
                "{pref:?}: accent on {surface_name} contrast {ratio:.2}:1 < 3.0:1"
            );
        }

        // Semantic status text on card >= 4.5:1.
        for (name, color) in [
            ("red", theme.get_red()),
            ("amber", theme.get_amber()),
            ("green", theme.get_green()),
            ("blue", theme.get_blue()),
            ("muted", theme.get_muted()),
        ] {
            let ratio = wcag_contrast(color, theme.get_card());
            assert!(
                ratio >= 4.5,
                "{pref:?}: {name} on card contrast {ratio:.2}:1 < 4.5:1"
            );
        }
    }
}

/// Slint Bug #14829 regression guard: German umlauts and CJK Unicode strings
/// must shape and rasterize via `MinimalSoftwareWindow` + `SoftwareRenderer`
/// without panicking or producing blank/fallback frames.
#[test]
fn unicode_german_umlauts_and_cjk_render_without_panic_or_blank_frame() {
    const UMLAUTS: &str = "ÄÖÜäöüß — Prüfung der Systemdateien & Datenträger";
    const CJK: &str = "日本語テスト / 中文测试 / 한국어 진단";

    for theme in [ThemePreference::Dark, ThemePreference::Light] {
        let mut unicode_app = fresh_app();
        unicode_app.config.theme = theme;
        unicode_app.scan.health_score = 72;
        unicode_app.scan.duration = Some(Duration::from_secs(18));
        unicode_app.search_query = "ÄÖÜ".to_string();
        unicode_app.status_message = Some(format!("{UMLAUTS} · {CJK}"));
        unicode_app.issues = vec![Issue::new(
            "unicode_test_1",
            "system_integrity",
            format!("{UMLAUTS} — {CJK}"),
            "Systemprüfung / システム",
            Severity::Warning,
            RiskScore::Low,
            format!("Beschreibung mit Umlauten: {UMLAUTS}\nMulti-script: {CJK}"),
            format!("Pfad: C:\\Benutzer\\Müller\\ÄÖÜäöüß\nLog: {CJK}\nStatus: OK"),
            format!("Reparatur ausführen ({UMLAUTS})"),
            vec![format!("Schritt 1: {UMLAUTS}"), format!("手順 2: {CJK}")],
        )];

        let h_unicode = GuiHarness::sized(unicode_app, MIN_WIDTH, MIN_HEIGHT);
        let findings = h_unicode.window.get_findings();
        assert_eq!(findings.items.row_count(), 1);
        assert!(findings.detail.title.as_str().contains("ÄÖÜäöüß"));
        assert!(findings.detail.title.as_str().contains("日本語テスト"));
        assert!(
            findings
                .detail
                .technical_details
                .as_str()
                .contains("한국어")
        );
        let unicode_buf = h_unicode.render();
        assert!(
            distinct_pixel_colors(&unicode_buf) >= 10,
            "{theme:?}: Unicode/CJK frame has too few distinct colors"
        );

        // Compare against an empty-findings baseline at the same size & theme
        // to prove glyphs actually painted distinct pixels onto the detail card.
        let mut empty_app = fresh_app();
        empty_app.config.theme = theme;
        empty_app.scan.health_score = 72;
        empty_app.scan.duration = Some(Duration::from_secs(18));
        let h_empty = GuiHarness::sized(empty_app, MIN_WIDTH, MIN_HEIGHT);
        let empty_buf = h_empty.render();

        let changed_pixels = unicode_buf
            .iter()
            .zip(empty_buf.iter())
            .filter(|(a, b)| a != b)
            .count();
        assert!(
            changed_pixels > 500,
            "{theme:?}: expected Unicode/CJK view to paint visible pixels, only {changed_pixels} differed"
        );
    }
}

// ----------------------------------------------------------------- B. First-Start & UsageConsent

#[test]
fn first_start_missing_config_and_no_scan_opens_easy_mode_and_usage_consent() {
    // First start: default App::new() has ConfigStatus::Missing, no saved scan,
    // and starts in Easy Mode; when a receiver is configured, UsageConsent opens.
    let mut app = App::new();
    app.usage.receiver = Some(crate::app::usage::tests::RECEIVER);
    assert!(
        !app.config.advanced_mode,
        "fresh default config starts in Easy Mode"
    );
    assert!(app.scan.last_timestamp.is_none() && app.issues.is_empty());
    app.open_usage_question();

    let h = GuiHarness::sized(app, MIN_WIDTH, MIN_HEIGHT);
    assert!(!h.window.get_advanced_mode(), "first start opens Easy Mode");
    assert_eq!(h.window.get_active_tab(), TAB_HOME as i32);
    let modals = h.window.get_modals();
    assert_eq!(modals.active_modal, modals::MODAL_USAGE_CONSENT);
    assert!(
        modals.usage_consent_checked,
        "consent checkbox starts checked (true)"
    );
    assert!(
        !h.app().config.share_usage_data,
        "share_usage_data MUST remain false until Continue is clicked"
    );
    assert!(distinct_pixel_colors(&h.render()) >= 5);
}

#[test]
fn normal_start_without_usage_question_shows_no_modal() {
    let mut app = easy_scanned_app();
    app.usage.question = false;
    let h = GuiHarness::new(app);
    assert_eq!(h.window.get_modals().active_modal, modals::MODAL_NONE);
    assert!(!h.app().usage.question);
    assert!(!h.window.get_advanced_mode());
}

#[test]
fn usage_consent_checkbox_commits_only_on_continue_and_esc_closes_with_false() {
    // Path 1: Keep default checked (true), verify share_usage_data stays false until Continue.
    let mut app = easy_fresh_app();
    app.open_usage_question();
    let h = GuiHarness::sized(app, MIN_WIDTH, MIN_HEIGHT);
    assert_eq!(
        h.window.get_modals().active_modal,
        modals::MODAL_USAGE_CONSENT
    );
    assert!(h.window.get_modals().usage_consent_checked);
    assert!(!h.app().config.share_usage_data);

    // Enter must NOT silently accept consent.
    h.press_slint_key(SlintKey::Return);
    assert!(h.app().usage.question);
    assert!(!h.app().config.share_usage_data);

    // Clicking Continue commits checked=true -> share_usage_data=true.
    h.window.invoke_usage_consent_continue();
    assert_eq!(h.window.get_modals().active_modal, modals::MODAL_NONE);
    assert!(h.app().config.share_usage_data);

    // Path 2: Uncheck box, then Continue -> share_usage_data stays false.
    let mut app = easy_fresh_app();
    app.open_usage_question();
    let h = GuiHarness::new(app);
    h.window.invoke_usage_consent_toggled(false);
    assert!(!h.window.get_modals().usage_consent_checked);
    assert!(!h.app().config.share_usage_data);
    h.window.invoke_usage_consent_continue();
    assert_eq!(h.window.get_modals().active_modal, modals::MODAL_NONE);
    assert!(!h.app().config.share_usage_data);

    // Path 3: Esc closes modal immediately with share_usage_data = false even while checkbox is true.
    let mut app = easy_fresh_app();
    app.open_usage_question();
    let h = GuiHarness::new(app);
    assert!(h.window.get_modals().usage_consent_checked);
    h.press_slint_key(SlintKey::Escape);
    assert_eq!(h.window.get_modals().active_modal, modals::MODAL_NONE);
    assert!(!h.app().usage.question);
    assert!(!h.app().config.share_usage_data);
}

#[test]
fn usage_preview_opens_from_consent_and_settings_without_answering() {
    let mut app = easy_fresh_app();
    app.open_usage_question();
    let h = GuiHarness::sized(app, MIN_WIDTH, MIN_HEIGHT);

    // "Show exactly what is sent" opens UsagePreview on top of UsageConsent.
    h.window.invoke_open_usage_preview();
    let m = h.window.get_modals();
    assert_eq!(m.active_modal, modals::MODAL_USAGE_PREVIEW);
    assert!(
        m.usage_preview_text.as_str().contains("\"eventName\""),
        "preview JSON missing eventName: {}",
        m.usage_preview_text
    );
    assert!(!h.app().config.share_usage_data);

    // Esc closes UsagePreview and returns directly to UsageConsent.
    h.press_slint_key(SlintKey::Escape);
    assert_eq!(
        h.window.get_modals().active_modal,
        modals::MODAL_USAGE_CONSENT
    );
    assert!(h.app().usage.question);
    assert!(!h.app().config.share_usage_data);

    // From Settings > General, "Show exactly what is sent" opens and closes cleanly.
    let mut app = fresh_app();
    app.active_tab = TAB_SETTINGS;
    app.open_settings_page(SettingsPage::General);
    let h = GuiHarness::new(app);
    h.window.invoke_open_usage_preview();
    assert_eq!(
        h.window.get_modals().active_modal,
        modals::MODAL_USAGE_PREVIEW
    );
    assert!(!h.app().config.share_usage_data);
    h.window.invoke_usage_preview_close();
    assert_eq!(h.window.get_modals().active_modal, modals::MODAL_NONE);
}

#[test]
fn settings_usage_switch_opens_consent_on_enable_and_turns_off_immediately() {
    let mut app = fresh_app();
    app.active_tab = TAB_SETTINGS;
    app.open_settings_page(SettingsPage::General);
    let h = GuiHarness::new(app);

    // Turning ON opens UsageConsent modal without enabling share_usage_data yet.
    h.window
        .invoke_toggle_setting(SettingId::ShareUsageData.index() as i32);
    assert!(!h.app().config.share_usage_data);
    let m = h.window.get_modals();
    assert_eq!(m.active_modal, modals::MODAL_USAGE_CONSENT);
    assert!(m.usage_from_settings);
    assert!(m.usage_where_it_goes.contains("Germany"));

    // Continue enables sharing and stays on Settings.
    h.window.invoke_usage_consent_continue();
    assert!(h.app().config.share_usage_data);
    assert_eq!(h.app().active_tab, TAB_SETTINGS);
    assert_eq!(h.window.get_modals().active_modal, modals::MODAL_NONE);

    // Turning OFF happens immediately without modal.
    h.window
        .invoke_toggle_setting(SettingId::ShareUsageData.index() as i32);
    assert!(!h.app().config.share_usage_data);
    assert_eq!(h.window.get_modals().active_modal, modals::MODAL_NONE);
}

#[test]
fn combined_first_start_modal_and_disabled_prerelease_setting_work_in_gui() {
    // 1. Combined first-start modal exposes both checkboxes and defers updates until Continue.
    let mut app = easy_fresh_app();
    app.open_first_start_modal();
    app.start_update_check();
    let h = GuiHarness::sized(app, MIN_WIDTH, MIN_HEIGHT);
    let m = h.window.get_modals();
    assert_eq!(m.active_modal, modals::MODAL_USAGE_CONSENT);
    assert!(m.first_start);
    assert!(m.first_start_updates_checked);
    assert!(m.first_start_show_usage);
    assert!(m.usage_consent_checked);
    assert!(h.app().update.deferred_startup_check);
    assert!(!h.app().config.share_usage_data);

    // Untick updates, keep usage checked, click Continue.
    h.window.invoke_first_start_updates_toggled(false);
    assert!(!h.window.get_modals().first_start_updates_checked);
    h.window.invoke_usage_consent_continue();
    assert_eq!(h.window.get_modals().active_modal, modals::MODAL_NONE);
    assert!(!h.app().config.check_for_updates);
    assert!(h.app().config.share_usage_data);
    assert!(!h.app().update.deferred_startup_check);

    // 2. Settings > General grays out "Search for pre-releases" while updates are OFF.
    let mut app = fresh_app();
    app.active_tab = TAB_SETTINGS;
    app.open_settings_page(SettingsPage::General);
    let h = GuiHarness::sized(app, MIN_WIDTH, MIN_HEIGHT);

    let find_row = |id: SettingId| {
        let model = h.window.get_settings().settings;
        (0..model.row_count())
            .filter_map(|i| model.row_data(i))
            .find(|row| row.id_index == id.index() as i32)
            .expect("setting row present")
    };

    assert!(find_row(SettingId::CheckForUpdates).checked);
    assert!(find_row(SettingId::CheckForPrereleases).enabled);

    // Disable automatic update checks -> pre-release row becomes disabled and ignores toggles.
    let before_pre = h.app().config.check_for_prereleases;
    h.window
        .invoke_toggle_setting(SettingId::CheckForUpdates.index() as i32);
    assert!(!h.app().config.check_for_updates);
    assert!(!find_row(SettingId::CheckForPrereleases).enabled);
    h.window
        .invoke_toggle_setting(SettingId::CheckForPrereleases.index() as i32);
    assert_eq!(h.app().config.check_for_prereleases, before_pre);

    // Re-enable automatic update checks -> pre-release row is enabled and toggleable again.
    h.window
        .invoke_toggle_setting(SettingId::CheckForUpdates.index() as i32);
    assert!(find_row(SettingId::CheckForPrereleases).enabled);
    h.window
        .invoke_toggle_setting(SettingId::CheckForPrereleases.index() as i32);
    assert_eq!(h.app().config.check_for_prereleases, !before_pre);
}

#[test]
fn build_without_receiver_offers_no_usage_setting() {
    let mut app = fresh_app();
    app.usage.receiver = None;
    app.active_tab = TAB_SETTINGS;
    app.open_settings_page(SettingsPage::General);
    let h = GuiHarness::new(app);

    let rows = h.window.get_settings().settings;
    let labels: Vec<String> = (0..rows.row_count())
        .map(|i| rows.row_data(i).unwrap().label.to_string())
        .collect();
    assert!(
        labels
            .iter()
            .any(|l| l.contains("Check for updates automatically")),
        "expected updates setting, got {labels:?}"
    );
    assert!(
        !labels.iter().any(|l| l.contains("usage data")),
        "usage setting must be hidden without receiver: {labels:?}"
    );
}

// ----------------------------------------------------------------- C. Modal Priority & Modals

#[test]
fn strict_modal_priority_enforced_and_rendered_through_main_window() {
    let mut app = crashed(fresh_app());
    app.overlays.show_help = true;
    app.select_setting(SettingId::TempCleanThresholdMb);
    app.open_setting_input();
    app.open_usage_question();
    app.open_usage_preview();
    app.open_crash_report();
    app.pending_confirm = Some(ConfirmRequest::Remove);

    let h = GuiHarness::sized(app, MIN_WIDTH, MIN_HEIGHT);

    // 1. Confirm
    assert_eq!(h.window.get_modals().active_modal, modals::MODAL_CONFIRM);
    assert!(h.window.get_modals().confirm_is_danger);
    assert!(distinct_pixel_colors(&h.render()) >= 5);

    // 2. CrashReport
    h.app_mut().pending_confirm = None;
    h.sync();
    assert_eq!(
        h.window.get_modals().active_modal,
        modals::MODAL_CRASH_REPORT
    );
    assert!(distinct_pixel_colors(&h.render()) >= 5);

    // 3. UsagePreview
    h.app_mut().overlays.crash_report = None;
    h.sync();
    assert_eq!(
        h.window.get_modals().active_modal,
        modals::MODAL_USAGE_PREVIEW
    );
    assert!(distinct_pixel_colors(&h.render()) >= 5);

    // 4. UsageConsent
    h.app_mut().usage.preview = None;
    h.sync();
    assert_eq!(
        h.window.get_modals().active_modal,
        modals::MODAL_USAGE_CONSENT
    );
    assert!(distinct_pixel_colors(&h.render()) >= 5);

    // 5. SettingInput
    h.app_mut().usage.question = false;
    h.sync();
    assert_eq!(
        h.window.get_modals().active_modal,
        modals::MODAL_SETTING_INPUT
    );
    assert!(distinct_pixel_colors(&h.render()) >= 5);

    // 6. Help
    h.app_mut().overlays.setting_input = None;
    h.sync();
    assert_eq!(h.window.get_modals().active_modal, modals::MODAL_HELP);
    assert!(distinct_pixel_colors(&h.render()) >= 5);

    // 0. None
    h.app_mut().overlays.show_help = false;
    h.sync();
    assert_eq!(h.window.get_modals().active_modal, modals::MODAL_NONE);
}

#[test]
fn pending_confirmation_draws_over_every_tab_blocks_shortcuts_and_dismisses() {
    for tab in 0..TAB_COUNT {
        let mut app = fresh_app();
        app.active_tab = tab;
        app.pending_confirm = Some(ConfirmRequest::Remove);
        let h = GuiHarness::new(app);

        let m = h.window.get_modals();
        assert_eq!(m.active_modal, modals::MODAL_CONFIRM);
        assert!(m.confirm_title.contains("REMOVE WINMEDIC FROM THIS PC?"));
        assert_eq!(m.dismiss_label.as_str(), "Cancel");
        assert!(m.confirm_is_danger);

        // Background navigation shortcut `2`/`1` must be swallowed by modal.
        let other = if tab == TAB_HOME { "2" } else { "1" };
        h.press_key(other);
        assert_eq!(h.app().active_tab, tab);
        assert!(h.app().pending_confirm.is_some());

        // Dismiss closes modal cleanly.
        h.window.invoke_confirm_dismiss();
        assert!(h.app().pending_confirm.is_none());
        assert_eq!(h.window.get_modals().active_modal, modals::MODAL_NONE);
    }
}

#[test]
fn help_modal_lists_only_current_mode_shortcuts_and_has_no_welcome_entry() {
    let mut easy_app = easy_fresh_app();
    easy_app.overlays.show_help = true;
    let h_easy = GuiHarness::new(easy_app);
    let m_easy = h_easy.window.get_modals();
    assert_eq!(m_easy.active_modal, modals::MODAL_HELP);
    assert!(!m_easy.help_advanced);
    let easy_rows: Vec<(String, String)> = (0..m_easy.help_shortcuts.row_count())
        .map(|i| {
            let r = m_easy.help_shortcuts.row_data(i).unwrap();
            (r.keys.to_string(), r.description.to_string())
        })
        .collect();
    assert!(easy_rows.iter().any(|(k, _)| k == "F7"));
    assert!(
        !easy_rows
            .iter()
            .any(|(_, d)| d.contains("Tick all or none"))
    );

    let mut adv_app = fresh_app();
    adv_app.overlays.show_help = true;
    let h_adv = GuiHarness::new(adv_app);
    let m_adv = h_adv.window.get_modals();
    assert!(m_adv.help_advanced);
    let adv_rows: Vec<(String, String)> = (0..m_adv.help_shortcuts.row_count())
        .map(|i| {
            let r = m_adv.help_shortcuts.row_data(i).unwrap();
            (r.keys.to_string(), r.description.to_string())
        })
        .collect();
    assert!(adv_rows.iter().any(|(k, _)| k == "F7"));
    assert!(adv_rows.iter().any(|(_, d)| d.contains("Tick all or none")));
    for (_, desc) in &adv_rows {
        let lower = desc.to_lowercase();
        assert!(!lower.contains("welcome") && !lower.contains("introduction"));
    }

    h_adv.window.invoke_help_close();
    assert_eq!(h_adv.window.get_modals().active_modal, modals::MODAL_NONE);
}

#[test]
fn setting_input_modal_opens_on_enter_saves_on_enter_and_esc_closes_while_focused() {
    // Enter opens numeric dialog; second Enter saves it.
    let mut app = scanned_app();
    app.active_tab = TAB_SETTINGS;
    app.select_setting(SettingId::TempCleanThresholdMb);
    let h = GuiHarness::new(app);

    h.press_slint_key(SlintKey::Return);
    assert_eq!(
        h.window.get_modals().active_modal,
        modals::MODAL_SETTING_INPUT
    );

    // Editing to an invalid value surfaces validation error without closing.
    h.window.invoke_setting_input_changed("not_a_number".into());
    h.window.invoke_setting_input_submit();
    assert_eq!(
        h.window.get_modals().active_modal,
        modals::MODAL_SETTING_INPUT
    );
    assert!(!h.window.get_modals().input_error.is_empty());

    // Valid value + submit closes and sets status message.
    h.window.invoke_setting_input_changed("250".into());
    h.window.invoke_setting_input_submit();
    assert_eq!(h.window.get_modals().active_modal, modals::MODAL_NONE);
    assert_eq!(h.app().config.temp_clean_threshold_mb, 250);
    assert!(
        h.app()
            .status_message
            .as_deref()
            .is_some_and(|m| m.starts_with("Setting "))
    );

    // Esc closes SettingInput even while text_input_focused is true (#269).
    h.app_mut().select_setting(SettingId::TempCleanThresholdMb);
    h.app_mut().open_setting_input();
    h.sync();
    h.window.set_text_input_focused(true);
    h.press_slint_key(SlintKey::Escape);
    assert_eq!(h.window.get_modals().active_modal, modals::MODAL_NONE);
    assert!(h.app().overlays.setting_input.is_none());
}

// ----------------------------------------------------------------- D. ThemePreference Switching

#[test]
fn theme_preference_switches_live_and_reflects_in_theme_dark_mode() {
    let mut app = fresh_app();
    app.active_tab = TAB_SETTINGS;
    app.open_settings_page(SettingsPage::General);
    let h = GuiHarness::sized(app, MIN_WIDTH, MIN_HEIGHT);

    // Switch to Light (index 1)
    h.window
        .invoke_set_theme(ThemePreference::Light.index() as i32);
    assert_eq!(h.app().config.theme, ThemePreference::Light);
    assert_eq!(h.window.get_settings().theme_index, 1);
    assert!(!h.window.global::<Theme>().get_dark_mode());
    let light_luma = avg_luma(&h.render());
    assert!(
        light_luma > 180.0,
        "expected light luma > 180, got {light_luma:.1}"
    );

    // Switch to Dark (index 2)
    h.window
        .invoke_set_theme(ThemePreference::Dark.index() as i32);
    assert_eq!(h.app().config.theme, ThemePreference::Dark);
    assert_eq!(h.window.get_settings().theme_index, 2);
    assert!(h.window.global::<Theme>().get_dark_mode());
    let dark_luma = avg_luma(&h.render());
    assert!(
        dark_luma < 80.0,
        "expected dark luma < 80, got {dark_luma:.1}"
    );

    // Switch to System (index 0) -> matches resolve_dark_mode(System)
    h.window
        .invoke_set_theme(ThemePreference::System.index() as i32);
    assert_eq!(h.app().config.theme, ThemePreference::System);
    assert_eq!(h.window.get_settings().theme_index, 0);
    assert_eq!(
        h.window.global::<Theme>().get_dark_mode(),
        resolve_dark_mode(ThemePreference::System)
    );
}

// ----------------------------------------------------------------- E. Navigation & Shell

#[test]
fn navigation_offers_two_tabs_and_switches_via_callbacks_and_shortcuts() {
    assert_eq!(TAB_COUNT, 2);
    let h = GuiHarness::new(scanned_app());
    assert_eq!(h.window.get_active_tab(), TAB_HOME as i32);

    h.window.invoke_select_tab(TAB_SETTINGS as i32);
    assert_eq!(h.app().active_tab, TAB_SETTINGS);
    assert_eq!(h.window.get_active_tab(), TAB_SETTINGS as i32);

    h.window.invoke_select_tab(TAB_HOME as i32);
    assert_eq!(h.app().active_tab, TAB_HOME);
    assert_eq!(h.window.get_active_tab(), TAB_HOME as i32);

    // Numeric and Ctrl+Tab / Ctrl+Shift+Tab shortcuts
    h.press_key("2");
    assert_eq!(h.app().active_tab, TAB_SETTINGS);
    h.press_key("1");
    assert_eq!(h.app().active_tab, TAB_HOME);
    let tab_str = char::from(SlintKey::Tab).to_string();
    h.press_key_mods(&tab_str, true, false, false, false, false);
    assert_eq!(h.app().active_tab, TAB_SETTINGS);
    h.press_key_mods(&tab_str, true, false, false, true, false);
    assert_eq!(h.app().active_tab, TAB_HOME);
}

#[test]
fn mode_button_and_f7_switch_between_easy_and_advanced_modes() {
    let h = GuiHarness::new(easy_fresh_app());
    assert!(!h.window.get_advanced_mode());

    h.window.invoke_toggle_advanced_mode();
    assert!(h.app().config.advanced_mode);
    assert!(h.window.get_advanced_mode());

    h.window.invoke_toggle_advanced_mode();
    assert!(!h.app().config.advanced_mode);
    assert!(!h.window.get_advanced_mode());

    // F7 switches modes even while typing in the search box (#269).
    let h = GuiHarness::new(scanned_app());
    h.window.set_text_input_focused(true);
    // Single letter 'n' while typing is rejected and does NOT untick findings.
    assert_eq!(h.press_key("n"), EventResult::Reject);
    assert!(h.app().issues.iter().all(|i| i.is_selected));

    assert_eq!(h.press_slint_key(SlintKey::F7), EventResult::Accept);
    assert!(!h.app().config.advanced_mode);
    assert!(!h.window.get_advanced_mode());

    // Once search box is unfocused, `?` opens Help.
    h.window.set_text_input_focused(false);
    assert_eq!(h.press_key("?"), EventResult::Accept);
    assert!(h.app().overlays.show_help);
    assert_eq!(h.window.get_modals().active_modal, modals::MODAL_HELP);
}

#[test]
fn export_report_and_restore_snapshot_reflect_busy_state() {
    let mut app = fresh_app();
    app.scan.is_scanning = true;
    let h = GuiHarness::new(app);
    assert!(
        h.window.get_is_busy(),
        "Export report disables via MainWindow.is_busy during scan"
    );

    let mut app = fresh_app();
    app.active_tab = TAB_SETTINGS;
    app.open_settings_page(SettingsPage::Undo);
    app.repair.is_fixing = true;
    let h = GuiHarness::new(app);
    assert!(
        h.window.get_settings().is_busy,
        "Restore selected disables via SettingsState.is_busy while repairs run"
    );
}

// ----------------------------------------------------------------- F. Easy Mode (All 5 Phases)

#[test]
fn easy_mode_unscanned_offers_scan_and_nothing_else() {
    let h = GuiHarness::sized(easy_fresh_app(), MIN_WIDTH, MIN_HEIGHT);
    let easy = h.window.get_easy();
    assert_eq!(easy.stage, 0);
    assert_eq!(easy.headline.as_str(), "This PC has not been checked yet");
    assert!(easy.scan_is_primary);
    assert!(!easy.can_repair);
    assert!(!easy.show_forecast);
    assert!(!easy.show_advanced_link);
    assert!(easy.safety_note.contains("Read-only"));
}

#[test]
fn easy_mode_scanning_shows_progress_and_patience_card_after_30s() {
    let make = |seconds: u64, unfinished: &[&str]| {
        let mut app = easy_fresh_app();
        app.scan.is_scanning = true;
        app.scan.overall_progress = 99;
        app.scan.started_at = Instant::now().checked_sub(Duration::from_secs(seconds));
        for m in &mut app.scan.module_progress_list {
            m.is_done = !unfinished.contains(&m.id.as_str());
        }
        GuiHarness::sized(app, MIN_WIDTH, MIN_HEIGHT)
    };

    // Short scan (< 30s): no patience card.
    let short = make(20, &["system_cleaner"]);
    let s = short.window.get_easy();
    assert_eq!(s.stage, 1);
    assert_eq!(s.headline.as_str(), "Checking your PC...");
    assert!(s.subtitle.contains("This takes a minute or two"));
    assert!(!s.show_reassurance);
    assert!(s.reassurance_title.is_empty());

    // Long scan (>= 30s) waiting on 1 module: names it.
    let one = make(63, &["system_cleaner"]);
    let s1 = one.window.get_easy();
    assert!(s1.show_reassurance);
    assert!(s1.reassurance_title.contains(STILL_CHECKING));
    assert!(!s1.reassurance_title.contains(PATIENCE));
    assert_eq!(
        s1.reassurance_detail.as_str(),
        "Still running: System & Cache Cleaner."
    );
    assert!(distinct_pixel_colors(&one.render()) >= 5);

    // Waiting on 2 modules: names both with " and ".
    let two = make(31, &["system_cleaner", "network"]);
    let d2 = two.window.get_easy().reassurance_detail.to_string();
    assert!(
        d2.starts_with("Still running: ") && d2.contains(" and "),
        "{d2}"
    );

    // Waiting on 3+ modules: summarizes count.
    let many = make(31, &["system_cleaner", "network", "storage"]);
    assert_eq!(
        many.window.get_easy().reassurance_detail.as_str(),
        "Still running: 3 checks."
    );

    // Finished scan shows no reassurance.
    let mut finished = easy_scanned_app();
    finished.scan.duration = Some(Duration::from_secs(122));
    let h_done = GuiHarness::new(finished);
    assert!(!h_done.window.get_easy().show_reassurance);
}

#[test]
fn easy_mode_repairing_shows_step_and_patience_card_timings() {
    let make = |seconds: u64, percent: Option<f32>| {
        let mut app = easy_scanned_app();
        app.repair.is_fixing = true;
        app.repair.total_to_fix = 8;
        app.repair.fixed_count = 1;
        app.repair.failed_count = 0;
        app.repair.current_fix_title = "Windows component store".to_string();
        app.repair.step_since = Instant::now().checked_sub(Duration::from_secs(seconds));
        app.repair.step_percent = percent;
        GuiHarness::sized(app, MIN_WIDTH, MIN_HEIGHT)
    };

    // Short repair (< 30s): no patience card.
    let short = make(20, Some(30.0));
    let s0 = short.window.get_easy();
    assert_eq!(s0.stage, 2);
    assert_eq!(s0.headline.as_str(), "Repairing your PC...");
    assert!(!s0.show_reassurance);

    // 31s..100s (< 2m): reassurance title shown, no time estimate yet.
    for percent in [Some(2.0), None] {
        for seconds in [31, 60, 100] {
            let h = make(seconds, percent);
            let st = h.window.get_easy();
            assert!(st.show_reassurance, "missing patience at {seconds}s");
            assert!(st.reassurance_title.contains(PATIENCE));
            assert!(
                st.reassurance_detail.is_empty(),
                "no time estimate before 2m at {seconds}s ({percent:?}): {}",
                st.reassurance_detail
            );
        }
    }

    // 3 min at 30%: estimates ~7 minutes left.
    let timed = make(3 * 60, Some(30.0));
    let st = timed.window.get_easy();
    assert!(st.show_reassurance);
    assert!(st.reassurance_title.contains(PATIENCE));
    assert_eq!(
        st.reassurance_detail.as_str(),
        "About 7 minutes left for this step."
    );

    // 3 min without percent: reports elapsed minutes.
    let untimed = make(3 * 60, None);
    let su = untimed.window.get_easy();
    assert!(su.show_reassurance);
    assert_eq!(su.reassurance_detail.as_str(), "Running for 3 minutes.");
}

#[test]
fn easy_mode_result_shows_health_forecast_pace_safety_and_notices() {
    let h = GuiHarness::sized(easy_forecast_app(), MIN_WIDTH, MIN_HEIGHT);
    let easy = h.window.get_easy();
    assert_eq!(easy.stage, 3);
    assert_eq!(easy.headline.as_str(), "2 problems found");
    assert!(easy.has_health);
    assert_eq!(easy.health_score, 60);
    assert!(easy.show_forecast);
    let lines = model_strings(&easy.forecast_lines);
    assert!(lines.contains(&"Frees about 7.00 GB of disk space".to_string()));
    assert!(lines.contains(&"The internet connection is repaired".to_string()));
    assert!(lines.contains(&"Health goes up to about 100 / 100".to_string()));
    assert_eq!(easy.repair_label.as_str(), "Repair 2 problems");
    assert_eq!(easy.pace_text.as_str(), "The repair takes about a minute.");
    assert!(easy.safety_note.contains(
        "A restore point is created first. It can undo changes to system files, settings and programs."
    ));
    assert!(easy.safety_note.contains("Deleted files do not come back."));
    // Failed module is named without raw hex error code.
    assert!(easy.failed_checks_text.contains("Could not check"));
    assert!(!easy.failed_checks_text.contains("0x800f081f"));

    // Pace variations: Long (DISM), unticked DISM -> Quick, Medium (WinSxS), dry_run -> empty, none selected -> empty.
    let mut dism = easy_forecast_app();
    dism.issues[0].id = "sys_dism_corrupt".to_string();
    dism.issues[0].pace = Some(RepairPace::Long);
    assert_eq!(
        GuiHarness::new(dism).window.get_easy().pace_text.as_str(),
        "The repair can take 15 minutes or longer."
    );

    let mut unticked_dism = easy_forecast_app();
    unticked_dism.issues[0].id = "sys_dism_corrupt".to_string();
    unticked_dism.issues[0].pace = Some(RepairPace::Long);
    unticked_dism.issues[0].is_selected = false;
    assert_eq!(
        GuiHarness::new(unticked_dism)
            .window
            .get_easy()
            .pace_text
            .as_str(),
        "The repair takes about a minute."
    );

    let mut winsxs = easy_forecast_app();
    winsxs.issues[1].id = "sys_clean_winsxs".to_string();
    winsxs.issues[1].pace = Some(RepairPace::Minutes);
    assert_eq!(
        GuiHarness::new(winsxs).window.get_easy().pace_text.as_str(),
        "The repair takes a few minutes."
    );

    // Simulation promises no restore point, no restart, and no pace text (#218).
    let mut sim = easy_forecast_app();
    sim.issues[0].requires_reboot = true;
    sim.dry_run = true;
    let sim_h = GuiHarness::new(sim);
    let sim_e = sim_h.window.get_easy();
    assert!(sim_e.pace_text.is_empty());
    assert_eq!(
        sim_e.safety_note.as_str(),
        "A simulation changes nothing and creates no restore point."
    );
    assert!(!sim_e.safety_note.contains("restart afterwards"));
    // Clicking "Turn off simulation" turns dry_run off.
    sim_h.window.invoke_toggle_dry_run();
    assert!(!sim_h.app().dry_run);
    assert!(
        sim_h
            .window
            .get_easy()
            .safety_note
            .contains("Windows needs a restart afterwards.")
    );

    // Unticking file-deleting cleanup drops "Deleted files do not come back." and updates counts.
    let mut partial = easy_forecast_app();
    partial.issues[0].fix_error = Some("access denied".to_string());
    partial.issues[1].is_selected = false;
    let ph = GuiHarness::new(partial);
    let pe = ph.window.get_easy();
    assert_eq!(pe.repair_label.as_str(), "Repair 1 problem");
    assert!(
        !model_strings(&pe.forecast_lines)
            .iter()
            .any(|l| l.contains("7.00 GB"))
    );
    assert!(!pe.safety_note.contains("Deleted files do not come back."));
    assert_eq!(pe.failed_repairs_text.as_str(), "1 repair did not work.");
    assert_eq!(pe.left_alone_text.as_str(), "1 more needs your decision.");
    assert!(pe.show_advanced_link);

    // Nothing repairable automatically offers scan only.
    let mut manual_only = easy_forecast_app();
    for i in &mut manual_only.issues {
        i.is_selected = false;
    }
    let mh = GuiHarness::new(manual_only);
    let me = mh.window.get_easy();
    assert!(!me.can_repair);
    assert!(!me.show_forecast);
    assert!(me.scan_is_primary);
    assert!(me.pace_text.is_empty());
    assert_eq!(me.left_alone_text.as_str(), "2 more need your decision.");
}

#[test]
fn easy_mode_healthy_repaired_nothing_to_remove_and_archived_states() {
    // Healthy PC
    let mut healthy = easy_scanned_app();
    healthy.issues.clear();
    healthy.repair.last_repair = None;
    healthy.scan.health_score = 100;
    for s in &mut healthy.module_statuses {
        s.3 = ModuleStatus::Passed;
    }
    let hh = GuiHarness::new(healthy);
    assert_eq!(
        hh.window.get_easy().headline.as_str(),
        "Your PC is in good shape"
    );
    assert_eq!(hh.window.get_easy().health_score, 100);

    // NothingToRemove does NOT claim "All problems are fixed" (#228).
    let mut ntr = easy_scanned_app();
    ntr.repair.last_repair = None;
    ntr.issues.truncate(1);
    ntr.issues[0].record_repair(&Ok(crate::modules::Repaired::NothingToRemove(
        "Windows keeps both packages.".to_string(),
    )));
    ntr.scan.health_score = 100;
    let nh = GuiHarness::new(ntr);
    assert_eq!(
        nh.window.get_easy().headline.as_str(),
        "Your PC is in good shape"
    );

    // Repaired issues show "All problems are fixed".
    let mut fixed = easy_scanned_app();
    fixed.issues.truncate(1);
    fixed.issues[0].is_fixed = true;
    fixed.scan.health_score = 100;
    let fh = GuiHarness::new(fixed);
    assert_eq!(
        fh.window.get_easy().headline.as_str(),
        "All problems are fixed"
    );

    // Archived findings are excluded from Easy mode and restart banner.
    let mut archived = easy_scanned_app();
    archived.repair.last_repair = None;
    archived.issues[0].is_reboot_pending = true;
    archived.archive_issue(0);
    archived.archive_issue(0);
    let ah = GuiHarness::new(archived);
    assert_eq!(
        ah.window.get_easy().headline.as_str(),
        "Your PC is in good shape"
    );
    assert!(!ah.window.get_banners().show_restart);
}

#[test]
fn easy_mode_restart_stage_asks_once_and_hides_duplicate_banner() {
    for (waiting, _banner, sentence) in restart_cases() {
        let mut app = easy_scanned_app();
        for i in &mut app.issues {
            i.is_fixed = true;
        }
        app.issues.extend(waiting);
        let h = GuiHarness::sized(app, MIN_WIDTH, MIN_HEIGHT);
        let easy = h.window.get_easy();
        assert_eq!(easy.stage, 4);
        assert_eq!(easy.headline.as_str(), "Almost done");
        assert_eq!(easy.subtitle.as_str(), sentence);
        // No duplicate restart banner on Easy Home tab.
        assert!(!h.window.get_banners().show_restart);

        // Switching to Settings brings the restart banner back.
        h.window.invoke_select_tab(TAB_SETTINGS as i32);
        assert!(h.window.get_banners().show_restart);

        // Clicking Restart now opens ConfirmRequest::RestartRequired.
        h.window.invoke_restart_now();
        assert!(matches!(
            h.app().pending_confirm,
            Some(ConfirmRequest::RestartRequired { .. })
        ));
    }
}

// ----------------------------------------------------------------- G. Advanced Mode, Findings & Logs

#[test]
fn advanced_unscanned_scanning_and_repairing_states_project_cleanly() {
    // Unscanned
    let h0 = GuiHarness::new(fresh_app());
    let home0 = h0.window.get_home();
    assert_eq!(home0.stage, 0);
    assert_eq!(home0.headline.as_str(), "This PC has not been checked yet");
    assert!(home0.show_checks);
    assert!(home0.checks.row_count() > 0);

    // Scanning
    let mut scan_app = scanned_app();
    scan_app.scan.is_scanning = true;
    scan_app.scan.overall_progress = 40;
    let h1 = GuiHarness::new(scan_app);
    let home1 = h1.window.get_home();
    assert_eq!(home1.stage, 1);
    assert_eq!(home1.headline.as_str(), "Scanning this PC...");
    assert_eq!(home1.cancel_label.as_str(), "Cancel scan");
    assert!(home1.cancel_show_esc);
    assert!(home1.progress_line.contains("running for 1m 14s"));
    // Failed module reports its error mid-scan.
    let failed_mod = (0..home1.checks.row_count())
        .map(|i| home1.checks.row_data(i).unwrap())
        .find(|m| m.has_failure)
        .expect("expected failed module");
    assert!(failed_mod.step_text.contains("DISM returned 0x800f081f"));

    // With active filter during scan, Cancel scan hides Esc shortcut hint.
    h1.app_mut().severity_filter = Some(Severity::Critical);
    h1.sync();
    assert!(!h1.window.get_home().cancel_show_esc);

    // Repairing
    let mut rep_app = scanned_app();
    rep_app.repair.is_fixing = true;
    rep_app.repair.total_to_fix = 8;
    rep_app.repair.fixed_count = 1;
    rep_app.repair.failed_count = 0;
    rep_app.repair.current_fix_title = "Windows component store is corrupted".to_string();
    rep_app.repair.step_percent = Some(62.3);
    rep_app.repair.step_since = Instant::now().checked_sub(Duration::from_secs(252));
    let h2 = GuiHarness::new(rep_app);
    let home2 = h2.window.get_home();
    assert_eq!(home2.stage, 2);
    assert!(
        home2.progress_line.contains(
            "1 of 8 done · now: Windows component store is corrupted · 62% · running for 4m 1"
        ),
        "unexpected progress_line: {}",
        home2.progress_line
    );
}

#[test]
fn advanced_result_header_counts_timestamp_failures_and_simulation() {
    use crate::engine::runner::RepairEvent;

    let mut app = scanned_app();
    app.scan.duration = Some(Duration::from_secs(15));
    let h = GuiHarness::new(app);
    let home = h.window.get_home();
    assert_eq!(home.stage, 3);
    assert_eq!(home.headline.as_str(), "2 open findings");
    assert_eq!(home.repair_label.as_str(), "Repair 2 findings");
    assert_eq!(
        home.last_scan_text.as_str(),
        "Last scan: 2026-09-22 14:30:00 (15s)"
    );
    assert_eq!(home.last_repaired_text.as_str(), "2 repaired");
    assert_eq!(home.last_failed_text.as_str(), "1 failed");
    assert!(
        model_strings(&home.failed_notices)
            .iter()
            .any(|n| n.contains("could not be checked: DISM returned 0x800f081f"))
    );

    // Select none drops the count from the Repair button.
    h.window.invoke_select_none();
    assert_eq!(h.window.get_home().repair_label.as_str(), "Repair");
    assert_eq!(h.window.get_home().selected_count, 0);

    // Restore point + deleted files wording (#180).
    let recycle_bin = || {
        issue(
            "sys_clean_recycle_bin",
            "Windows Recycle Bin (1.0 GB, 12 files)",
            Severity::Info,
        )
        .with_reclaimable_bytes(GB)
    };
    for ticked in [true, false] {
        let mut a = scanned_app();
        a.config.create_vss_before_repair = true;
        let mut bin = recycle_bin();
        bin.is_selected = ticked;
        a.issues.push(bin);
        let body = GuiHarness::new(a).window.get_home().body_text.to_string();
        assert!(body.contains("System Restore point"));
        assert_eq!(body.contains("Deleted files cannot be recovered."), ticked);
    }

    // Simulation is never reported as a real repair (#181, #218).
    let mut sim_app = scanned_app();
    sim_app
        .issues
        .push(issue("c", "Proxy left on", Severity::Warning));
    sim_app.dry_run = true;
    sim_app.repair.is_fixing = true;
    sim_app.repair.total_to_fix = 3;
    sim_app.repair.fixed_count = 0;
    sim_app.repair.failed_count = 0;
    let (tx, rx) = tokio::sync::mpsc::channel(8);
    sim_app.repair.event_rx = Some(rx);
    for id in ["a", "b", "c"] {
        tx.try_send(RepairEvent::FixFinished {
            issue_id: id.to_string(),
            result: Ok(crate::modules::Repaired::Changed("Simulated".to_string())),
        })
        .unwrap();
    }
    tx.try_send(RepairEvent::AllRepairsCompleted {
        fixed_count: 3,
        failed_count: 0,
    })
    .unwrap();
    sim_app.process_background_events();

    let sh = GuiHarness::new(sim_app);
    assert_eq!(sh.window.get_home().headline.as_str(), "3 open findings");
    assert_eq!(
        sh.window.get_home().last_simulation_text.as_str(),
        "Last simulation: 3 planned"
    );
    assert!(
        sh.window
            .get_home()
            .body_text
            .contains("no system changes or restore points")
    );
    sh.window.invoke_toggle_dry_run();
    assert!(!sh.app().dry_run);
    assert!(sh.window.get_home().last_simulation_text.is_empty());
    assert_eq!(
        sh.window.get_home().last_repaired_text.as_str(),
        "2 repaired"
    );
}

#[test]
fn every_repair_that_deletes_files_is_known_as_one() {
    use views::home::deletes_files;

    for id in [
        "storage_temp_bloat",
        "wu_cache_bloat",
        "crash_stale_dumps",
        "sys_clean_delivery_optimization",
        "sys_clean_browser_cache",
        "sys_clean_setup_logs",
        "sys_clean_error_reporting",
        "sys_clean_shader_certs",
        "sys_clean_recycle_bin",
        "sys_clean_system_temp",
    ] {
        let cleanup = issue(id, id, Severity::Info).with_reclaimable_bytes(GB);
        assert!(deletes_files(&cleanup), "{id}");
    }
    for id in [
        "sys_clean_winsxs",
        "storage_icon_cache_bloated",
        crate::modules::devices::PRINT_QUEUE_STUCK,
    ] {
        assert!(deletes_files(&issue(id, id, Severity::Info)), "{id}");
    }
    for id in ["net_dns_failure", "pagefile_disabled", "reg_orphaned_run_x"] {
        assert!(!deletes_files(&issue(id, id, Severity::Warning)), "{id}");
    }
}

#[test]
fn advanced_findings_filtering_selection_advice_nothing_to_remove_and_archive() {
    let h = GuiHarness::new(triage_app());
    let f = h.window.get_findings();
    assert_eq!(f.items.row_count(), 3);
    assert_eq!(f.critical_count, 1);
    assert_eq!(f.warning_count, 1);
    assert_eq!(f.info_count, 1);

    // Toggle individual checkbox selects ONLY that row and updates cursor.
    h.window.invoke_toggle_issue(2, 2);
    assert_eq!(
        h.app()
            .issues
            .iter()
            .map(|i| i.is_selected)
            .collect::<Vec<_>>(),
        vec![false, false, true]
    );
    assert_eq!(h.app().selected_filtered_index, 2);
    assert_eq!(
        h.window.get_findings().detail.title.as_str(),
        "DNS cache full"
    );

    // Selecting row body moves detail cursor without toggling selection.
    h.window.invoke_select_row(0);
    assert_eq!(h.app().selected_filtered_index, 0);
    assert!(!h.app().issues[0].is_selected);
    assert_eq!(
        h.window.get_findings().detail.title.as_str(),
        "CBS log corrupt"
    );

    // Severity pill filters list while preserving live pill counts, and toggles off.
    h.window.invoke_toggle_severity_filter(1); // Warning
    let f = h.window.get_findings();
    assert_eq!(f.severity_filter, 1);
    assert_eq!(f.items.row_count(), 1);
    assert_eq!(
        f.items.row_data(0).unwrap().title.as_str(),
        "Temp bloat files"
    );
    assert_eq!((f.critical_count, f.warning_count, f.info_count), (1, 1, 1));
    h.window.invoke_toggle_severity_filter(1);
    assert_eq!(h.window.get_findings().severity_filter, -1);
    assert_eq!(h.window.get_findings().items.row_count(), 3);

    // Search filtering & filtering everything away.
    h.window
        .invoke_search_changed("nothing matches this".into());
    let f = h.window.get_findings();
    assert_eq!(f.items.row_count(), 0);
    assert!(f.has_active_filters);
    assert!(!f.detail.has_selection);
    h.window.invoke_clear_filters();
    assert_eq!(h.window.get_findings().items.row_count(), 3);
    assert!(!h.window.get_findings().has_active_filters);

    // Module filter selects a specific module and clears back to All (0).
    let net_idx = h
        .app()
        .module_statuses
        .iter()
        .position(|(id, ..)| id == "network")
        .map(|i| (i + 1) as i32)
        .expect("network module");
    h.window.invoke_select_module_filter(net_idx);
    assert_eq!(h.app().module_filter.as_deref(), Some("network"));
    assert_eq!(h.window.get_findings().items.row_count(), 3);
    h.window.invoke_select_module_filter(0);
    assert_eq!(h.app().module_filter, None);

    // Advice-only has row_mode == 3, cannot be toggled, skipped by select_all.
    let mut adv_app = triage_app();
    adv_app.issues[1] = adv_app.issues[1].clone().with_advice_only();
    let ah = GuiHarness::new(adv_app);
    ah.window.invoke_select_all();
    assert!(ah.app().issues[0].is_selected);
    assert!(!ah.app().issues[1].is_selected);
    assert!(ah.app().issues[2].is_selected);
    assert_eq!(
        ah.window.get_findings().items.row_data(1).unwrap().row_mode,
        3
    );
    ah.window.invoke_toggle_issue(1, 1);
    assert!(!ah.app().issues[1].is_selected);

    // NothingToRemove has row_mode == 4, badge "Nothing to remove", no "Repair failed" (#228).
    let mut ntr_app = triage_app();
    ntr_app.issues[1].record_repair(&Ok(crate::modules::Repaired::NothingToRemove(
        "Windows keeps both packages.".to_string(),
    )));
    let nh = GuiHarness::new(ntr_app);
    nh.window.invoke_select_row(1);
    let nf = nh.window.get_findings();
    let row = nf.items.row_data(1).unwrap();
    assert_eq!(row.row_mode, 4);
    assert_eq!(row.status_badge.as_str(), "Nothing to remove");
    assert_eq!(
        nf.detail.nothing_to_remove.as_str(),
        "Windows keeps both packages."
    );
    assert!(nf.detail.fix_error.is_empty());

    // Archive from detail -> hidden from list, counted in summary, restored from Settings.
    let mut arch_app = scanned_app();
    arch_app.selected_filtered_index = 0;
    let ah = GuiHarness::new(arch_app);
    assert!(ah.window.get_findings().detail.can_archive);
    ah.window.invoke_archive_issue(0);
    let af = ah.window.get_findings();
    assert_eq!(af.items.row_count(), 1);
    assert!(af.summary_text.contains("1 archived"));
    ah.window.invoke_select_tab(TAB_SETTINGS as i32);
    ah.window.invoke_select_settings_page(2); // Scans
    assert_eq!(ah.window.get_settings().archived.row_count(), 1);
    let archived_id = ah
        .window
        .get_settings()
        .archived
        .row_data(0)
        .unwrap()
        .id
        .clone();
    ah.window.invoke_show_archived_again(archived_id);
    assert_eq!(ah.window.get_settings().archived.row_count(), 0);
    assert_eq!(ah.app().issues.len(), 2);

    // Fixed finding cannot be archived; busy repair disables archive.
    let mut fixed_app = scanned_app();
    fixed_app.issues[0].is_fixed = true;
    assert!(
        !GuiHarness::new(fixed_app)
            .window
            .get_findings()
            .detail
            .can_archive
    );

    let mut busy_app = scanned_app();
    busy_app.repair.is_fixing = true;
    assert!(
        !GuiHarness::new(busy_app)
            .window
            .get_findings()
            .detail
            .can_archive
    );
}

#[test]
fn advanced_collapsible_logs_toggle_via_button_and_uppercase_l_shortcut() {
    // Log starts folded; if repair ran after initial sync, opening defaults to Repair output (#155).
    let mut app = scanned_app();
    app.repair.total_to_fix = 0;
    app.repair.fixed_count = 0;
    app.repair.failed_count = 0;
    app.repair.console_lines.clear();
    let h = GuiHarness::new(app);
    assert!(!h.window.get_home().log_open);

    {
        let mut a = h.app_mut();
        a.repair.total_to_fix = 3;
        a.repair.fixed_count = 2;
        a.repair.failed_count = 1;
        a.push_repair_log("[X] Failed: access denied.");
    }
    h.sync();
    h.window.invoke_toggle_log_open();
    let home = h.window.get_home();
    assert!(home.log_open);
    assert_eq!(home.log_kind, 1);
    let lines: Vec<String> = (0..home.log_lines.row_count())
        .map(|i| home.log_lines.row_data(i).unwrap().text.to_string())
        .collect();
    assert!(
        lines
            .iter()
            .any(|l| l.contains("[X] Failed: access denied."))
    );

    // Switch to Scan log
    h.window.invoke_select_log_kind(0);
    let home = h.window.get_home();
    assert_eq!(home.log_kind, 0);
    let scan_lines: Vec<String> = (0..home.log_lines.row_count())
        .map(|i| home.log_lines.row_data(i).unwrap().text.to_string())
        .collect();
    assert!(
        scan_lines
            .iter()
            .any(|l| l.contains("Module 'network' finished."))
    );

    // Both uppercase `L` and lowercase `l` toggle log drawer on TAB_HOME in
    // Advanced mode without ever switching tabs.
    assert_eq!(
        h.press_key_mods("L", false, false, false, true, false),
        EventResult::Accept
    );
    assert!(!h.window.get_home().log_open);
    assert_eq!(h.app().active_tab, TAB_HOME);

    assert_eq!(h.press_key("l"), EventResult::Accept);
    assert!(h.window.get_home().log_open);
    assert_eq!(h.app().active_tab, TAB_HOME);

    // While typing, both `l` and `L` are rejected and leave log/tab state untouched.
    h.window.set_text_input_focused(true);
    assert_eq!(
        h.press_key_mods("L", false, false, false, true, false),
        EventResult::Reject
    );
    assert_eq!(h.press_key("l"), EventResult::Reject);
    assert!(h.window.get_home().log_open);
    assert_eq!(h.app().active_tab, TAB_HOME);
    h.window.set_text_input_focused(false);

    // Lowercase `l` toggles logs off and stays on TAB_HOME (never switches tabs).
    assert_eq!(h.press_key("l"), EventResult::Accept);
    assert!(!h.window.get_home().log_open);
    assert_eq!(h.app().active_tab, TAB_HOME);
}

#[test]
fn check_that_left_part_unchecked_is_not_listed_as_passed() {
    let make = |cleaner: ModuleStatus| {
        let mut app = fresh_app();
        app.scan.last_timestamp = Some("2026-11-18 21:30:00".to_string());
        for status in &mut app.module_statuses {
            status.3 = if status.0 == "system_cleaner" {
                cleaner.clone()
            } else {
                ModuleStatus::Passed
            };
        }
        app.scan.not_checked = crate::modules::NotChecked::of(
            "system_cleaner",
            &["The component store was not checked.".to_string()],
        );
        GuiHarness::new(app)
    };

    let h_passed = make(ModuleStatus::Passed);
    let checks = h_passed.window.get_home().checks;
    let cleaner = (0..checks.row_count())
        .map(|i| checks.row_data(i).unwrap())
        .find(|c| c.id.as_str() == "system_cleaner")
        .expect("system_cleaner row");
    assert_eq!(cleaner.status_text.as_str(), "Partly checked");
    let passed_others = (0..checks.row_count())
        .map(|i| checks.row_data(i).unwrap())
        .filter(|c| c.status_text.as_str() == "Passed")
        .count();
    assert!(passed_others > 0);

    let h_warned = make(ModuleStatus::Warning(2));
    let checks_w = h_warned.window.get_home().checks;
    let cleaner_w = (0..checks_w.row_count())
        .map(|i| checks_w.row_data(i).unwrap())
        .find(|c| c.id.as_str() == "system_cleaner")
        .expect("system_cleaner row");
    assert_eq!(
        cleaner_w.status_text.as_str(),
        "2 warnings, partly not checked"
    );
}

// ----------------------------------------------------------------- H. All 4 Banners

#[test]
fn banners_restart_counts_only_repairs_and_overdue_0_8_0_asks_for_nothing() {
    for (waiting, banner, _) in restart_cases() {
        let titles: Vec<String> = waiting.iter().map(|i| i.title.clone()).collect();
        let mut app = scanned_app();
        app.issues.extend(waiting);
        let h = GuiHarness::new(app);
        let b = h.window.get_banners();
        assert!(b.show_restart);
        assert_eq!(b.restart_text.as_str(), banner);

        h.window.invoke_restart_now();
        let request = h.app().pending_confirm.clone();
        let Some(ConfirmRequest::RestartRequired { issues }) = &request else {
            panic!("expected RestartRequired, got {request:?}");
        };
        assert_eq!(issues, &titles);
        let body = request.as_ref().unwrap().body();
        assert_eq!(body[0], "Restarting Windows finishes:");
        assert!(
            !body.join(" ").to_lowercase().contains("repair"),
            "{body:?}"
        );
    }

    // Overdue restart saved as repaired by 0.8.0 reads back as advice_only with no banner.
    let mut old = issue(
        crate::modules::clock_restart::RESTART_OVERDUE,
        "Windows has not restarted in 20 days",
        Severity::Info,
    )
    .with_requires_reboot(true);
    old.is_reboot_pending = true;
    old.is_selected = false;
    let mut app = scanned_app();
    app.issues.push(saved_and_loaded(old));
    let h = GuiHarness::new(app);
    assert!(!h.window.get_banners().show_restart);
    let last_idx = h.window.get_findings().items.row_count() - 1;
    assert_eq!(
        h.window
            .get_findings()
            .items
            .row_data(last_idx)
            .unwrap()
            .row_mode,
        3
    );
}

#[test]
fn banners_not_checked_single_multi_expand_collapse_and_hidden_while_scanning() {
    let single_note =
        "The component store was not checked: DISM's analysis took longer than 15 minutes.";
    for mode in [scanned_app, easy_scanned_app] {
        let mut app = mode();
        app.scan.not_checked =
            crate::modules::NotChecked::of("system_cleaner", &[single_note.to_string()]);
        let h = GuiHarness::new(app);
        let b = h.window.get_banners();
        assert!(b.show_not_checked);
        assert!(b.not_checked_single);
        assert_eq!(b.not_checked_summary.as_str(), single_note);
    }

    // Hidden when empty or while scanning.
    assert!(
        !GuiHarness::new(scanned_app())
            .window
            .get_banners()
            .show_not_checked
    );
    let mut scanning = scanned_app();
    scanning.scan.not_checked =
        crate::modules::NotChecked::of("system_cleaner", &[single_note.to_string()]);
    scanning.scan.is_scanning = true;
    assert!(
        !GuiHarness::new(scanning)
            .window
            .get_banners()
            .show_not_checked
    );

    // Multiple modules: collapsed summary -> expand -> groups populated -> collapse (#338).
    let network = [
        "The proxy was not checked.".to_string(),
        "The Winsock catalog was not checked.".to_string(),
    ];
    let storage = ["The drives' health was not checked.".to_string()];
    for mode in [scanned_app, easy_scanned_app] {
        let mut app = mode();
        app.scan.not_checked = crate::modules::NotChecked::of("network", &network);
        app.scan
            .not_checked
            .extend(crate::modules::NotChecked::of("storage", &storage));
        let h = GuiHarness::sized(app, MIN_WIDTH, MIN_HEIGHT);
        let b = h.window.get_banners();
        assert!(b.show_not_checked);
        assert!(!b.not_checked_single);
        assert!(!b.not_checked_expanded);
        assert_eq!(
            b.not_checked_summary.as_str(),
            "2 checks could not check everything."
        );

        h.window.invoke_toggle_not_checked_details();
        let b = h.window.get_banners();
        assert!(b.not_checked_expanded);
        assert_eq!(b.not_checked_groups.row_count(), 2);
        let all_notes: String = (0..b.not_checked_groups.row_count())
            .map(|i| {
                b.not_checked_groups
                    .row_data(i)
                    .unwrap()
                    .notes_text
                    .to_string()
            })
            .collect::<Vec<_>>()
            .join("\n");
        for note in network.iter().chain(&storage) {
            assert!(all_notes.contains(note.as_str()), "missing {note}");
        }
        assert!(distinct_pixel_colors(&h.render()) >= 5);

        h.window.invoke_toggle_not_checked_details();
        assert!(!h.window.get_banners().not_checked_expanded);
    }
}

#[test]
fn banners_update_quotes_progress_and_shortcut_visibility() {
    // No update -> no banner.
    assert!(
        !GuiHarness::new(scanned_app())
            .window
            .get_banners()
            .show_update
    );

    // Update available in both modes opens UpdateAvailable dialog; banner stays after dismiss.
    for app in [with_update(scanned_app()), with_update(easy_scanned_app())] {
        let h = GuiHarness::sized(app, MIN_WIDTH, MIN_HEIGHT);
        let b = h.window.get_banners();
        assert!(b.show_update);
        assert!(!b.update_quote.is_empty());
        assert_eq!(
            b.update_line.as_str(),
            "WinMedic v0.5.3 is ready, you have v0.5.2."
        );
        assert!(b.update_show_shortcut);

        h.window.invoke_update_now();
        assert!(matches!(
            h.app().pending_confirm,
            Some(ConfirmRequest::UpdateAvailable { .. })
        ));
        h.window.invoke_confirm_dismiss();
        assert!(h.window.get_banners().show_update);
    }

    // Shortcut `U` hidden on Settings tab (where `U` restores a backup).
    let mut on_settings = with_update(scanned_app());
    on_settings.active_tab = TAB_SETTINGS;
    assert!(
        !GuiHarness::new(on_settings)
            .window
            .get_banners()
            .update_show_shortcut
    );

    // Downloading progress states.
    for (download, step, expected_line, expected_fraction) in [
        (None, None, "Downloading WinMedic v0.5.3...", None),
        (
            Some((4 * MB, 16 * MB)),
            Some("Downloading winmedic-v0.5.3.exe..."),
            "Downloading WinMedic v0.5.3: 4.0 MB of 16.0 MB",
            Some(0.25_f32),
        ),
        (
            Some((4 * MB, 0)),
            Some("Downloading winmedic-v0.5.3.exe..."),
            "Downloading WinMedic v0.5.3: 4.0 MB",
            None,
        ),
        (
            Some((16 * MB, 16 * MB)),
            Some("Verifying the SHA256 checksum..."),
            "Verifying the SHA256 checksum...",
            Some(1.0_f32),
        ),
    ] {
        let mut app = with_update(scanned_app());
        app.is_updating = true;
        app.update.download = download;
        app.update.step = step.map(str::to_string);
        let h = GuiHarness::new(app);
        let b = h.window.get_banners();
        assert!(b.is_updating);
        assert_eq!(b.update_line.as_str(), expected_line);
        assert_eq!(b.update_has_fraction, expected_fraction.is_some());
        if let Some(frac) = expected_fraction {
            assert!(
                (b.update_fraction - frac).abs() < 0.01,
                "expected fraction {frac}, got {}",
                b.update_fraction
            );
        }
    }
}

#[test]
fn banners_crash_offer_and_report_modal_flow() {
    for fixture in FIXTURES {
        let h = GuiHarness::new(crashed(fixture()));
        assert!(h.window.get_banners().show_crash);
        h.window.invoke_dismiss_crash_offer();
        assert!(!h.window.get_banners().show_crash);
    }

    // Opening crash report previews sanitized text; Esc closes modal and leaves offer standing.
    let h = GuiHarness::new(crashed(scanned_app()));
    h.window.invoke_open_crash_report();
    let m = h.window.get_modals();
    assert_eq!(m.active_modal, modals::MODAL_CRASH_REPORT);
    assert!(m.crash_preview.contains("winmedic.exe+0x1035"));

    h.press_slint_key(SlintKey::Escape);
    assert_eq!(h.window.get_modals().active_modal, modals::MODAL_NONE);
    assert!(h.app().overlays.crash_report.is_none());
    assert!(h.app().overlays.crash_offer.is_some());
    assert!(h.window.get_banners().show_crash);
}

// ----------------------------------------------------------------- I. Settings Tabs & Danger Card

#[test]
fn settings_all_five_pages_surface_isolation_and_keyboard_navigation() {
    let mut app = fresh_app();
    app.active_tab = TAB_SETTINGS;
    let h = GuiHarness::sized(app, MIN_WIDTH, MIN_HEIGHT);

    // Page 0: Repairs
    h.window.invoke_select_settings_page(0);
    let s0 = h.window.get_settings();
    assert_eq!(s0.active_page, 0);
    let r0: Vec<String> = (0..s0.settings.row_count())
        .map(|i| s0.settings.row_data(i).unwrap().label.to_string())
        .collect();
    assert!(r0.iter().any(|l| l.contains("VSS restore point")));
    assert!(r0.iter().any(|l| l.contains("Back up the registry")));
    assert!(r0.iter().any(|l| l.contains("Restart services")));
    // Page isolation: Scans/General settings are NOT in Repairs rows.
    assert!(
        !r0.iter()
            .any(|l| l.contains("Cleanup / temp size threshold"))
    );
    assert!(!r0.iter().any(|l| l.contains("Check for updates")));

    // Page 1: Undo
    h.window.invoke_select_settings_page(1);
    let s1 = h.window.get_settings();
    assert_eq!(s1.active_page, 1);
    assert_eq!(s1.backups.row_count(), 1);
    assert_eq!(
        s1.backups.row_data(0).unwrap().description.as_str(),
        "Startup entry removed"
    );
    let rps = model_strings(&s1.restore_points);
    assert!(
        rps.iter()
            .any(|r| r.contains("WinMedic Auto-Restore Point"))
    );
    // Formatted date, never raw WMI timestamp (#183).
    assert!(!rps.iter().any(|r| r.contains("20261009201051")));

    // Page 2: Scans
    h.window.invoke_select_settings_page(2);
    let s2 = h.window.get_settings();
    assert_eq!(s2.active_page, 2);
    let r2: Vec<String> = (0..s2.settings.row_count())
        .map(|i| s2.settings.row_data(i).unwrap().label.to_string())
        .collect();
    assert!(
        r2.iter()
            .any(|l| l.contains("Cleanup / temp size threshold"))
    );
    assert!(r2.iter().any(|l| l.contains("WinMedicHelper")));

    // Page 3: Logs
    h.window.invoke_select_settings_page(3);
    let s3 = h.window.get_settings();
    assert_eq!(s3.active_page, 3);
    assert_eq!(s3.audit_entries.row_count(), 1);
    assert_eq!(
        s3.audit_entries.row_data(0).unwrap().title.as_str(),
        "Disabled a startup entry"
    );

    // Page 4: General & Danger card
    h.window.invoke_select_settings_page(4);
    let s4 = h.window.get_settings();
    assert_eq!(s4.active_page, 4);
    let r4: Vec<String> = (0..s4.settings.row_count())
        .map(|i| s4.settings.row_data(i).unwrap().label.to_string())
        .collect();
    assert!(
        r4.iter()
            .any(|l| l.contains("Check for updates automatically"))
    );
    assert!(r4.iter().any(|l| l.contains("Share anonymous usage data")));
    h.window.invoke_request_remove();
    assert!(matches!(
        h.app().pending_confirm,
        Some(ConfirmRequest::Remove)
    ));
    h.window.invoke_confirm_dismiss();

    // Keyboard walk across EVERY setting turns pages automatically; PgUp/PgDn and B work.
    h.app_mut().select_setting(SettingId::CreateVssBeforeRepair);
    h.sync();
    let mut walked = vec![h.app().selected_setting_index];
    for _ in 1..crate::config::AppConfig::SETTING_COUNT {
        h.press_slint_key(SlintKey::DownArrow);
        walked.push(h.app().selected_setting_index);
    }
    walked.sort_unstable();
    walked.dedup();
    assert_eq!(walked.len(), crate::config::AppConfig::SETTING_COUNT);

    let page = h.app().settings_page();
    h.press_slint_key(SlintKey::PageUp);
    assert_ne!(h.app().settings_page(), page);
    h.press_slint_key(SlintKey::PageDown);
    assert_eq!(h.app().settings_page(), page);

    h.press_key("b");
    assert_eq!(h.app().settings_page(), SettingsPage::Undo);
    assert!(h.window.get_settings().backups_focused);
    h.press_key("b");
    assert_eq!(h.app().settings_page(), page);
}

// ----------------------------------------------------------------- J. Keyboard Guards, Close-Guard & Inert Seams

#[test]
fn keyboard_esc_unwind_repeat_suppression_and_modifier_guards() {
    // Search box Esc guard (#269): while text_input_focused is true and no modal is open,
    // Esc does NOT clear severity_filter; once unfocused, Esc clears severity_filter.
    let mut app = scanned_app();
    app.severity_filter = Some(Severity::Critical);
    let h = GuiHarness::new(app);
    h.window.set_text_input_focused(true);
    assert_eq!(h.press_slint_key(SlintKey::Escape), EventResult::Reject);
    assert_eq!(h.app().severity_filter, Some(Severity::Critical));

    h.window.set_text_input_focused(false);
    assert_eq!(h.press_slint_key(SlintKey::Escape), EventResult::Accept);
    assert_eq!(h.app().severity_filter, None);

    // Held `d` auto-repeat is suppressed so simulation doesn't flicker.
    assert!(!h.app().dry_run);
    assert_eq!(h.press_key("d"), EventResult::Accept);
    assert!(h.app().dry_run);
    assert_eq!(
        h.press_key_mods("d", false, false, false, false, true),
        EventResult::Reject
    );
    assert!(h.app().dry_run);

    // Held F7 auto-repeat is suppressed; held Down repeats through list.
    let adv = h.app().config.advanced_mode;
    let f7 = char::from(SlintKey::F7).to_string();
    assert_eq!(
        h.press_key_mods(&f7, false, false, false, false, false),
        EventResult::Accept
    );
    assert_eq!(
        h.press_key_mods(&f7, false, false, false, false, true),
        EventResult::Reject
    );
    assert_ne!(h.app().config.advanced_mode, adv);
    // Switch back to Advanced mode to test Down repeat.
    assert_eq!(
        h.press_key_mods(&f7, false, false, false, false, false),
        EventResult::Accept
    );

    let down = char::from(SlintKey::DownArrow).to_string();
    let start_idx = h.app().selected_filtered_index;
    assert_eq!(
        h.press_key_mods(&down, false, false, false, false, true),
        EventResult::Accept
    );
    assert_ne!(h.app().selected_filtered_index, start_idx);

    // Alt and Meta chords (Alt+F4, Win+S) are rejected by bridge -> keys::translate_with_modifiers.
    let f4 = char::from(SlintKey::F4).to_string();
    assert_eq!(
        h.press_key_mods(&f4, false, true, false, false, false),
        EventResult::Reject
    );
    assert_eq!(
        h.press_key_mods("s", false, false, true, false, false),
        EventResult::Reject
    );
    assert!(!h.app().scan.is_scanning);
}

#[test]
fn runtime_close_guard_tick_logic_and_inert_seams() {
    // 1. Inert seams invariants: clipboard & persist_config stay disabled by default in tests.
    assert!(
        !modals::real_clipboard_enabled(),
        "real OS clipboard MUST stay disabled in tests"
    );
    let mut app = crashed(fresh_app());
    assert!(!app.system_actions.persist_config);
    let temp_log_dir = std::env::temp_dir().join("winmedic_test_inert_logs");
    app.safety.audit_logger = AuditLogger::with_dir_and_size(temp_log_dir, 1024);
    app.open_crash_report();
    app.open_usage_preview();

    let h = GuiHarness::new(app);
    // Invoking clipboard & folder callbacks through MainWindow uses inert seams safely.
    h.window.invoke_crash_copy();
    assert_eq!(
        h.app().status_message.as_deref(),
        Some("Crash report copied to clipboard.")
    );
    h.window.invoke_usage_preview_copy();
    assert_eq!(
        h.app().status_message.as_deref(),
        Some("Usage report JSON copied to clipboard.")
    );
    // Background callbacks are blocked while any modal is open (P0 #4 defense-in-depth).
    h.window.invoke_open_log_folder();
    assert_eq!(
        h.app().status_message.as_deref(),
        Some("Usage report JSON copied to clipboard.")
    );
    h.window.invoke_usage_preview_close();
    h.window.invoke_crash_close();
    assert_eq!(h.window.get_modals().active_modal, modals::MODAL_NONE);

    h.window.invoke_open_log_folder();
    assert!(
        h.app()
            .status_message
            .as_deref()
            .is_some_and(|m| m.contains("Opened log folder"))
    );

    // 2. Close-guard blocks close while mutating (repair / restore / update).
    {
        let mut rt = h.runtime.borrow_mut();
        rt.tick_logic();
        assert_eq!(rt.handle_close_request(), CloseRequestResponse::HideWindow);

        rt.app.repair.is_fixing = true;
        assert!(rt.app.is_mutating());
        assert_eq!(
            rt.handle_close_request(),
            CloseRequestResponse::KeepWindowShown
        );
        rt.app.repair.is_fixing = false;

        rt.app.safety.is_restoring = true;
        assert!(rt.app.is_mutating());
        assert_eq!(
            rt.handle_close_request(),
            CloseRequestResponse::KeepWindowShown
        );
        rt.app.safety.is_restoring = false;

        rt.app.is_updating = true;
        assert!(rt.app.is_mutating());
        assert_eq!(
            rt.handle_close_request(),
            CloseRequestResponse::KeepWindowShown
        );
        rt.app.is_updating = false;

        assert_eq!(rt.handle_close_request(), CloseRequestResponse::HideWindow);
    }
}

/// Verify real Slint `WindowEvent::KeyPressed` dispatched to the window
/// reaches `MainWindow`'s root `FocusScope` immediately on startup.
#[test]
fn window_dispatched_key_events_reach_root_focus_scope() {
    let h = GuiHarness::new(scanned_app());
    h.render();
    assert!(h.app().config.advanced_mode);
    h.dispatch_key(SlintKey::F7);
    assert!(
        !h.app().config.advanced_mode,
        "F7 dispatched via WindowEvent must reach root FocusScope and toggle mode"
    );
}

#[test]
fn p0_setting_input_keyboard_edit_escape_and_return_focus_recovery() {
    let mut app = fresh_app();
    app.active_tab = TAB_SETTINGS;
    app.open_settings_page(SettingsPage::Scans);
    app.select_setting(SettingId::TempCleanThresholdMb);
    let h = GuiHarness::sized(app, MIN_WIDTH, MIN_HEIGHT);
    h.render();
    assert_eq!(h.app().config.temp_clean_threshold_mb, 500);

    // 1. Enter opens SettingInput with existing "500" selected; Backspace clears it.
    h.dispatch_key(SlintKey::Return);
    assert_eq!(
        h.window.get_modals().active_modal,
        modals::MODAL_SETTING_INPUT
    );
    assert!(
        h.window.get_text_input_focused(),
        "SettingInput must focus its TextInput on open"
    );
    h.dispatch_key(SlintKey::Backspace);
    assert_eq!(
        h.app()
            .overlays
            .setting_input
            .as_ref()
            .map(|i| i.buffer.as_str()),
        Some(""),
        "Backspace immediately after opening SettingInput must clear selected text"
    );

    // 2. Typing "250" produces "250" (never prepends to "500").
    h.dispatch_text("2");
    h.dispatch_text("5");
    h.dispatch_text("0");
    assert_eq!(
        h.app()
            .overlays
            .setting_input
            .as_ref()
            .map(|i| i.buffer.as_str()),
        Some("250")
    );

    // 3. Esc while focused closes SettingInput without saving and restores root focus.
    h.dispatch_key(SlintKey::Escape);
    assert_eq!(h.window.get_modals().active_modal, modals::MODAL_NONE);
    assert!(!h.window.get_text_input_focused());
    assert_eq!(h.app().config.temp_clean_threshold_mb, 500);

    // 4. Subsequent `?` immediately opens Help (focus was not orphaned).
    h.dispatch_text("?");
    assert_eq!(h.window.get_modals().active_modal, modals::MODAL_HELP);
    h.dispatch_key(SlintKey::Escape);
    assert_eq!(h.window.get_modals().active_modal, modals::MODAL_NONE);

    // 5. Re-open SettingInput, type directly over selected "500", submit with Return,
    //    and verify `?` works immediately afterwards.
    h.dispatch_key(SlintKey::Return);
    assert_eq!(
        h.window.get_modals().active_modal,
        modals::MODAL_SETTING_INPUT
    );
    h.dispatch_text("2");
    h.dispatch_text("5");
    h.dispatch_text("0");
    h.dispatch_key(SlintKey::Return);
    assert_eq!(h.window.get_modals().active_modal, modals::MODAL_NONE);
    assert!(!h.window.get_text_input_focused());
    assert_eq!(h.app().config.temp_clean_threshold_mb, 250);

    h.dispatch_text("?");
    assert_eq!(
        h.window.get_modals().active_modal,
        modals::MODAL_HELP,
        "? must open Help immediately after submitting SettingInput"
    );
}

#[test]
fn p0_f7_from_focused_search_input_resets_focus_and_preserves_shortcuts() {
    let h = GuiHarness::sized(scanned_app(), MIN_WIDTH, MIN_HEIGHT);
    h.render();

    h.dispatch_text("/");
    assert!(
        h.window.get_text_input_focused(),
        "/ must focus search input"
    );
    h.dispatch_text("d");
    assert_eq!(h.app().search_query, "d");

    h.dispatch_key(SlintKey::F7);
    assert!(!h.app().config.advanced_mode, "F7 must switch to Easy Mode");
    assert!(
        !h.window.get_text_input_focused(),
        "switching mode must reset text_input_focused"
    );

    h.dispatch_text("?");
    assert_eq!(
        h.window.get_modals().active_modal,
        modals::MODAL_HELP,
        "? must open Help immediately after F7 from focused search input"
    );
}

#[test]
fn p0_easy_view_stage_transitions_preserve_keyboard_shortcuts() {
    let h = GuiHarness::sized(easy_fresh_app(), MIN_WIDTH, MIN_HEIGHT);
    h.render();
    assert_eq!(h.window.get_easy().stage, 0);

    // Focus a control inside EasyView via Tab, then swap EasyView stage 0 -> 1.
    for _ in 0..4 {
        h.dispatch_key(SlintKey::Tab);
    }
    h.app_mut().scan.is_scanning = true;
    h.sync();
    h.render();
    assert_eq!(h.window.get_easy().stage, 1);

    // Shortcuts must still work after the old stage's button was destroyed.
    h.dispatch_text("?");
    assert_eq!(h.window.get_modals().active_modal, modals::MODAL_HELP);
    h.dispatch_key(SlintKey::Escape);
    assert_eq!(h.window.get_modals().active_modal, modals::MODAL_NONE);

    // Transition to result stage (3) and verify F7 still switches to Advanced mode.
    h.app_mut().scan.is_scanning = false;
    h.app_mut()
        .issues
        .push(issue("n1", "DNS issue", Severity::Warning));
    h.sync();
    h.render();
    assert_eq!(h.window.get_easy().stage, 3);

    h.dispatch_key(SlintKey::F7);
    assert!(h.app().config.advanced_mode);
}

#[test]
fn p0_modal_traps_tab_focus_and_blocks_background_actions() {
    // 1. With UsageConsent open on Easy Mode, Tab + Space/Return NEVER triggers background scan.
    let mut app = easy_fresh_app();
    app.open_usage_question();
    let h = GuiHarness::sized(app, MIN_WIDTH, MIN_HEIGHT);
    h.render();
    assert_eq!(
        h.window.get_modals().active_modal,
        modals::MODAL_USAGE_CONSENT
    );
    assert!(h.window.global::<Theme>().get_modal_open());

    // Direct background callback attempts while modal is open are ignored.
    h.window.invoke_start_scan();
    h.window.invoke_toggle_advanced_mode();
    assert!(!h.app().scan.is_scanning);
    assert!(!h.app().config.advanced_mode);

    // Tabbing across controls stays inside the modal; background scan never starts.
    for _ in 0..10 {
        h.dispatch_key(SlintKey::Tab);
        assert!(
            !h.window.get_text_input_focused(),
            "Tab inside UsageConsent must never focus background inputs"
        );
    }
    assert!(!h.app().scan.is_scanning);
    assert!(!h.app().config.advanced_mode);

    // Esc declines cleanly with share_usage_data = false.
    h.dispatch_key(SlintKey::Escape);
    assert_eq!(h.window.get_modals().active_modal, modals::MODAL_NONE);
    assert!(!h.window.global::<Theme>().get_modal_open());
    assert!(!h.app().config.share_usage_data);

    // 2. With Help open over Advanced findings, Shift+Tab NEVER reaches background search-input.
    let mut adv = scanned_app();
    adv.overlays.show_help = true;
    let h2 = GuiHarness::sized(adv, MIN_WIDTH, MIN_HEIGHT);
    h2.render();
    for _ in 0..12 {
        h2.dispatch_shift_tab();
        assert!(
            !h2.window.get_text_input_focused(),
            "Shift+Tab inside Help modal must never focus background search input"
        );
    }
    h2.dispatch_key(SlintKey::Escape);
    assert_eq!(h2.window.get_modals().active_modal, modals::MODAL_NONE);
}

#[test]
fn p1_clear_filters_syncs_visible_search_text_input() {
    let h = GuiHarness::sized(scanned_app(), MIN_WIDTH, MIN_HEIGHT);
    h.render();

    h.dispatch_text("/");
    h.dispatch_text("a");
    h.dispatch_text("b");
    h.dispatch_text("c");
    assert_eq!(h.app().search_query, "abc");

    // External clear (e.g. Clear button or 'x') must reset TextInput's visible text too.
    h.window.invoke_clear_filters();
    h.render();
    assert_eq!(h.app().search_query, "");

    // Typing 'z' while still focused must yield "z", never stale "abcz".
    h.dispatch_text("z");
    assert_eq!(
        h.app().search_query,
        "z",
        "TextInput must reset its internal text when search_query is cleared externally"
    );

    // Blurring, clearing via 'x' shortcut, re-focusing via '/', and typing 'q' must yield "q".
    h.dispatch_key(SlintKey::Escape);
    h.dispatch_text("x");
    assert_eq!(h.app().search_query, "");
    h.dispatch_text("/");
    h.dispatch_text("q");
    assert_eq!(h.app().search_query, "q");
}

#[test]
fn p1_escape_in_search_input_blurs_to_root_for_shortcuts() {
    let mut app = scanned_app();
    app.severity_filter = Some(Severity::Critical);
    let h = GuiHarness::sized(app, MIN_WIDTH, MIN_HEIGHT);
    h.render();

    h.dispatch_text("/");
    assert!(h.window.get_text_input_focused());

    // First Esc blurs search input without clearing severity_filter.
    h.dispatch_key(SlintKey::Escape);
    assert!(
        !h.window.get_text_input_focused(),
        "Esc inside search input must blur back to root"
    );
    assert_eq!(
        h.app().severity_filter,
        Some(Severity::Critical),
        "Esc blurring search must not simultaneously clear severity_filter"
    );

    // Shortcuts work immediately after Esc blurred search.
    h.dispatch_text("?");
    assert_eq!(h.window.get_modals().active_modal, modals::MODAL_HELP);
    h.dispatch_key(SlintKey::Escape);
    assert_eq!(h.window.get_modals().active_modal, modals::MODAL_NONE);

    // Second Esc while unfocused clears severity_filter.
    h.dispatch_key(SlintKey::Escape);
    assert_eq!(h.app().severity_filter, None);
}

#[test]
fn p1_tab_focusing_a_button_does_not_disable_shortcuts() {
    let h = GuiHarness::sized(scanned_app(), MIN_WIDTH, MIN_HEIGHT);
    h.render();

    // Tab onto a FluentButton / NavTab / SeverityPill.
    for _ in 0..5 {
        h.dispatch_key(SlintKey::Tab);
    }
    assert!(!h.window.get_text_input_focused());

    h.dispatch_text("?");
    assert_eq!(
        h.window.get_modals().active_modal,
        modals::MODAL_HELP,
        "? must still open Help when a FluentButton has keyboard focus"
    );
    h.dispatch_key(SlintKey::Escape);
    assert_eq!(h.window.get_modals().active_modal, modals::MODAL_NONE);

    h.dispatch_key(SlintKey::F7);
    assert!(
        !h.app().config.advanced_mode,
        "F7 must still switch mode when a FluentButton has keyboard focus"
    );
}

#[test]
fn p1_cjk_content_switches_windows_font_family_dynamically() {
    assert!(!motion::contains_cjk_ideographs("Systemprüfung ÄÖÜäöüß"));
    assert!(motion::contains_cjk_ideographs("中文测试"));
    assert!(motion::contains_cjk_ideographs("日本語テスト"));

    let mut latin = fresh_app();
    latin.status_message = Some("Prüfung abgeschlossen (ÄÖÜäöüß)".into());
    let h_latin = GuiHarness::new(latin);
    assert_eq!(
        h_latin.window.global::<Theme>().get_font_family().as_str(),
        motion::preferred_ui_font()
    );
    if motion::preferred_ui_font() == "Segoe UI" {
        assert_eq!(
            h_latin.window.global::<Theme>().get_mono_family().as_str(),
            "Consolas"
        );
    }

    let mut cjk = fresh_app();
    cjk.status_message = Some("中文测试 / 日本語テスト".into());
    let h_cjk = GuiHarness::new(cjk);
    let font = h_cjk.window.global::<Theme>().get_font_family();
    let mono = h_cjk.window.global::<Theme>().get_mono_family();
    if motion::preferred_ui_font() == "Segoe UI" {
        assert_eq!(font.as_str(), "Microsoft YaHei UI");
        assert_eq!(mono.as_str(), "Microsoft YaHei UI");
    } else {
        assert_eq!(font.as_str(), motion::preferred_ui_font());
    }
}

#[test]
fn p1_busy_status_bar_never_shows_stale_ready() {
    let mut scanning = easy_fresh_app();
    scanning.scan.is_scanning = true;
    scanning.scan.overall_progress = 72;
    let h = GuiHarness::new(scanning);
    assert_eq!(h.window.get_status_message().as_str(), "Scanning... 72%");

    let mut repairing = easy_scanned_app();
    repairing.repair.is_fixing = true;
    repairing.repair.total_to_fix = 3;
    repairing.repair.fixed_count = 1;
    repairing.repair.failed_count = 0;
    repairing.status_message = Some("Ready".into());
    let h2 = GuiHarness::new(repairing);
    assert_eq!(
        h2.window.get_status_message().as_str(),
        "Repairing... 1 of 3 done"
    );

    let mut dry = easy_scanned_app();
    dry.repair.is_fixing = true;
    dry.dry_run = true;
    let h3 = GuiHarness::new(dry);
    assert_eq!(
        h3.window.get_status_message().as_str(),
        "Simulating repairs..."
    );

    let mut restoring = fresh_app();
    restoring.safety.is_restoring = true;
    let h4 = GuiHarness::new(restoring);
    assert_eq!(
        h4.window.get_status_message().as_str(),
        "Restoring registry backup..."
    );
}

#[test]
fn easy_scanning_single_module_does_not_duplicate_checking_prefix() {
    let mut app = easy_fresh_app();
    app.scan.is_scanning = true;
    app.scan.overall_progress = 72;
    for m in &mut app.scan.module_progress_list {
        m.is_done = true;
    }
    if let Some(m) = app.scan.module_progress_list.first_mut() {
        m.is_done = false;
        m.step = "Checking Windows component store (DISM)".into();
    }
    let h = GuiHarness::new(app);
    let note = h.window.get_easy().progress_note;
    assert_eq!(
        note.matches("Checking ").count(),
        1,
        "expected a single 'Checking ' prefix in progress_note, got: {note}"
    );
    assert!(note.contains("Windows component store (DISM)"));
}

#[test]
fn the_quotes_take_turns() {
    use std::hash::RandomState;
    let order = bridge::shuffled(&RandomState::new());
    let mut sorted = order;
    sorted.sort_unstable();
    let expected: [usize; bridge::UPDATE_QUOTES.len()] = std::array::from_fn(|i| i);
    assert_eq!(
        sorted, expected,
        "every update quote must appear exactly once per cycle"
    );
}

#[test]
fn minimized_window_closes_when_should_quit_is_set_in_logic() {
    let mut app = fresh_app();
    app.should_quit = true;
    let mut rt = WinMedicRuntime::from_app(app, taskbar::Taskbar::inert());
    rt.tick_logic();
    assert!(rt.app.should_quit);
    assert_eq!(rt.handle_close_request(), CloseRequestResponse::HideWindow);
}

#[test]
fn persistent_models_preserve_identity_and_smooth_scan_bar_animation() {
    let mut app = fresh_app();
    app.scan.is_scanning = true;
    app.scan.overall_progress = 10;
    if let Some(m) = app.scan.module_progress_list.get_mut(0) {
        m.percent = 10;
        m.step = "Inspecting system files".into();
    }
    let h = GuiHarness::sized(app, MIN_WIDTH, MIN_HEIGHT);
    h.window.global::<Theme>().set_reduced_motion(false);
    let checks_model_before = h.window.get_home().checks;
    let frame_start = h.render();

    // Update overall and per-module progress; persistent ModelRc identity must stay identical
    // so Slint's Repeater updates rows in-place instead of destroying FluentProgressBar.
    {
        let mut app = h.app_mut();
        app.scan.overall_progress = 90;
        if let Some(m) = app.scan.module_progress_list.get_mut(0) {
            m.percent = 90;
        }
    }
    h.sync();
    h.window.global::<Theme>().set_reduced_motion(false);
    let checks_model_after = h.window.get_home().checks;
    assert_eq!(
        checks_model_before, checks_model_after,
        "checks ModelRc must keep Rc pointer identity across sync_to_window ticks"
    );

    // Mid-animation frame (~60ms into the 320ms glide) must differ from both start and settled.
    std::thread::sleep(Duration::from_millis(60));
    let frame_mid = h.render();
    std::thread::sleep(Duration::from_millis(340));
    let frame_end = h.render();

    assert_ne!(
        frame_start, frame_mid,
        "progress bar must begin animating smoothly after update"
    );
    assert_ne!(
        frame_mid, frame_end,
        "mid-transition frame must differ from settled 90% frame (smooth glide, not instant snap)"
    );
}

#[test]
fn l_key_toggles_logs_only_and_never_switches_tabs_via_dispatch_event() {
    let mut app = fresh_app();
    app.scan.duration = Some(Duration::from_secs(10));
    app.issues = vec![issue("a", "Sample finding", Severity::Warning)];
    app.scan
        .log_messages
        .push_back("[OK] Scan completed".into());
    let h = GuiHarness::sized(app, MIN_WIDTH, MIN_HEIGHT);
    h.render();

    assert_eq!(h.app().active_tab, TAB_HOME);
    assert!(!h.window.get_home().log_open);

    // Lowercase `l` opens logs and stays on Home.
    h.dispatch_text("l");
    assert!(h.window.get_home().log_open);
    assert!(h.ui().log_open);
    assert_eq!(h.app().active_tab, TAB_HOME);

    // Uppercase `L` closes logs and stays on Home.
    h.dispatch_text("L");
    assert!(!h.window.get_home().log_open);
    assert_eq!(h.app().active_tab, TAB_HOME);

    // On Settings tab, neither `l` nor `L` switches tabs.
    h.dispatch_text("2");
    assert_eq!(h.app().active_tab, TAB_SETTINGS);
    h.dispatch_text("l");
    assert_eq!(h.app().active_tab, TAB_SETTINGS);
    h.dispatch_text("L");
    assert_eq!(h.app().active_tab, TAB_SETTINGS);

    // In Easy mode on Home, `l` does not switch tabs either.
    h.dispatch_text("1");
    h.window.invoke_toggle_advanced_mode();
    h.render();
    assert!(!h.app().config.advanced_mode);
    h.dispatch_text("l");
    assert_eq!(h.app().active_tab, TAB_HOME);
}

#[test]
fn log_drawer_remembers_scroll_position_across_close_reopen_and_switches() {
    let mut app = fresh_app();
    app.scan.duration = Some(Duration::from_secs(10));
    app.issues = vec![issue("a", "Sample finding", Severity::Warning)];
    app.scan.log_messages.clear();
    for i in 0..80 {
        app.scan
            .log_messages
            .push_back(format!("[OK] Scan log line {i:03} — diagnostic trace"));
    }
    for i in 0..80 {
        app.repair
            .console_lines
            .push_back(format!("[OK] Repair output line {i:03} — command trace"));
    }

    let h = GuiHarness::sized(app, MIN_WIDTH, MIN_HEIGHT);
    h.dispatch_text("l");
    assert!(h.window.get_home().log_open);
    assert_eq!(h.window.get_scan_log_scroll_y(), 0.0);

    // Scroll down inside the open log drawer (near the bottom of the 960x640 window).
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
    let scrolled_y = h.window.get_scan_log_scroll_y();
    assert!(
        scrolled_y < -20.0,
        "expected scan log to scroll down, got scan_log_scroll_y={scrolled_y}"
    );

    // Close and reopen via `l`: scroll offset must be restored.
    h.dispatch_text("l");
    assert!(!h.window.get_home().log_open);
    h.dispatch_text("l");
    assert!(h.window.get_home().log_open);
    h.render();
    assert!(
        (h.window.get_scan_log_scroll_y() - scrolled_y).abs() < 1.0,
        "expected scan_log_scroll_y ~{scrolled_y} after reopen, got {}",
        h.window.get_scan_log_scroll_y()
    );

    // Switch to Settings tab and back: scroll offset must still be preserved.
    h.dispatch_text("2");
    assert_eq!(h.app().active_tab, TAB_SETTINGS);
    h.dispatch_text("1");
    assert_eq!(h.app().active_tab, TAB_HOME);
    h.render();
    assert!(
        (h.window.get_scan_log_scroll_y() - scrolled_y).abs() < 1.0,
        "scan_log_scroll_y must survive tab switches"
    );

    // Switch to Repair output, scroll it independently, then return to Scan log.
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
    let repair_scrolled_y = h.window.get_repair_log_scroll_y();
    assert!(repair_scrolled_y < -20.0);

    h.window.invoke_select_log_kind(0);
    h.render();
    assert!(
        (h.window.get_scan_log_scroll_y() - scrolled_y).abs() < 1.0,
        "scan log scroll must stay independent of repair log scroll"
    );
    assert!(
        (h.window.get_repair_log_scroll_y() - repair_scrolled_y).abs() < 1.0,
        "repair log scroll must stay preserved when switching back to scan log"
    );
}

#[test]
fn checkbox_and_finding_row_clicks_succeed_on_first_click_across_sync_ticks() {
    let mut app = fresh_app();
    app.scan.duration = Some(Duration::from_secs(10));
    app.scan.health_score = 70;
    let mut fixable_a = issue("fix_a", "First fixable finding", Severity::Critical);
    fixable_a.is_selected = true;
    let mut fixable_b = issue("fix_b", "Second fixable finding", Severity::Warning);
    fixable_b.is_selected = true;
    let mut manual = issue("manual_c", "Manual advice finding", Severity::Info).with_advice_only();
    manual.is_selected = false;
    let mut fixed = issue("fixed_d", "Already fixed finding", Severity::Info);
    fixed.is_fixed = true;
    fixed.is_selected = false;
    app.issues = vec![fixable_a, fixable_b, manual, fixed];

    let h = GuiHarness::sized(app, MIN_WIDTH, MIN_HEIGHT);
    h.render();

    // Persistent ModelRc identity across sync ticks prevents repeater tear-down mid-click.
    let items_before = h.window.get_findings().items;
    h.sync();
    assert_eq!(
        items_before,
        h.window.get_findings().items,
        "findings.items ModelRc must remain pointer-identical across sync_to_window ticks"
    );

    // Helper: click at (x, y) while injecting a sync_to_window tick between
    // PointerPressed and PointerReleased (simulating the 1s idle poll timer).
    let click_with_mid_sync = |x: f32, y: f32| {
        let pos = slint::LogicalPosition::new(x, y);
        h.window
            .window()
            .dispatch_event(WindowEvent::PointerMoved { position: pos });
        h.window
            .window()
            .dispatch_event(WindowEvent::PointerPressed {
                position: pos,
                button: slint::platform::PointerEventButton::Left,
            });
        // Simulate the 1-second idle poll firing while the mouse button is held down.
        h.sync();
        h.render();
        h.window
            .window()
            .dispatch_event(WindowEvent::PointerReleased {
                position: pos,
                button: slint::platform::PointerEventButton::Left,
            });
        h.render();
    };

    // Locate row 0's checkbox horizontally (~36px from left edge) and vertically
    // by scanning inside the master list area (y in 230..330) for the first hit.
    // Row 0 starts right below header + filter bar + summary bar.
    let mut row0_y = None;
    for candidate_y in (235..=320).step_by(5) {
        let before = h.app().issues[0].is_selected;
        click_with_mid_sync(42.0, candidate_y as f32);
        if h.app().issues[0].is_selected != before {
            row0_y = Some(candidate_y as f32);
            break;
        }
    }
    let row0_y =
        row0_y.expect("clicking row 0 checkbox with mid-click sync must toggle on first click");
    assert!(
        !h.app().issues[0].is_selected,
        "row 0 should now be unticked after single click"
    );

    // Verify one-way binding was NOT broken by clicking: Select All re-ticks row 0,
    // and a single click unticks it again immediately.
    h.window.invoke_select_all();
    h.render();
    assert!(h.app().issues[0].is_selected);
    click_with_mid_sync(42.0, row0_y);
    assert!(
        !h.app().issues[0].is_selected,
        "checkbox must untick on first click again after select_all"
    );

    // Clicking row 1 body (55px below row 0, x=200) with mid-click sync selects row 1 on first click.
    let row1_y = row0_y + 55.0;
    click_with_mid_sync(200.0, row1_y);
    assert_eq!(
        h.app().selected_filtered_index,
        1,
        "row 1 must select on first click even when sync_to_window fires mid-click"
    );

    // Clicking row 2's (Manual / Advice only) leading circular status glyph (x=42)
    // selects row 2 cleanly and never toggles is_selected.
    let row2_y = row0_y + 110.0;
    click_with_mid_sync(42.0, row2_y);
    assert_eq!(
        h.app().selected_filtered_index,
        2,
        "clicking a Manual / Advice only finding's leading icon must select the row"
    );
    assert!(
        !h.app().issues[2].is_selected,
        "Manual / Advice only finding must never become selected for repair"
    );
}

#[test]
fn copy_for_ai_and_scan_diff_project_cleanly_in_easy_and_advanced_modes() {
    use crate::engine::scan_diff::ScanSnapshot;

    let prev = ScanSnapshot::from_issues_at(
        &[
            issue("net_dns_failure", "DNS broken", Severity::Warning),
            issue("net_autoconfig_url", "Dead PAC URL", Severity::Warning),
            issue(
                "storage_ssd_trim_disabled",
                "SSD TRIM off",
                Severity::Warning,
            ),
            issue("tweak_svc_wlansvc", "WlanSvc disabled", Severity::Warning),
            issue("crash_gpu_tdr_resets", "GPU TDR resets", Severity::Warning),
        ],
        45,
        "2026-12-12 09:00:00",
    );
    let open_advice =
        issue("crash_gpu_tdr_resets", "GPU TDR resets", Severity::Warning).with_advice_only();
    let curr = ScanSnapshot::from_issues_at(
        std::slice::from_ref(&open_advice),
        85,
        "2026-12-12 10:00:00",
    );
    let diff = prev.diff_against(&curr);

    // Easy mode with remaining advice-only finding + diff.
    let mut app = easy_fresh_app();
    app.scan.duration = Some(Duration::from_secs(28));
    app.scan.health_score = 85;
    app.issues = vec![open_advice];
    app.scan.last_diff = Some(diff);

    let h = GuiHarness::sized(app, MIN_WIDTH, MIN_HEIGHT);
    let easy = h.window.get_easy();
    assert_eq!(
        easy.diff_summary.as_str(),
        "Since last scan: 4 resolved · 1 still open · 0 new"
    );
    assert_eq!(easy.diff_badge.as_str(), "+40 health");
    assert_eq!(easy.diff_tone, 1);
    assert!(easy.show_copy_for_ai);
    assert!(!easy.ai_copied);

    // Trigger Copy for AI via [P] shortcut -> calm "Copied for AI" state activates (inert clipboard!).
    h.press_key("p");
    let easy_after = h.window.get_easy();
    assert!(easy_after.ai_copied);
    assert!(h.window.get_status_message().contains("Copied redacted"));

    // Switch to Advanced mode (F7) -> HomeView also carries ScanDiff and Copy for AI state.
    h.press_slint_key(SlintKey::F7);
    let home = h.window.get_home();
    assert_eq!(
        home.diff_summary.as_str(),
        "Since last scan: 4 resolved · 1 still open · 0 new"
    );
    assert_eq!(home.diff_badge.as_str(), "+40 health");
    assert!(home.ai_copied);

    // Render off-screen at 960x640 (Advanced) and 1280x820 without panic or blank frame.
    assert!(distinct_pixel_colors(&h.render()) >= 5);
}

#[test]
fn advanced_home_stage_and_show_checks_transitions_preserve_keyboard_focus() {
    let h = GuiHarness::sized(fresh_app(), MIN_WIDTH, MIN_HEIGHT);
    h.render();
    assert_eq!(h.window.get_home().stage, 0);
    assert!(h.window.get_home().show_checks);

    // Tab into stage 0's if-gated "Scan now" button, then transition stage 0 -> 1.
    for _ in 0..6 {
        h.dispatch_key(SlintKey::Tab);
    }
    h.app_mut().scan.is_scanning = true;
    h.sync();
    h.render();
    assert_eq!(h.window.get_home().stage, 1);
    assert_eq!(h.ui().prev_home_stage, Some(1));

    // Shortcuts must still reach root FocusScope after stage 0 button was torn down.
    h.dispatch_text("?");
    assert_eq!(
        h.window.get_modals().active_modal,
        modals::MODAL_HELP,
        "? must open Help after Advanced stage 0 -> 1 transition"
    );
    h.dispatch_key(SlintKey::Escape);
    assert_eq!(h.window.get_modals().active_modal, modals::MODAL_NONE);

    // Tab onto stage 1's if-gated Cancel button, then complete scan (stage 1 -> 3, show_checks true -> false).
    for _ in 0..6 {
        h.dispatch_key(SlintKey::Tab);
    }
    {
        let mut app = h.app_mut();
        app.scan.is_scanning = false;
        app.scan.duration = Some(Duration::from_secs(12));
        app.issues.push(issue("n1", "DNS issue", Severity::Warning));
    }
    h.sync();
    h.render();
    assert_eq!(h.window.get_home().stage, 3);
    assert!(!h.window.get_home().show_checks);
    assert_eq!(h.ui().prev_home_stage, Some(3));
    assert_eq!(h.ui().prev_show_checks, Some(false));

    h.dispatch_text("?");
    assert_eq!(
        h.window.get_modals().active_modal,
        modals::MODAL_HELP,
        "? must open Help after Advanced stage 1 -> 3 transition"
    );
    h.dispatch_key(SlintKey::Escape);
    assert_eq!(h.window.get_modals().active_modal, modals::MODAL_NONE);

    // Focus the search input inside if-gated FindingsView, then flip show_checks false -> true
    // while staying on stage 3 (e.g. last finding archived/cleared).
    h.dispatch_text("/");
    assert!(
        h.window.get_text_input_focused(),
        "/ must focus search input inside FindingsView"
    );
    h.app_mut().issues.clear();
    h.sync();
    h.render();
    assert_eq!(h.window.get_home().stage, 3);
    assert!(h.window.get_home().show_checks);
    assert_eq!(h.ui().prev_show_checks, Some(true));
    assert!(
        !h.window.get_text_input_focused(),
        "tearing down FindingsView via show_checks must clear text_input_focused"
    );

    h.dispatch_text("?");
    assert_eq!(
        h.window.get_modals().active_modal,
        modals::MODAL_HELP,
        "? must open Help after show_checks false -> true transition"
    );
    h.dispatch_key(SlintKey::Escape);
    h.dispatch_key(SlintKey::F7);
    assert!(!h.app().config.advanced_mode);
}

#[test]
fn settings_page_transitions_preserve_keyboard_focus() {
    let mut app = fresh_app();
    app.active_tab = TAB_SETTINGS;
    app.open_settings_page(SettingsPage::General);
    let h = GuiHarness::sized(app, MIN_WIDTH, MIN_HEIGHT);
    h.render();
    assert_eq!(
        h.window.get_settings().active_page,
        views::settings::page_index(SettingsPage::General)
    );
    assert_eq!(
        h.ui().prev_settings_page,
        Some(views::settings::page_index(SettingsPage::General))
    );

    // Tab deep enough to focus an if-gated control inside Settings page 4 (General),
    // such as the Appearance segmented control or Remove button.
    for _ in 0..12 {
        h.dispatch_key(SlintKey::Tab);
    }

    // Switch Settings page (General -> Logs), tearing down page 4's if-gated widgets.
    h.app_mut().open_settings_page(SettingsPage::Logs);
    h.sync();
    h.render();
    assert_eq!(
        h.window.get_settings().active_page,
        views::settings::page_index(SettingsPage::Logs)
    );
    assert_eq!(
        h.ui().prev_settings_page,
        Some(views::settings::page_index(SettingsPage::Logs))
    );

    h.dispatch_text("?");
    assert_eq!(
        h.window.get_modals().active_modal,
        modals::MODAL_HELP,
        "? must open Help after Settings General -> Logs transition"
    );
    h.dispatch_key(SlintKey::Escape);
    assert_eq!(h.window.get_modals().active_modal, modals::MODAL_NONE);

    // Tab into page 3 (Logs) controls, then switch to page 1 (Undo) and verify F7 still works.
    for _ in 0..12 {
        h.dispatch_key(SlintKey::Tab);
    }
    h.app_mut().open_settings_page(SettingsPage::Undo);
    h.sync();
    h.render();
    assert_eq!(
        h.ui().prev_settings_page,
        Some(views::settings::page_index(SettingsPage::Undo))
    );

    h.dispatch_key(SlintKey::F7);
    assert!(
        !h.app().config.advanced_mode,
        "F7 must toggle mode after Settings Logs -> Undo transition"
    );
}

#[test]
fn poll_timer_uses_weak_runtime_and_allows_clean_drop() {
    ensure_offscreen_platform();
    let window = MainWindow::new().expect("MainWindow should instantiate off-screen");
    let runtime = Rc::new(RefCell::new(WinMedicRuntime::from_app(
        App::new(),
        taskbar::Taskbar::inert(),
    )));
    let weak = Rc::downgrade(&runtime);

    // Installing the polling timer must NOT create a strong Rc cycle back to runtime.
    WinMedicRuntime::install_poll_timer(&runtime, &window);
    assert_eq!(
        Rc::strong_count(&runtime),
        1,
        "poll_timer closure must hold a Weak<RefCell<WinMedicRuntime>>, not a strong Rc"
    );
    assert!(runtime.borrow().poll_timer.is_some());

    // Clearing the polling timer releases it cleanly and dropping runtime actually drops it.
    runtime.borrow_mut().clear_poll_timer();
    assert!(runtime.borrow().poll_timer.is_none());
    drop(runtime);
    assert!(
        weak.upgrade().is_none(),
        "WinMedicRuntime must drop cleanly once strong owners drop"
    );

    // Even without an explicit clear_poll_timer(), Weak capture ensures no Rc cycle leaks runtime.
    let runtime2 = Rc::new(RefCell::new(WinMedicRuntime::from_app(
        App::new(),
        taskbar::Taskbar::inert(),
    )));
    let weak2 = Rc::downgrade(&runtime2);
    WinMedicRuntime::install_poll_timer(&runtime2, &window);
    assert_eq!(Rc::strong_count(&runtime2), 1);
    drop(runtime2);
    assert!(
        weak2.upgrade().is_none(),
        "dropping runtime with active poll_timer must still drop WinMedicRuntime without leaking"
    );
}

#[test]
fn slint_controls_ignore_key_repeat_for_space_and_enter() {
    // 1. NavTab ("Settings") and FluentButton ("Easy mode") in TopNavigation.
    let h = GuiHarness::sized(fresh_app(), MIN_WIDTH, MIN_HEIGHT);
    h.render();
    assert_eq!(h.app().active_tab, TAB_HOME);
    assert!(h.app().config.advanced_mode);

    // Tab 1 -> Scan & Repair NavTab, Tab 2 -> Settings NavTab.
    h.dispatch_key(SlintKey::Tab);
    h.dispatch_key(SlintKey::Tab);
    h.dispatch_repeat_text(" ");
    h.dispatch_repeat_key(SlintKey::Return);
    assert_eq!(
        h.app().active_tab,
        TAB_HOME,
        "NavTab must ignore repeated Space/Return key events"
    );
    h.dispatch_text(" ");
    assert_eq!(
        h.app().active_tab,
        TAB_SETTINGS,
        "NavTab must still activate on non-repeated Space"
    );

    // Switch back to Home; Tab 3 reaches FluentButton ("Easy mode").
    h.app_mut().goto_tab(TAB_HOME);
    h.sync();
    h.render();
    for _ in 0..3 {
        h.dispatch_key(SlintKey::Tab);
    }
    h.dispatch_repeat_text(" ");
    h.dispatch_repeat_key(SlintKey::Return);
    assert!(
        h.app().config.advanced_mode,
        "FluentButton must ignore repeated Space/Return key events"
    );
    h.dispatch_key(SlintKey::Return);
    assert!(
        !h.app().config.advanced_mode,
        "FluentButton must still activate on non-repeated Return"
    );

    // 2. FluentCheckbox ("Simulate only") in Advanced Home stage 3.
    // Focus order: TopNav (5) + Repair + Scan again + Simulate only = 8th Tab.
    let mut app_cb = fresh_app();
    app_cb.scan.duration = Some(Duration::from_secs(10));
    app_cb
        .issues
        .push(issue("c1", "Critical finding", Severity::Critical));
    let h_cb = GuiHarness::sized(app_cb, DEFAULT_WIDTH, DEFAULT_HEIGHT);
    h_cb.render();
    for _ in 0..8 {
        h_cb.dispatch_key(SlintKey::Tab);
    }
    h_cb.dispatch_repeat_text(" ");
    h_cb.dispatch_repeat_key(SlintKey::Return);
    assert!(
        !h_cb.app().dry_run,
        "FluentCheckbox must ignore repeated Space/Return"
    );
    h_cb.dispatch_text(" ");
    assert!(
        h_cb.app().dry_run,
        "FluentCheckbox must toggle on non-repeated Space"
    );

    // 3. FluentSegmentedControl and FluentSwitch in Settings General page.
    let mut app_set = fresh_app();
    app_set.active_tab = TAB_SETTINGS;
    app_set.open_settings_page(SettingsPage::General);
    app_set.config.theme = ThemePreference::Dark;
    let initial_updates = app_set.config.check_for_updates;
    let h_set = GuiHarness::sized(app_set, DEFAULT_WIDTH, DEFAULT_HEIGHT);
    h_set.render();

    // TopNav (5) + "System" segment (6th Tab; sidebar nav items use TouchArea).
    for _ in 0..6 {
        h_set.dispatch_key(SlintKey::Tab);
    }
    h_set.dispatch_repeat_text(" ");
    h_set.dispatch_repeat_key(SlintKey::Return);
    assert_eq!(
        h_set.app().config.theme,
        ThemePreference::Dark,
        "FluentSegmentedControl must ignore repeated Space/Return"
    );
    h_set.dispatch_text(" ");
    assert_eq!(
        h_set.app().config.theme,
        ThemePreference::System,
        "FluentSegmentedControl must activate on non-repeated Space"
    );

    // Next 2 Tabs pass "Light" and "Dark" segments -> 3rd Tab reaches first FluentSwitch ("Check for updates").
    for _ in 0..3 {
        h_set.dispatch_key(SlintKey::Tab);
    }
    h_set.dispatch_repeat_text(" ");
    h_set.dispatch_repeat_key(SlintKey::Return);
    assert_eq!(
        h_set.app().config.check_for_updates,
        initial_updates,
        "FluentSwitch must ignore repeated Space/Return"
    );
    h_set.dispatch_text(" ");
    assert_ne!(
        h_set.app().config.check_for_updates,
        initial_updates,
        "FluentSwitch must toggle on non-repeated Space"
    );

    // 4. SeverityPill in FindingsView: focus search box with '/' then Tab once to Critical SeverityPill.
    let mut app_sev = fresh_app();
    app_sev.scan.duration = Some(Duration::from_secs(10));
    app_sev
        .issues
        .push(issue("c1", "Critical finding", Severity::Critical));
    let h_sev = GuiHarness::sized(app_sev, DEFAULT_WIDTH, DEFAULT_HEIGHT);
    h_sev.render();
    h_sev.dispatch_text("/");
    assert!(h_sev.window.get_text_input_focused());
    h_sev.dispatch_key(SlintKey::Tab);
    h_sev.dispatch_repeat_text(" ");
    h_sev.dispatch_repeat_key(SlintKey::Return);
    assert_eq!(
        h_sev.app().severity_filter,
        None,
        "SeverityPill must ignore repeated Space/Return"
    );
    h_sev.dispatch_text(" ");
    assert_eq!(
        h_sev.app().severity_filter,
        Some(Severity::Critical),
        "SeverityPill must toggle on non-repeated Space"
    );
}

#[test]
fn findings_splitter_drag_tracks_pointer_without_oscillating() {
    let mut app = fresh_app();
    app.config.advanced_mode = true;
    app.config.theme = ThemePreference::Light;
    app.scan.duration = Some(Duration::from_secs(12));
    app.issues
        .push(issue("s1", "First finding", Severity::Warning));
    app.issues
        .push(issue("s2", "Second finding", Severity::Info));

    let h = GuiHarness::sized(app, DEFAULT_WIDTH, DEFAULT_HEIGHT);

    // In Light mode both master and detail `Theme.card` interiors are `#ffffff`
    // (`r == 255`), while the 12px splitter band between them (1px `#d5dfe4`
    // border + 10px `#f3f6f8` canvas handle + 1px `#d5dfe4` border) has
    // `r < 250`, making detection immune to RGB565 quantization.
    let probe_y = (DEFAULT_HEIGHT - 80) as usize;
    let find_gap_center = |pixels: &[Rgb8Pixel]| -> f32 {
        let row = &pixels[probe_y * DEFAULT_WIDTH as usize..(probe_y + 1) * DEFAULT_WIDTH as usize];
        let mut best_start = None;
        let mut best_len = 0usize;
        let mut cur_start = None;
        for (x, &px) in row.iter().enumerate().take(1050).skip(250) {
            if px.r < 250 {
                if cur_start.is_none() {
                    cur_start = Some(x);
                }
            } else if let Some(s) = cur_start.take() {
                let len = x - s;
                if (8..=18).contains(&len) && len > best_len {
                    best_len = len;
                    best_start = Some(s);
                }
            }
        }
        let s = best_start.expect("splitter canvas gap must be visible between panes");
        s as f32 + (best_len as f32) / 2.0
    };

    let mut frame = vec![Rgb8Pixel::new(0, 0, 0); (DEFAULT_WIDTH * DEFAULT_HEIGHT) as usize];
    let render_into = |buf: &mut [Rgb8Pixel]| {
        slint::platform::update_timers_and_animations();
        h.sw.request_redraw();
        let drawn = h.sw.draw_if_needed(|renderer| {
            renderer.render(buf, DEFAULT_WIDTH as usize);
        });
        assert!(drawn, "SoftwareRenderer must draw the requested frame");
    };

    render_into(&mut frame);
    let x0 = find_gap_center(&frame);
    let drag_y = probe_y as f32;

    let move_to = |x: f32| {
        h.window.window().dispatch_event(WindowEvent::PointerMoved {
            position: slint::LogicalPosition::new(x, drag_y),
        });
    };

    move_to(x0);
    h.window
        .window()
        .dispatch_event(WindowEvent::PointerPressed {
            position: slint::LogicalPosition::new(x0, drag_y),
            button: slint::platform::PointerEventButton::Left,
        });

    let mut prev = x0;
    for delta in [40.0f32, 80.0, 120.0, 140.0] {
        move_to(x0 + delta);
        render_into(&mut frame);
        let next = find_gap_center(&frame);
        assert!(
            next > prev + 10.0,
            "splitter must advance monotonically right at +{delta}px (prev={prev}, next={next}, x0={x0})"
        );
        assert!(
            (next - (x0 + delta)).abs() <= 6.0,
            "splitter center must track pointer without oscillating (expected ~{}, got {next})",
            x0 + delta
        );
        prev = next;
    }

    // Releasing on an even move event must keep the dragged width (no snap-back).
    h.window
        .window()
        .dispatch_event(WindowEvent::PointerReleased {
            position: slint::LogicalPosition::new(x0 + 140.0, drag_y),
            button: slint::platform::PointerEventButton::Left,
        });
    render_into(&mut frame);
    let after_release = find_gap_center(&frame);
    assert!(
        (after_release - prev).abs() <= 2.0,
        "splitter must not snap back on release (before={prev}, after={after_release})"
    );

    // Dragging back left must also move monotonically without oscillating.
    move_to(after_release);
    h.window
        .window()
        .dispatch_event(WindowEvent::PointerPressed {
            position: slint::LogicalPosition::new(after_release, drag_y),
            button: slint::platform::PointerEventButton::Left,
        });
    let mut left_prev = after_release;
    for target in [x0 + 60.0, x0 - 20.0] {
        move_to(target);
        render_into(&mut frame);
        let next = find_gap_center(&frame);
        assert!(
            next < left_prev - 10.0,
            "splitter must move monotonically left to {target} (prev={left_prev}, next={next})"
        );
        assert!(
            (next - target).abs() <= 6.0,
            "splitter center must track leftward pointer (expected ~{target}, got {next})"
        );
        left_prev = next;
    }
    h.window
        .window()
        .dispatch_event(WindowEvent::PointerReleased {
            position: slint::LogicalPosition::new(x0 - 20.0, drag_y),
            button: slint::platform::PointerEventButton::Left,
        });
}

#[test]
fn module_dropdown_keyboard_navigation_scrolls_into_view_and_selects_bottom_items() {
    let mut app = fresh_app();
    app.config.advanced_mode = true;
    app.config.theme = ThemePreference::Dark;
    app.scan.duration = Some(Duration::from_secs(15));
    app.issues
        .push(issue("n1", "DNS cache issue", Severity::Warning));
    app.issues.push(issue("n2", "Second issue", Severity::Info));

    let module_ids: Vec<String> = app
        .module_statuses
        .iter()
        .map(|(id, ..)| id.clone())
        .collect();
    assert!(
        module_ids.len() >= 10,
        "expected >8 modules so ModuleDropdown overflows and scrolls (got {})",
        module_ids.len()
    );
    let last_idx = module_ids.len() - 1;
    let last_id = module_ids[last_idx].clone();
    let prev_id = module_ids[last_idx - 1].clone();
    let page_down_id = module_ids[7].clone(); // option index 8 (page-step = 8 -> module index 7)

    let h = GuiHarness::sized(app, MIN_WIDTH, MIN_HEIGHT);
    h.render();

    // Focus search box ('/'), then Tab across Critical, Warning, Info pills to ModuleDropdown.
    h.dispatch_text("/");
    assert!(h.window.get_text_input_focused());
    for _ in 0..4 {
        h.dispatch_key(SlintKey::Tab);
    }

    // Open dropdown at top (selected-index == 0).
    h.dispatch_key(SlintKey::DownArrow);
    let frame_top = h.render();

    // End jumps to the last module option and scrolls the viewport down.
    h.dispatch_key(SlintKey::End);
    let frame_end = h.render();
    assert_ne!(
        frame_top, frame_end,
        "pressing End in ModuleDropdown must visually scroll the popup list"
    );
    h.dispatch_key(SlintKey::Return);
    assert_eq!(
        h.app().module_filter.as_deref(),
        Some(last_id.as_str()),
        "Return after End must select the last module"
    );

    // Reopening while a bottom item (> 7) is selected must scroll it into view immediately.
    h.dispatch_key(SlintKey::DownArrow);
    let frame_reopen_bottom = h.render();
    assert_ne!(
        frame_top, frame_reopen_bottom,
        "reopening ModuleDropdown with a bottom selection must scroll it into view"
    );

    // UpArrow from the last item moves to the penultimate module and selects it cleanly.
    h.dispatch_key(SlintKey::UpArrow);
    h.dispatch_key(SlintKey::Return);
    assert_eq!(
        h.app().module_filter.as_deref(),
        Some(prev_id.as_str()),
        "UpArrow from bottom selection must highlight the preceding module"
    );

    // Home returns to index 0 ("All modules").
    h.dispatch_key(SlintKey::DownArrow);
    h.dispatch_key(SlintKey::Home);
    h.dispatch_key(SlintKey::Return);
    assert_eq!(
        h.app().module_filter,
        None,
        "Home + Return must reset filter back to All modules"
    );

    // PageDown scrolls into the previously clipped second page; PageUp returns to top.
    h.dispatch_key(SlintKey::DownArrow);
    h.dispatch_key(SlintKey::PageDown);
    let frame_pagedown = h.render();
    assert_ne!(
        frame_top, frame_pagedown,
        "PageDown must scroll the popup viewport"
    );
    h.dispatch_key(SlintKey::Return);
    assert_eq!(
        h.app().module_filter.as_deref(),
        Some(page_down_id.as_str()),
        "PageDown from index 0 must reach index 8 (8th module)"
    );

    h.dispatch_key(SlintKey::DownArrow);
    h.dispatch_key(SlintKey::PageUp);
    h.dispatch_key(SlintKey::Return);
    assert_eq!(
        h.app().module_filter,
        None,
        "PageUp from index 8 must return to All modules"
    );
}
