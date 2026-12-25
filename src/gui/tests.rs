//! Off-screen Slint GUI tests (Zone C): render smoke, WCAG, Unicode, and safety modals.

use super::*;
use crate::app::{App, ConfirmRequest, SettingsPage, TAB_COUNT, TAB_HOME, TAB_SETTINGS};
use crate::config::{SettingId, ThemePreference};
use crate::engine::issue::{Issue, RiskScore, Severity};
use crate::modules::ModuleStatus;
use crate::safety::reg_backup::{BackupKind, BackupRecord};
use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
use slint::platform::{Key as SlintKey, Platform, PlatformError, WindowAdapter, WindowEvent};
use slint::private_unstable_api::re_exports::{EventResult, KeyEvent};
use slint::{Color, ComponentHandle, PhysicalSize, Rgb8Pixel};
use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::rc::Rc;
use std::time::{Duration, Instant};

#[path = "screenshot_tests.rs"]
mod screenshot_tests;

const MIN_W: u32 = 960;
const MIN_H: u32 = 640;

thread_local! {
    static PLATFORM_OK: Cell<bool> = const { Cell::new(false) };
    static LAST_SW: RefCell<Option<Rc<MinimalSoftwareWindow>>> = const { RefCell::new(None) };
}

struct OffscreenPlatform(Instant);
impl Platform for OffscreenPlatform {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, PlatformError> {
        let w = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
        w.set_size(PhysicalSize::new(MIN_W, MIN_H));
        LAST_SW.with(|s| *s.borrow_mut() = Some(Rc::clone(&w)));
        Ok(w)
    }
    fn duration_since_start(&self) -> Duration {
        self.0.elapsed()
    }
}

struct GuiHarness {
    window: MainWindow,
    sw: Rc<MinimalSoftwareWindow>,
    runtime: Rc<RefCell<WinMedicRuntime>>,
    width: u32,
    height: u32,
}
impl GuiHarness {
    fn sized(app: App, width: u32, height: u32) -> Self {
        PLATFORM_OK.with(|ok| {
            if !ok.get() {
                let _ = slint::platform::set_platform(Box::new(OffscreenPlatform(Instant::now())));
                ok.set(true);
            }
        });
        LAST_SW.with(|s| *s.borrow_mut() = None);
        let window = MainWindow::new().unwrap();
        let sw = LAST_SW.with(|s| s.borrow().clone()).unwrap();
        sw.set_size(PhysicalSize::new(width, height));
        let runtime = Rc::new(RefCell::new(WinMedicRuntime::from_app(
            app,
            taskbar::Taskbar::inert(),
        )));
        bridge::bind_callbacks(&window, Rc::clone(&runtime));
        let h = Self {
            window,
            sw,
            runtime,
            width,
            height,
        };
        h.sync();
        h
    }
    fn sync(&self) {
        self.runtime.borrow_mut().sync_all(&self.window);
    }
    fn render(&self) -> Vec<Rgb8Pixel> {
        self.sw.set_size(PhysicalSize::new(self.width, self.height));
        slint::platform::update_timers_and_animations();
        self.sw.request_redraw();
        let mut buf = vec![Rgb8Pixel::new(0, 0, 0); (self.width * self.height) as usize];
        assert!(self.sw.draw_if_needed(|r| {
            r.render(&mut buf, self.width as usize);
        }));
        buf
    }
    fn key(&self, text: &str) -> EventResult {
        let mut ev = KeyEvent::default();
        ev.text = text.into();
        self.window.invoke_key_pressed(ev)
    }
    fn dispatch(&self, k: SlintKey) {
        let s: slint::SharedString = char::from(k).to_string().into();
        self.window
            .window()
            .dispatch_event(WindowEvent::KeyPressed { text: s.clone() });
        self.window
            .window()
            .dispatch_event(WindowEvent::KeyReleased { text: s });
        self.render();
    }
}

fn colors(buf: &[Rgb8Pixel]) -> usize {
    buf.iter()
        .map(|p| (p.r, p.g, p.b))
        .collect::<HashSet<_>>()
        .len()
}
fn luma(buf: &[Rgb8Pixel]) -> f64 {
    let s: u64 = buf
        .iter()
        .map(|p| u64::from(p.r) + u64::from(p.g) + u64::from(p.b))
        .sum();
    s as f64 / (buf.len() as f64 * 3.0)
}
fn wcag(a: Color, b: Color) -> f32 {
    let ch = |v: u8| {
        let v = f32::from(v) / 255.0;
        if v <= 0.04045 {
            v / 12.92
        } else {
            ((v + 0.055) / 1.055).powf(2.4)
        }
    };
    let lum = |c: Color| 0.2126 * ch(c.red()) + 0.7152 * ch(c.green()) + 0.0722 * ch(c.blue());
    let (x, y) = (lum(a), lum(b));
    (x.max(y) + 0.05) / (x.min(y) + 0.05)
}
fn issue(id: &str, title: &str, sev: Severity) -> Issue {
    Issue::new(
        id,
        "network",
        title,
        "Network",
        sev,
        RiskScore::Low,
        "d",
        "t",
        "f",
        vec![],
    )
}
fn fresh_app() -> App {
    let mut a = App::new();
    (a.config.advanced_mode, a.usage.receiver) = (true, Some(crate::app::usage::tests::RECEIVER));
    a.safety.backup_records = vec![BackupRecord {
        id: "b1".into(),
        timestamp: "2026-01-01 12:00:00".into(),
        description: "Startup".into(),
        key_path: r"HKCU\Run".into(),
        file_path: r"C:\b1.reg".into(),
        kind: BackupKind::Registry,
    }];
    a
}
fn scanned_app() -> App {
    let mut a = fresh_app();
    a.issues = vec![
        issue("a", "DNS", Severity::Critical),
        issue("b", "Temp", Severity::Warning),
    ];
    (a.scan.last_timestamp, a.scan.duration) = (
        Some("2026-09-22 14:30:00".into()),
        Some(Duration::from_secs(74)),
    );
    a.module_statuses[1].3 = ModuleStatus::Failed("DISM 0x800f081f".into());
    a
}
fn easy_app() -> App {
    let mut a = fresh_app();
    a.config.advanced_mode = false;
    a
}
fn ui_mut(h: &GuiHarness) -> std::cell::RefMut<'_, bridge::UiState> {
    std::cell::RefMut::map(h.runtime.borrow_mut(), |r| &mut r.ui)
}

#[test]
fn offscreen_render_smoke_and_wcag_dark_and_light() {
    for pref in [ThemePreference::Dark, ThemePreference::Light] {
        let mut a = fresh_app();
        a.config.theme = pref;
        let h = GuiHarness::sized(a, MIN_W, MIN_H);
        let b = h.render();
        assert!(colors(&b) >= 5 && (pref == ThemePreference::Dark) == (luma(&b) < 120.0));
        let t = h.window.global::<Theme>();
        let surfs = [
            t.get_canvas(),
            t.get_chrome(),
            t.get_card(),
            t.get_hover(),
            t.get_selected(),
            t.get_log_bg(),
        ];
        assert!(surfs.iter().all(|&s| wcag(t.get_text(), s) >= 4.5));
        let hm = if pref == ThemePreference::Light {
            4.3
        } else {
            4.5
        };
        for (fg, bg, min) in [
            (t.get_on_accent(), t.get_accent(), 4.5),
            (t.get_on_accent(), t.get_accent_hover(), hm),
            (t.get_on_danger(), t.get_danger(), 4.5),
            (t.get_on_danger(), t.get_danger_hover(), 4.5),
        ] {
            assert!(wcag(fg, bg) >= min);
        }
        assert!(
            wcag(t.get_accent(), t.get_canvas()) >= 3.0
                && wcag(t.get_accent(), t.get_card()) >= 3.0
        );
        let accents = [
            t.get_red(),
            t.get_amber(),
            t.get_green(),
            t.get_blue(),
            t.get_muted(),
        ];
        assert!(accents.iter().all(|&c| wcag(c, t.get_card()) >= 4.5));
    }
    let mut es = scanned_app();
    es.config.advanced_mode = false;
    let pages = SettingsPage::ALL.map(|p| {
        let mut a = fresh_app();
        a.active_tab = TAB_SETTINGS;
        a.open_settings_page(p);
        a
    });
    for app in [es, scanned_app()].into_iter().chain(pages) {
        assert!(colors(&GuiHarness::sized(app, MIN_W, MIN_H).render()) >= 5);
    }
}

#[test]
fn unicode_umlauts_and_cjk_render_and_switch_font_family() {
    const S: &str = "ÄÖÜäöüß — 日本語テスト / 中文测试 / 한국어";
    let (mut u, mut e) = (fresh_app(), fresh_app());
    u.scan.duration = Some(Duration::from_secs(18));
    e.scan.duration = Some(Duration::from_secs(18));
    u.status_message = Some(S.into());
    u.issues = vec![issue("u1", S, Severity::Warning)];
    let hu = GuiHarness::sized(u, MIN_W, MIN_H);
    let diff = hu
        .render()
        .iter()
        .zip(&GuiHarness::sized(e, MIN_W, MIN_H).render())
        .filter(|(a, b)| a != b)
        .count();
    assert!(diff > 500);
    if motion::preferred_ui_font() == "Segoe UI" {
        assert_eq!(
            hu.window.global::<Theme>().get_font_family().as_str(),
            "Microsoft YaHei UI"
        );
    }
}

#[test]
fn first_start_and_usage_consent_ui_safety_barrier() {
    let mut a = App::new();
    a.usage.receiver = Some(crate::app::usage::tests::RECEIVER);
    a.open_usage_question();
    let h = GuiHarness::sized(a, MIN_W, MIN_H);
    assert!(
        h.window.get_modals().active_modal == modals::MODAL_USAGE_CONSENT
            && colors(&h.render()) >= 5
    );
    h.key(&char::from(SlintKey::Return).to_string());
    assert!(
        h.runtime.borrow().app.usage_consent().is_some()
            && !h.runtime.borrow().app.config.share_usage_data
    );
    h.window.invoke_open_usage_preview();
    h.key(&char::from(SlintKey::Escape).to_string());
    assert_eq!(
        h.window.get_modals().active_modal,
        modals::MODAL_USAGE_CONSENT
    );
    h.key(&char::from(SlintKey::Escape).to_string());
    assert!(
        !h.runtime.borrow().app.config.share_usage_data
            && h.window.get_modals().active_modal == modals::MODAL_NONE
    );

    let mut s = fresh_app();
    s.active_tab = TAB_SETTINGS;
    s.open_settings_page(SettingsPage::General);
    let hs = GuiHarness::sized(s, MIN_W, MIN_H);
    hs.window
        .invoke_toggle_setting(SettingId::ShareUsageData.index() as i32);
    assert!(
        !hs.runtime.borrow().app.config.share_usage_data
            && hs.window.get_modals().usage_from_settings
    );
    hs.window.invoke_usage_consent_continue();
    assert!(hs.runtime.borrow().app.config.share_usage_data);
}

#[test]
fn modals_overlay_trap_focus_and_block_background_actions() {
    for tab in 0..TAB_COUNT {
        let mut a = fresh_app();
        a.active_tab = tab;
        a.open_help();
        a.open_confirm(ConfirmRequest::Remove);
        let h = GuiHarness::sized(a, MIN_W, MIN_H);
        let m = h.window.get_modals();
        assert!(
            m.active_modal == modals::MODAL_CONFIRM
                && m.confirm_is_danger
                && colors(&h.render()) >= 5
        );
        h.key(if tab == TAB_HOME { "2" } else { "1" });
        assert_eq!(h.runtime.borrow().app.active_tab, tab);
        h.window.invoke_confirm_dismiss();
        assert_eq!(h.window.get_modals().active_modal, modals::MODAL_HELP);
    }
    let mut a = easy_app();
    a.open_usage_question();
    let h = GuiHarness::sized(a, MIN_W, MIN_H);
    h.render();
    assert!(h.window.global::<Theme>().get_modal_open());
    h.window.invoke_start_scan();
    h.window.invoke_toggle_advanced_mode();
    assert!(
        !h.runtime.borrow().app.scan.is_scanning && !h.runtime.borrow().app.config.advanced_mode
    );
    for _ in 0..8 {
        h.dispatch(SlintKey::Tab);
        assert!(!h.window.get_text_input_focused());
    }
    h.dispatch(SlintKey::Escape);
    assert!(!h.window.global::<Theme>().get_modal_open());
}

#[test]
fn action_gate_blocks_callbacks_and_shortcuts_while_busy() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _enter = rt.enter();
    let mk = || {
        let mut a = scanned_app();
        a.engine = std::sync::Arc::new(crate::engine::runner::DiagnosticEngine::with_modules(
            vec![],
        ));
        a
    };
    let flags: [fn(&mut App); 4] = [
        |a| a.scan.is_scanning = true,
        |a| a.repair.is_fixing = true,
        |a| a.safety.is_restoring = true,
        |a| a.should_quit = true,
    ];
    for set in flags {
        let mut a = mk();
        set(&mut a);
        let h = GuiHarness::sized(a, MIN_W, MIN_H);
        assert!(
            h.window.get_is_busy()
                && h.window.get_home().is_busy
                && !h.window.get_banners().can_restart
        );
        h.window.invoke_start_scan();
        h.window.invoke_start_repairs();
        h.key("s");
        h.key("f");
        h.window.invoke_select_tab(TAB_SETTINGS as i32);
        h.key("u");
        assert!(h.runtime.borrow().app.pending_confirm().is_none());
    }
    let h = GuiHarness::sized(mk(), MIN_W, MIN_H);
    h.window.invoke_select_tab(TAB_SETTINGS as i32);
    h.runtime.borrow_mut().app.safety.backup_records = fresh_app().safety.backup_records;
    h.sync();
    h.key("u");
    assert_eq!(h.window.get_modals().active_modal, modals::MODAL_CONFIRM);
    h.window.invoke_confirm_dismiss();
    h.window.invoke_select_tab(TAB_HOME as i32);
    h.key("s");
    assert!(h.runtime.borrow().app.scan.is_scanning);
}

#[test]
fn runtime_guards_host_seams_and_minimized_sync() {
    use crate::app::host::RecordingHost;
    let mut rt = WinMedicRuntime::from_app(App::new(), taskbar::Taskbar::inert());
    assert_eq!(
        (rt.desired_poll_interval(), rt.handle_close_request()),
        (IDLE_POLL, CloseRequestResponse::HideWindow)
    );
    rt.app.repair.is_fixing = true;
    assert_eq!(
        (rt.desired_poll_interval(), rt.handle_close_request()),
        (BUSY_POLL, CloseRequestResponse::KeepWindowShown)
    );

    let rm = RecordingHost::shared();
    rm.set_persistence(true);
    let h_rm = GuiHarness::sized(App::with_host(rm.clone()), MIN_W, MIN_H);
    h_rm.window.invoke_request_remove();
    h_rm.window.invoke_confirm_accept();
    assert!(
        h_rm.runtime.borrow().app.should_quit
            && !h_rm.runtime.borrow().app.host.persistence_enabled()
            && rm.saved_window_geometries().is_empty()
    );

    let mut a = fresh_app();
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    (a.scan.event_rx, a.scan.is_scanning, a.scan.started_at) =
        (Some(rx), true, Some(Instant::now()));
    let h = GuiHarness::sized(a, MIN_W, MIN_H);
    let rt_timer = Rc::new(RefCell::new(WinMedicRuntime::from_app(
        App::new(),
        taskbar::Taskbar::inert(),
    )));
    let weak = Rc::downgrade(&rt_timer);
    WinMedicRuntime::install_poll_timer(&rt_timer, &h.window);
    assert_eq!(Rc::strong_count(&rt_timer), 1);
    drop(rt_timer);
    assert!(weak.upgrade().is_none());
    h.runtime
        .borrow_mut()
        .poll_tick_with_minimized(&h.window, true);
    assert!(h.runtime.borrow().ui.sync_pending && h.window.get_is_busy());
    tx.try_send(crate::engine::runner::ScanEvent::ScanCompleted {
        total_issues: 0,
        health_score: 100,
    })
    .unwrap();
    h.runtime
        .borrow_mut()
        .poll_tick_with_minimized(&h.window, true);
    assert!(!h.runtime.borrow().is_polling_active() && !h.runtime.borrow().ui.sync_pending);
    h.runtime.borrow_mut().app.issues = vec![issue("f1", "Fresh", Severity::Warning)];
    ui_mut(&h).sync_pending = true;
    h.window.invoke_archive_issue(0);
    assert!(
        h.runtime.borrow().app.scan.archived_issues.is_empty()
            && !h.runtime.borrow().ui.sync_pending
    );
}
