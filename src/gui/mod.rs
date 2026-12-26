//! Slint desktop front end (winit + pure-CPU software renderer).
//! [`crate::app::App`] and [`crate::engine`] remain completely free of Slint types.

pub mod bridge;
pub mod keys;
pub mod modals;
pub mod motion;
pub mod taskbar;
pub mod views;
pub mod window;

// Slint's generated Rust code contains complex layout dispatchers outside our control.
#[allow(clippy::cognitive_complexity)]
mod generated {
    slint::include_modules!();
}
pub use generated::*;

use crate::app::{App, RealDesktopHost};
use slint::{CloseRequestResponse, ComponentHandle, Timer, TimerMode};
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

pub const BUSY_POLL: Duration = Duration::from_millis(40);
pub const IDLE_POLL: Duration = Duration::from_secs(1);

pub struct WinMedicRuntime {
    pub app: App,
    pub ui: bridge::UiState,
    pub window_lock: window::WindowLock,
    pub taskbar: taskbar::Taskbar,
    pub appearance: motion::AppearanceWatcher,
    pub hwnd: Option<isize>,
    window_icons: Option<window::WindowIcons>,
    poll_timer: Option<Rc<Timer>>,
    was_minimized: bool,
    geometry_saved: bool,
}

fn apply_appearance_globals(window: &MainWindow, appearance: motion::AppearanceState) {
    let theme = window.global::<Theme>();
    if theme.get_dark_mode() != appearance.dark_mode {
        theme.set_dark_mode(appearance.dark_mode);
    }
    let reduced = appearance.motion.is_reduced();
    if theme.get_reduced_motion() != reduced {
        theme.set_reduced_motion(reduced);
    }
}

impl WinMedicRuntime {
    pub fn from_app(app: App, taskbar: taskbar::Taskbar) -> Self {
        Self {
            app,
            ui: bridge::UiState::default(),
            window_lock: window::WindowLock::default(),
            taskbar,
            appearance: motion::AppearanceWatcher::default(),
            hwnd: None,
            window_icons: None,
            poll_timer: None,
            was_minimized: false,
            geometry_saved: false,
        }
    }

    pub fn is_polling_active(&self) -> bool {
        self.app.is_busy() || self.app.safety.restore_points_loading || self.app.safety.is_restoring
    }

    pub fn desired_poll_interval(&self) -> Duration {
        if self.is_polling_active() {
            BUSY_POLL
        } else {
            IDLE_POLL
        }
    }

    pub fn update_poll_interval(&self) {
        if let Some(timer) = &self.poll_timer {
            let desired = self.desired_poll_interval();
            if timer.interval() != desired {
                timer.set_interval(desired);
            }
        }
    }

    // Weak reference avoids an `Rc` cycle: runtime -> poll_timer -> closure -> runtime.
    pub(crate) fn install_poll_timer(runtime: &Rc<RefCell<Self>>, window: &MainWindow) {
        let timer = Rc::new(Timer::default());
        runtime.borrow_mut().poll_timer = Some(Rc::clone(&timer));
        let initial = runtime.borrow().desired_poll_interval();
        let (rt_weak, win_weak) = (Rc::downgrade(runtime), window.as_weak());
        timer.start(TimerMode::Repeated, initial, move || {
            let (Some(win), Some(rt)) = (win_weak.upgrade(), rt_weak.upgrade()) else {
                return;
            };
            let mut rt = rt.borrow_mut();
            let minimized = window::is_minimized(win.window(), rt.hwnd);
            rt.poll_tick_with_minimized(&win, minimized);
        });
    }

    pub(crate) fn poll_tick_with_minimized(&mut self, window: &MainWindow, minimized: bool) {
        self.tick_logic();
        let restored = self.was_minimized && !minimized;
        self.was_minimized = minimized;
        let appearance = self.appearance.sample(self.app.config.theme);
        // Skip 40 ms repaints only while iconic and busy so restored windows never show stale state.
        if !(minimized && self.is_polling_active()) || restored {
            let Self { app, ui, .. } = self;
            bridge::sync_to_window(window, app, &appearance, ui);
        } else {
            self.ui.sync_pending = true;
        }
        self.sync_platform_state_with(window, appearance);
    }

    pub(crate) fn sync_all(&mut self, window: &MainWindow) {
        let appearance = self.appearance.sample(self.app.config.theme);
        let Self { app, ui, .. } = self;
        bridge::sync_to_window(window, app, &appearance, ui);
        self.sync_platform_state_with(window, appearance);
    }

    pub(crate) fn clear_poll_timer(&mut self) {
        if let Some(timer) = self.poll_timer.take() {
            timer.stop();
        }
    }

    pub fn tick_logic(&mut self) {
        self.app.process_background_events();
        self.taskbar.show(taskbar::Progress::of(&self.app));
    }

    pub fn handle_close_request(&mut self) -> CloseRequestResponse {
        if self.app.is_mutating() {
            self.app.request_quit();
            CloseRequestResponse::KeepWindowShown
        } else {
            CloseRequestResponse::HideWindow
        }
    }

    /// Attach HWND-dependent Win32 chrome once the OS window exists; no-op headless.
    pub fn attach_native_window(&mut self, window: &MainWindow) -> bool {
        if self.hwnd.is_some() {
            return true;
        }
        let Some(hwnd) = window::hwnd_from_window(window.window()) else {
            return false;
        };
        self.hwnd = Some(hwnd);
        self.taskbar.attach_hwnd(hwnd);
        self.window_icons = window::apply_window_icon(hwnd);
        self.appearance.invalidate_applied();
        self.window_lock.invalidate();
        true
    }

    pub fn persist_geometry_once(&mut self, window: &MainWindow) {
        if self.geometry_saved || !self.app.host.persistence_enabled() {
            return;
        }
        self.geometry_saved = true;
        let current = window::current_geometry(window.window(), self.hwnd);
        if let Some(geom) = self
            .window_lock
            .geometry_to_persist(self.app.config.advanced_mode, current)
            && geom.is_valid()
            && let Ok(json) = serde_json::to_string_pretty(&geom)
        {
            let _ = self.app.host.save_window_geometry(json.as_bytes());
        }
    }

    pub fn sync_platform_state(&mut self, window: &MainWindow) {
        let appearance = self.appearance.sample(self.app.config.theme);
        self.sync_platform_state_with(window, appearance);
    }

    fn sync_platform_state_with(
        &mut self,
        window: &MainWindow,
        appearance: motion::AppearanceState,
    ) {
        self.attach_native_window(window);
        apply_appearance_globals(window, appearance);
        if let Some(dark) = self.appearance.take_dark_mode_change(appearance.dark_mode)
            && let Some(hwnd) = self.hwnd
        {
            window::apply_dwm_dark_titlebar(hwnd, dark);
        }
        if !window::is_minimized(window.window(), self.hwnd) {
            let current = window::current_geometry(window.window(), self.hwnd);
            let commands = self
                .window_lock
                .commands(self.app.config.advanced_mode, current);
            if !commands.is_empty() {
                window::apply_commands(window.window(), self.hwnd, &commands);
            }
        }
        self.update_poll_interval();
        if self.app.should_quit {
            self.persist_geometry_once(window);
            let _ = window.hide();
            let _ = slint::quit_event_loop();
        }
    }
}

pub fn run_native() -> Result<(), slint::PlatformError> {
    slint::BackendSelector::new()
        .backend_name("winit".into())
        .renderer_name("software".into())
        .select()?;

    let main_window = MainWindow::new()?;
    let mut app = App::from_disk(Arc::new(RealDesktopHost::new()));
    app.clean_up_legacy_registrations();
    app.start_update_check();
    app.start_crash_check();

    let mut runtime_state = WinMedicRuntime::from_app(app, taskbar::Taskbar::inert());
    runtime_state.window_lock = window::WindowLock::remembering(window::PersistedGeometry::load());
    let runtime = Rc::new(RefCell::new(runtime_state));

    bridge::bind_callbacks(&main_window, Rc::clone(&runtime));
    {
        let mut rt = runtime.borrow_mut();
        let theme = rt.app.config.theme;
        let appearance = rt.appearance.sample(theme);
        let WinMedicRuntime { app, ui, .. } = &mut *rt;
        bridge::sync_to_window(&main_window, app, &appearance, ui);
    }

    let (rt, weak) = (Rc::clone(&runtime), main_window.as_weak());
    main_window.window().on_close_requested(move || {
        let mut rt = rt.borrow_mut();
        let response = rt.handle_close_request();
        if let Some(win) = weak.upgrade() {
            if response == CloseRequestResponse::KeepWindowShown {
                rt.sync_all(&win);
            } else {
                rt.persist_geometry_once(&win);
            }
        }
        response
    });

    // Show first so winit creates the native HWND before DWM/taskbar/icon setup.
    main_window.show()?;
    runtime.borrow_mut().sync_platform_state(&main_window);
    let (rt, weak) = (Rc::clone(&runtime), main_window.as_weak());
    Timer::single_shot(Duration::ZERO, move || {
        if let Some(win) = weak.upgrade() {
            rt.borrow_mut().sync_platform_state(&win);
        }
    });

    WinMedicRuntime::install_poll_timer(&runtime, &main_window);
    let run_result = slint::run_event_loop();
    runtime.borrow_mut().persist_geometry_once(&main_window);
    runtime.borrow_mut().clear_poll_timer();
    let _ = main_window.hide();
    run_result
}

#[cfg(test)]
mod tests;
