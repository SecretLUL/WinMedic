//! The desktop front end, powered by Slint (=1.19.1, pure-CPU software renderer)
//! in the Windows 11 Fluent Petrol/Teal design.
//!
//! [`crate::app::App`] and [`crate::engine`] remain 100% free of Slint types.
//!
//! | Module | Responsibility |
//! | --- | --- |
//! | [`bridge`] | State sync between `App` and Slint `MainWindow` + typed callbacks |
//! | [`keys`] | Slint key events into toolkit-neutral [`crate::app::Key`] |
//! | [`modals`] | Stacked modal projection (Confirm, Crash, Usage, SettingInput, Help) |
//! | [`motion`] | Windows animation preference (`reduced-motion`) & live system theme |
//! | [`taskbar`] | Scan / repair / update progress on the Windows taskbar button |
//! | [`views`] | Disjoint Slint view-model builders (`easy`, `home`, `findings`, `settings`) |
//! | [`window`] | Easy-mode lock, Advanced geometry JSON, Win32 icon & DWM titlebar |

pub mod bridge;
pub mod keys;
pub mod modals;
pub mod motion;
pub mod taskbar;
pub mod views;
pub mod window;

slint::include_modules!();

pub use motion::{resolve_dark_mode, system_prefers_dark};

use crate::app::{App, RealDesktopHost};
use slint::{CloseRequestResponse, ComponentHandle, Timer, TimerMode};
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

/// Poll interval while a scan, repair, restore, restore-point lookup, or update runs.
pub const BUSY_POLL: Duration = Duration::from_millis(40);

/// Poll interval while the app is idle (live Windows theme changes and deferred
/// background results, without CPU spin).
pub const IDLE_POLL: Duration = Duration::from_secs(1);

/// Runtime wrapper owned by the GUI event loop.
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

impl WinMedicRuntime {
    pub fn from_app(app: App, taskbar: taskbar::Taskbar) -> Self {
        Self {
            app,
            ui: bridge::UiState::default(),
            window_lock: window::WindowLock::default(),
            taskbar,
            appearance: motion::AppearanceWatcher::new(),
            hwnd: None,
            window_icons: None,
            poll_timer: None,
            was_minimized: false,
            geometry_saved: false,
        }
    }

    /// True while a scan, repair, registry restore, restore-point lookup, or
    /// update is actively running and needs 40 ms polling.
    pub fn is_polling_active(&self) -> bool {
        self.app.is_busy()
            || self.app.is_updating
            || self.app.safety.restore_points_loading
            || self.app.safety.is_restoring
    }

    /// Adaptive polling cadence: `40 ms` while active, `1 s` while idle.
    pub fn desired_poll_interval(&self) -> Duration {
        if self.is_polling_active() {
            BUSY_POLL
        } else {
            IDLE_POLL
        }
    }

    /// Adjust the Slint polling timer interval only when the active/idle state
    /// actually changes.
    pub fn update_poll_interval(&self) {
        if let Some(timer) = &self.poll_timer {
            let desired = self.desired_poll_interval();
            if timer.interval() != desired {
                timer.set_interval(desired);
            }
        }
    }

    /// Attach the adaptive polling timer using a `Weak` reference to `runtime`
    /// so `runtime -> poll_timer -> closure` cannot form an `Rc` cycle.
    pub(crate) fn install_poll_timer(runtime: &Rc<RefCell<Self>>, window: &MainWindow) {
        let timer = Rc::new(Timer::default());
        runtime.borrow_mut().poll_timer = Some(Rc::clone(&timer));
        let initial_interval = runtime.borrow().desired_poll_interval();
        let rt_weak = Rc::downgrade(runtime);
        let win_weak = window.as_weak();
        timer.start(TimerMode::Repeated, initial_interval, move || {
            let (Some(win), Some(rt)) = (win_weak.upgrade(), rt_weak.upgrade()) else {
                return;
            };
            let mut rt = rt.borrow_mut();
            let minimized = window::is_minimized(win.window(), rt.hwnd);
            rt.poll_tick_with_minimized(&win, minimized);
        });
    }

    /// Execute one poll tick with an explicit `minimized` state (used by both
    /// the live polling timer and off-screen tests).
    pub(crate) fn poll_tick_with_minimized(&mut self, window: &MainWindow, minimized: bool) {
        self.tick_logic();

        let restored = self.was_minimized && !minimized;
        self.was_minimized = minimized;
        let appearance = self.appearance.sample(self.app.config.theme);

        // Skip 40 ms progress repaints only while iconic AND actively polling.
        // Idle ticks and the tick where a scan/repair/restore/update finishes still sync to
        // Slint immediately so restored windows never display frozen busy
        // state, miss modals, or fire callbacks with stale issue indices.
        let skip_sync = minimized && self.is_polling_active();
        if !skip_sync || restored {
            let WinMedicRuntime { app, ui, .. } = self;
            bridge::sync_to_window(window, app, &appearance, ui);
        } else {
            self.ui.sync_pending = true;
        }
        self.sync_platform_state_with(window, appearance);
    }

    /// Project read-only [`App`] state and throttled [`motion::AppearanceState`]
    /// into `window`, then synchronize native platform state.
    pub(crate) fn sync_all(&mut self, window: &MainWindow) {
        let appearance = self.appearance.sample(self.app.config.theme);
        {
            let WinMedicRuntime { app, ui, .. } = self;
            bridge::sync_to_window(window, app, &appearance, ui);
        }
        self.sync_platform_state_with(window, appearance);
    }

    /// Stop and release the polling timer on shutdown so `WinMedicRuntime`
    /// drops cleanly when the event loop exits.
    pub(crate) fn clear_poll_timer(&mut self) {
        if let Some(timer) = self.poll_timer.take() {
            timer.stop();
        }
    }

    /// Drain channels and update taskbar progress.
    pub fn tick_logic(&mut self) {
        self.app.process_background_events();
        self.taskbar.show(taskbar::Progress::of(&self.app));
    }

    /// Close-guard policy: block closing while a mutating operation (repair,
    /// registry restore, or update install) is in flight and initiate the
    /// graceful stop/quit flow instead.
    pub fn handle_close_request(&mut self) -> CloseRequestResponse {
        if self.app.is_mutating() {
            self.app.request_quit();
            CloseRequestResponse::KeepWindowShown
        } else {
            CloseRequestResponse::HideWindow
        }
    }

    /// Attach HWND-dependent Win32 integrations (`ITaskbarList3`, window icon,
    /// DWM titlebar, and window style locking) once the OS window exists after
    /// `window.show()`. Safe no-op in headless/off-screen runs.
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

    /// Persist the Advanced-Mode window geometry to `window_geometry.json` at
    /// most once per session, and only when disk persistence is enabled.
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

    /// Synchronize native platform state (HWND attach, DWM dark/light titlebar,
    /// reduced-motion, Easy/Advanced window lock, adaptive poll cadence, and
    /// deferred quit) with `window`.
    ///
    /// Called automatically on startup and every timer tick, and can also be
    /// called immediately after `bridge::sync_to_window` from UI callbacks.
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

        let theme = window.global::<Theme>();
        if theme.get_dark_mode() != appearance.dark_mode {
            theme.set_dark_mode(appearance.dark_mode);
        }
        let reduced = appearance.motion.is_reduced();
        if theme.get_reduced_motion() != reduced {
            theme.set_reduced_motion(reduced);
        }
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

/// Start the native WinMedic Slint window using the explicit winit + software
/// renderer backend.
pub fn run_native() -> Result<(), slint::PlatformError> {
    slint::BackendSelector::new()
        .backend_name("winit".into())
        .renderer_name("software".into())
        .select()?;

    let main_window = MainWindow::new()?;

    // Only the live desktop front end constructs `RealDesktopHost`, injected
    // once at `App` creation (single engine & backup initialization).
    let mut app = App::from_disk(Arc::new(RealDesktopHost::new()));
    app.clean_up_legacy_registrations();
    app.start_update_check();
    app.start_crash_check();

    // Load saved Advanced-Mode geometry from disk; Taskbar starts inert and
    // attaches after `main_window.show()` once the Win32 HWND exists.
    let saved_geometry = window::PersistedGeometry::load();
    let mut runtime_state = WinMedicRuntime::from_app(app, taskbar::Taskbar::inert());
    runtime_state.window_lock = window::WindowLock::remembering(saved_geometry);
    let runtime = Rc::new(RefCell::new(runtime_state));

    bridge::bind_callbacks(&main_window, Rc::clone(&runtime));
    {
        let mut rt = runtime.borrow_mut();
        let theme = rt.app.config.theme;
        let appearance = rt.appearance.sample(theme);
        let WinMedicRuntime { app, ui, .. } = &mut *rt;
        bridge::sync_to_window(&main_window, app, &appearance, ui);
    }

    // Intercept window close while a mutating operation runs; persist window
    // geometry when closing is allowed.
    {
        let rt = Rc::clone(&runtime);
        let weak = main_window.as_weak();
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
    }

    // Show the window first so winit creates the native Win32 HWND, then
    // initialize ITaskbarList3, DWM dark/light titlebar, icon, and geometry.
    main_window.show()?;
    runtime.borrow_mut().sync_platform_state(&main_window);
    {
        let rt = Rc::clone(&runtime);
        let weak = main_window.as_weak();
        Timer::single_shot(Duration::ZERO, move || {
            if let Some(win) = weak.upgrade() {
                rt.borrow_mut().sync_platform_state(&win);
            }
        });
    }

    // Adaptive polling timer: 40 ms while active (scan/repair/restore/update),
    // 1 s while idle. Continues draining channels and updating taskbar progress
    // while minimized without forcing software repaints while iconic.
    WinMedicRuntime::install_poll_timer(&runtime, &main_window);

    let run_result = slint::run_event_loop();
    runtime.borrow_mut().persist_geometry_once(&main_window);
    runtime.borrow_mut().clear_poll_timer();
    let _ = main_window.hide();
    run_result
}

#[cfg(test)]
mod tests;
