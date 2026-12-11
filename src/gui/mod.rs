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
//! | [`motion`] | Windows animation preference (`reduced-motion`) & easing |
//! | [`taskbar`] | Scan / repair / update progress on the Windows taskbar button |
//! | [`views`] | Disjoint Slint view-model builders (`easy`, `home`, `findings`, `settings`) |
//! | [`window`] | Window size locking for Easy/Advanced mode & DWM titlebar styling |

pub mod bridge;
pub mod keys;
pub mod modals;
pub mod motion;
pub mod taskbar;
pub mod views;
pub mod window;

slint::include_modules!();

use crate::app::App;
use crate::config::ThemePreference;
use slint::{CloseRequestResponse, ComponentHandle, Timer, TimerMode};
use std::cell::RefCell;
use std::rc::Rc;
use std::time::{Duration, Instant};

/// Poll interval while a scan, repair, restore-point lookup, or update runs.
const BUSY_POLL: Duration = Duration::from_millis(40);

/// Interval between external `last_scan.json` checks (WinMedicHelper).
const EXTERNAL_POLL_INTERVAL: Duration = Duration::from_secs(1);

/// Runtime wrapper owned by the GUI event loop.
pub struct WinMedicRuntime {
    pub app: App,
    pub ui: bridge::UiState,
    pub last_poll: Instant,
    pub window_lock: window::WindowLock,
    pub taskbar: taskbar::Taskbar,
}

impl WinMedicRuntime {
    pub fn from_app(app: App, taskbar: taskbar::Taskbar) -> Self {
        Self {
            app,
            ui: bridge::UiState::default(),
            last_poll: Instant::now(),
            window_lock: window::WindowLock::default(),
            taskbar,
        }
    }

    /// Drain channels, poll external scans once per second, and update taskbar progress.
    pub fn tick_logic(&mut self) {
        self.app.process_background_events();
        if self.last_poll.elapsed() >= EXTERNAL_POLL_INTERVAL {
            self.app.poll_external_scan_updates();
            self.last_poll = Instant::now();
        }
        self.taskbar.show(taskbar::Progress::of(&self.app));
    }
}

/// Read Windows' current AppsUseLightTheme preference (read-only).
/// Defaults to dark (`true`) if unavailable.
pub fn system_prefers_dark() -> bool {
    #[cfg(windows)]
    {
        use winreg::RegKey;
        use winreg::enums::HKEY_CURRENT_USER;

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        if let Ok(key) =
            hkcu.open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize")
            && let Ok(val) = key.get_value::<u32, _>("AppsUseLightTheme")
        {
            return val == 0;
        }
        true
    }
    #[cfg(not(windows))]
    {
        true
    }
}

/// Resolve [`ThemePreference`] to an active dark-mode boolean.
pub fn resolve_dark_mode(pref: ThemePreference) -> bool {
    match pref {
        ThemePreference::Dark => true,
        ThemePreference::Light => false,
        ThemePreference::System => system_prefers_dark(),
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

    let mut app = App::from_disk();
    // Only the live desktop front end enables real system actions.
    app.enable_real_system_actions();
    app.reconcile_background_integration();
    app.start_update_check();
    app.start_crash_check();

    let taskbar = taskbar::Taskbar::of(&main_window.window().window_handle());
    let runtime = Rc::new(RefCell::new(WinMedicRuntime::from_app(app, taskbar)));

    bridge::bind_callbacks(&main_window, Rc::clone(&runtime));
    {
        let mut rt = runtime.borrow_mut();
        let WinMedicRuntime { app, ui, .. } = &mut *rt;
        bridge::sync_to_window(&main_window, app, ui);
    }

    // Intercept window close while a mutating operation runs.
    {
        let rt = Rc::clone(&runtime);
        let weak = main_window.as_weak();
        main_window.window().on_close_requested(move || {
            let mut rt = rt.borrow_mut();
            if rt.app.is_mutating() {
                rt.app.request_quit();
                if let Some(win) = weak.upgrade() {
                    let WinMedicRuntime { app, ui, .. } = &mut *rt;
                    bridge::sync_to_window(&win, app, ui);
                }
                CloseRequestResponse::KeepWindowShown
            } else {
                CloseRequestResponse::HideWindow
            }
        });
    }

    // Periodic timer to drain async scan/repair/update/background events.
    let timer = Timer::default();
    {
        let rt = Rc::clone(&runtime);
        let weak = main_window.as_weak();
        timer.start(TimerMode::Repeated, BUSY_POLL, move || {
            let Some(win) = weak.upgrade() else {
                return;
            };
            let mut rt = rt.borrow_mut();
            rt.tick_logic();
            let WinMedicRuntime { app, ui, .. } = &mut *rt;
            bridge::sync_to_window(&win, app, ui);
            if app.should_quit {
                let _ = win.hide();
            }
        });
    }

    main_window.run()
}

#[cfg(test)]
mod tests;
