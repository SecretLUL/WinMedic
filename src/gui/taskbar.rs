//! How far a scan, a repair run, a registry restore, or an update's download
//! got, on WinMedic's taskbar button.
//!
//! A scan takes minutes and a repair run can take a quarter of an hour, and a
//! window nobody watches that long gets minimised. Windows lets a taskbar
//! button carry a progress bar for exactly that (`ITaskbarList3`): the button
//! fills as the run gets on, turns amber when paused on a confirmation prompt
//! or red when a repair fails, and clears once the run is over.
//!
//! In Slint's winit backend, the native Win32 HWND is only guaranteed to exist
//! **after `window.show()`** and the event loop begins. [`Taskbar`] therefore
//! starts inert via [`Taskbar::inert`] and attaches once the HWND is available
//! via [`Taskbar::attach`] or [`Taskbar::attach_hwnd`].

use crate::app::App;
use raw_window_handle::HasWindowHandle;

/// What the taskbar button shows (`TBPFLAG` + percentage).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    /// Nothing runs: no bar (`TBPF_NOPROGRESS`).
    None,
    /// A run with no measurable fraction yet, such as a restore point,
    /// registry rollback, or update setup (`TBPF_INDETERMINATE`).
    Indeterminate,
    /// A healthy run this many percent along (`TBPF_NORMAL`, `1..=100`).
    Normal(u8),
    /// A run waiting on user confirmation (`TBPF_PAUSED`, `0..=100`).
    Paused(u8),
    /// A repair run that has recorded at least one failure (`TBPF_ERROR`, `1..=100`).
    Error(u8),
}

impl Progress {
    /// Convert a fractional progress (`0.0..=1.0`) into [`Self::Indeterminate`]
    /// at `0%` or [`Self::Normal`] for `1..=100%`.
    pub fn from_fraction(fraction: f32) -> Self {
        let percent = Self::fraction_to_percent(fraction);
        if percent == 0 {
            Self::Indeterminate
        } else {
            Self::Normal(percent)
        }
    }

    fn fraction_to_percent(fraction: f32) -> u8 {
        if !fraction.is_finite() {
            return 0;
        }
        (fraction.clamp(0.0, 1.0) * 100.0).round() as u8
    }

    /// The bar for what `app` is doing: the same fraction the window's own
    /// progress bar shows.
    pub fn of(app: &App) -> Self {
        if app.scan.is_scanning {
            let percent = Self::fraction_to_percent(f32::from(app.scan.overall_progress) / 100.0);
            if app.pending_confirm.is_some() {
                return Self::Paused(percent.max(1));
            }
            return if percent == 0 {
                Self::Indeterminate
            } else {
                Self::Normal(percent)
            };
        }

        if app.repair.is_fixing {
            let percent = Self::fraction_to_percent(app.repair_fraction());
            if app.pending_confirm.is_some() {
                return Self::Paused(percent.max(1));
            }
            if app.repair.failed_count > 0 {
                return Self::Error(percent.max(1));
            }
            return if percent == 0 {
                Self::Indeterminate
            } else {
                Self::Normal(percent)
            };
        }

        if app.safety.is_restoring {
            return Self::Indeterminate;
        }

        if app.is_updating {
            // The steps around the download take a second or two and have
            // nothing to measure: an indeterminate bar keeps moving.
            return match app.update_download_fraction() {
                Some(fraction) => Self::from_fraction(fraction),
                None => Self::Indeterminate,
            };
        }

        Self::None
    }
}

/// The taskbar button of WinMedic's window.
///
/// Completely inert when no Win32 HWND is attached (headless runs, unit tests,
/// or before `window.show()` creates the native window).
pub struct Taskbar {
    button: Option<com::Button>,
    shown: Progress,
}

impl Taskbar {
    /// An inert taskbar handle that tracks [`Progress`] state without talking
    /// to COM or Win32.
    pub fn inert() -> Self {
        Self {
            button: None,
            shown: Progress::None,
        }
    }

    /// The button of `window`. Without one to talk to — a window handle that
    /// is not Win32, a window not yet shown, or a shell with no taskbar — it
    /// stays inert.
    pub fn of(window: &impl HasWindowHandle) -> Self {
        let mut taskbar = Self::inert();
        taskbar.attach(window);
        taskbar
    }

    /// Attach `ITaskbarList3` to `window` once its Win32 HWND exists (after
    /// `window.show()`). Returns `true` when attached (including if already
    /// attached).
    pub fn attach(&mut self, window: &impl HasWindowHandle) -> bool {
        if self.button.is_some() {
            return true;
        }
        match window.window_handle().map(|handle| handle.as_raw()) {
            #[cfg(windows)]
            Ok(raw_window_handle::RawWindowHandle::Win32(handle)) => {
                self.attach_hwnd(handle.hwnd.get())
            }
            _ => false,
        }
    }

    /// Attach `ITaskbarList3` directly to a raw Win32 HWND. Safe no-op for a
    /// null handle or on non-Windows.
    pub fn attach_hwnd(&mut self, hwnd: isize) -> bool {
        if self.button.is_some() {
            return true;
        }
        if hwnd == 0 {
            return false;
        }
        #[cfg(windows)]
        {
            if let Some(button) = com::Button::new(hwnd) {
                if self.shown != Progress::None {
                    button.show(self.shown);
                }
                self.button = Some(button);
                return true;
            }
        }
        false
    }

    /// Whether a live Win32 `ITaskbarList3` button is currently attached.
    pub fn is_attached(&self) -> bool {
        self.button.is_some()
    }

    /// The most recent [`Progress`] pushed to this taskbar tracker.
    pub fn shown(&self) -> Progress {
        self.shown
    }

    /// Show `progress`. Called on every tick, it talks to the taskbar only when
    /// the state or percentage actually changes.
    ///
    /// Windows drops a bar set before the button exists, in a window's first
    /// moments, and when Explorer restarts. Neither costs a run its bar: one
    /// starts only when the user asks, and a bar lost to Explorer comes back
    /// with the run's next step.
    pub fn show(&mut self, progress: Progress) {
        if progress == self.shown {
            return;
        }
        self.shown = progress;
        if let Some(button) = &self.button {
            button.show(progress);
        }
    }
}

#[cfg(windows)]
mod com {
    use super::Progress;
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::HWND;
    use windows_sys::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
        CoUninitialize,
    };
    use windows_sys::Win32::UI::Shell::{
        TBPF_ERROR, TBPF_INDETERMINATE, TBPF_NOPROGRESS, TBPF_NORMAL, TBPF_PAUSED, TBPFLAG,
        TaskbarList,
    };
    use windows_sys::core::{GUID, HRESULT};

    /// `ITaskbarList3`, as shobjidl_core.h declares it.
    const IID_ITASKBARLIST3: GUID = GUID::from_u128(0xea1afb91_9e28_4b86_90e9_9e9f8a5eefaf);

    /// `ITaskbarList3`'s function table as far as the entries used here, in
    /// the order the header declares them: `IUnknown`, `ITaskbarList`,
    /// `ITaskbarList2`, then its own. windows-sys has the class and the flags
    /// but no COM interfaces.
    #[repr(C)]
    struct Vtbl {
        /// `QueryInterface`, `AddRef`.
        _unknown: [usize; 2],
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        hr_init: unsafe extern "system" fn(*mut c_void) -> HRESULT,
        /// `AddTab`, `DeleteTab`, `ActivateTab`, `SetActiveAlt`,
        /// `MarkFullscreenWindow`.
        _tabs: [usize; 5],
        set_progress_value: unsafe extern "system" fn(*mut c_void, HWND, u64, u64) -> HRESULT,
        set_progress_state: unsafe extern "system" fn(*mut c_void, HWND, TBPFLAG) -> HRESULT,
    }

    /// An `ITaskbarList3` on one window, used from the window's thread.
    pub(super) struct Button {
        list: *mut c_void,
        window: HWND,
        /// Whether `CoInitializeEx` succeeded and wants its `CoUninitialize`.
        com: bool,
    }

    impl Button {
        /// The button of the window `hwnd` names.
        pub(super) fn new(hwnd: isize) -> Option<Self> {
            if hwnd == 0 {
                return None;
            }
            let mut button = Self {
                list: std::ptr::null_mut(),
                window: hwnd as HWND,
                com: false,
            };
            // winit has usually initialised COM on the window's thread
            // already, for drag and drop; then this only counts it once more.
            button.com =
                unsafe { CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED as u32) } >= 0;
            let created = unsafe {
                CoCreateInstance(
                    &TaskbarList,
                    std::ptr::null_mut(),
                    CLSCTX_INPROC_SERVER,
                    &IID_ITASKBARLIST3,
                    &mut button.list,
                )
            };
            if created < 0 {
                button.list = std::ptr::null_mut();
                return None;
            }
            if button.list.is_null() || unsafe { (button.vtbl().hr_init)(button.list) } < 0 {
                return None;
            }
            Some(button)
        }

        fn vtbl(&self) -> &Vtbl {
            // A COM object starts with a pointer to its function table.
            unsafe { &**(self.list as *const *const Vtbl) }
        }

        /// Put `progress` on the button. A failure leaves the button as it
        /// was: the bar is a courtesy, nothing depends on it.
        pub(super) fn show(&self, progress: Progress) {
            let vtbl = self.vtbl();
            unsafe {
                match progress {
                    Progress::None => {
                        (vtbl.set_progress_state)(self.list, self.window, TBPF_NOPROGRESS);
                    }
                    Progress::Indeterminate => {
                        (vtbl.set_progress_state)(self.list, self.window, TBPF_INDETERMINATE);
                    }
                    Progress::Normal(percent) => {
                        let clamped = u64::from(percent.min(100));
                        (vtbl.set_progress_state)(self.list, self.window, TBPF_NORMAL);
                        (vtbl.set_progress_value)(self.list, self.window, clamped, 100);
                    }
                    Progress::Paused(percent) => {
                        let clamped = u64::from(percent.min(100));
                        // SetProgressValue resets state to TBPF_NORMAL when leaving
                        // indeterminate/none, so set value first and TBPF_PAUSED second.
                        (vtbl.set_progress_value)(self.list, self.window, clamped, 100);
                        (vtbl.set_progress_state)(self.list, self.window, TBPF_PAUSED);
                    }
                    Progress::Error(percent) => {
                        let clamped = u64::from(percent.min(100));
                        (vtbl.set_progress_value)(self.list, self.window, clamped, 100);
                        (vtbl.set_progress_state)(self.list, self.window, TBPF_ERROR);
                    }
                }
            }
        }
    }

    impl Drop for Button {
        fn drop(&mut self) {
            if !self.list.is_null() {
                unsafe { (self.vtbl().release)(self.list) };
            }
            if self.com {
                unsafe { CoUninitialize() };
            }
        }
    }
}

#[cfg(not(windows))]
mod com {
    pub(super) struct Button;

    impl Button {
        pub(super) fn show(&self, _: super::Progress) {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::ConfirmRequest;

    /// The button follows the window's own bar: nothing while idle, a moving
    /// bar until a run has got anywhere, then how far it got.
    #[test]
    fn the_button_shows_how_far_a_scan_or_a_repair_run_got() {
        let mut app = App::new();
        assert_eq!(Progress::of(&app), Progress::None);

        app.scan.is_scanning = true;
        assert_eq!(Progress::of(&app), Progress::Indeterminate);
        app.scan.overall_progress = 40;
        assert_eq!(Progress::of(&app), Progress::Normal(40));

        app.scan.is_scanning = false;
        app.repair.is_fixing = true;
        app.repair.total_to_fix = 4;
        assert_eq!(Progress::of(&app), Progress::Indeterminate);
        app.repair.fixed_count = 1;
        assert_eq!(Progress::of(&app), Progress::Normal(25));

        app.repair.is_fixing = false;
        assert_eq!(Progress::of(&app), Progress::None);
    }

    /// Repair failures switch the taskbar bar to Error, and an active
    /// confirmation prompt switches it to Paused.
    #[test]
    fn taskbar_reports_error_paused_and_restore_states() {
        let mut app = App::new();
        app.repair.is_fixing = true;
        app.repair.total_to_fix = 4;
        app.repair.fixed_count = 1;
        app.repair.failed_count = 1;
        assert_eq!(Progress::of(&app), Progress::Error(50));

        app.pending_confirm = Some(ConfirmRequest::RepairWithoutRestorePoint {
            reason: "VSS unavailable".to_string(),
        });
        assert_eq!(Progress::of(&app), Progress::Paused(50));

        app.pending_confirm = None;
        app.repair.is_fixing = false;
        app.safety.is_restoring = true;
        assert_eq!(Progress::of(&app), Progress::Indeterminate);

        app.safety.is_restoring = false;
        assert_eq!(Progress::of(&app), Progress::None);
    }

    /// An update is watched the same way: the download fills the button,
    /// and the steps without a measure keep it moving.
    #[test]
    fn the_button_shows_how_far_an_updates_download_got() {
        let mut app = App::new();
        app.is_updating = true;
        assert_eq!(Progress::of(&app), Progress::Indeterminate);

        app.update.download = Some((4_000_000, 16_000_000));
        assert_eq!(Progress::of(&app), Progress::Normal(25));
        app.update.download = Some((16_000_000, 16_000_000));
        assert_eq!(Progress::of(&app), Progress::Normal(100));

        // A release that does not say how large the file is.
        app.update.download = Some((4_000_000, 0));
        assert_eq!(Progress::of(&app), Progress::Indeterminate);

        // A scan that runs meanwhile is what the button shows.
        app.scan.is_scanning = true;
        app.scan.overall_progress = 40;
        assert_eq!(Progress::of(&app), Progress::Normal(40));

        app.scan.is_scanning = false;
        app.is_updating = false;
        assert_eq!(Progress::of(&app), Progress::None);
    }

    #[test]
    fn inert_taskbar_tracks_state_safely_without_hwnd() {
        let mut taskbar = Taskbar::inert();
        assert!(!taskbar.is_attached());
        assert!(!taskbar.attach_hwnd(0));
        assert_eq!(taskbar.shown(), Progress::None);

        taskbar.show(Progress::Indeterminate);
        assert_eq!(taskbar.shown(), Progress::Indeterminate);
        taskbar.show(Progress::Normal(60));
        assert_eq!(taskbar.shown(), Progress::Normal(60));
        taskbar.show(Progress::Error(60));
        assert_eq!(taskbar.shown(), Progress::Error(60));
        taskbar.show(Progress::None);
        assert_eq!(taskbar.shown(), Progress::None);
        assert!(!taskbar.is_attached());
    }
}
