//! Windows taskbar button progress (`ITaskbarList3`).
//! Starts inert because winit creates the native HWND only after `window.show()`.

use crate::app::App;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    None,
    Indeterminate,
    Normal(u8),
    Paused(u8),
    Error(u8),
}

impl Progress {
    const fn normal_or_indeterminate(percent: u8) -> Self {
        if percent == 0 {
            Self::Indeterminate
        } else {
            Self::Normal(percent)
        }
    }

    fn fraction_to_percent(fraction: f32) -> u8 {
        if fraction.is_finite() {
            (fraction.clamp(0.0, 1.0) * 100.0).round() as u8
        } else {
            0
        }
    }

    pub fn of(app: &App) -> Self {
        if app.scan.is_scanning {
            let pct = Self::fraction_to_percent(f32::from(app.scan.overall_progress) / 100.0);
            return if app.pending_confirm().is_some() {
                Self::Paused(pct.max(1))
            } else {
                Self::normal_or_indeterminate(pct)
            };
        }
        if app.repair.is_fixing {
            let pct = Self::fraction_to_percent(app.repair_fraction());
            return if app.pending_confirm().is_some() {
                Self::Paused(pct.max(1))
            } else if app.repair.failed_count > 0 {
                Self::Error(pct.max(1))
            } else {
                Self::normal_or_indeterminate(pct)
            };
        }
        if app.safety.is_restoring {
            Self::Indeterminate
        } else {
            Self::None
        }
    }
}

pub struct Taskbar {
    button: Option<com::Button>,
    shown: Progress,
}

impl Taskbar {
    pub fn inert() -> Self {
        Self {
            button: None,
            shown: Progress::None,
        }
    }

    pub fn attach_hwnd(&mut self, hwnd: isize) -> bool {
        if self.button.is_some() {
            return true;
        }
        if hwnd == 0 {
            return false;
        }
        #[cfg(windows)]
        if let Some(button) = com::Button::new(hwnd) {
            if self.shown != Progress::None {
                button.show(self.shown);
            }
            self.button = Some(button);
            return true;
        }
        false
    }

    pub fn is_attached(&self) -> bool {
        self.button.is_some()
    }

    pub fn shown(&self) -> Progress {
        self.shown
    }

    // Only calls COM when state or percentage changes.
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

    const IID_ITASKBARLIST3: GUID = GUID::from_u128(0xea1afb91_9e28_4b86_90e9_9e9f8a5eefaf);

    // Partial ITaskbarList3 vtable; windows-sys omits COM interface definitions.
    #[repr(C)]
    struct Vtbl {
        _unknown: [usize; 2],
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        hr_init: unsafe extern "system" fn(*mut c_void) -> HRESULT,
        _tabs: [usize; 5],
        set_progress_value: unsafe extern "system" fn(*mut c_void, HWND, u64, u64) -> HRESULT,
        set_progress_state: unsafe extern "system" fn(*mut c_void, HWND, TBPFLAG) -> HRESULT,
    }

    pub(super) struct Button {
        list: *mut c_void,
        window: HWND,
        com: bool,
    }

    impl Button {
        pub(super) fn new(hwnd: isize) -> Option<Self> {
            if hwnd == 0 {
                return None;
            }
            let mut button = Self {
                list: std::ptr::null_mut(),
                window: hwnd as HWND,
                com: unsafe { CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED as u32) }
                    >= 0,
            };
            let created = unsafe {
                CoCreateInstance(
                    &TaskbarList,
                    std::ptr::null_mut(),
                    CLSCTX_INPROC_SERVER,
                    &IID_ITASKBARLIST3,
                    &mut button.list,
                )
            };
            if created < 0
                || button.list.is_null()
                || unsafe { (button.vtbl().hr_init)(button.list) } < 0
            {
                button.list = std::ptr::null_mut();
                return None;
            }
            Some(button)
        }

        fn vtbl(&self) -> &Vtbl {
            unsafe { &**(self.list as *const *const Vtbl) }
        }

        pub(super) fn show(&self, progress: Progress) {
            let vtbl = self.vtbl();
            let (flag, pct) = match progress {
                Progress::None => (TBPF_NOPROGRESS, None),
                Progress::Indeterminate => (TBPF_INDETERMINATE, None),
                Progress::Normal(p) => (TBPF_NORMAL, Some(p)),
                Progress::Paused(p) => (TBPF_PAUSED, Some(p)),
                Progress::Error(p) => (TBPF_ERROR, Some(p)),
            };
            unsafe {
                // Set value before state so SetProgressValue does not reset Paused/Error to Normal.
                if let Some(p) = pct {
                    (vtbl.set_progress_value)(self.list, self.window, u64::from(p.min(100)), 100);
                }
                (vtbl.set_progress_state)(self.list, self.window, flag);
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

    #[test]
    fn progress_projects_scan_repair_error_paused_restore_states() {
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
        app.repair.failed_count = 1;
        assert_eq!(Progress::of(&app), Progress::Error(50));
        app.open_confirm(ConfirmRequest::RepairWithoutRestorePoint {
            reason: "VSS".into(),
        });
        assert_eq!(Progress::of(&app), Progress::Paused(50));
        app.dismiss_confirm();
        app.repair.is_fixing = false;

        app.safety.is_restoring = true;
        assert_eq!(Progress::of(&app), Progress::Indeterminate);
    }
}
