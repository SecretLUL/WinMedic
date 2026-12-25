//! Native windowing, Easy-Mode size lock, Advanced-Mode geometry persistence,
//! DWM dark/light titlebar, and embedded window icons.

use crate::config::AppConfig;
use serde::{Deserialize, Serialize};
use slint::{LogicalSize, PhysicalPosition};
use std::path::{Path, PathBuf};

pub const MIN_SIZE: (f32, f32) = (960.0, 640.0);
pub const GEOMETRY_FILE_NAME: &str = "window_geometry.json";
pub const MAX_GEOMETRY_BYTES: u64 = 64 * 1024;
const WINDOW_CHROME: (f32, f32) = (16.0, 40.0);
const MAX_DIMENSION: f32 = 16384.0;
const MAX_COORD: i32 = 32768;
const MINIMIZED_COORD_THRESHOLD: i32 = -30000;
const EMBEDDED_ICON_ICO: &[u8] = include_bytes!("../../assets/icon.ico");

fn is_sane_coord(v: i32) -> bool {
    v > MINIMIZED_COORD_THRESHOLD && (-MAX_COORD..=MAX_COORD).contains(&v)
}

fn sanitize_scale(scale: f32) -> f32 {
    if scale.is_finite() && scale > 0.1 {
        scale
    } else {
        1.0
    }
}

/// Physical desktop rectangle (negative coordinates allowed on secondary monitors).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhysicalRect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

impl PhysicalRect {
    pub const fn width(self) -> i32 {
        self.right.saturating_sub(self.left)
    }
    pub const fn height(self) -> i32 {
        self.bottom.saturating_sub(self.top)
    }
    pub fn logical_size(self, scale: f32) -> (f32, f32) {
        let s = sanitize_scale(scale);
        (
            (self.width().max(0) as f32) / s,
            (self.height().max(0) as f32) / s,
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct PersistedGeometry {
    pub width: f32,
    pub height: f32,
    pub x: Option<i32>,
    pub y: Option<i32>,
    pub maximized: bool,
}

impl PersistedGeometry {
    pub fn is_valid(&self) -> bool {
        let sane_dim = |v: f32, least: f32| v.is_finite() && (least..=MAX_DIMENSION).contains(&v);
        let sane_pos = match (self.x, self.y) {
            (Some(x), Some(y)) => is_sane_coord(x) && is_sane_coord(y),
            (None, None) => true,
            _ => false,
        };
        sane_dim(self.width, MIN_SIZE.0) && sane_dim(self.height, MIN_SIZE.1) && sane_pos
    }

    pub fn load_from(path: &Path) -> Option<Self> {
        let raw =
            crate::utils::fs_stats::read_to_string_bounded_no_follow(path, MAX_GEOMETRY_BYTES)
                .ok()?;
        let parsed: Self =
            serde_json::from_str(raw.strip_prefix('\u{feff}').unwrap_or(&raw)).ok()?;
        parsed.is_valid().then_some(parsed)
    }

    pub fn load() -> Option<Self> {
        Self::load_from(&geometry_path())
    }

    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        if !self.is_valid() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing to persist invalid window geometry",
            ));
        }
        crate::utils::fs_stats::write_atomic_no_follow(
            path,
            serde_json::to_string_pretty(self)?.as_bytes(),
        )
    }

    pub fn clamped_to(self, work_area: PhysicalRect, scale: f32) -> Self {
        let s = sanitize_scale(scale);
        let (wa_w, wa_h) = work_area.logical_size(s);
        let max_inner_w = (wa_w - WINDOW_CHROME.0).max(1.0);
        let max_inner_h = (wa_h - WINDOW_CHROME.1).max(1.0);
        let width = self.width.clamp(MIN_SIZE.0.min(max_inner_w), max_inner_w);
        let height = self.height.clamp(MIN_SIZE.1.min(max_inner_h), max_inner_h);
        let outer_w = ((width + WINDOW_CHROME.0) * s).round() as i32;
        let outer_h = ((height + WINDOW_CHROME.1) * s).round() as i32;
        let (x, y) = match (self.x, self.y) {
            (Some(px), Some(py)) => (
                Some(px.clamp(
                    work_area.left,
                    work_area.right.saturating_sub(outer_w).max(work_area.left),
                )),
                Some(py.clamp(
                    work_area.top,
                    work_area.bottom.saturating_sub(outer_h).max(work_area.top),
                )),
            ),
            _ => (None, None),
        };
        Self {
            width,
            height,
            x,
            y,
            maximized: self.maximized,
        }
    }
}

pub fn geometry_path() -> PathBuf {
    AppConfig::config_path()
        .parent()
        .map(|d| d.join(GEOMETRY_FILE_NAME))
        .unwrap_or_else(|| crate::utils::known_folders::app_data_dir().join(GEOMETRY_FILE_NAME))
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Geometry {
    pub size: (f32, f32),
    pub position: Option<(i32, i32)>,
    pub maximized: bool,
    pub monitor: Option<(f32, f32)>,
    pub work_area_physical: Option<PhysicalRect>,
    pub scale: f32,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum WindowCommand {
    InnerSize((f32, f32)),
    Position((i32, i32)),
    Resizable(bool),
    Maximized(bool),
    EnableMaximizeButton(bool),
}

impl Geometry {
    pub fn min_size_fits(&self) -> bool {
        self.monitor.is_none_or(|(wx, wy)| {
            wx >= MIN_SIZE.0 + WINDOW_CHROME.0 && wy >= MIN_SIZE.1 + WINDOW_CHROME.1
        })
    }

    pub fn to_persisted(&self) -> Option<PersistedGeometry> {
        let candidate = PersistedGeometry {
            width: self.size.0.round().max(MIN_SIZE.0),
            height: self.size.1.round().max(MIN_SIZE.1),
            x: self.position.map(|(x, _)| x),
            y: self.position.map(|(_, y)| y),
            maximized: self.maximized,
        };
        candidate.is_valid().then_some(candidate)
    }
}

#[derive(Debug, Default)]
pub struct WindowLock {
    applied: Option<(bool, bool, f32)>,
    before_lock: Option<PersistedGeometry>,
}

impl WindowLock {
    pub fn remembering(advanced_window: Option<PersistedGeometry>) -> Self {
        Self {
            applied: None,
            before_lock: advanced_window.filter(PersistedGeometry::is_valid),
        }
    }

    pub fn kept(&self) -> Option<PersistedGeometry> {
        self.before_lock
    }

    /// In Easy mode, keep remembered Advanced geometry instead of overwriting with `960x640`.
    pub fn geometry_to_persist(
        &self,
        advanced: bool,
        current: Option<Geometry>,
    ) -> Option<PersistedGeometry> {
        if advanced {
            current.and_then(|g| g.to_persisted()).or(self.before_lock)
        } else {
            self.before_lock
        }
    }

    pub fn invalidate(&mut self) {
        self.applied = None;
    }

    pub fn commands(&mut self, advanced: bool, current: Option<Geometry>) -> Vec<WindowCommand> {
        let fits = current.is_none_or(|c| c.min_size_fits());
        let scale = current
            .map(|c| sanitize_scale(c.scale))
            .or(self.applied.map(|(_, _, s)| s))
            .unwrap_or(1.0);
        let work_area = current.and_then(|c| c.work_area_physical);
        // Only restore when `fits` is true so small displays do not bypass the cache guard and re-maximize.
        let pending_restore = fits && advanced && self.before_lock.is_some() && work_area.is_some();
        if self.applied == Some((advanced, fits, scale)) && !pending_restore {
            return Vec::new();
        }
        let was_advanced = self.applied.map(|(m, _, _)| m);
        self.applied = Some((advanced, fits, scale));

        if !fits {
            if advanced {
                self.before_lock = None;
            }
            return vec![
                WindowCommand::Resizable(true),
                WindowCommand::EnableMaximizeButton(true),
                WindowCommand::Maximized(true),
            ];
        }

        if advanced {
            if was_advanced == Some(true) && !pending_restore {
                return Vec::new();
            }
            let mut cmds = vec![
                WindowCommand::Resizable(true),
                WindowCommand::EnableMaximizeButton(true),
            ];
            // Wait until the monitor work area exists before consuming `before_lock` so coordinates clamp safely.
            if let Some(wa) = work_area
                && let Some(before) = self.before_lock.take()
            {
                let r = before.clamped_to(wa, scale);
                cmds.push(WindowCommand::InnerSize((r.width, r.height)));
                if let (Some(x), Some(y)) = (r.x, r.y) {
                    cmds.push(WindowCommand::Position((x, y)));
                }
                if r.maximized {
                    cmds.push(WindowCommand::Maximized(true));
                }
            }
            cmds
        } else {
            if self.before_lock.is_none()
                && was_advanced != Some(false)
                && let Some(p) = current.and_then(|c| c.to_persisted())
            {
                self.before_lock = Some(p);
            }
            // Unmaximize and resize before disabling frame flags so Windows accepts `960x640` cleanly.
            vec![
                WindowCommand::Maximized(false),
                WindowCommand::InnerSize(MIN_SIZE),
                WindowCommand::Resizable(false),
                WindowCommand::EnableMaximizeButton(false),
            ]
        }
    }
}

pub fn hwnd_from_window(window: &slint::Window) -> Option<isize> {
    use raw_window_handle::HasWindowHandle;
    match window.window_handle().window_handle().map(|h| h.as_raw()) {
        #[cfg(windows)]
        Ok(raw_window_handle::RawWindowHandle::Win32(h)) => Some(h.hwnd.get()),
        _ => None,
    }
}

pub fn apply_dwm_dark_titlebar(hwnd: isize, dark: bool) {
    #[cfg(windows)]
    if hwnd != 0 {
        use windows_sys::Win32::Foundation::HWND;
        use windows_sys::Win32::Graphics::Dwm::DwmSetWindowAttribute;
        let value = i32::from(dark);
        // Attribute 20 (Win10 2004+ / Win11); fall back to 19 on older builds.
        unsafe {
            if DwmSetWindowAttribute(hwnd as HWND, 20, (&raw const value).cast(), 4) < 0 {
                let _ = DwmSetWindowAttribute(hwnd as HWND, 19, (&raw const value).cast(), 4);
            }
        }
    }
    #[cfg(not(windows))]
    let _ = (hwnd, dark);
}

pub(crate) fn select_ico_entry(ico: &[u8], target_px: u32) -> Option<&[u8]> {
    if ico.len() < 6
        || u16::from_le_bytes([ico[0], ico[1]]) != 0
        || u16::from_le_bytes([ico[2], ico[3]]) != 1
    {
        return None;
    }
    let count = usize::from(u16::from_le_bytes([ico[4], ico[5]]));
    let mut best: Option<(u32, usize, &[u8])> = None;
    for i in 0..count {
        let base = 6 + i.checked_mul(16)?;
        if base + 16 > ico.len() {
            break;
        }
        let width = match ico[base] {
            0 => 256u32,
            w => u32::from(w),
        };
        let len = u32::from_le_bytes(ico[base + 8..base + 12].try_into().ok()?) as usize;
        let off = u32::from_le_bytes(ico[base + 12..base + 16].try_into().ok()?) as usize;
        let end = off.checked_add(len)?;
        if len == 0 || end > ico.len() {
            continue;
        }
        let better = match best {
            None => true,
            Some((bw, bl, _)) => match (width >= target_px, bw >= target_px) {
                (true, false) => true,
                (false, true) => false,
                (true, true) => width < bw || (width == bw && len > bl),
                (false, false) => width > bw || (width == bw && len > bl),
            },
        };
        if better {
            best = Some((width, len, &ico[off..end]));
        }
    }
    best.map(|(_, _, slice)| slice)
}

pub struct WindowIcons {
    #[cfg(windows)]
    handles: [windows_sys::Win32::UI::WindowsAndMessaging::HICON; 2],
}

#[cfg(windows)]
impl Drop for WindowIcons {
    fn drop(&mut self) {
        use windows_sys::Win32::UI::WindowsAndMessaging::DestroyIcon;
        for h in self.handles {
            if !h.is_null() {
                unsafe { DestroyIcon(h) };
            }
        }
    }
}

pub fn apply_window_icon(hwnd: isize) -> Option<WindowIcons> {
    #[cfg(windows)]
    if hwnd != 0 {
        use windows_sys::Win32::Foundation::HWND;
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            CreateIconFromResourceEx, GetSystemMetrics, ICON_BIG, ICON_SMALL, LR_DEFAULTCOLOR,
            SM_CXICON, SM_CXSMICON, SM_CYICON, SM_CYSMICON, SendMessageW, WM_SETICON,
        };
        let specs = [
            (SM_CXSMICON, SM_CYSMICON, ICON_SMALL),
            (SM_CXICON, SM_CYICON, ICON_BIG),
        ];
        let mut handles = [std::ptr::null_mut(); 2];
        for (slot, (cx, cy, kind)) in handles.iter_mut().zip(specs) {
            let (w, h) = unsafe { (GetSystemMetrics(cx).max(16), GetSystemMetrics(cy).max(16)) };
            if let Some(bytes) = select_ico_entry(EMBEDDED_ICON_ICO, w.max(h) as u32) {
                let hicon = unsafe {
                    CreateIconFromResourceEx(
                        bytes.as_ptr(),
                        bytes.len() as u32,
                        1,
                        0x0003_0000,
                        w,
                        h,
                        LR_DEFAULTCOLOR,
                    )
                };
                if !hicon.is_null() {
                    *slot = hicon;
                    unsafe {
                        SendMessageW(hwnd as HWND, WM_SETICON, kind as usize, hicon as isize)
                    };
                }
            }
        }
        return handles
            .iter()
            .any(|h| !h.is_null())
            .then_some(WindowIcons { handles });
    }
    #[cfg(not(windows))]
    let _ = hwnd;
    None
}

pub fn is_minimized(window: &slint::Window, hwnd: Option<isize>) -> bool {
    #[cfg(windows)]
    if let Some(hwnd) = hwnd
        && hwnd != 0
    {
        use windows_sys::Win32::Foundation::HWND;
        use windows_sys::Win32::UI::WindowsAndMessaging::IsIconic;
        return unsafe { IsIconic(hwnd as HWND) != 0 };
    }
    let _ = hwnd;
    window.is_minimized()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WindowPlacement {
    normal_rect: PhysicalRect,
    is_maximized: bool,
    is_minimized: bool,
}

// Substitute `rcNormalPosition` when maximized/minimized to avoid saving iconic `(-32000, -32000)` sentinels.
fn resolve_geometry(
    phys_size: (u32, u32),
    phys_pos: (i32, i32),
    window_maximized: bool,
    window_minimized: bool,
    scale: f32,
    work_area_physical: Option<PhysicalRect>,
    placement: Option<WindowPlacement>,
) -> Option<Geometry> {
    let scale = sanitize_scale(scale);
    let (mut inner_w, mut inner_h) = ((phys_size.0 as f32) / scale, (phys_size.1 as f32) / scale);
    let (mut position, mut maximized, mut minimized) =
        (Some(phys_pos), window_maximized, window_minimized);

    if let Some(wp) = placement {
        (maximized, minimized) = (wp.is_maximized, wp.is_minimized);
        if wp.is_maximized || wp.is_minimized {
            position = (is_sane_coord(wp.normal_rect.left) && is_sane_coord(wp.normal_rect.top))
                .then_some((wp.normal_rect.left, wp.normal_rect.top));
            let (nw, nh) = (
                (wp.normal_rect.width() as f32) / scale - WINDOW_CHROME.0,
                (wp.normal_rect.height() as f32) / scale - WINDOW_CHROME.1,
            );
            if nw >= 320.0 && nh >= 240.0 {
                (inner_w, inner_h) = (nw, nh);
            } else if wp.is_minimized {
                return None;
            }
        }
    } else if minimized {
        return None;
    }

    if position.is_some_and(|(x, y)| !is_sane_coord(x) || !is_sane_coord(y)) {
        if minimized {
            return None;
        }
        position = None;
    }
    if inner_w < 1.0 || inner_h < 1.0 {
        return None;
    }
    Some(Geometry {
        size: (inner_w, inner_h),
        position,
        maximized,
        monitor: work_area_physical.map(|r| r.logical_size(scale)),
        work_area_physical,
        scale,
    })
}

pub fn current_geometry(window: &slint::Window, hwnd: Option<isize>) -> Option<Geometry> {
    let (phys_size, phys_pos) = (window.size(), window.position());
    #[cfg(windows)]
    let (work_area, placement) = match hwnd.filter(|&h| h != 0) {
        Some(h) => (win32::monitor_work_area(h), win32::window_placement(h)),
        None => (None, None),
    };
    #[cfg(not(windows))]
    let (work_area, placement) = {
        let _ = hwnd;
        (None, None)
    };
    resolve_geometry(
        (phys_size.width, phys_size.height),
        (phys_pos.x, phys_pos.y),
        window.is_maximized(),
        is_minimized(window, hwnd),
        sanitize_scale(window.scale_factor()),
        work_area,
        placement,
    )
}

enum Op {
    Max(bool),
    Size((f32, f32)),
    Pos((i32, i32)),
    Flags(Option<bool>, Option<bool>),
}

// Flush enabling frame flags before resize/maximize; defer disabling flags until after.
fn apply_commands_with(commands: &[WindowCommand], mut emit: impl FnMut(Op)) {
    let (mut resizable, mut maximizable): (Option<bool>, Option<bool>) = (None, None);
    let flush = |r: &mut Option<bool>, m: &mut Option<bool>, emit: &mut dyn FnMut(Op)| {
        let er = (*r == Some(true)).then(|| r.take().unwrap());
        let em = (*m == Some(true)).then(|| m.take().unwrap());
        if er.is_some() || em.is_some() {
            emit(Op::Flags(er, em));
        }
    };
    for &cmd in commands {
        match cmd {
            WindowCommand::Maximized(on) => {
                if on {
                    flush(&mut resizable, &mut maximizable, &mut emit);
                }
                emit(Op::Max(on));
            }
            WindowCommand::InnerSize(s) => {
                flush(&mut resizable, &mut maximizable, &mut emit);
                emit(Op::Size(s));
            }
            WindowCommand::Position(p) => {
                flush(&mut resizable, &mut maximizable, &mut emit);
                emit(Op::Pos(p));
            }
            WindowCommand::Resizable(on) => resizable = Some(on),
            WindowCommand::EnableMaximizeButton(on) => maximizable = Some(on),
        }
    }
    if resizable.is_some() || maximizable.is_some() {
        emit(Op::Flags(resizable, maximizable));
    }
}

pub fn apply_commands(window: &slint::Window, hwnd: Option<isize>, commands: &[WindowCommand]) {
    apply_commands_with(commands, |op| match op {
        Op::Max(on) => window.set_maximized(on),
        Op::Size((w, h)) => window.set_size(LogicalSize::new(w, h)),
        Op::Pos((x, y)) => window.set_position(PhysicalPosition::new(x, y)),
        Op::Flags(r, m) => {
            #[cfg(windows)]
            if let Some(h) = hwnd
                && h != 0
                && (r.is_some() || m.is_some())
            {
                win32::set_frame_flags(h, r, m);
            }
            #[cfg(not(windows))]
            let _ = (hwnd, r, m);
        }
    });
}

#[cfg(windows)]
mod win32 {
    use super::{PhysicalRect, WindowPlacement};
    use windows_sys::Win32::Foundation::{HWND, RECT};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GWL_STYLE, GetWindowLongW, GetWindowPlacement, IsIconic, IsZoomed, SW_MINIMIZE,
        SW_SHOWMAXIMIZED, SW_SHOWMINIMIZED, SWP_FRAMECHANGED, SWP_NOACTIVATE, SWP_NOMOVE,
        SWP_NOSIZE, SWP_NOZORDER, SetWindowLongW, SetWindowPos, WINDOWPLACEMENT,
        WPF_RESTORETOMAXIMIZED, WS_MAXIMIZEBOX, WS_THICKFRAME,
    };

    #[repr(C)]
    struct MonitorInfo {
        cb_size: u32,
        rc_monitor: RECT,
        rc_work: RECT,
        dw_flags: u32,
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn MonitorFromWindow(hwnd: HWND, dw_flags: u32) -> isize;
        fn GetMonitorInfoW(hmonitor: isize, lpmi: *mut MonitorInfo) -> i32;
    }

    pub(super) fn monitor_work_area(hwnd: isize) -> Option<PhysicalRect> {
        let hmon = unsafe { MonitorFromWindow(hwnd as HWND, 2) };
        if hmon == 0 {
            return None;
        }
        let mut info: MonitorInfo = unsafe { std::mem::zeroed() };
        info.cb_size = std::mem::size_of::<MonitorInfo>() as u32;
        (unsafe { GetMonitorInfoW(hmon, &raw mut info) } != 0).then_some(PhysicalRect {
            left: info.rc_work.left,
            top: info.rc_work.top,
            right: info.rc_work.right,
            bottom: info.rc_work.bottom,
        })
    }

    pub(super) fn window_placement(hwnd: isize) -> Option<WindowPlacement> {
        let mut wp: WINDOWPLACEMENT = unsafe { std::mem::zeroed() };
        wp.length = std::mem::size_of::<WINDOWPLACEMENT>() as u32;
        if unsafe { GetWindowPlacement(hwnd as HWND, &raw mut wp) } == 0 {
            return None;
        }
        let is_minimized = matches!(wp.showCmd as i32, SW_SHOWMINIMIZED | SW_MINIMIZE)
            || unsafe { IsIconic(hwnd as HWND) != 0 };
        let is_maximized = wp.showCmd == SW_SHOWMAXIMIZED as u32
            || unsafe { IsZoomed(hwnd as HWND) != 0 }
            || (is_minimized && (wp.flags & WPF_RESTORETOMAXIMIZED) != 0);
        let r = wp.rcNormalPosition;
        Some(WindowPlacement {
            normal_rect: PhysicalRect {
                left: r.left,
                top: r.top,
                right: r.right,
                bottom: r.bottom,
            },
            is_maximized,
            is_minimized,
        })
    }

    pub(super) fn set_frame_flags(hwnd: isize, resizable: Option<bool>, maximizable: Option<bool>) {
        unsafe {
            let current = GetWindowLongW(hwnd as HWND, GWL_STYLE) as u32;
            let mut next = current;
            for (flag, opt) in [(WS_THICKFRAME, resizable), (WS_MAXIMIZEBOX, maximizable)] {
                match opt {
                    Some(true) => next |= flag,
                    Some(false) => next &= !flag,
                    None => {}
                }
            }
            if next != current {
                SetWindowLongW(hwnd as HWND, GWL_STYLE, next as i32);
                SetWindowPos(
                    hwnd as HWND,
                    std::ptr::null_mut(),
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::test_tmp::TempDir;

    const FHD: PhysicalRect = PhysicalRect {
        left: 0,
        top: 0,
        right: 1920,
        bottom: 1040,
    };
    const fn pg(w: f32, h: f32, pos: Option<(i32, i32)>, max: bool) -> PersistedGeometry {
        let (x, y) = match pos {
            Some((a, b)) => (Some(a), Some(b)),
            None => (None, None),
        };
        PersistedGeometry {
            width: w,
            height: h,
            x,
            y,
            maximized: max,
        }
    }
    fn at(w: f32, h: f32) -> Option<Geometry> {
        Some(Geometry {
            size: (w, h),
            position: Some((120, 80)),
            maximized: false,
            monitor: Some((1920.0, 1040.0)),
            work_area_physical: Some(FHD),
            scale: 1.0,
        })
    }
    fn small(max: bool, size: (f32, f32)) -> Option<Geometry> {
        let area = PhysicalRect {
            left: 0,
            top: 0,
            right: 1366,
            bottom: 728,
        };
        Some(Geometry {
            size,
            position: Some((0, 0)),
            maximized: max,
            monitor: Some(area.logical_size(1.5)),
            work_area_physical: Some(area),
            scale: 1.5,
        })
    }
    fn run_cmds(cmds: &[WindowCommand]) -> Vec<String> {
        let mut out = Vec::new();
        apply_commands_with(cmds, |op| {
            out.push(match op {
                Op::Max(b) => format!("max:{b}"),
                Op::Size((w, h)) => format!("{w}x{h}"),
                Op::Pos((x, y)) => format!("{x},{y}"),
                Op::Flags(r, m) => format!("f:{r:?},{m:?}"),
            })
        });
        out
    }

    #[test]
    fn easy_mode_lock_advanced_restore_and_frame_flag_ordering() {
        let mut lock = WindowLock::default();
        assert_eq!(
            run_cmds(&lock.commands(false, at(1400.0, 860.0))),
            ["max:false", "960x640", "f:Some(false),Some(false)"]
        );
        assert_eq!(
            run_cmds(&lock.commands(true, at(MIN_SIZE.0, MIN_SIZE.1))),
            ["f:Some(true),Some(true)", "1400x860", "120,80"]
        );
        let rem = pg(1500.0, 920.0, Some((60, 40)), false);
        let l2 = WindowLock::remembering(Some(rem));
        assert_eq!(l2.geometry_to_persist(false, at(960.0, 640.0)), Some(rem));
        assert_eq!(
            l2.geometry_to_persist(true, at(1300.0, 820.0)),
            Some(pg(1300.0, 820.0, Some((120, 80)), false))
        );

        let mut l3 = WindowLock::remembering(Some(pg(1400.0, 860.0, Some((120, 80)), true)));
        assert_eq!(
            run_cmds(&l3.commands(true, at(960.0, 640.0))),
            ["f:Some(true),Some(true)", "1400x860", "120,80", "max:true"]
        );
        assert_eq!(
            run_cmds(&WindowLock::default().commands(false, small(false, MIN_SIZE))),
            ["f:Some(true),Some(true)", "max:true"]
        );
        let reordered = [
            WindowCommand::Resizable(false),
            WindowCommand::EnableMaximizeButton(false),
            WindowCommand::Maximized(false),
            WindowCommand::InnerSize(MIN_SIZE),
        ];
        assert_eq!(
            run_cmds(&reordered),
            ["max:false", "960x640", "f:Some(false),Some(false)"]
        );
    }

    #[test]
    fn persisted_geometry_bounds_sentinels_clamping_and_placement() {
        assert_eq!(
            geometry_path(),
            crate::utils::known_folders::app_data_dir().join(GEOMETRY_FILE_NAME)
        );
        let dir = TempDir::new("window_persist");
        let path = dir.join(GEOMETRY_FILE_NAME);
        let saved = pg(1440.0, 900.0, Some((-1920, 100)), true);
        saved.save_to(&path).unwrap();
        assert_eq!(PersistedGeometry::load_from(&path), Some(saved));
        std::fs::write(&path, "{bad").unwrap();
        assert_eq!(PersistedGeometry::load_from(&path), None);
        assert!(pg(100.0, 100.0, None, false).save_to(&path).is_err());

        let huge = dir.join("huge.json");
        std::fs::write(&huge, vec![b' '; (MAX_GEOMETRY_BYTES as usize) + 64]).unwrap();
        assert_eq!(PersistedGeometry::load_from(&huge), None);
        for pos in [(-32000, -32000), (-32000, 100), (100, -32000), (-30000, 0)] {
            let bad = pg(1280.0, 820.0, Some(pos), false);
            assert!(!bad.is_valid() && bad.save_to(&path).is_err());
            std::fs::write(&path, serde_json::to_string(&bad).unwrap()).unwrap();
            assert_eq!(PersistedGeometry::load_from(&path), None);
        }
        let c = pg(2400.0, 1400.0, Some((3200, -400)), false).clamped_to(FHD, 1.0);
        assert!(c.width <= 1920.0 - WINDOW_CHROME.0 && c.height <= 1040.0 - WINDOW_CHROME.1);
        assert!(
            (FHD.left..=FHD.right).contains(&c.x.unwrap())
                && (FHD.top..=FHD.bottom).contains(&c.y.unwrap())
        );
        assert!(
            select_ico_entry(EMBEDDED_ICON_ICO, 16).is_some_and(|s| !s.is_empty())
                && select_ico_entry(&[], 16).is_none()
        );

        let wp = WindowPlacement {
            normal_rect: PhysicalRect {
                left: 160,
                top: 90,
                right: 1576,
                bottom: 990,
            },
            is_maximized: true,
            is_minimized: true,
        };
        assert_eq!(
            resolve_geometry(
                (1280, 820),
                (-32000, -32000),
                false,
                true,
                1.0,
                Some(FHD),
                Some(wp)
            )
            .unwrap()
            .to_persisted(),
            Some(pg(1400.0, 860.0, Some((160, 90)), true))
        );
        assert_eq!(
            resolve_geometry((1280, 820), (-32000, -32000), false, true, 1.0, None, None),
            None
        );
        assert_eq!(
            resolve_geometry(
                (1280, 820),
                (-32000, -32000),
                false,
                false,
                1.0,
                Some(FHD),
                None
            )
            .unwrap()
            .position,
            None
        );
    }

    #[cfg(windows)]
    #[test]
    fn persisted_geometry_load_rejects_ntfs_junction() {
        use std::os::windows::process::CommandExt;
        let dir = TempDir::new("window_junction");
        let (real, link) = (dir.join("real"), dir.join("link"));
        std::fs::create_dir_all(&real).unwrap();
        pg(1280.0, 800.0, Some((100, 100)), false)
            .save_to(&real.join(GEOMETRY_FILE_NAME))
            .unwrap();
        let st = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&link)
            .arg(&real)
            .creation_flags(0x0800_0000)
            .output()
            .unwrap()
            .status;
        assert!(
            st.success() && PersistedGeometry::load_from(&link.join(GEOMETRY_FILE_NAME)).is_none()
        );
        let _ = std::fs::remove_dir(&link);
    }

    #[test]
    fn window_lock_pre_hwnd_clamping_and_small_display_non_remaximize() {
        let saved = pg(2400.0, 1400.0, Some((3200, -400)), true);
        let exp = saved.clamped_to(FHD, 1.0);
        for invalidate in [false, true] {
            let mut lock = WindowLock::remembering(Some(saved));
            let pre = Some(Geometry {
                size: MIN_SIZE,
                position: Some((0, 0)),
                maximized: false,
                monitor: None,
                work_area_physical: None,
                scale: 1.0,
            });
            let first = lock.commands(true, if invalidate { None } else { pre });
            assert!(
                lock.kept() == Some(saved)
                    && !first.iter().any(|c| matches!(
                        c,
                        WindowCommand::InnerSize(_)
                            | WindowCommand::Position(_)
                            | WindowCommand::Maximized(_)
                    ))
            );
            if invalidate {
                lock.invalidate();
            }
            let second = lock.commands(true, at(960.0, 640.0));
            assert!(
                lock.kept().is_none()
                    && second.contains(&WindowCommand::InnerSize((exp.width, exp.height)))
                    && second.contains(&WindowCommand::Maximized(true))
            );
            assert!(lock.commands(true, at(960.0, 640.0)).is_empty());
        }
        let normal = pg(1400.0, 860.0, Some((120, 80)), false);
        let mut lock = WindowLock::remembering(Some(normal));
        assert!(
            lock.commands(true, small(false, MIN_SIZE))
                .contains(&WindowCommand::Maximized(true))
        );
        assert!(
            lock.kept().is_none()
                && lock.commands(true, small(true, (910.0, 485.0))).is_empty()
                && lock.commands(true, at(1100.0, 720.0)).is_empty()
        );
        let mut easy = WindowLock::remembering(Some(normal));
        assert!(
            easy.commands(false, small(false, MIN_SIZE))
                .contains(&WindowCommand::Maximized(true))
                && easy.kept() == Some(normal)
        );
        assert!(
            easy.commands(false, small(false, (800.0, 460.0)))
                .is_empty()
        );
    }
}
