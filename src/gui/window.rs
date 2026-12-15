//! Native Windows windowing, chrome, Easy-Mode size lock, and Advanced-Mode
//! geometry persistence.
//!
//! - Easy mode is one focused column, so the window is locked at its minimum
//!   logical size (`960 x 640`) and cannot be resized or maximized — unless the
//!   monitor's work area is too small to fit `960 x 640`, in which case the
//!   window maximizes automatically and allows resizing.
//! - Advanced mode unlocks resizing and maximizing, restores the previously
//!   saved geometry (clamped safely onto the active monitor's work area), and
//!   persists position, size, and maximized state to `window_geometry.json`.
//! - On Windows, this module also synchronizes the native DWM dark/light title
//!   bar (`DWMWA_USE_IMMERSIVE_DARK_MODE`) and sets crisp small/large window
//!   icons directly from the embedded `assets/icon.ico`.

use crate::config::AppConfig;
use serde::{Deserialize, Serialize};
use slint::{LogicalSize, PhysicalPosition};
use std::path::{Path, PathBuf};

/// The smallest window every view fits in (logical pixels).
pub const MIN_SIZE: (f32, f32) = (960.0, 640.0);

/// File name of the persisted Advanced-Mode window geometry inside WinMedic's
/// configuration folder (`%ProgramData%\WinMedic\window_geometry.json`).
pub const GEOMETRY_FILE_NAME: &str = "window_geometry.json";

/// Maximum accepted `window_geometry.json` file size (64 KiB).
pub const MAX_GEOMETRY_BYTES: u64 = 64 * 1024;

/// Non-client frame & native Windows title bar allowance around the client
/// area, in logical pixels (work area already excludes the taskbar).
const WINDOW_CHROME: (f32, f32) = (16.0, 40.0);

/// Upper sanity bound for restored window width/height in logical pixels.
const MAX_DIMENSION: f32 = 16384.0;

/// Upper/lower sanity bound for restored physical window coordinates.
const MAX_COORD: i32 = 32768;

/// Threshold at or below which a Win32 coordinate is treated as Windows'
/// minimized/iconic sentinel (`-32000, -32000`).
const MINIMIZED_COORD_THRESHOLD: i32 = -30000;

/// Whether a physical window coordinate is within sane desktop bounds and not
/// Windows' minimized/iconic sentinel (`-32000`).
fn is_sane_coord(v: i32) -> bool {
    v > MINIMIZED_COORD_THRESHOLD && (-MAX_COORD..=MAX_COORD).contains(&v)
}

/// Embedded multi-resolution Petrol/Teal Windows icon (`assets/icon.ico`).
const EMBEDDED_ICON_ICO: &[u8] = include_bytes!("../../assets/icon.ico");

/// Axis-aligned rectangle in physical desktop pixels (may have negative
/// coordinates on secondary monitors left/above the primary display).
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

    /// Logical width and height at `scale` pixels per logical point.
    pub fn logical_size(self, scale: f32) -> (f32, f32) {
        let s = sanitize_scale(scale);
        (
            (self.width().max(0) as f32) / s,
            (self.height().max(0) as f32) / s,
        )
    }
}

fn sanitize_scale(scale: f32) -> f32 {
    if scale.is_finite() && scale > 0.1 {
        scale
    } else {
        1.0
    }
}

/// Advanced-Mode window geometry persisted to `window_geometry.json`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct PersistedGeometry {
    /// Logical inner width.
    pub width: f32,
    /// Logical inner height.
    pub height: f32,
    /// Physical outer top-left X coordinate, if known.
    pub x: Option<i32>,
    /// Physical outer top-left Y coordinate, if known.
    pub y: Option<i32>,
    /// Whether the window was maximized.
    pub maximized: bool,
}

impl PersistedGeometry {
    /// Whether all fields are finite and within sane desktop bounds.
    pub fn is_valid(&self) -> bool {
        let sane_dim = |v: f32, least: f32| v.is_finite() && (least..=MAX_DIMENSION).contains(&v);
        let sane_pos = match (self.x, self.y) {
            (Some(x), Some(y)) => is_sane_coord(x) && is_sane_coord(y),
            (None, None) => true,
            _ => false,
        };
        sane_dim(self.width, MIN_SIZE.0) && sane_dim(self.height, MIN_SIZE.1) && sane_pos
    }

    /// Load and validate geometry from `path`. Missing, unreadable,
    /// symlinked/junctioned, oversized, corrupt, or out-of-range files return
    /// `None` cleanly.
    pub fn load_from(path: &Path) -> Option<Self> {
        let raw =
            crate::utils::fs_stats::read_to_string_bounded_no_follow(path, MAX_GEOMETRY_BYTES)
                .ok()?;
        let parsed: Self =
            serde_json::from_str(raw.strip_prefix('\u{feff}').unwrap_or(&raw)).ok()?;
        parsed.is_valid().then_some(parsed)
    }

    /// Load geometry from WinMedic's standard configuration folder.
    pub fn load() -> Option<Self> {
        Self::load_from(&geometry_path())
    }

    /// Persist geometry atomically without following symlinks or junctions.
    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        if !self.is_valid() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing to persist invalid window geometry",
            ));
        }
        let json = serde_json::to_string_pretty(self)?;
        crate::utils::fs_stats::write_atomic_no_follow(path, json.as_bytes())
    }

    /// Persist geometry to WinMedic's standard configuration folder.
    pub fn save(&self) -> std::io::Result<()> {
        self.save_to(&geometry_path())
    }

    /// Clamp size and position safely inside `work_area` (at `scale`) so a
    /// restored window can never open off-screen or larger than the monitor.
    pub fn clamped_to(self, work_area: PhysicalRect, scale: f32) -> Self {
        let s = sanitize_scale(scale);
        let (wa_w, wa_h) = work_area.logical_size(s);
        let max_inner_w = (wa_w - WINDOW_CHROME.0).max(1.0);
        let max_inner_h = (wa_h - WINDOW_CHROME.1).max(1.0);

        let min_w = MIN_SIZE.0.min(max_inner_w);
        let min_h = MIN_SIZE.1.min(max_inner_h);
        let width = self.width.clamp(min_w, max_inner_w);
        let height = self.height.clamp(min_h, max_inner_h);

        let outer_phys_w = ((width + WINDOW_CHROME.0) * s).round() as i32;
        let outer_phys_h = ((height + WINDOW_CHROME.1) * s).round() as i32;

        let (x, y) = match (self.x, self.y) {
            (Some(px), Some(py)) => {
                let max_x = work_area
                    .right
                    .saturating_sub(outer_phys_w)
                    .max(work_area.left);
                let max_y = work_area
                    .bottom
                    .saturating_sub(outer_phys_h)
                    .max(work_area.top);
                (
                    Some(px.clamp(work_area.left, max_x)),
                    Some(py.clamp(work_area.top, max_y)),
                )
            }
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

    /// Convert to a runtime [`Geometry`] without monitor info.
    pub fn into_geometry(self) -> Geometry {
        Geometry {
            size: (self.width, self.height),
            position: self.x.zip(self.y),
            maximized: self.maximized,
            monitor: None,
            work_area_physical: None,
            scale: 1.0,
        }
    }
}

/// Standard on-disk path for persisted window geometry
/// (`%ProgramData%\WinMedic\window_geometry.json`).
pub fn geometry_path() -> PathBuf {
    AppConfig::config_path()
        .parent()
        .map(|dir| dir.join(GEOMETRY_FILE_NAME))
        .unwrap_or_else(|| crate::utils::known_folders::app_data_dir().join(GEOMETRY_FILE_NAME))
}

/// Live window geometry snapshot used by [`WindowLock`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Geometry {
    /// Logical inner size `(width, height)`.
    pub size: (f32, f32),
    /// Physical outer top-left position `(x, y)`, if known.
    pub position: Option<(i32, i32)>,
    /// Whether the window is currently maximized.
    pub maximized: bool,
    /// The monitor's work area in logical pixels `(width, height)`, once known.
    pub monitor: Option<(f32, f32)>,
    /// The monitor's work area in physical pixels, once known.
    pub work_area_physical: Option<PhysicalRect>,
    /// Pixels per logical point on that screen: 2.0 at 200% scaling.
    pub scale: f32,
}

/// Toolkit-neutral window commands produced by [`WindowLock::commands`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum WindowCommand {
    MinInnerSize((f32, f32)),
    InnerSize((f32, f32)),
    Position((i32, i32)),
    Resizable(bool),
    Maximized(bool),
    EnableMaximizeButton(bool),
}

impl Geometry {
    /// Whether [`MIN_SIZE`] (plus native titlebar/frame chrome) fits within
    /// the monitor's work area. An unknown work area is taken to fit; the
    /// window is adjusted again once the monitor is known.
    pub fn min_size_fits(&self) -> bool {
        self.monitor.is_none_or(|(wx, wy)| {
            wx >= MIN_SIZE.0 + WINDOW_CHROME.0 && wy >= MIN_SIZE.1 + WINDOW_CHROME.1
        })
    }

    /// Convert this runtime snapshot into a validated [`PersistedGeometry`].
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

    /// Compact legacy text representation: `1600 1000 0`.
    pub fn stored(&self) -> String {
        format!(
            "{} {} {}",
            self.size.0.round(),
            self.size.1.round(),
            u8::from(self.maximized)
        )
    }

    /// Parse [`Self::stored`]. Rejects invalid or out-of-range values.
    pub fn from_stored(text: &str) -> Option<Self> {
        let mut parts = text.split_whitespace();
        let width: f32 = parts.next()?.parse().ok()?;
        let height: f32 = parts.next()?.parse().ok()?;
        let maximized = match parts.next()? {
            "0" => false,
            "1" => true,
            _ => return None,
        };
        let sane = |length: f32, least: f32| {
            length.is_finite() && (least..=MAX_DIMENSION).contains(&length)
        };
        (parts.next().is_none() && sane(width, MIN_SIZE.0) && sane(height, MIN_SIZE.1)).then_some(
            Self {
                size: (width, height),
                position: None,
                maximized,
                monitor: None,
                work_area_physical: None,
                scale: 1.0,
            },
        )
    }
}

/// Which mode the window was last set up for.
#[derive(Debug, Default)]
pub struct WindowLock {
    applied: Option<(bool, bool, f32)>,
    before_lock: Option<PersistedGeometry>,
}

impl WindowLock {
    /// The lock of a window initialized with the previously persisted Advanced
    /// geometry (if any).
    pub fn remembering(advanced_window: Option<PersistedGeometry>) -> Self {
        Self {
            applied: None,
            before_lock: advanced_window.filter(PersistedGeometry::is_valid),
        }
    }

    /// The remembered Advanced window geometry while Easy mode has the window
    /// locked, for persistence across sessions.
    pub fn kept(&self) -> Option<PersistedGeometry> {
        self.before_lock
    }

    /// Snapshot the geometry that should be saved to `window_geometry.json`
    /// when the window closes.
    ///
    /// In Advanced mode this records the live window geometry; in Easy mode it
    /// preserves the remembered Advanced geometry instead of overwriting it
    /// with Easy mode's locked `960 x 640`.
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

    /// Force the next [`Self::commands`] call to re-emit window commands (e.g.
    /// once the native Win32 HWND becomes available after `window.show()`).
    pub fn invalidate(&mut self) {
        self.applied = None;
    }

    /// What the window has to be told to match `advanced`: nothing while it
    /// already does.
    pub fn commands(&mut self, advanced: bool, current: Option<Geometry>) -> Vec<WindowCommand> {
        let fits = current.is_none_or(|c| c.min_size_fits());
        let scale = current
            .map(|c| sanitize_scale(c.scale))
            .or(self.applied.map(|(_, _, scale)| scale))
            .unwrap_or(1.0);
        let work_area = current.and_then(|c| c.work_area_physical);
        // Only treat `before_lock` as a pending restore when `fits` is true:
        // on small / high-DPI displays (`!fits`), the `!fits` branch returns
        // before restoring `before_lock`, so omitting `fits &&` bypassed the
        // cache guard and re-emitted `Maximized(true)` on every tick/event (#4).
        let has_pending_restore =
            fits && advanced && self.before_lock.is_some() && work_area.is_some();
        if self.applied == Some((advanced, fits, scale)) && !has_pending_restore {
            return Vec::new();
        }
        let was_advanced = self.applied.map(|(mode, _, _)| mode);
        self.applied = Some((advanced, fits, scale));

        if !fits {
            // In Advanced mode on a small display, discard the startup
            // `before_lock` once `!fits` is applied so the window does not
            // unexpectedly snap back to stale coordinates if later dragged onto
            // a larger display. Keep `before_lock` intact in Easy mode so
            // closing in Easy mode still preserves the remembered geometry.
            if advanced {
                self.before_lock = None;
            }
            let (wx, wy) = current.and_then(|c| c.monitor).unwrap_or(MIN_SIZE);
            let smallest = (
                (wx - WINDOW_CHROME.0).clamp(320.0, MIN_SIZE.0),
                (wy - WINDOW_CHROME.1).clamp(240.0, MIN_SIZE.1),
            );
            return vec![
                WindowCommand::MinInnerSize(smallest),
                WindowCommand::Resizable(true),
                WindowCommand::EnableMaximizeButton(true),
                WindowCommand::Maximized(true),
            ];
        }

        if advanced {
            if was_advanced == Some(true) && !has_pending_restore {
                return vec![WindowCommand::MinInnerSize(MIN_SIZE)];
            }
            let mut commands = vec![
                WindowCommand::MinInnerSize(MIN_SIZE),
                WindowCommand::Resizable(true),
                WindowCommand::EnableMaximizeButton(true),
            ];
            // Wait until the monitor's physical work area is known (after the
            // native Win32 HWND exists) before consuming `before_lock`, so
            // saved off-screen or oversized geometry is always clamped onto the
            // active monitor instead of being dropped during pre-HWND sync.
            if let Some(work_area) = work_area
                && let Some(before) = self.before_lock.take()
            {
                let restored = before.clamped_to(work_area, scale);
                commands.push(WindowCommand::InnerSize((restored.width, restored.height)));
                if let (Some(x), Some(y)) = (restored.x, restored.y) {
                    commands.push(WindowCommand::Position((x, y)));
                }
                if restored.maximized {
                    commands.push(WindowCommand::Maximized(true));
                }
            }
            commands
        } else {
            if self.before_lock.is_none()
                && (was_advanced == Some(true) || was_advanced.is_none())
                && let Some(persisted) = current.and_then(|c| c.to_persisted())
            {
                self.before_lock = Some(persisted);
            }
            // Unmaximize and resize before disabling WS_THICKFRAME / WS_MAXIMIZEBOX
            // so Windows accepts the exact 960 x 640 frame cleanly.
            vec![
                WindowCommand::MinInnerSize(MIN_SIZE),
                WindowCommand::Maximized(false),
                WindowCommand::InnerSize(MIN_SIZE),
                WindowCommand::Resizable(false),
                WindowCommand::EnableMaximizeButton(false),
            ]
        }
    }
}

/// Extract the Win32 `HWND` from a Slint window once the OS window exists.
/// Returns `None` in headless/off-screen test mode or before `show()`.
pub fn hwnd_from_window(window: &slint::Window) -> Option<isize> {
    use raw_window_handle::HasWindowHandle;
    match window.window_handle().window_handle().map(|h| h.as_raw()) {
        #[cfg(windows)]
        Ok(raw_window_handle::RawWindowHandle::Win32(handle)) => Some(handle.hwnd.get()),
        _ => None,
    }
}

/// Apply Windows 11/10 DWM dark-mode titlebar attribute to an HWND.
/// Safe no-op on non-Windows, null HWND, or unsupported builds.
pub fn apply_dwm_dark_titlebar(hwnd: isize, dark: bool) {
    #[cfg(windows)]
    {
        if hwnd == 0 {
            return;
        }
        use windows_sys::Win32::Foundation::HWND;
        use windows_sys::Win32::Graphics::Dwm::DwmSetWindowAttribute;

        // DWMWA_USE_IMMERSIVE_DARK_MODE = 20 (Windows 10 2004+ / Windows 11).
        // Older Windows 10 1903/1909 builds used undocumented attribute 19.
        const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
        const DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1: u32 = 19;
        let value: i32 = i32::from(dark);
        unsafe {
            let hr = DwmSetWindowAttribute(
                hwnd as HWND,
                DWMWA_USE_IMMERSIVE_DARK_MODE,
                (&raw const value).cast(),
                std::mem::size_of::<i32>() as u32,
            );
            if hr < 0 {
                let _ = DwmSetWindowAttribute(
                    hwnd as HWND,
                    DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1,
                    (&raw const value).cast(),
                    std::mem::size_of::<i32>() as u32,
                );
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (hwnd, dark);
    }
}

/// Select the best matching image slice from an `.ico` container for `target_px`.
///
/// Prefers an exact width match, then the smallest image `>= target_px` (for
/// sharp downscaling), and finally the largest available image.
pub(crate) fn select_ico_entry(ico: &[u8], target_px: u32) -> Option<&[u8]> {
    if ico.len() < 6 {
        return None;
    }
    let reserved = u16::from_le_bytes([ico[0], ico[1]]);
    let kind = u16::from_le_bytes([ico[2], ico[3]]);
    let count = usize::from(u16::from_le_bytes([ico[4], ico[5]]));
    if reserved != 0 || kind != 1 || count == 0 {
        return None;
    }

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
        let bytes_in_res = u32::from_le_bytes(ico[base + 8..base + 12].try_into().ok()?) as usize;
        let image_offset = u32::from_le_bytes(ico[base + 12..base + 16].try_into().ok()?) as usize;
        let end = image_offset.checked_add(bytes_in_res)?;
        if bytes_in_res == 0 || end > ico.len() {
            continue;
        }
        let slice = &ico[image_offset..end];

        let better = match best {
            None => true,
            Some((best_w, best_len, _)) => {
                let cur_ge = width >= target_px;
                let best_ge = best_w >= target_px;
                match (cur_ge, best_ge) {
                    (true, false) => true,
                    (false, true) => false,
                    (true, true) => width < best_w || (width == best_w && bytes_in_res > best_len),
                    (false, false) => {
                        width > best_w || (width == best_w && bytes_in_res > best_len)
                    }
                }
            }
        };
        if better {
            best = Some((width, bytes_in_res, slice));
        }
    }

    best.map(|(_, _, slice)| slice)
}

/// Owned Win32 `HICON` handles applied to the window via `WM_SETICON`.
/// Destroys both handles cleanly when dropped after the window closes.
pub struct WindowIcons {
    #[cfg(windows)]
    small: windows_sys::Win32::UI::WindowsAndMessaging::HICON,
    #[cfg(windows)]
    big: windows_sys::Win32::UI::WindowsAndMessaging::HICON,
}

#[cfg(windows)]
impl Drop for WindowIcons {
    fn drop(&mut self) {
        use windows_sys::Win32::UI::WindowsAndMessaging::DestroyIcon;
        unsafe {
            if !self.small.is_null() {
                DestroyIcon(self.small);
            }
            if !self.big.is_null() {
                DestroyIcon(self.big);
            }
        }
    }
}

/// Apply the embedded Petrol/Teal `assets/icon.ico` directly to a Win32 HWND
/// (`ICON_SMALL` for titlebar, `ICON_BIG` for taskbar/Alt-Tab).
pub fn apply_window_icon(hwnd: isize) -> Option<WindowIcons> {
    #[cfg(windows)]
    {
        if hwnd == 0 {
            return None;
        }
        use windows_sys::Win32::Foundation::HWND;
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            CreateIconFromResourceEx, GetSystemMetrics, ICON_BIG, ICON_SMALL, LR_DEFAULTCOLOR,
            SM_CXICON, SM_CXSMICON, SM_CYICON, SM_CYSMICON, SendMessageW, WM_SETICON,
        };

        let make_icon = |w: i32, h: i32| {
            let target = w.max(h).max(16) as u32;
            let bytes = select_ico_entry(EMBEDDED_ICON_ICO, target)?;
            let hicon = unsafe {
                CreateIconFromResourceEx(
                    bytes.as_ptr(),
                    bytes.len() as u32,
                    1,
                    0x0003_0000,
                    w.max(16),
                    h.max(16),
                    LR_DEFAULTCOLOR,
                )
            };
            (!hicon.is_null()).then_some(hicon)
        };

        let (sm_w, sm_h) =
            unsafe { (GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON)) };
        let (lg_w, lg_h) = unsafe { (GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON)) };

        let small = make_icon(sm_w, sm_h).unwrap_or(std::ptr::null_mut());
        let big = make_icon(lg_w, lg_h).unwrap_or(std::ptr::null_mut());

        if small.is_null() && big.is_null() {
            return None;
        }

        unsafe {
            if !small.is_null() {
                SendMessageW(
                    hwnd as HWND,
                    WM_SETICON,
                    ICON_SMALL as usize,
                    small as isize,
                );
            }
            if !big.is_null() {
                SendMessageW(hwnd as HWND, WM_SETICON, ICON_BIG as usize, big as isize);
            }
        }

        Some(WindowIcons { small, big })
    }
    #[cfg(not(windows))]
    {
        let _ = hwnd;
        None
    }
}

/// Whether the window is currently minimized (iconic).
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

/// Native Win32 `GetWindowPlacement` snapshot needed to recover normal bounds
/// when a window is maximized or minimized.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WindowPlacement {
    normal_rect: PhysicalRect,
    is_maximized: bool,
    is_minimized: bool,
}

/// Pure geometry resolver shared by [`current_geometry`] and unit tests.
///
/// Substitutes `rcNormalPosition` when maximized OR minimized (so closing while
/// minimized never persists Windows' `(-32000, -32000)` sentinel), and drops or
/// rejects sentinel coordinates when no valid placement is available.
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
    let mut inner_w = (phys_size.0 as f32) / scale;
    let mut inner_h = (phys_size.1 as f32) / scale;
    let mut position = Some(phys_pos);
    let mut maximized = window_maximized;
    let mut minimized = window_minimized;

    if let Some(wp) = placement {
        maximized = wp.is_maximized;
        minimized = wp.is_minimized;
        if wp.is_maximized || wp.is_minimized {
            // Preserve the normal (restored) bounds so closing while maximized
            // or minimized restores cleanly instead of recording maximized size
            // or Windows' iconic `(-32000, -32000)` sentinel coordinates.
            position = (is_sane_coord(wp.normal_rect.left) && is_sane_coord(wp.normal_rect.top))
                .then_some((wp.normal_rect.left, wp.normal_rect.top));
            let normal_w = (wp.normal_rect.width() as f32) / scale - WINDOW_CHROME.0;
            let normal_h = (wp.normal_rect.height() as f32) / scale - WINDOW_CHROME.1;
            if normal_w >= 320.0 && normal_h >= 240.0 {
                inner_w = normal_w;
                inner_h = normal_h;
            } else if wp.is_minimized {
                return None;
            }
        }
    } else if minimized {
        // Without a Win32 WINDOWPLACEMENT, minimized window bounds/position are
        // unreliable (e.g. Windows' `(-32000, -32000)` sentinel).
        return None;
    }

    if position.is_some_and(|(x, y)| !is_sane_coord(x) || !is_sane_coord(y)) {
        if minimized {
            return None;
        }
        position = None;
    }

    let monitor = work_area_physical.map(|rect| rect.logical_size(scale));

    if inner_w < 1.0 || inner_h < 1.0 {
        return None;
    }

    Some(Geometry {
        size: (inner_w, inner_h),
        position,
        maximized,
        monitor,
        work_area_physical,
        scale,
    })
}

/// Read the live window geometry and active monitor work area.
pub fn current_geometry(window: &slint::Window, hwnd: Option<isize>) -> Option<Geometry> {
    let scale = sanitize_scale(window.scale_factor());
    let phys_size = window.size();
    let phys_pos = window.position();
    let mut work_area_physical = None;
    let mut placement = None;

    #[cfg(windows)]
    if let Some(hwnd) = hwnd
        && hwnd != 0
    {
        work_area_physical = win32::monitor_work_area(hwnd);
        placement = win32::window_placement(hwnd);
    }
    #[cfg(not(windows))]
    let _ = hwnd;

    resolve_geometry(
        (phys_size.width, phys_size.height),
        (phys_pos.x, phys_pos.y),
        window.is_maximized(),
        is_minimized(window, hwnd),
        scale,
        work_area_physical,
        placement,
    )
}

/// Seam used by [`apply_commands`] so Win32 frame-flag ordering relative to
/// Slint resize/position/maximize calls can be unit-tested without an OS window.
trait CommandTarget {
    fn set_maximized(&mut self, on: bool);
    fn set_inner_size(&mut self, size: (f32, f32));
    fn set_position(&mut self, pos: (i32, i32));
    fn set_frame_flags(&mut self, resizable: Option<bool>, maximizable: Option<bool>);
}

struct SlintWindowTarget<'a> {
    window: &'a slint::Window,
    hwnd: Option<isize>,
}

impl CommandTarget for SlintWindowTarget<'_> {
    fn set_maximized(&mut self, on: bool) {
        self.window.set_maximized(on);
    }

    fn set_inner_size(&mut self, (w, h): (f32, f32)) {
        self.window.set_size(LogicalSize::new(w, h));
    }

    fn set_position(&mut self, (x, y): (i32, i32)) {
        self.window.set_position(PhysicalPosition::new(x, y));
    }

    fn set_frame_flags(&mut self, resizable: Option<bool>, maximizable: Option<bool>) {
        #[cfg(windows)]
        if let Some(hwnd) = self.hwnd
            && hwnd != 0
            && (resizable.is_some() || maximizable.is_some())
        {
            win32::set_frame_flags(hwnd, resizable, maximizable);
        }
        #[cfg(not(windows))]
        let _ = (self.hwnd, resizable, maximizable);
    }
}

fn flush_enabling_flags<T: CommandTarget>(
    target: &mut T,
    resizable: &mut Option<bool>,
    maximizable: &mut Option<bool>,
) {
    let enable_resizable = (*resizable == Some(true)).then(|| resizable.take().unwrap());
    let enable_maximizable = (*maximizable == Some(true)).then(|| maximizable.take().unwrap());
    if enable_resizable.is_some() || enable_maximizable.is_some() {
        target.set_frame_flags(enable_resizable, enable_maximizable);
    }
}

fn apply_commands_to<T: CommandTarget>(target: &mut T, commands: &[WindowCommand]) {
    let mut resizable: Option<bool> = None;
    let mut maximizable: Option<bool> = None;

    for &cmd in commands {
        match cmd {
            WindowCommand::MinInnerSize(_) => {
                // Slint enforces `min-width: 960px; min-height: 640px;` on
                // MainWindow; smaller screens maximize via `Maximized(true)`.
            }
            WindowCommand::Maximized(on) => {
                if on {
                    flush_enabling_flags(target, &mut resizable, &mut maximizable);
                }
                target.set_maximized(on);
            }
            WindowCommand::InnerSize(size) => {
                flush_enabling_flags(target, &mut resizable, &mut maximizable);
                target.set_inner_size(size);
            }
            WindowCommand::Position(pos) => {
                flush_enabling_flags(target, &mut resizable, &mut maximizable);
                target.set_position(pos);
            }
            WindowCommand::Resizable(on) => {
                resizable = Some(on);
            }
            WindowCommand::EnableMaximizeButton(on) => {
                maximizable = Some(on);
            }
        }
    }

    if resizable.is_some() || maximizable.is_some() {
        target.set_frame_flags(resizable, maximizable);
    }
}

/// Execute [`WindowCommand`]s produced by [`WindowLock::commands`] against the
/// Slint [`slint::Window`] and optional Win32 `HWND`.
pub fn apply_commands(window: &slint::Window, hwnd: Option<isize>, commands: &[WindowCommand]) {
    let mut target = SlintWindowTarget { window, hwnd };
    apply_commands_to(&mut target, commands);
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

    const MONITOR_DEFAULTTONEAREST: u32 = 2;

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

    /// Return the physical work area (`rcWork`, excluding taskbar) of the
    /// monitor hosting `hwnd`.
    pub(super) fn monitor_work_area(hwnd: isize) -> Option<PhysicalRect> {
        let hmon = unsafe { MonitorFromWindow(hwnd as HWND, MONITOR_DEFAULTTONEAREST) };
        if hmon == 0 {
            return None;
        }
        let mut info = MonitorInfo {
            cb_size: std::mem::size_of::<MonitorInfo>() as u32,
            rc_monitor: RECT {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            },
            rc_work: RECT {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            },
            dw_flags: 0,
        };
        let ok = unsafe { GetMonitorInfoW(hmon, &raw mut info) };
        if ok == 0 {
            return None;
        }
        Some(PhysicalRect {
            left: info.rc_work.left,
            top: info.rc_work.top,
            right: info.rc_work.right,
            bottom: info.rc_work.bottom,
        })
    }

    /// Return the window's normal (restored) rect alongside its maximized and
    /// minimized states.
    pub(super) fn window_placement(hwnd: isize) -> Option<WindowPlacement> {
        let mut wp: WINDOWPLACEMENT = unsafe { std::mem::zeroed() };
        wp.length = std::mem::size_of::<WINDOWPLACEMENT>() as u32;
        let ok = unsafe { GetWindowPlacement(hwnd as HWND, &raw mut wp) };
        if ok == 0 {
            return None;
        }
        let is_minimized = wp.showCmd == SW_SHOWMINIMIZED as u32
            || wp.showCmd == SW_MINIMIZE as u32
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

    /// Toggle `WS_THICKFRAME` (resizable border) and `WS_MAXIMIZEBOX` (titlebar
    /// maximize button & snap maximize) on the native Win32 window.
    pub(super) fn set_frame_flags(hwnd: isize, resizable: Option<bool>, maximizable: Option<bool>) {
        unsafe {
            let current = GetWindowLongW(hwnd as HWND, GWL_STYLE) as u32;
            let mut next = current;
            if let Some(on) = resizable {
                if on {
                    next |= WS_THICKFRAME;
                } else {
                    next &= !WS_THICKFRAME;
                }
            }
            if let Some(on) = maximizable {
                if on {
                    next |= WS_MAXIMIZEBOX;
                } else {
                    next &= !WS_MAXIMIZEBOX;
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

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "winmedic_window_{label}_{}_{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn at(width: f32, height: f32) -> Option<Geometry> {
        Some(Geometry {
            size: (width, height),
            position: Some((120, 80)),
            maximized: false,
            monitor: Some((1920.0, 1040.0)),
            work_area_physical: Some(PhysicalRect {
                left: 0,
                top: 0,
                right: 1920,
                bottom: 1040,
            }),
            scale: 1.0,
        })
    }

    fn resizable(commands: &[WindowCommand]) -> Option<bool> {
        commands.iter().find_map(|c| match c {
            WindowCommand::Resizable(on) => Some(*on),
            _ => None,
        })
    }

    #[test]
    fn easy_mode_locks_and_advanced_restores_geometry() {
        let mut lock = WindowLock::default();
        let easy = lock.commands(false, at(1400.0, 860.0));
        assert_eq!(resizable(&easy), Some(false));
        assert!(easy.contains(&WindowCommand::InnerSize(MIN_SIZE)));
        assert!(easy.contains(&WindowCommand::EnableMaximizeButton(false)));
        assert!(easy.contains(&WindowCommand::Maximized(false)));

        let adv = lock.commands(true, at(MIN_SIZE.0, MIN_SIZE.1));
        assert_eq!(resizable(&adv), Some(true));
        assert!(adv.contains(&WindowCommand::InnerSize((1400.0, 860.0))));
        assert!(adv.contains(&WindowCommand::Position((120, 80))));
        assert!(adv.contains(&WindowCommand::EnableMaximizeButton(true)));
    }

    #[test]
    fn small_monitor_work_area_maximizes_and_allows_resize_in_easy_mode() {
        let mut lock = WindowLock::default();
        // 1920x1080 at 175% leaves ~1097 x 594 logical work area (< 640 height).
        let small_screen = Some(Geometry {
            size: MIN_SIZE,
            position: Some((0, 0)),
            maximized: false,
            monitor: Some((1097.0, 594.0)),
            work_area_physical: Some(PhysicalRect {
                left: 0,
                top: 0,
                right: 1920,
                bottom: 1040,
            }),
            scale: 1.75,
        });
        let cmds = lock.commands(false, small_screen);
        assert_eq!(resizable(&cmds), Some(true));
        assert!(cmds.contains(&WindowCommand::EnableMaximizeButton(true)));
        assert!(cmds.contains(&WindowCommand::Maximized(true)));
    }

    #[test]
    fn persisted_geometry_json_round_trips_and_rejects_corrupt_data() {
        let dir = TempDir::new("persist");
        let path = dir.path.join(GEOMETRY_FILE_NAME);

        let saved = PersistedGeometry {
            width: 1440.0,
            height: 900.0,
            x: Some(200),
            y: Some(100),
            maximized: true,
        };
        saved.save_to(&path).expect("save geometry");
        assert_eq!(PersistedGeometry::load_from(&path), Some(saved));

        // Corrupt JSON returns None cleanly.
        std::fs::write(&path, "{bad json").unwrap();
        assert_eq!(PersistedGeometry::load_from(&path), None);

        // Out-of-bounds dimensions return None.
        let tiny = PersistedGeometry {
            width: 100.0,
            height: 100.0,
            x: None,
            y: None,
            maximized: false,
        };
        assert!(!tiny.is_valid());
        assert!(tiny.save_to(&path).is_err());
    }

    #[test]
    fn clamping_keeps_offscreen_and_oversized_windows_inside_work_area() {
        let work_area = PhysicalRect {
            left: 0,
            top: 0,
            right: 1920,
            bottom: 1040,
        };
        // Saved on a disconnected monitor to the right and taller than 1040px.
        let saved = PersistedGeometry {
            width: 2400.0,
            height: 1400.0,
            x: Some(3200),
            y: Some(-400),
            maximized: false,
        };
        let clamped = saved.clamped_to(work_area, 1.0);
        assert!(clamped.width <= 1920.0 - WINDOW_CHROME.0);
        assert!(clamped.height <= 1040.0 - WINDOW_CHROME.1);
        assert!(clamped.x.unwrap() >= work_area.left);
        assert!(clamped.y.unwrap() >= work_area.top);
        assert!(clamped.x.unwrap() <= work_area.right);
        assert!(clamped.y.unwrap() <= work_area.bottom);
    }

    #[test]
    fn quitting_in_easy_mode_preserves_remembered_advanced_geometry() {
        let remembered = PersistedGeometry {
            width: 1500.0,
            height: 920.0,
            x: Some(60),
            y: Some(40),
            maximized: false,
        };
        let lock = WindowLock::remembering(Some(remembered));
        assert_eq!(
            lock.geometry_to_persist(false, at(MIN_SIZE.0, MIN_SIZE.1)),
            Some(remembered)
        );
        assert_eq!(
            lock.geometry_to_persist(true, at(1300.0, 820.0)),
            Some(PersistedGeometry {
                width: 1300.0,
                height: 820.0,
                x: Some(120),
                y: Some(80),
                maximized: false,
            })
        );
    }

    #[test]
    fn embedded_ico_contains_valid_small_and_large_entries() {
        let small = select_ico_entry(EMBEDDED_ICON_ICO, 16).expect("small icon entry");
        let big = select_ico_entry(EMBEDDED_ICON_ICO, 32).expect("big icon entry");
        assert!(!small.is_empty());
        assert!(!big.is_empty());
        assert_eq!(select_ico_entry(&[], 16), None);
        assert_eq!(select_ico_entry(&[0, 0, 2, 0, 1, 0], 16), None);
    }

    #[test]
    fn geometry_storage_round_trips_and_rejects_bad_values() {
        let g = Geometry::from_stored("1600 1000 0").unwrap();
        assert_eq!(g.stored(), "1600 1000 0");
        assert!(!g.maximized);
        assert!(Geometry::from_stored("2560 1400 1").unwrap().maximized);
        for bad in ["", "1600", "10 10 0", "NaN 1000 0", "1600 1000 2"] {
            assert_eq!(Geometry::from_stored(bad), None);
        }
    }

    #[derive(Debug, PartialEq)]
    enum RecordedCall {
        Maximized(bool),
        InnerSize((f32, f32)),
        Position((i32, i32)),
        FrameFlags(Option<bool>, Option<bool>),
    }

    #[derive(Default)]
    struct MockWindowTarget {
        calls: Vec<RecordedCall>,
    }

    impl CommandTarget for MockWindowTarget {
        fn set_maximized(&mut self, on: bool) {
            self.calls.push(RecordedCall::Maximized(on));
        }

        fn set_inner_size(&mut self, size: (f32, f32)) {
            self.calls.push(RecordedCall::InnerSize(size));
        }

        fn set_position(&mut self, pos: (i32, i32)) {
            self.calls.push(RecordedCall::Position(pos));
        }

        fn set_frame_flags(&mut self, resizable: Option<bool>, maximizable: Option<bool>) {
            self.calls
                .push(RecordedCall::FrameFlags(resizable, maximizable));
        }
    }

    #[test]
    fn apply_commands_flushes_enabling_frame_flags_before_size_position_and_maximize() {
        let mut lock = WindowLock::remembering(Some(PersistedGeometry {
            width: 1400.0,
            height: 860.0,
            x: Some(120),
            y: Some(80),
            maximized: true,
        }));
        let cmds = lock.commands(true, at(MIN_SIZE.0, MIN_SIZE.1));

        let mut target = MockWindowTarget::default();
        apply_commands_to(&mut target, &cmds);

        assert_eq!(
            target.calls,
            vec![
                RecordedCall::FrameFlags(Some(true), Some(true)),
                RecordedCall::InnerSize((1400.0, 860.0)),
                RecordedCall::Position((120, 80)),
                RecordedCall::Maximized(true),
            ]
        );
    }

    #[test]
    fn apply_commands_flushes_enabling_flags_before_maximize_on_small_monitor() {
        let mut lock = WindowLock::default();
        let small_screen = Some(Geometry {
            size: MIN_SIZE,
            position: Some((0, 0)),
            maximized: false,
            monitor: Some((1097.0, 594.0)),
            work_area_physical: Some(PhysicalRect {
                left: 0,
                top: 0,
                right: 1920,
                bottom: 1040,
            }),
            scale: 1.75,
        });
        let cmds = lock.commands(false, small_screen);

        let mut target = MockWindowTarget::default();
        apply_commands_to(&mut target, &cmds);

        assert_eq!(
            target.calls,
            vec![
                RecordedCall::FrameFlags(Some(true), Some(true)),
                RecordedCall::Maximized(true),
            ]
        );
    }

    #[test]
    fn apply_commands_defers_disabling_frame_flags_until_after_unmaximize_and_resize() {
        let mut lock = WindowLock::default();
        let easy_cmds = lock.commands(false, at(1400.0, 860.0));

        let mut target = MockWindowTarget::default();
        apply_commands_to(&mut target, &easy_cmds);

        assert_eq!(
            target.calls,
            vec![
                RecordedCall::Maximized(false),
                RecordedCall::InnerSize(MIN_SIZE),
                RecordedCall::FrameFlags(Some(false), Some(false)),
            ]
        );

        // Even if disabling flags are ordered ahead of Maximized(false)/InnerSize,
        // apply_commands still defers them until after geometry changes complete.
        let reordered = [
            WindowCommand::Resizable(false),
            WindowCommand::EnableMaximizeButton(false),
            WindowCommand::Maximized(false),
            WindowCommand::InnerSize(MIN_SIZE),
        ];
        let mut target2 = MockWindowTarget::default();
        apply_commands_to(&mut target2, &reordered);

        assert_eq!(
            target2.calls,
            vec![
                RecordedCall::Maximized(false),
                RecordedCall::InnerSize(MIN_SIZE),
                RecordedCall::FrameFlags(Some(false), Some(false)),
            ]
        );
    }

    #[test]
    fn persisted_geometry_rejects_minimized_sentinel_coordinates() {
        let dir = TempDir::new("sentinel");
        let path = dir.path.join(GEOMETRY_FILE_NAME);

        for (x, y) in [(-32000, -32000), (-32000, 100), (100, -32000), (-30000, 0)] {
            let bad = PersistedGeometry {
                width: 1280.0,
                height: 820.0,
                x: Some(x),
                y: Some(y),
                maximized: false,
            };
            assert!(
                !bad.is_valid(),
                "sentinel coord ({x}, {y}) must be rejected"
            );
            assert!(bad.save_to(&path).is_err());

            // Pre-existing corrupted JSON on disk must also be rejected on load.
            std::fs::write(&path, serde_json::to_string_pretty(&bad).unwrap()).unwrap();
            assert_eq!(PersistedGeometry::load_from(&path), None);
        }

        // Legitimate negative multi-monitor coordinates remain valid.
        let left_monitor = PersistedGeometry {
            width: 1280.0,
            height: 820.0,
            x: Some(-1920),
            y: Some(100),
            maximized: false,
        };
        assert!(left_monitor.is_valid());
        left_monitor.save_to(&path).unwrap();
        assert_eq!(PersistedGeometry::load_from(&path), Some(left_monitor));
    }

    #[test]
    fn resolve_geometry_substitutes_normal_rect_when_minimized() {
        let work_area = PhysicalRect {
            left: 0,
            top: 0,
            right: 1920,
            bottom: 1040,
        };
        // Closing while minimized: winit reports (-32000, -32000), Win32
        // GetWindowPlacement provides rcNormalPosition and WPF_RESTORETOMAXIMIZED.
        let placement = WindowPlacement {
            normal_rect: PhysicalRect {
                left: 160,
                top: 90,
                right: 160 + 1416,
                bottom: 90 + 900,
            },
            is_maximized: true,
            is_minimized: true,
        };
        let geom = resolve_geometry(
            (1280, 820),
            (-32000, -32000),
            false,
            true,
            1.0,
            Some(work_area),
            Some(placement),
        )
        .expect("minimized window with placement must resolve to normal rect");

        assert_eq!(geom.position, Some((160, 90)));
        assert_eq!(geom.size, (1400.0, 860.0));
        assert!(geom.maximized);
        let persisted = geom.to_persisted().expect("valid persisted geometry");
        assert_eq!(persisted.x, Some(160));
        assert_eq!(persisted.y, Some(90));
        assert_eq!(persisted.width, 1400.0);
        assert_eq!(persisted.height, 860.0);
        assert!(persisted.maximized);

        // Minimized without Win32 placement returns None rather than saving (-32000, -32000).
        assert_eq!(
            resolve_geometry((1280, 820), (-32000, -32000), false, true, 1.0, None, None),
            None
        );

        // Non-minimized snapshot that still carries sentinel coordinates strips the bogus position.
        let stripped = resolve_geometry(
            (1280, 820),
            (-32000, -32000),
            false,
            false,
            1.0,
            Some(work_area),
            None,
        )
        .expect("valid size remains usable");
        assert_eq!(stripped.position, None);
    }

    #[test]
    fn window_lock_retains_saved_geometry_until_work_area_known_then_clamps() {
        // Saved off-screen on a disconnected monitor and oversized for 1920x1040.
        let saved = PersistedGeometry {
            width: 2400.0,
            height: 1400.0,
            x: Some(3200),
            y: Some(-400),
            maximized: false,
        };
        let mut lock = WindowLock::remembering(Some(saved));

        // 1. Pre-HWND call: work_area_physical is None. Must NOT consume
        //    before_lock or emit unclamped InnerSize/Position.
        let pre_hwnd = Some(Geometry {
            size: MIN_SIZE,
            position: Some((0, 0)),
            maximized: false,
            monitor: None,
            work_area_physical: None,
            scale: 1.0,
        });
        let first = lock.commands(true, pre_hwnd);
        assert_eq!(lock.kept(), Some(saved));
        assert!(
            !first.iter().any(|c| matches!(
                c,
                WindowCommand::InnerSize(_)
                    | WindowCommand::Position(_)
                    | WindowCommand::Maximized(_)
            )),
            "pre-HWND commands must not emit unclamped saved geometry: {first:?}"
        );

        // 2. Post-HWND call (even without explicit invalidate): work_area_physical
        //    is now available -> consumes before_lock and clamps strictly inside work area.
        let work_area = PhysicalRect {
            left: 0,
            top: 0,
            right: 1920,
            bottom: 1040,
        };
        let post_hwnd = Some(Geometry {
            size: MIN_SIZE,
            position: Some((100, 100)),
            maximized: false,
            monitor: Some((1920.0, 1040.0)),
            work_area_physical: Some(work_area),
            scale: 1.0,
        });
        let second = lock.commands(true, post_hwnd);
        assert_eq!(lock.kept(), None);

        let expected = saved.clamped_to(work_area, 1.0);
        assert!(second.contains(&WindowCommand::InnerSize((expected.width, expected.height))));
        assert!(second.contains(&WindowCommand::Position((
            expected.x.unwrap(),
            expected.y.unwrap()
        ))));
        assert!(expected.width <= 1920.0 - WINDOW_CHROME.0);
        assert!(expected.height <= 1040.0 - WINDOW_CHROME.1);
        assert!(expected.x.unwrap() >= work_area.left && expected.x.unwrap() <= work_area.right);
        assert!(expected.y.unwrap() >= work_area.top && expected.y.unwrap() <= work_area.bottom);

        // 3. Subsequent identical call emits nothing.
        assert!(lock.commands(true, post_hwnd).is_empty());
    }

    #[test]
    fn window_lock_clamps_after_invalidate_following_pre_hwnd_sync() {
        let saved = PersistedGeometry {
            width: 2200.0,
            height: 1300.0,
            x: Some(2800),
            y: Some(1500),
            maximized: true,
        };
        let mut lock = WindowLock::remembering(Some(saved));

        // Pre-HWND sync in run_native()
        let _ = lock.commands(true, None);
        assert_eq!(lock.kept(), Some(saved));

        // attach_native_window() invalidates lock once HWND exists
        lock.invalidate();
        let work_area = PhysicalRect {
            left: 0,
            top: 0,
            right: 1920,
            bottom: 1040,
        };
        let post_hwnd = Some(Geometry {
            size: MIN_SIZE,
            position: Some((50, 50)),
            maximized: false,
            monitor: Some((1920.0, 1040.0)),
            work_area_physical: Some(work_area),
            scale: 1.0,
        });
        let cmds = lock.commands(true, post_hwnd);
        assert_eq!(lock.kept(), None);
        let expected = saved.clamped_to(work_area, 1.0);
        assert!(cmds.contains(&WindowCommand::InnerSize((expected.width, expected.height))));
        assert!(cmds.contains(&WindowCommand::Position((
            expected.x.unwrap(),
            expected.y.unwrap()
        ))));
        assert!(cmds.contains(&WindowCommand::Maximized(true)));
    }

    #[test]
    fn geometry_path_lives_under_program_data_and_load_rejects_oversized_and_junctions() {
        assert_eq!(
            geometry_path(),
            crate::utils::known_folders::app_data_dir().join(GEOMETRY_FILE_NAME)
        );

        let dir = TempDir::new("geom_bounds");
        let real = dir.path.join("real");
        std::fs::create_dir_all(&real).unwrap();

        let huge = real.join("huge.json");
        std::fs::write(&huge, vec![b' '; (MAX_GEOMETRY_BYTES as usize) + 64]).unwrap();
        assert_eq!(PersistedGeometry::load_from(&huge), None);

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            let good = real.join(GEOMETRY_FILE_NAME);
            PersistedGeometry {
                width: 1280.0,
                height: 800.0,
                x: Some(100),
                y: Some(100),
                maximized: false,
            }
            .save_to(&good)
            .unwrap();
            let link = dir.path.join("link");
            let made = std::process::Command::new("cmd.exe")
                .args(["/d", "/c", "mklink", "/J"])
                .arg(&link)
                .arg(&real)
                .creation_flags(0x0800_0000)
                .output()
                .unwrap();
            assert!(made.status.success());
            assert_eq!(
                PersistedGeometry::load_from(&link.join(GEOMETRY_FILE_NAME)),
                None
            );
            let _ = std::fs::remove_dir(&link);
        }
    }

    #[test]
    fn small_display_advanced_window_does_not_remaximize_on_subsequent_ticks() {
        let saved = PersistedGeometry {
            width: 1400.0,
            height: 860.0,
            x: Some(120),
            y: Some(80),
            maximized: false,
        };
        let mut lock = WindowLock::remembering(Some(saved));

        // High-DPI laptop work area: 1366x728 at 150% -> ~910x485 logical (< 976x680).
        let small_work_area = PhysicalRect {
            left: 0,
            top: 0,
            right: 1366,
            bottom: 728,
        };
        let small_screen = |maximized: bool, size: (f32, f32)| {
            Some(Geometry {
                size,
                position: Some((0, 0)),
                maximized,
                monitor: Some(small_work_area.logical_size(1.5)),
                work_area_physical: Some(small_work_area),
                scale: 1.5,
            })
        };

        // 1. Initial apply maximizes once and clears stale startup `before_lock`.
        let first = lock.commands(true, small_screen(false, MIN_SIZE));
        assert!(first.contains(&WindowCommand::Maximized(true)), "{first:?}");
        assert_eq!(lock.kept(), None);

        // 2. Subsequent ticks — even after the user unmaximizes and resizes —
        //    must emit NO commands instead of fighting the user on every tick (#4).
        assert!(
            lock.commands(true, small_screen(true, (910.0, 485.0)))
                .is_empty()
        );
        assert!(
            lock.commands(true, small_screen(false, (800.0, 460.0)))
                .is_empty()
        );
        assert!(
            lock.commands(true, small_screen(false, (800.0, 460.0)))
                .is_empty()
        );

        // 3. Moving to a larger display later unlocks MinInnerSize without
        //    snapping back to stale startup `before_lock` coordinates.
        let moved_to_big = lock.commands(true, at(1100.0, 720.0));
        assert_eq!(moved_to_big, vec![WindowCommand::MinInnerSize(MIN_SIZE)]);
        assert!(lock.commands(true, at(1100.0, 720.0)).is_empty());

        // 4. Easy mode on a small display still preserves remembered Advanced
        //    geometry and also emits commands only once.
        let mut easy_lock = WindowLock::remembering(Some(saved));
        let easy_first = easy_lock.commands(false, small_screen(false, MIN_SIZE));
        assert!(easy_first.contains(&WindowCommand::Maximized(true)));
        assert_eq!(easy_lock.kept(), Some(saved));
        assert!(
            easy_lock
                .commands(false, small_screen(false, (800.0, 460.0)))
                .is_empty()
        );
    }
}
