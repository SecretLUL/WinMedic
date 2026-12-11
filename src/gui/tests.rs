//! Phase 1 off-screen Slint software renderer smoke tests.
//!
//! Renders `MainWindow` strictly off-screen using Slint's
//! `MinimalSoftwareWindow` + `SoftwareRenderer` — never opens a real OS window,
//! never touches disk or desktop state, and verifies both Dark and Light
//! Petrol/Teal palettes at minimum window size (`960x640`).

use super::*;
use crate::app::App;
use crate::config::ThemePreference;
use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
use slint::platform::{Platform, PlatformError, WindowAdapter};
use slint::{PhysicalSize, Rgb8Pixel};
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Instant;

const TEST_WIDTH: u32 = 960;
const TEST_HEIGHT: u32 = 640;

thread_local! {
    static PLATFORM_INSTALLED: Cell<bool> = const { Cell::new(false) };
    static LAST_SOFTWARE_WINDOW: RefCell<Option<Rc<MinimalSoftwareWindow>>> = const { RefCell::new(None) };
}

struct OffscreenTestPlatform {
    started: Instant,
}

impl Platform for OffscreenTestPlatform {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, PlatformError> {
        let window = MinimalSoftwareWindow::new(RepaintBufferType::ReusedBuffer);
        window.set_size(PhysicalSize::new(TEST_WIDTH, TEST_HEIGHT));
        LAST_SOFTWARE_WINDOW.with(|slot| {
            *slot.borrow_mut() = Some(Rc::clone(&window));
        });
        Ok(window)
    }

    fn duration_since_start(&self) -> Duration {
        self.started.elapsed()
    }
}

/// Install the off-screen software renderer platform on the current test thread
/// so `MainWindow::new()` never initializes `winit` or opens an OS window.
fn ensure_offscreen_platform() {
    PLATFORM_INSTALLED.with(|installed| {
        if !installed.get() {
            let _ = slint::platform::set_platform(Box::new(OffscreenTestPlatform {
                started: Instant::now(),
            }));
            installed.set(true);
        }
    });
}

fn render_offscreen(mut app: App) -> Vec<Rgb8Pixel> {
    ensure_offscreen_platform();
    LAST_SOFTWARE_WINDOW.with(|slot| {
        *slot.borrow_mut() = None;
    });

    let main_window = MainWindow::new().expect("MainWindow should instantiate off-screen");
    let sw_window = LAST_SOFTWARE_WINDOW
        .with(|slot| slot.borrow().clone())
        .expect("OffscreenTestPlatform must capture MinimalSoftwareWindow");

    sw_window.set_size(PhysicalSize::new(TEST_WIDTH, TEST_HEIGHT));
    let mut ui = bridge::UiState::default();
    bridge::sync_to_window(&main_window, &mut app, &mut ui);

    slint::platform::update_timers_and_animations();
    sw_window.request_redraw();

    let mut buffer = vec![Rgb8Pixel::new(0, 0, 0); (TEST_WIDTH * TEST_HEIGHT) as usize];
    let drawn = sw_window.draw_if_needed(|renderer| {
        renderer.render(&mut buffer, TEST_WIDTH as usize);
    });
    assert!(drawn, "SoftwareRenderer must draw the requested frame");
    buffer
}

fn distinct_pixel_colors(buffer: &[Rgb8Pixel]) -> usize {
    let mut seen = std::collections::HashSet::new();
    for px in buffer {
        seen.insert((px.r, px.g, px.b));
        if seen.len() >= 16 {
            break;
        }
    }
    seen.len()
}

#[test]
fn main_window_renders_offscreen_in_dark_and_light_mode_at_min_size() {
    let mut dark_app = App::new();
    dark_app.config.theme = ThemePreference::Dark;
    let dark_buf = render_offscreen(dark_app);

    let mut light_app = App::new();
    light_app.config.theme = ThemePreference::Light;
    let light_buf = render_offscreen(light_app);

    // Non-blank: multiple distinct Petrol/Teal surface, card, border, and text pixels.
    assert!(
        distinct_pixel_colors(&dark_buf) >= 5,
        "Dark mode frame appears blank or monochromatic"
    );
    assert!(
        distinct_pixel_colors(&light_buf) >= 5,
        "Light mode frame appears blank or monochromatic"
    );

    // Dark and Light frames must actually differ significantly in luminance.
    let avg_luma = |buf: &[Rgb8Pixel]| -> f64 {
        let sum: u64 = buf
            .iter()
            .map(|p| u64::from(p.r) + u64::from(p.g) + u64::from(p.b))
            .sum();
        sum as f64 / (buf.len() as f64 * 3.0)
    };
    let dark_luma = avg_luma(&dark_buf);
    let light_luma = avg_luma(&light_buf);
    assert!(
        dark_luma < 80.0 && light_luma > 180.0,
        "Expected dark luma < 80 and light luma > 180, got dark={dark_luma:.1}, light={light_luma:.1}"
    );
}

#[test]
fn main_window_renders_usage_consent_modal_offscreen() {
    let mut app = App::new();
    app.config.theme = ThemePreference::Dark;
    app.usage.receiver = Some(crate::app::usage::tests::RECEIVER);
    app.open_usage_question();
    assert!(!app.config.share_usage_data);
    assert!(app.usage.consent_checked);

    let buf = render_offscreen(app);
    assert!(
        distinct_pixel_colors(&buf) >= 5,
        "UsageConsent modal frame appears blank"
    );
}

#[test]
fn runtime_tick_logic_runs_cleanly_with_inert_taskbar() {
    let mut runtime = WinMedicRuntime::from_app(App::new(), taskbar::Taskbar::inert());
    runtime.tick_logic();
    assert!(!runtime.app.should_quit);
}

#[test]
fn no_rotate_or_scale_transforms_exist_in_slint_sources() {
    let ui_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("ui");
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
