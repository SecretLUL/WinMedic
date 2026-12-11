// Everything lives in the `winmedic` library target (see `src/lib.rs`), which is
// also what the integration tests link against. The binary is a thin front end
// over it — declaring `mod app; mod config; …` here again would compile every
// module a second time into a separate, untested set of types.
use winmedic::{cli, engine, gui, safety, utils};

use clap::Parser;
use std::panic::AssertUnwindSafe;
use std::process::ExitCode;

use cli::{CliArgs, crash_mode, run_headless, run_uninstall};
use engine::exit_code;
use utils::admin::is_admin;

fn main() -> ExitCode {
    load_dlls_from_system32_only();
    // clap ends a command line it does not understand with its own 2, which
    // here means "open critical issues": a typo in a script opened a ticket.
    let args = match CliArgs::try_parse() {
        Ok(args) => args,
        Err(error) => {
            // The message, or the text --help and --version asked for.
            let _ = error.print();
            return ExitCode::from(exit_code::from_command_line(error.use_stderr()));
        }
    };
    if let Some(dir) = safety::audit::AuditLogger::real().log_dir() {
        utils::crash_log::install(dir.to_path_buf(), crash_mode(&args));
    }

    // A panic nothing caught on its way here has left its crash log by now. It
    // ends the run with the exit code for WinMedic itself failing, not the 101
    // Rust exits with.
    match std::panic::catch_unwind(AssertUnwindSafe(move || run(args))) {
        Ok(Ok(code)) => ExitCode::from(code),
        Ok(Err(err)) => {
            eprintln!("WinMedic: {}", err);
            ExitCode::from(exit_code::INTERNAL_ERROR)
        }
        Err(_) => ExitCode::from(exit_code::INTERNAL_ERROR),
    }
}

/// Have Windows look for a DLL in System32 only, before anything loads one.
///
/// winmedic.exe usually runs from Downloads or from WinGet's package folder,
/// which the signed-in user can write to without Administrator rights, and
/// Windows looks for a DLL next to the executable first: one put there would
/// run inside the elevated process. WinMedic brings no DLLs of its own, and
/// the ones it uses are Windows' own. The DLLs the executable imports are
/// loaded before `main`, so the linker sets the same rule for them
/// (`/DEPENDENTLOADFLAG`, build.rs).
fn load_dlls_from_system32_only() {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::LibraryLoader::{
            LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories,
        };
        // Only Windows 7 without KB2533623 lacks it, and WinMedic needs 10.
        unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) };
    }
}

/// Decide which of the two front ends this invocation wants, and give it a
/// runtime.
///
/// Deliberately not `#[tokio::main]`. That attribute would put `main` itself
/// inside a runtime, and `run_gui` has to build one it can hold open for the
/// life of the window — building a runtime from inside another one panics.
/// Each branch therefore owns its own.
fn run(args: CliArgs) -> Result<u8, Box<dyn std::error::Error>> {
    // The manifest has Windows ask for Administrator rights before WinMedic
    // starts (build.rs). Only a start that bypasses it, such as the
    // RunAsInvoker compatibility layer, gets here without them, and every
    // check and repair would then fail on "access denied".
    if !is_admin() {
        const WHY: &str = "WinMedic needs Administrator rights. Start it as Administrator.";
        if args.is_headless() || args.uninstall {
            eprintln!("WinMedic: {WHY}");
        } else {
            utils::console::show_error_dialog("WinMedic", WHY);
        }
        return Ok(exit_code::NEEDS_ADMIN);
    }

    // A binary replaced by an in-place update is still mapped by the process
    // that replaced it, so it cannot delete itself; the new version, started by
    // that process as it closes, is the first that can. Best-effort and silent:
    // leftover junk beside the executable is untidy, never a reason to refuse
    // to run.
    utils::self_update::sweep_leftovers_beside_current_exe();

    // A WinMedic that was ended while it created a restore point left
    // Windows' once-a-day limit for them lifted; this start puts it back.
    safety::restore_point::put_back_daily_limit();

    if args.uninstall {
        return Ok(run_uninstall(args.purge));
    }

    if args.is_headless() {
        if args.helper {
            utils::console::release_console_if_owned();
        }
        let runtime = tokio::runtime::Runtime::new()?;
        runtime.block_on(run_headless(args))
    } else {
        run_gui()
    }
}

// --------------------------------------------------------------------- GUI

fn run_gui() -> Result<u8, Box<dyn std::error::Error>> {
    // WinMedic links into the console subsystem so that its headless mode keeps
    // its exit codes and its pipes; see `utils::console` for the whole argument.
    // The window has no use for the console that came with it.
    utils::console::release_console_if_owned();

    // The engine is spawned onto tokio from inside the draw loop —
    // `App::start_scan` calls `tokio::spawn` directly — so a runtime has to be
    // current on the thread eframe draws from.
    let runtime = tokio::runtime::Runtime::new()?;

    let mut viewport = eframe::egui::ViewportBuilder::default()
        .with_title("WinMedic")
        .with_inner_size([1280.0, 820.0])
        .with_min_inner_size(gui::window::MIN_SIZE);

    // The same mark the executable carries in its PE resources, so the title
    // bar and the taskbar agree with Explorer. A window with no icon still
    // works, which is why a decode failure is not worth refusing to start over.
    if let Ok(icon) = eframe::icon_data::from_png_bytes(include_bytes!("../assets/logo.png")) {
        viewport = viewport.with_icon(icon);
    }

    // Listing the adapters runs the graphics driver's code, and wgpu unwraps
    // what the driver answers (GetDesc2, CheckFeatureSupport). A driver that
    // fails one of them panics here, before the window and outside the catch
    // below: WinMedic was simply gone, with a crash log and exit code 5 and
    // nothing on screen, the console having been released already.
    let Ok(wgpu_options) = std::panic::catch_unwind(gui::renderer::wgpu_configuration) else {
        runtime.shutdown_background();
        could_not_open_window(
            "The graphics driver failed while WinMedic asked it which graphics cards there are.",
            "That usually means a damaged or outdated graphics driver.",
        );
        return Ok(exit_code::INTERNAL_ERROR);
    };

    let options = eframe::NativeOptions {
        viewport,
        wgpu_options,
        ..Default::default()
    };

    // A panic in the window itself ends it. Caught here, and not in `main`, so
    // that the runtime is still shut down below rather than dropped.
    let result = {
        let _guard = runtime.enter();
        std::panic::catch_unwind(AssertUnwindSafe(|| {
            eframe::run_native(
                "WinMedic",
                options,
                Box::new(move |cc| Ok(Box::new(gui::WinMedicApp::new(cc)))),
            )
        }))
    };

    // A repair the window cancelled to close may have left services stopped;
    // they are started again on this runtime, which has to live that long.
    runtime.block_on(utils::service::started_again(
        utils::service::START_AGAIN_LIMIT,
    ));

    // Shut down rather than drop: a scan can still be in flight when the window
    // closes, and dropping the runtime would block on it. Closing the window
    // should not wait for a DISM call that has not come back yet.
    runtime.shutdown_background();

    let Ok(result) = result else {
        // Without this, the window would just be gone.
        utils::console::show_error_dialog(
            "WinMedic stopped",
            "WinMedic ran into an error of its own and had to close.\n\n\
             Start it again to send a report about it.",
        );
        return Ok(exit_code::INTERNAL_ERROR);
    };

    if let Err(err) = result {
        // The console is gone by now, so the error `main` prints would reach
        // nobody. A missing or failing graphics driver no longer gets here:
        // the window then draws with Windows' software renderer
        // (`gui::renderer`). What is left is Direct3D 12 failing there too,
        // which usually means damaged system files - and those the command
        // line can repair.
        could_not_open_window(
            &err.to_string(),
            "Direct3D 12 could not draw it, neither through the graphics card nor with \
             Windows' own software renderer. That usually means that Windows system files \
             are damaged.",
        );
        return Err(err.into());
    }

    // "Remove WinMedic from this PC", confirmed in the window. Done here and
    // not there: eframe has written the window's position by now, into the
    // folder that goes, and the services above are running again.
    if utils::self_remove::requested()
        && let Err(problem) = utils::self_remove::remove_this_installation()
    {
        utils::console::show_error_dialog(
            "WinMedic",
            &format!(
                "WinMedic was not removed completely: {problem}.\n\n\
                 Start WinMedic again and remove it once more."
            ),
        );
        return Ok(exit_code::INTERNAL_ERROR);
    }
    Ok(exit_code::OK)
}

/// Say that there will be no window, why, and that everything also runs
/// without one. A message box: the console is gone by now.
fn could_not_open_window(what_happened: &str, what_it_means: &str) {
    utils::console::show_error_dialog(
        "WinMedic could not open its window",
        &format!(
            "WinMedic could not open its window:\n\n{what_happened}\n\n{what_it_means}\n\n\
             Every check and repair also runs without the window. From a Command Prompt \
             started as Administrator,\n\n\
             \x20   winmedic --scan --output report.html\n\n\
             writes a report you can open in any browser, and winmedic --auto-fix repairs \
             what is safe to repair; winmedic --help lists the rest."
        ),
    );
}
