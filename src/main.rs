// Everything lives in the `winmedic` library target (see `src/lib.rs`), which is
// also what the integration tests link against. The binary is a thin front end
// over it — declaring `mod app; mod config; …` here again would compile every
// module a second time into a separate, untested set of types.
use winmedic::{cli, engine, gui, modules, safety, utils};

use clap::Parser;
use std::ffi::OsString;
use std::panic::AssertUnwindSafe;
use std::process::ExitCode;
use std::time::Duration;

use cli::{
    CliArgs, CliCommand, run_headless_command, run_inspection_command, run_retired_helper,
    run_uninstall,
};
use engine::exit_code;
use utils::admin::is_admin;

/// Slint/wgpu environment variables explicitly scrubbed at startup in addition
/// to the case-insensitive prefix sweep of
/// [`utils::cmd::is_scrubbed_env_var`].
const EXPLICIT_SCRUBBED_ENV_VARS: &[&str] = &[
    "SLINT_DEFAULT_FONT",
    "SLINT_FONT_PATH",
    "SLINT_BACKEND",
    "SLINT_STYLE",
    "SLINT_SCALE_FACTOR",
    "SLINT_FULLSCREEN",
    "SLINT_DEBUG_PERFORMANCE",
    "SLINT_WGPU_CPU",
    "SLINT_SOFTWARE_RENDERER_PARLEY_DISABLED",
];

fn main() -> ExitCode {
    load_dlls_from_system32_only();
    scrub_inherited_env_vars();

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
    let command = match CliCommand::resolve(args) {
        Ok(command) => command,
        Err(err) => {
            eprintln!("WinMedic: {err}");
            return ExitCode::from(exit_code::USAGE);
        }
    };
    if let Some(dir) = safety::audit::AuditLogger::real().log_dir() {
        utils::crash_log::install(dir.to_path_buf(), command.crash_mode());
    }

    // A panic nothing caught on its way here has left its crash log by now. It
    // ends the run with the exit code for WinMedic itself failing, not the 101
    // Rust exits with.
    match std::panic::catch_unwind(AssertUnwindSafe(move || run(command))) {
        Ok(Ok(code)) => ExitCode::from(code),
        Ok(Err(err)) => {
            eprintln!("WinMedic: {}", err);
            ExitCode::from(exit_code::INTERNAL_ERROR)
        }
        Err(_) => ExitCode::from(exit_code::INTERNAL_ERROR),
    }
}

/// Remove every environment variable that [`utils::cmd::is_scrubbed_env_var`]
/// names before anything spawns threads, starts a program or initialises
/// Slint.
///
/// WinMedic runs elevated (Administrator), so an unelevated caller or parent
/// shell must not be able to redirect font loading (`SLINT_DEFAULT_FONT`,
/// `SLINT_FONT_PATH`), backend/renderer selection (`SLINT_BACKEND`,
/// `SLINT_WGPU_CPU`, `SLINT_SOFTWARE_RENDERER_PARLEY_DISABLED`), or display
/// behavior (`SLINT_STYLE`, `SLINT_SCALE_FACTOR`, `SLINT_FULLSCREEN`,
/// `SLINT_DEBUG_PERFORMANCE`) via inherited environment variables. Nor may it
/// have the .NET runtime load a DLL of its choice into the Windows PowerShell
/// WinMedic starts (`COR_PROFILER_PATH`). Every program WinMedic starts
/// inherits this process's environment, so removing them here covers all.
fn scrub_inherited_env_vars() {
    let mut to_remove: Vec<OsString> = std::env::vars_os()
        .map(|(key, _)| key)
        .filter(|key| utils::cmd::is_scrubbed_env_var(&key.to_string_lossy()))
        .collect();

    for name in EXPLICIT_SCRUBBED_ENV_VARS {
        to_remove.push(OsString::from(name));
    }

    // SAFETY: Called synchronously at the very start of `main()` while the
    // process is strictly single-threaded — before any tokio runtime, Slint
    // backend, or worker thread exists — so no concurrent `std::env::var` or
    // C `getenv` calls can race with `remove_var` (Rust 2024 requirement).
    for key in to_remove {
        unsafe { std::env::remove_var(key) };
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
fn run(command: CliCommand) -> Result<u8, Box<dyn std::error::Error>> {
    // Read-only inspection commands (`--status`, `--show`, `--list-modules`,
    // `--history`) do not mutate Windows, so they run cleanly without
    // Administrator rights, leftover sweeping, or spawning a Tokio runtime.
    if let CliCommand::Inspect { command, output } = command {
        return Ok(run_inspection_command(&command, output));
    }

    // The manifest has Windows ask for Administrator rights before WinMedic
    // starts (build.rs). Only a start that bypasses it, such as the
    // RunAsInvoker compatibility layer, gets here without them, and every
    // check and repair would then fail on "access denied".
    if !is_admin() {
        const WHY: &str = "WinMedic needs Administrator rights. Start it as Administrator.";
        if command.uses_console() {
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

    match command {
        CliCommand::Gui => run_gui(),
        CliCommand::Helper => {
            utils::console::release_console_if_owned();
            Ok(run_retired_helper())
        }
        CliCommand::Uninstall { purge } => Ok(run_uninstall(purge)),
        CliCommand::Inspect { command, output } => Ok(run_inspection_command(&command, output)),
        headless @ (CliCommand::Fix(_) | CliCommand::Safety { .. } | CliCommand::Scan(_)) => {
            utils::cmd::block_on_bounded_shutdown(
                run_headless_command(headless),
                HEADLESS_RUNTIME_SHUTDOWN_GRACE,
            )?
        }
    }
}

/// Grace period given to clean blocking tasks before detaching lingering ones
/// when headless CLI execution exits.
const HEADLESS_RUNTIME_SHUTDOWN_GRACE: Duration = Duration::from_millis(250);

fn run_gui() -> Result<u8, Box<dyn std::error::Error>> {
    // WinMedic links into the console subsystem so that its headless mode keeps
    // its exit codes and its pipes; see `utils::console` for the whole argument.
    // The window has no use for the console that came with it.
    utils::console::release_console_if_owned();

    // The engine is spawned onto tokio from inside the GUI event loop —
    // `App::start_scan` calls `tokio::spawn` directly — so a runtime has to be
    // current on the thread Slint runs on.
    let runtime = tokio::runtime::Runtime::new()?;

    // A panic in the window itself ends it. Caught here, and not in `main`, so
    // that the runtime is still shut down below rather than dropped.
    let result = {
        let _guard = runtime.enter();
        std::panic::catch_unwind(AssertUnwindSafe(gui::run_native))
    };

    // The engine waits for this after every repair run that ends normally. A
    // panic in the window or in a run skips that, and may leave services
    // stopped or a Windows ISO mounted; both are cleaned up on this runtime,
    // which has to live that long. With nothing pending it returns at once.
    runtime.block_on(async {
        tokio::join!(
            utils::service::started_again(utils::service::START_AGAIN_LIMIT),
            modules::system_integrity::pending_dismounts(Duration::from_secs(60)),
        );
    });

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
        // nobody. Slint uses the pure-CPU software renderer, so a failure here
        // usually means the Windows windowing subsystem could not create a
        // surface — and the command line can still run every check and repair.
        could_not_open_window(
            &err.to_string(),
            "Windows could not create the application window or its software rendering \
             surface. That usually means the desktop session or Windows system files \
             are damaged.",
        );
        return Err(err.into());
    }

    // Done after the window closes so geometry persistence does not recreate
    // deleted folders and any stopped services are already restored.
    if utils::self_remove::requested() {
        match utils::self_remove::remove_this_installation() {
            Ok(hint) => utils::console::show_info_dialog("WinMedic", &hint),
            Err(problem) => {
                utils::console::show_error_dialog(
                    "WinMedic",
                    &format!(
                        "WinMedic was not removed completely: {problem}.\n\n\
                         Start WinMedic again and remove it once more."
                    ),
                );
                return Ok(exit_code::INTERNAL_ERROR);
            }
        }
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
