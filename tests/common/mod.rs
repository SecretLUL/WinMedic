use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc::Sender;

use winmedic::engine::issue::Issue;
use winmedic::engine::runner::DiagnosticEngine;
use winmedic::modules::system_cleaner::{CleanerPaths, SystemCleanerModule};
use winmedic::modules::{DiagnosticModule, FixProgress, ModuleConfig, ModuleProgress};
use winmedic::utils::cmd::{CmdOutput, CommandRunner};

static TEST_COUNTER: AtomicUsize = AtomicUsize::new(1);

/// Build a `SystemCleanerModule` rooted inside an existing `TempWorkspace`.
pub fn sandboxed_cleaner_with_workspace(
    ws: &TempWorkspace,
    runner: Arc<dyn CommandRunner>,
) -> SystemCleanerModule {
    SystemCleanerModule::with_runner_and_paths(
        ModuleConfig::default(),
        runner,
        CleanerPaths::rooted_at(ws.path()),
    )
}

/// Build a `SystemCleanerModule` whose filesystem roots all live inside a fresh
/// temporary workspace.
///
/// `scan` and `fix` delete for real. A test must never build this module with
/// the default env-derived paths: that aims it at the *test machine's* own
/// browser caches, WER archives and `C:\Windows\Panther`, and `cargo test`
/// would wipe them.
///
/// The returned workspace owns the directory — keep it bound for the duration of
/// the test (`let (_sandbox, module) = ...`) so cleanup happens on drop.
pub fn sandboxed_cleaner(
    prefix: &str,
    runner: Arc<dyn CommandRunner>,
) -> (TempWorkspace, SystemCleanerModule) {
    let ws = TempWorkspace::new(prefix);
    let module = sandboxed_cleaner_with_workspace(&ws, runner);
    (ws, module)
}

/// Lightweight inert module used alongside a real sandboxed module when testing
/// 17-module `DiagnosticEngine` orchestration without touching the host OS.
pub struct StubDiagnosticModule {
    id: &'static str,
    name: &'static str,
}

impl StubDiagnosticModule {
    pub const fn new(id: &'static str, name: &'static str) -> Self {
        Self { id, name }
    }
}

#[async_trait::async_trait]
impl DiagnosticModule for StubDiagnosticModule {
    fn id(&self) -> &'static str {
        self.id
    }

    fn name(&self) -> &'static str {
        self.name
    }

    fn description(&self) -> &'static str {
        "Inert stub module for isolated engine tests"
    }

    fn icon(&self) -> &'static str {
        "[STB]"
    }

    async fn scan(
        &self,
        _progress_tx: Option<Sender<ModuleProgress>>,
    ) -> Result<Vec<Issue>, String> {
        Ok(Vec::new())
    }

    async fn fix(
        &self,
        _issue_id: &str,
        _progress_tx: Option<Sender<FixProgress>>,
    ) -> Result<String, String> {
        Ok("stub repair completed".to_string())
    }
}

/// Build a 17-module `DiagnosticEngine` with a real sandboxed
/// `SystemCleanerModule` rooted inside `ws` and 16 inert stubs for the other
/// registered module IDs.
///
/// Never walks host directories, host registry keys, or SetupAPI, and leaves
/// audit logging and restore points inert.
pub fn sandboxed_engine_14(ws: &TempWorkspace, runner: Arc<dyn CommandRunner>) -> DiagnosticEngine {
    let cleaner = sandboxed_cleaner_with_workspace(ws, runner);
    let modules: Vec<Arc<dyn DiagnosticModule>> = vec![
        Arc::new(StubDiagnosticModule::new(
            "system_integrity",
            "System Integrity",
        )),
        Arc::new(StubDiagnosticModule::new(
            "windows_updates",
            "Windows Updates",
        )),
        Arc::new(StubDiagnosticModule::new("network", "Network")),
        Arc::new(StubDiagnosticModule::new("event_log", "Event Log")),
        Arc::new(StubDiagnosticModule::new("storage", "Storage")),
        Arc::new(StubDiagnosticModule::new(
            "registry_startup",
            "Registry & Startup",
        )),
        Arc::new(cleaner),
        Arc::new(StubDiagnosticModule::new(
            "scheduled_tasks",
            "Scheduled Tasks",
        )),
        Arc::new(StubDiagnosticModule::new("page_file", "Page File & Memory")),
        Arc::new(StubDiagnosticModule::new(
            "whea_logger",
            "WHEA Hardware Error Logger",
        )),
        Arc::new(StubDiagnosticModule::new(
            "crash_analysis",
            "Crash Dump & BSOD Analyzer",
        )),
        Arc::new(StubDiagnosticModule::new("tweaks", "System Tweaks")),
        Arc::new(StubDiagnosticModule::new(
            "clock_restart",
            "Clock & Restart",
        )),
        Arc::new(StubDiagnosticModule::new("devices", "Devices & Drivers")),
        Arc::new(StubDiagnosticModule::new(
            "search_index",
            "Windows Search Index",
        )),
        Arc::new(StubDiagnosticModule::new(
            "shell_folders",
            "User Shell Folders",
        )),
        Arc::new(StubDiagnosticModule::new(
            "power_battery",
            "Power & Battery",
        )),
    ];
    DiagnosticEngine::with_modules(modules)
}

/// An isolated temporary filesystem workspace for simulating Windows directories.
pub struct TempWorkspace {
    pub root: PathBuf,
}

impl TempWorkspace {
    pub fn new(prefix: &str) -> Self {
        let count = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir_name = format!("winmedic_e2e_{}_{}_{}", prefix, std::process::id(), count);
        let root = std::env::temp_dir().join(dir_name);
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("failed to create temp workspace");
        Self { root }
    }

    pub fn path(&self) -> &Path {
        &self.root
    }

    pub fn create_dir(&self, rel_path: &str) -> PathBuf {
        let p = self.root.join(rel_path);
        fs::create_dir_all(&p).expect("failed to create directory in temp workspace");
        p
    }

    pub fn create_file(&self, rel_path: &str, content: &[u8]) -> PathBuf {
        let p = self.root.join(rel_path);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).expect("failed to create parent dir");
        }
        let mut file = File::create(&p).expect("failed to create file");
        file.write_all(content).expect("failed to write content");
        p
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// Shared record of every `(program, args)` pair a mock runner was asked to execute.
pub type ExecutionLog = Arc<Mutex<Vec<(String, Vec<String>)>>>;

/// Flexible programmable command runner for opaque-box testing.
#[derive(Clone, Default)]
pub struct ProgrammableMockRunner {
    pub responses: Arc<Mutex<HashMap<String, CmdOutput>>>,
    pub execution_log: ExecutionLog,
}

impl ProgrammableMockRunner {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_success(program: &str, stdout: &str) -> Self {
        let runner = Self::new();
        runner.set_response(program, CmdOutput::ok(stdout));
        runner
    }

    pub fn set_response(&self, program: &str, output: CmdOutput) {
        let mut map = self.responses.lock().unwrap();
        map.insert(program.to_string(), output);
    }

    pub fn set_response_for_cmd_and_args(&self, key: &str, output: CmdOutput) {
        let mut map = self.responses.lock().unwrap();
        map.insert(key.to_string(), output);
    }

    pub fn calls_for(&self, program: &str) -> Vec<Vec<String>> {
        let log = self.execution_log.lock().unwrap();
        log.iter()
            .filter(|(prog, _)| prog == program)
            .map(|(_, args)| args.clone())
            .collect()
    }
}

#[async_trait::async_trait]
impl CommandRunner for ProgrammableMockRunner {
    async fn run(
        &self,
        program: &str,
        args: &[&str],
        _timeout: Duration,
    ) -> Result<CmdOutput, String> {
        let arg_vec: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        {
            let mut log = self.execution_log.lock().unwrap();
            log.push((program.to_string(), arg_vec.clone()));
        }

        let map = self.responses.lock().unwrap();

        let full_key = format!("{} {}", program, arg_vec.join(" "));
        if let Some(out) = map.get(&full_key) {
            return Ok(out.clone());
        }

        if let Some(out) = map.get(program) {
            return Ok(out.clone());
        }

        Ok(CmdOutput::ok(""))
    }

    async fn run_streaming(
        &self,
        program: &str,
        args: &[&str],
        log_tx: Option<Sender<String>>,
        timeout: Duration,
    ) -> Result<CmdOutput, String> {
        let out = self.run(program, args, timeout).await?;
        if let Some(tx) = log_tx {
            for line in out.stdout.lines() {
                let _ = tx.send(line.to_string()).await;
            }
        }
        Ok(out)
    }

    async fn run_powershell(&self, script: &str, timeout: Duration) -> Result<CmdOutput, String> {
        self.run(
            "powershell.exe",
            &["-NoProfile", "-NonInteractive", "-Command", script],
            timeout,
        )
        .await
    }
}

/// Real Windows `dism.exe /Online /NoRestart /Cleanup-Image /AnalyzeComponentStore /English`
/// capture from `tests/fixtures/console/dism_analyze_reboot_pending.bin`.
pub const DISM_ANALYZE_ENGLISH_RECLAIMABLE: &str =
    include_str!("../fixtures/console/dism_analyze_reboot_pending.bin");

/// Clean variant derived directly from the real DISM capture above (0 reclaimable
/// packages, cleanup not recommended).
pub fn dism_analyze_clean() -> String {
    DISM_ANALYZE_ENGLISH_RECLAIMABLE
        .replace(
            "Number of Reclaimable Packages : 4",
            "Number of Reclaimable Packages : 0",
        )
        .replace(
            "Component Store Cleanup Recommended : Yes",
            "Component Store Cleanup Recommended : No",
        )
}

/// German fallback labels for `parse_winsxs_analysis`. Production always passes
/// `/English`, so no German `AnalyzeComponentStore` capture is in `tests/fixtures/`;
/// this covers the fallback German label strings in the parser.
pub const DISM_ANALYZE_GERMAN_RECLAIMABLE: &str = "\
Abbildverwaltung für die Bereitstellung
Version: 10.0.22621.1

Abbildversion: 10.0.22621.1

[==========================100.0%==========================]
Größe des Komponentenspeichers laut Explorer : 9.45 GB
Tatsächliche Größe des Komponentenspeichers : 8.90 GB
    Für Windows freigegeben : 5.10 GB
    Sicherungen und deaktivierte Features : 3.15 GB
    Cache und temporäre Daten : 0.65 GB
Datum der letzten Bereinigung : 2026-08-01 10:00:00
Anzahl der wiederverwendbaren Pakete : 5
Bereinigung des Komponentenspeichers empfohlen : Ja
Der Vorgang wurde erfolgreich beendet.
";

pub const GITHUB_RELEASE_NEWER_JSON: &str = "{\n  \"tag_name\": \"v0.2.0\",\n  \"html_url\": \"https://github.com/SecretLUL/WinMedic/releases/tag/v0.2.0\",\n  \"name\": \"WinMedic v0.2.0 - System Cleaner & Auto-Updater\",\n  \"body\": \"New Features\",\n  \"draft\": false,\n  \"prerelease\": false\n}";

pub const GITHUB_RELEASE_CURRENT_JSON: &str = "{\n  \"tag_name\": \"v0.1.0\",\n  \"html_url\": \"https://github.com/SecretLUL/WinMedic/releases/tag/v0.1.0\",\n  \"name\": \"WinMedic v0.1.0\",\n  \"body\": \"Initial release\",\n  \"draft\": false,\n  \"prerelease\": false\n}";

pub const GITHUB_RELEASE_DRAFT_JSON: &str = "{\n  \"tag_name\": \"v0.9.0\",\n  \"html_url\": \"https://github.com/SecretLUL/WinMedic/releases/tag/v0.9.0\",\n  \"name\": \"WinMedic v0.9.0 Draft\",\n  \"body\": \"Draft notes\",\n  \"draft\": true,\n  \"prerelease\": false\n}";
