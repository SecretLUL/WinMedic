use crate::engine::issue::{Issue, RepairPace, RiskScore, Severity};
use crate::modules::{DiagnosticModule, FixProgress, ModuleProgress, send_progress};
use crate::utils::cmd::{CommandRunner, SystemCommandRunner};
use crate::utils::event_xml::{EventRecord, logged_at, read_events, system_log_query};
use chrono::{DateTime, Local, Utc};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::Sender;

// There is no check for "errors in the System log" as such: every Windows logs
// some, a fresh CI runner included, so it fired on every PC and told nobody
// what to do. Crashes, WHEA faults, disks, services and updates have checks of
// their own that name the cause. Minidumps are the crash analysis' evidence,
// and WHEA faults the WHEA logger's: counted here as well, each weighed twice
// on the health score.

const MEMORY_DIAGNOSTICS_PROVIDER: &str = "Microsoft-Windows-MemoryDiagnostics-Results";

/// A memory test is run rarely and on purpose, so its result stays relevant
/// for months.
const MEMORY_TEST_LOOKBACK_MS: u64 = 90 * 24 * 3_600_000;

/// Whether a MemoryDiagnostics-Results event reports defective RAM.
///
/// The IDs are from the provider's own manifest
/// (`wevtutil gp Microsoft-Windows-MemoryDiagnostics-Results /ge /gm:true`):
/// 1101 and 1201 are "no errors", 1102 and 1202 "hardware errors", and 1103
/// and 1104 a test that was cancelled or could not finish, which says nothing
/// about the RAM and is not queried.
pub fn memory_test_found_errors(event_id: u32) -> bool {
    matches!(event_id, 1102 | 1202)
}

/// Whether a MemoryDiagnostics-Results event explicitly reports a passed test.
pub fn memory_test_passed(event_id: u32) -> bool {
    matches!(event_id, 1101 | 1201)
}

/// The newest Windows Memory Diagnostic result of the last
/// [`MEMORY_TEST_LOOKBACK_MS`], passed or failed.
pub async fn latest_memory_test(runner: &dyn CommandRunner) -> Result<Option<EventRecord>, String> {
    let query = system_log_query(
        &format!(
            "Provider[@Name='{MEMORY_DIAGNOSTICS_PROVIDER}'] and (EventID=1101 or EventID=1102 or EventID=1201 or EventID=1202)"
        ),
        MEMORY_TEST_LOOKBACK_MS,
        1,
    );
    let query: Vec<&str> = query.iter().map(String::as_str).collect();
    Ok(read_events(
        runner
            .run("wevtutil.exe", &query, Duration::from_secs(10))
            .await,
    )?
    .into_iter()
    .find(|event| event.provider == MEMORY_DIAGNOSTICS_PROVIDER))
}

/// When the newest memory test was logged, if it found no errors. A failed
/// test, none, or a log that could not be read is `None`: the test stays on
/// offer.
pub async fn last_passed_memory_test(runner: &dyn CommandRunner) -> Option<DateTime<Utc>> {
    let test = latest_memory_test(runner).await.ok().flatten()?;
    if !memory_test_passed(test.event_id) {
        return None;
    }
    logged_at(&test)
}

/// What scheduling the memory test runs.
pub const SCHEDULE_MEMORY_TEST: [&str; 2] = ["/bootsequence", "{memdiag}"];

pub use crate::engine::issue::BY_HAND;

/// A finding whose repair is [`schedule_memory_test`]: it takes effect at
/// the next start, which the test then holds up for half an hour, so it
/// waits to be ticked.
///
/// `passed` is [`last_passed_memory_test`], `evidence` when each event or
/// dump behind the finding was logged. A test that passed after all of
/// them has been run: offered again, it came back on every scan until the
/// evidence aged out, so the finding is advice. The standard test misses
/// faults that come and go, so the BIOS steps stay. Evidence of unknown
/// time could be newer than the test and keeps it on offer.
pub fn memory_test_finding(
    issue: Issue,
    passed: Option<DateTime<Utc>>,
    evidence: impl IntoIterator<Item = Option<DateTime<Utc>>>,
) -> Issue {
    let passed = passed.filter(|&passed| {
        let mut evidence = evidence.into_iter().peekable();
        evidence.peek().is_some()
            && evidence.all(|logged| logged.is_some_and(|logged| logged < passed))
    });
    if let Some(passed) = passed {
        let mut issue = issue;
        let date = passed.with_timezone(&Local).format("%Y-%m-%d");
        issue
            .description
            .push_str(" A Windows Memory Diagnostic run since then found no errors.");
        issue.recommended_fix = format!(
            "Windows Memory Diagnostic found no errors on {date}. It can miss faults that come and go: check the BIOS settings below"
        );
        issue
            .fix_steps
            .retain(|step| !step.contains("Windows Memory Diagnostic"));
        return issue.with_advice_only();
    }
    let mut issue = issue
        .with_requires_reboot(true)
        .with_pace(RepairPace::Quick);
    issue.risk_score = RiskScore::High;
    issue.is_selected = false;
    // The repair schedules the test and nothing else. Its step named
    // mdsched.exe, a dialog the repair does not start, and the steps after it
    // are for the user: the simulation listed "Lower XMP/EXPO memory frequency
    // in BIOS" among the steps that "would run".
    for step in &mut issue.fix_steps {
        *step = if step.contains("Windows Memory Diagnostic") {
            MEMORY_TEST_STEP.to_string()
        } else {
            format!("{BY_HAND}{step}")
        };
    }
    issue
}

/// What [`schedule_memory_test`] runs, as a finding's step says it.
pub const MEMORY_TEST_STEP: &str =
    "Schedule Windows Memory Diagnostic for the next restart (bcdedit /bootsequence {memdiag})";

/// Schedule the Windows Memory Diagnostic for the next start, the way its
/// "Check for problems the next time I start my computer" does: a one-time
/// boot entry for the memory tester.
///
/// `mdsched.exe` itself is only that dialog. Started with a five-second limit,
/// it was killed before anyone could click and the repair failed; clicking
/// "Restart now" in time restarted the PC in the middle of the repair run.
/// The test's verdict comes back as [`memory_test_found_errors`].
pub async fn schedule_memory_test(runner: &dyn CommandRunner) -> Result<String, String> {
    let out = runner
        .run(
            "bcdedit.exe",
            &SCHEDULE_MEMORY_TEST,
            Duration::from_secs(15),
        )
        .await?;
    if out.success {
        Ok("The Windows Memory Diagnostic runs at the next restart and takes 15 to 30 minutes. The next scan shows its result.".to_string())
    } else {
        Err(format!(
            "The memory test could not be scheduled (bcdedit exit code {:?}): {}. Start 'Windows Memory Diagnostic' from the Start menu instead.",
            out.exit_code,
            [out.stdout.trim(), out.stderr.trim()].join(" ").trim()
        ))
    }
}

pub struct EventLogModule {
    runner: Arc<dyn CommandRunner>,
}

impl Default for EventLogModule {
    fn default() -> Self {
        Self::new()
    }
}

impl EventLogModule {
    pub fn new() -> Self {
        Self::with_runner(Arc::new(SystemCommandRunner::new()))
    }

    pub fn with_runner(runner: Arc<dyn CommandRunner>) -> Self {
        Self { runner }
    }
}

#[async_trait::async_trait]
impl DiagnosticModule for EventLogModule {
    fn id(&self) -> &'static str {
        "event_log"
    }

    fn name(&self) -> &'static str {
        "Memory Test Results"
    }

    fn description(&self) -> &'static str {
        "Reads the verdict of the last Windows Memory Diagnostic"
    }

    fn icon(&self) -> &'static str {
        "[LOG]"
    }

    async fn scan(
        &self,
        progress_tx: Option<Sender<ModuleProgress>>,
    ) -> Result<Vec<Issue>, String> {
        let mut issues = Vec::new();

        // The last Windows Memory Diagnostic result. WinMedic schedules the
        // test when a crash or a WHEA record points at RAM; this is where its
        // verdict comes back.
        if let Some(test) = latest_memory_test(&*self.runner).await? {
            let when = test.summary();
            if memory_test_found_errors(test.event_id) {
                issues.push(Issue::new(
                    "evt_memory_test_failed",
                    self.id(),
                    "The Windows Memory Diagnostic found hardware errors",
                    "Event-Log & Crashes",
                    Severity::Critical,
                    RiskScore::High,
                    "The last memory test found defective RAM. Blue screens, corrupted files, failed updates and random crashes follow from it, and no software repair fixes any of them. A later test that finds no errors clears this finding.",
                    when,
                    "Find and replace the faulty memory module",
                    vec![
                        "Reset memory overclocking (XMP/EXPO) in the BIOS/UEFI and test again"
                            .to_string(),
                        "Test one module at a time with mdsched.exe to find the faulty one"
                            .to_string(),
                        "Replace the faulty module".to_string(),
                    ],
                ).with_advice_only());
            } else if memory_test_passed(test.event_id) {
                send_progress(
                    &progress_tx,
                    self.id(),
                    98,
                    "Last memory test passed",
                    Some(&format!(
                        "Windows Memory Diagnostic found no errors: {when}"
                    )),
                )
                .await;
            }
        }

        send_progress(
            &progress_tx,
            self.id(),
            100,
            "Event log analysis complete",
            None,
        )
        .await;

        Ok(issues)
    }

    async fn fix(
        &self,
        issue_id: &str,
        _progress_tx: Option<Sender<FixProgress>>,
    ) -> Result<String, String> {
        // The memory-test finding is advice: nothing here can repair RAM, so a
        // repair run never asks.
        Err(format!("Unknown issue id: {}", issue_id))
    }
}

/// A memory test result for the tests of the modules that read it.
#[cfg(test)]
pub(crate) mod test_support {
    use super::memory_test_found_errors;

    /// A MemoryDiagnostics-Results event in the shape wevtutil prints it,
    /// logged at `logged` (`2026-09-20T06:12:03.0000000Z`).
    pub fn memory_test_event(id: u32, logged: &str) -> String {
        format!(
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-MemoryDiagnostics-Results' Guid='{{5f92bc59-248f-4111-86a9-e393e12c6139}}'/><EventID>{id}</EventID><Level>{}</Level><TimeCreated SystemTime='{logged}'/></System><EventData></EventData></Event>",
            if memory_test_found_errors(id) { 2 } else { 4 }
        )
    }
}

#[cfg(test)]
#[path = "event_log_tests.rs"]
mod tests;
