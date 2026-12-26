use crate::engine::issue::{Issue, RepairPace, RiskScore, Severity};
use crate::modules::{DiagnosticModule, FixProgress, ModuleProgress, send_progress};
use crate::utils::cmd::{CommandRunner, SystemCommandRunner};
use crate::utils::event_xml::{EventRecord, logged_at, read_events, system_log_query};
use chrono::{DateTime, Local, Utc};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::Sender;

const MEMORY_DIAGNOSTICS_PROVIDER: &str = "Microsoft-Windows-MemoryDiagnostics-Results";
const MEMORY_TEST_LOOKBACK_MS: u64 = 90 * 24 * 3_600_000;

pub const SCHEDULE_MEMORY_TEST: [&str; 2] = ["/bootsequence", "{memdiag}"];
pub const MEMORY_TEST_STEP: &str =
    "Schedule Windows Memory Diagnostic for the next restart (bcdedit /bootsequence {memdiag})";
pub use crate::engine::issue::BY_HAND;

/// Provider manifest IDs: 1101/1201 passed, 1102/1202 hardware errors (1103/1104 cancelled).
pub fn memory_test_found_errors(event_id: u32) -> bool {
    matches!(event_id, 1102 | 1202)
}

pub fn memory_test_passed(event_id: u32) -> bool {
    matches!(event_id, 1101 | 1201)
}

pub async fn latest_memory_test(runner: &dyn CommandRunner) -> Result<Option<EventRecord>, String> {
    let query = system_log_query(
        &format!(
            "Provider[@Name='{MEMORY_DIAGNOSTICS_PROVIDER}'] and (EventID=1101 or EventID=1102 or EventID=1201 or EventID=1202)"
        ),
        MEMORY_TEST_LOOKBACK_MS,
        1,
    );
    let args: Vec<&str> = query.iter().map(String::as_str).collect();
    Ok(read_events(
        runner
            .run("wevtutil.exe", &args, Duration::from_secs(10))
            .await,
    )?
    .into_iter()
    .find(|event| event.provider == MEMORY_DIAGNOSTICS_PROVIDER))
}

pub async fn last_passed_memory_test(runner: &dyn CommandRunner) -> Option<DateTime<Utc>> {
    let test = latest_memory_test(runner).await.ok().flatten()?;
    memory_test_passed(test.event_id).then(|| logged_at(&test))?
}

/// Converts a RAM-suspect finding into advice if a passing test is newer than all evidence.
pub fn memory_test_finding(
    mut issue: Issue,
    passed: Option<DateTime<Utc>>,
    evidence: impl IntoIterator<Item = Option<DateTime<Utc>>>,
) -> Issue {
    let passed = passed.filter(|&p| {
        let mut ev = evidence.into_iter().peekable();
        ev.peek().is_some() && ev.all(|t| t.is_some_and(|t| t < p))
    });
    if let Some(passed) = passed {
        let date = passed.with_timezone(&Local).format("%Y-%m-%d");
        issue
            .description
            .push_str(" A Windows Memory Diagnostic run since then found no errors.");
        issue.recommended_fix = format!(
            "Windows Memory Diagnostic found no errors on {date}. It can miss faults that come and go: check the BIOS settings below"
        );
        issue
            .fix_steps
            .retain(|s| !s.contains("Windows Memory Diagnostic"));
        return issue.with_advice_only();
    }
    issue = issue
        .with_requires_reboot(true)
        .with_pace(RepairPace::Quick);
    issue.risk_score = RiskScore::High;
    issue.is_selected = false;
    // Mark manual BIOS/DIMM steps with BY_HAND so previews only claim the bcdedit step.
    for step in &mut issue.fix_steps {
        *step = if step.contains("Windows Memory Diagnostic") {
            MEMORY_TEST_STEP.to_string()
        } else {
            format!("{BY_HAND}{step}")
        };
    }
    issue
}

/// Schedules a one-time boot-time memory test via `bcdedit` (`mdsched.exe` is only a GUI dialog).
pub async fn schedule_memory_test(runner: &dyn CommandRunner) -> Result<String, String> {
    let out = runner
        .run(
            "bcdedit.exe",
            &SCHEDULE_MEMORY_TEST,
            Duration::from_secs(15),
        )
        .await?;
    if out.success {
        return Ok("The Windows Memory Diagnostic runs at the next restart and takes 15 to 30 minutes. The next scan shows its result.".to_string());
    }
    Err(format!(
        "The memory test could not be scheduled (bcdedit exit code {:?}): {}. Start 'Windows Memory Diagnostic' from the Start menu instead.",
        out.exit_code,
        [out.stdout.trim(), out.stderr.trim()].join(" ").trim()
    ))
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
        if let Some(test) = latest_memory_test(&*self.runner).await? {
            let when = test.summary();
            if memory_test_found_errors(test.event_id) {
                issues.push(
                    Issue::new(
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
                            "Reset memory overclocking (XMP/EXPO) in the BIOS/UEFI and test again".to_string(),
                            "Test one module at a time with mdsched.exe to find the faulty one".to_string(),
                            "Replace the faulty module".to_string(),
                        ],
                    )
                    .with_advice_only()
                    .with_repair_phase(crate::engine::issue::RepairPhase::RebootAndRemaining)
                    .with_fix_kind("evt_memory_test_failed"),
                );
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
        Err(format!("Unknown issue id: {issue_id}"))
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::memory_test_found_errors;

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
