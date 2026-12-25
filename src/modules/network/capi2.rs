//! CAPI2 Event 4107 (stale/corrupt AuthRoot CTL cache) check and opt-in repair.

use crate::engine::issue::{BY_HAND, Issue, RepairBenefit, RepairPhase, RiskScore, Severity};
use crate::modules::Unchecked;
use crate::utils::cmd::CommandRunner;
use crate::utils::event_xml::{EventRecord, event_query, logged_at, read_events};
use crate::utils::service::{
    self, RestartOutcome, ScopedStopError, ScopedStopOutput, ScopedStopPolicy,
};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

pub const ISSUE_ID: &str = "net_capi2_ctl_corrupt";
pub const NOT_CHECKED: &str = "CAPI2 certificate cache errors (Event 4107) were not checked: the Application event log could not be read.";
pub const CAPI2_PROVIDER: &str = "Microsoft-Windows-CAPI2";
pub const CAPI2_CTL_EVENT_ID: u32 = 4107;
/// Events 4098/4111 confirm a subsequent AuthRoot CAB retrieval/update succeeded.
pub const CAPI2_CTL_SUCCESS_EVENT_IDS: [u32; 2] = [4098, 4111];
pub const LOOKBACK_DAYS: u64 = 30;
pub const LOOKBACK_MS: u64 = LOOKBACK_DAYS * 24 * 3_600_000;
pub const MIN_OCCURRENCES: usize = 2;
/// `WELL_KNOWN_SID_TYPE` values for `certutil -sid` (24=NetworkService owns `cryptsvc`).
pub const SERVICE_CACHE_SIDS: [(&str, &str); 3] = [
    ("24", "NetworkService"),
    ("22", "LocalSystem"),
    ("23", "LocalService"),
];
const SKIP_MSG: &str = "Skipped: refreshing CAPI2 cache requires restarting cryptsvc. Enable 'Restart services automatically' or run certutil manually.";

pub fn capi2_events_query() -> Vec<String> {
    event_query(
        "Application",
        &format!(
            "Provider[@Name='{CAPI2_PROVIDER}'] and (EventID={CAPI2_CTL_EVENT_ID} or EventID=4098 or EventID=4111) and TimeCreated[timediff(@SystemTime) <= {LOOKBACK_MS}]"
        ),
        200,
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capi2Summary {
    pub count: usize,
    pub newest_summary: Option<String>,
    pub oldest_summary: Option<String>,
    pub cab_urls: Vec<String>,
    pub recent_lines: Vec<String>,
}

/// Counts only Event 4107 occurrences strictly newer than the latest 4098/4111 success.
pub fn summarize_capi2_4107(events: &[EventRecord]) -> Option<Capi2Summary> {
    let c: Vec<&EventRecord> = events
        .iter()
        .filter(|e| e.provider.eq_ignore_ascii_case(CAPI2_PROVIDER))
        .collect();
    let ok_at = c
        .iter()
        .filter(|e| CAPI2_CTL_SUCCESS_EVENT_IDS.contains(&e.event_id))
        .filter_map(|e| logged_at(e))
        .max();
    let hits: Vec<&EventRecord> = c
        .into_iter()
        .filter(|e| {
            e.event_id == CAPI2_CTL_EVENT_ID
                && ok_at.is_none_or(|ok| logged_at(e).is_some_and(|t| t > ok))
        })
        .collect();
    if hits.len() < MIN_OCCURRENCES {
        return None;
    }
    let mut urls: Vec<String> = Vec::new();
    for e in &hits {
        for (_, v) in &e.data {
            let t = v.trim();
            if (t.starts_with("http://") || t.starts_with("https://"))
                && !urls.iter().any(|u| u.eq_ignore_ascii_case(t))
            {
                urls.push(t.to_string());
            }
        }
    }
    Some(Capi2Summary {
        count: hits.len(),
        newest_summary: hits.first().map(|e| e.summary()),
        oldest_summary: hits.last().map(|e| e.summary()),
        cab_urls: urls,
        recent_lines: hits.iter().take(5).map(|e| e.summary()).collect(),
    })
}

pub(crate) async fn scan_capi2(
    runner: &dyn CommandRunner,
    auto_restart: bool,
    not_checked: &Unchecked,
) -> Vec<Issue> {
    let q = capi2_events_query();
    let args: Vec<&str> = q.iter().map(String::as_str).collect();
    let Ok(events) = read_events(
        runner
            .run("wevtutil.exe", &args, Duration::from_secs(15))
            .await,
    ) else {
        not_checked.push(NOT_CHECKED);
        return Vec::new();
    };
    summarize_capi2_4107(&events)
        .map(|s| build_issue(&s, auto_restart))
        .into_iter()
        .collect()
}

fn build_issue(s: &Capi2Summary, auto_restart: bool) -> Issue {
    let mut det = vec![
        format!("Event Log: Application ({CAPI2_PROVIDER}, Event ID {CAPI2_CTL_EVENT_ID})"),
        format!("Unresolved in last {LOOKBACK_DAYS}d: {}", s.count),
    ];
    if !s.cab_urls.is_empty() {
        det.push(format!("URL(s): {}", s.cab_urls.join(", ")));
    }
    det.extend(s.recent_lines.iter().map(|l| format!("  {l}")));
    let desc = format!(
        "{} CAPI2 Event 4107 failures in the last {LOOKBACK_DAYS} days extracting AuthRoot CTL.",
        s.count
    );
    let (fix, steps) = if auto_restart {
        (
            "Clear Cryptnet URL cache, restart cryptsvc, and verify AuthRoot CTL",
            vec![
                "Check cryptsvc enabled".into(),
                "Stop cryptsvc".into(),
                "Clear user & -sid 24/22/23 caches".into(),
                "Start cryptsvc & verify".into(),
                "certutil -generateSSTFromWU".into(),
            ],
        )
    } else {
        (
            "Clear Cryptnet URL cache and restart cryptsvc manually",
            vec![
                format!(
                    "{BY_HAND}Enable 'Restart services automatically' or stop cryptsvc, clear -urlcache/-sid 24, start cryptsvc"
                ),
                format!("{BY_HAND}Verify certutil -generateSSTFromWU"),
            ],
        )
    };
    let mut i = Issue::new(
        ISSUE_ID,
        "network",
        format!(
            "Recurring CAPI2 certificate cache errors ({}x Event 4107)",
            s.count
        ),
        "Network & DNS",
        Severity::Warning,
        RiskScore::High,
        desc,
        det.join("\n"),
        fix,
        steps,
    )
    .with_repair_phase(RepairPhase::PoliciesAndServices)
    .with_benefit(RepairBenefit::Internet);
    if auto_restart {
        i.is_selected = false;
    } else {
        i = i.with_advice_only();
    }
    i
}

pub(crate) async fn fix_capi2_cache(
    runner: Arc<dyn CommandRunner>,
    auto_restart: bool,
) -> Result<String, String> {
    if !auto_restart {
        return Err(SKIP_MSG.into());
    }
    let root = crate::utils::known_folders::app_data_dir();
    let tmp = crate::utils::acl::open_app_tmp_dir_at(&root, true, true)
        .map_err(|e| format!("Could not prepare temp dir: {e}"))?;
    fix_capi2_cache_with_temp_dir(runner, auto_restart, tmp.path()).await
}

#[cfg(test)]
async fn fix_capi2_cache_with_checked_root(
    runner: Arc<dyn CommandRunner>,
    auto_restart: bool,
    root: &Path,
    require_acl: bool,
) -> Result<String, String> {
    let tmp = crate::utils::acl::open_app_tmp_dir_at(root, true, require_acl)
        .map_err(|e| format!("Could not prepare temp dir: {e}"))?;
    fix_capi2_cache_with_temp_dir(runner, auto_restart, tmp.path()).await
}

async fn fix_capi2_cache_with_temp_dir(
    runner: Arc<dyn CommandRunner>,
    auto_restart: bool,
    temp_dir: &Path,
) -> Result<String, String> {
    let note = |r: &RestartOutcome| {
        r.error_note(
            "cryptsvc restarted.",
            "Restart Windows to start cryptsvc.",
            "Restart Windows if TLS fails.",
        )
    };
    let rw = runner.clone();
    let outcome = service::with_stopped_services(
        runner.clone(),
        &["cryptsvc"],
        ScopedStopPolicy {
            auto_restart_services: auto_restart,
            require_enabled: true,
        },
        || async move {
            match rw
                .run(
                    "certutil.exe",
                    &["-urlcache", "*", "delete"],
                    Duration::from_secs(30),
                )
                .await
            {
                Ok(o) if o.success => {}
                Ok(o) => {
                    return Err(format!(
                        "certutil -urlcache * delete failed ({:?}): {}",
                        o.exit_code,
                        first_ne(&o.stderr, &o.stdout)
                    ));
                }
                Err(e) => return Err(format!("certutil -urlcache * delete failed: {e}")),
            }
            let mut cleared = Vec::new();
            for (sid, name) in SERVICE_CACHE_SIDS {
                if rw
                    .run(
                        "certutil.exe",
                        &["-sid", sid, "-urlcache", "*", "delete"],
                        Duration::from_secs(30),
                    )
                    .await
                    .is_ok_and(|o| o.success)
                {
                    cleared.push(format!("{name} (-sid {sid})"));
                }
            }
            Ok(cleared)
        },
    )
    .await;

    let ScopedStopOutput {
        value: cleared,
        restart,
    } = match outcome {
        Ok(o) => o,
        Err(ScopedStopError::RestartDisallowed) => return Err(SKIP_MSG.into()),
        Err(ScopedStopError::Disabled(_)) => {
            return Err(
                "Cryptographic Services (cryptsvc) is disabled; re-enable it first.".into(),
            );
        }
        Err(ScopedStopError::NotInstalled(_)) => return Err("cryptsvc is not installed.".into()),
        Err(ScopedStopError::ConfigQueryFailed { error, .. }) => {
            return Err(format!("Could not query cryptsvc: {error}"));
        }
        Err(ScopedStopError::StopFailed { error, restart }) => {
            return Err(format!("{error}. {}", note(&restart)));
        }
        Err(ScopedStopError::WorkFailed { error, restart }) => {
            return Err(format!("{error}. {}", note(&restart)));
        }
    };
    match restart {
        RestartOutcome::AllRunning => {}
        RestartOutcome::NotRunning(nr) => {
            return Err(format!(
                "Cleared the Cryptnet URL cache, but these services did not return to a running state: {}.",
                RestartOutcome::format_not_running(&nr)
            ));
        }
        RestartOutcome::VerifyFailed(e) => {
            return Err(format!("Could not verify cryptsvc started: {e}"));
        }
    }

    // Fetch AuthRoot CTL into a temp file inside the pinned admin-only dir and remove immediately.
    let sst_name = format!(
        "winmedic_authroot_{}_{}.sst",
        std::process::id(),
        chrono::Local::now().format("%Y%m%d_%H%M%S_%f")
    );
    let sst_arg = temp_dir.join(&sst_name).to_string_lossy().into_owned();
    let refresh = runner
        .run(
            "certutil.exe",
            &["-generateSSTFromWU", &sst_arg],
            Duration::from_secs(60),
        )
        .await;
    let _ = crate::utils::fs_stats::remove_verified_file(temp_dir, std::ffi::OsStr::new(&sst_name));
    match refresh {
        Ok(o) if o.success => Ok(format!(
            "Cleared Cryptnet URL cache ({}), restarted cryptsvc, and verified a fresh AuthRoot refresh.",
            if cleared.is_empty() {
                "user only".into()
            } else {
                cleared.join(", ")
            }
        )),
        Ok(o) => Err(format!(
            "certutil -generateSSTFromWU failed ({:?}): {}",
            o.exit_code,
            first_ne(&o.stderr, &o.stdout)
        )),
        Err(e) => Err(format!("certutil -generateSSTFromWU could not run: {e}")),
    }
}

fn first_ne<'a>(a: &'a str, b: &'a str) -> &'a str {
    a.lines()
        .chain(b.lines())
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("(no output)")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::cmd::{CmdOutput, MockCommandRunner};
    use crate::utils::service::test_support::{
        ServiceManager, enumdepend_cryptsvc, enumdepend_cryptsvc_running, sc_qc_output,
        sc_query_output,
    };
    use crate::utils::test_tmp::TempDir;

    const ONE_CAPI2_4107_XML: &str = "\
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>\
  <System>\
    <Provider Name='Microsoft-Windows-CAPI2'/>\
    <EventID>4107</EventID>\
    <Level>2</Level>\
    <TimeCreated SystemTime='2026-12-10T14:22:01.1234567Z'/>\
    <Channel>Application</Channel>\
  </System>\
  <EventData>\
    <Data>http://www.download.windowsupdate.com/msdownload/update/v3/static/trustedr/en/authrootstl.cab</Data>\
    <Data>A required certificate is not within its validity period when verifying against the current system clock or the timestamp in the signed file.</Data>\
  </EventData>\
</Event>";

    const TWO_CAPI2_4107_XML: &str =
        include_str!("../../../tests/fixtures/events/capi2_4107_constructed.xml");

    #[test]
    fn query_targets_application_log_with_30_day_xml_xpath() {
        let args = capi2_events_query();
        assert_eq!(&args[..2], ["qe", "Application"]);
        assert!(
            args[2].contains("Provider[@Name='Microsoft-Windows-CAPI2']")
                && args[2].contains("EventID=4107")
                && args[2].contains("EventID=4098")
                && args[2].contains("EventID=4111")
                && args[2].contains("timediff(@SystemTime) <= 2592000000"),
            "{}",
            args[2]
        );
        assert!(args.contains(&"/f:xml".to_string()));
        assert!(args.contains(&"/rd:true".to_string()));
    }

    #[tokio::test]
    async fn scan_clears_finding_when_4107s_are_older_than_success_event_4098_or_4111() {
        for success_id in CAPI2_CTL_SUCCESS_EVENT_IDS {
            let xml = format!(
                "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>\
                  <System>\
                    <Provider Name='Microsoft-Windows-CAPI2'/>\
                    <EventID>{success_id}</EventID>\
                    <Level>4</Level>\
                    <TimeCreated SystemTime='2026-12-13T10:00:00.0000000Z'/>\
                    <Channel>Application</Channel>\
                  </System>\
                  <EventData/>\
                </Event>{TWO_CAPI2_4107_XML}"
            );
            let mock = MockCommandRunner::new();
            mock.add_response("wevtutil.exe", CmdOutput::ok(xml));
            let unchecked = Unchecked::default();

            let issues = scan_capi2(&mock, true, &unchecked).await;
            assert!(
                issues.is_empty(),
                "Event {success_id} newer than 4107s must clear the finding"
            );
            assert!(unchecked.notes().is_empty());
        }
    }

    #[tokio::test]
    async fn scan_flags_only_when_two_or_more_4107s_are_newer_than_last_success() {
        // Older success (2026-12-09) followed by 2 newer 4107s (Dec 10 & Dec 12) -> finding (2x).
        let xml_two_newer = format!(
            "{TWO_CAPI2_4107_XML}\
            <Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>\
              <System>\
                <Provider Name='Microsoft-Windows-CAPI2'/>\
                <EventID>4111</EventID>\
                <Level>4</Level>\
                <TimeCreated SystemTime='2026-12-09T08:00:00.0000000Z'/>\
                <Channel>Application</Channel>\
              </System>\
              <EventData/>\
            </Event>"
        );
        let mock = MockCommandRunner::new();
        mock.add_response("wevtutil.exe", CmdOutput::ok(xml_two_newer));
        let unchecked = Unchecked::default();

        let issues = scan_capi2(&mock, true, &unchecked).await;
        assert_eq!(issues.len(), 1);
        assert!(
            issues[0].title.contains("2x Event 4107"),
            "{}",
            issues[0].title
        );

        // Success between the two 4107s (Dec 11) -> only 1 unresolved 4107 (Dec 12) -> no finding.
        let xml_one_newer = format!(
            "{TWO_CAPI2_4107_XML}\
            <Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>\
              <System>\
                <Provider Name='Microsoft-Windows-CAPI2'/>\
                <EventID>4098</EventID>\
                <Level>4</Level>\
                <TimeCreated SystemTime='2026-12-11T08:00:00.0000000Z'/>\
                <Channel>Application</Channel>\
              </System>\
              <EventData/>\
            </Event>"
        );
        let mock_one = MockCommandRunner::new();
        mock_one.add_response("wevtutil.exe", CmdOutput::ok(xml_one_newer));
        let unchecked_one = Unchecked::default();
        assert!(scan_capi2(&mock_one, true, &unchecked_one).await.is_empty());
    }

    #[tokio::test]
    async fn scan_ignores_empty_log_and_single_transient_event() {
        for xml in ["", ONE_CAPI2_4107_XML] {
            let mock = MockCommandRunner::new();
            mock.add_response("wevtutil.exe", CmdOutput::ok(xml));
            let unchecked = Unchecked::default();

            let issues = scan_capi2(&mock, true, &unchecked).await;
            assert!(issues.is_empty(), "must not flag < 2 events");
            assert!(unchecked.notes().is_empty());
        }
    }

    #[tokio::test]
    async fn scan_marks_unchecked_when_wevtutil_fails_or_log_disabled() {
        let mock = MockCommandRunner::new();
        mock.add_response(
            "wevtutil.exe",
            CmdOutput::failed(15007, "The specified channel could not be found."),
        );
        let unchecked = Unchecked::default();

        let issues = scan_capi2(&mock, true, &unchecked).await;
        assert!(issues.is_empty());
        assert_eq!(unchecked.notes(), vec![NOT_CHECKED.to_string()]);
    }

    #[tokio::test]
    async fn scan_flags_recurring_4107_as_high_risk_unticked_when_restart_allowed() {
        let mock = MockCommandRunner::new();
        mock.add_response("wevtutil.exe", CmdOutput::ok(TWO_CAPI2_4107_XML));
        let unchecked = Unchecked::default();

        let issues = scan_capi2(&mock, true, &unchecked).await;
        assert_eq!(issues.len(), 1);
        let issue = &issues[0];
        assert_eq!(issue.id, ISSUE_ID);
        assert_eq!(issue.module_id, "network");
        assert_eq!(issue.severity, Severity::Warning);
        assert_eq!(issue.risk_score, RiskScore::High);
        assert!(!issue.is_selected);
        assert!(!issue.requires_reboot);
        assert!(!issue.advice_only);
        assert_eq!(
            issue.effective_repair_phase(),
            RepairPhase::PoliciesAndServices
        );
        assert!(issue.technical_details.contains("authrootstl.cab"));
        assert!(unchecked.notes().is_empty());
    }

    #[tokio::test]
    async fn scan_emits_advice_only_when_auto_restart_services_is_disabled() {
        let mock = MockCommandRunner::new();
        mock.add_response("wevtutil.exe", CmdOutput::ok(TWO_CAPI2_4107_XML));
        let unchecked = Unchecked::default();

        let issues = scan_capi2(&mock, false, &unchecked).await;
        assert_eq!(issues.len(), 1);
        let issue = &issues[0];
        assert_eq!(issue.id, ISSUE_ID);
        assert!(issue.advice_only);
        assert!(!issue.is_selected);
        assert!(issue.fix_steps.iter().all(|s| s.starts_with(BY_HAND)));
    }

    #[tokio::test]
    async fn fix_refuses_when_auto_restart_services_is_disabled() {
        let mock = Arc::new(MockCommandRunner::new());

        let err = fix_capi2_cache(mock.clone(), false).await.unwrap_err();
        assert!(err.contains("Restart services automatically"), "{err}");
        assert!(
            mock.executed().is_empty(),
            "must execute no commands when auto_restart_services is false"
        );
    }

    #[tokio::test]
    async fn fix_refuses_when_cryptsvc_is_disabled() {
        let mock = Arc::new(MockCommandRunner::new());
        mock.add_response(
            "sc.exe qc cryptsvc",
            CmdOutput::ok(sc_qc_output("cryptsvc", 4)),
        );
        let tmp = TempDir::new("capi2_svc_disabled");

        let err = fix_capi2_cache_with_temp_dir(mock.clone(), true, tmp.path())
            .await
            .unwrap_err();
        assert!(err.contains("cryptsvc) is disabled"), "{err}");
        assert!(!mock.executed().iter().any(|c| c.contains("net.exe stop")));
    }

    /// Composite runner forwarding `sc`/`net` to the realistic `ServiceManager`
    /// fixture and answering `sc qc` / `certutil` calls cleanly.
    struct Capi2TestRunner {
        services: ServiceManager,
        certutil_clear: CmdOutput,
        service_cache_overrides: std::collections::BTreeMap<&'static str, CmdOutput>,
        certutil_refresh: CmdOutput,
        executed: std::sync::Mutex<Vec<String>>,
        invocations: std::sync::Mutex<Vec<(String, Vec<String>)>>,
    }

    impl Capi2TestRunner {
        fn new(
            services: ServiceManager,
            certutil_clear: CmdOutput,
            certutil_refresh: CmdOutput,
        ) -> Self {
            Self {
                services,
                certutil_clear,
                service_cache_overrides: std::collections::BTreeMap::new(),
                certutil_refresh,
                executed: std::sync::Mutex::new(Vec::new()),
                invocations: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn with_sid_output(mut self, sid: &'static str, output: CmdOutput) -> Self {
            self.service_cache_overrides.insert(sid, output);
            self
        }
    }

    #[async_trait::async_trait]
    impl CommandRunner for Capi2TestRunner {
        async fn run(
            &self,
            program: &str,
            args: &[&str],
            timeout: Duration,
        ) -> Result<CmdOutput, String> {
            let cmd = format!("{program} {}", args.join(" "));
            self.executed.lock().unwrap().push(cmd);
            self.invocations.lock().unwrap().push((
                program.to_string(),
                args.iter().map(|a| (*a).to_string()).collect(),
            ));
            match (program, args) {
                ("sc.exe", ["qc", "cryptsvc"]) => Ok(CmdOutput::ok(sc_qc_output("cryptsvc", 2))),
                ("certutil.exe", ["-urlcache", "*", "delete"]) => Ok(self.certutil_clear.clone()),
                (
                    "certutil.exe",
                    [
                        "-sid",
                        sid @ ("22" | "23" | "24"),
                        "-urlcache",
                        "*",
                        "delete",
                    ],
                ) => Ok(self
                    .service_cache_overrides
                    .get(sid)
                    .cloned()
                    .unwrap_or_else(|| self.certutil_clear.clone())),
                ("certutil.exe", ["-generateSSTFromWU", _]) => Ok(self.certutil_refresh.clone()),
                _ => self.services.run(program, args, timeout).await,
            }
        }

        async fn run_streaming(
            &self,
            program: &str,
            args: &[&str],
            _log_tx: Option<tokio::sync::mpsc::Sender<String>>,
            timeout: Duration,
        ) -> Result<CmdOutput, String> {
            self.run(program, args, timeout).await
        }
    }

    #[tokio::test]
    async fn fix_stops_dependents_and_cryptsvc_clears_cache_restarts_and_verifies_sst() {
        let services =
            ServiceManager::running(&["cryptsvc", "AppIDSvc", "applockerfltr", "IsolationSession"])
                .depends(
                    "cryptsvc",
                    &["AppIDSvc", "applockerfltr", "IsolationSession"],
                )
                .enumdepend("cryptsvc", enumdepend_cryptsvc_running());

        let runner = Arc::new(Capi2TestRunner::new(
            services,
            CmdOutput::ok("CertUtil: -URLCache command completed successfully."),
            CmdOutput::ok("CertUtil: -generateSSTFromWU command completed successfully."),
        ));
        let tmp = TempDir::new("capi2_ok");

        let msg = fix_capi2_cache_with_temp_dir(runner.clone(), true, tmp.path())
            .await
            .expect("repair succeeds");
        assert!(msg.contains("verified a fresh AuthRoot"), "{msg}");
        assert!(runner.services.runs("cryptsvc"));
        assert!(runner.services.runs("AppIDSvc"));
        assert!(runner.services.runs("applockerfltr"));
        assert!(runner.services.runs("IsolationSession"));
        assert_eq!(
            runner.services.net_commands(),
            [
                "net.exe stop IsolationSession",
                "net.exe stop applockerfltr",
                "net.exe stop AppIDSvc",
                "net.exe stop cryptsvc",
                "net.exe start cryptsvc",
                "net.exe start AppIDSvc",
                "net.exe start applockerfltr",
                "net.exe start IsolationSession",
            ]
        );
    }

    #[tokio::test]
    async fn fix_restarts_cryptsvc_when_certutil_clear_fails() {
        let services =
            ServiceManager::running(&["cryptsvc"]).enumdepend("cryptsvc", enumdepend_cryptsvc());

        let runner = Arc::new(Capi2TestRunner::new(
            services,
            CmdOutput::failed(5, "Access is denied."),
            CmdOutput::ok(""),
        ));
        let tmp = TempDir::new("capi2_clear_fail");

        let err = fix_capi2_cache_with_temp_dir(runner.clone(), true, tmp.path())
            .await
            .unwrap_err();
        assert!(err.contains("Access is denied."), "{err}");
        assert!(
            runner.services.runs("cryptsvc"),
            "cryptsvc must be restarted even when certutil fails"
        );
    }

    #[tokio::test]
    async fn fix_fails_honestly_when_authroot_refresh_fails() {
        let services =
            ServiceManager::running(&["cryptsvc"]).enumdepend("cryptsvc", enumdepend_cryptsvc());

        let runner = Arc::new(Capi2TestRunner::new(
            services,
            CmdOutput::ok("Ok"),
            CmdOutput::failed(
                -2147012889,
                "The server name or address could not be resolved",
            ),
        ));
        let tmp = TempDir::new("capi2_wu_fail");

        let err = fix_capi2_cache_with_temp_dir(runner.clone(), true, tmp.path())
            .await
            .unwrap_err();
        assert!(err.contains("certutil -generateSSTFromWU"), "{err}");
        assert!(runner.services.runs("cryptsvc"));
    }

    #[tokio::test]
    async fn fix_fails_honestly_if_cryptsvc_does_not_restart() {
        let mock = Arc::new(MockCommandRunner::new());
        mock.add_response(
            "sc.exe qc cryptsvc",
            CmdOutput::ok(sc_qc_output("cryptsvc", 2)),
        );
        mock.add_response(
            "sc.exe enumdepend cryptsvc",
            CmdOutput::ok(enumdepend_cryptsvc()),
        );
        mock.add_response("net.exe stop cryptsvc", CmdOutput::ok(""));
        mock.add_response("net.exe start cryptsvc", CmdOutput::failed(2, "failed"));
        // Always reports STOPPED on sc query -> stop succeeds, start read-back fails.
        mock.add_response(
            "sc.exe query cryptsvc",
            CmdOutput::ok(sc_query_output("cryptsvc", 1)),
        );
        mock.add_response("certutil.exe -urlcache * delete", CmdOutput::ok("Ok"));

        let tmp = TempDir::new("capi2_start_fail");
        let err = fix_capi2_cache_with_temp_dir(mock, true, tmp.path())
            .await
            .unwrap_err();
        assert!(err.contains("did not return to a running state"), "{err}");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn fix_checked_root_rejects_untrusted_programdata_root_and_uses_tmp_subdir() {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        // 1. Pre-created user-owned WinMedic root is rejected before running any command (#7).
        let base = TempDir::new("capi2_gatekeeper");
        let user_root = base.create_dir("WinMedic_user");
        let mock = Arc::new(MockCommandRunner::new());
        let err = fix_capi2_cache_with_checked_root(mock.clone(), true, &user_root, true)
            .await
            .unwrap_err();
        assert!(err.contains("can change"), "{err}");
        assert!(
            mock.executed().is_empty(),
            "must not stop cryptsvc or invoke certutil when gatekeeper rejects root"
        );
        assert!(!user_root.join("tmp").exists());

        // 2. Junction at WinMedic root is rejected before creating `tmp`.
        let victim = base.create_dir("victim");
        let junction = base.join("WinMedic_junc");
        let made = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&junction)
            .arg(&victim)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .unwrap();
        assert!(made.status.success());
        let junc_err = fix_capi2_cache_with_checked_root(mock.clone(), true, &junction, false)
            .await
            .unwrap_err();
        assert!(
            junc_err.contains("is a link or non-directory"),
            "{junc_err}"
        );
        assert!(!victim.join("tmp").exists());
        let _ = std::fs::remove_dir(&junction);

        // 3. Valid checked root passes a path inside `<root>\tmp` to certutil (not %TEMP%).
        let services =
            ServiceManager::running(&["cryptsvc"]).enumdepend("cryptsvc", enumdepend_cryptsvc());
        let runner = Arc::new(Capi2TestRunner::new(
            services,
            CmdOutput::ok("Ok"),
            CmdOutput::ok("Ok"),
        ));
        let sandbox_root = base.join("WinMedic_ok");
        let msg = fix_capi2_cache_with_checked_root(runner.clone(), true, &sandbox_root, false)
            .await
            .expect("sandbox repair should succeed");
        assert!(msg.contains("verified a fresh AuthRoot"), "{msg}");
        let sst_cmd = runner
            .executed
            .lock()
            .unwrap()
            .iter()
            .find(|c| c.contains("-generateSSTFromWU"))
            .cloned()
            .expect("certutil -generateSSTFromWU must run");
        let expected_tmp = sandbox_root.join("tmp");
        assert!(
            sst_cmd.contains(&expected_tmp.to_string_lossy().into_owned())
                || sst_cmd.to_ascii_lowercase().contains(r"\winmedic_ok\tmp\"),
            "SST path must live inside WinMedic\\tmp, got: {sst_cmd}"
        );
    }

    #[tokio::test]
    async fn fix_invokes_expected_certutil_cache_clears_for_user_and_service_sids() {
        let cases: [(&str, &[&str]); 3] = [
            ("all_service_sids_succeed", &[]),
            ("only_network_service_succeeds", &["22", "23"]),
            ("all_service_sids_unavailable", &["24", "22", "23"]),
        ];

        for (case, failing_sids) in cases {
            let services = ServiceManager::running(&["cryptsvc"])
                .enumdepend("cryptsvc", enumdepend_cryptsvc());
            let mut test_runner =
                Capi2TestRunner::new(services, CmdOutput::ok("Ok"), CmdOutput::ok("Ok"));
            for sid in failing_sids {
                test_runner = test_runner.with_sid_output(sid, CmdOutput::failed(2, ""));
            }
            let runner = Arc::new(test_runner);
            let tmp = TempDir::new(&format!("capi2_sids_{case}"));

            let res = fix_capi2_cache_with_temp_dir(runner.clone(), true, tmp.path()).await;
            assert!(res.is_ok(), "{case}: {res:?}");
            assert!(runner.services.runs("cryptsvc"), "{case}");

            let invocations = runner.invocations.lock().unwrap().clone();
            let stop_idx = invocations
                .iter()
                .position(|(prog, args)| prog == "net.exe" && args == &["stop", "cryptsvc"])
                .expect("cryptsvc stopped");
            let start_idx = invocations
                .iter()
                .position(|(prog, args)| prog == "net.exe" && args == &["start", "cryptsvc"])
                .expect("cryptsvc started");

            let certutil_calls: Vec<(usize, Vec<String>)> = invocations
                .iter()
                .enumerate()
                .filter(|(_, (prog, _))| prog == "certutil.exe")
                .map(|(idx, (_, args))| (idx, args.clone()))
                .collect();

            assert_eq!(certutil_calls.len(), 5, "{case}: {certutil_calls:?}");

            let expected_clears: [Vec<&str>; 4] = [
                vec!["-urlcache", "*", "delete"],
                vec!["-sid", "24", "-urlcache", "*", "delete"],
                vec!["-sid", "22", "-urlcache", "*", "delete"],
                vec!["-sid", "23", "-urlcache", "*", "delete"],
            ];
            for (slot, expected_args) in expected_clears.iter().enumerate() {
                let (idx, ref actual_args) = certutil_calls[slot];
                assert_eq!(actual_args, expected_args, "{case} slot {slot}");
                assert!(
                    stop_idx < idx && idx < start_idx,
                    "{case}: cache clear {slot} must run while cryptsvc is stopped"
                );
            }

            let (refresh_idx, ref refresh_args) = certutil_calls[4];
            assert!(
                refresh_idx > start_idx,
                "{case}: AuthRoot refresh must run after cryptsvc restarts"
            );
            assert_eq!(refresh_args.len(), 2, "{case}: {refresh_args:?}");
            assert_eq!(refresh_args[0], "-generateSSTFromWU", "{case}");
            let sst_path = std::path::Path::new(&refresh_args[1]);
            assert_eq!(sst_path.parent(), Some(tmp.path()), "{case}");
            assert_eq!(
                sst_path.extension().and_then(|e| e.to_str()),
                Some("sst"),
                "{case}"
            );
        }
    }
}
