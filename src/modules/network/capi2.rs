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
                    "{BY_HAND}Either turn on 'Restart services automatically' in WinMedic Settings and rescan, or run these steps in an elevated terminal:"
                ),
                format!(
                    "{BY_HAND}Stop cryptsvc (net stop cryptsvc), clear the URL caches (certutil -urlcache * delete and certutil -sid 24 -urlcache * delete), and start cryptsvc again (net start cryptsvc)"
                ),
                format!(
                    "{BY_HAND}Verify AuthRoot downloads cleanly (certutil -generateSSTFromWU %TEMP%\\roots.sst) and confirm no firewall or proxy blocks Windows Update"
                ),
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
    .with_fix_kind("net_capi2_ctl_corrupt")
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
                        match o.error_line() {
                            "" => "(no output)",
                            line => line,
                        }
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
            match o.error_line() {
                "" => "(no output)",
                line => line,
            }
        )),
        Err(e) => Err(format!("certutil -generateSSTFromWU could not run: {e}")),
    }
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

    const TWO_4107: &str =
        include_str!("../../../tests/fixtures/events/capi2_4107_constructed.xml");
    fn ev(id: u32, ts: &str) -> String {
        format!(
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-CAPI2'/><EventID>{id}</EventID><Level>4</Level><TimeCreated SystemTime='{ts}'/><Channel>Application</Channel></System><EventData/></Event>"
        )
    }
    struct Runner {
        svc: ServiceManager,
        clear: CmdOutput,
        calls: std::sync::Mutex<usize>,
    }
    #[async_trait::async_trait]
    impl CommandRunner for Runner {
        async fn run(
            &self,
            p: &str,
            a: &[&str],
            t: Duration,
        ) -> Result<CmdOutput, crate::utils::error::OpError> {
            match (p, a) {
                ("sc.exe", ["qc", "cryptsvc"]) => Ok(CmdOutput::ok(sc_qc_output("cryptsvc", 2))),
                ("certutil.exe", ["-urlcache", "*", "delete"])
                | ("certutil.exe", ["-sid", _, "-urlcache", "*", "delete"]) => {
                    *self.calls.lock().unwrap() += 1;
                    Ok(self.clear.clone())
                }
                ("certutil.exe", ["-generateSSTFromWU", _]) => {
                    *self.calls.lock().unwrap() += 1;
                    Ok(CmdOutput::ok("Ok"))
                }
                _ => self.svc.run(p, a, t).await,
            }
        }
        async fn run_streaming(
            &self,
            p: &str,
            a: &[&str],
            _: Option<tokio::sync::mpsc::Sender<String>>,
            t: Duration,
        ) -> Result<CmdOutput, crate::utils::error::OpError> {
            self.run(p, a, t).await
        }
    }
    fn ok_runner(svc: ServiceManager, clear: CmdOutput) -> Arc<Runner> {
        Arc::new(Runner {
            svc,
            clear,
            calls: Default::default(),
        })
    }

    #[tokio::test]
    async fn scan_thresholds_and_flags() {
        let two_ok = format!("{}{TWO_4107}", ev(4098, "2026-12-13T10:00:00Z"));
        let two_bad = format!("{TWO_4107}{}", ev(4111, "2026-12-09T08:00:00Z"));
        for (xml, auto, want) in [
            (two_ok, true, 0),
            (two_bad, true, 1),
            (TWO_4107.into(), false, 1),
        ] {
            let m = MockCommandRunner::new();
            m.add_response("wevtutil.exe", CmdOutput::ok(xml));
            let u = Unchecked::default();
            let got = scan_capi2(&m, auto, &u).await;
            assert_eq!(got.len(), want);
            if let Some(i) = got.first() {
                assert_eq!(
                    (i.id.as_str(), i.is_selected, i.advice_only),
                    (ISSUE_ID, false, !auto)
                );
            }
        }
        let m = MockCommandRunner::new();
        m.add_response("wevtutil.exe", CmdOutput::failed(15007, "err"));
        let u = Unchecked::default();
        assert!(scan_capi2(&m, true, &u).await.is_empty() && u.notes() == [NOT_CHECKED]);
    }

    #[tokio::test]
    async fn fix_gates_dependents_restart_and_checked_root() {
        let (m, tmp) = (
            Arc::new(MockCommandRunner::new()),
            TempDir::new("capi2_fix"),
        );
        assert!(fix_capi2_cache(m.clone(), false).await.is_err() && m.executed().is_empty());
        m.add_response(
            "sc.exe qc cryptsvc",
            CmdOutput::ok(sc_qc_output("cryptsvc", 4)),
        );
        assert!(
            fix_capi2_cache_with_temp_dir(m, true, tmp.path())
                .await
                .is_err()
        );

        let svc =
            ServiceManager::running(&["cryptsvc", "AppIDSvc", "applockerfltr", "IsolationSession"])
                .depends(
                    "cryptsvc",
                    &["AppIDSvc", "applockerfltr", "IsolationSession"],
                )
                .enumdepend("cryptsvc", enumdepend_cryptsvc_running());
        let r = ok_runner(svc, CmdOutput::ok("Ok"));
        assert!(
            fix_capi2_cache_with_temp_dir(r.clone(), true, tmp.path())
                .await
                .is_ok()
        );
        assert!(
            r.svc.runs("cryptsvc")
                && r.svc.runs("IsolationSession")
                && *r.calls.lock().unwrap() == 5
        );
        let f_svc =
            ServiceManager::running(&["cryptsvc"]).enumdepend("cryptsvc", enumdepend_cryptsvc());
        let rf = ok_runner(f_svc, CmdOutput::failed(5, "denied"));
        assert!(
            fix_capi2_cache_with_temp_dir(rf.clone(), true, tmp.path())
                .await
                .is_err()
        );
        assert!(rf.svc.runs("cryptsvc"));

        let ms = Arc::new(MockCommandRunner::new());
        for (p, o) in [
            ("sc.exe qc cryptsvc", sc_qc_output("cryptsvc", 2)),
            ("sc.exe enumdepend cryptsvc", enumdepend_cryptsvc()),
            ("sc.exe query cryptsvc", sc_query_output("cryptsvc", 1)),
            ("net.exe stop cryptsvc", String::new()),
            ("certutil.exe -urlcache * delete", "Ok".into()),
        ] {
            ms.add_response(p, CmdOutput::ok(o));
        }
        ms.add_response("net.exe start cryptsvc", CmdOutput::failed(2, "err"));
        assert!(
            fix_capi2_cache_with_temp_dir(ms, true, tmp.path())
                .await
                .is_err()
        );
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            let (gate_m, ur) = (
                Arc::new(MockCommandRunner::new()),
                tmp.create_dir("WinMedic_u"),
            );
            assert!(
                fix_capi2_cache_with_checked_root(gate_m.clone(), true, &ur, true)
                    .await
                    .is_err()
                    && gate_m.executed().is_empty()
            );
            let (v, j) = (tmp.create_dir("v"), tmp.join("j"));
            let _ = std::process::Command::new("cmd.exe")
                .args(["/d", "/c", "mklink", "/J"])
                .arg(&j)
                .arg(&v)
                .creation_flags(0x0800_0000)
                .output();
            assert!(
                fix_capi2_cache_with_checked_root(gate_m, true, &j, false)
                    .await
                    .is_err()
                    && !v.join("tmp").exists()
            );
            let _ = std::fs::remove_dir(&j);
        }
    }
}
